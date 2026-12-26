/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Core codecs below the commands:
 *
 * - the APDU parser of the application path (ISO/IEC 7816-3 12.1.3): the
 *   four cases, short and extended, which Le and Lc it takes, what is
 *   malformed, and that Lc never reaches past the request or apdu->cmd;
 * - BER-TLV (ISO/IEC 7816-4 5.2) at its limits: nesting deeper than
 *   SS_BERTLV_MAX_DEPTH, and decoding random bytes (nothing read outside
 *   the input; what decodes cleanly encodes to the same bytes);
 * - FCP helpers (ETSI TS 102 221 11.1.1.3): file descriptors of every
 *   structure decoded and generated, a generated FCP template, finding a
 *   tag (in place), adding one, normalizing an FCI.
 */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/apdu.h"
#include "src/softsim/uicc/btlv.h"
#include "src/softsim/uicc/fcp.h"

extern uint32_t ss_log_mask;

static size_t unhex(uint8_t *out, size_t size, const char *hex)
{
	char compact[1100];
	size_t n = 0;

	for (; *hex && n < sizeof(compact) - 1; hex++)
		if (*hex != ' ')
			compact[n++] = *hex;
	compact[n] = 0;
	return ss_binary_from_hexstr(out, size, compact);
}

/* ------------------------------------------------------------- APDU */

static void parse(const char *what, const char *hex)
{
	uint8_t buf[600];
	struct ss_apdu apdu;
	size_t len = unhex(buf, sizeof(buf), hex);

	memset(&apdu, 0, sizeof(apdu));
	ss_apdu_parse_exhaustive(&apdu, buf, len);
	printf("%-34s lc=%-3u le=%-5u used=%-3u %s", what, apdu.lc, apdu.le, apdu.processed_bytes,
	       apdu.malformed ? "malformed" : "ok");
	if (!apdu.malformed && apdu.lc)
		printf(" data %02x..%02x", apdu.cmd[0], apdu.cmd[apdu.lc - 1]);
	/* an extended Lc above 256: the data in ext_cmd */
	if (apdu.ext_lc)
		printf(" ext %zu data %02x..%02x", apdu.ext_lc, apdu.ext_cmd[0], apdu.ext_cmd[apdu.ext_lc - 1]);
	if (apdu.ne)
		printf(" Ne %u", (unsigned int)apdu.ne);
	printf("\n");
	if (apdu.ext_cmd)
		SS_FREE(apdu.ext_cmd);
	/* the data is always inside the request */
	assert(apdu.lc <= sizeof(apdu.cmd));
	if (!apdu.malformed)
		assert(apdu.processed_bytes <= len);
}

static void apdus(void)
{
	char hex[1100];
	size_t i;

	printf("== APDU parser\n");
	parse("header only", "00a40000");
	parse("case 1", "00700000");
	parse("case 2, Le 10", "00b0000010");
	parse("case 2, Le 00 = 256", "00b0000000");
	parse("case 3", "00a4000c023f00");
	parse("case 4", "00a40004023f0020");
	parse("case 4, Le 00", "00a40004023f0000");
	parse("case 2 extended, Le 0100", "00b0000000 0100");
	parse("case 2 extended, Le 0000", "00b0000000 0000");
	parse("case 3 extended", "00a40804 000004 7ff06f07");
	parse("case 4 extended, 2 byte Le", "00a40804 000004 7ff06f07 0100");
	parse("case 4 extended, 1 byte Le", "00a40804 000004 7ff06f07 20");
	parse("extended, 2 length bytes only", "00b0000000 01");
	parse("extended, Lc past the data", "00a40804 000010 7ff06f07");
	parse("short Lc past the data", "00a4000410 3f00");
	parse("4 bytes after short data", "00a4000402 3f00 11223344");
	parse("shorter than the header", "00a4");
	/* Lc of 255 fits apdu->cmd; an extended Lc above 256 goes to
	 * ext_cmd */
	snprintf(hex, sizeof(hex), "00d60000ff");
	for (i = 0; i < 255; i++)
		strcat(hex, "ab");
	parse("short Lc 255", hex);
	snprintf(hex, sizeof(hex), "00d6000000 0101");
	for (i = 0; i < 257; i++)
		strcat(hex, "cd");
	parse("extended Lc 257", hex);
	snprintf(hex, sizeof(hex), "00d6000000 0100");
	for (i = 0; i < 256; i++)
		strcat(hex, "ef");
	parse("extended Lc 256", hex);
}

/* ---------------------------------------------------------- BER-TLV */

static size_t nested(uint8_t *out, int levels)
{
	/* 'A1' templates around one '80' 01 '55' */
	uint8_t inner[64];
	size_t n = 3;
	int i;

	inner[0] = 0x80;
	inner[1] = 0x01;
	inner[2] = 0x55;
	for (i = 0; i < levels; i++) {
		memmove(inner + 2, inner, n);
		inner[0] = 0xA1;
		inner[1] = (uint8_t)n;
		n += 2;
	}
	memcpy(out, inner, n);
	return n;
}

/* the deepest level that was decoded */
static int depth_of(const struct ss_list *list)
{
	const struct ber_tlv_ie *ie;
	int d = 0, sub;

	SS_LIST_FOR_EACH(list, ie, struct ber_tlv_ie, list) {
		sub = ie->nested ? 1 + depth_of(ie->nested) : 1;
		if (sub > d)
			d = sub;
	}
	return d;
}

static void btlv(void)
{
	uint8_t enc[64], noise[48], again[64];
	struct ss_list *list;
	unsigned int seed = 7, clean = 0, rounds;
	size_t len, n, i;
	int levels;

	printf("== BER-TLV limits\n");
	for (levels = 3; levels <= 7; levels++) {
		len = nested(enc, levels);
		list = ss_btlv_decode(enc, len, NULL);
		assert(list);
		printf("%d templates around a primitive: %d levels decoded\n", levels, depth_of(list));
		assert(depth_of(list) == (levels + 1 <= SS_BERTLV_MAX_DEPTH ? levels + 1 : SS_BERTLV_MAX_DEPTH));
		/* encoded again: the same bytes, also below the decoded depth */
		n = ss_btlv_encode(again, sizeof(again), list);
		assert(n == len && !memcmp(again, enc, len));
		ss_btlv_free(list);
	}

	/* random input of random length: decoded or refused, never read past
	 * (the sanitizer builds watch); what decodes without padding encodes
	 * back to the same bytes */
	for (rounds = 0; rounds < 20000; rounds++) {
		uint8_t *copy;

		len = rand_r(&seed) % sizeof(noise);
		for (i = 0; i < len; i++)
			noise[i] = (uint8_t)rand_r(&seed);
		/* some structure: a constructed tag in front */
		if (len && rounds % 2)
			noise[0] = 0x62;
		copy = SS_ALLOC_N(len ? len : 1);
		memcpy(copy, noise, len);
		list = ss_btlv_decode(copy, len, NULL);
		if (list) {
			const struct ber_tlv_ie *ie;
			bool padded = false;

			SS_LIST_FOR_EACH(list, ie, struct ber_tlv_ie, list)
				padded |= ie->padded;
			n = ss_btlv_encode(again, sizeof(again), list);
			if (!padded && n == len && n > 0) {
				assert(!memcmp(again, noise, len));
				clean++;
			}
			ss_btlv_free(list);
		}
		SS_FREE(copy);
	}
	printf("random input: %u rounds, those without padding encode back\n", rounds);
	printf("%u of them decoded cleanly and encoded back\n", clean);
	assert(clean > 0);
}

/* -------------------------------------------------------------- FCP */

static void descriptors(void)
{
	static const struct {
		const char *hex;
		const char *what;
	} fds[] = {
		{ "7821", "DF" },
		{ "4121", "transparent EF, shareable" },
		{ "0121", "transparent EF" },
		{ "42210026 02", "linear fixed EF, 2 records of 38" },
		{ "46210010 05", "cyclic EF, 5 records of 16" },
		{ "3921", "BER-TLV EF" },
		{ "0921", "internal EF, transparent" },
		{ "42", "too short" },
	};
	struct ss_fcp_file_descr fd;
	struct ss_buf *in, *out;
	size_t i;

	printf("== file descriptors\n");
	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
		uint8_t b[8];
		size_t n = unhex(b, sizeof(b), fds[i].hex);
		int rc;

		in = ss_buf_alloc_and_cpy(b, n);
		memset(&fd, 0, sizeof(fd));
		rc = ss_fcp_dec_file_descr(&fd, in);
		if (rc < 0) {
			printf("%-34s refused\n", fds[i].what);
			ss_buf_free(in);
			continue;
		}
		out = ss_fcp_gen_file_descr(&fd);
		printf("%-34s type %u structure %02x shareable %u records %u x %u -> %s\n", fds[i].what, fd.type,
		       fd.structure, fd.shareable, fd.number_of_records, fd.record_len,
		       ss_hexdump(out->data, out->len));
		/* generated again as it came in */
		assert(out->len == n && !memcmp(out->data, b, n));
		ss_buf_free(out);
		ss_buf_free(in);
	}
}

static void fcp(void)
{
	struct ss_fcp_file_descr fd = { .type = SS_FCP_INTERNAL_EF, .structure = SS_FCP_LINEAR_FIXED };
	struct ss_buf *gen, *fci, value;
	struct ss_file file;
	uint8_t b[64];
	size_t n;

	printf("== FCP\n");
	/* an internal record file with a 4 byte FID: the size is computed */
	fd.record_len = 4;
	fd.number_of_records = 31;
	gen = ss_fcp_gen(&fd, 0x5F100001, 0);
	printf("generated: %s\n", ss_hexdump(gen->data, gen->len));
	assert(gen->data[0] == 0x62 && gen->data[1] == gen->len - 2);
	/* '80' in as few bytes as the size needs */
	assert(ss_fcp_get_tag_min_len(gen, 0x80, 1, &value) == 0 &&
	       ss_uint32_from_array(value.data, value.len) == 4 * 31);
	assert(ss_fcp_get_tag_min_len(gen, 0x83, 4, &value) == 0 && value.data[0] == 0x5f);
	ss_buf_free(gen);

	/* FCI with objects around the template: normalize keeps the
	 * template only; a malformed one is refused and left as it was */
	n = unhex(b, sizeof(b), "8001aa 6211 82024121 83022fe2 8a0105 80020010 8800 9000");
	fci = ss_buf_alloc_and_cpy(b, n);
	assert(ss_fcp_normalize(fci) == 0);
	printf("normalized: %s\n", ss_hexdump(fci->data, fci->len));
	assert(fci->data[0] == 0x62 && fci->len == 0x13);
	/* found and changed in place */
	assert(ss_fcp_get_tag_min_len(fci, 0x8a, 1, &value) == 0 && value.data[0] == 0x05);
	value.data[0] = 0x04;
	assert(ss_fcp_get_tag_min_len(fci, 0x8a, 1, &value) == 0 && value.data[0] == 0x04);
	/* missing, too short, malformed */
	assert(ss_fcp_get_tag_min_len(fci, 0xc6, 0, &value) == -ENOENT);
	assert(ss_fcp_get_tag_min_len(fci, 0x8a, 2, &value) == -ENOENT);
	assert(ss_fcp_get_tag_min_len(NULL, 0x8a, 1, &value) == -EINVAL);
	n = unhex(b, sizeof(b), "6209 8202412183042fe2");
	{
		struct ss_buf *bad = ss_buf_alloc_and_cpy(b, n);

		assert(ss_fcp_normalize(bad) == -EINVAL);
		assert(bad->len == n && !memcmp(bad->data, b, n));
		ss_buf_free(bad);
	}
	printf("get tag: in place; missing, short, NULL refused; bad FCI left as it was\n");

	/* add a '88' SFI object */
	memset(&file, 0, sizeof(file));
	file.fci = fci;
	n = unhex(b, sizeof(b), "38");
	{
		struct ss_buf v = { .data = b, .len = n };

		assert(ss_fcp_add_ie(&file, 0xc0, &v) == 0);
		printf("with 'C0': %s\n", ss_hexdump(file.fci->data, file.fci->len));
		assert(ss_fcp_get_tag_min_len(file.fci, 0xc0, 1, &value) == 0 && value.data[0] == 0x38);
		assert(file.fci->data[1] == file.fci->len - 2);
		/* a two byte tag or a value of 128 bytes is not added */
		assert(ss_fcp_add_ie(&file, 0x9f70, &v) < 0);
		v.len = 128;
		assert(ss_fcp_add_ie(&file, 0xc1, &v) < 0);
	}
	ss_buf_free(file.fci);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	apdus();
	btlv();
	descriptors();
	fcp();
	printf("done\n");
	return 0;
}
