/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The SIM of the test profile on the GSM interface (class 'A0', TS 51.011,
 * uicc_2g.c): DF_GSM '7F20' and its EFs, RUN GSM ALGORITHM (9.2.16).
 *
 * - SELECT of DF_GSM and of EF.IMSI in it with the responses of 9.2.1;
 * - RUN GSM ALGORITHM refused before CHV1 (enabled for the test) and
 *   outside DF_GSM ('9804'),
 *   with P1/P2 not '00' ('6B00') and a length not 16 ('6700'); from an EF
 *   of DF_GSM, the answer fetched by GET RESPONSE after '9F0C';
 * - with the keys of A001 the answer is the USIM's GSM context (TS 31.102
 *   7.1.2.1, the same K and OPc); after the USIM session class 'A0' is not
 *   supported until a reset (TS 31.101 4.1: '6E00');
 * - with keys of the SIM in A01F: the 19 test sets of GSM-MILENAGE (TS
 *   55.205 6.3), SRES derivation function #1 and, with option bit 2 of
 *   the key file, #2; OP in place of OPc for the even ones; the USIM keeps
 *   A001;
 * - COMP128-1 in A01F (algorithm '04') with vectors of another
 *   implementation of the published algorithm;
 * - the test algorithm of TS 34.108 8.1.2 in A01F with RES of 8 and 16
 *   bytes, SRES and Kc by c2 and c3 (TS 33.102 6.8.1.2) worked out here.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/fs.h"
#include "vectors.h"

extern uint32_t ss_log_mask;

static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300];
	char compact[700];
	size_t len = 0;
	uint16_t sw;

	for (; *hex && len + 1 < sizeof(compact); hex++) {
		if (*hex != ' ')
			compact[len++] = *hex;
	}
	compact[len] = 0;
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), compact);
	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	if (name)
		printf("%s: %04x %s\n", name, sw, ss_hexdump(rsp, rsp_len));
	return sw;
}

/* The key file of the SIM: K, OPc or OP, the flag, the algorithm, the
 * options, the RES length of the test algorithm */
static void sim_keys(const uint8_t *k, const uint8_t *opc, uint8_t flag, uint8_t alg, uint8_t opt, uint8_t res_len)
{
	static bool made;
	uint8_t data[36];
	struct ss_list path;

	memcpy(data, k, 16);
	memcpy(data + 16, opc, 16);
	data[32] = flag;
	data[33] = alg;
	data[34] = opt;
	data[35] = res_len;
	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x3f00) == 0);
	if (!made) {
		static const uint8_t fcp[] = { 0x62, 0x16, 0x82, 0x02, 0x41, 0x21, 0x83, 0x02, 0xa0, 0x1f, 0x8a, 0x01,
					       0x05, 0x8b, 0x03, 0x2f, 0x06, 0x07, 0x80, 0x02, 0x00, 0x24, 0x88, 0x00 };

		assert(ss_fs_create(&path, fcp, sizeof(fcp)) == 0);
		made = true;
	}
	assert(ss_fs_select(&path, 0xa01f) == 0);
	assert(ss_storage_write_file(&path, data, 0, sizeof(data)) == 0);
	ss_path_reset(&path);
	memset(data, 0, sizeof(data));
}

/* A reset and CHV1 (enabled by the test): a new GSM session */
static void new_session(void)
{
	ss_reset(ctx);
	printf("card reset\n");
	assert(send("VERIFY CHV1", "a020000108 31323334ffffffff") == 0x9000);
}

/* RUN GSM ALGORITHM and GET RESPONSE: SRES and Kc into out */
static void run_gsm(const char *name, const uint8_t rand[16], uint8_t out[12])
{
	char cmd[64];

	snprintf(cmd, sizeof(cmd), "a088000010%s", ss_hexdump(rand, 16));
	assert(send(name, cmd) == 0x9f0c);
	assert(send(NULL, "a0c000000c") == 0x9000 && rsp_len == 12);
	memcpy(out, rsp, 12);
}

static void hex(uint8_t *out, size_t len, const char *s)
{
	assert(ss_binary_from_hexstr(out, len, s) == len);
}

/* SRES and Kc of the test algorithm of TS 34.108 8.1.2 by c2 and c3 */
static void xor_gsm(const uint8_t k[16], const uint8_t rand[16], size_t res_len, uint8_t out[12])
{
	uint8_t x[16], res[16] = { 0 }, ck[16], ik[16];
	size_t i;

	for (i = 0; i < 16; i++)
		x[i] = k[i] ^ rand[i];
	memcpy(res, x, res_len);
	for (i = 0; i < 16; i++) {
		ck[i] = x[(i + 1) % 16];
		ik[i] = x[(i + 2) % 16];
	}
	for (i = 0; i < 4; i++)
		out[i] = res[i] ^ res[i + 4] ^ res[i + 8] ^ res[i + 12];
	for (i = 0; i < 8; i++)
		out[4 + i] = ck[i] ^ ck[i + 8] ^ ik[i] ^ ik[i + 8];
}

int main(void)
{
	static const uint8_t rand0[16] = { 0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d,
					   0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35 };
	uint8_t out[12], usim[12], k[16], rand[16], opc[16], want[12];
	size_t i;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);

	/* DF_GSM and EF.IMSI */
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	assert(send("GET RESPONSE", "a0c0000016") == 0x9000);
	assert(rsp_len == 22 && rsp[4] == 0x7f && rsp[5] == 0x20 && rsp[6] == 0x02);
	/* CHV1 enabled (the profile has it disabled), then a new session */
	assert(send("ENABLE CHV1", "a028000108 31323334ffffffff") == 0x9000);
	ss_reset(ctx);
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	assert(send("RUN GSM ALGORITHM before CHV1", "a088000010 23553cbe9637a89d218ae64dae47bf35") == 0x9804);
	assert(send("VERIFY CHV1", "a020000108 31323334ffffffff") == 0x9000);
	assert(send("SELECT EF.IMSI", "a0a40000026f07") == 0x9f0f);
	assert(send("GET RESPONSE", "a0c000000f") == 0x9000);
	assert(rsp[2] == 0x00 && rsp[3] == 9 && rsp[4] == 0x6f && rsp[5] == 0x07 && rsp[6] == 0x04);
	assert(send("READ BINARY", "a0b0000009") == 0x9000);

	/* errors */
	assert(send("RUN GSM ALGORITHM, P1 01", "a088010010 23553cbe9637a89d218ae64dae47bf35") == 0x6b00);
	assert(send("RUN GSM ALGORITHM, 15 bytes", "a08800000f 23553cbe9637a89d218ae64dae47bf") == 0x6710);

	/* the keys of A001: the USIM's GSM context */
	run_gsm("RUN GSM ALGORITHM (A001)", rand0, out);
	printf("  SRES %s\n", ss_hexdump(out, 4));
	printf("  Kc   %s\n", ss_hexdump(out + 4, 8));
	assert(send("SELECT MF", "a0a40000023f00") == 0x9f16);
	assert(send("RUN GSM ALGORITHM in the MF", "a088000010 23553cbe9637a89d218ae64dae47bf35") == 0x9408);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("AUTHENTICATE, GSM context", "0088008011 10 23553cbe9637a89d218ae64dae47bf35") == 0x9000);
	assert(rsp_len == 14 && rsp[0] == 4 && rsp[5] == 8);
	memcpy(usim, rsp + 1, 4);
	memcpy(usim + 4, rsp + 6, 8);
	assert(memcmp(out, usim, 12) == 0);

	/* TS 31.101 4.1: after a USIM session no GSM session until a reset */
	assert(send("STATUS (class A0) after the USIM", "a0f2000016") == 0x6e00);
	assert(send("STATUS (class 80)", "80f2000000") == 0x9000);
	new_session();

	/* GSM-MILENAGE in A01F */
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	for (i = 0; i < sizeof(gsm_milenage) / sizeof(gsm_milenage[0]); i++) {
		const struct gsm_milenage_set *t = &gsm_milenage[i];
		bool op = i % 2 == 1;
		char name[64];

		hex(k, 16, t->ki);
		hex(rand, 16, t->rand);
		hex(opc, 16, op ? t->op : t->opc);
		hex(want, 4, t->sres1);
		hex(want + 4, 8, t->kc);
		sim_keys(k, opc, op ? 0x01 : 0x00, 0x00, 0x00, 0x00);
		snprintf(name, sizeof(name), "test set %zu, SRES #1%s", i + 1, op ? ", OP" : "");
		run_gsm(name, rand, out);
		assert(memcmp(out, want, 12) == 0);
		hex(want, 4, t->sres2);
		sim_keys(k, opc, op ? 0x01 : 0x00, 0x00, 0x02, 0x00);
		snprintf(name, sizeof(name), "test set %zu, SRES #2%s", i + 1, op ? ", OP" : "");
		run_gsm(name, rand, out);
		assert(memcmp(out, want, 12) == 0);
	}

	/* COMP128-1 in A01F */
	for (i = 0; i < sizeof(comp128v1) / sizeof(comp128v1[0]); i++) {
		const struct comp128_set *t = &comp128v1[i];
		char name[64];

		hex(k, 16, t->ki);
		hex(rand, 16, t->rand);
		hex(want, 4, t->sres);
		hex(want + 4, 8, t->kc);
		memset(opc, 0, sizeof(opc));
		sim_keys(k, opc, 0x00, 0x04, 0x00, 0x00);
		snprintf(name, sizeof(name), "COMP128-1, set %zu", i + 1);
		run_gsm(name, rand, out);
		assert(memcmp(out, want, 12) == 0);
	}

	/* the USIM keeps A001 */
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("AUTHENTICATE, GSM context", "0088008011 10 23553cbe9637a89d218ae64dae47bf35") == 0x9000);
	assert(rsp_len == 14 && memcmp(rsp + 1, usim, 4) == 0 && memcmp(rsp + 6, usim + 4, 8) == 0);

	/* the test algorithm of TS 34.108 */
	new_session();
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	hex(k, 16, gsm_milenage[0].ki);
	memset(opc, 0, sizeof(opc));
	sim_keys(k, opc, 0x00, 0x02, 0x00, 8);
	run_gsm("test algorithm, RES of 8 bytes", rand0, out);
	xor_gsm(k, rand0, 8, want);
	assert(memcmp(out, want, 12) == 0);
	sim_keys(k, opc, 0x00, 0x02, 0x00, 0);
	run_gsm("test algorithm, RES of 16 bytes", rand0, out);
	xor_gsm(k, rand0, 16, want);
	assert(memcmp(out, want, 12) == 0);
	printf("  SRES %s\n", ss_hexdump(out, 4));
	printf("  Kc   %s\n", ss_hexdump(out + 4, 8));

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
