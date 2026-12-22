/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Base layer: lists, buffers, hex and integer helpers, status words,
 * BER-TLV (ISO/IEC 7816-4 5.2, X.690 8.1) and TLV8. Checks are assert()s.
 */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/btlv.h"
#include "uicc/sw.h"
#include "uicc/tlv8.h"
#include "uicc/utils.h"

struct item {
	int pad; /* the node is deliberately not the first member */
	struct ss_list node;
	int value;
};

static void test_list(void)
{
	struct ss_list head;
	struct item items[4], *it, *next;
	int sum = 0, order[4], n = 0, i;

	ss_list_init(&head);
	assert(ss_list_empty(&head) && ss_list_initialized(&head));
	for (i = 0; i < 3; i++) {
		items[i].value = i + 1;
		ss_list_put(&head, &items[i].node);
	}
	items[3].value = 0;
	ss_list_push(&head, &items[3].node);
	assert(!ss_list_empty(&head));

	SS_LIST_FOR_EACH(&head, it, struct item, node) {
		order[n++] = it->value;
	}
	assert(n == 4 && order[0] == 0 && order[1] == 1 && order[2] == 2 && order[3] == 3);
	assert(SS_LIST_GET(&items[2].node, struct item, node) == &items[2]);

	/* remove while iterating */
	SS_LIST_FOR_EACH_SAVE(&head, it, next, struct item, node) {
		sum += it->value;
		ss_list_remove(&it->node);
		assert(!ss_list_initialized(&it->node));
	}
	assert(sum == 6 && ss_list_empty(&head));
}

static void test_hex(void)
{
	uint8_t buf[4];
	struct ss_buf *sb;

	assert(ss_binary_from_hexstr(buf, sizeof(buf), "00aBfF") == 3);
	assert(buf[0] == 0x00 && buf[1] == 0xab && buf[2] == 0xff && buf[3] == 0x00);
	/* invalid pair -> FF, odd last digit ignored, output limited */
	assert(ss_binary_from_hexstr(buf, sizeof(buf), "12zz3") == 2);
	assert(buf[0] == 0x12 && buf[1] == 0xff && buf[2] == 0);
	assert(ss_binary_from_hexstr(buf, sizeof(buf), "0102030405") == 4 && buf[3] == 4);
	assert(ss_binary_from_hexstr(buf, 0, "01") == 0);

	assert(strcmp(ss_hexdump(buf, 2), "0102") == 0);
	assert(strcmp(ss_hexdump(NULL, 2), "(null)") == 0);
	assert(strcmp(ss_hexdump(buf, 0), "") == 0);
	{
		uint8_t big[600];
		const char *s;

		memset(big, 0xaa, sizeof(big));
		s = ss_hexdump(big, sizeof(big));
		assert(strlen(s) == 2 * 510 + 3 && strcmp(s + 2 * 510, "...") == 0);
	}

	sb = ss_buf_from_hexstr("a1b2c");
	assert(sb->len == 2 && sb->data[0] == 0xa1 && sb->data[1] == 0xb2);
	ss_buf_free(sb);
}

static void test_ints(void)
{
	const uint8_t be[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
	uint8_t out[9];

	assert(ss_uint32_from_array(be, 2) == 0x0102);
	assert(ss_uint32_from_array(be, 6) == 0x01020304); /* first 4 bytes */
	assert(ss_uint64_from_array(be, 5) == 0x0102030405ULL);
	assert(ss_uint64_from_array(be, 9) == 0x0102030405060708ULL);
	assert(ss_uint64_load_from_be(be) == 0x0102030405060708ULL);

	memset(out, 0xee, sizeof(out));
	ss_array_from_uint32(out, 3, 0xa1b2c3d4); /* high byte cut */
	assert(out[0] == 0xb2 && out[1] == 0xc3 && out[2] == 0xd4 && out[3] == 0xee);
	ss_array_from_uint32(out, 6, 0xa1b2c3d4); /* leading zeros */
	assert(out[0] == 0 && out[1] == 0 && out[2] == 0xa1 && out[5] == 0xd4);
	ss_uint64_store_to_be(out, 0x1122334455667788ULL);
	assert(out[0] == 0x11 && out[7] == 0x88 && out[8] == 0xee);

	assert(ss_optimal_len_for_uint32(0) == 1 && ss_optimal_len_for_uint32(0xff) == 1);
	assert(ss_optimal_len_for_uint32(0x100) == 2 && ss_optimal_len_for_uint32(0xffffff) == 3);
	assert(ss_optimal_len_for_uint32(0x1000000) == 4);

	assert(ss_strnlen("abc", 4) == 3 && ss_strnlen("abc", 3) == 0 && ss_strnlen("", 1) == 0);

	memset(out, 0x55, sizeof(out));
	ss_memzero(out, 4);
	assert(out[3] == 0 && out[4] == 0x55);
}

static void test_sw(void)
{
	assert(ss_sw_is_successful(0x9000) && ss_sw_is_successful(0x9112) && ss_sw_is_successful(0x6110));
	assert(ss_sw_is_successful(0x6282) && ss_sw_is_successful(0x63c1));
	assert(!ss_sw_is_successful(0x9001) && !ss_sw_is_successful(0x6982) && !ss_sw_is_successful(0x6a82));
}

static struct ss_list *decode_hex(const char *hex)
{
	uint8_t enc[64];
	size_t len = ss_binary_from_hexstr(enc, sizeof(enc), hex);

	return ss_btlv_decode(enc, len, NULL);
}

static int parse_hex(struct ber_tlv_hdr *hdr, const char *hex)
{
	static uint8_t enc[300];
	size_t len = ss_binary_from_hexstr(enc, sizeof(enc), hex);

	return ss_btlv_parse_hdr(hdr, enc, len);
}

static void test_btlv_hdr(void)
{
	struct ber_tlv_hdr h;

	assert(parse_hex(&h, "8a0105") == 0);
	assert(h.tag_encoded == 0x8a && h.tag == 0x0a && h.cls == BER_TLV_CONT_CLS && !h.constr);
	assert(h.value_len == 1 && h.value[0] == 0x05 && h.total_len == 3);

	assert(parse_hex(&h, "bf2500") == 0 && h.tag_encoded == 0xbf25 && h.tag == 0x25 && h.constr);
	assert(parse_hex(&h, "df812a0100") == 0 && h.tag_encoded == 0xdf812a && h.tag == 0xaa);
	assert(parse_hex(&h, "df81828301") == -EINVAL); /* 4-byte tag */
	assert(parse_hex(&h, "df81") == -EINVAL); /* tag cut */
	assert(parse_hex(&h, "8a") == -EINVAL); /* no length */
	assert(parse_hex(&h, "8a8005") == -EINVAL); /* indefinite length */
	assert(parse_hex(&h, "8a850000000001") == -EINVAL); /* 5 length bytes */
	assert(parse_hex(&h, "8a0201") == -EINVAL); /* value cut */
	assert(parse_hex(&h, "8a8101ab") == 0 && h.value_len == 1 && h.total_len == 4);
	assert(parse_hex(&h, "8a820001ab") == 0 && h.value_len == 1);
	assert(parse_hex(&h, "8a84ffffffff") == -EINVAL);
	assert(ss_btlv_parse_hdr(&h, (const uint8_t *)"", 0) == -EINVAL);
}

static void test_btlv_decode(void)
{
	struct ss_list *l;
	struct ber_tlv_ie *t, *ie;

	/* padding before, between and after objects is skipped */
	l = decode_hex("00ff62058001018100ff00ffff");
	assert(l);
	t = ss_btlv_get_ie(l, 0x62);
	assert(t && !t->padded && t->nested);
	assert(ss_btlv_get_ie(t->nested, 0x80) && ss_btlv_get_ie(t->nested, 0x81));
	ss_btlv_free(l);

	l = decode_hex("6205800101ff00");
	t = ss_btlv_get_ie(l, 0x62);
	assert(t && t->padded && ss_btlv_get_ie_minlen(t->nested, 0x80, 1));
	assert(!ss_btlv_get_ie_minlen(t->nested, 0x80, 2));
	ss_btlv_free(l);

	/* undecodable content: the template stays, without nested list */
	l = decode_hex("62038005ab");
	t = ss_btlv_get_ie(l, 0x62);
	assert(t && t->padded && !t->nested && t->value->len == 3);
	ss_btlv_free(l);

	/* undecodable top level */
	assert(decode_hex("8005ab") == NULL);
	/* trailing 'FF' after a cut object is padding */
	l = decode_hex("8001abffff");
	assert(l && ss_btlv_get_ie(l, 0x80));
	ss_btlv_free(l);

	/* empty input, empty template */
	l = decode_hex("");
	assert(l && ss_list_empty(l));
	ss_btlv_free(l);
	l = decode_hex("6200");
	t = ss_btlv_get_ie(l, 0x62);
	assert(t && t->nested && ss_list_empty(t->nested));
	ss_btlv_free(l);

	/* only the top level is searched */
	l = decode_hex("6203800101");
	assert(!ss_btlv_get_ie(l, 0x80));
	ie = ss_btlv_get_ie(l, 0x62);
	assert(ie && ss_btlv_get_ie(ie->nested, 0x80));
	ss_btlv_free(l);
}

static void test_btlv_build(void)
{
	struct ss_list *l = SS_ALLOC(struct ss_list);
	struct ber_tlv_ie *t, *ie;
	uint8_t big[300], enc[400];
	struct ss_buf *b;
	size_t n;

	ss_list_init(l);
	memset(big, 0x5a, sizeof(big));
	assert(!ss_btlv_new_ie(l, "x", 0x62, 1, big)); /* constructed tag */
	assert(!ss_btlv_new_ie_constr(l, "x", 0x80)); /* primitive tag */
	assert(!ss_btlv_new_ie(l, "x", 0x1f, 1, big)); /* tag cut */
	assert(!ss_btlv_new_ie(l, "x", 0xdf8182, 1, big)); /* 3rd byte with b8 */

	t = ss_btlv_new_ie_constr(l, "fcp", 0x62);
	assert(t && t->value == NULL);
	ss_btlv_new_ie(t->nested, "short", 0x80, 1, big);
	ss_btlv_new_ie(t->nested, "long", 0x9f70, 200, big);
	ie = ss_btlv_new_ie(l, "no value", 0x8a, 0, NULL);
	assert(ie && ie->value == NULL);

	n = ss_btlv_encode(enc, sizeof(enc), l);
	/* 62 81 CF | 80 01 5A | 9F70 81 C8 <200> | 8A 00 */
	assert(n == 3 + 3 + 4 + 200 + 2);
	assert(enc[0] == 0x62 && enc[1] == 0x81 && enc[2] == 0xcf);
	assert(enc[3] == 0x80 && enc[4] == 0x01 && enc[5] == 0x5a);
	assert(enc[6] == 0x9f && enc[7] == 0x70 && enc[8] == 0x81 && enc[9] == 0xc8);
	assert(enc[n - 2] == 0x8a && enc[n - 1] == 0x00);
	/* the template got its encoded content as value */
	assert(t->value && t->value->len == 0xcf && memcmp(t->value->data, enc + 3, 0xcf) == 0);
	/* too small */
	assert(ss_btlv_encode(enc, n - 1, l) == 0 && enc[0] == 0);

	b = ss_btlv_encode_to_ss_buf(l);
	assert(b->len == n);
	ss_buf_free(b);
	ss_btlv_free(l);

	/* a template that was not decoded is encoded as it came in */
	l = decode_hex("62038005ab");
	n = ss_btlv_encode(enc, sizeof(enc), l);
	assert(n == 5 && enc[2] == 0x80 && enc[4] == 0xab);
	ss_btlv_free(l);

	/* length forms: 2 length bytes */
	l = SS_ALLOC(struct ss_list);
	ss_list_init(l);
	{
		static uint8_t v[0x1234];

		ss_btlv_new_ie(l, NULL, 0x80, sizeof(v), v);
		b = ss_btlv_encode_to_ss_buf(l);
		assert(b->len == 4 + sizeof(v) && b->data[1] == 0x82 && b->data[2] == 0x12 && b->data[3] == 0x34);
		ss_buf_free(b);
	}
	ss_btlv_free(l);
}

static void test_tlv8(void)
{
	uint8_t enc[16];
	size_t len;
	struct ss_list *l;

	len = ss_binary_from_hexstr(enc, sizeof(enc), "0003aabbcc0800ffff");
	l = ss_tlv8_decode(enc, len);
	assert(l);
	assert(ss_tlv8_get_ie_minlen(l, 0x00, 3) && !ss_tlv8_get_ie_minlen(l, 0x00, 4));
	assert(ss_tlv8_get_ie(l, 0x08) && ss_tlv8_get_ie(l, 0x08)->value->len == 0);
	ss_tlv8_free(l);

	len = ss_binary_from_hexstr(enc, sizeof(enc), "0003aabb");
	assert(ss_tlv8_decode(enc, len) == NULL);
	len = ss_binary_from_hexstr(enc, sizeof(enc), "0001aaff");
	l = ss_tlv8_decode(enc, len);
	assert(l);
	ss_tlv8_free(l);
	len = ss_binary_from_hexstr(enc, sizeof(enc), "0001aa05");
	assert(ss_tlv8_decode(enc, len) == NULL);
}

int main(void)
{
	ss_log_mask = 0;
	test_list();
	test_hex();
	test_ints();
	test_sw();
	test_btlv_hdr();
	test_btlv_decode();
	test_btlv_build();
	test_tlv8();
	printf("base_test: ok\n");
	return 0;
}
