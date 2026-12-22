/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * COMPREHENSION-TLV, see ctlv.h. Lengths use the BER forms of TS 101 220
 * 7.1.2: one byte up to '7F', '81' xx, '82' xx xx, '83' xx xx xx.
 */

#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "ctlv.h"

#define TAG_THREE_BYTE 0x7F
#define CR_FLAG_1 0x80
#define CR_FLAG_3 0x8000
#define MAX_LEN 0xFFFFFF

static bool one_byte_tag(uint16_t tag)
{
	return tag >= 0x01 && tag <= 0x7E;
}

/* One object at enc; its encoded length, 0 for none or malformed */
static size_t decode_one(const uint8_t *enc, size_t len, struct cmp_tlv_ie *ie)
{
	size_t pos = 0, n, i;
	uint32_t value_len = 0;

	if (len < 2)
		return 0;
	/* '00', '80' and 'FF' are no tags */
	if (enc[0] == 0x00 || enc[0] == 0x80 || enc[0] == 0xFF)
		return 0;
	if (enc[0] == TAG_THREE_BYTE) {
		if (len < 4)
			return 0;
		ie->cr = enc[1] & 0x80;
		ie->tag = (uint16_t)((enc[1] << 8 | enc[2]) & 0x7FFF);
		pos = 3;
	} else {
		ie->cr = enc[0] & CR_FLAG_1;
		ie->tag = enc[0] & 0x7F;
		pos = 1;
	}

	if (enc[pos] <= 0x7F) {
		value_len = enc[pos++];
	} else {
		n = enc[pos++] & 0x7F;
		if (n < 1 || n > 3 || len - pos < n)
			return 0;
		for (i = 0; i < n; i++)
			value_len = value_len << 8 | enc[pos++];
	}
	if (len - pos < value_len)
		return 0;
	ie->value = ss_buf_alloc_and_cpy(enc + pos, value_len);
	return ie->value ? pos + value_len : 0;
}

struct ss_list *ss_ctlv_decode(const uint8_t *enc, size_t len)
{
	struct ss_list *list = SS_ALLOC(struct ss_list);
	struct cmp_tlv_ie *ie, one;
	size_t pos = 0, used, i;

	if (!list)
		return NULL;
	ss_list_init(list);
	while (pos < len) {
		memset(&one, 0, sizeof(one));
		used = decode_one(enc + pos, len - pos, &one);
		if (!used) {
			/* only padding may follow the last object */
			for (i = pos; i < len; i++) {
				if (enc[i] != 0xFF) {
					SS_LOGP(SCTLV, LERROR, "malformed COMPREHENSION-TLV at %zu: %s\n", pos,
						ss_hexdump(enc + pos, len - pos));
					ss_ctlv_free(list);
					return NULL;
				}
			}
			break;
		}
		ie = SS_ALLOC(struct cmp_tlv_ie);
		if (!ie) {
			ss_buf_free(one.value);
			ss_ctlv_free(list);
			return NULL;
		}
		*ie = one;
		ss_list_put(list, &ie->list);
		pos += used;
	}
	return list;
}

#ifdef CONFIG_USE_LOGS
void ss_ctlv_dump(const struct ss_list *list, uint8_t indent, enum log_subsys log_subsys, enum log_level log_level)
{
	struct cmp_tlv_ie *ie;

	SS_LIST_FOR_EACH(list, ie, struct cmp_tlv_ie, list) {
		SS_LOGP(log_subsys, log_level, "%*stag %02x%s, %zu bytes: %s\n", indent, "", ie->tag,
			ie->cr ? " (CR)" : "", ie->value->len, ss_hexdump(ie->value->data, ie->value->len));
	}
}
#else
void ss_ctlv_dump(const struct ss_list *list, uint8_t indent, enum log_subsys log_subsys, enum log_level log_level)
{
	(void)list;
	(void)indent;
	(void)log_subsys;
	(void)log_level;
}
#endif

void ss_ctlv_free(struct ss_list *list)
{
	struct cmp_tlv_ie *ie, *next;

	if (!list)
		return;
	SS_LIST_FOR_EACH_SAVE(list, ie, next, struct cmp_tlv_ie, list) {
		ss_list_remove(&ie->list);
		ss_buf_free(ie->value);
		SS_FREE(ie);
	}
	SS_FREE(list);
}

struct cmp_tlv_ie *ss_ctlv_new_ie(struct ss_list *list, uint16_t tag, bool cr, size_t len, const uint8_t *value)
{
	struct cmp_tlv_ie *ie = SS_ALLOC(struct cmp_tlv_ie);

	if (!ie)
		return NULL;
	memset(ie, 0, sizeof(*ie));
	ie->tag = tag;
	ie->cr = cr;
	ie->value = value ? ss_buf_alloc_and_cpy(value, len) : ss_buf_alloc(0);
	if (!ie->value) {
		SS_FREE(ie);
		return NULL;
	}
	if (list)
		ss_list_put(list, &ie->list);
	return ie;
}

struct cmp_tlv_ie *ss_ctlv_get_ie(const struct ss_list *list, uint16_t tag)
{
	struct cmp_tlv_ie *ie;

	if (!list)
		return NULL;
	SS_LIST_FOR_EACH(list, ie, struct cmp_tlv_ie, list) {
		if (ie->tag == tag)
			return ie;
	}
	return NULL;
}

struct cmp_tlv_ie *ss_ctlv_get_ie_minlen(const struct ss_list *list, uint16_t tag, size_t min_len)
{
	struct cmp_tlv_ie *ie = ss_ctlv_get_ie(list, tag);

	return ie && ie->value->len >= min_len ? ie : NULL;
}

/* Encoded size of one object, 0 if it cannot be encoded */
static size_t encoded_size(const struct cmp_tlv_ie *ie)
{
	size_t n = ie->value->len;

	if (ie->tag == 0 || ie->tag > 0x7FFF || n > MAX_LEN)
		return 0;
	return (one_byte_tag(ie->tag) ? 1 : 3) + (n <= 0x7F ? 1 : n <= 0xFF ? 2 : n <= 0xFFFF ? 3 : 4) + n;
}

static size_t encode_one(uint8_t *out, const struct cmp_tlv_ie *ie)
{
	size_t pos = 0, n = ie->value->len;

	if (one_byte_tag(ie->tag)) {
		out[pos++] = (uint8_t)(ie->tag | (ie->cr ? CR_FLAG_1 : 0));
	} else {
		out[pos++] = TAG_THREE_BYTE;
		out[pos++] = (uint8_t)((ie->tag | (ie->cr ? CR_FLAG_3 : 0)) >> 8);
		out[pos++] = (uint8_t)ie->tag;
	}
	if (n > 0xFFFF) {
		out[pos++] = 0x83;
		out[pos++] = (uint8_t)(n >> 16);
		out[pos++] = (uint8_t)(n >> 8);
	} else if (n > 0xFF) {
		out[pos++] = 0x82;
		out[pos++] = (uint8_t)(n >> 8);
	} else if (n > 0x7F) {
		out[pos++] = 0x81;
	}
	out[pos++] = (uint8_t)n;
	memcpy(out + pos, ie->value->data, n);
	return pos + n;
}

/* Total encoded size of the list, 0 if an object cannot be encoded */
static size_t list_size(const struct ss_list *list)
{
	struct cmp_tlv_ie *ie;
	size_t total = 0, n;

	SS_LIST_FOR_EACH(list, ie, struct cmp_tlv_ie, list) {
		n = encoded_size(ie);
		if (!n) {
			SS_LOGP(SCTLV, LERROR, "tag %04x cannot be encoded\n", ie->tag);
			return 0;
		}
		total += n;
	}
	return total;
}

size_t ss_ctlv_encode(uint8_t *enc, size_t len, const struct ss_list *list)
{
	struct cmp_tlv_ie *ie;
	size_t total = list_size(list), pos = 0;

	if (!total || total > len) {
		SS_LOGP(SCTLV, LERROR, "COMPREHENSION-TLV of %zu bytes does not fit %zu\n", total, len);
		return 0;
	}
	memset(enc, 0, len);
	SS_LIST_FOR_EACH(list, ie, struct cmp_tlv_ie, list)
		pos += encode_one(enc + pos, ie);
	return pos;
}

struct ss_buf *ss_ctlv_encode_to_ss_buf(const struct ss_list *list)
{
	size_t total = list_size(list);
	struct ss_buf *buf;

	if (!total)
		return NULL;
	buf = ss_buf_alloc(total);
	if (buf)
		ss_ctlv_encode(buf->data, buf->len, list);
	return buf;
}
