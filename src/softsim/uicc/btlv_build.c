/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * BER-TLV: building data objects and encoding lists. Coding rules in btlv.h.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "btlv.h"

/* Number of bytes of a tag given as a number (1 to 3) */
static size_t tag_bytes(uint32_t tag_encoded)
{
	if (tag_encoded <= 0xff)
		return 1;
	if (tag_encoded <= 0xffff)
		return 2;
	return 3;
}

/* Check that tag_encoded is one complete tag and get its header fields: put
 * the tag bytes and an empty length behind each other and parse them. */
static int tag_check(struct ber_tlv_hdr *hdr, uint32_t tag_encoded)
{
	uint8_t enc[4];
	size_t n;

	if (tag_encoded > 0xffffff)
		return -EINVAL;
	n = tag_bytes(tag_encoded);
	ss_array_from_uint32(enc, n, tag_encoded);
	enc[n] = 0x00;
	if (ss_btlv_parse_hdr(hdr, enc, n + 1) < 0 || hdr->total_len != n + 1)
		return -EINVAL;
	return 0;
}

static struct ber_tlv_ie *new_ie(struct ss_list *parent, const char *title, uint32_t tag, bool constr)
{
	struct ber_tlv_hdr hdr;
	struct ber_tlv_ie *ie;

	if (tag_check(&hdr, tag) < 0 || hdr.constr != constr) {
		SS_LOGP(SBTLV, LERROR, "tag %02x is not a valid %s tag, cannot create IE\n", tag,
			constr ? "constructed" : "primitive");
		return NULL;
	}

	ie = SS_ALLOC(*ie);
	if (!ie)
		return NULL;
	memset(ie, 0, sizeof(*ie));
	ie->cls = hdr.cls;
	ie->constr = hdr.constr;
	ie->tag = hdr.tag;
	ie->tag_encoded = tag;
	if (title) {
		size_t n = strlen(title) + 1;

		ie->title = SS_ALLOC_N(n);
		if (ie->title)
			memcpy(ie->title, title, n);
	}
	if (parent)
		ss_list_put(parent, &ie->list);
	return ie;
}

struct ber_tlv_ie *ss_btlv_new_ie(struct ss_list *parent, const char *title, uint32_t tag, size_t len,
				  const uint8_t *value)
{
	struct ber_tlv_ie *ie = new_ie(parent, title, tag, false);

	if (ie && value)
		ie->value = ss_buf_alloc_and_cpy(value, len);
	return ie;
}

struct ber_tlv_ie *ss_btlv_new_ie_constr(struct ss_list *parent, const char *title, uint32_t tag)
{
	struct ber_tlv_ie *ie = new_ie(parent, title, tag, true);

	if (!ie)
		return NULL;
	ie->nested = SS_ALLOC(struct ss_list);
	assert(ie->nested);
	ss_list_init(ie->nested);
	return ie;
}

/* Number of bytes of the length field for a value of value_len bytes */
static size_t length_bytes(size_t value_len)
{
	size_t n = 1;

	if (value_len < 0x80)
		return 1;
	while (n < SS_BERTLV_MAX_LEN_BYTES && (value_len >> (8 * n)) != 0)
		n++;
	return 1 + n;
}

static size_t content_len(const struct ss_list *list);

/* Length of the value of one object. A constructed object whose content was
 * not decoded (.nested NULL) keeps its value bytes as they are. */
static size_t value_len(const struct ber_tlv_ie *ie)
{
	if (ie->constr && ie->nested)
		return content_len(ie->nested);
	return ie->value ? ie->value->len : 0;
}

/* Bytes needed to encode the objects of a list */
static size_t content_len(const struct ss_list *list)
{
	const struct ber_tlv_ie *ie;
	size_t sum = 0;

	if (!list)
		return 0;
	SS_LIST_FOR_EACH(list, ie, const struct ber_tlv_ie, list) {
		size_t vlen = value_len(ie);

		sum += tag_bytes(ie->tag_encoded) + length_bytes(vlen) + vlen;
	}
	return sum;
}

/* Write the objects of a list at out (enough room checked by the caller);
 * returns the number of bytes written */
static size_t write_content(uint8_t *out, struct ss_list *list)
{
	struct ber_tlv_ie *ie;
	uint8_t *p = out;

	if (!list)
		return 0;
	SS_LIST_FOR_EACH(list, ie, struct ber_tlv_ie, list) {
		size_t vlen = value_len(ie);
		size_t n_tag = tag_bytes(ie->tag_encoded);
		size_t n_len = length_bytes(vlen);

		ss_array_from_uint32(p, n_tag, ie->tag_encoded);
		p += n_tag;
		if (n_len == 1) {
			*p++ = (uint8_t)vlen;
		} else {
			*p++ = (uint8_t)(0x80 | (n_len - 1));
			ss_array_from_uint64(p, n_len - 1, vlen);
			p += n_len - 1;
		}

		if (ie->constr && ie->nested) {
			size_t written = write_content(p, ie->nested);
			struct ss_buf *value = ss_buf_alloc_and_cpy(p, written);

			/* keep .value in step with the content */
			ss_buf_free(ie->value);
			ie->value = value;
			p += written;
		} else if (vlen) {
			memcpy(p, ie->value->data, vlen);
			p += vlen;
		}
	}
	return (size_t)(p - out);
}

size_t ss_btlv_encode(uint8_t *enc, size_t len, struct ss_list *list)
{
	size_t needed = content_len(list);

	memset(enc, 0, len);
	if (needed > len) {
		SS_LOGP(SBTLV, LDEBUG, "cannot encode BER-TLV data: %zu bytes needed, %zu available\n", needed, len);
		return 0;
	}
	return write_content(enc, list);
}

struct ss_buf *ss_btlv_encode_to_ss_buf(struct ss_list *list)
{
	struct ss_buf *buf = ss_buf_alloc(content_len(list));

	write_content(buf->data, list);
	return buf;
}
