/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * BER-TLV: header parser, decoder into lists, lookup, logging, freeing.
 * Coding rules in btlv.h.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "btlv.h"

/* Bits of the first tag byte */
#define TAG_CLASS_SHIFT 6
#define TAG_CONSTRUCTED 0x20
#define TAG_NUMBER_MASK 0x1f
/* Bit of a further tag byte: another tag byte follows */
#define TAG_MORE 0x80
/* Largest number of tag bytes (ISO/IEC 7816-4 5.2.2.1) */
#define TAG_MAX_BYTES 3
/* First length byte: long form, low bits count the length bytes */
#define LEN_LONG_FORM 0x80

int ss_btlv_parse_hdr(struct ber_tlv_hdr *hdr, const uint8_t *enc, size_t len)
{
	size_t pos = 0;
	size_t value_len;
	size_t n_len_bytes;

	memset(hdr, 0, sizeof(*hdr));
	if (len == 0)
		return -EINVAL;

	hdr->cls = (enum ber_tlv_cls)(enc[0] >> TAG_CLASS_SHIFT);
	hdr->constr = (enc[0] & TAG_CONSTRUCTED) != 0;
	hdr->tag_encoded = enc[0];
	if ((enc[0] & TAG_NUMBER_MASK) != TAG_NUMBER_MASK) {
		hdr->tag = enc[0] & TAG_NUMBER_MASK;
		pos = 1;
	} else {
		/* further tag bytes, 7 bits of tag number each */
		uint8_t byte;

		pos = 1;
		do {
			if (pos >= len || pos >= TAG_MAX_BYTES)
				return -EINVAL;
			byte = enc[pos++];
			hdr->tag = (uint16_t)(hdr->tag << 7 | (byte & 0x7f));
			hdr->tag_encoded = hdr->tag_encoded << 8 | byte;
		} while (byte & TAG_MORE);
	}

	if (pos >= len)
		return -EINVAL;
	if (!(enc[pos] & LEN_LONG_FORM)) {
		value_len = enc[pos++];
	} else {
		n_len_bytes = enc[pos++] & 0x7f;
		if (n_len_bytes == 0 || n_len_bytes > SS_BERTLV_MAX_LEN_BYTES || n_len_bytes > len - pos)
			return -EINVAL;
		value_len = 0;
		while (n_len_bytes--)
			value_len = value_len << 8 | enc[pos++];
	}

	if (value_len > len - pos)
		return -EINVAL;
	hdr->value = enc + pos;
	hdr->value_len = value_len;
	hdr->total_len = pos + value_len;
	return 0;
}

/* Description entry for a tag below the entry parent_id, or NULL */
static const struct ber_tlv_desc *find_descr(const struct ber_tlv_desc *descr, uint32_t parent_id, uint32_t tag_encoded)
{
	if (!descr)
		return NULL;
	for (; descr->id != 0; descr++) {
		if (descr->id_parent == parent_id && descr->tag_encoded == tag_encoded)
			return descr;
	}
	return NULL;
}

static void free_ie(struct ber_tlv_ie *ie)
{
	ss_btlv_free(ie->nested);
	ss_buf_free(ie->value);
	SS_FREE(ie->title);
	SS_FREE(ie);
}

/* Free the objects of a list, not the head */
static void free_content(struct ss_list *list)
{
	struct ber_tlv_ie *ie, *next;

	SS_LIST_FOR_EACH_SAVE(list, ie, next, struct ber_tlv_ie, list) {
		ss_list_remove(&ie->list);
		free_ie(ie);
	}
}

void ss_btlv_free(struct ss_list *list)
{
	if (!list)
		return;
	if (ss_list_initialized(list))
		free_content(list);
	SS_FREE(list);
}

static char *copy_title(const char *title)
{
	size_t n;
	char *copy;

	if (!title)
		return NULL;
	n = strlen(title) + 1;
	copy = SS_ALLOC_N(n);
	if (copy)
		memcpy(copy, title, n);
	return copy;
}

/* Decode the objects in enc into list. Padding and undecodable content mark
 * owner (the enclosing object). Returns 0, or -EINVAL when bytes that are not
 * padding cannot be decoded, -ENOMEM. */
static int decode_level(struct ss_list *list, const uint8_t *enc, size_t len, const struct ber_tlv_desc *descr,
			uint32_t parent_id, struct ber_tlv_ie *owner, unsigned int depth)
{
	while (len > 0) {
		struct ber_tlv_hdr hdr;
		const struct ber_tlv_desc *d;
		struct ber_tlv_ie *ie;
		size_t i;

		/* '00' and 'FF' start no tag: padding before, between or after
		 * data objects (ISO/IEC 7816-4 5.2.2.1), skipped byte by byte */
		if (enc[0] == 0x00 || enc[0] == 0xff) {
			owner->padded = true;
			enc++;
			len--;
			continue;
		}

		if (ss_btlv_parse_hdr(&hdr, enc, len) < 0) {
			/* only 'FF' bytes may remain */
			owner->padded = true;
			for (i = 0; i < len; i++) {
				if (enc[i] != 0xff) {
					SS_LOGP(SBTLV, LERROR, "cannot decode BER-TLV data: %s\n",
						ss_hexdump(enc, len));
					return -EINVAL;
				}
			}
			return 0;
		}

		ie = SS_ALLOC(*ie);
		if (!ie)
			return -ENOMEM;
		memset(ie, 0, sizeof(*ie));
		ie->cls = hdr.cls;
		ie->constr = hdr.constr;
		ie->tag = hdr.tag;
		ie->tag_encoded = hdr.tag_encoded;
		ss_list_put(list, &ie->list);
		ie->value = ss_buf_try_alloc(hdr.value_len);
		if (!ie->value)
			return -ENOMEM;
		if (hdr.value_len)
			memcpy(ie->value->data, hdr.value, hdr.value_len);

		d = find_descr(descr, parent_id, ie->tag_encoded);
		if (d)
			ie->title = copy_title(d->title);

		if (ie->constr) {
			if (depth + 1 >= SS_BERTLV_MAX_DEPTH) {
				/* not decoded: any content is undecodable */
				ie->padded = hdr.value_len > 0;
			} else {
				ie->nested = SS_ALLOC(struct ss_list);
				if (!ie->nested)
					return -ENOMEM;
				ss_list_init(ie->nested);
				int rc = decode_level(ie->nested, hdr.value, hdr.value_len, d ? descr : NULL,
						      d ? d->id : 0, ie, depth + 1);
				if (rc == -ENOMEM)
					return rc;
				if (rc < 0) {
					/* content not decodable, the object stays */
					ss_btlv_free(ie->nested);
					ie->nested = NULL;
					ie->padded = true;
				}
			}
			if (ie->padded)
				owner->padded = true;
		}

		enc += hdr.total_len;
		len -= hdr.total_len;
	}
	return 0;
}

struct ss_list *ss_btlv_decode(const uint8_t *enc, size_t len, const struct ber_tlv_desc *descr)
{
	/* stands in for an enclosing object: top level padding is not reported */
	struct ber_tlv_ie top;
	struct ss_list *list = SS_ALLOC(struct ss_list);

	if (!list)
		return NULL;
	ss_list_init(list);
	memset(&top, 0, sizeof(top));
	if (decode_level(list, enc, len, descr, 0, &top, 0) < 0) {
		ss_btlv_free(list);
		return NULL;
	}
	return list;
}

struct ber_tlv_ie *ss_btlv_get_ie(const struct ss_list *list, uint32_t tag)
{
	struct ber_tlv_ie *ie;

	if (!list)
		return NULL;
	SS_LIST_FOR_EACH(list, ie, struct ber_tlv_ie, list) {
		if (ie->tag_encoded == tag)
			return ie;
	}
	return NULL;
}

struct ber_tlv_ie *ss_btlv_get_ie_minlen(const struct ss_list *list, uint16_t tag, size_t min_len)
{
	struct ber_tlv_ie *ie = ss_btlv_get_ie(list, tag);

	if (!ie)
		return NULL;
	if ((ie->value ? ie->value->len : 0) < min_len)
		return NULL;
	return ie;
}

void ss_btlv_dump(const struct ss_list *list, uint8_t indent, enum log_subsys log_subsys, enum log_level log_level)
{
#ifdef CONFIG_USE_LOGS
	struct ber_tlv_ie *ie;

	if (!list)
		return;
	SS_LIST_FOR_EACH(list, ie, struct ber_tlv_ie, list) {
		size_t value_len = ie->value ? ie->value->len : 0;

		SS_LOGP(log_subsys, log_level, "%*s%s(tag=0x%02x(0x%02x), cls=%x, constr=%s, len=%zu)%c %s\n",
			(int)indent, "", ie->title ? ie->title : "unknown IE", ie->tag_encoded, ie->tag, ie->cls,
			ie->constr ? "true" : "false", value_len, ie->value ? ':' : ' ',
			ie->value ? ss_hexdump(ie->value->data, ie->value->len) : "");
		if (ie->constr && ie->nested)
			ss_btlv_dump(ie->nested, indent + 2, log_subsys, log_level);
	}
#else
	(void)list;
	(void)indent;
	(void)log_subsys;
	(void)log_level;
#endif
}
