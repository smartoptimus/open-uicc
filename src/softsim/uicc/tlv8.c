/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "tlv8.h"

void ss_tlv8_free(struct ss_list *list)
{
	struct tlv8_ie *ie, *next;

	if (!list)
		return;
	SS_LIST_FOR_EACH_SAVE(list, ie, next, struct tlv8_ie, list) {
		ss_list_remove(&ie->list);
		ss_buf_free(ie->value);
		SS_FREE(ie);
	}
	SS_FREE(list);
}

/* True if all len bytes at p are 'FF' */
static bool all_padding(const uint8_t *p, size_t len)
{
	while (len--) {
		if (*p++ != 0xff)
			return false;
	}
	return true;
}

struct ss_list *ss_tlv8_decode(const uint8_t *enc, size_t len)
{
	struct ss_list *list = SS_ALLOC(struct ss_list);

	if (!list)
		return NULL;
	ss_list_init(list);

	while (len > 0) {
		struct tlv8_ie *ie;
		size_t value_len;

		/* an element needs tag, length and all of its value */
		if (len < 2 || (size_t)enc[1] > len - 2) {
			if (all_padding(enc, len))
				break;
			SS_LOGP(STLV8, LERROR, "cannot decode TLV8 data: %s\n", ss_hexdump(enc, len));
			ss_tlv8_free(list);
			return NULL;
		}
		value_len = enc[1];

		ie = SS_ALLOC(*ie);
		if (!ie) {
			ss_tlv8_free(list);
			return NULL;
		}
		ie->tag = enc[0];
		ie->value = ss_buf_alloc_and_cpy(enc + 2, value_len);
		ss_list_put(list, &ie->list);

		enc += 2 + value_len;
		len -= 2 + value_len;
	}
	return list;
}

void ss_tlv8_dump(const struct ss_list *list, uint8_t indent, enum log_subsys log_subsys, enum log_level log_level)
{
#ifdef CONFIG_USE_LOGS
	struct tlv8_ie *ie;

	if (!list)
		return;
	SS_LIST_FOR_EACH(list, ie, struct tlv8_ie, list) {
		SS_LOGP(log_subsys, log_level, "%*s(tag=0x%02x, len=%zu)%c %s\n", (int)indent, "", ie->tag,
			ie->value ? ie->value->len : 0, ie->value ? ':' : ' ',
			ie->value ? ss_hexdump(ie->value->data, ie->value->len) : "");
	}
#else
	(void)list;
	(void)indent;
	(void)log_subsys;
	(void)log_level;
#endif
}

struct tlv8_ie *ss_tlv8_get_ie(const struct ss_list *list, uint8_t tag)
{
	struct tlv8_ie *ie;

	if (!list)
		return NULL;
	SS_LIST_FOR_EACH(list, ie, struct tlv8_ie, list) {
		if (ie->tag == tag)
			return ie;
	}
	return NULL;
}

struct tlv8_ie *ss_tlv8_get_ie_minlen(const struct ss_list *list, uint8_t tag, size_t min_len)
{
	struct tlv8_ie *ie = ss_tlv8_get_ie(list, tag);

	if (!ie || (ie->value ? ie->value->len : 0) < min_len)
		return NULL;
	return ie;
}
