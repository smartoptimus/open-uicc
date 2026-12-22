/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * COMPREHENSION-TLV (ETSI TS 101 220 7.1.1): the data objects of CAT
 * commands, responses and envelopes. Tags are kept without the
 * comprehension required (CR) flag: values '01'..'7E' use the one-byte
 * form, others (up to '7FFF') the three-byte form '7F' CR|tag.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>

struct cmp_tlv_ie {
	struct ss_list list;
	bool cr;
	uint16_t tag;
	struct ss_buf *value;
};

/* A list of the data objects in enc; trailing 'FF' padding is allowed.
 * NULL when the data is malformed. */
struct ss_list *ss_ctlv_decode(const uint8_t *enc, size_t len);
void ss_ctlv_dump(const struct ss_list *list, uint8_t indent, enum log_subsys log_subsys, enum log_level log_level);
/* Frees the objects and the list head; NULL is allowed */
void ss_ctlv_free(struct ss_list *list);

/* A new object (value copied, NULL for an empty one), appended to list if
 * list is not NULL */
struct cmp_tlv_ie *ss_ctlv_new_ie(struct ss_list *list, uint16_t tag, bool cr, size_t len, const uint8_t *value);
struct cmp_tlv_ie *ss_ctlv_get_ie(const struct ss_list *list, uint16_t tag);
struct cmp_tlv_ie *ss_ctlv_get_ie_minlen(const struct ss_list *list, uint16_t tag, size_t min_len);

/* Encoded length, 0 when an object cannot be encoded or does not fit */
size_t ss_ctlv_encode(uint8_t *enc, size_t len, const struct ss_list *list);
struct ss_buf *ss_ctlv_encode_to_ss_buf(const struct ss_list *list);
