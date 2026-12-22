/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Simple TLV with a 1-byte tag and a 1-byte length, as in the information
 * elements of an SMS user data header (3GPP TS 23.040 section 9.2.3.24:
 * IEI, length, data).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>

struct tlv8_ie {
	/*! node in the list (first member) */
	struct ss_list list;
	uint8_t tag;
	struct ss_buf *value;
};

/*! Decode a sequence of elements. Trailing 'FF' bytes that do not make up an
 *  element are accepted as padding.
 *  \returns a new list (possibly empty), NULL if the data is malformed. Free
 *           with ss_tlv8_free(). */
struct ss_list *ss_tlv8_decode(const uint8_t *enc, size_t len);

/*! Log the elements of a list, indented by indent spaces. */
void ss_tlv8_dump(const struct ss_list *list, uint8_t indent, enum log_subsys log_subsys, enum log_level log_level);

/*! Free a list from ss_tlv8_decode(); NULL is allowed. */
void ss_tlv8_free(struct ss_list *list);

/*! First element with the tag, or NULL. */
struct tlv8_ie *ss_tlv8_get_ie(const struct ss_list *list, uint8_t tag);

/*! As ss_tlv8_get_ie(), but NULL also if the value is shorter than min_len. */
struct tlv8_ie *ss_tlv8_get_ie_minlen(const struct ss_list *list, uint8_t tag, size_t min_len);
