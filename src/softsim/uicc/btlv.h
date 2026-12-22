/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * BER-TLV data objects (ISO/IEC 7816-4 section 5.2, ITU-T X.690 section 8.1;
 * ETSI TS 101 220 section 7.1).
 *
 * Tag: 1 to 3 bytes. The first byte holds the class (b8 b7), the constructed
 * flag (b6) and the tag number (b5..b1); b5..b1 = '1F' means that more tag
 * bytes follow, each with b8 = 1 except the last. '00' and 'FF' start no data
 * object and are padding.
 *
 * Length: '00'..'7F' (short form), or '81'..'84' followed by 1 to 4 length
 * bytes (long form). The indefinite form '80' is not supported.
 *
 * A decoded or built data object is a struct ber_tlv_ie in a list
 * (include/open-uicc/softsim/list.h). A constructed object has the list of its
 * content in .nested.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>

/*! Largest number of length bytes after '8X' */
#define SS_BERTLV_MAX_LEN_BYTES 4

/*! Number of levels decoded. An FCP with expanded security attributes needs
 *  five: '62' > 'AB' > 'A0' > 'A4' > '83' (TS 102 221 Annex E.3.4). Content
 *  below the last level is not decoded and counts as undecodable (.padded). */
#define SS_BERTLV_MAX_DEPTH 5

/*! Tag class, bits b8 b7 of the first tag byte */
enum ber_tlv_cls {
	BER_TLV_UNIV_CLS = 0,
	BER_TLV_APPL_CLS = 1,
	BER_TLV_CONT_CLS = 2,
	BER_TLV_PRIV_CLS = 3,
};

/*! A data object */
struct ber_tlv_ie {
	/*! node in the list of the enclosing level (first member) */
	struct ss_list list;

	/*! name from the description table or the creator, NULL if none */
	char *title;

	enum ber_tlv_cls cls;
	bool constr;
	/*! decoder only: padding or undecodable bytes in the value, at any depth */
	bool padded;
	/*! tag number (X.690: b5..b1, or the 7-bit groups of the further bytes) */
	uint16_t tag;
	/*! the tag bytes as a number, for example 0x62 or 0x9F70 */
	uint32_t tag_encoded;

	/*! value bytes. For a constructed object built with
	 *  ss_btlv_new_ie_constr(), NULL until the first encoding, then the
	 *  encoded content. */
	struct ss_buf *value;
	/*! constructed objects: the content as a list; NULL if it could not be
	 *  decoded */
	struct ss_list *nested;
};

/*! Table entry that names data objects for the decoder. A table ends with an
 *  entry with id 0. */
struct ber_tlv_desc {
	/*! number of this entry (not 0) */
	uint32_t id;
	/*! id of the entry of the enclosing object, 0 on the top level */
	uint32_t id_parent;
	char *title;
	uint32_t tag_encoded;
};

/*! Header of one data object, without copying anything */
struct ber_tlv_hdr {
	enum ber_tlv_cls cls;
	bool constr;
	uint16_t tag;
	uint32_t tag_encoded;
	/*! the value bytes, inside the parsed buffer */
	const uint8_t *value;
	size_t value_len;
	/*! bytes of tag, length and value */
	size_t total_len;
};

/*! Parse the header of the data object at the start of enc.
 *  \returns 0, or -EINVAL if len is 0, the tag or length is malformed, or the
 *           value does not fit in len. */
int ss_btlv_parse_hdr(struct ber_tlv_hdr *hdr, const uint8_t *enc, size_t len);

/*! Decode a sequence of data objects, constructed ones recursively.
 *  Trailing 'FF' bytes are accepted as padding. Padding and undecodable
 *  content inside a constructed object set .padded on it (and on the objects
 *  around it); an object whose content cannot be decoded has .nested NULL.
 *  \param descr optional description table for titles.
 *  \returns a new list (possibly empty), or NULL if the top level cannot be
 *           decoded. Free with ss_btlv_free(). */
struct ss_list *ss_btlv_decode(const uint8_t *enc, size_t len, const struct ber_tlv_desc *descr);

/*! Free a list from ss_btlv_decode() or a list head allocated for building,
 *  with all its objects; NULL is allowed. */
void ss_btlv_free(struct ss_list *list);

/*! Log a list with its nested objects, indented by indent spaces per level. */
void ss_btlv_dump(const struct ss_list *list, uint8_t indent, enum log_subsys log_subsys, enum log_level log_level);

/*! Create a primitive object with a copy of len bytes of value (value NULL:
 *  no value) and append it to parent if parent is not NULL.
 *  \returns the object, NULL if tag is not a valid primitive tag. */
struct ber_tlv_ie *ss_btlv_new_ie(struct ss_list *parent, const char *title, uint32_t tag, size_t len,
				  const uint8_t *value);

/*! Create an empty constructed object and append it to parent if parent is
 *  not NULL. Add content to its .nested list.
 *  \returns the object, NULL if tag is not a valid constructed tag. */
struct ber_tlv_ie *ss_btlv_new_ie_constr(struct ss_list *parent, const char *title, uint32_t tag);

/*! First object with tag tag (tag bytes as a number) on this level of list
 *  (not in nested objects), or NULL. */
struct ber_tlv_ie *ss_btlv_get_ie(const struct ss_list *list, uint32_t tag);

/*! As ss_btlv_get_ie(), but NULL also when the value is shorter than
 *  min_len bytes. */
struct ber_tlv_ie *ss_btlv_get_ie_minlen(const struct ss_list *list, uint16_t tag, size_t min_len);

/*! Encode a list into len bytes at enc (all of enc is zeroed first).
 *  Constructed objects get their encoded content as .value.
 *  \returns the number of bytes, 0 if they do not fit. */
size_t ss_btlv_encode(uint8_t *enc, size_t len, struct ss_list *list);

/*! Encode a list into a new buffer. */
struct ss_buf *ss_btlv_encode_to_ss_buf(struct ss_list *list);
