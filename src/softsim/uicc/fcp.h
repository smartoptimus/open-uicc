/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * File control parameters (FCP template '62'), ETSI TS 102 221 V17.4.0
 * section 11.1.1.3, and the file descriptor of section 11.1.1.4.3.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/log.h>

struct ss_buf;
struct ber_tlv_desc;
struct ss_file;

/*! File type, bits b6..b4 of the file descriptor byte (table 11.5) */
enum ss_fcp_file_type {
	SS_FCP_WORKING_EF = 0,
	SS_FCP_INTERNAL_EF = 1,
	SS_FCP_DF_OR_ADF = 7,
};

/*! EF structure, bits b3..b1 of the file descriptor byte; BER-TLV EFs are
 *  coded as the whole byte '39' */
enum ss_fcp_file_struct {
	SS_FCP_UNKNOWN = 0,
	SS_FCP_TRANSPARENT = 1,
	SS_FCP_LINEAR_FIXED = 2,
	SS_FCP_CYCLIC = 6,
	SS_FCP_BTLV = 0x39,
};

/*! Decoded file descriptor (tag '82') */
struct ss_fcp_file_descr {
	bool shareable;
	enum ss_fcp_file_type type;
	enum ss_fcp_file_struct structure;
	/*! record files only */
	uint16_t record_len;
	uint8_t number_of_records;
};

/*! Tag of the FCP template */
#define TS_102_221_IEI_FCP_TMPL 0x62

/*! Tags inside the FCP template (table 11.2) */
enum ss_fcp_iei {
	TS_102_221_IEI_FCP_FILE_SIZE = 0x80,
	TS_102_221_IEI_FCP_TOTAL_FILE_SIZE = 0x81,
	TS_102_221_IEI_FCP_FILE_DESCR = 0x82,
	TS_102_221_IEI_FCP_FILE_ID = 0x83,
	TS_102_221_IEI_FCP_DF_NAME = 0x84,
	TS_102_221_IEI_FCP_SHORT_FILE_ID = 0x88,
	TS_102_221_IEI_FCP_LIFE_CYCLE_ST = 0x8A,
	TS_102_221_IEI_FCP_SEC_ATTR_8B = 0x8B,
	TS_102_221_IEI_FCP_SEC_ATTR_8C = 0x8C,
	TS_102_221_IEI_FCP_SEC_ATTR_AB = 0xAB,
	TS_102_221_IEI_FCP_PIN_STAT_TMPL = 0xC6,
};

/*! Description table with the names of the FCP data objects, for
 *  ss_btlv_decode() and log output. */
const struct ber_tlv_desc *ss_fcp_get_descr(void);

/*! Decode the value of a file descriptor ('82').
 *  \returns 0, -EINVAL if it is too short. */
int ss_fcp_dec_file_descr(struct ss_fcp_file_descr *fd, const struct ss_buf *fd_encoded);

/*! Encode a file descriptor value: 2 bytes, or 5 for record files. */
struct ss_buf *ss_fcp_gen_file_descr(const struct ss_fcp_file_descr *fd);

/*! A minimal FCP template for an internal file: '82' file descriptor, '83'
 *  FID (2 bytes, or 4 for a FID above 'FFFF'), '80' file size (file_size, or
 *  record length times number of records for record files). */
struct ss_buf *ss_fcp_gen(const struct ss_fcp_file_descr *fd, uint32_t fid, size_t file_size);

/*! Log a decoded file descriptor. */
void ss_fcp_dump_file_descr(const struct ss_fcp_file_descr *fd, uint8_t indent, enum log_subsys log_subsys,
			    enum log_level log_level);

/*! Append a data object with a 1-byte tag and a value of at most 127 bytes to
 *  the FCP template of file->fci. The template must stay below 256 bytes.
 *  \returns 0, -EINVAL, -ENOMEM. */
int ss_fcp_add_ie(struct ss_file *file, uint32_t tag, const struct ss_buf *value);

/*! Find a data object with a 1-byte tag on the top level of the FCP template
 *  in fci (the first one counts). out points into fci (no copy), so the
 *  value can be changed in place; it is valid until fci changes. fci must
 *  have passed ss_fcp_normalize().
 *  \returns 0; -ENOENT if missing or shorter than min_len; -EINVAL if the
 *           FCI is malformed or an argument is NULL. */
int ss_fcp_get_tag_min_len(struct ss_buf *fci, uint8_t tag, size_t min_len, struct ss_buf *out);

/*! Check an FCI and reduce it to its FCP template: every top-level object
 *  and every object directly inside the first '62' must be well formed
 *  (deeper levels are not checked); objects around the template are dropped.
 *  \returns 0, or -EINVAL (fci unchanged). */
int ss_fcp_normalize(struct ss_buf *fci);
