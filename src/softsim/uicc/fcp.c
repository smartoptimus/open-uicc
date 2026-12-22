/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * FCP template and file descriptor, ETSI TS 102 221 V17.4.0 11.1.1.3 and
 * 11.1.1.4.3.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "btlv.h"
#include "fcp.h"

/* File descriptor byte (table 11.5) */
#define FD_SHAREABLE 0x40
#define FD_TYPE_SHIFT 3
#define FD_TYPE_MASK 0x07
#define FD_STRUCT_MASK 0x07
/* b7 (shareable) ignored: '39' and '79' are BER-TLV EFs */
#define FD_BTLV_MASK 0xbf
/* Data coding byte, always '21' for a UICC */
#define FD_DATA_CODING 0x21
#define FD_LEN 2
#define FD_RECORD_LEN 5

/* Entry ids of the description table */
enum {
	D_FCP = 1,
	D_FD,
	D_FID,
	D_DF_NAME,
	D_PROPRIETARY,
	D_UICC_CHAR,
	D_POWER,
	D_CLOCK,
	D_MEMORY,
	D_DETAILS,
	D_RESERVED,
	D_MAX_SIZE,
	D_SYS_CMDS,
	D_ENV,
	D_P2P,
	D_LCSI,
	D_SEC_AB,
	D_SEC_8C,
	D_SEC_8B,
	D_PIN_STATUS,
	D_SIZE,
	D_TOTAL_SIZE,
	D_SFI,
};

/* Names of the data objects of table 11.2 and of the proprietary template
 * 'A5' (11.1.1.4.6) */
static const struct ber_tlv_desc fcp_descr[] = {
	{ D_FCP, 0, "fcp_template", 0x62 },
	{ D_FD, D_FCP, "file_descriptor", 0x82 },
	{ D_FID, D_FCP, "file_identifier", 0x83 },
	{ D_DF_NAME, D_FCP, "DF_name", 0x84 },
	{ D_PROPRIETARY, D_FCP, "proprietary_info", 0xA5 },
	{ D_UICC_CHAR, D_PROPRIETARY, "uicc_characteristics", 0x80 },
	{ D_POWER, D_PROPRIETARY, "application_power_consumption", 0x81 },
	{ D_CLOCK, D_PROPRIETARY, "minimum_app_clock_freq", 0x82 },
	{ D_MEMORY, D_PROPRIETARY, "available_memory", 0x83 },
	{ D_DETAILS, D_PROPRIETARY, "file_details", 0x84 },
	{ D_RESERVED, D_PROPRIETARY, "reserved_file_size", 0x85 },
	{ D_MAX_SIZE, D_PROPRIETARY, "maximum_file_size", 0x86 },
	{ D_SYS_CMDS, D_PROPRIETARY, "supported_system_commands", 0x87 },
	{ D_ENV, D_PROPRIETARY, "specific_uicc_env_cond", 0x88 },
	{ D_P2P, D_PROPRIETARY, "p2p_cat_secured_apdu", 0x89 },
	{ D_LCSI, D_FCP, "life_cycle_status_int", 0x8A },
	{ D_SEC_AB, D_FCP, "security_attrib_expanded", 0xAB },
	{ D_SEC_8C, D_FCP, "security_attrib_compact", 0x8C },
	{ D_SEC_8B, D_FCP, "security_attrib_ref_expanded", 0x8B },
	{ D_PIN_STATUS, D_FCP, "pin_status_template_do", 0xC6 },
	{ D_SIZE, D_FCP, "file_size", 0x80 },
	{ D_TOTAL_SIZE, D_FCP, "total_file_size", 0x81 },
	{ D_SFI, D_FCP, "short_file_id", 0x88 },
	{ 0 },
};

const struct ber_tlv_desc *ss_fcp_get_descr(void)
{
	return fcp_descr;
}

static bool is_record_struct(enum ss_fcp_file_struct s)
{
	return s == SS_FCP_LINEAR_FIXED || s == SS_FCP_CYCLIC;
}

int ss_fcp_dec_file_descr(struct ss_fcp_file_descr *fd, const struct ss_buf *fd_encoded)
{
	uint8_t b;

	memset(fd, 0, sizeof(*fd));
	/* descriptor byte and data coding byte are mandatory */
	if (fd_encoded->len < FD_LEN)
		return -EINVAL;

	b = fd_encoded->data[0];
	fd->shareable = (b & FD_SHAREABLE) != 0;
	if ((b & FD_BTLV_MASK) == SS_FCP_BTLV) {
		/* same type bits as a DF, but a working EF */
		fd->type = SS_FCP_WORKING_EF;
		fd->structure = SS_FCP_BTLV;
		return 0;
	}
	fd->type = (enum ss_fcp_file_type)((b >> FD_TYPE_SHIFT) & FD_TYPE_MASK);
	fd->structure = (enum ss_fcp_file_struct)(b & FD_STRUCT_MASK);

	if (is_record_struct(fd->structure)) {
		/* record length (2 bytes) and number of records (1 byte) */
		if (fd_encoded->len < FD_RECORD_LEN)
			return -EINVAL;
		fd->record_len = (uint16_t)ss_uint32_from_array(fd_encoded->data + 2, 2);
		fd->number_of_records = fd_encoded->data[4];
	}
	return 0;
}

struct ss_buf *ss_fcp_gen_file_descr(const struct ss_fcp_file_descr *fd)
{
	bool records = is_record_struct(fd->structure);
	struct ss_buf *out = ss_buf_alloc(records ? FD_RECORD_LEN : FD_LEN);
	uint8_t b;

	if (fd->structure == SS_FCP_BTLV)
		b = SS_FCP_BTLV;
	else
		b = (uint8_t)((fd->type & FD_TYPE_MASK) << FD_TYPE_SHIFT | (fd->structure & FD_STRUCT_MASK));
	if (fd->shareable)
		b |= FD_SHAREABLE;
	out->data[0] = b;
	out->data[1] = FD_DATA_CODING;
	if (records) {
		ss_array_from_uint32(out->data + 2, 2, fd->record_len);
		out->data[4] = fd->number_of_records;
	}
	return out;
}

/* Append tag, 1-byte length and value at *p */
static void put_short_tlv(uint8_t **p, uint8_t tag, const uint8_t *value, size_t len)
{
	*(*p)++ = tag;
	*(*p)++ = (uint8_t)len;
	memcpy(*p, value, len);
	*p += len;
}

struct ss_buf *ss_fcp_gen(const struct ss_fcp_file_descr *fd, uint32_t fid, size_t file_size)
{
	struct ss_buf *fd_enc = ss_fcp_gen_file_descr(fd);
	uint8_t fid_enc[4], size_enc[4];
	size_t fid_len = fid > 0xffff ? 4 : 2;
	size_t size_len;
	size_t content_len;
	struct ss_buf *out;
	uint8_t *p;

	if (is_record_struct(fd->structure))
		file_size = (size_t)fd->record_len * fd->number_of_records;
	if (file_size > UINT32_MAX) {
		ss_buf_free(fd_enc);
		return NULL;
	}
	size_len = ss_optimal_len_for_uint32((uint32_t)file_size);
	ss_array_from_uint32(fid_enc, fid_len, fid);
	ss_array_from_uint32(size_enc, size_len, (uint32_t)file_size);

	/* well below 128 bytes: short length forms throughout */
	content_len = (2 + fd_enc->len) + (2 + fid_len) + (2 + size_len);
	out = ss_buf_alloc(2 + content_len);
	p = out->data;
	*p++ = TS_102_221_IEI_FCP_TMPL;
	*p++ = (uint8_t)content_len;
	put_short_tlv(&p, TS_102_221_IEI_FCP_FILE_DESCR, fd_enc->data, fd_enc->len);
	put_short_tlv(&p, TS_102_221_IEI_FCP_FILE_ID, fid_enc, fid_len);
	put_short_tlv(&p, TS_102_221_IEI_FCP_FILE_SIZE, size_enc, size_len);
	ss_buf_free(fd_enc);
	return out;
}

/* Parse the FCP template at the start of fci; 0 or -EINVAL */
static int parse_template(struct ber_tlv_hdr *tmpl, const struct ss_buf *fci)
{
	if (!fci || !fci->data)
		return -EINVAL;
	if (ss_btlv_parse_hdr(tmpl, fci->data, fci->len) < 0 || tmpl->tag_encoded != TS_102_221_IEI_FCP_TMPL)
		return -EINVAL;
	return 0;
}

/* Length of the well formed objects at the start of a template's value */
static size_t well_formed_len(const struct ber_tlv_hdr *tmpl)
{
	struct ber_tlv_hdr obj;
	size_t pos = 0;

	while (pos < tmpl->value_len && ss_btlv_parse_hdr(&obj, tmpl->value + pos, tmpl->value_len - pos) == 0)
		pos += obj.total_len;
	return pos;
}

int ss_fcp_add_ie(struct ss_file *file, uint32_t tag, const struct ss_buf *value)
{
	struct ber_tlv_hdr tmpl;
	size_t old_len, new_len, hdr_len;
	struct ss_buf *fci;
	uint8_t *p;

	if (!file || !value || parse_template(&tmpl, file->fci) < 0)
		return -EINVAL;
	/* 1-byte tags with a short length only */
	if (tag > 0xff || (tag & 0x1f) == 0x1f || value->len > 0x7f)
		return -EINVAL;
	old_len = tmpl.value_len;
	if (well_formed_len(&tmpl) != old_len)
		return -EINVAL;
	new_len = old_len + 2 + value->len;
	if (new_len > 0xff)
		return -EINVAL;

	hdr_len = new_len < 0x80 ? 2 : 3;
	fci = ss_buf_try_alloc(hdr_len + new_len);
	if (!fci)
		return -ENOMEM;
	p = fci->data;
	*p++ = TS_102_221_IEI_FCP_TMPL;
	if (hdr_len == 3)
		*p++ = 0x81;
	*p++ = (uint8_t)new_len;
	memcpy(p, tmpl.value, old_len);
	p += old_len;
	put_short_tlv(&p, (uint8_t)tag, value->data, value->len);

	ss_buf_free(file->fci);
	file->fci = fci;
	return 0;
}

int ss_fcp_get_tag_min_len(struct ss_buf *fci, uint8_t tag, size_t min_len, struct ss_buf *out)
{
	struct ber_tlv_hdr tmpl, obj;
	size_t pos;

	if (out) {
		out->data = NULL;
		out->len = 0;
	}
	if (!out || parse_template(&tmpl, fci) < 0)
		return -EINVAL;

	for (pos = 0; pos < tmpl.value_len; pos += obj.total_len) {
		if (ss_btlv_parse_hdr(&obj, tmpl.value + pos, tmpl.value_len - pos) < 0)
			return -EINVAL;
		if (obj.tag_encoded != tag)
			continue;
		if (obj.value_len < min_len)
			return -ENOENT;
		/* a writable view into fci */
		out->data = fci->data + (size_t)(obj.value - fci->data);
		out->len = obj.value_len;
		return 0;
	}
	return -ENOENT;
}

int ss_fcp_normalize(struct ss_buf *fci)
{
	struct ber_tlv_hdr obj, tmpl = { 0 };
	size_t pos, tmpl_pos = 0;
	bool found = false;

	if (!fci || !fci->data)
		return -EINVAL;

	/* the top level: well formed objects, the first '62' is kept */
	for (pos = 0; pos < fci->len; pos += obj.total_len) {
		if (ss_btlv_parse_hdr(&obj, fci->data + pos, fci->len - pos) < 0)
			return -EINVAL;
		if (!found && obj.tag_encoded == TS_102_221_IEI_FCP_TMPL) {
			found = true;
			tmpl_pos = pos;
			tmpl = obj;
		}
	}
	if (!found || well_formed_len(&tmpl) != tmpl.value_len)
		return -EINVAL;

	memmove(fci->data, fci->data + tmpl_pos, tmpl.total_len);
	fci->len = tmpl.total_len;
	return 0;
}

void ss_fcp_dump_file_descr(const struct ss_fcp_file_descr *fd, uint8_t indent, enum log_subsys log_subsys,
			    enum log_level log_level)
{
#ifdef CONFIG_USE_LOGS
	const char *type, *structure;

	switch (fd->type) {
	case SS_FCP_WORKING_EF:
		type = "working EF";
		break;
	case SS_FCP_INTERNAL_EF:
		type = "internal EF";
		break;
	case SS_FCP_DF_OR_ADF:
		type = "DF or ADF";
		break;
	default:
		type = NULL;
	}
	switch (fd->structure) {
	case SS_FCP_UNKNOWN:
		structure = "unknown";
		break;
	case SS_FCP_TRANSPARENT:
		structure = "transparent";
		break;
	case SS_FCP_LINEAR_FIXED:
		structure = "linear fixed";
		break;
	case SS_FCP_CYCLIC:
		structure = "cyclic";
		break;
	case SS_FCP_BTLV:
		structure = "BTLV";
		break;
	default:
		structure = NULL;
	}

	SS_LOGP(log_subsys, log_level, "%*sshareable = %s\n", (int)indent, "", fd->shareable ? "true" : "false");
	if (type)
		SS_LOGP(log_subsys, log_level, "%*stype = \"%s\"\n", (int)indent, "", type);
	else
		SS_LOGP(log_subsys, log_level, "%*stype = %x\n", (int)indent, "", (unsigned int)fd->type);
	if (structure)
		SS_LOGP(log_subsys, log_level, "%*sstructure = \"%s\"\n", (int)indent, "", structure);
	else
		SS_LOGP(log_subsys, log_level, "%*sstructure = %x\n", (int)indent, "", (unsigned int)fd->structure);
	if (is_record_struct(fd->structure)) {
		SS_LOGP(log_subsys, log_level, "%*srecord_len = %u\n", (int)indent, "", fd->record_len);
		SS_LOGP(log_subsys, log_level, "%*snumber_of_records = %u\n", (int)indent, "", fd->number_of_records);
	}
#else
	(void)fd;
	(void)indent;
	(void)log_subsys;
	(void)log_level;
#endif
}
