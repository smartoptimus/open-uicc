/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * File commands of ETSI TS 102 221 V17.4.0 section 11.1: SELECT, STATUS,
 * READ/UPDATE BINARY, READ/UPDATE RECORD, SEARCH RECORD, INCREASE,
 * DEACTIVATE FILE, ACTIVATE FILE.
 *
 * A command may leave the path of its channel changed when it fails; the
 * dispatcher (softsim.c) restores the path for every unsuccessful command.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "access.h"
#include "apdu.h"
#include "applet.h"
#include "btlv.h"
#include "context.h"
#include "df_name.h"
#include "fcp.h"
#include "fs.h"
#include "fs_chg.h"
#include "fs_utils.h"
#include "sfi.h"
#include "sw.h"
#include "uicc_btlv_file.h"
#include "uicc_csim.h"
#include "uicc_file_ops.h"
#include "uicc_auth_odd.h"
#include "uicc_eap.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"

#define FID_MF 0x3f00
#define FID_CURRENT_APP 0x7fff

/* LCSI values written by DEACTIVATE / ACTIVATE FILE (table 11.6) */
#define LCSI_DEACTIVATED 0x04
#define LCSI_ACTIVATED 0x05

/* Record modes in b3..b1 of P2 (table 11.11) */
#define REC_NEXT 0x02
#define REC_PREVIOUS 0x03
#define REC_ABSOLUTE 0x04

/* SEARCH RECORD modes in b3..b1 of P2 (table 11.13) */
#define SEARCH_FORWARD 0x04
#define SEARCH_BACKWARD 0x05
#define SEARCH_ENHANCED 0x06

#define INCREASE_MAX_LEN 127

/* ---------------------------------------------------------------- helpers */

static struct ss_file *tip(const struct ss_apdu *apdu)
{
	return ss_get_file_from_path(&apdu->lchan->fs_path);
}

static bool is_df(const struct ss_file *file)
{
	return file->fcp_file_descr->type == SS_FCP_DF_OR_ADF;
}

static bool has_df_name(const struct ss_file *file)
{
	struct ss_buf name;

	return file && ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &name) == 0;
}

/* Note a changed file for REFRESH (when changes are being recorded) */
static void record_file_change(struct ss_apdu *apdu)
{
#ifndef CONFIG_DISABLE_SMS
	if (apdu->ctx->fs_chg_record && ss_fs_chg_add(apdu->ctx->fs_chg_filelist, &apdu->lchan->fs_path) < 0)
		SS_LOGP(SFILE, LERROR, "file change not recorded\n");
#else
	(void)apdu;
#endif
}

/* Put the current PIN status into the PIN status template 'C6' of a DF (it
 * is added when missing); an EF with a 'C6' is updated too */
static int refresh_pin_status(struct ss_file *file)
{
	struct ss_buf pst;
	struct ss_buf *generated;
	int rc;

	if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_PIN_STAT_TMPL, 0, &pst) == 0) {
		if (!is_df(file))
			SS_LOGP(SFILE, LERROR, "EF %04x carries a PIN status template\n", (unsigned int)file->fid);
		return ss_uicc_pin_update_pst_do(&pst) < 0 ? -EINVAL : 0;
	}
	if (!is_df(file))
		return 0;
	generated = ss_uicc_pin_gen_pst_do();
	if (!generated)
		return -EINVAL;
	rc = ss_fcp_add_ie(file, TS_102_221_IEI_FCP_PIN_STAT_TMPL, generated);
	ss_buf_free(generated);
	return rc;
}

/* Status word for a file that cannot be used: '6900' if a file on the path
 * is terminated (TS 102 222 6.7, 6.8), '6984' if one is deactivated (TS 102
 * 221 11.1.14), 0 if all are usable */
static int unusable_sw(const struct ss_apdu *apdu)
{
	struct ss_file *f;
	bool deactivated = false;

	SS_LIST_FOR_EACH(&apdu->lchan->fs_path, f, struct ss_file, list) {
		enum ss_lcsi_state s = ss_fs_utils_lcsi_state(f);

		if (s == SS_LCSI_TERMINATED)
			return SS_SW_ERR_NOT_ALLOWED;
		if (s == SS_LCSI_DEACTIVATED)
			deactivated = true;
	}
	return deactivated ? SS_SW_ERR_DATA_INVALIDATED : 0;
}

/* Check that the current file is a usable working EF of the right
 * structure; 0 or a status word */
static int check_ef(struct ss_apdu *apdu, bool records)
{
	struct ss_file *file = tip(apdu);
	const struct ss_fcp_file_descr *fd;
	int sw;

	if (!file || is_df(file)) {
		sw = SS_SW_ERR_NO_EF;
	} else {
		fd = file->fcp_file_descr;
		if (fd->type != SS_FCP_WORKING_EF ||
		    (records ? (fd->structure != SS_FCP_LINEAR_FIXED && fd->structure != SS_FCP_CYCLIC) :
			       fd->structure != SS_FCP_TRANSPARENT))
			sw = SS_SW_ERR_FILE_STRUCTURE;
		else
			sw = unusable_sw(apdu);
	}
	/* no response data with an error */
	if (sw)
		apdu->le = 0;
	return sw;
}

/* check_ef() and the access condition */
static int check_ef_access(struct ss_apdu *apdu, bool records, enum ss_access_intention intention)
{
	int sw = check_ef(apdu, records);

	if (sw)
		return sw;
	if (!ss_access_check_command(apdu, intention)) {
		apdu->le = 0;
		return SS_SW_ERR_SECURITY_STATUS;
	}
	return 0;
}

/* Make the EF with a short file identifier the current file */
static int select_sfi(struct ss_apdu *apdu, uint8_t sfi)
{
	int fid = ss_sfi_resolve(&apdu->lchan->fs_path, sfi);

	if (fid < 0 || ss_fs_select(&apdu->lchan->fs_path, (uint32_t)fid) < 0) {
		apdu->le = 0;
		return SS_SW_ERR_NO_EF;
	}
	ss_access_populate(apdu->lchan);
	apdu->lchan->current_record = 0;
	return 0;
}

/* SFI in P1 of READ/UPDATE BINARY and INCREASE: b8 set, SFI in b5..b1 */
static int select_sfi_p1(struct ss_apdu *apdu)
{
	return (apdu->hdr.p1 & 0x80) ? select_sfi(apdu, apdu->hdr.p1 & 0x1f) : 0;
}

/* SFI in P2 of record commands: b8..b4, 0 = current EF */
static int select_sfi_p2(struct ss_apdu *apdu)
{
	return (apdu->hdr.p2 & 0xf8) ? select_sfi(apdu, apdu->hdr.p2 >> 3) : 0;
}

/* -------------------------------------------------------- binary commands */

/* Offset of READ/UPDATE BINARY: 15 bits in P1 P2, or P2 alone with an SFI */
static size_t binary_offset(const struct ss_apdu *apdu)
{
	if (apdu->hdr.p1 & 0x80)
		return apdu->hdr.p2;
	return (size_t)apdu->hdr.p1 << 8 | apdu->hdr.p2;
}

int ss_uicc_file_ops_cmd_read_binary(struct ss_apdu *apdu)
{
	size_t offset, file_len, len;
	struct ss_buf *data;
	int sw;

	sw = select_sfi_p1(apdu);
	if (!sw)
		sw = check_ef_access(apdu, false, SS_ACCESS_INTENTION_EF_READ);
	if (sw) {
		apdu->le = 0;
		return sw;
	}

	offset = binary_offset(apdu);
	file_len = ss_storage_get_file_len(&apdu->lchan->fs_path);
	/* an offset at or past the end is outside the EF: '6B00' */
	if (offset >= file_len) {
		apdu->le = 0;
		return SS_SW_ERR_P1P2;
	}
	if (offset + apdu->le > file_len) {
		/* '6CXX': the number of bytes there are ('00' for 256 or more) */
		size_t rest = file_len - offset;

		apdu->le = 0;
		return 0x6c00 | (rest < 256 ? rest : 0);
	}
	len = apdu->le ? apdu->le : file_len - offset;
	if (len > sizeof(apdu->rsp))
		len = sizeof(apdu->rsp);

	data = ss_storage_read_file(&apdu->lchan->fs_path, offset, len);
	if (!data)
		return SS_SW_ERR_NO_SPACE;
	memcpy(apdu->rsp, data->data, data->len);
	apdu->rsp_len = data->len;
	ss_buf_free(data);
	return 0;
}

int ss_uicc_file_ops_cmd_update_binary(struct ss_apdu *apdu)
{
	size_t offset, file_len;
	int sw;

	sw = select_sfi_p1(apdu);
	if (!sw)
		sw = check_ef_access(apdu, false, SS_ACCESS_INTENTION_EF_UPDATE_ERASE);
	if (sw) {
		apdu->le = 0;
		return sw;
	}

	offset = binary_offset(apdu);
	file_len = ss_storage_get_file_len(&apdu->lchan->fs_path);
	/* an offset at or past the end is outside the EF: '6B00' */
	if (offset >= file_len) {
		apdu->le = 0;
		return SS_SW_ERR_P1P2;
	}
	if (offset + apdu->lc > file_len)
		return SS_SW_ERR_LENGTH;
	/* EF.NAMLOCK of the CSIM: the card keeps two of its bits */
	sw = ss_csim_namlock_update(apdu);
	if (sw > 0)
		return sw;
	if (sw < 0 && ss_storage_write_file(&apdu->lchan->fs_path, apdu->cmd, offset, apdu->lc) < 0)
		return SS_SW_ERR_NO_SPACE;
	record_file_change(apdu);
	return 0;
}

/* -------------------------------------------------------- record commands */

/* Record addressed by P1/P2 (TS 102 221 11.1.5, 11.1.6) and the value of the
 * record pointer afterwards. NEXT and PREVIOUS move the pointer (and wrap
 * only in cyclic files); ABSOLUTE ('04', P1 = number, '00' = current)
 * leaves it. Returns 0 or a status word. */
static int addressed_record(const struct ss_apdu *apdu, const struct ss_file *file, uint8_t *rec, uint8_t *pointer)
{
	uint8_t n = file->fcp_file_descr->number_of_records;
	bool cyclic = file->fcp_file_descr->structure == SS_FCP_CYCLIC;
	uint8_t cur = apdu->lchan->current_record;

	switch (apdu->hdr.p2 & 0x07) {
	case REC_NEXT:
		if (cur == 0)
			*rec = 1;
		else if (cur < n)
			*rec = cur + 1;
		else if (cyclic)
			*rec = 1;
		else
			return SS_SW_ERR_RECORD_NOT_FOUND;
		*pointer = *rec;
		return 0;
	case REC_PREVIOUS:
		if (cur == 0)
			*rec = n;
		else if (cur > 1)
			*rec = cur - 1;
		else if (cyclic)
			*rec = n;
		else
			return SS_SW_ERR_RECORD_NOT_FOUND;
		*pointer = *rec;
		return 0;
	case REC_ABSOLUTE:
		*rec = apdu->hdr.p1 ? apdu->hdr.p1 : cur;
		if (*rec == 0)
			return SS_SW_ERR_RECORD_NOT_FOUND; /* no current record yet */
		*pointer = cur;
		return 0;
	default:
		return SS_SW_ERR_P1P2;
	}
}

int ss_uicc_file_ops_cmd_read_record(struct ss_apdu *apdu)
{
	struct ss_file *file;
	struct ss_buf *data;
	uint8_t rec, pointer;
	uint16_t rec_len;
	int sw;

	sw = select_sfi_p2(apdu);
	if (!sw)
		sw = check_ef_access(apdu, true, SS_ACCESS_INTENTION_EF_READ);
	if (sw) {
		apdu->le = 0;
		return sw;
	}
	file = tip(apdu);
	sw = addressed_record(apdu, file, &rec, &pointer);
	if (sw)
		return sw;

	rec_len = file->fcp_file_descr->record_len;
	if (rec_len > 0xff)
		return SS_SW_ERR_MEMORY; /* does not fit a short response */
	if (rec > file->fcp_file_descr->number_of_records) {
		apdu->le = 0;
		return SS_SW_ERR_RECORD_NOT_FOUND;
	}
	if (apdu->le != rec_len) {
		apdu->le = 0;
		return 0x6c00 | rec_len;
	}

	data = ss_fs_read_file_record(&apdu->lchan->fs_path, rec);
	if (!data)
		return SS_SW_ERR_NO_SPACE;
	memcpy(apdu->rsp, data->data, data->len);
	apdu->rsp_len = data->len;
	ss_buf_free(data);
	apdu->lchan->current_record = pointer;
	return 0;
}

int ss_uicc_file_ops_cmd_update_record(struct ss_apdu *apdu)
{
	struct ss_file *file;
	uint8_t rec, pointer;
	uint16_t rec_len;
	int sw;

	sw = select_sfi_p2(apdu);
	if (!sw)
		sw = check_ef_access(apdu, true, SS_ACCESS_INTENTION_EF_UPDATE_ERASE);
	if (sw) {
		apdu->le = 0;
		return sw;
	}
	file = tip(apdu);
	rec_len = file->fcp_file_descr->record_len;

	if (file->fcp_file_descr->structure == SS_FCP_CYCLIC) {
		/* a cyclic EF is only written in PREVIOUS mode: the new record
		 * becomes record 1, the oldest one is lost (11.1.6.1) */
		if ((apdu->hdr.p2 & 0x07) != REC_PREVIOUS || apdu->hdr.p1 != 0x00)
			return SS_SW_ERR_P1P2_INCORRECT;
		if (apdu->lc != rec_len)
			return SS_SW_ERR_LENGTH;
		if (ss_fs_cyclic_push_record(&apdu->lchan->fs_path, apdu->cmd, rec_len) != 0)
			return SS_SW_ERR_NO_SPACE;
		apdu->lchan->current_record = 1;
		record_file_change(apdu);
		return 0;
	}

	sw = addressed_record(apdu, file, &rec, &pointer);
	if (sw)
		return sw;
	if (rec > file->fcp_file_descr->number_of_records) {
		apdu->le = 0;
		return SS_SW_ERR_RECORD_NOT_FOUND;
	}
	/* the data must be one record (TS 102 221 11.1.6): '6700' otherwise */
	if (apdu->lc != rec_len)
		return SS_SW_ERR_LENGTH;
	if (ss_fs_write_file_record(&apdu->lchan->fs_path, rec, apdu->cmd, rec_len) != 0)
		return SS_SW_ERR_NO_SPACE;
	apdu->lchan->current_record = pointer;
	record_file_change(apdu);
	return 0;
}

/* INCREASE (11.1.8): add the value to record 1 of a cyclic EF and store the
 * sum as the new record 1; the response is the sum and the value added */
int ss_uicc_file_ops_cmd_increase(struct ss_apdu *apdu)
{
	uint8_t sum[INCREASE_MAX_LEN];
	struct ss_buf *first;
	struct ss_file *file;
	unsigned int carry = 0;
	uint16_t rec_len;
	size_t i;
	int sw;

	/* P1 '00', or an SFI with b8 b7 b6 = 100 */
	if (apdu->hdr.p2 != 0x00 || (apdu->hdr.p1 != 0x00 && (apdu->hdr.p1 & 0xe0) != 0x80)) {
		apdu->le = 0;
		return SS_SW_ERR_P1P2;
	}
	sw = select_sfi_p1(apdu);
	if (!sw)
		sw = check_ef(apdu, true);
	if (sw)
		return sw;
	file = tip(apdu);
	if (file->fcp_file_descr->structure != SS_FCP_CYCLIC)
		return SS_SW_ERR_FILE_STRUCTURE;
	/* INCREASE has no bit in the AM byte: an AM_DO with its header */
	if (!ss_access_check_command(apdu, SS_ACCESS_INTENTION_OTHER))
		return SS_SW_ERR_SECURITY_STATUS;

	rec_len = file->fcp_file_descr->record_len;
	if (rec_len > INCREASE_MAX_LEN)
		return SS_SW_ERR_FILE_STRUCTURE;
	if (apdu->lc == 0 || apdu->lc > rec_len)
		return SS_SW_ERR_LENGTH;

	first = ss_fs_read_file_record(&apdu->lchan->fs_path, 1);
	if (!first || first->len != rec_len) {
		ss_buf_free(first);
		return SS_SW_ERR_NO_SPACE;
	}
	/* big-endian addition, the value aligned to the end of the record */
	for (i = rec_len; i-- > 0;) {
		size_t from_end = rec_len - 1 - i;
		unsigned int s = first->data[i] + carry;

		if (from_end < apdu->lc)
			s += apdu->cmd[apdu->lc - 1 - from_end];
		sum[i] = (uint8_t)s;
		carry = s >> 8;
	}
	ss_buf_free(first);
	if (carry) {
		SS_LOGP(SFILE, LERROR, "INCREASE beyond the maximum of %04x\n", (unsigned int)file->fid);
		return SS_SW_ERR_MAX_VALUE;
	}

	if (ss_fs_cyclic_push_record(&apdu->lchan->fs_path, sum, rec_len) != 0)
		return SS_SW_ERR_NO_SPACE;
	apdu->lchan->current_record = 1;
	record_file_change(apdu);
	memcpy(apdu->rsp, sum, rec_len);
	memcpy(apdu->rsp + rec_len, apdu->cmd, apdu->lc);
	apdu->rsp_len = rec_len + apdu->lc;
	return 0;
}

/* SEARCH RECORD (11.1.7). Simple search: the pattern anywhere in each
 * record, from record P1 (or the current one) forward or backward. Enhanced
 * search: the first data byte gives the mode (b4: the search starts after
 * the first occurrence of the second byte in the record, else at the offset
 * the second byte gives; b3 must be set; b2 b1: forward/backward from P1 or
 * the current record, or from the record after or before the current one,
 * P1 '00'). The response lists the matching records, at most Le of them. */
struct search {
	const uint8_t *pattern;
	size_t pattern_len;
	bool by_marker;
	uint8_t offset; /* fixed offset */
	uint8_t marker; /* search byte */
	uint8_t start;
	bool forward;
};

static int search_setup(struct ss_apdu *apdu, struct search *s, uint8_t n_records, bool *nothing)
{
	uint8_t mode, cur;

	*nothing = false;
	switch (apdu->hdr.p2 & 0x07) {
	case SEARCH_FORWARD:
	case SEARCH_BACKWARD:
		if (apdu->lc < 1)
			return SS_SW_ERR_P1P2;
		s->pattern = apdu->cmd;
		s->pattern_len = apdu->lc;
		s->by_marker = false;
		s->offset = 0;
		s->start = apdu->hdr.p1 ? apdu->hdr.p1 : apdu->lchan->current_record;
		if (s->start == 0)
			return SS_SW_ERR_RECORD_NOT_FOUND;
		s->forward = (apdu->hdr.p2 & 0x07) == SEARCH_FORWARD;
		return 0;
	case SEARCH_ENHANCED:
		if (apdu->lc < 3)
			return SS_SW_ERR_P1P2;
		mode = apdu->cmd[0];
		s->pattern = apdu->cmd + 2;
		s->pattern_len = apdu->lc - 2u;
		s->by_marker = (mode & 0x08) != 0;
		s->offset = apdu->cmd[1];
		s->marker = apdu->cmd[1];
		if (!(mode & 0x04))
			return SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
		cur = apdu->lchan->current_record;
		switch (mode & 0x03) {
		case 0:
		case 1:
			s->start = apdu->hdr.p1 ? apdu->hdr.p1 : cur;
			if (s->start == 0)
				return SS_SW_ERR_RECORD_NOT_FOUND;
			s->forward = (mode & 0x03) == 0;
			break;
		case 2:
			/* from the next record: P1 '00'; without a current record
			 * from the first one */
			if (apdu->hdr.p1)
				return SS_SW_ERR_P1P2_INCORRECT;
			if (cur == n_records)
				*nothing = true;
			s->start = (uint8_t)(cur + 1);
			s->forward = true;
			break;
		default:
			/* from the previous record, or the last one */
			if (apdu->hdr.p1)
				return SS_SW_ERR_P1P2_INCORRECT;
			if (cur == 1)
				*nothing = true;
			s->start = cur ? (uint8_t)(cur - 1) : n_records;
			s->forward = false;
			break;
		}
		return 0;
	default:
		return SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
	}
}

static bool record_matches(const struct search *s, const struct ss_buf *rec)
{
	size_t offset = s->offset, i;

	if (s->by_marker) {
		/* the search starts right after the first search byte; the
		 * byte in the last position does not count */
		const uint8_t *hit = rec->len >= 2 ? memchr(rec->data, s->marker, rec->len - 1) : NULL;

		if (!hit)
			return false;
		offset = (size_t)(hit - rec->data) + 1;
	}
	if (offset >= rec->len || s->pattern_len > rec->len - offset)
		return false;
	for (i = offset; i + s->pattern_len <= rec->len; i++)
		if (memcmp(s->pattern, rec->data + i, s->pattern_len) == 0)
			return true;
	return false;
}

int ss_uicc_file_ops_cmd_search_record(struct ss_apdu *apdu)
{
	struct search s = { 0 };
	struct ss_file *file;
	uint8_t n_records, rec;
	size_t found = 0;
	bool nothing;
	int sw;

	sw = select_sfi_p2(apdu);
	if (!sw)
		sw = check_ef_access(apdu, true, SS_ACCESS_INTENTION_EF_READ);
	if (sw) {
		apdu->le = 0;
		return sw;
	}
	file = tip(apdu);
	n_records = file->fcp_file_descr->number_of_records;
	sw = search_setup(apdu, &s, n_records, &nothing);
	if (sw || nothing)
		return sw;
	if (s.start > n_records) {
		apdu->le = 0;
		return SS_SW_ERR_RECORD_NOT_FOUND;
	}

	for (rec = s.start; rec >= 1 && rec <= n_records; rec = s.forward ? rec + 1 : rec - 1) {
		struct ss_buf *data = ss_fs_read_file_record(&apdu->lchan->fs_path, rec);

		if (!data)
			return SS_SW_ERR_NO_SPACE;
		if (record_matches(&s, data) && found < sizeof(apdu->rsp))
			apdu->rsp[found++] = rec;
		ss_buf_free(data);
		if (rec == 0xff)
			break;
	}
	if (found)
		apdu->lchan->current_record = apdu->rsp[0];
	/* at most Le record numbers */
	if (apdu->le && apdu->le < found)
		found = apdu->le;
	apdu->rsp_len = found;
	return 0;
}

/* ------------------------------------------------------------------ STATUS */

int ss_uicc_file_ops_cmd_status(struct ss_apdu *apdu)
{
	struct ss_file *file;
	struct ss_buf name;

	/* P1: no indication, application initialized, application ending */
	if (apdu->hdr.p1 > 0x02)
		return SS_SW_ERR_P1P2;

	switch (apdu->hdr.p2) {
	case 0x00: /* FCP of the current DF */
		file = ss_fs_utils_get_current_df_from_path(&apdu->lchan->fs_path);
		if (!file)
			return SS_SW_ERR_NO_EF;
		if (refresh_pin_status(file) < 0 || file->fci->len > sizeof(apdu->rsp))
			return SS_SW_ERR_MEMORY;
		/* Le '00' (256), absent or 65535 ask for all of it; any other Le
		 * must be exact, else '6CXX' with the length */
		if (apdu->le != 0 && apdu->le != 256 && apdu->le != 65535 && apdu->le != file->fci->len) {
			apdu->le = 0;
			return 0x6c00 | (file->fci->len & 0xff);
		}
		memcpy(apdu->rsp, file->fci->data, file->fci->len);
		apdu->rsp_len = file->fci->len;
		return 0;
	case 0x01: /* DF name of the current application */
		file = ss_get_file_from_path(&apdu->lchan->adf_path);
		if (!file || ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 0, &name) < 0)
			return SS_SW_ERR_NO_EF;
		if (name.len + 2 > sizeof(apdu->rsp))
			return SS_SW_ERR_MEMORY;
		apdu->rsp[0] = TS_102_221_IEI_FCP_DF_NAME;
		apdu->rsp[1] = (uint8_t)name.len;
		memcpy(apdu->rsp + 2, name.data, name.len);
		apdu->rsp_len = name.len + 2;
		return 0;
	case 0x0c: /* no data */
		return 0;
	default:
		return SS_SW_ERR_P1P2;
	}
}

/* ------------------------------------------------------------------ SELECT */

static bool has_active_adf(const struct ss_lchan *lchan)
{
	return has_df_name(ss_get_file_from_path(&lchan->adf_path));
}

/* Replace the path by the path of the channel's application ('7FFF') */
static int select_current_app(struct ss_apdu *apdu)
{
	if (!has_active_adf(apdu->lchan))
		return SS_SW_ERR_FILE_NOT_FOUND;
	ss_path_reset(&apdu->lchan->fs_path);
	if (ss_fs_utils_path_select(&apdu->lchan->fs_path, &apdu->lchan->adf_path) < 0)
		return SS_SW_ERR_FILE_NOT_FOUND;
	return 0;
}

/* Selection by FID (8.4.1): '7FFF', a child of the current DF, the current
 * DF, its parent, a DF that is a child of the parent, or an ADF on the way
 * up to the MF. Returns 0, a status word, or -1 if Lc is not 2. */
static int select_by_fid(struct ss_apdu *apdu)
{
	struct ss_list *path = &apdu->lchan->fs_path;
	struct ss_file *file;
	uint16_t fid;

	/* a file ID is 2 bytes: Lc inconsistent with P1-P2 (TS 102 221 10.2.1.5) */
	if (apdu->lc != 2)
		return SS_SW_ERR_LC_P1P2;
	fid = (uint16_t)ss_uint32_from_array(apdu->cmd, 2);
	if (fid == FID_CURRENT_APP)
		return select_current_app(apdu);

	/* a child of the current DF (an EF at the tip is dropped), or the MF */
	if (ss_fs_select(path, fid) == 0)
		return 0;
	/* the current DF itself */
	file = ss_get_file_from_path(path);
	if (!file)
		return SS_SW_ERR_FILE_NOT_FOUND;
	if (file->fid == fid)
		return 0;
	/* the parent DF */
	if (ss_fs_select_parent(path) < 0)
		return SS_SW_ERR_FILE_NOT_FOUND;
	if (ss_get_file_from_path(path)->fid == fid)
		return 0;
	/* a DF next to the current DF */
	if (ss_fs_select(path, fid) == 0) {
		if (is_df(ss_get_file_from_path(path)))
			return 0;
		ss_fs_select_parent(path);
	}
	/* an ADF further up */
	while (ss_fs_select_parent(path) == 0) {
		file = ss_get_file_from_path(path);
		if (file->fid == fid && has_df_name(file))
			return 0;
	}
	return SS_SW_ERR_FILE_NOT_FOUND;
}

/* Selection by DF name (8.4.1): an ADF registered in the current DF, the
 * current DF or a DF above it whose name starts with the given bytes, or an
 * ADF registered in the MF */
static int select_by_df_name(struct ss_apdu *apdu)
{
	struct ss_list *path = &apdu->lchan->fs_path;
	struct ss_buf name;
	int fid;

	fid = ss_df_name_resolve(path, apdu->cmd, apdu->lc);
	if (fid < 0) {
		while (ss_fs_select_parent(path) == 0) {
			struct ss_file *file = ss_get_file_from_path(path);

			if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &name) == 0 &&
			    name.len >= apdu->lc && memcmp(name.data, apdu->cmd, apdu->lc) == 0)
				return 0;
		}
		if (ss_fs_select(path, FID_MF) < 0)
			return SS_SW_ERR_FILE_NOT_FOUND;
		fid = ss_df_name_resolve(path, apdu->cmd, apdu->lc);
		if (fid < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
	}
	return ss_fs_select(path, (uint32_t)fid & 0xffff) < 0 ? SS_SW_ERR_FILE_NOT_FOUND : 0;
}

/* Parent DF of the current DF */
static int select_parent_df(struct ss_apdu *apdu)
{
	struct ss_list *path = &apdu->lchan->fs_path;
	struct ss_file *file = ss_get_file_from_path(path);

	if (!file)
		return SS_SW_ERR_FILE_NOT_FOUND;
	if (!is_df(file) && ss_fs_select_parent(path) < 0)
		return SS_SW_ERR_FILE_NOT_FOUND;
	return ss_fs_select_parent(path) < 0 ? SS_SW_ERR_FILE_NOT_FOUND : 0;
}

/* Selection by path from the MF or from the current DF (8.4.2), '7FFF'
 * standing for the channel's application */
static int select_path(struct ss_apdu *apdu, bool from_mf)
{
	struct ss_list *path = &apdu->lchan->fs_path;
	size_t i;

	if (apdu->lc % 2)
		return SS_SW_ERR_DATA;
	if (from_mf) {
		if (ss_fs_select(path, FID_MF) < 0)
			return SS_SW_ERR_FILE_NOT_FOUND;
	} else {
		struct ss_file *file = ss_get_file_from_path(path);

		if (!file)
			return SS_SW_ERR_FILE_NOT_FOUND;
		if (!is_df(file) && ss_fs_select_parent(path) < 0)
			return SS_SW_ERR_FILE_NOT_FOUND;
	}
	for (i = 0; i < apdu->lc; i += 2) {
		uint16_t fid = (uint16_t)ss_uint32_from_array(apdu->cmd + i, 2);
		int sw;

		if (fid == FID_CURRENT_APP)
			sw = select_current_app(apdu);
		else
			sw = ss_fs_select(path, fid) < 0 ? SS_SW_ERR_FILE_NOT_FOUND : 0;
		if (sw)
			return sw;
	}
	return 0;
}

/* After selecting an ADF, it becomes the channel's application */
static int remember_adf(struct ss_lchan *lchan)
{
	/* the EAP clients of the application start again (TS 102 310 5.3) */
	if (has_df_name(ss_get_file_from_path(&lchan->fs_path))) {
		ss_uicc_eap_free(lchan);
		ss_uicc_auth_odd_free(lchan);
	}
	if (!has_df_name(ss_get_file_from_path(&lchan->fs_path)) ||
	    ss_fs_utils_path_equals(&lchan->fs_path, &lchan->adf_path))
		return 0;
	ss_path_reset(&lchan->adf_path);
	if (ss_fs_utils_path_select(&lchan->adf_path, &lchan->fs_path) < 0) {
		SS_LOGP(SFILE, LERROR, "cannot remember the application path\n");
		return -EINVAL;
	}
	return 0;
}

int ss_uicc_file_ops_cmd_select(struct ss_apdu *apdu)
{
	struct ss_file *file;
	int sw;

	apdu->lchan->current_record = 0;

	switch (apdu->hdr.p1) {
	case 0x00: /* FID */
		sw = select_by_fid(apdu);
		break;
	case 0x01: /* child DF: which one is meant is not specified */
		sw = SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
		break;
	case 0x03: /* parent DF of the current DF */
		sw = select_parent_df(apdu);
		break;
	case 0x04: /* DF name: a card application (applet.c) first, then an ADF */
		sw = ss_applet_select(apdu);
		if (sw >= 0)
			return sw;
		sw = select_by_df_name(apdu);
		break;
	case 0x08: /* path from the MF */
		sw = select_path(apdu, true);
		break;
	case 0x09: /* path from the current DF */
		sw = select_path(apdu, false);
		break;
	default:
		return SS_SW_ERR_P1P2;
	}
	if (sw != 0) {
		SS_LOGP(SFILE, LDEBUG, "select failed\n");
		return sw;
	}

	/* back in the file system: an application selected on the channel
	 * is deselected */
	ss_applet_deselect(apdu->lchan);
	file = tip(apdu);
	if (!file || refresh_pin_status(file) < 0 || remember_adf(apdu->lchan) < 0)
		return SS_SW_ERR_MEMORY;
	ss_access_populate(apdu->lchan);

	if ((apdu->hdr.p2 & 0x0c) == 0x04) {
		/* the FCP template, as one TLV, without the card's own objects of
		 * file body sharing (storage.h) */
		struct ss_buf *a = ss_storage_fcp_set(file->fci, true, SS_STORAGE_TAG_LINK_STATE, NULL, 0);
		struct ss_buf *fcp = a ? ss_storage_fcp_set(a, true, SS_STORAGE_TAG_LINK_PATH, NULL, 0) : NULL;

		ss_buf_free(a);
		if (fcp && file->fcp_file_descr->type == SS_FCP_WORKING_EF &&
		    file->fcp_file_descr->structure == SS_FCP_BTLV) {
			a = fcp;
			fcp = ss_uicc_btlv_fcp(&apdu->lchan->fs_path, a);
			ss_buf_free(a);
		}
		if (!fcp || fcp->len > sizeof(apdu->rsp)) {
			ss_buf_free(fcp);
			return SS_SW_ERR_MEMORY;
		}
		memcpy(apdu->rsp, fcp->data, fcp->len);
		apdu->rsp_len = fcp->len;
		ss_buf_free(fcp);
	}
	SS_LOGP(SFILE, LDEBUG, "selected %s\n", ss_fs_utils_dump_path(&apdu->lchan->fs_path));

	/* a new current EF ends a BER-TLV transfer */
	ss_uicc_btlv_abort(apdu->lchan);

	/* deactivated and terminated files are selected with a warning */
	switch (ss_fs_utils_lcsi_state(file)) {
	case SS_LCSI_DEACTIVATED:
		return SS_SW_WARN_FILE_DEACTIVATED;
	case SS_LCSI_TERMINATED:
		return SS_SW_WARN_FILE_TERMINATED;
	default:
		return 0;
	}
}

/* ------------------------------------------- DEACTIVATE / ACTIVATE FILE */

/* 11.1.14, 11.1.15: select the target (P1 '00' FID or current EF, '08' path
 * from the MF, '09' path from the current DF), check the access condition
 * and store the new LCSI; other channels see the change */
static int set_activation(struct ss_apdu *apdu, bool activate)
{
	struct ss_file *file;
	struct ss_buf lcsi;
	int sw;

	if (apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	switch (apdu->hdr.p1) {
	case 0x00:
		if (apdu->lc == 0) {
			file = tip(apdu);
			sw = (!file || is_df(file)) ? SS_SW_ERR_NO_EF : 0;
		} else {
			sw = select_by_fid(apdu);
			if (sw < 0)
				sw = SS_SW_ERR_LENGTH;
		}
		break;
	case 0x08:
		sw = select_path(apdu, true);
		break;
	case 0x09:
		sw = select_path(apdu, false);
		break;
	default:
		return SS_SW_ERR_P1P2;
	}
	if (sw)
		return sw;
	file = tip(apdu);
	if (!file)
		return SS_SW_ERR_FILE_NOT_FOUND;
	apdu->lchan->current_record = 0;

	ss_access_populate(apdu->lchan);
	if (!ss_access_check_command(apdu, activate ? SS_ACCESS_INTENTION_EFDF_ACTIVATE_FILE :
						      SS_ACCESS_INTENTION_EFDF_DEACTIVATE_FILE))
		return SS_SW_ERR_SECURITY_STATUS;
	/* termination cannot be undone (TS 102 222 6.7, 6.8) */
	if (ss_fs_utils_lcsi_state(file) == SS_LCSI_TERMINATED)
		return SS_SW_ERR_NOT_ALLOWED;
	if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, 1, &lcsi) < 0) {
		SS_LOGP(SFILE, LERROR, "%04x has no life cycle status\n", (unsigned int)file->fid);
		return SS_SW_ERR_EXEC_UNCHANGED;
	}
	/* ACTIVATE FILE also ends the creation or initialization state */
	lcsi.data[0] = activate ? LCSI_ACTIVATED : LCSI_DEACTIVATED;
	if (ss_storage_update_def(&apdu->lchan->fs_path) < 0)
		return SS_SW_ERR_MEMORY;
	ss_uicc_lchan_sync_lcsi(apdu->ctx, &apdu->lchan->fs_path, lcsi.data[0]);
	SS_LOGP(SFILE, LINFO, "%s %s\n", ss_fs_utils_dump_path(&apdu->lchan->fs_path),
		activate ? "activated" : "deactivated");
	record_file_change(apdu);
	return 0;
}

int ss_uicc_file_ops_cmd_deactivate_file(struct ss_apdu *apdu)
{
	return set_activation(apdu, false);
}

int ss_uicc_file_ops_cmd_activate_file(struct ss_apdu *apdu)
{
	return set_activation(apdu, true);
}
