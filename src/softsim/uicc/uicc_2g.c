/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The GSM interface (class 'A0') of the card: the SIM of TS 51.011 and the
 * R-UIM of 3GPP2 C.S0023-D. The commands of TS 51.011 9.2 (SELECT by file
 * ID with the response of 9.2.1, STATUS, GET RESPONSE, the file and CHV
 * commands, SEEK, INVALIDATE, REHABILITATE, SLEEP, RUN GSM ALGORITHM and the
 * toolkit commands) with the status words of 9.4, and the cdma2000 commands
 * of C.S0023 2.6.2 on the CSIM's implementation (uicc_csim*.c).
 *
 * DF_GSM '7F20' is a DF of the MF with the EFs of TS 51.011 10.3 (made by
 * the personalization). RUN GSM ALGORITHM, which shares INS '88' with RUN
 * CAVE, runs in DF_GSM or a file of it after CHV1: A3/A8 by the GSM context
 * of the keys of 3F00/A01F or A001 (uicc_auth.c), GSM-MILENAGE (TS 55.205)
 * with MILENAGE.
 *
 * DF_CDMA '7F25' is the ADF of the CSIM: their files are mapped as C.S0065
 * annex A allows, so the R-UIM and the CSIM share every EF. The ADFs ('7FFX')
 * are not visible on this interface. After a SELECT of DF_CDMA the CSIM is
 * the active application of the basic channel, as for the CSIM's commands.
 *
 * The status words follow TS 51.011 9.4 and, for the cdma2000 commands,
 * C.S0023 2.6.4: an authentication that fails answers '9804' where the
 * CSIM answers '9862'. Status words of TS 31.101 that TS 51.011 has no
 * equivalent for ('6985', '6A80', '6A88', ...) stay, as C.S0023 2.6.4
 * allows.
 */

#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "access.h"
#include "apdu.h"
#include "applet.h"
#include "command.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_2g.h"
#include "uicc_auth.h"
#include "uicc_btlv_file.h"
#include "uicc_cat.h"
#include "uicc_csim.h"
#include "uicc_file_ops.h"
#include "uicc_ins.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"
#include "utils.h"

#define DF_CDMA 0x7F25
#define DF_GSM 0x7F20
#define MF_FID 0x3F00

/* Status words of TS 51.011 9.4 */
#define SW_RESPONSE 0x9F00
#define SW_NO_EF 0x9400
#define SW_OUT_OF_RANGE 0x9402
#define SW_NOT_FOUND 0x9404
#define SW_INCONSISTENT 0x9408
/* incorrect P3, '67' and the correct length (TS 51.011 9.4.6) */
#define SW_P3 0x6700
#define SW_ACCESS 0x9804
#define SW_CHV_CONTRADICTION 0x9808
#define SW_INVALIDATED 0x9810
#define SW_CHV_BLOCKED 0x9840

static const uint8_t aid_csim[7] = { 0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02 };

/* ------------------------------------------------------------------------
 * Files
 * ---------------------------------------------------------------------- */

static struct ss_file *tip(const struct ss_list *path)
{
	return ss_get_file_from_path(path);
}

static bool is_df(const struct ss_file *f)
{
	return f && f->fcp_file_descr && f->fcp_file_descr->type == SS_FCP_DF_OR_ADF;
}

static bool is_csim_adf(const struct ss_file *f)
{
	struct ss_buf aid;

	return f && (f->fid & 0xFFF0) == 0x7FF0 && f->fci &&
	       ss_fcp_get_tag_min_len(f->fci, TS_102_221_IEI_FCP_DF_NAME, sizeof(aid_csim), &aid) == 0 &&
	       memcmp(aid.data, aid_csim, sizeof(aid_csim)) == 0;
}

/* The FID of the CSIM's ADF under the MF, 0 if there is none */
static uint16_t csim_adf_fid(void)
{
	struct ss_list path;
	uint16_t fid, found = 0;

	for (fid = 0x7FF0; fid <= 0x7FFF && !found; fid++) {
		ss_fs_init(&path);
		if (ss_fs_select(&path, fid) == 0 && is_csim_adf(tip(&path)))
			found = fid;
		ss_path_reset(&path);
	}
	return found;
}

/* The FID of a file as this interface shows it */
static uint16_t shown_fid(const struct ss_file *f)
{
	return (f->fid & 0xFFF0) == 0x7FF0 && f->fid == csim_adf_fid() ? DF_CDMA : (uint16_t)f->fid;
}

/* Number of files in the path */
static size_t depth(const struct ss_list *path)
{
	const struct ss_file *f;
	size_t n = 0;

	SS_LIST_FOR_EACH(path, f, const struct ss_file, list)
		n++;
	return n;
}

/* The path of the current DF of a channel into out */
static int current_df(const struct ss_lchan *lchan, struct ss_list *out)
{
	if (ss_list_empty(&lchan->fs_path)) {
		ss_fs_init(out);
		return ss_list_empty(out) ? -1 : 0;
	}
	if (ss_fs_utils_path_clone(out, &lchan->fs_path) < 0)
		return -1;
	if (!is_df(tip(out)) && ss_fs_select_parent(out) < 0) {
		ss_path_reset(out);
		return -1;
	}
	return 0;
}

/* A child of the DF at the tip of df into out: its file, or NULL */
static struct ss_file *child(const struct ss_list *df, uint16_t fid, struct ss_list *out)
{
	if (ss_fs_utils_path_clone(out, df) < 0)
		return NULL;
	if (ss_fs_select(out, fid) < 0 || depth(out) != depth(df) + 1 || tip(out)->fid != fid) {
		ss_path_reset(out);
		return NULL;
	}
	return tip(out);
}

/* SELECT by file ID (TS 31.101 / TS 102 221 8.4.1): the MF, the current
 * DF, its children, its parent, the DFs next to it. Returns the new path in
 * out, or a status word. */
static int select_fid(const struct ss_lchan *lchan, uint16_t fid, struct ss_list *out)
{
	struct ss_list df, parent;
	uint16_t real = fid;
	int sw = SW_NOT_FOUND;

	if (fid == DF_CDMA) {
		real = csim_adf_fid();
		if (!real)
			return SW_NOT_FOUND;
	} else if ((fid & 0xFFF0) == 0x7FF0) {
		return SW_NOT_FOUND;
	}
	if (fid == MF_FID) {
		ss_fs_init(out);
		return ss_list_empty(out) ? SW_NOT_FOUND : 0;
	}
	if (current_df(lchan, &df) < 0)
		return SW_NOT_FOUND;
	if (tip(&df)->fid == real && ss_fs_utils_path_clone(out, &df) == 0) {
		sw = 0;
	} else if (child(&df, real, out)) {
		sw = 0;
	} else if (depth(&df) > 1 && ss_fs_utils_path_clone(&parent, &df) == 0) {
		if (ss_fs_select_parent(&parent) == 0) {
			if (tip(&parent)->fid == real && ss_fs_utils_path_clone(out, &parent) == 0) {
				sw = 0;
			} else {
				struct ss_file *f = child(&parent, real, out);

				/* a DF next to the current one */
				if (f && is_df(f))
					sw = 0;
				else if (f)
					ss_path_reset(out);
			}
		}
		ss_path_reset(&parent);
	}
	ss_path_reset(&df);
	return sw;
}

/* A file by its path from the MF, each FID a child of the one before */
static int select_path_from_mf(const uint8_t *p, size_t len, struct ss_list *out)
{
	struct ss_list cur;
	size_t i;

	ss_fs_init(&cur);
	if (ss_list_empty(&cur))
		return SW_NOT_FOUND;
	for (i = 0; i + 1 < len; i += 2) {
		uint16_t fid = (uint16_t)(p[i] << 8 | p[i + 1]);
		struct ss_list next;

		if ((fid & 0xFFF0) == 0x7FF0 || !child(&cur, fid, &next)) {
			ss_path_reset(&cur);
			return SW_NOT_FOUND;
		}
		ss_path_reset(&cur);
		if (ss_fs_utils_path_clone(&cur, &next) < 0) {
			ss_path_reset(&next);
			return SS_SW_ERR_MEMORY;
		}
		ss_path_reset(&next);
	}
	if (ss_fs_utils_path_clone(out, &cur) < 0) {
		ss_path_reset(&cur);
		return SS_SW_ERR_MEMORY;
	}
	ss_path_reset(&cur);
	return 0;
}

/* The CHV statuses (TS 51.011 9.2.1 detail 2) of CHV1 and CHV2 into r */
static void chv_status(uint8_t r[4], bool *chv1_disabled)
{
	static const uint8_t refs[2] = { SS_PIN_1, SS_PIN_2 };
	uint8_t tries, puk;
	bool on;
	int i;

	*chv1_disabled = false;
	for (i = 0; i < 2; i++) {
		r[2 * i] = r[2 * i + 1] = 0;
		if (ss_uicc_pin_status(refs[i], &on, &tries, &puk) < 0)
			continue;
		r[2 * i] = (uint8_t)(0x80 | tries);
		r[2 * i + 1] = (uint8_t)(0x80 | puk);
		if (i == 0)
			*chv1_disabled = !on;
	}
}

/* The response of an MF or DF (TS 51.011 9.2.1, C.S0023 2.6.3): 22 bytes */
static size_t df_response(const struct ss_list *path, uint8_t *r)
{
	const struct ss_file *f = tip(path);
	unsigned int dfs = 0, efs = 0;
	bool chv1_off;

	memset(r, 0, 22);
	ss_storage_count_children(path, false, &dfs, &efs);
	/* DF_CDMA is a DF of the MF here */
	if (f->fid == MF_FID && csim_adf_fid())
		dfs++;
	r[4] = (uint8_t)(shown_fid(f) >> 8);
	r[5] = (uint8_t)shown_fid(f);
	r[6] = f->fid == MF_FID ? 0x01 : 0x02;
	r[12] = 22 - 13;
	chv_status(r + 18, &chv1_off);
	/* clock stop allowed, 1.8 V technology; b8 CHV1 disabled */
	r[13] = (uint8_t)(0x31 | (chv1_off ? 0x80 : 0x00));
	r[14] = (uint8_t)(dfs > 0xFF ? 0xFF : dfs);
	r[15] = (uint8_t)(efs > 0xFF ? 0xFF : efs);
	/* CHV1, UNBLOCK CHV1, CHV2, UNBLOCK CHV2 */
	r[16] = 4;
	return 22;
}

/* The response of an EF (TS 51.011 9.2.1): 15 bytes */
static size_t ef_response(struct ss_lchan *lchan, uint8_t *r)
{
	const struct ss_file *f = tip(&lchan->fs_path);
	const struct ss_fcp_file_descr *d = f->fcp_file_descr;
	size_t size = ss_storage_get_file_len(&lchan->fs_path);
	uint8_t structure = 0x00, rec_len = 0, upd, inc;

	if (d && d->structure == SS_FCP_LINEAR_FIXED)
		structure = 0x01;
	else if (d && d->structure == SS_FCP_CYCLIC)
		structure = 0x03;
	if (structure && d) {
		rec_len = (uint8_t)d->record_len;
		size = (size_t)d->record_len * d->number_of_records;
	}
	memset(r, 0, 15);
	r[2] = (uint8_t)(size > 0xFFFF ? 0xFF : size >> 8);
	r[3] = (uint8_t)(size > 0xFFFF ? 0xFF : size);
	r[4] = (uint8_t)(f->fid >> 8);
	r[5] = (uint8_t)f->fid;
	r[6] = 0x04;
	upd = ss_access_gsm_condition(lchan, SS_ACCESS_INTENTION_EF_UPDATE_ERASE, 0);
	inc = ss_access_gsm_condition(lchan, SS_ACCESS_INTENTION_OTHER, TS_102_221_INS_INCREASE);
	/* b7: INCREASE allowed on a cyclic EF */
	if (structure == 0x03 && inc != 0xF)
		r[7] = 0x40;
	/* READ and SEEK | UPDATE; INCREASE | RFU; REHABILITATE | INVALIDATE */
	r[8] = (uint8_t)(ss_access_gsm_condition(lchan, SS_ACCESS_INTENTION_EF_READ, 0) << 4 | upd);
	r[9] = (uint8_t)(inc << 4);
	r[10] = (uint8_t)(ss_access_gsm_condition(lchan, SS_ACCESS_INTENTION_EFDF_ACTIVATE_FILE, 0) << 4 |
			  ss_access_gsm_condition(lchan, SS_ACCESS_INTENTION_EFDF_DEACTIVATE_FILE, 0));
	/* b1 not invalidated */
	r[11] = ss_fs_utils_lcsi_state(f) == SS_LCSI_DEACTIVATED ? 0x00 : 0x01;
	r[12] = 2;
	r[13] = structure;
	r[14] = rec_len;
	return 15;
}

/* ------------------------------------------------------------------------
 * Status words
 * ---------------------------------------------------------------------- */

/* A status word of the file and CHV commands of TS 31.101 as TS 51.011 9.4
 * has it */
static int file_sw(int sw)
{
	switch (sw) {
	case SS_SW_ERR_FILE_NOT_FOUND:
		return SW_NOT_FOUND;
	case SS_SW_ERR_RECORD_NOT_FOUND:
	case SS_SW_ERR_P1P2_INCORRECT:
		return SW_OUT_OF_RANGE;
	case SS_SW_ERR_NO_EF:
		return SW_NO_EF;
	case SS_SW_ERR_FILE_STRUCTURE:
		return SW_INCONSISTENT;
	case SS_SW_ERR_SECURITY_STATUS:
		return SW_ACCESS;
	case SS_SW_ERR_DATA_INVALIDATED:
		return SW_INVALIDATED;
	case SS_SW_ERR_LC_P1P2:
		return SS_SW_ERR_P1P2;
	default:
		return sw;
	}
}

static int chv_sw(int sw)
{
	if ((sw & 0xFFF0) == SS_SW_WARN_VERIFY_FAILED)
		return (sw & 0x0F) ? SW_ACCESS : SW_CHV_BLOCKED;
	switch (sw) {
	case SS_SW_ERR_AUTH_BLOCKED:
		return SW_CHV_BLOCKED;
	case SS_SW_ERR_CONDITIONS:
		return SW_CHV_CONTRADICTION;
	default:
		return file_sw(sw);
	}
}

/* ------------------------------------------------------------------------
 * The commands of TS 51.011 9.2
 * ---------------------------------------------------------------------- */

static int cmd_select(struct ss_apdu *apdu)
{
	struct ss_lchan *lchan = apdu->lchan;
	struct ss_list path, adf;
	uint16_t fid;
	int sw;

	/* by path from the MF ('3F00' left out) in a command string of remote
	 * file management of the SIM (TS 31.048 5.4.2.1) */
	if (apdu->hdr.p1 == 0x08 && apdu->hdr.p2 == 0x00 && apdu->ctx->remote_parent) {
		if (apdu->lc < 2 || apdu->lc % 2)
			return SS_SW_ERR_LENGTH;
		sw = select_path_from_mf(apdu->cmd, apdu->lc, &path);
		if (sw)
			return sw;
	} else {
		if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
			return SS_SW_ERR_P1P2;
		if (apdu->lc != 2)
			return SS_SW_ERR_LENGTH;
		fid = (uint16_t)(apdu->cmd[0] << 8 | apdu->cmd[1]);
		sw = select_fid(lchan, fid, &path);
		if (sw)
			return sw;
	}
	ss_applet_deselect(lchan);
	ss_path_reset(&lchan->fs_path);
	ss_list_init(&lchan->fs_path);
	if (ss_fs_utils_path_select(&lchan->fs_path, &path) < 0) {
		ss_path_reset(&path);
		return SS_SW_ERR_MEMORY;
	}
	ss_path_reset(&path);
	/* the record pointer of a cyclic EF on its last updated record, record 1
	 * (TS 51.011 9.2.1) */
	lchan->current_record = 0;
	if (!is_df(tip(&lchan->fs_path)) && tip(&lchan->fs_path)->fcp_file_descr &&
	    tip(&lchan->fs_path)->fcp_file_descr->structure == SS_FCP_CYCLIC)
		lchan->current_record = 1;
	ss_access_populate(lchan);
	ss_uicc_btlv_abort(lchan);
	/* DF_CDMA, or a file in it: the CSIM is the application */
	ss_list_init(&adf);
	ss_fs_init(&adf);
	if (!ss_list_empty(&adf) && ss_fs_select(&adf, csim_adf_fid()) == 0 && is_csim_adf(tip(&adf)) &&
	    ss_fs_utils_path_starts_with(&lchan->fs_path, &adf) && !ss_fs_utils_path_equals(&lchan->adf_path, &adf)) {
		ss_path_reset(&lchan->adf_path);
		ss_list_init(&lchan->adf_path);
		if (ss_fs_utils_path_select(&lchan->adf_path, &adf) < 0)
			SS_LOGP(SFILE, LERROR, "DF_CDMA not remembered\n");
	}
	ss_path_reset(&adf);
	apdu->rsp_len = is_df(tip(&lchan->fs_path)) ? df_response(&lchan->fs_path, apdu->rsp) :
						      ef_response(lchan, apdu->rsp);
	SS_LOGP(SFILE, LDEBUG, "selected %s\n", ss_fs_utils_dump_path(&lchan->fs_path));
	return 0;
}

/* STATUS: the response of the current DF */
static int cmd_status(struct ss_apdu *apdu)
{
	struct ss_list df;
	size_t n;

	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (current_df(apdu->lchan, &df) < 0)
		return SW_NO_EF;
	n = df_response(&df, apdu->rsp);
	ss_path_reset(&df);
	if (apdu->le > n)
		return SS_SW_ERR_LENGTH | (int)n;
	apdu->rsp_len = apdu->le ? apdu->le : n;
	return 0;
}

/* GET RESPONSE of the response kept after '9FXX' (a command with data
 * that answered with data); as the first command after the reset that of
 * the MF, which the reset selects (TS 51.011 9.2.18, TS 51.017 6.6.2.18) */
static int cmd_get_response(struct ss_apdu *apdu)
{
	const struct ss_apdu *last = apdu->lchan->last_apdu;
	size_t want = apdu->le ? apdu->le : 256;

	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	/* P3 '00' in a remote command string: all the data (TS 102 226
	 * 5.1.1) */
	if (!apdu->le && apdu->ctx->remote_parent && last)
		want = last->rsp_len;
	if (!last && apdu->ctx->after_reset) {
		struct ss_list mf;
		uint8_t r[22];
		size_t n;

		ss_list_init(&mf);
		ss_fs_init(&mf);
		if (ss_list_empty(&mf))
			return SS_SW_ERR_UNKNOWN;
		n = df_response(&mf, r);
		ss_path_reset(&mf);
		if (want > n)
			return SS_SW_ERR_LENGTH | (int)n;
		memcpy(apdu->rsp, r, want);
		apdu->rsp_len = want;
		return 0;
	}
	if (!last || !last->rsp_len || !last->lc)
		return SS_SW_ERR_UNKNOWN;
	if (want > last->rsp_len) {
		apdu->lchan->last_apdu_keep = true;
		return SS_SW_ERR_LENGTH | (int)last->rsp_len;
	}
	memcpy(apdu->rsp, last->rsp, want);
	apdu->rsp_len = want;
	return 0;
}

/* A command of TS 31.101 run for the file commands: SFI and the record
 * modes of TS 51.011 only */
static int file_cmd(struct ss_apdu *apdu, int (*handler)(struct ss_apdu *))
{
	const uint8_t ins = apdu->hdr.ins;
	int sw;

	if ((ins == TS_102_221_INS_READ_BINARY || ins == TS_102_221_INS_UPDATE_BINARY) && (apdu->hdr.p1 & 0x80))
		return SS_SW_ERR_P1P2;
	if ((ins == TS_102_221_INS_READ_RECORD || ins == TS_102_221_INS_UPDATE_RECORD) &&
	    (apdu->hdr.p2 < 0x02 || apdu->hdr.p2 > 0x04))
		return SS_SW_ERR_P1P2;
	if (ss_list_empty(&apdu->lchan->fs_path) || is_df(tip(&apdu->lchan->fs_path)))
		return SW_NO_EF;
	/* a cyclic EF is updated in PREVIOUS mode only (TS 51.011 9.2.6) */
	if (ins == TS_102_221_INS_UPDATE_RECORD && tip(&apdu->lchan->fs_path)->fcp_file_descr &&
	    tip(&apdu->lchan->fs_path)->fcp_file_descr->structure == SS_FCP_CYCLIC && apdu->hdr.p2 != 0x03)
		return SS_SW_ERR_P1P2;
	apdu->hdr.cla = 0x00;
	sw = handler(apdu);
	if (!sw && apdu->sw)
		sw = apdu->sw;
	apdu->sw = 0;
	if (ins == TS_102_221_INS_READ_BINARY || ins == TS_102_221_INS_UPDATE_BINARY) {
		size_t size = ss_storage_get_file_len(&apdu->lchan->fs_path);
		size_t off = (size_t)(apdu->hdr.p1 << 8 | apdu->hdr.p2);

		/* past the end: P3 wrong ('67XX' with the bytes there are, where
		 * TS 31.101 has '6CXX'; TS 51.011 9.4.6, TS 51.017 6.6.2.3); an
		 * offset past the end: P1 P2 wrong */
		if ((sw & 0xFF00) == 0x6C00 || (sw == SS_SW_ERR_LENGTH && off < size)) {
			apdu->rsp_len = 0;
			return SS_SW_ERR_LENGTH | (int)(size - off > 0xFF ? 0xFF : size - off);
		}
		if (sw == SS_SW_ERR_P1P2)
			return SS_SW_ERR_P1P2;
	}
	/* a record past the end: out of range (TS 51.011 9.4.4) */
	if (sw == SS_SW_ERR_P1P2)
		return SW_OUT_OF_RANGE;
	return file_sw(sw);
}

static int cmd_read_binary(struct ss_apdu *apdu)
{
	return file_cmd(apdu, ss_uicc_file_ops_cmd_read_binary);
}

static int cmd_update_binary(struct ss_apdu *apdu)
{
	return file_cmd(apdu, ss_uicc_file_ops_cmd_update_binary);
}

static int cmd_read_record(struct ss_apdu *apdu)
{
	return file_cmd(apdu, ss_uicc_file_ops_cmd_read_record);
}

static int cmd_update_record(struct ss_apdu *apdu)
{
	return file_cmd(apdu, ss_uicc_file_ops_cmd_update_record);
}

static int cmd_increase(struct ss_apdu *apdu)
{
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != 3)
		return SS_SW_ERR_LENGTH;
	return file_cmd(apdu, ss_uicc_file_ops_cmd_increase);
}

/* INVALIDATE and REHABILITATE: DEACTIVATE and ACTIVATE FILE of the current
 * EF */
static int cmd_invalidate(struct ss_apdu *apdu)
{
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	return file_cmd(apdu, ss_uicc_file_ops_cmd_deactivate_file);
}

static int cmd_rehabilitate(struct ss_apdu *apdu)
{
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	return file_cmd(apdu, ss_uicc_file_ops_cmd_activate_file);
}

/* SEEK (TS 51.011 9.2.7): a record of the current linear fixed EF that
 * starts with the pattern; type 2 answers its number */
static int cmd_seek(struct ss_apdu *apdu)
{
	struct ss_lchan *lchan = apdu->lchan;
	const struct ss_file *f = tip(&lchan->fs_path);
	const uint8_t mode = apdu->hdr.p2 & 0x0F, type = apdu->hdr.p2 >> 4;
	int n, rec, step, cur = lchan->current_record;

	if (apdu->hdr.p1 != 0x00 || mode > 3 || type > 1)
		return SS_SW_ERR_P1P2;
	if (!f || is_df(f))
		return SW_NO_EF;
	if (!f->fcp_file_descr || f->fcp_file_descr->structure != SS_FCP_LINEAR_FIXED)
		return SW_INCONSISTENT;
	if (apdu->lc < 1 || apdu->lc > 16 || apdu->lc > f->fcp_file_descr->record_len)
		return SS_SW_ERR_LENGTH;
	if (ss_fs_utils_lcsi_state(f) == SS_LCSI_DEACTIVATED)
		return SW_INVALIDATED;
	if (!ss_access_check_command(apdu, SS_ACCESS_INTENTION_EF_READ))
		return SW_ACCESS;
	n = f->fcp_file_descr->number_of_records;
	/* from the beginning, the end, after or before the record pointer
	 * (undefined: from the first or the last) */
	switch (mode) {
	case 0:
		rec = 1, step = 1;
		break;
	case 1:
		rec = n, step = -1;
		break;
	case 2:
		rec = cur ? cur + 1 : 1, step = 1;
		break;
	default:
		rec = cur ? cur - 1 : n, step = -1;
	}
	for (; rec >= 1 && rec <= n; rec += step) {
		struct ss_buf *r = ss_fs_read_file_record(&lchan->fs_path, (size_t)rec);
		bool match = r && r->len >= apdu->lc && !memcmp(r->data, apdu->cmd, apdu->lc);

		ss_buf_free(r);
		if (match) {
			lchan->current_record = (uint8_t)rec;
			if (type == 1) {
				apdu->rsp[0] = (uint8_t)rec;
				apdu->rsp_len = 1;
			}
			return 0;
		}
	}
	return SW_NOT_FOUND;
}

/* The CHV commands: CHV1 is PIN1 ('01'), CHV2 the second PIN ('81') */
static int chv_cmd(struct ss_apdu *apdu, int (*handler)(struct ss_apdu *), size_t len, bool unblock)
{
	int sw;

	if (apdu->hdr.p1 != 0x00)
		return SS_SW_ERR_P1P2;
	if (unblock ? apdu->hdr.p2 != 0x00 && apdu->hdr.p2 != 0x02 : apdu->hdr.p2 != 0x01 && apdu->hdr.p2 != 0x02)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != len)
		return SS_SW_ERR_LENGTH;
	apdu->hdr.p2 = apdu->hdr.p2 == 0x02 ? SS_PIN_2 : SS_PIN_1;
	apdu->hdr.cla = 0x00;
	sw = handler(apdu);
	if (!sw && apdu->sw)
		sw = apdu->sw;
	apdu->sw = 0;
	return chv_sw(sw);
}

static int cmd_verify_chv(struct ss_apdu *apdu)
{
	return chv_cmd(apdu, ss_uicc_pin_cmd_verify_pin, 8, false);
}

static int cmd_change_chv(struct ss_apdu *apdu)
{
	return chv_cmd(apdu, ss_uicc_pin_cmd_change_pin, 16, false);
}

static int cmd_unblock_chv(struct ss_apdu *apdu)
{
	return chv_cmd(apdu, ss_uicc_pin_cmd_unblock_pin, 16, true);
}

/* DISABLE and ENABLE CHV, for CHV1 only; '9808' when it already is */
static int set_chv1(struct ss_apdu *apdu, bool enable)
{
	uint8_t tries, puk;
	bool on;
	int sw;

	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x01)
		return SS_SW_ERR_P1P2;
	if (ss_uicc_pin_status(SS_PIN_1, &on, &tries, &puk) < 0)
		return SS_SW_ERR_P1P2;
	if (!tries)
		return SW_CHV_BLOCKED;
	if (on == enable)
		return SW_CHV_CONTRADICTION;
	sw = chv_cmd(apdu, enable ? ss_uicc_pin_cmd_enable_pin : ss_uicc_pin_cmd_disable_pin, 8, false);
	/* the CHV1 given is presented: access with CHV1 after ENABLE CHV (TS
	 * 51.011 9.2.10, TS 51.017 6.6.2.11) */
	if (sw == 0 && enable)
		ss_uicc_lchan_pin_set(apdu->lchan, SS_PIN_1);
	return sw;
}

static int cmd_disable_chv(struct ss_apdu *apdu)
{
	return set_chv1(apdu, false);
}

static int cmd_enable_chv(struct ss_apdu *apdu)
{
	return set_chv1(apdu, true);
}

static int cmd_sleep(struct ss_apdu *apdu)
{
	(void)apdu;
	return 0;
}

/* The toolkit commands of TS 31.111 / TS 51.014 */
static int cat_cmd(struct ss_apdu *apdu, int (*handler)(struct ss_apdu *))
{
	int sw;

	apdu->hdr.cla = 0x80;
	sw = handler(apdu);
	if (!sw && apdu->sw)
		sw = apdu->sw;
	apdu->sw = 0;
	return sw;
}

static int cmd_terminal_profile(struct ss_apdu *apdu)
{
	return cat_cmd(apdu, ss_uicc_cat_cmd_term_profile);
}

static int cmd_envelope(struct ss_apdu *apdu)
{
	return cat_cmd(apdu, ss_uicc_cat_cmd_envelope);
}

static int cmd_fetch(struct ss_apdu *apdu)
{
	return cat_cmd(apdu, ss_uicc_cat_cmd_fetch);
}

static int cmd_terminal_response(struct ss_apdu *apdu)
{
	return cat_cmd(apdu, ss_uicc_cat_cmd_term_resp);
}

/* Whether DF_GSM or a file in it is current: the MF, then DF_GSM */
static bool in_gsm(const struct ss_lchan *lchan)
{
	const struct ss_file *f;
	size_t n = 0;

	SS_LIST_FOR_EACH(&lchan->fs_path, f, const struct ss_file, list) {
		if (n++ == 1)
			return f->fid == DF_GSM && is_df(f);
	}
	return false;
}

/* RUN GSM ALGORITHM (TS 51.011 9.2.16): RAND in, SRES and Kc out; CHV1 */
static int cmd_run_gsm(struct ss_apdu *apdu)
{
	uint8_t out[12];

	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != 16)
		return SW_P3 | 16;
	if (!ss_uicc_pin_verified(SS_PIN_1, apdu->lchan))
		return SW_ACCESS;
	if (ss_uicc_auth_gsm(SS_AUTH_APP_SIM, apdu->cmd, out, out + 4) < 0) {
		ss_memzero(out, sizeof(out));
		return SS_SW_ERR_UNKNOWN;
	}
	memcpy(apdu->rsp, out, sizeof(out));
	apdu->rsp_len = sizeof(out);
	ss_memzero(out, sizeof(out));
	return 0;
}

/* ------------------------------------------------------------------------
 * The cdma2000 commands (C.S0023 2.6.2): the CSIM's, from DF_CDMA after
 * CHV1
 * ---------------------------------------------------------------------- */

struct cdma_map {
	uint8_t ins;
	/* the CSIM's: class, INS, P2 ('FF' that of the command) */
	uint8_t cla, csim_ins, p2;
};

/* clang-format off */
static const struct cdma_map cdma[] = {
	{ 0x84, 0x80, 0x82, 0x00 }, /* UPDATE SSD: MANAGE SSD '00' */
	{ 0x82, 0x80, 0x82, 0x01 }, /* CONFIRM SSD: MANAGE SSD '01' */
	{ 0x8A, 0x80, 0x8A, 0xFF }, /* BASE STATION CHALLENGE */
	{ 0x88, 0x00, 0x88, 0xFF }, /* AUTHENTICATE: P1 to P2 '8X' */
	{ 0x8E, 0x80, 0x8E, 0xFF }, /* GENERATE KEY/VPM */
	{ 0x50, 0x80, 0x50, 0x00 }, /* MS KEY REQUEST */
	{ 0x52, 0x80, 0x50, 0x01 }, /* KEY GENERATION REQUEST */
	{ 0x4E, 0x80, 0x50, 0x02 }, /* SERVICE KEY GENERATION REQUEST */
	{ 0xCC, 0x80, 0xCC, 0xFF }, /* COMMIT */
	{ 0xCE, 0x80, 0xCE, 0xFF }, /* VALIDATE */
	{ 0x54, 0x80, 0x54, 0x00 }, /* CONFIGURATION REQUEST */
	{ 0x56, 0x80, 0x56, 0x00 }, /* DOWNLOAD REQUEST */
	{ 0xEA, 0x80, 0x54, 0x01 }, /* SSPR CONFIGURATION REQUEST */
	{ 0xEC, 0x80, 0x56, 0x01 }, /* SSPR DOWNLOAD REQUEST */
	{ 0xF4, 0x80, 0x54, 0x02 }, /* PUZL CONFIGURATION REQUEST */
	{ 0xF6, 0x80, 0x56, 0x02 }, /* PUZL DOWNLOAD REQUEST */
	{ 0xFC, 0x80, 0x54, 0x03 }, /* 3GPD CONFIGURATION REQUEST */
	{ 0x48, 0x80, 0x56, 0x03 }, /* 3GPD DOWNLOAD REQUEST */
	{ 0x42, 0x80, 0x54, 0x04 }, /* MMS CONFIGURATION REQUEST */
	{ 0x46, 0x80, 0x56, 0x04 }, /* MMS DOWNLOAD REQUEST */
	{ 0xC8, 0x80, 0x54, 0x05 }, /* SYSTEM TAG CONFIGURATION REQUEST */
	{ 0xCA, 0x80, 0x56, 0x05 }, /* SYSTEM TAG DOWNLOAD REQUEST */
	{ 0xEE, 0x80, 0xEE, 0xFF }, /* OTAPA REQUEST */
	{ 0x4A, 0x80, 0x4A, 0xFF }, /* SECURE MODE */
	{ 0x4C, 0x80, 0x4C, 0xFF }, /* FRESH */
	{ 0xDE, 0x80, 0xDE, 0xFF }, /* STORE ESN_MEID_ME */
	{ 0x58, 0x80, 0x58, 0xFF }, /* BCMCS */
	{ 0x5A, 0x80, 0x5A, 0xFF }, /* APPLICATION AUTHENTICATION */
	{ 0x5E, 0x80, 0x5E, 0xFF }, /* UMAC GENERATION */
	{ 0x5C, 0x80, 0x5C, 0xFF }, /* CONFIRM_KEYS */
};
/* clang-format on */

static const struct cdma_map *cdma_of(uint8_t ins)
{
	size_t i;

	for (i = 0; i < SS_ARRAY_SIZE(cdma); i++)
		if (cdma[i].ins == ins)
			return &cdma[i];
	return NULL;
}

/* The CSIM's form of a cdma2000 command in apdu->hdr; false if P1/P2 do
 * not have that of C.S0023 */
static bool to_csim(struct ss_apdu *apdu, const struct cdma_map *m)
{
	if (m->ins == 0x88) {
		/* AUTHENTICATE: P1 Run CAVE '00', 3G AKA '01', EAP AKA '02' */
		if (apdu->hdr.p1 > 0x02 || apdu->hdr.p2 != 0x00)
			return false;
		apdu->hdr.p2 = (uint8_t)(0x80 | apdu->hdr.p1);
		apdu->hdr.p1 = 0x00;
	} else if (m->p2 != 0xFF) {
		if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
			return false;
		apdu->hdr.p2 = m->p2;
	}
	apdu->hdr.cla = m->cla;
	apdu->hdr.ins = m->csim_ins;
	return true;
}

/* MMD CONFIGURATION and DOWNLOAD REQUEST (C.S0023 4.5.17, 4.5.18): the card
 * keeps no MMD parameters, every block is "BLOCK_ID value not supported" */
static bool in_cdma(const struct ss_lchan *lchan);

static int cmd_mmd(struct ss_apdu *apdu)
{
	if (!in_cdma(apdu->lchan))
		return SW_ACCESS;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->hdr.ins == 0xC4) {
		if (apdu->lc != 1)
			return SS_SW_ERR_LENGTH;
		/* Block ID, Block Length, Result Code */
		apdu->rsp[0] = apdu->cmd[0];
		apdu->rsp[1] = 0;
		apdu->rsp[2] = 0x07;
		apdu->rsp_len = 3;
		return 0;
	}
	if (apdu->lc < 2 || apdu->lc != 2u + apdu->cmd[1])
		return SS_SW_ERR_LENGTH;
	/* Block ID, Result Code */
	apdu->rsp[0] = apdu->cmd[0];
	apdu->rsp[1] = 0x07;
	apdu->rsp_len = 2;
	return 0;
}

/* Whether DF_CDMA or a file in it is current */
static bool in_cdma_df(const struct ss_lchan *lchan)
{
	return ss_csim_active(lchan) && ss_fs_utils_path_starts_with(&lchan->fs_path, &lchan->adf_path);
}

/* Whether DF_CDMA or a file in it is current and CHV1 was verified */
static bool in_cdma(const struct ss_lchan *lchan)
{
	return in_cdma_df(lchan) && ss_uicc_pin_verified(SS_PIN_1, lchan);
}

/* ------------------------------------------------------------------------
 * Dispatch
 * ---------------------------------------------------------------------- */

#define C2G(n, i, h, k)                                                                                        \
	{                                                                                                      \
		.name = n, .cla = 0xA0, .cla_mask = 0xFF, .ins = i, .handler = h, .case_ = SS_COMMAND_CASE_##k \
	}

/* clang-format off */
static const struct ss_command commands[] = {
	C2G("SELECT (GSM)", 0xA4, cmd_select, 3),
	C2G("STATUS (GSM)", 0xF2, cmd_status, 2),
	C2G("READ BINARY (GSM)", 0xB0, cmd_read_binary, 2),
	C2G("UPDATE BINARY (GSM)", 0xD6, cmd_update_binary, 3),
	C2G("READ RECORD (GSM)", 0xB2, cmd_read_record, 2),
	C2G("UPDATE RECORD (GSM)", 0xDC, cmd_update_record, 3),
	C2G("SEEK", 0xA2, cmd_seek, 4),
	C2G("INCREASE (GSM)", 0x32, cmd_increase, 4),
	C2G("VERIFY CHV", 0x20, cmd_verify_chv, 3),
	C2G("CHANGE CHV", 0x24, cmd_change_chv, 3),
	C2G("DISABLE CHV", 0x26, cmd_disable_chv, 3),
	C2G("ENABLE CHV", 0x28, cmd_enable_chv, 3),
	C2G("UNBLOCK CHV", 0x2C, cmd_unblock_chv, 3),
	C2G("INVALIDATE", 0x04, cmd_invalidate, 1),
	C2G("REHABILITATE", 0x44, cmd_rehabilitate, 1),
	C2G("SLEEP", 0xFA, cmd_sleep, 1),
	C2G("GET RESPONSE (GSM)", 0xC0, cmd_get_response, 2),
	C2G("TERMINAL PROFILE (GSM)", 0x10, cmd_terminal_profile, 3),
	C2G("ENVELOPE (GSM)", 0xC2, cmd_envelope, 3),
	C2G("FETCH (GSM)", 0x12, cmd_fetch, 2),
	C2G("TERMINAL RESPONSE (GSM)", 0x14, cmd_terminal_response, 3),
	C2G("MMD CONFIGURATION REQUEST", 0xC4, cmd_mmd, 4),
	C2G("MMD DOWNLOAD REQUEST", 0xC6, cmd_mmd, 4),
};
static const struct ss_command run_gsm = C2G("RUN GSM ALGORITHM", 0x88, cmd_run_gsm, 4);
/* clang-format on */

/* The command of a 'A0' APDU: one of TS 51.011 (INS '88' in DF_GSM: RUN
 * GSM ALGORITHM), or the CSIM's command for a cdma2000 one, whose header is
 * then the CSIM's. NULL with apdu->sw set ('6D00'; '9408' for INS '88'
 * outside DF_GSM and DF_CDMA; '9804' for another cdma2000 command outside
 * DF_CDMA or without CHV1; '6B00'). */
const struct ss_command *ss_uicc_2g_match(struct ss_apdu *apdu)
{
	const struct cdma_map *m;
	size_t i;

	for (i = 0; i < SS_ARRAY_SIZE(commands); i++)
		if (commands[i].ins == apdu->hdr.ins) {
			SS_LOGP(SCMD, LINFO, "%s\n", commands[i].name);
			return &commands[i];
		}
	if (apdu->hdr.ins == run_gsm.ins && in_gsm(apdu->lchan)) {
		SS_LOGP(SCMD, LINFO, "%s\n", run_gsm.name);
		return &run_gsm;
	}
	/* RUN GSM ALGORITHM, RUN CAVE outside DF_GSM and DF_CDMA: the
	 * current DF does not go with the command (TS 51.011 9.4.4) */
	if (apdu->hdr.ins == run_gsm.ins && !in_cdma_df(apdu->lchan)) {
		apdu->sw = SW_INCONSISTENT;
		return NULL;
	}
	m = cdma_of(apdu->hdr.ins);
	if (!m) {
		apdu->sw = SS_SW_ERR_INS;
		return NULL;
	}
	if (!in_cdma(apdu->lchan)) {
		apdu->sw = SW_ACCESS;
		return NULL;
	}
	if (!to_csim(apdu, m)) {
		apdu->sw = SS_SW_ERR_P1P2;
		return NULL;
	}
	return ss_csim_command_match(apdu);
}

/* The status word of a command on this interface: '9FXX' for response data
 * to fetch, the authentication errors of C.S0023 2.6.4 */
uint16_t ss_uicc_2g_sw(const struct ss_apdu *apdu, uint16_t sw)
{
	/* an authentication that fails, a security status not satisfied */
	if (sw == SS_SW_ERR_AUTH_FAILED || sw == SS_SW_ERR_SECURITY_STATUS)
		return SW_ACCESS;
	if ((sw & 0xFF00) == 0x6100)
		return (uint16_t)(SW_RESPONSE | (sw & 0xFF));
	/* SIM data download error with the response to fetch (TS 51.011
	 * 9.4.1): an ENVELOPE answered with a warning and data */
	if ((sw == SS_SW_WARN_UNCHANGED || (sw & 0xFF00) == 0x6300) && apdu->hdr.ins == 0xC2 && apdu->rsp_len)
		return (uint16_t)(0x9E00 | (apdu->rsp_len > 0xFF ? 0xFF : apdu->rsp_len));
	if (sw == SS_SW_OK && apdu->lc && apdu->rsp_len)
		return (uint16_t)(SW_RESPONSE | (apdu->rsp_len > 0xFF ? 0xFF : apdu->rsp_len));
	return sw;
}
