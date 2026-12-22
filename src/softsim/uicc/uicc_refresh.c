/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * REFRESH, see uicc_refresh.h.
 *
 * The files that remote commands changed collect in the main context's
 * list (fs_chg.c). When the terminal supports REFRESH (TERMINAL PROFILE
 * byte 3 b8) they are announced with a file change notification; a list
 * too long for one command asks for NAA initialization and full file
 * change notification instead, and a change of EF.IMSI for a UICC reset
 * (TS 31.111 6.4.7.1 excludes file change notification for it). A result
 * worth another try is tried up to three more times.
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "context.h"
#include "ctlv.h"
#include "fs.h"
#include "proactive.h"
#include "uicc_refresh.h"

#define MAX_RETRIES 3

/* Command qualifiers of REFRESH (TS 102 223 8.6) */
#define MODE_NAA_INIT_FULL_FCN 0x00
#define MODE_FCN 0x01
#define MODE_UICC_RESET 0x04

#define FID_ADF_USIM 0x7FF0
#define FID_DF_5GS 0x5FC0
#define FID_IMSI 0x6F07

/* Location files in the state "not updated" (TS 31.102 4.2.17, 4.2.23,
 * 4.2.91, 4.4.11.2, 4.4.11.3): no temporary identity, location area or
 * tracking area code deleted ('0000' / '000000', TS 24.008 10.5.1.3,
 * TS 24.501), update status "not updated" */
static const uint8_t loci[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0x01 };
static const uint8_t psloci[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0x01 };
static const uint8_t epsloci[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
				   0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x01 };
static const uint8_t loci_5gs[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
				    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01 };

static const struct {
	/* 0: directly in ADF.USIM */
	uint16_t df;
	uint16_t fid;
	const uint8_t *content;
	size_t len;
} loci_files[] = {
	{ 0, 0x6F7E, loci, sizeof(loci) },
	{ 0, 0x6F73, psloci, sizeof(psloci) },
	{ 0, 0x6FE3, epsloci, sizeof(epsloci) },
	{ FID_DF_5GS, 0x4F01, loci_5gs, sizeof(loci_5gs) },
	{ FID_DF_5GS, 0x4F02, loci_5gs, sizeof(loci_5gs) },
};

/* Whether the file list (count, then 2-byte FIDs) names EF.IMSI */
static bool names_imsi(const uint8_t *list, int len)
{
	int i;

	for (i = 1; i + 1 < len; i += 2) {
		if ((list[i] << 8 | list[i + 1]) == FID_IMSI)
			return true;
	}
	return false;
}

/* Write one location file with its "not updated" content, if the profile
 * has it with the expected size */
static void reset_loci_file(size_t i)
{
	struct ss_list path;

	ss_fs_init(&path);
	if (ss_fs_select(&path, FID_ADF_USIM) == 0 &&
	    (loci_files[i].df == 0 || ss_fs_select(&path, loci_files[i].df) == 0) &&
	    ss_fs_select(&path, loci_files[i].fid) == 0) {
		if (ss_storage_get_file_len(&path) != loci_files[i].len)
			SS_LOGP(SREFRESH, LERROR, "%04x has an unexpected size, not reset\n", loci_files[i].fid);
		else if (ss_storage_write_file(&path, loci_files[i].content, 0, loci_files[i].len) < 0)
			SS_LOGP(SREFRESH, LERROR, "%04x not written\n", loci_files[i].fid);
		else
			SS_LOGP(SREFRESH, LINFO, "%04x reset after the change of EF.IMSI\n", loci_files[i].fid);
	}
	ss_path_reset(&path);
}

void ss_uicc_refresh_session_end(struct ss_context *ctx)
{
	struct ss_uicc_refresh_state *state = &ctx->proactive.refresh_state;
	size_t i;

	/* a change of EF.IMSI not announced yet is owed the reset as well */
	if (!ctx->fs_chg_is_borrowed && names_imsi(ctx->fs_chg_filelist, ss_fs_chg_len(ctx->fs_chg_filelist)))
		state->loci_reset_pending = true;
	if (!state->loci_reset_pending)
		return;
	for (i = 0; i < SS_ARRAY_SIZE(loci_files); i++)
		reset_loci_file(i);
}

static void term_response(struct ss_context *ctx, uint8_t *resp_data, uint8_t resp_data_len)
{
	struct ss_uicc_refresh_state *state = &ctx->proactive.refresh_state;
	int rc = ss_proactive_get_rc(resp_data, resp_data_len, SREFRESH);

	if (!ss_proactive_rc_performed(rc) && ss_proactive_rc_retry(rc) && state->retry_counter < MAX_RETRIES) {
		SS_LOGP(SREFRESH, LINFO, "REFRESH not performed (%d), trying again\n", rc);
		state->state = SS_REFRESH_PENDING;
		state->retry_counter++;
		return;
	}
	if (!ss_proactive_rc_performed(rc))
		SS_LOGP(SREFRESH, LERROR, "REFRESH not performed (%d), given up\n", rc);
	state->state = SS_REFRESH_READY;
	state->retry_counter = 0;
}

/* Put REFRESH: command details, device identities UICC to terminal, the
 * file list for a file change notification (TS 102 223 6.6.13) */
static int put_refresh(struct ss_context *ctx, uint8_t mode, const uint8_t *files, int files_len)
{
	const uint8_t details[] = { 0x01, TS_102_223_TOC_REFRESH, mode };
	const uint8_t devices[] = { 0x81, 0x82 };
	struct ss_list *objects = SS_ALLOC(struct ss_list);
	struct ss_buf *cmd = NULL;
	int rc = -EINVAL;

	if (!objects)
		return -ENOMEM;
	ss_list_init(objects);
	ss_ctlv_new_ie(objects, TS_101_220_IEI_CMD_DETAILS, true, sizeof(details), details);
	ss_ctlv_new_ie(objects, TS_101_220_IEI_DEV_ID, true, sizeof(devices), devices);
	if (mode == MODE_FCN)
		ss_ctlv_new_ie(objects, TS_101_220_IEI_FILE_LST_OR_CAT_SERV_LST, true, (size_t)files_len, files);
	cmd = ss_ctlv_encode_to_ss_buf(objects);
	ss_ctlv_free(objects);
	if (cmd)
		rc = ss_proactive_put(ctx, term_response, cmd->data, cmd->len);
	ss_buf_free(cmd);
	return rc;
}

static int send_refresh(struct ss_context *ctx, struct ss_uicc_refresh_state *state)
{
	int len = ss_fs_chg_len(state->filelist), rc;

	if (len < 0)
		return -EINVAL;
	if (names_imsi(state->filelist, len))
		return put_refresh(ctx, MODE_UICC_RESET, NULL, 0);
	rc = put_refresh(ctx, MODE_FCN, state->filelist, len);
	/* too long for one command: the terminal reads all files again */
	if (rc == -EINVAL) {
		SS_LOGP(SREFRESH, LINFO, "file list too long, NAA initialization and full file change notification\n");
		rc = put_refresh(ctx, MODE_NAA_INIT_FULL_FCN, NULL, 0);
	}
	return rc;
}

void ss_uicc_refresh_poll(struct ss_context *ctx)
{
	struct ss_uicc_refresh_state *state = &ctx->proactive.refresh_state;
	int rc;

	/* a reporting context only borrows the list of its owner */
	if (ctx->fs_chg_is_borrowed)
		return;

	if (state->state == SS_REFRESH_READY) {
		if (ctx->fs_chg_filelist[0] == 0)
			return;
		/* the IMSI change is owed the reset with or without REFRESH */
		if (names_imsi(ctx->fs_chg_filelist, ss_fs_chg_len(ctx->fs_chg_filelist)))
			state->loci_reset_pending = true;
		if (!ss_proactive_term_prof_bit(ctx, 3, 8)) {
			SS_LOGP(SREFRESH, LINFO, "terminal without REFRESH, file changes dropped\n");
			ctx->fs_chg_filelist[0] = 0;
			return;
		}
		ss_fs_chg_dump(ctx->fs_chg_filelist, 2, SREFRESH, LDEBUG);
		memcpy(state->filelist, ctx->fs_chg_filelist, SS_FS_CHG_BUF_SIZE);
		ctx->fs_chg_filelist[0] = 0;
		state->state = SS_REFRESH_PENDING;
	}
	if (state->state == SS_REFRESH_PENDING) {
		rc = send_refresh(ctx, state);
		if (rc == -EBUSY)
			return;
		if (rc < 0) {
			SS_LOGP(SREFRESH, LERROR, "REFRESH not put (%d), given up\n", rc);
			state->state = SS_REFRESH_READY;
			return;
		}
		state->state = SS_REFRESH_TRANSIT;
	}
}
