/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Logical channels (ETSI TS 102 221 8.7, 11.1.17). The basic channel is part
 * of the context; further channels are allocated by MANAGE CHANNEL. Every
 * channel has its own current file, current ADF, record pointer and pending
 * GET RESPONSE data, while the PIN security status is shared.
 */

#include <assert.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "access.h"
#include "uicc_lchan.h"
#include "uicc_auth_odd.h"
#include "uicc_eap.h"
#include "applet.h"
#include "fs.h"
#include "fs_utils.h"
#include "context.h"
#include "apdu.h"
#include "sw.h"
#include "fcp.h"
#include "uicc_btlv_file.h"
#include "uicc_sc.h"

void ss_uicc_lchan_dump(const struct ss_lchan *lchan)
{
	struct ss_file *adf = ss_get_file_from_path(&lchan->adf_path);
	struct ss_buf aid = { 0 };
	unsigned int ref;

	if (adf)
		ss_fcp_get_tag_min_len(adf->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &aid);
	SS_LOGP(SLCHAN, LDEBUG, "channel %u: file %s, ADF %s (%s), record %u\n", lchan->nr,
		ss_fs_utils_dump_path(&lchan->fs_path), ss_fs_utils_dump_path(&lchan->adf_path),
		aid.data ? ss_hexdump(aid.data, aid.len) : "-", lchan->current_record);
	for (ref = 0; ref < 256; ref++) {
		if (ss_uicc_lchan_pin_bit(lchan, (uint8_t)ref))
			SS_LOGP(SLCHAN, LDEBUG, "  key reference %02x verified\n", ref);
	}
}

/* Free what a channel holds and zero it: an unfinished BER-TLV transfer
 * is aborted (TS 102 221 11.3), the application deselected */
static void lchan_clear(struct ss_lchan *lchan)
{
	ss_uicc_btlv_abort(lchan);
	ss_applet_deselect(lchan);
	ss_uicc_eap_free(lchan);
	ss_uicc_auth_odd_free(lchan);
	if (lchan->fs_path.next)
		ss_path_reset(&lchan->fs_path);
	if (lchan->adf_path.next)
		ss_path_reset(&lchan->adf_path);
	ss_apdu_free(lchan->last_apdu);
	if (lchan->env)
		SS_FREE(lchan->env);
	memset(lchan, 0, sizeof(*lchan));
}

/* Release a further logical channel. */
static void lchan_release(struct ss_context *ctx, uint8_t nr)
{
	struct ss_lchan *lchan;

	assert(nr >= 1 && nr < SS_LCHAN_MAX);
	lchan = ctx->lchan_ext[nr - 1];
	if (!lchan)
		return;

	lchan_clear(lchan);
	SS_FREE(lchan);
	ctx->lchan_ext[nr - 1] = NULL;
	/* its secure channels end with it */
	ss_uicc_sc_channel_closed(ctx, nr);
	SS_LOGP(SLCHAN, LINFO, "lchan %u closed\n", nr);
}

void ss_uicc_lchan_free(struct ss_context *ctx)
{
	uint8_t nr;

	for (nr = 1; nr < SS_LCHAN_MAX; nr++)
		lchan_release(ctx, nr);
	lchan_clear(&ctx->lchan);
	memset(&ctx->pin_state, 0, sizeof(ctx->pin_state));
}

/* Card reset: further channels closed, the PIN status cleared, the basic
 * channel on the MF */
void ss_uicc_lchan_reset(struct ss_context *ctx)
{
	struct ss_lchan *basic = &ctx->lchan;

	ss_uicc_lchan_free(ctx);
	basic->nr = 0;
	basic->pin_state = &ctx->pin_state;
	ss_fs_init(&basic->fs_path);
	ss_fs_init(&basic->adf_path);
	/* during personalization there may be no MF yet */
	if (ss_get_file_from_path(&basic->fs_path))
		ss_access_populate(basic);
}

/* Logical channel number encoded in a CLA byte: b2-b1 for the first
 * interindustry values, 4 + b4-b1 for the further interindustry values
 * (ETSI TS 102 221 tables 10.3 and 10.4a). */
static uint8_t cla_lchan_nr(uint8_t cla)
{
	if (cla & 0x40)
		return 4 + (cla & 0x0f);
	return cla & 0x03;
}

struct ss_lchan *ss_uicc_lchan_get(struct ss_context *ctx, uint8_t cla)
{
	uint8_t nr = cla_lchan_nr(cla);

	if (nr == 0)
		return &ctx->lchan;
	if (nr < SS_LCHAN_MAX && ctx->lchan_ext[nr - 1])
		return ctx->lchan_ext[nr - 1];
	SS_LOGP(SLCHAN, LERROR, "channel %u not open\n", nr);
	return NULL;
}

/* Open a further logical channel, ETSI TS 102 221 8.7 and 11.1.17. Opened
 * from the basic channel, the MF is the current DF of the new channel and no
 * ADF is active. Opened from another channel, the new channel inherits the
 * current DF and the active ADF of that channel. No EF is current. */
static int lchan_open(struct ss_apdu *apdu)
{
	struct ss_context *ctx = apdu->ctx;
	struct ss_lchan *origin = apdu->lchan;
	struct ss_lchan *lchan;
	struct ss_file *file;
	uint8_t nr;
	int rc;

	for (nr = 1; nr < SS_LCHAN_MAX; nr++) {
		if (!ctx->lchan_ext[nr - 1])
			break;
	}
	if (nr >= SS_LCHAN_MAX) {
		SS_LOGP(SLCHAN, LERROR, "no free logical channel (%u in use)\n", SS_LCHAN_MAX);
		return SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
	}

	lchan = SS_ALLOC(struct ss_lchan);
	if (!lchan)
		return SS_SW_ERR_MEMORY;
	memset(lchan, 0, sizeof(*lchan));
	lchan->nr = nr;
	lchan->pin_state = &ctx->pin_state;

	if (origin->nr == 0) {
		ss_fs_init(&lchan->fs_path);
		ss_fs_init(&lchan->adf_path);
	} else {
		/* Select the files again: a path clone carries no FCP */
		ss_list_init(&lchan->fs_path);
		ss_list_init(&lchan->adf_path);
		rc = ss_fs_utils_path_select(&lchan->fs_path, &origin->fs_path);
		if (rc == 0)
			rc = ss_fs_utils_path_select(&lchan->adf_path, &origin->adf_path);
		if (rc != 0) {
			lchan_clear(lchan);
			SS_FREE(lchan);
			return SS_SW_ERR_MEMORY;
		}
		/* Inherit the current DF, not the current EF */
		file = ss_get_file_from_path(&lchan->fs_path);
		if (file && file->fcp_file_descr->type != SS_FCP_DF_OR_ADF)
			ss_fs_select_parent(&lchan->fs_path);
	}
	if (ss_get_file_from_path(&lchan->fs_path) != NULL)
		ss_access_populate(lchan);

	ctx->lchan_ext[nr - 1] = lchan;
	SS_LOGP(SLCHAN, LINFO, "lchan %u opened from lchan %u\n", nr, origin->nr);

	apdu->rsp[0] = nr;
	apdu->rsp_len = 1;
	return 0;
}

/*! MANAGE CHANNEL (TS 102 221 Section 11.1.17) */
int ss_uicc_lchan_cmd_manage_channel(struct ss_apdu *apdu)
{
	struct ss_context *ctx = apdu->ctx;
	uint8_t nr = apdu->hdr.p2;

	switch (apdu->hdr.p1) {
	case 0x00: /* open, the UICC assigns the channel number */
		if (apdu->hdr.p2 != 0x00)
			return SS_SW_ERR_P1P2_INCORRECT;
		return lchan_open(apdu);
	case 0x80: /* close the channel given in P2 */
		apdu->le = 0;
		if (nr == 0 || nr > 19) {
			/* the basic channel cannot be closed */
			return SS_SW_ERR_P1P2_INCORRECT;
		}
		if (nr >= SS_LCHAN_MAX || !ctx->lchan_ext[nr - 1])
			return SS_SW_ERR_LCHAN_NOT_SUPPORTED;
		if (ctx->lchan_ext[nr - 1] == apdu->lchan) {
			/* The dispatcher still needs the channel to answer */
			apdu->lchan->close_pending = true;
			return 0;
		}
		lchan_release(ctx, nr);
		return 0;
	default:
		apdu->le = 0;
		return SS_SW_ERR_P1P2_INCORRECT;
	}
}

/*! Drop the pending GET RESPONSE data of all channels except one.
 *
 *  TS 102 221 8.7 and 12.1.1: a response must be fetched on its channel
 *  before another channel is used, or it is lost.
 *  \param[inout] ctx softsim context.
 *  \param[in] except channel that keeps its pending data. */
void ss_uicc_lchan_discard_responses(struct ss_context *ctx, const struct ss_lchan *except)
{
	uint8_t nr;

	if (&ctx->lchan != except && ctx->lchan.last_apdu) {
		ss_apdu_free(ctx->lchan.last_apdu);
		ctx->lchan.last_apdu = NULL;
	}
	for (nr = 1; nr < SS_LCHAN_MAX; nr++) {
		struct ss_lchan *lchan = ctx->lchan_ext[nr - 1];

		if (lchan && lchan != except && lchan->last_apdu) {
			ss_apdu_free(lchan->last_apdu);
			lchan->last_apdu = NULL;
		}
	}
}

/*! Release a channel whose closure was requested through itself.
 *  \param[inout] ctx softsim context.
 *  \param[in] lchan channel the last command was sent on. */
void ss_uicc_lchan_finish(struct ss_context *ctx, struct ss_lchan *lchan)
{
	if (lchan && lchan->close_pending)
		lchan_release(ctx, lchan->nr);
}

/* Update the LCSI of the file at the tip of path in one path of a channel,
 * if that path goes through the same file. */
static void sync_lcsi_in_path(const struct ss_list *other, const struct ss_list *path, uint8_t lcsi)
{
	struct ss_file *path_cursor;
	struct ss_file *other_cursor;
	struct ss_file *match = NULL;
	struct ss_buf lcsi_ie;

	if (ss_list_empty(path) || ss_list_empty(other))
		return;

	other_cursor = SS_LIST_GET_NEXT(other, struct ss_file, list);
	SS_LIST_FOR_EACH(path, path_cursor, struct ss_file, list) {
		if (other_cursor == SS_LIST_GET(other, struct ss_file, list))
			return;
		if (other_cursor->fid != path_cursor->fid)
			return;
		match = other_cursor;
		other_cursor = SS_LIST_GET_NEXT(&other_cursor->list, struct ss_file, list);
	}

	if (match && ss_fcp_get_tag_min_len(match->fci, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, 1, &lcsi_ie) == 0)
		lcsi_ie.data[0] = lcsi;
}

/*! Propagate a new life cycle status to every channel that has the file in
 *  its current path or active ADF path.
 *
 *  Each channel keeps its own copy of the files on its paths, so ACTIVATE
 *  FILE / DEACTIVATE FILE on one channel must update the others.
 *  \param[inout] ctx softsim context.
 *  \param[in] path path to the file whose LCSI changed.
 *  \param[in] lcsi new LCSI value. */
void ss_uicc_lchan_sync_lcsi(struct ss_context *ctx, const struct ss_list *path, uint8_t lcsi)
{
	uint8_t nr;

	sync_lcsi_in_path(&ctx->lchan.fs_path, path, lcsi);
	sync_lcsi_in_path(&ctx->lchan.adf_path, path, lcsi);
	for (nr = 1; nr < SS_LCHAN_MAX; nr++) {
		struct ss_lchan *lchan = ctx->lchan_ext[nr - 1];

		if (!lchan)
			continue;
		sync_lcsi_in_path(&lchan->fs_path, path, lcsi);
		sync_lcsi_in_path(&lchan->adf_path, path, lcsi);
	}
}

/*! FIDs of a path, from the MF on (for SUSPEND UICC).
 *  \returns number of FIDs, or -1 if the path is deeper than max. */
int ss_uicc_lchan_path_fids(const struct ss_list *path, uint32_t *fids, size_t max)
{
	struct ss_file *cursor;
	size_t n = 0;

	SS_LIST_FOR_EACH(path, cursor, struct ss_file, list) {
		if (n >= max)
			return -1;
		fids[n++] = cursor->fid;
	}
	return (int)n;
}

static int select_fids(struct ss_list *path, const uint32_t *fids, size_t n)
{
	size_t i;

	ss_list_init(path);
	for (i = 0; i < n; i++) {
		if (ss_fs_select(path, fids[i]) < 0)
			return -1;
	}
	return 0;
}

/*! Set up a logical channel again from stored state (RESUME of SUSPEND
 *  UICC): the current file and the active ADF given as FIDs from the MF on,
 *  and the current record. A further channel is opened if needed.
 *  \returns 0 on success, -1 on error (the channel is then closed, or for
 *  the basic channel left at the MF). */
int ss_uicc_lchan_restore(struct ss_context *ctx, uint8_t nr, const uint32_t *fs_fids, size_t fs_n,
			  const uint32_t *adf_fids, size_t adf_n, uint8_t current_record)
{
	struct ss_lchan *lchan;

	if (nr >= SS_LCHAN_MAX)
		return -1;
	if (nr == 0) {
		lchan = &ctx->lchan;
		lchan_clear(lchan);
	} else {
		lchan_release(ctx, nr);
		lchan = SS_ALLOC(struct ss_lchan);
		if (!lchan)
			return -1;
		memset(lchan, 0, sizeof(*lchan));
		ctx->lchan_ext[nr - 1] = lchan;
	}
	lchan->nr = nr;
	lchan->pin_state = &ctx->pin_state;

	if (select_fids(&lchan->fs_path, fs_fids, fs_n) < 0 || select_fids(&lchan->adf_path, adf_fids, adf_n) < 0) {
		if (nr == 0) {
			ss_uicc_lchan_reset(ctx);
		} else {
			lchan_release(ctx, nr);
		}
		return -1;
	}
	lchan->current_record = current_record;
	if (ss_get_file_from_path(&lchan->fs_path) != NULL)
		ss_access_populate(lchan);
	return 0;
}
