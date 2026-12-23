/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The card: contexts, reset, ATR and the dispatcher of command APDUs.
 *
 * A command goes to the logical channel named in its CLA (TS 102 221
 * 10.1.1), then to GET RESPONSE, to the application selected on the
 * channel (applet.c), or to the command table (command.c). Afterwards the
 * dispatcher completes the status word: '61xx' for response data of a T=0
 * case 4 command, '91xx' while a proactive command is pending (10.2.1),
 * and it puts back the channel's current file after a failed command.
 *
 * Two ways in: ss_transact() for T=0 TPDUs and for scripts of remote
 * commands (the length of a command follows from its case), and
 * ss_application_apdu_transact() for complete APDUs, which answers with the
 * response data (fetching it with GET RESPONSE and repeating after '6Cxx'
 * itself).
 */

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "access.h"
#include "apdu.h"
#include "applet.h"
#include "command.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "proactive.h"
#include "sw.h"
#include "uicc_admin.h"
#include <open-uicc/softsim/storage.h>
#include "uicc_ins.h"
#include "ara.h"
#include "uicc_lchan.h"
#include "uicc_suspend.h"

/* ------------------------------------------------------------ contexts */

struct ss_context *ss_new_ctx(void)
{
	struct ss_context *ctx = SS_ALLOC(struct ss_context);

	if (!ctx)
		return NULL;
	/* all state starts as zeros */
	memset(ctx, 0, sizeof(*ctx));
#ifndef CONFIG_DISABLE_SMS
	ctx->fs_chg_filelist = SS_ALLOC(uint8_t[SS_FS_CHG_BUF_SIZE]);
	if (!ctx->fs_chg_filelist) {
		SS_FREE(ctx);
		return NULL;
	}
	ctx->fs_chg_filelist[0] = 0;
#endif
	ss_ara_power_up();
	return ctx;
}

/* A context for remote commands or a file view: the files it changes are
 * recorded in the list of the main context, if one is given */
struct ss_context *ss_new_reporting_ctx(uint8_t *fs_chg_filelist)
{
	struct ss_context *ctx = SS_ALLOC(struct ss_context);

	if (!ctx)
		return NULL;
	memset(ctx, 0, sizeof(*ctx));
	ctx->fs_chg_is_borrowed = true;
	ctx->fs_chg_filelist = fs_chg_filelist;
	ctx->fs_chg_record = fs_chg_filelist != NULL;
	return ctx;
}

/* End of a card session: the SMS queues are emptied, the location files
 * reset if EF.IMSI was changed remotely (uicc_refresh.c) */
static void end_session(struct ss_context *ctx)
{
#ifndef CONFIG_DISABLE_SMS
	ss_uicc_sms_rx_clear(ctx);
	ss_uicc_sms_tx_clear(ctx);
	ss_uicc_refresh_session_end(ctx);
#else
	(void)ctx;
#endif
}

/* chaining information is deleted upon card reset (TS 102 226 5.2.1.4) */
static void drop_remote_chain(struct ss_context *ctx)
{
	if (ctx->remote_chain) {
		ss_free_ctx(ctx->remote_chain);
		ctx->remote_chain = NULL;
	}
}

void ss_free_ctx(struct ss_context *ctx)
{
	drop_remote_chain(ctx);
	end_session(ctx);
	ss_uicc_lchan_free(ctx);
	ss_uicc_suspend_free(ctx);
	ss_cat_re_free(ctx);
	if (!ctx->fs_chg_is_borrowed)
		SS_FREE(ctx->fs_chg_filelist);
	SS_FREE(ctx);
}

void ss_reset(struct ss_context *ctx)
{
	SS_LOGP(SLCHAN, LDEBUG, "reset\n");
	/* a reset is a new power-up: undo what a power loss interrupted (not
	 * for the inner context of remote commands, which runs inside a
	 * command of the card) */
	if (!ctx->fs_chg_is_borrowed) {
		ss_storage_recover();
		ss_ara_power_up();
	}
	drop_remote_chain(ctx);
	ss_uicc_lchan_reset(ctx);
	ss_cat_re_reset(ctx);
	/* a state stored by SUSPEND UICC is kept for RESUME */
	ss_uicc_suspend_reset(ctx);
	end_session(ctx);
	memset(&ctx->proactive, 0, sizeof(ctx->proactive));
	memset(&ctx->term_cap, 0, sizeof(ctx->term_cap));
#ifndef CONFIG_DISABLE_SMS
	/* the terminal reads every file again after a reset (TS 102 223
	 * 6.4.7); a borrowed list belongs to its owner */
	if (!ctx->fs_chg_is_borrowed)
		ctx->fs_chg_filelist[0] = 0;
#endif
}

void ss_poll(struct ss_context *ctx)
{
	if (ctx->proactive.enabled)
		ss_proactive_poll(ctx);
}

uint8_t ss_is_suspended(struct ss_context *ctx)
{
	return ctx ? ctx->is_suspended : 0;
}

/* ----------------------------------------------------------------- ATR */

/* Card capabilities, third software function byte (ISO/IEC 7816-4 table
 * 87): logical channels assigned by the card (b5), their number in b3..b1
 * ('111': 8 or more); no chaining (b8), no extended lengths (b7) */
#define CARD_CAP_3 (0x10 | (SS_LCHAN_MAX >= 8 ? 0x07 : (SS_LCHAN_MAX - 1)))

/* LCSI of a terminated MF (TERMINATE CARD USAGE), else 0 */
static uint8_t terminated_lcsi(void)
{
	struct ss_list path;
	struct ss_file *mf;
	struct ss_buf lcsi;
	uint8_t v = 0;

	ss_fs_init(&path);
	mf = ss_get_file_from_path(&path);
	if (mf && ss_fs_utils_lcsi_state(mf) == SS_LCSI_TERMINATED &&
	    ss_fcp_get_tag_min_len(mf->fci, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, 1, &lcsi) == 0)
		v = lcsi.data[0];
	ss_path_reset(&path);
	return v;
}

/* ATR (ISO/IEC 7816-3 8, TS 102 221 6.3; byte by byte in
 * docs/configuration.md): direct convention; TA1 Fi 372 Di 1; T=0 and
 * T=15 with TA3 (clock stop, classes A, B, C); historical bytes in
 * compact-TLV: card service data, card capabilities, then the pre-issuing
 * data, or for a terminated card the status indicator with the LCSI (TS
 * 102 222 6.9); TCK. */
size_t ss_atr(struct ss_context *ctx, uint8_t *atr_buf, size_t atr_buf_len)
{
	static const uint8_t head[] = { 0x3B, 0x00, 0x01, 0x80, 0x1F, 0x87 };
	static const uint8_t service_caps[] = { 0x80, 0x31, 0xE0, 0x73, 0xFE, 0x21 };
	/* "OUICC" and the major and minor version */
	static const uint8_t pre_issuing[] = { 0x67, 0x4F, 0x55, 0x49, 0x43, 0x43, 0x03, 0x00 };
	uint8_t atr[32], lcsi = terminated_lcsi(), tck = 0;
	size_t n, i;

	(void)ctx;
	memcpy(atr, head, sizeof(head));
	n = sizeof(head);
	memcpy(atr + n, service_caps, sizeof(service_caps));
	n += sizeof(service_caps);
	atr[n++] = CARD_CAP_3;
	if (lcsi) {
		atr[n++] = 0x81;
		atr[n++] = lcsi;
	} else {
		memcpy(atr + n, pre_issuing, sizeof(pre_issuing));
		n += sizeof(pre_issuing);
	}
	/* T0: TD1 follows, number of historical bytes */
	atr[1] = (uint8_t)(0x90 | (n - sizeof(head)));
	for (i = 1; i < n; i++)
		tck ^= atr[i];
	atr[n++] = tck;
	assert(atr_buf_len >= n);
	memcpy(atr_buf, atr, n);
	return n;
}

/* ---------------------------------------------------------- dispatcher */

/* GET RESPONSE (TS 102 221 12.1.1) from the APDU kept on the channel */
static void get_response(struct ss_apdu *apdu)
{
	struct ss_apdu *last = apdu->lchan->last_apdu;

	apdu->lc = 0;
	if (apdu->hdr.p1 != 0 || apdu->hdr.p2 != 0) {
		apdu->sw = SS_SW_ERR_P1P2;
		apdu->le = 0;
	} else if (!last) {
		apdu->sw = SS_SW_ERR_UNKNOWN;
		apdu->le = 0;
	} else if (apdu->hdr.p3 > last->rsp_len) {
		/* '6Cxx' with the length there is; the data stays for the next
		 * try */
		apdu->sw = (uint16_t)(0x6C00 | (last->rsp_len > 0xFF ? 0xFF : last->rsp_len));
		apdu->lchan->last_apdu_keep = true;
		apdu->le = 0;
	} else if (apdu->hdr.p3 && apdu->hdr.p3 < last->rsp_len) {
		/* part of the data: the rest stays, announced with '61xx'
		 * (ISO/IEC 7816-4 5.3.4) */
		memcpy(apdu->rsp, last->rsp, apdu->hdr.p3);
		apdu->rsp_len = apdu->hdr.p3;
		last->rsp_len -= apdu->hdr.p3;
		memmove(last->rsp, last->rsp + apdu->hdr.p3, last->rsp_len);
		apdu->lchan->last_apdu_keep = true;
		apdu->sw = (uint16_t)(0x6100 | last->rsp_len);
	} else {
		memcpy(apdu->rsp, last->rsp, last->rsp_len);
		apdu->rsp_len = last->rsp_len;
		apdu->sw = SS_SW_OK;
	}
}

/* Lc and Le from the case of the command, for a T=0 TPDU (P3) unless the
 * APDU was parsed whole; the length of the request that the command takes,
 * or -1 when the data is short ('6700') */
static int apply_case(struct ss_apdu *apdu, enum ss_command_case c)
{
	int used = -1;

	switch (c) {
	case SS_COMMAND_CASE_1:
		apdu->lc = 0;
		used = APDU_HEADER_SIZE;
		break;
	case SS_COMMAND_CASE_2:
		if (!apdu->le && !apdu->processed_bytes) {
			apdu->le = apdu->hdr.p3;
			used = APDU_HEADER_SIZE + 1;
		}
		apdu->lc = 0;
		break;
	case SS_COMMAND_CASE_3:
	case SS_COMMAND_CASE_4:
		/* P3 promises more data than the request has */
		if (apdu->lc < apdu->hdr.p3) {
			apdu->sw = SS_SW_ERR_LENGTH;
			apdu->lc = 0;
			return -2;
		}
		if (!apdu->processed_bytes) {
			apdu->lc = apdu->hdr.p3;
			used = APDU_HEADER_SIZE + 1 + apdu->lc;
		}
		/* case 3 has no Le, whatever a parse of the APDU guessed */
		if (c == SS_COMMAND_CASE_3)
			apdu->le = 0;
		break;
	default:
		apdu->sw = SS_SW_ERR_INS;
		return -2;
	}
	return apdu->processed_bytes ? apdu->processed_bytes : used;
}

/* A command of the table; the length of the request it took */
static int run_command(struct ss_apdu *apdu)
{
	const struct ss_command *cmd = ss_command_match(apdu);
	int used, rc;

	/* without a command ss_command_match() has set '6E00' or '6D00' */
	if (!cmd)
		return -1;
	used = apply_case(apdu, cmd->case_of ? cmd->case_of(apdu) : cmd->case_);
	if (used == -2)
		return -1;
	SS_LOGP(SLCHAN, LDEBUG, "%s: Lc %u, Le %u\n", cmd->name, apdu->lc, apdu->le);

	apdu->sw = 0;
	/* TS 102 222 6.9: a terminated card executes STATUS only */
	if (ss_uicc_admin_card_terminated(apdu) && apdu->hdr.ins != TS_102_221_INS_STATUS)
		rc = SS_SW_ERR_NOT_ALLOWED;
	else
		rc = cmd->handler(apdu);
	if (apdu->sw == 0)
		apdu->sw = rc < 0 ? SS_SW_ERR_UNKNOWN : rc == 0 ? SS_SW_OK : (uint16_t)rc;
	return used;
}

/* Status word and response length after the command */
static void complete_sw(struct ss_context *ctx, struct ss_apdu *apdu)
{
	struct ss_proactive_ctx *pc = &ctx->proactive;

	if (apdu->lc) {
		/* case 4 over T=0: the data is announced with '61xx' */
		if (apdu->sw == SS_SW_OK && apdu->rsp_len)
			apdu->sw = (uint16_t)(0x6100 | (apdu->rsp_len > 0xFF ? 0xFF : apdu->rsp_len));
	} else if (apdu->le && apdu->rsp_len > apdu->le) {
		SS_LOGP(SLCHAN, LERROR, "%zu bytes of response, Le %u\n", apdu->rsp_len, apdu->le);
		apdu->sw = SS_SW_ERR_LENGTH;
		apdu->rsp_len = 0;
	}
	if (pc->enabled && pc->data_len) {
		/* '91xx', and '62F2'/'63F2' in place of '62F1'/'63F1' (TS 102
		 * 221 10.2.1.2, 10.2.1.3), while a proactive command waits */
		if (apdu->sw == SS_SW_OK)
			apdu->sw = (uint16_t)(0x9100 | pc->data_len);
		else if (apdu->sw == SS_SW_WARN_MORE_DATA || apdu->sw == SS_SW_WARN_DATA_EXPECTED)
			apdu->sw++;
	}
}

/* After a failed command the channel is back on the file it had: commands
 * need not undo their selections on errors ('6Cxx' changes nothing) */
static void restore_path(struct ss_apdu *apdu, const struct ss_list *backup)
{
	if (!apdu->lchan || ss_sw_is_successful(apdu->sw) || (apdu->sw >> 8) == 0x6C)
		return;
	assert((apdu->sw >> 8) != 0x61);
	ss_path_reset(&apdu->lchan->fs_path);
	/* when this fails the path stays empty: with an MF in storage every
	 * access is refused until a file is selected again */
	if (ss_fs_utils_path_select(&apdu->lchan->fs_path, backup) < 0)
		SS_LOGP(SLCHAN, LERROR, "current file not restored\n");
	if (!ss_list_empty(&apdu->lchan->fs_path))
		ss_access_populate(apdu->lchan);
}

/* Process one APDU; the length of the request it took, -1 if unknown */
static int apdu_transact(struct ss_context *ctx, struct ss_apdu *apdu)
{
	struct ss_list backup;
	uint8_t adf_aid[16];
	size_t adf_aid_len = 0;
	bool btlv_complete = false;
	int used = -1;

	ss_list_init(&backup);
	SS_LOGP(SLCHAN, LDEBUG, "C-APDU %02X %02X %02X %02X %02X\n", apdu->hdr.cla, apdu->hdr.ins, apdu->hdr.p1,
		apdu->hdr.p2, apdu->hdr.p3);
	apdu->lchan = ss_uicc_lchan_get(ctx, apdu->hdr.cla);

	/* secure messaging only for an application that does it itself (the
	 * security domain with SCP03), TS 102 221 tables 10.3 to 10.4b */
	if (ss_apdu_cla_sm(apdu->hdr.cla) && !(ss_applet_accepts_sm(apdu->lchan) && ss_applet_routes(apdu))) {
		apdu->sw = SS_SW_ERR_SM_NOT_SUPPORTED;
		apdu->lc = 0;
		apdu->lchan = NULL;
		goto out;
	}
	if (!apdu->lchan) {
		apdu->sw = SS_SW_ERR_LCHAN_NOT_SUPPORTED;
		apdu->lc = 0;
		goto out;
	}
#ifndef CONFIG_DISABLE_SUSPEND
	/* before RESUME most commands discard a stored state */
	ss_uicc_suspend_check_cmd(ctx, apdu);
#endif
	/* a response not fetched before another channel is used is lost
	 * (TS 102 221 8.7) */
	ss_uicc_lchan_discard_responses(ctx, apdu->lchan);
	apdu->lchan->last_apdu_keep = false;
	ss_fs_utils_path_clone(&backup, &apdu->lchan->fs_path);
	/* toolkit events: the first command after the ATR comes first; the
	 * state before the command for the file and deselect events */
	ss_cat_re_before_apdu(ctx, apdu);
	adf_aid_len = ss_cat_re_adf_aid(apdu->lchan, adf_aid);
	btlv_complete = apdu->lchan->btlv.complete;

	if (apdu->malformed) {
		/* no command runs with length fields that cannot be trusted */
		apdu->sw = SS_SW_ERR_LENGTH;
		apdu->le = 0;
	} else if ((ss_apdu_cla_strip(apdu->hdr.cla) & 0x70) == 0x00 && apdu->hdr.ins == TS_102_221_INS_GET_RESPONSE) {
		/* case 2 */
		used = APDU_HEADER_SIZE + 1;
		get_response(apdu);
	} else if (ss_applet_routes(apdu)) {
		used = ss_applet_dispatch(apdu);
	} else {
		used = run_command(apdu);
	}

	if (apdu->lchan && used >= 0)
		ss_cat_re_after_apdu(ctx, apdu, adf_aid, adf_aid_len, btlv_complete);
out:
	complete_sw(ctx, apdu);
	SS_LOGP(SLCHAN, LDEBUG, "R-APDU %04X %s\n", apdu->sw, ss_hexdump(apdu->rsp, apdu->rsp_len));
	restore_path(apdu, &backup);
	ss_path_reset(&backup);
	if (apdu->lchan)
		ss_uicc_lchan_dump(apdu->lchan);
	/* a channel closed through itself goes now that it is answered */
	if (apdu->lchan && apdu->lchan->close_pending) {
		ss_uicc_lchan_finish(ctx, apdu->lchan);
		apdu->lchan = NULL;
	}
	return used;
}

/* The response buffer of the caller has to take a whole response */
static bool response_buf_ok(size_t len)
{
	if (len >= sizeof(((struct ss_apdu *)0)->rsp) + 2)
		return true;
	SS_LOGP(SIFACE, LERROR, "response buffer of %zu bytes too small\n", len);
	return false;
}

static size_t put_sw(uint8_t *buf, size_t pos, uint16_t sw)
{
	buf[pos++] = (uint8_t)(sw >> 8);
	buf[pos++] = (uint8_t)sw;
	return pos;
}

/* Longest request taken: header with P3, 256 bytes of data */
#define MAX_REQUEST (sizeof(struct ss_apdu_hdr) + sizeof(((struct ss_apdu *)0)->cmd))

size_t ss_transact(struct ss_context *ctx, uint8_t *response_buf, size_t response_buf_len, uint8_t *request_buf,
		   size_t *request_len)
{
	struct ss_apdu *apdu;
	size_t len = *request_len, out = 0;
	int used;

	if (!response_buf_ok(response_buf_len))
		return 0;
	/* a TPDU has at least the five header bytes */
	if (len < sizeof(struct ss_apdu_hdr)) {
		SS_LOGP(SIFACE, LERROR, "ignoring short APDU: %s\n", ss_hexdump(request_buf, len));
		return put_sw(response_buf, 0, SS_SW_ERR_LENGTH);
	}
	/* a script of remote commands may continue after this command */
	if (len > MAX_REQUEST)
		len = MAX_REQUEST;

	apdu = ss_apdu_new(ctx);
	memcpy(&apdu->hdr, request_buf, sizeof(apdu->hdr));
	memcpy(apdu->cmd, request_buf + sizeof(apdu->hdr), len - sizeof(apdu->hdr));
	/* the bytes that may be data; Lc and Le follow from the command */
	apdu->lc = (uint16_t)(len - sizeof(apdu->hdr));

	used = apdu_transact(ctx, apdu);
	if (ss_sw_is_successful(apdu->sw))
		assert(used >= 0 && (size_t)used <= len);
	if (used >= 0)
		*request_len = (size_t)used;

	/* response data only without command data (T=0: case 4 uses '61xx') */
	if (apdu->lc == 0) {
		memcpy(response_buf, apdu->rsp, apdu->rsp_len);
		out = apdu->rsp_len;
	}
	out = put_sw(response_buf, out, apdu->sw);
	ss_apdu_toss(apdu);
	return out;
}

size_t ss_application_apdu_transact(struct ss_context *ctx, uint8_t *response_buf, size_t response_buf_len,
				    uint8_t *request_buf, size_t *request_len)
{
	struct ss_apdu *apdu, *prev;
	size_t len = *request_len, out = 0;
	uint16_t le;
	uint8_t sw1;

	if (!response_buf_ok(response_buf_len))
		return 0;
	/* a complete APDU has at least CLA INS P1 P2 (case 1) */
	if (len < APDU_HEADER_SIZE) {
		SS_LOGP(SIFACE, LERROR, "ignoring short APDU: %s\n", ss_hexdump(request_buf, len));
		return put_sw(response_buf, 0, SS_SW_ERR_LENGTH);
	}
	if (len > MAX_REQUEST)
		len = MAX_REQUEST;

	apdu = ss_apdu_new(ctx);
	ss_apdu_parse_exhaustive(apdu, request_buf, len);

	for (;;) {
		le = apdu->le;
		apdu_transact(ctx, apdu);
		sw1 = apdu->sw >> 8;

		/* response data that Le (00: 256) takes */
		if (apdu->lc == 0 && apdu->rsp_len && apdu->rsp_len <= (le ? le : 256u) &&
		    ss_sw_is_successful(apdu->sw))
			break;
		/* data with a warning comes back with the warning: there is
		 * no T=0 exchange on this interface */
		if ((sw1 == 0x62 || sw1 == 0x63) && apdu->rsp_len)
			break;

		if (sw1 == 0x6C) {
			/* the same command again with the right Le */
			prev = apdu;
			apdu = ss_apdu_new(ctx);
			apdu->le = prev->sw & 0xFF;
			apdu->hdr = prev->hdr;
			apdu->hdr.p3 = (uint8_t)apdu->le;
			memcpy(apdu->cmd, prev->cmd, sizeof(apdu->cmd));
			ss_apdu_toss(prev);
		} else if (sw1 == 0x61) {
			/* fetch the data with GET RESPONSE on the same channel */
			prev = apdu;
			apdu = ss_apdu_new(ctx);
			apdu->le = prev->sw & 0xFF;
			apdu->hdr.cla = ss_apdu_cla_channel(prev->hdr.cla);
			apdu->hdr.ins = TS_102_221_INS_GET_RESPONSE;
			apdu->hdr.p3 = (uint8_t)apdu->le;
			ss_apdu_toss(prev);
		} else {
			apdu->rsp_len = 0;
			break;
		}
	}
	memcpy(response_buf, apdu->rsp, apdu->rsp_len);
	out = put_sw(response_buf, apdu->rsp_len, apdu->sw);
	ss_apdu_toss(apdu);
	return out;
}
