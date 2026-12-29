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
#include <errno.h>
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
#include "bip.h"
#include "scp81.h"
#include "uicc_csim.h"
#include "cat_re.h"
#include "command.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "proactive.h"
#include "sw.h"
#include "uicc_2g.h"
#include "uicc_admin.h"
#include <open-uicc/softsim/storage.h>
#include "uicc_ins.h"
#include "ara.h"
#include "uicc_lchan.h"
#include "uicc_remote_cmd.h"
#include "uicc_sc.h"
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
#ifndef CONFIG_DISABLE_SMS
	ss_uicc_remote_cmd_push_free(ctx);
#ifndef CONFIG_DISABLE_GP
	ss_scp81_free(ctx);
#endif
	ss_bip_free(ctx);
#endif
	ss_uicc_sc_free(ctx);
	drop_remote_chain(ctx);
	end_session(ctx);
	ss_uicc_lchan_free(ctx);
	ss_uicc_suspend_free(ctx);
	ss_cat_re_free(ctx);
	ss_csim_free(ctx);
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
	/* the Connection SAs end (TS 102 484 5.1.3.3) */
	ss_uicc_sc_free(ctx);
#ifndef CONFIG_DISABLE_SMS
	/* the card's BIP session and a script waiting for it end; the
	 * terminal closes the channels itself (TS 102 223 7.5.10) */
	ss_uicc_remote_cmd_push_free(ctx);
#ifndef CONFIG_DISABLE_GP
	ss_scp81_free(ctx);
#endif
	ss_bip_free(ctx);
#endif
#ifndef CONFIG_DISABLE_GP
	/* applications lose their selection without being deselected */
	if (!ctx->fs_chg_is_borrowed)
		ss_applet_power_up();
#endif
	ss_uicc_lchan_reset(ctx);
	ss_cat_re_reset(ctx);
	ss_csim_free(ctx);
	/* a state stored by SUSPEND UICC is kept for RESUME */
	ss_uicc_suspend_reset(ctx);
	end_session(ctx);
	memset(&ctx->proactive, 0, sizeof(ctx->proactive));
	memset(&ctx->term_cap, 0, sizeof(ctx->term_cap));
	ctx->usim_session = false;
	ctx->after_reset = true;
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
 * ('111': 8 or more); no chaining (b8); extended Lc and Le (b7) with the
 * Java Card virtual machine (applets with javacardx.apdu.ExtendedLength) */
#ifndef CONFIG_DISABLE_JCVM
#define CARD_CAP_EXT 0x40
#else
#define CARD_CAP_EXT 0x00
#endif
#define CARD_CAP_3 (CARD_CAP_EXT | 0x10 | (SS_LCHAN_MAX >= 8 ? 0x07 : (SS_LCHAN_MAX - 1)))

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

/* Interface bytes of the ATR by default: TA1 Fi 372 Di 1; T=0, then T=15
 * with TA3 (clock stop, classes A, B and C) */
static const uint8_t default_interface[] = { 0x01, 0x80, 0x1F, 0x87 };
#define DEFAULT_Y1 0x09

#define ATR_FID 0xA016
/* historical bytes set by an application (GPSystem.setATRHistBytes()) */
#define ATR_HIST_FID 0xA01E
#define ATR_HIST_MAX 15
#define INTERFACE_MAX 16

struct interface {
	/* Y1 (b4..b1: TD1, TC1, TB1, TA1 present), the interface bytes */
	uint8_t y1;
	uint8_t bytes[INTERFACE_MAX];
	size_t len;
	/* TA1, '11' if absent; protocols T=0..15 offered (bit T) */
	uint8_t ta1;
	uint16_t protocols;
	/* the first TB after T=15 (TS 102 221 6.3.3), and whether present */
	uint8_t tb15;
	bool has_tb15;
};

/* Walk the interface bytes after Y1 (ISO/IEC 7816-3 8.2.3); false if they
 * do not end where the indicators say */
static bool interface_parse(struct interface *itf)
{
	uint8_t y = itf->y1;
	size_t pos = 0;
	unsigned int i = 1, t = 0;
	bool after15 = false;

	itf->ta1 = 0x11;
	itf->protocols = 0;
	itf->has_tb15 = false;
	while (true) {
		if (y & 0x1) {
			if (pos >= itf->len)
				return false;
			if (i == 1)
				itf->ta1 = itf->bytes[pos];
			pos++;
		}
		if (y & 0x2) {
			if (pos >= itf->len)
				return false;
			if (after15 && !itf->has_tb15) {
				itf->tb15 = itf->bytes[pos];
				itf->has_tb15 = true;
			}
			pos++;
		}
		if (y & 0x4) {
			if (pos >= itf->len)
				return false;
			pos++;
		}
		if (!(y & 0x8))
			break;
		if (pos >= itf->len)
			return false;
		t = itf->bytes[pos] & 0x0F;
		itf->protocols |= (uint16_t)(1u << t);
		after15 = t == 15;
		y = itf->bytes[pos++] >> 4;
		i++;
	}
	/* T=0 when no protocol is named (8.2.3) */
	if (!(itf->protocols & 0x7FFF))
		itf->protocols |= 1;
	return pos == itf->len;
}

/* The interface bytes: those of EF 3F00/A016 if it has valid ones (Y1 in
 * the high nibble of byte 1, then the interface bytes, then 'FF' padding),
 * else the default */
static void interface_get(struct interface *itf)
{
	struct ss_list path;
	struct ss_buf *data = NULL;
	bool valid = false;
	size_t len, n;

	memset(itf, 0, sizeof(*itf));
	ss_fs_init(&path);
	if (ss_fs_select(&path, ATR_FID) == 0) {
		len = ss_storage_get_file_len(&path);
		if (len >= 1)
			data = ss_storage_read_file(&path, 0, len);
	}
	ss_path_reset(&path);
	if (data && data->len >= 1) {
		/* the bytes up to the 'FF' padding; an 'FF' that the
		 * indicators need is taken as an interface byte */
		for (n = data->len - 1; n > 0 && data->data[n] == 0xFF; n--)
			;
		itf->y1 = data->data[0] >> 4;
		for (; !valid && n < data->len && n <= INTERFACE_MAX && !(data->data[0] & 0x0F); n++) {
			itf->len = n;
			memcpy(itf->bytes, data->data + 1, n);
			valid = interface_parse(itf);
		}
		if (!valid)
			SS_LOGP(SLCHAN, LERROR, "EF A016: interface bytes of the ATR not valid, default used\n");
	}
	if (data)
		ss_buf_free(data);
	if (valid)
		return;
	itf->y1 = DEFAULT_Y1;
	memcpy(itf->bytes, default_interface, sizeof(default_interface));
	itf->len = sizeof(default_interface);
	interface_parse(itf);
}

/* The historical bytes of EF 3F00/A01E: a length (1 to 15) and the bytes,
 * 'FF' for none; their number or 0 */
static size_t historical_get(uint8_t *out)
{
	struct ss_list path;
	struct ss_buf *data = NULL;
	size_t n = 0;

	ss_fs_init(&path);
	if (ss_fs_select(&path, ATR_HIST_FID) == 0 && ss_storage_get_file_len(&path) >= 1 + ATR_HIST_MAX)
		data = ss_storage_read_file(&path, 0, 1 + ATR_HIST_MAX);
	if (data && data->len == 1 + ATR_HIST_MAX && data->data[0] >= 1 && data->data[0] <= ATR_HIST_MAX) {
		n = data->data[0];
		memcpy(out, data->data + 1, n);
	}
	ss_buf_free(data);
	ss_path_reset(&path);
	return n;
}

int ss_atr_set_historical(const uint8_t *hist, size_t len)
{
	uint8_t rec[1 + ATR_HIST_MAX];
	struct ss_list path;
	int rc = -ENOENT;

	if (len < 1 || len > ATR_HIST_MAX || !hist)
		return -EINVAL;
	memset(rec, 0xFF, sizeof(rec));
	rec[0] = (uint8_t)len;
	memcpy(rec + 1, hist, len);
	ss_fs_init(&path);
	if (ss_fs_select(&path, ATR_HIST_FID) == 0 && ss_storage_get_file_len(&path) >= sizeof(rec))
		rc = ss_storage_write_file(&path, rec, 0, sizeof(rec)) < 0 ? -EIO : 0;
	ss_path_reset(&path);
	return rc;
}

/* ATR (ISO/IEC 7816-3 8, TS 102 221 6.3; byte by byte in
 * docs/configuration.md): direct convention; the interface bytes (by
 * default TA1 Fi 372 Di 1; T=0 and T=15 with TA3: clock stop, classes A, B,
 * C; or those of EF A016); historical bytes in compact-TLV: card service
 * data, card capabilities, then the pre-issuing data, or for a terminated
 * card the status indicator with the LCSI (TS 102 222 6.9); TCK unless
 * only T=0 is offered. */
size_t ss_atr(struct ss_context *ctx, uint8_t *atr_buf, size_t atr_buf_len)
{
	static const uint8_t service_caps[] = { 0x80, 0x31, 0xE0, 0x73, 0xFE, 0x21 };
	/* "OUICC" and the major and minor version */
	static const uint8_t pre_issuing[] = { 0x67, 0x4F, 0x55, 0x49, 0x43, 0x43, 0x03, 0x00 };
	uint8_t atr[40], lcsi = terminated_lcsi(), tck = 0;
	struct interface itf;
	size_t n, i, hist, k = 0;

	(void)ctx;
	interface_get(&itf);
	atr[0] = 0x3B;
	n = 2;
	memcpy(atr + n, itf.bytes, itf.len);
	n += itf.len;
	hist = n;
	/* the historical bytes an application set, unless terminated */
	if (!lcsi)
		k = historical_get(atr + n);
	if (k) {
		n += k;
	} else {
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
	}
	/* T0: Y1, number of historical bytes */
	atr[1] = (uint8_t)(itf.y1 << 4 | (n - hist));
	if (itf.protocols != 1) {
		for (i = 1; i < n; i++)
			tck ^= atr[i];
		atr[n++] = tck;
	}
	assert(atr_buf_len >= n);
	memcpy(atr_buf, atr, n);
	return n;
}

/* Fi and Di of an FiDi byte (ISO/IEC 7816-3 tables 7, 8), 0 for RFU */
static unsigned int fi_of(uint8_t fidi)
{
	static const uint16_t fi[16] = { 372, 372, 558, 744, 1116, 1488, 1860, 0, 0, 512, 768, 1024, 1536, 2048, 0, 0 };

	return fi[fidi >> 4];
}

static unsigned int di_of(uint8_t fidi)
{
	static const uint8_t di[16] = { 0, 1, 2, 4, 8, 16, 32, 64, 12, 20, 0, 0, 0, 0, 0, 0 };

	return di[fidi & 0x0F];
}

/* The card takes (Fi, Di) of PPS1: the default (372, 1), (512, 8) and
 * (512, 16) (TS 102 221 6.3.2), and Fi of TA1 with a Di up to that of TA1
 * (ISO/IEC 7816-3 9.3) */
static bool fidi_supported(uint8_t fidi, uint8_t ta1)
{
	unsigned int fi = fi_of(fidi), di = di_of(fidi);

	if (!fi || !di)
		return false;
	if ((fi == 372 && di == 1) || (fi == 512 && (di == 8 || di == 16)))
		return true;
	return fi == fi_of(ta1) && di <= di_of(ta1) && di_of(ta1);
}

/* PPS exchange (ISO/IEC 7816-3 9, TS 102 221 6.4): the response to a
 * request, or 0 if the card does not answer (the terminal then resets the
 * card). *fidi gets the (Fi, Di) in use after the exchange. */
size_t ss_pps(struct ss_context *ctx, const uint8_t *req, size_t req_len, uint8_t *rsp, size_t rsp_max, uint8_t *fidi)
{
	struct interface itf;
	uint8_t pps0, x = 0;
	size_t n = 2, i, len;

	(void)ctx;
	if (fidi)
		*fidi = 0x11;
	if (req_len < 3 || req[0] != 0xFF)
		return 0;
	pps0 = req[1];
	len = 3 + ((pps0 >> 4) & 1) + ((pps0 >> 5) & 1) + ((pps0 >> 6) & 1);
	if (req_len != len || (pps0 & 0x80) || rsp_max < len)
		return 0;
	for (i = 0; i < len; i++)
		x ^= req[i];
	if (x)
		return 0;
	interface_get(&itf);
	/* a protocol of the ATR */
	if ((pps0 & 0x0F) == 15 || !(itf.protocols & (1u << (pps0 & 0x0F))))
		return 0;
	rsp[0] = 0xFF;
	rsp[1] = pps0 & 0x0F;
	/* PPS1: echoed if the card takes it, else left out (default values) */
	if ((pps0 & 0x10) && fidi_supported(req[n], itf.ta1)) {
		rsp[1] |= 0x10;
		rsp[n] = req[n];
		if (fidi)
			*fidi = req[n];
	}
	len = (pps0 & 0x10) ? 3 : 2;
	n = rsp[1] & 0x10 ? 3 : 2;
	/* PPS2 (the first TB after T=15) only if the ATR has that TB */
	if (pps0 & 0x20) {
		if (!itf.has_tb15 || (req[len] & ~itf.tb15))
			return 0;
		rsp[1] |= 0x20;
		rsp[n++] = req[len];
		len++;
	}
	/* PPS3 is RFU: not echoed */
	x = 0;
	for (i = 0; i < n; i++)
		x ^= rsp[i];
	rsp[n++] = x;
	return n;
}

/* ---------------------------------------------------------- dispatcher */

/* GET RESPONSE of a response of more than 256 bytes (an application with
 * extended length): P3 bytes ('00': 256) at a time, '61xx' while more is
 * there ('6100': 256 bytes or more) */
static void get_response_ext(struct ss_apdu *apdu, struct ss_apdu *last)
{
	size_t rest = last->ext_rsp_len - last->ext_rsp_off, n = apdu->hdr.p3 ? apdu->hdr.p3 : 256;

	apdu->le = 0;
	if (n > rest) {
		apdu->sw = (uint16_t)(0x6C00 | (rest > 0xFF ? 0xFF : rest));
		apdu->lchan->last_apdu_keep = true;
		return;
	}
	memcpy(apdu->rsp, last->ext_rsp + last->ext_rsp_off, n);
	apdu->rsp_len = n;
	last->ext_rsp_off += n;
	rest -= n;
	if (rest) {
		apdu->lchan->last_apdu_keep = true;
		apdu->sw = (uint16_t)(0x6100 | (rest > 0xFF ? 0 : rest));
	} else {
		apdu->sw = last->ext_sw;
	}
}

/* GET RESPONSE (TS 102 221 12.1.1) from the APDU kept on the channel */
static void get_response(struct ss_apdu *apdu)
{
	struct ss_apdu *last = apdu->lchan->last_apdu;

	apdu->lc = 0;
	if (apdu->hdr.p1 != 0 || apdu->hdr.p2 != 0) {
		apdu->sw = SS_SW_ERR_P1P2;
		apdu->le = 0;
	} else if (last && last->ext_rsp) {
		get_response_ext(apdu, last);
	} else if (!last) {
		apdu->sw = SS_SW_ERR_UNKNOWN;
		apdu->le = 0;
	} else if (apdu->hdr.p3 > last->rsp_len ||
		   (apdu->hdr.p3 == 0 && last->rsp_len < 256 && !apdu->ctx->remote_parent)) {
		/* P3 '00' is 256 bytes on T=0 (ISO/IEC 7816-3 10.3.2); in a
		 * remote command string all the data (TS 102 226 5.1.1) */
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

/* Whether the USIM is the application of a logical channel */
static bool usim_on_a_channel(struct ss_context *ctx)
{
	static const uint8_t usim[7] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };
	uint8_t aid[16];
	size_t i;

	if (ss_cat_re_adf_aid(&ctx->lchan, aid) >= sizeof(usim) && !memcmp(aid, usim, sizeof(usim)))
		return true;
	for (i = 0; i < SS_ARRAY_SIZE(ctx->lchan_ext); i++) {
		if (ctx->lchan_ext[i] && ss_cat_re_adf_aid(ctx->lchan_ext[i], aid) >= sizeof(usim) &&
		    !memcmp(aid, usim, sizeof(usim)))
			return true;
	}
	return false;
}

/* A command of the GSM interface (class 'A0', uicc_2g.c) */
static int run_2g(struct ss_apdu *apdu)
{
	const struct ss_command *cmd = ss_uicc_2g_match(apdu);
	int used, rc;

	if (!cmd) {
		apdu->lc = 0;
		return -1;
	}
	used = apply_case(apdu, cmd->case_of ? cmd->case_of(apdu) : cmd->case_);
	if (used == -2)
		return -1;
	SS_LOGP(SLCHAN, LDEBUG, "%s: Lc %u, Le %u\n", cmd->name, apdu->lc, apdu->le);
	apdu->sw = 0;
	rc = cmd->handler(apdu);
	if (apdu->sw == 0)
		apdu->sw = rc < 0 ? SS_SW_ERR_UNKNOWN : rc == 0 ? SS_SW_OK : (uint16_t)rc;
	apdu->sw = ss_uicc_2g_sw(apdu, apdu->sw);
	return used;
}

/* Status word and response length after the command */
static void complete_sw(struct ss_context *ctx, struct ss_apdu *apdu)
{
	struct ss_proactive_ctx *pc = &ctx->proactive;

	if (apdu->ext_rsp && ss_sw_is_successful(apdu->sw)) {
		/* more than 256 bytes: '61xx' and GET RESPONSE */
		size_t rest = apdu->ext_rsp_len - apdu->ext_rsp_off;

		apdu->ext_sw = apdu->sw;
		apdu->sw = (uint16_t)(0x6100 | (rest > 0xFF ? 0 : rest));
		apdu->rsp_len = 0;
		return;
	}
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
	/* '9FXX' of the GSM interface is a success with response data, '92XX'
	 * one of TRANSACT DATA */
	if (!apdu->lchan || ss_sw_is_successful(apdu->sw) || (apdu->sw >> 8) == 0x6C || (apdu->sw >> 8) == 0x9F ||
	    (apdu->sw >> 8) == 0x92)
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

/* ENVELOPE of ISO/IEC 7816-4 7.2 (interindustry class; the ENVELOPE of
 * TS 102 221 has class '80') */
static bool is_iso_envelope(const struct ss_apdu *apdu)
{
	return (ss_apdu_cla_strip(apdu->hdr.cla) & 0xF0) == 0x00 && apdu->hdr.ins == 0xC2;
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
	/* an extended APDU in ENVELOPE commands ends with any other command */
	if (!is_iso_envelope(apdu))
		apdu->lchan->env_len = 0;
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
	} else if ((apdu->sw = ss_uicc_sc_gate(ctx, apdu))) {
		/* outside a secure channel that requires it (TS 102 484 5.3) */
		apdu->lc = 0;
		apdu->le = 0;
	} else if (apdu->hdr.cla == 0xA0 && ctx->usim_session) {
		/* TS 31.101 4.1: after a USIM session no GSM session */
		apdu->sw = SS_SW_ERR_CLA;
		apdu->lc = 0;
	} else if (apdu->hdr.cla == 0xA0) {
		/* the GSM interface of the SIM and the R-UIM, on the basic
		 * channel */
		used = run_2g(apdu);
	} else if ((ss_apdu_cla_strip(apdu->hdr.cla) & 0x70) == 0x00 && apdu->hdr.ins == TS_102_221_INS_GET_RESPONSE) {
		/* case 2 */
		used = APDU_HEADER_SIZE + 1;
		get_response(apdu);
	} else if ((ss_apdu_cla_strip(apdu->hdr.cla) & 0x80) == 0x00 &&
		   (apdu->hdr.ins == TS_102_221_INS_MANAGE_SECURE_CHANNEL ||
		    apdu->hdr.ins == TS_102_221_INS_TRANSACT_DATA)) {
		/* the secure channels belong to the card, also with an
		 * application selected */
		used = run_command(apdu);
	} else if (is_iso_envelope(apdu) && ss_applet_routes(apdu) &&
		   (used = ss_applet_dispatch_envelope(apdu)) != -2) {
		/* a part of an extended APDU over T=0 */
	} else if (ss_applet_routes(apdu)) {
		used = ss_applet_dispatch(apdu);
	} else if (apdu->ext_lc) {
		/* more than 256 bytes of data for a command of the card */
		apdu->sw = SS_SW_ERR_LENGTH;
		used = apdu->processed_bytes;
	} else {
		used = run_command(apdu);
	}

	if (apdu->lchan && used >= 0)
		ss_cat_re_after_apdu(ctx, apdu, adf_aid, adf_aid_len, btlv_complete);
	if (!ctx->usim_session && apdu->hdr.cla != 0xA0 && usim_on_a_channel(ctx))
		ctx->usim_session = true;
out:
	ctx->after_reset = false;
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
/* Longest complete APDU: header, extended Lc, data, extended Le */
#define MAX_EXT_REQUEST (APDU_HEADER_SIZE + 3 + SS_APDU_EXT_MAX + 3)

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
	bool resent = false;

	if (!response_buf_ok(response_buf_len))
		return 0;
	/* a complete APDU has at least CLA INS P1 P2 (case 1) */
	if (len < APDU_HEADER_SIZE) {
		SS_LOGP(SIFACE, LERROR, "ignoring short APDU: %s\n", ss_hexdump(request_buf, len));
		return put_sw(response_buf, 0, SS_SW_ERR_LENGTH);
	}
	if (len > MAX_EXT_REQUEST)
		len = MAX_EXT_REQUEST;

	apdu = ss_apdu_new(ctx);
	ss_apdu_parse_exhaustive(apdu, request_buf, len);

	for (;;) {
		le = apdu->le;
		apdu_transact(ctx, apdu);
		sw1 = apdu->sw >> 8;

		/* a long response to an extended Le that takes it: whole, when
		 * the caller has room (else in parts with GET RESPONSE) */
		if (apdu->ext_rsp && !apdu->ext_rsp_off && apdu->extended && apdu->ne >= apdu->ext_rsp_len &&
		    response_buf_len >= apdu->ext_rsp_len + 2) {
			memcpy(response_buf, apdu->ext_rsp, apdu->ext_rsp_len);
			out = put_sw(response_buf, apdu->ext_rsp_len, apdu->ext_sw);
			apdu->sw = apdu->ext_sw;
			ss_apdu_toss(apdu);
			return out;
		}

		/* response data that Le (00: 256) takes */
		if (apdu->lc == 0 && apdu->rsp_len && apdu->rsp_len <= (le ? le : 256u) &&
		    ss_sw_is_successful(apdu->sw))
			break;
		/* data with a warning, or with '92XX' of TRANSACT DATA, comes
		 * back with it: there is no T=0 exchange on this interface */
		if ((sw1 == 0x62 || sw1 == 0x63 || sw1 == 0x92) && apdu->rsp_len)
			break;

		if (sw1 == 0x6C && !resent) {
			/* the same command again with the right Le, once: a
			 * second '6Cxx' goes to the caller as it is */
			resent = true;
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
		} else if (sw1 == 0x9F) {
			/* the GSM interface: the terminal fetches the data with
			 * GET RESPONSE of class 'A0' itself (TS 51.011 9.4.1) */
			out = put_sw(response_buf, 0, apdu->sw);
			ss_apdu_toss(apdu);
			return out;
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

size_t ss_uicc_sc_inner(struct ss_context *ctx, const uint8_t *capdu, size_t len, uint8_t *out, size_t max)
{
	uint8_t req[MAX_EXT_REQUEST], rsp[sizeof(((struct ss_apdu *)0)->rsp) + 2];
	size_t n, req_len = len;

	if (len > sizeof(req) || max < 2)
		return 0;
	memcpy(req, capdu, len);
	ctx->sc_inner++;
	n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), req, &req_len);
	ctx->sc_inner--;
	if (n > max)
		n = 0;
	memcpy(out, rsp, n);
	return n;
}
