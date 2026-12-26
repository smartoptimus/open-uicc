/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SUSPEND UICC, ETSI TS 102 221 11.1.22 and 14.5.6.
 *
 * - SUSPEND (P1 '00'): the terminal proposes a minimum and a maximum
 *   duration (each a time unit '00'-'04' and a count). The card accepts the
 *   maximum (or the lower one of the applications), stores its state with an 8 byte resume token from the random
 *   source (ss_utils_random()) and answers with the duration and the token.
 *   It refuses with '6985' while a proactive command is pending or a secure
 *   channel (SCP03) is open, without a random source, and if the state does
 *   not fit.
 * - The applications take part (TS 102 241 10.2, ss_applet_suspend()): they
 *   may refuse ('9864') or lower the maximum, and keep their state over the
 *   resets until RESUME; the state of a discarded suspension is lost.
 * - RESUME (P1 '01'): '9000' and the state is restored if the token
 *   matches, '6982' if not, '6985' without a stored state. The stored state
 *   is deleted after RESUME whatever the result, so a token cannot be
 *   guessed by trying.
 * - Until RESUME, only SELECT (P1 not '04'), READ BINARY, READ RECORD,
 *   TERMINAL CAPABILITY (and GET RESPONSE for their data) keep the stored
 *   state; any other command deletes it (ss_uicc_suspend_check_cmd()).
 *
 * The stored state: for each open logical channel the current file, the
 * active ADF (as FIDs from the MF on), the current record and the selected
 * application; the PIN verification status; whether CAT is enabled and the
 * TERMINAL PROFILE. It is kept in the context, where it survives ss_reset(),
 * and, if the profile has the transparent EF A009 under the MF, also there,
 * so that the card can be resumed after the host lost its RAM.
 */

#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include "command.h"
#include "sw.h"
#include "apdu.h"
#include "context.h"
#include "fs.h"
#include "proactive.h"
#include "applet.h"
#include "uicc_lchan.h"
#include "utils.h"
#include "uicc_ins.h"
#include "uicc_suspend.h"
#include "crypto/ss_aes.h"

/* Without the default implementations, the host provides the random source;
 * a build without one cannot suspend. (A weak reference would not pull the
 * default implementation out of the static library, so it is only weak
 * there.) */
#ifdef SS_RANDOM_FROM_HOST
int ss_utils_random(uint8_t *buf, size_t len) __attribute__((weak));
#define HAVE_RANDOM() (ss_utils_random != NULL)
#else
#define HAVE_RANDOM() 1
#endif

#define STATE_FID 0xA009
#define TOKEN_LEN 8
#define MAX_DEPTH 8

/* Layout of the stored state (all lengths in bytes):
 *   magic "SUS" (3) | version (1) | resume token (8) | PIN state (64:
 *   verified PINs, PINs with a failed CVM comparison) |
 *   CAT enabled (1) | TERMINAL PROFILE (39) | number of channels (1)
 * then for each open channel:
 *   number (1) | current record (1) | depth (1) | FIDs (4 each) of the
 *   current file | depth (1) | FIDs of the active ADF | AID length (1) |
 *   AID of the selected application */
static const uint8_t magic[4] = { 'S', 'U', 'S', 2 };
#define PIN_STATE_LEN sizeof(struct ss_pin_state)
#define HDR_LEN (4 + TOKEN_LEN + PIN_STATE_LEN + 1 + 39 + 1)
#define CHANNEL_MAX_LEN (1 + 1 + 1 + 4 * MAX_DEPTH + 1 + 4 * MAX_DEPTH + 1 + SS_APPLET_AID_MAX)
#define STATE_MAX_LEN (HDR_LEN + SS_LCHAN_MAX * CHANNEL_MAX_LEN)

/* ------------------------------------------------------------------------
 * EF A009
 * ---------------------------------------------------------------------- */

/* Select EF A009; returns its size, 0 if the profile has none */
static size_t state_ef(struct ss_list *path)
{
	ss_fs_init(path);
	if (ss_fs_select(path, STATE_FID) < 0)
		return 0;
	return ss_storage_get_file_len(path);
}

static int state_ef_write(const uint8_t *data, size_t len)
{
	struct ss_list path;
	size_t size = state_ef(&path);
	int rc = 0;

	if (size) {
		if (len > size)
			rc = -1;
		else
			rc = ss_storage_write_file(&path, data, 0, len) < 0 ? -1 : 0;
	}
	ss_path_reset(&path);
	return rc;
}

/* ------------------------------------------------------------------------
 * Stored state
 * ---------------------------------------------------------------------- */

/* The applications (TS 102 241 10.2) */
static bool apps(enum ss_applet_suspend_phase phase, uint8_t min_unit, uint8_t min_value, uint8_t *unit, uint8_t *value)
{
#ifndef CONFIG_DISABLE_GP
	return ss_applet_suspend(phase, min_unit, min_value, unit, value);
#else
	(void)phase;
	(void)min_unit;
	(void)min_value;
	(void)unit;
	(void)value;
	return true;
#endif
}

static void apps_tell(enum ss_applet_suspend_phase phase)
{
	uint8_t u = 0, v = 0;

	apps(phase, 0, 0, &u, &v);
}

static void discard_state(struct ss_context *ctx, bool tell)
{
	static const uint8_t none[sizeof(magic)] = { 0 };

	/* the applications lose their suspended state too */
	if (ctx->is_suspended && tell)
		apps_tell(SS_APPLET_SUSPEND_DISCARD);
	if (ctx->suspend_state) {
		ss_memzero(ctx->suspend_state, ctx->suspend_state_len);
		SS_FREE(ctx->suspend_state);
	}
	ctx->suspend_state = NULL;
	ctx->suspend_state_len = 0;
	if (ctx->is_suspended)
		state_ef_write(none, sizeof(none));
	ctx->is_suspended = false;
}

static void discard(struct ss_context *ctx)
{
	discard_state(ctx, true);
}

static bool state_valid(const uint8_t *state, size_t len)
{
	return len >= HDR_LEN && memcmp(state, magic, sizeof(magic)) == 0;
}

/* After a reset, look once whether EF A009 holds a stored state (the host
 * may have lost its RAM since SUSPEND) */
static void probe(struct ss_context *ctx)
{
	struct ss_list path;
	struct ss_buf *buf;
	size_t size;

	if (ctx->suspend_probed)
		return;
	ctx->suspend_probed = true;
	if (ctx->suspend_state)
		return;

	size = state_ef(&path);
	if (size >= HDR_LEN) {
		buf = ss_storage_read_file(&path, 0, size);
		if (buf && state_valid(buf->data, buf->len)) {
			ctx->suspend_state = SS_ALLOC_N(buf->len);
			if (ctx->suspend_state) {
				memcpy(ctx->suspend_state, buf->data, buf->len);
				ctx->suspend_state_len = buf->len;
				ctx->is_suspended = true;
			}
		}
		if (buf) {
			ss_memzero(buf->data, buf->len);
			ss_buf_free(buf);
		}
	}
	ss_path_reset(&path);
}

static struct ss_lchan *lchan_by_nr(struct ss_context *ctx, unsigned int nr)
{
	if (nr == 0)
		return &ctx->lchan;
	return nr < SS_LCHAN_MAX ? ctx->lchan_ext[nr - 1] : NULL;
}

static size_t put_path(uint8_t *out, const struct ss_list *path)
{
	uint32_t fids[MAX_DEPTH];
	int n = ss_uicc_lchan_path_fids(path, fids, MAX_DEPTH);
	size_t len = 0;
	int i;

	if (n < 0)
		return 0;
	out[len++] = n;
	for (i = 0; i < n; i++) {
		out[len++] = fids[i] >> 24;
		out[len++] = fids[i] >> 16;
		out[len++] = fids[i] >> 8;
		out[len++] = fids[i];
	}
	return len;
}

/* Serialise the state of the card; returns its length, 0 on error */
static size_t save(struct ss_context *ctx, uint8_t *out, const uint8_t token[TOKEN_LEN])
{
	struct ss_lchan *lchan;
	size_t len = 0, n;
	unsigned int nr, channels = 0;

	memcpy(out, magic, sizeof(magic));
	len += sizeof(magic);
	memcpy(out + len, token, TOKEN_LEN);
	len += TOKEN_LEN;
	memcpy(out + len, &ctx->pin_state, PIN_STATE_LEN);
	len += PIN_STATE_LEN;
	out[len++] = ctx->proactive.enabled;
	memcpy(out + len, ctx->proactive.term_profile, 39);
	len += 39;
	len++; /* number of channels, below */

	for (nr = 0; nr < SS_LCHAN_MAX; nr++) {
		lchan = lchan_by_nr(ctx, nr);
		if (!lchan)
			continue;
		out[len++] = nr;
		out[len++] = lchan->current_record;
		n = put_path(out + len, &lchan->fs_path);
		if (!n)
			return 0;
		len += n;
		n = put_path(out + len, &lchan->adf_path);
		if (!n)
			return 0;
		len += n;
		if (lchan->applet) {
			out[len++] = lchan->applet->aid_len;
			memcpy(out + len, lchan->applet->aid, lchan->applet->aid_len);
			len += lchan->applet->aid_len;
		} else {
			out[len++] = 0;
		}
		channels++;
	}
	out[HDR_LEN - 1] = channels;
	return len;
}

static int get_path(const uint8_t *in, size_t avail, uint32_t *fids, size_t *n, size_t *used)
{
	size_t i;

	if (avail < 1 || in[0] > MAX_DEPTH || avail < 1 + 4u * in[0])
		return -1;
	*n = in[0];
	for (i = 0; i < *n; i++)
		fids[i] = ((uint32_t)in[1 + 4 * i] << 24) | ((uint32_t)in[2 + 4 * i] << 16) |
			  ((uint32_t)in[3 + 4 * i] << 8) | in[4 + 4 * i];
	*used = 1 + 4 * *n;
	return 0;
}

/* Select an application again on a restored channel */
static int reselect_applet(struct ss_context *ctx, struct ss_lchan *lchan, const uint8_t *aid, size_t aid_len)
{
	struct ss_apdu *apdu = SS_ALLOC(struct ss_apdu);
	int rc;

	if (!apdu)
		return -1;
	memset(apdu, 0, sizeof(*apdu));
	apdu->ctx = ctx;
	apdu->lchan = lchan;
	apdu->hdr.ins = TS_102_221_INS_SELECT_FILE;
	apdu->hdr.p1 = 0x04;
	apdu->hdr.p2 = 0x0C;
	apdu->lc = aid_len;
	memcpy(apdu->cmd, aid, aid_len);
	rc = ss_applet_select(apdu);
	ss_apdu_free(apdu);
	return rc == 0 ? 0 : -1;
}

/* Restore the state of the card from a stored state */
static int restore(struct ss_context *ctx, const uint8_t *state, size_t len)
{
	uint32_t fs_fids[MAX_DEPTH], adf_fids[MAX_DEPTH];
	size_t pos = HDR_LEN, fs_n, adf_n, used;
	unsigned int i, channels = state[HDR_LEN - 1];
	uint8_t nr, record, aid_len;

	ss_uicc_lchan_reset(ctx);
	for (i = 0; i < channels; i++) {
		if (pos + 2 > len)
			return -1;
		nr = state[pos++];
		record = state[pos++];
		if (get_path(state + pos, len - pos, fs_fids, &fs_n, &used) < 0)
			return -1;
		pos += used;
		if (get_path(state + pos, len - pos, adf_fids, &adf_n, &used) < 0)
			return -1;
		pos += used;
		if (pos >= len || state[pos] > SS_APPLET_AID_MAX || pos + 1 + state[pos] > len)
			return -1;
		aid_len = state[pos++];
		if (ss_uicc_lchan_restore(ctx, nr, fs_fids, fs_n, adf_fids, adf_n, record) < 0)
			return -1;
		if (aid_len && reselect_applet(ctx, lchan_by_nr(ctx, nr), state + pos, aid_len) < 0)
			return -1;
		pos += aid_len;
	}
	memcpy(&ctx->pin_state, state + 4 + TOKEN_LEN, PIN_STATE_LEN);
	ctx->proactive.enabled = state[4 + TOKEN_LEN + PIN_STATE_LEN];
	memcpy(ctx->proactive.term_profile, state + 4 + TOKEN_LEN + PIN_STATE_LEN + 1, 39);
	return 0;
}

/* ------------------------------------------------------------------------
 * Commands
 * ---------------------------------------------------------------------- */

/* SUSPEND, TS 102 221 11.1.22.2 */
static int suspend(struct ss_apdu *apdu)
{
	struct ss_context *ctx = apdu->ctx;
	uint8_t token[TOKEN_LEN], unit, value;
	uint8_t *state;
	size_t len;

	if (apdu->lc != 4)
		return SS_SW_ERR_LENGTH;
	/* time units: seconds, minutes, hours, days, ten days */
	if (apdu->cmd[0] > 0x04 || apdu->cmd[2] > 0x04)
		return SS_SW_ERR_DATA;

	/* A new suspension replaces a stored one */
	discard(ctx);

	if (!ss_proactive_rts(ctx) || ss_gp_secure_channel_open(ctx)) {
		SS_LOGP(SUICC, LERROR, "cannot suspend: proactive command pending or secure channel open\n");
		return SS_SW_ERR_CONDITIONS;
	}
	if (!HAVE_RANDOM() || ss_utils_random(token, sizeof(token)) != 0) {
		SS_LOGP(SUICC, LERROR, "cannot suspend: no random source for the resume token\n");
		return SS_SW_ERR_CONDITIONS;
	}
	/* the applications may refuse or ask for less than the maximum
	 * proposed (TS 102 241 10.2.2.2), then they are told */
	unit = apdu->cmd[2];
	value = apdu->cmd[3];
	if (!apps(SS_APPLET_SUSPEND_REQUEST, apdu->cmd[0], apdu->cmd[1], &unit, &value)) {
		SS_LOGP(SUICC, LINFO, "suspension refused by an application\n");
		ss_memzero(token, sizeof(token));
		return SS_SW_SUSPEND_REFUSED;
	}
	apps(SS_APPLET_SUSPEND_OPERATION, apdu->cmd[0], apdu->cmd[1], &unit, &value);

	state = SS_ALLOC_N(STATE_MAX_LEN);
	if (!state)
		return SS_SW_ERR_CONDITIONS;
	len = save(ctx, state, token);
	if (!len || state_ef_write(state, len) < 0) {
		SS_LOGP(SUICC, LERROR, "cannot suspend: state not stored\n");
		apps_tell(SS_APPLET_SUSPEND_DISCARD);
		ss_memzero(state, STATE_MAX_LEN);
		SS_FREE(state);
		ss_memzero(token, sizeof(token));
		return SS_SW_ERR_CONDITIONS;
	}
	ctx->suspend_state = state;
	ctx->suspend_state_len = len;
	ctx->is_suspended = true;

	/* the maximum duration proposed by the terminal, or the lower one of
	 * the applications */
	apdu->rsp[0] = unit;
	apdu->rsp[1] = value;
	memcpy(apdu->rsp + 2, token, sizeof(token));
	apdu->rsp_len = 2 + sizeof(token);
	ss_memzero(token, sizeof(token));
	return 0;
}

/* RESUME, TS 102 221 11.1.22.3 */
static int resume(struct ss_apdu *apdu)
{
	struct ss_context *ctx = apdu->ctx;
	uint8_t *state;
	size_t len;
	int mismatch, rc;

	if (apdu->lc != TOKEN_LEN)
		return SS_SW_ERR_LENGTH;
	if (!ctx->is_suspended || !ctx->suspend_state)
		return SS_SW_ERR_CONDITIONS;

	/* The stored state is deleted whatever the result: take it over; the
	 * applications keep theirs until the result is known */
	state = ctx->suspend_state;
	len = ctx->suspend_state_len;
	ctx->suspend_state = NULL;
	ctx->suspend_state_len = 0;
	apps_tell(SS_APPLET_RESUME_BEGIN);
	discard_state(ctx, false);

	mismatch = ss_ct_memcmp(apdu->cmd, state + sizeof(magic), TOKEN_LEN);
	rc = 0;
	if (mismatch) {
		SS_LOGP(SUICC, LERROR, "RESUME with a wrong token, stored state discarded\n");
		rc = SS_SW_ERR_SECURITY_STATUS;
	} else if (restore(ctx, state, len) < 0) {
		SS_LOGP(SUICC, LERROR, "RESUME: stored state could not be restored\n");
		ss_uicc_lchan_reset(ctx);
		rc = SS_SW_ERR_UNKNOWN;
	}
	/* the applications are told, or lose their state */
	apps_tell(rc ? SS_APPLET_SUSPEND_DISCARD : SS_APPLET_RESUME_END);
	ss_memzero(state, len);
	SS_FREE(state);
	return rc;
}

/* SUSPEND UICC, TS 102 221 11.1.22 */
int ss_uicc_suspend_cmd(struct ss_apdu *apdu)
{
	if (apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	/* RESUME replaces the logical channels: the basic channel only */
	if (apdu->lchan->nr != 0)
		return SS_SW_ERR_LCHAN_NOT_SUPPORTED;
	switch (apdu->hdr.p1) {
	case 0x00:
		return suspend(apdu);
	case 0x01:
		return resume(apdu);
	default:
		return SS_SW_ERR_P1P2;
	}
}

/*! Before a command is processed: look for a state stored before a power
 *  loss, and while the card is suspended, let a command other than those
 *  allowed before RESUME delete the stored state (TS 102 221 11.1.22.3.2). */
void ss_uicc_suspend_check_cmd(struct ss_context *ctx, const struct ss_apdu *apdu)
{
	uint8_t ins = apdu->hdr.ins;

	probe(ctx);
	if (!ctx->is_suspended)
		return;
	if ((ins == TS_102_221_INS_SELECT_FILE && apdu->hdr.p1 != 0x04) || ins == TS_102_221_INS_READ_BINARY ||
	    ins == TS_102_221_INS_READ_RECORD || ins == TS_102_221_INS_TERMINAL_CAPABILITY ||
	    ins == TS_102_221_INS_GET_RESPONSE || ins == TS_102_221_INS_SUSPEND_UICC)
		return;
	SS_LOGP(SUICC, LINFO, "command %02x before RESUME, stored state discarded\n", ins);
	discard(ctx);
}

/*! A reset: the stored state stays; EF A009 is looked at again. */
void ss_uicc_suspend_reset(struct ss_context *ctx)
{
	ctx->suspend_probed = false;
}

/*! The context is freed */
void ss_uicc_suspend_free(struct ss_context *ctx)
{
	if (ctx->suspend_state) {
		ss_memzero(ctx->suspend_state, ctx->suspend_state_len);
		SS_FREE(ctx->suspend_state);
	}
	ctx->suspend_state = NULL;
}
