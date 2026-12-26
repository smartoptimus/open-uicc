/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The proactive channel, see proactive.h.
 */

#include <assert.h>
#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "context.h"
#include "bip.h"
#include "cat_re.h"
#include "ctlv.h"
#include "proactive.h"
#include "uicc_refresh.h"

/* Polls after FETCH until the TERMINAL RESPONSE counts as lost */
#define MAX_POLL_CYCLES 30

#ifndef CONFIG_DISABLE_SMS
static const struct ss_proactive_task tasks[] = {
	{ .name = "SM QUEUE", .handler = ss_uicc_sms_tx_poll },
	{ .name = "USSD", .handler = ss_uicc_ussd_tx_poll },
	{ .name = "REFRESH", .handler = ss_uicc_refresh_poll },
	{ .name = "BIP", .handler = ss_bip_poll },
};
#endif

/* Handler for a command put without one: log the result */
static void log_response(struct ss_context *ctx, uint8_t *resp_data, uint8_t resp_data_len)
{
	(void)ctx;
	ss_proactive_get_rc(resp_data, resp_data_len, SPROACT);
}

void ss_proactive_poll(struct ss_context *ctx)
{
	struct ss_proactive_ctx *pc = &ctx->proactive;
	term_resp_cb cb;
#ifndef CONFIG_DISABLE_SMS
	size_t i;

	for (i = 0; i < SS_ARRAY_SIZE(tasks); i++)
		tasks[i].handler(ctx);
#endif
	/* system proactive commands and PROACTIVE_HANDLER_AVAILABLE */
	ss_cat_re_poll(ctx);

	/* the wait for the response starts when the command is fetched */
	if (!pc->term_resp_cb || pc->data_len)
		return;
	if (pc->term_resp_poll_ctr < MAX_POLL_CYCLES) {
		pc->term_resp_poll_ctr++;
		return;
	}
	SS_LOGP(SPROACT, LINFO, "no TERMINAL RESPONSE after %u polls, command given up\n", pc->term_resp_poll_ctr);
	cb = pc->term_resp_cb;
	ss_proactive_reset(ctx);
	cb(ctx, NULL, 0);
}

bool ss_proactive_rts(const struct ss_context *ctx)
{
	return !ctx->proactive.data_len && !ctx->proactive.term_resp_cb;
}

int ss_proactive_put(struct ss_context *ctx, term_resp_cb term_resp_cb, const uint8_t *data, size_t len)
{
	struct ss_proactive_ctx *pc = &ctx->proactive;
	size_t hdr = len > 0x7F ? 3 : 2;

	assert(data && len > 0);
	if (!ss_proactive_rts(ctx)) {
		SS_LOGP(SPROACT, LERROR, "a proactive command is still pending\n");
		return -EBUSY;
	}
	/* '91 XX' can announce at most 255 bytes (TS 102 221 10.2.1.1) */
	if (hdr + len > 0xFF) {
		SS_LOGP(SPROACT, LERROR, "proactive command of %zu bytes too long for FETCH\n", len);
		return -EINVAL;
	}
	pc->data[0] = TS_101_220_IEI_PROACTIVE_CMD;
	if (hdr == 3)
		pc->data[1] = 0x81;
	pc->data[hdr - 1] = (uint8_t)len;
	memcpy(pc->data + hdr, data, len);
	pc->data_len = (uint8_t)(hdr + len);
	pc->term_resp_cb = term_resp_cb ? term_resp_cb : log_response;
	pc->term_resp_poll_ctr = 0;
	return 0;
}

void ss_proactive_reset(struct ss_context *ctx)
{
	memset(ctx->proactive.data, 0, sizeof(ctx->proactive.data));
	ctx->proactive.data_len = 0;
	ctx->proactive.term_resp_cb = NULL;
	ctx->proactive.term_resp_poll_ctr = 0;
}

int ss_proactive_get_rc(const uint8_t *resp_data, uint8_t resp_data_len, enum log_subsys log_subsys)
{
	struct ss_list *objects;
	struct cmp_tlv_ie *result;
	int rc = -EINVAL;

	if (!resp_data) {
		SS_LOGP(log_subsys, LINFO, "no TERMINAL RESPONSE\n");
		return -EINVAL;
	}
	objects = ss_ctlv_decode(resp_data, resp_data_len);
	result = ss_ctlv_get_ie_minlen(objects, TS_101_220_IEI_RESULT, 1);
	if (result)
		rc = result->value->data[0];
	else
		SS_LOGP(log_subsys, LERROR, "TERMINAL RESPONSE without a result: %s\n",
			ss_hexdump(resp_data, resp_data_len));
	SS_LOGP(log_subsys, LDEBUG, "TERMINAL RESPONSE, general result %d\n", rc);
	ss_ctlv_free(objects);
	return rc;
}

bool ss_proactive_term_prof_bit(const struct ss_context *ctx, size_t byte_idx, uint8_t bit_idx)
{
	assert(byte_idx >= 1 && byte_idx <= sizeof(ctx->proactive.term_profile));
	assert(bit_idx >= 1 && bit_idx <= 8);
	return (ctx->proactive.term_profile[byte_idx - 1] >> (bit_idx - 1)) & 1;
}
