/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The proactive channel of the UICC (ETSI TS 102 221 7.4.2, TS 102 223):
 * one proactive command at a time is offered with '91 XX', fetched with
 * FETCH and answered with TERMINAL RESPONSE. Tasks (the SMS queue,
 * REFRESH) put their commands when the channel is free.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include "uicc_refresh.h"
#include "uicc_sms_rx.h"
#include "uicc_sms_tx.h"

struct ss_context;
struct ss_apdu;

/* Called with the TERMINAL RESPONSE data, or NULL when none came */
typedef void (*term_resp_cb)(struct ss_context *ctx, uint8_t *resp_data, uint8_t resp_data_len);

/* BER-TLV templates of CAT (TS 101 220 7.2) */
enum ss_proactive_cat_templates {
	TS_101_220_IEI_PROACTIVE_CMD = 0xD0,
	TS_101_220_IEI_SMS_PP_DWNLD = 0xD1,
	TS_101_220_IEI_EVENT_DWNLD = 0xD6,
};

/* COMPREHENSION-TLV data objects (TS 101 220 7.2, TS 102 223 8) */
enum ss_proactive_cat_data_obj {
	TS_101_220_IEI_CMD_DETAILS = 0x01,
	TS_101_220_IEI_DEV_ID = 0x02,
	TS_101_220_IEI_RESULT = 0x03,
	TS_101_220_IEI_SMS_TPDU = 0x0B,
	TS_101_220_IEI_FILE_LST_OR_CAT_SERV_LST = 0x12,
};

/* Types of command (TS 102 223 9.4) */
enum ss_proactive_type_of_cmd {
	TS_102_223_TOC_REFRESH = 0x01,
	TS_102_223_TOC_SEND_SHORT_MESSAGE = 0x13,
};

/* A proactive task, polled after each command */
struct ss_proactive_task {
	const char *name;
	void (*handler)(struct ss_context *ctx);
};

/* State of the proactive channel */
struct ss_proactive_ctx {
	/* set by TERMINAL PROFILE */
	bool enabled;
	/* TERMINAL PROFILE: the 39 bytes of TS 102 223 V18.3.0 5.2 */
	uint8_t term_profile[39];
	/* the command (template 'D0') waiting for FETCH */
	uint8_t data[256];
	uint8_t data_len;
	/* handler of the TERMINAL RESPONSE of the command, NULL when none */
	term_resp_cb term_resp_cb;
	/* polls since the command was fetched */
	unsigned int term_resp_poll_ctr;
#ifndef CONFIG_DISABLE_SMS
	struct ss_uicc_sms_rx_state sms_rx_state;
	struct ss_uicc_sms_tx_state sms_tx_state;
	struct ss_uicc_refresh_state refresh_state;
#endif
};

/* Poll the tasks; give up on a TERMINAL RESPONSE that does not come */
void ss_proactive_poll(struct ss_context *ctx);
/* Whether a new command can be put */
bool ss_proactive_rts(const struct ss_context *ctx);
/* Put a command: data is the content of template 'D0' (COMPREHENSION-TLV).
 * term_resp_cb NULL: the response is only logged. 0, -EBUSY, -EINVAL. */
int ss_proactive_put(struct ss_context *ctx, term_resp_cb term_resp_cb, const uint8_t *data, size_t len);
/* Drop the pending command */
void ss_proactive_reset(struct ss_context *ctx);
/* General result of a TERMINAL RESPONSE (TS 102 223 8.12), -EINVAL when
 * there is none */
int ss_proactive_get_rc(const uint8_t *resp_data, uint8_t resp_data_len, enum log_subsys log_subsys);
/* Bit of TERMINAL PROFILE, both counted from 1 as in TS 102 223 5.2 */
bool ss_proactive_term_prof_bit(const struct ss_context *ctx, size_t byte_idx, uint8_t bit_idx);

/* General results (TS 102 223 8.12): '0X' and '1X' performed, '2X' worth
 * another try, '3X' and above failing again; no result at all (negative)
 * is tried again */
static inline bool ss_proactive_rc_performed(int rc)
{
	return rc >= 0x00 && rc < 0x20;
}

static inline bool ss_proactive_rc_retry(int rc)
{
	return rc < 0 || (rc >= 0x20 && rc < 0x30);
}
