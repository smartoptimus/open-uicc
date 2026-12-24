/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAT commands of ETSI TS 102 221 11.2: TERMINAL PROFILE, ENVELOPE, FETCH,
 * TERMINAL RESPONSE.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_apdu;

int ss_uicc_cat_cmd_term_profile(struct ss_apdu *apdu);
int ss_uicc_cat_cmd_envelope(struct ss_apdu *apdu);
int ss_uicc_cat_cmd_fetch(struct ss_apdu *apdu);
int ss_uicc_cat_cmd_term_resp(struct ss_apdu *apdu);
/* After a successful UPDATE RECORD: a short message stored in EF.SMS
 * (TS 31.130 6.2, EVENT_FORMATTED_SMS_PP_UPD and _UNFORMATTED_SMS_PP_UPD) */
void ss_uicc_cat_sms_update(struct ss_apdu *apdu);

/* ENVELOPE (Geographical Location Reporting, 3GPP TS 31.111 'DD') for the
 * application that sent GEOGRAPHICAL LOCATION REQUEST (the Java Card
 * runtime, TS 31.130 8): the value of the template; a status word
 * ('9000'), -ENOENT when no request waits for it */
struct ss_context;
typedef int (*ss_uicc_cat_geo_fn)(struct ss_context *ctx, const uint8_t *env, size_t len);
void ss_uicc_cat_geo_set(ss_uicc_cat_geo_fn fn);
