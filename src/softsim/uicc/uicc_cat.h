/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAT commands of ETSI TS 102 221 11.2: TERMINAL PROFILE, ENVELOPE, FETCH,
 * TERMINAL RESPONSE.
 */

#pragma once

struct ss_apdu;

int ss_uicc_cat_cmd_term_profile(struct ss_apdu *apdu);
int ss_uicc_cat_cmd_envelope(struct ss_apdu *apdu);
int ss_uicc_cat_cmd_fetch(struct ss_apdu *apdu);
int ss_uicc_cat_cmd_term_resp(struct ss_apdu *apdu);
