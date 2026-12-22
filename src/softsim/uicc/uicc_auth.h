/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE (ETSI TS 102 221 V17.4.0 11.1.16; 3GPP TS 31.102 7.1.2 for
 * the USIM, TS 31.103 7.1.2 for the ISIM) with MILENAGE.
 */

#pragma once

struct ss_apdu;

int ss_uicc_auth_cmd_authenticate_even_fn(struct ss_apdu *apdu);
