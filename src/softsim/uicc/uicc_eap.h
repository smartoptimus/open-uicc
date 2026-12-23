/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * EAP clients of the UICC applications (ETSI TS 102 310): EAP-SIM (RFC
 * 4186), EAP-AKA (RFC 4187) and EAP-AKA' (RFC 9048) in the DF_EAPs that
 * EF.DIR names for an application, AUTHENTICATE with the EVEN and the ODD
 * instruction code.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "command.h"

struct ss_apdu;
struct ss_lchan;

/* Whether the current directory of the channel is a DF_EAP of its active
 * application; *type (may be NULL) gets the EAP type */
bool ss_uicc_eap_current(const struct ss_lchan *lchan, uint8_t *type);

/* AUTHENTICATE in a DF_EAP; odd: the ODD instruction code with its
 * chaining (TS 102 221 11.1.16) */
int ss_uicc_eap_cmd_authenticate(struct ss_apdu *apdu, bool odd);
int ss_uicc_eap_cmd_authenticate_odd(struct ss_apdu *apdu);
/* The case of an ODD AUTHENTICATE: data blocks are case 3, response
 * blocks case 2 */
enum ss_command_case ss_uicc_eap_authenticate_odd_case(const struct ss_apdu *apdu);

/* The EAP client state of a channel ends (SELECT of an application, the
 * channel closed) */
void ss_uicc_eap_free(struct ss_lchan *lchan);
