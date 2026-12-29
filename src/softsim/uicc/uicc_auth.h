/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE (ETSI TS 102 221 V17.4.0 11.1.16; 3GPP TS 31.102 7.1.2 for
 * the USIM, TS 31.103 7.1.2 for the ISIM) with MILENAGE.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

struct ss_apdu;
struct ss_lchan;
struct ss_milenage_result;

/* The application values of ss_uicc_auth_app() */
#define SS_AUTH_APP_USIM 0
#define SS_AUTH_APP_ISIM 1
/* the SIM's RUN GSM ALGORITHM (ss_uicc_auth_gsm only) */
#define SS_AUTH_APP_SIM 2

/* Security contexts of the ODD instruction code (P2 b3..b1, TS 31.102
 * 7.1.2) */
#define SS_AUTH_CTX_MBMS 0x05
#define SS_AUTH_CTX_LKE 0x06

int ss_uicc_auth_cmd_authenticate_even_fn(struct ss_apdu *apdu);

/* For the EAP clients of an application (uicc_eap.c): the application
 * active on the channel with the current directory in it and PIN1
 * satisfied (0, else a status word); an AKA run with its keys and SQN
 * (SS_MILENAGE_OK, _SYNC_FAILURE with res->auts, _MAC_FAILURE, _ERROR);
 * the GSM context (0 or -1) */
int ss_uicc_auth_app(const struct ss_lchan *lchan, int *app);
int ss_uicc_auth_aka(int app, const uint8_t rand[16], const uint8_t autn[16], struct ss_milenage_result *res);
int ss_uicc_auth_gsm(int app, const uint8_t rand[16], uint8_t sres[4], uint8_t kc[8]);
/* IK = f4K(RAND) with the keys of the application, AUTN not checked (the
 * MAC modification of GBA_U); 0 or -1 */
int ss_uicc_auth_ik(int app, const uint8_t rand[16], uint8_t ik[16]);
/* Whether a service of EF.UST is available in the USIM active on the
 * channel */
bool ss_uicc_auth_ust_service(const struct ss_lchan *lchan, unsigned int service);
