/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Access domains of the installed applications (fileview.c).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* One record per record of the application registry (SS_GP_REGISTRY_FID) */
#define SS_ACCESS_DOMAIN_FID 0xA00D
#define SS_ACCESS_DOMAIN_REC_LEN 88

/* Access domain parameter (TS 102 226 8.2.1.3.2.5.1) */
#define SS_ADP_FULL 0x00
#define SS_ADP_UICC 0x02
#define SS_ADP_NONE 0xFF

/* The access domain of a view's context, used by access.c in place of the
 * PIN states */
struct ss_access_domain {
	bool on;
	uint8_t adp;
	uint8_t add[3];
};

/* INSTALL [for install]: the access parameters of the install parameter
 * field; a status word */
uint16_t ss_fv_install_check(const uint8_t *params, size_t len);
uint16_t ss_fv_install(int idx, const uint8_t *params, size_t len);
/* DELETE of the application */
void ss_fv_uninstall(int idx);
