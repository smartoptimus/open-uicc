/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SUSPEND UICC (ETSI TS 102 221 11.1.22), see uicc_suspend.c.
 */

#pragma once

struct ss_apdu;
struct ss_context;

int ss_uicc_suspend_cmd(struct ss_apdu *apdu);
void ss_uicc_suspend_check_cmd(struct ss_context *ctx, const struct ss_apdu *apdu);
void ss_uicc_suspend_reset(struct ss_context *ctx);
void ss_uicc_suspend_free(struct ss_context *ctx);
