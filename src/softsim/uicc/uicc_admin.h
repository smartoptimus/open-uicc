/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Administrative commands of ETSI TS 102 222 (V15.0.0, the same in later
 * releases): CREATE FILE, DELETE FILE, TERMINATE DF, TERMINATE EF,
 * TERMINATE CARD USAGE, RESIZE FILE. ACTIVATE/DEACTIVATE FILE are in
 * uicc_file_ops.c.
 */

#pragma once

#include <stdbool.h>

struct ss_apdu;

int ss_uicc_admin_cmd_create_file(struct ss_apdu *apdu);
int ss_uicc_admin_cmd_delete_file(struct ss_apdu *apdu);
int ss_uicc_admin_cmd_terminate_df(struct ss_apdu *apdu);
int ss_uicc_admin_cmd_terminate_ef(struct ss_apdu *apdu);
int ss_uicc_admin_cmd_terminate_card_usage(struct ss_apdu *apdu);
int ss_uicc_admin_cmd_resize_file(struct ss_apdu *apdu);

/*! True if TERMINATE CARD USAGE has terminated the card: then only STATUS
 *  is executed, every other command gets '6900' (TS 102 222 6.9). */
bool ss_uicc_admin_card_terminated(const struct ss_apdu *apdu);
