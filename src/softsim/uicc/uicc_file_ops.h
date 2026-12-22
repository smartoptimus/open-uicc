/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * File commands of ETSI TS 102 221 section 11.1 (uicc_file_ops.c).
 */

#pragma once

struct ss_apdu;

int ss_uicc_file_ops_cmd_status(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_read_binary(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_update_binary(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_read_record(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_update_record(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_search_record(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_increase(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_deactivate_file(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_activate_file(struct ss_apdu *apdu);
int ss_uicc_file_ops_cmd_select(struct ss_apdu *apdu);
