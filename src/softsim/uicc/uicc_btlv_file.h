/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "command.h"

struct ss_apdu;
struct ss_lchan;

int ss_uicc_btlv_cmd_retrieve_data(struct ss_apdu *apdu);
int ss_uicc_btlv_cmd_set_data(struct ss_apdu *apdu);
enum ss_command_case ss_uicc_btlv_retrieve_case(const struct ss_apdu *apdu);
void ss_uicc_btlv_abort(struct ss_lchan *lchan);

/*! Prepare RESIZE FILE of the BER-TLV EF that is current on the channel of
 *  apdu to new_len bytes (ETSI TS 102 222 6.10). If the data objects do not
 *  fit: mode 0 (delete_all) deletes all of them, after aborting the transfers
 *  on this file on every channel; mode 1 refuses. The caller changes the size.
 *  \returns 0 or a status word ('6985' in mode 1). */
int ss_uicc_btlv_prepare_resize(struct ss_apdu *apdu, size_t new_len, bool delete_all);
