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
/* The FCP fcp of the BER-TLV EF at path as SELECT gives it (TS 102 221
 * 11.1.1.3.2): '80' the memory its objects use, in 'A5' the available
 * memory ('83'), the file details ('84') and the reserved size ('85');
 * NULL on error */
struct ss_buf *ss_uicc_btlv_fcp(const struct ss_list *path, const struct ss_buf *fcp);

/*! Prepare RESIZE FILE of the BER-TLV EF that is current on the channel of
 *  apdu to new_len bytes (ETSI TS 102 222 6.10). If the data objects do not
 *  fit: mode 0 (delete_all) deletes all of them, after aborting the transfers
 *  on this file on every channel; mode 1 refuses. The caller changes the size.
 *  \returns 0 or a status word ('6985' in mode 1). */
int ss_uicc_btlv_prepare_resize(struct ss_apdu *apdu, size_t new_len, bool delete_all);
