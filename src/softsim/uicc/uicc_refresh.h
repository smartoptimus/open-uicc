/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * REFRESH (ETSI TS 102 223 6.4.7) for the files that remote commands
 * changed, and the reset of the location files after a remote change of
 * EF.IMSI (3GPP TS 31.111 6.4.7.1).
 */

#pragma once

#include <stdbool.h>
#include "fs_chg.h"

struct ss_context;

enum ss_uicc_refresh_states {
	/* nothing to announce */
	SS_REFRESH_READY = 0x00,
	/* a REFRESH has to be put */
	SS_REFRESH_PENDING = 0x01,
	/* put, waiting for its TERMINAL RESPONSE */
	SS_REFRESH_TRANSIT = 0x02,
};

struct ss_uicc_refresh_state {
	/* files announced by the REFRESH in progress */
	uint8_t filelist[SS_FS_CHG_BUF_SIZE];
	enum ss_uicc_refresh_states state;
	unsigned int retry_counter;
	/* EF.IMSI changed: reset the location files when the session ends */
	bool loci_reset_pending;
};

/* Proactive task: announce the changed files */
void ss_uicc_refresh_poll(struct ss_context *ctx);
/* End of the card session (reset or end of the context) */
void ss_uicc_refresh_session_end(struct ss_context *ctx);
