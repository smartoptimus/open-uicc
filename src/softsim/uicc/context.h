/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The state of one card.
 */

#pragma once

#include "cat_re.h"
#include "fileview_int.h"
#include "uicc_lchan.h"
#include "proactive.h"
#include "uicc_term_cap.h"
#include "fs_chg.h"

/* Context for one softsim instance. */
struct ss_context {
	/* basic logical channel (channel 0), always open */
	struct ss_lchan lchan;

	/* further logical channels 1 to SS_LCHAN_MAX - 1, allocated by MANAGE
	 * CHANNEL; NULL while closed */
	struct ss_lchan *lchan_ext[SS_LCHAN_MAX > 1 ? SS_LCHAN_MAX - 1 : 1];

	/* PIN security status, shared by all logical channels */
	struct ss_pin_state pin_state;

	/* context holding the state for proactive SIM commands */
	struct ss_proactive_ctx proactive;

	/* pointer to an array of size SS_FS_CHG_BUF_SIZE */
	uint8_t *fs_chg_filelist;

	/* File changes through this context are recorded in the associated
	 * file list */
	bool fs_chg_record;

	/* If true, then fs_chg_filelist is owned by a different context */
	bool fs_chg_is_borrowed;

	/* SUSPEND UICC (uicc_suspend.c): the stored state, with the resume
	 * token, kept over ss_reset(); also in EF A009 if the profile has it */
	bool is_suspended;
	uint8_t *suspend_state;
	size_t suspend_state_len;
	/* EF A009 was looked at since the last reset */
	bool suspend_probed;

	/* TERMINAL CAPABILITY since the last reset */
	struct ss_term_cap term_cap;

	/* a USIM session was activated since the last reset (TS 31.101 4.1):
	 * class 'A0' is not supported any more */
	bool usim_session;
	/* no command since the reset */
	bool after_reset;

	/* remote application management (TS 102 226 8): the commands come from
	 * a secured packet to the ISD's TAR, whose security replaces a secure
	 * channel session */
	bool remote_admin;
	/* the context of an SCP81 command session whose commands the secure
	 * channel of the security domain of registry record remote_sc_rec (-1
	 * the ISD) verifies (GP Amendment B 3.3.3.2 rule 1b) */
	bool remote_sc;
	int remote_sc_rec;
	/* the security domain of registry record remote_unwrap_rec (-1 the
	 * ISD) unwraps the SCP81 session of the commands */
	bool remote_unwrap;
	int remote_unwrap_rec;

	/* script chaining (TS 102 226 5.2.1.4): the context of the remote
	 * commands kept for the next script of the TAR, NULL for none */
	struct ss_context *remote_chain;
	uint8_t remote_chain_tar[3];
	/* the chain began with '11': its context is also in EF A010 and
	 * survives a reset */
	bool remote_chain_reset;

	/* the context of the card when this one runs remote commands */
	struct ss_context *remote_parent;

	/* the CAT Runtime Environment (cat_re.c) */
	struct ss_cat_re cat_re;

	/* the context of a file view of an application (fileview.c): its
	 * access domain decides the access conditions */
	struct ss_access_domain access_domain;

	/* CSIM (uicc_csim.c): temporary state, NULL until used */
	struct ss_csim *csim;

	/* the card's own BIP channel (bip.c), NULL while there is none, and
	 * a script of remote commands waiting for the result of a PUSH
	 * (uicc_remote_cmd.c) */
	struct ss_bip *bip;
	struct ss_ota_push *ota_push;
	/* the card's BIP channel of an SCP81 administration session, NULL
	 * while there is none; the session whose command goes out next */
	struct ss_bip *bip_agent;
	uint8_t bip_turn;
	/* an SCP81 administration session of the ISD (scp81.c), NULL for
	 * none */
	struct ss_scp81 *scp81;
	/* the TLS sessions SCP81 may resume (tls.h), NULL until the first;
	 * RAM, gone at a reset */
	struct ss_tls_cache *tls_cache;
	/* the APDU secure channels of TS 102 484 (uicc_sc.c), NULL until
	 * used; the depth of APDUs running inside one */
	struct ss_uicc_sc *sc;
	unsigned int sc_inner;
};

struct ss_context *ss_new_reporting_ctx(uint8_t *fs_chg_filelist);
