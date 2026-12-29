/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Logical channels and the PIN security status, see uicc_lchan.c.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <open-uicc/softsim/list.h>
#include "uicc_sms_rx.h"
struct ss_context;
struct ss_apdu;
struct ss_applet_session;

/*! Number of logical channels, the basic channel included.
 *
 * ETSI TS 102 221 11.1.17: without the terminal capability that announces
 * extended logical channels the UICC opens at most 3 channels besides the
 * basic one, so 4 is the default. Up to 20 (channels 0 to 19) are possible. */
#ifndef SS_LCHAN_MAX
#define SS_LCHAN_MAX 4
#endif
#if SS_LCHAN_MAX < 1 || SS_LCHAN_MAX > 20
#error "SS_LCHAN_MAX must be between 1 and 20"
#endif

/*! Security status of the PINs. It is shared by all logical channels: a PIN
 * verified on one channel is verified on all of them (TS 102 221 9.4). */
struct ss_pin_state {
	/* Verified PINs, one bit for each of the 256 one-byte key references (TS 102 221 table 9.3).
	 * Access only through ss_uicc_lchan_pin_set()/ss_uicc_lchan_pin_bit() below. */
	uint8_t verified[32];
	/* PINs with a failed comparison through the CVM interface of the
	 * GlobalPlatform Card API since the last good one (the CVM state
	 * INVALID_SUBMISSION, uicc_pin.c), same coding */
	uint8_t submitted[32];
};

/*! Tag pointer of a BER-TLV EF (ETSI TS 102 221 11.3): the state of a
 *  RETRIEVE DATA or SET DATA transfer that spans several blocks. */
/* operation of a tag pointer */
enum ss_btlv_op {
	SS_BTLV_OP_NONE = 0,
	SS_BTLV_OP_RETRIEVE,
	SS_BTLV_OP_SET,
};

struct ss_btlv_tag_pointer {
	/* SS_BTLV_OP_NONE, _RETRIEVE or _SET (see uicc_btlv_file.c) */
	uint8_t op;
	/* the transfer is the list of tags (RETRIEVE DATA with tag '5C') */
	bool tag_list;
	/* SET DATA: all declared value bytes have arrived */
	bool complete;
	/* the last RETRIEVE/SET DATA on this channel ended in an error */
	bool last_error;
	uint32_t tag;
	/* offset of the data object in the file */
	size_t obj_off;
	/* RETRIEVE DATA: bytes to deliver; SET DATA: declared value length */
	size_t total;
	/* bytes delivered or received so far, and where the last block began */
	size_t done;
	size_t last_start;
	/* file the transfer belongs to; it is aborted when another file is
	 * current */
	struct ss_list path;
};

/*! Logical channel through which we communicate with an external application */
struct ss_uicc_eap;
struct ss_uicc_auth_odd;

struct ss_lchan {
	/* Number of the lchan */
	uint8_t nr;

	/* PIN security status, owned by the context and shared by its channels */
	struct ss_pin_state *pin_state;

	/* Currently selected file (can be an EF, DF or ADF) */
	struct ss_list fs_path;

	/* Current record, in case a record oriented file is currently
	 * selected. */
	uint8_t current_record;

	/* the last APDU in case a GET RESPONSE follows */
	struct ss_apdu *last_apdu;
	bool last_apdu_keep;

	/* an extended length APDU arriving in ENVELOPE commands over T=0
	 * (ISO/IEC 7816-4 7.2, Java Card Runtime Environment Specification
	 * 9.4.4.1.1): env_len bytes so far */
	uint8_t *env;
	size_t env_len;

	/* Path to currently active (last selected) ADF */
	struct ss_list adf_path;

	/* MANAGE CHANNEL closed this channel through a command sent on it; it
	 * is released once that command has been answered. */
	bool close_pending;

	/* BER-TLV EF transfer state */
	struct ss_btlv_tag_pointer btlv;

	/* Application selected by AID (see applet.c); it receives the commands
	 * of the channel. NULL while the file system is in use. */
	struct ss_applet_session *applet;

	/* EAP client of a DF_EAP (uicc_eap.c), NULL when none runs */
	struct ss_uicc_eap *eap;

	/* ODD AUTHENTICATE of a security context of the USIM or the ISIM
	 * (uicc_auth_odd.c), NULL when none runs */
	struct ss_uicc_auth_odd *auth_odd;
};

/*! Mark key reference ref verified: bit ref % 8 of byte ref / 8. */
static inline void ss_uicc_lchan_pin_set(struct ss_lchan *lchan, uint8_t ref)
{
	lchan->pin_state->verified[ref / 8] |= 1 << (ref % 8);
}

/*! Raw bit of key reference ref; it ignores PIN enable state, so access checks use ss_uicc_pin_verified(). */
static inline bool ss_uicc_lchan_pin_bit(const struct ss_lchan *lchan, uint8_t ref)
{
	return (lchan->pin_state->verified[ref / 8] >> (ref % 8)) & 1;
}

void ss_uicc_lchan_dump(const struct ss_lchan *lchan);
void ss_uicc_lchan_free(struct ss_context *ctx);
void ss_uicc_lchan_reset(struct ss_context *ctx);
struct ss_lchan *ss_uicc_lchan_get(struct ss_context *ctx, uint8_t cla);
int ss_uicc_lchan_cmd_manage_channel(struct ss_apdu *apdu);
void ss_uicc_lchan_discard_responses(struct ss_context *ctx, const struct ss_lchan *except);
void ss_uicc_lchan_finish(struct ss_context *ctx, struct ss_lchan *lchan);
void ss_uicc_lchan_sync_lcsi(struct ss_context *ctx, const struct ss_list *path, uint8_t lcsi);
int ss_uicc_lchan_path_fids(const struct ss_list *path, uint32_t *fids, size_t max);
int ss_uicc_lchan_restore(struct ss_context *ctx, uint8_t nr, const uint32_t *fs_fids, size_t fs_n,
			  const uint32_t *adf_fids, size_t adf_n, uint8_t current_record);
