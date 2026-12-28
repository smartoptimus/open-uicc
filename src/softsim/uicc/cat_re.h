/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The CAT Runtime Environment (ETSI TS 102 241 6): the toolkit registry of
 * the installed applications, the triggering of toolkit applications on
 * their events, the proactive commands they send and the system proactive
 * commands (SET UP MENU, SET UP EVENT LIST, POLL INTERVAL). The interface
 * of the applications is <open-uicc/softsim/toolkit.h>.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/toolkit.h>

struct ss_context;
struct ss_apdu;
struct ss_lchan;
struct ss_list;

/* The toolkit registry: one record per record of the application registry
 * (SS_GP_REGISTRY_FID) */
#define SS_TK_REGISTRY_FID 0xA00C
#define SS_TK_RECORD_LEN 255
/* The service identifiers (TS 102 241 6.2, TS 102 223 8.63): one record
 * of 2 bytes per record of the registry, the maximum number of services of
 * the application (INSTALL) and the identifiers 0..7 allocated to it, one
 * bit each */
#define SS_TK_SERVICES_FID 0xA011
#define SS_TK_SERVICES_LEN 2
#define SS_TK_SERVICES 8
/* EF of the icons and text attributes of the menu entries */
#define SS_TK_MENU_FID 0xA01D
#define SS_TK_MENU_LEN 24

/* Files updated by a remote command string, kept for
 * EVENT_REMOTE_FILE_UPDATE */
#define SS_CAT_RE_REMOTE_UPDATES 8

struct ss_cat_re_update {
	uint8_t aid_len;
	uint8_t aid[16];
	uint8_t path_len;
	uint8_t path[8];
	/* File Update Information value (TS 102 241 6.2) */
	uint8_t fui_len;
	uint8_t fui[10];
};

/* Pages of a Cell Broadcast message collected for the (U)SAT framework
 * (TS 31.130 6.2, TS 23.041 9.4.1.2): the header of the last page and the
 * content of each page */
#define SS_CB_PAGE_LEN 88
#define SS_CB_HDR_LEN 6
#define SS_CB_CONTENT_LEN 82
struct ss_cb_rx {
	uint8_t hdr[SS_CB_HDR_LEN];
	uint8_t pages;
	uint16_t received;
	uint8_t *content;
};

/* USSD strings of a concatenated USSD message (TS 31.115 annex A, TS
 * 31.130 6.2): DCS, PFI and CCF of the last string, the UM of each */
#define SS_USSD_PARTS 8
#define SS_USSD_HDR_LEN 5
struct ss_ussd_rx {
	uint8_t hdr[SS_USSD_HDR_LEN];
	uint8_t total;
	uint8_t received;
	uint8_t *um[SS_USSD_PARTS];
	uint8_t um_len[SS_USSD_PARTS];
};

/* State of the CAT Runtime Environment in a card session */
#define SS_CAT_RE_DEFER_MAX 32
#define SS_CAT_RE_DEFER_SECURED 512

struct ss_cat_re {
	/* TERMINAL PROFILE received: a CAT session */
	bool session;
	/* system proactive commands to send */
	bool menu_dirty, events_dirty, poll_dirty;
	/* what the terminal has: a menu, an event list, a poll interval */
	bool menu_sent, events_sent;
	uint8_t poll_unit, poll_interval;
	/* EVENT_FIRST_COMMAND_AFTER_ATR: done, or queued while a suspended
	 * state waits for RESUME */
	bool first_done, first_queued;
	/* the proactive command of an application: its registry record, -1
	 * for none, its callback and what the CAT RE has to note of it */
	int cmd_owner;
	ss_tk_response_cb cmd_cb;
	int cmd_event;
	uint8_t cmd_type, cmd_qualifier, cmd_channel, cmd_service;
	/* services declared by DECLARE SERVICE (add) in this card session:
	 * registry record + 1 of the application, 0 none */
	uint8_t service_owner[SS_TK_SERVICES];
	/* owner of channels 1 to 7: registry record + 1, 0 free */
	uint8_t channel_owner[8];
	/* the last application triggered on PROACTIVE_HANDLER_AVAILABLE */
	int pha_last;
	/* applications are being triggered */
	bool busy;
	/* the BER tag of the ENVELOPE being processed */
	uint8_t env_tag;
	/* remote file updates of the running command string (in the main
	 * context) */
	unsigned int remote_count;
	struct ss_cat_re_update remote[SS_CAT_RE_REMOTE_UPDATES];
	/* the secured data of a _FORMATTED_ event being triggered */
	const uint8_t *secured;
	size_t secured_len;
	/* the applications still to be triggered on an event after one
	 * that waits for the TERMINAL RESPONSE of its proactive command
	 * (TS 102 241 6.2: one after the other), with a copy of the ENVELOPE
	 * and of the secured data */
	struct {
		bool on;
		int event;
		unsigned int avail;
		uint8_t env_tag;
		uint8_t n, next;
		uint8_t idx[SS_CAT_RE_DEFER_MAX];
		size_t env_len, secured_len;
		uint8_t env[256];
		uint8_t secured[SS_CAT_RE_DEFER_SECURED];
	} defer;
	/* the SMS-PP, Cell Broadcast or USSD download ENVELOPE being
	 * processed */
	const uint8_t *env;
	size_t env_len;
	struct ss_cb_rx cb;
	struct ss_ussd_rx ussd;
};

void ss_cat_re_reset(struct ss_context *ctx);
/* The context is freed */
void ss_cat_re_free(struct ss_context *ctx);

/* TERMINAL PROFILE: a CAT session starts */
void ss_cat_re_profile(struct ss_context *ctx);
/* ENVELOPE templates of the CAT RE; returns the status word, response data
 * in apdu->rsp */
int ss_cat_re_envelope(struct ss_apdu *apdu, uint8_t tag, const uint8_t *value, size_t value_len);
/* Hooks around each APDU of the main context and of remote commands */
void ss_cat_re_before_apdu(struct ss_context *ctx, struct ss_apdu *apdu);
void ss_cat_re_after_apdu(struct ss_context *ctx, struct ss_apdu *apdu, const uint8_t *adf_aid, size_t adf_aid_len,
			  bool btlv_complete_before);
/* The AID of the ADF of a channel; 0 when none */
size_t ss_cat_re_adf_aid(struct ss_lchan *lchan, uint8_t *aid);
/* the path of the file at the tip of path: FIDs from the MF, or from an ADF
 * ('7FFF' first) with its AID; false when it is longer than 8 bytes */
bool ss_cat_re_file_path(const struct ss_list *path, uint8_t *out, size_t *len, uint8_t *aid, size_t *aid_len);
/* End of a remote command string: EVENT_REMOTE_FILE_UPDATE */
void ss_cat_re_remote_done(struct ss_context *ctx);
/* Send system proactive commands and trigger PROACTIVE_HANDLER_AVAILABLE
 * when the proactive channel is free */
void ss_cat_re_poll(struct ss_context *ctx);
/* A timer for the card itself (bip.c): the highest one no application has,
 * 0 for none */
uint8_t ss_cat_re_free_timer(struct ss_context *ctx);

/* The (U)SAT framework (TS 31.130 6.2) */

/* An application is registered to event */
bool ss_cat_re_registered(int event);
/* An application owns the TAR: its MSL (TS 102 226 8.2.1.3.2.2.1) */
bool ss_cat_re_tar_msl(const uint8_t *tar, uint8_t *msl);
/* the registry record of the application with the TAR in its toolkit
 * record (its MSL to msl, if not NULL), -1 for none */
int ss_cat_re_tar_owner(const uint8_t *tar, uint8_t *msl);
/* A secured packet for the TAR of an application (event
 * SS_TK_EVENT_FORMATTED_SMS_PP_ENV or _FORMATTED_SMS_CB): env the ENVELOPE
 * with the data deciphered, secured the application data. The data the
 * application posts go to rsp (size *rsp_len, NULL for none); returns the
 * number of applications triggered. */
int ss_cat_re_formatted(struct ss_context *ctx, int event, const uint8_t *tar, const uint8_t *env, size_t env_len,
			const uint8_t *secured, size_t secured_len, uint8_t *rsp, size_t *rsp_len);
/* An ENVELOPE for every application registered to event
 * (_UNFORMATTED_SMS_PP_ENV, _UNFORMATTED_SMS_CB): a status word as
 * ss_cat_re_envelope(), -ENOENT when no application is registered */
int ss_cat_re_unformatted(struct ss_apdu *apdu, int event, const uint8_t *env, size_t env_len);
/* COMPREHENSION-TLV list env without the objects of tag (CR flag ignored),
 * followed by tag with value v; length coding of TS 101 220 7.1.2 up to
 * '82' xx xx. Returns the length, 0 when it does not fit. */
size_t ss_cat_re_env_replace(uint8_t *out, size_t size, const uint8_t *env, size_t env_len, uint8_t tag,
			     const uint8_t *v, size_t len);

/* INSTALL [for install]: parse the toolkit parameters of the install
 * parameter field (TS 102 226 8.2.1.3.2); returns a status word */
uint16_t ss_cat_re_install_check(const uint8_t *params, size_t len);
uint16_t ss_cat_re_install(int idx, const uint8_t *params, size_t len);
/* After INSTALL: the application registers (process_toolkit() with event 0) */
void ss_cat_re_installed(struct ss_context *ctx, int idx);
/* DELETE of an application */
void ss_cat_re_uninstall(struct ss_context *ctx, int idx);
/*! The life cycle state of application idx changed (made selectable,
 *  locked, unlocked): the menu, event list and poll interval it has a part
 *  in are told to the terminal again */
void ss_cat_re_state_changed(struct ss_context *ctx, int idx);
