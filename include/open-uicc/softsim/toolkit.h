/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*! \file toolkit.h
 *  The CAT Runtime Environment (ETSI TS 102 241 6) for card applications.
 *
 *  An instance installed with UICC toolkit parameters (TS 102 226
 *  8.2.1.3.2.2.1, tag 'EA'/'80', or the SIM toolkit parameters 'EF'/'CA')
 *  is a toolkit application: it registers to events and owns menu entries,
 *  timers and channels in the toolkit registry, which is kept in the file
 *  system. The card triggers it on its events by calling the
 *  process_toolkit() callback of its module (struct ss_applet_ops) with a
 *  handle that gives the system handlers of TS 102 241 6.6 for the time of
 *  the call:
 *
 *  - the registry: events, menu entries, timers, poll interval, files;
 *  - the EnvelopeHandler: the COMPREHENSION-TLVs of the ENVELOPE, or of the
 *    file update for the file events;
 *  - the EnvelopeResponseHandler: ss_tk_post();
 *  - the ProactiveHandler: ss_tk_send(), which queues the proactive command.
 *    Commands are not blocking here: the TERMINAL RESPONSE comes later to
 *    the callback given to ss_tk_send(), with a handle whose
 *    ProactiveResponseHandler holds it (ss_tk_response()) and whose
 *    ProactiveHandler is available again.
 *
 *  Errors are negative errno values (the ToolkitException of the Java Card
 *  API): -EBUSY a handler is not available, -EPERM a command or resource
 *  the application may not use, -ENOSPC no resource left, -EINVAL bad
 *  arguments, -ENOTSUP an event that this card does not support, -ENOENT
 *  an event for a TAR when the application has none (TAR_NOT_DEFINED) or a
 *  menu entry that is not the application's (MENU_ENTRY_NOT_FOUND).
 *
 *  The (U)SAT events of 3GPP TS 31.130 6.2 are there too: a short message,
 *  Cell Broadcast message or USSD string secured by TS 31.115 for one of
 *  the application's TARs (the _FORMATTED_ events, with the data
 *  deciphered, see ss_tk_secured_data()), the other ones for every
 *  application registered (_UNFORMATTED_), MO short message control for
 *  one application, and the event downloads of TS 31.111. */

/*! Events (TS 102 241 table 1, TS 31.130 table 1) */
enum ss_tk_event {
	SS_TK_EVENT_PROFILE_DOWNLOAD = 1,
	SS_TK_EVENT_FORMATTED_SMS_PP_ENV = 2,
	SS_TK_EVENT_FORMATTED_SMS_PP_UPD = 3,
	SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV = 4,
	SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD = 5,
	SS_TK_EVENT_UNFORMATTED_SMS_CB = 6,
	SS_TK_EVENT_MENU_SELECTION = 7,
	SS_TK_EVENT_MENU_SELECTION_HELP_REQUEST = 8,
	SS_TK_EVENT_CALL_CONTROL_BY_NAA = 9,
	SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA = 10,
	SS_TK_EVENT_TIMER_EXPIRATION = 11,
	SS_TK_EVENT_EVENT_DOWNLOAD_MT_CALL = 12,
	SS_TK_EVENT_EVENT_DOWNLOAD_CALL_CONNECTED = 13,
	SS_TK_EVENT_EVENT_DOWNLOAD_CALL_DISCONNECTED = 14,
	SS_TK_EVENT_EVENT_DOWNLOAD_LOCATION_STATUS = 15,
	SS_TK_EVENT_EVENT_DOWNLOAD_USER_ACTIVITY = 16,
	SS_TK_EVENT_EVENT_DOWNLOAD_IDLE_SCREEN_AVAILABLE = 17,
	SS_TK_EVENT_EVENT_DOWNLOAD_CARD_READER_STATUS = 18,
	SS_TK_EVENT_STATUS_COMMAND = 19,
	SS_TK_EVENT_EVENT_DOWNLOAD_LANGUAGE_SELECTION = 20,
	SS_TK_EVENT_EVENT_DOWNLOAD_BROWSER_TERMINATION = 21,
	SS_TK_EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE = 22,
	SS_TK_EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS = 23,
	SS_TK_EVENT_FORMATTED_SMS_CB = 24,
	SS_TK_EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE = 25,
	SS_TK_EVENT_EVENT_DOWNLOAD_DISPLAY_PARAMETER_CHANGED = 26,
	SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION = 27,
	SS_TK_EVENT_EVENT_DOWNLOAD_NETWORK_SEARCH_MODE_CHANGE = 28,
	SS_TK_EVENT_EVENT_DOWNLOAD_BROWSING_STATUS = 29,
	SS_TK_EVENT_EVENT_DOWNLOAD_IWLAN_ACCESS_STATUS = 30,
	SS_TK_EVENT_EVENT_DOWNLOAD_NETWORK_REJECTION = 31,
	SS_TK_EVENT_EVENT_DOWNLOAD_HCI_CONNECTIVITY = 32,
	SS_TK_EVENT_EVENT_DOWNLOAD_CSG_CELL_SELECTION = 33,
	SS_TK_EVENT_EVENT_DOWNLOAD_FRAMES_INFORMATION_CHANGED = 34,
	SS_TK_EVENT_EVENT_DOWNLOAD_CONTACTLESS_STATE_REQUEST = 35,
	SS_TK_EVENT_POLL_INTERVAL_NEGOTIATION = 36,
	SS_TK_EVENT_EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE = 37,
	SS_TK_EVENT_EVENT_DOWNLOAD_CAG_CELL_SELECTION = 118,
	SS_TK_EVENT_EVENT_DOWNLOAD_IMS_REGISTRATION = 119,
	SS_TK_EVENT_EVENT_DOWNLOAD_INCOMING_IMS_DATA = 120,
	SS_TK_EVENT_FORMATTED_USSD = 121,
	SS_TK_EVENT_UNFORMATTED_USSD = 122,
	SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE = 123,
	SS_TK_EVENT_EXTERNAL_FILE_UPDATE = 124,
	SS_TK_EVENT_REMOTE_FILE_UPDATE = 125,
	SS_TK_EVENT_APPLICATION_DESELECT = 126,
	SS_TK_EVENT_FIRST_COMMAND_AFTER_ATR = 127,
	SS_TK_EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE_MULTIPLE = 128,
	SS_TK_EVENT_MEMORY_FAILURE = 129,
	SS_TK_EVENT_TERMINAL_APPLICATIONS = 130,
	SS_TK_EVENT_TERMINAL_CAPABILITY = 131,
	SS_TK_EVENT_UNRECOGNIZED_ENVELOPE = -1,
};

/*! Status word of process_toolkit() that asks the terminal to repeat the
 *  ENVELOPE later (REPLY_BUSY, TS 102 241 6.1.1) */
#define SS_TK_REPLY_BUSY 0x9300

/*! The handle of a triggered application, valid during the callback only */
struct ss_toolkit;

/*! TERMINAL RESPONSE of a command sent with ss_tk_send(); none (it was not
 *  answered) when ss_tk_response() fails */
typedef void (*ss_tk_response_cb)(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk);

/*! The event the application is triggered on */
int ss_tk_event(const struct ss_toolkit *tk);

/*! A handle on the registry of an installed toolkit application outside a
 *  trigger, for its installation or the commands it processes (TS 102 241:
 *  the registration may change during the whole life cycle). The system
 *  handlers are not available with it. NULL when the instance is not a
 *  toolkit application; ss_tk_close() keeps the changes. */
struct ss_toolkit *ss_tk_open(const uint8_t *aid, size_t aid_len);
void ss_tk_close(struct ss_toolkit *tk);

/* -------------------------------------------------- ToolkitRegistry */

int ss_tk_set_event(struct ss_toolkit *tk, int event);
int ss_tk_clear_event(struct ss_toolkit *tk, int event);
bool ss_tk_is_event_set(const struct ss_toolkit *tk, int event);

/*! A menu entry in the next position and with the next identifier given at
 *  installation; returns its item identifier. next_action is a type of
 *  command ('00' none), help says that help is available for it. */
int ss_tk_init_menu_entry(struct ss_toolkit *tk, const uint8_t *text, size_t len, uint8_t next_action, bool help);
int ss_tk_change_menu_entry(struct ss_toolkit *tk, uint8_t id, const uint8_t *text, size_t len, uint8_t next_action,
			    bool help);
int ss_tk_enable_menu_entry(struct ss_toolkit *tk, uint8_t id);
bool ss_tk_has_menu_entry(struct ss_toolkit *tk, uint8_t id);
/*! The icon of a menu entry (an identifier of EF.IMG, 0 for none; bit 1 of
 *  qualifier: not self-explanatory) and its text attribute (TS 123 040
 *  text formatting, 4 bytes), for SET UP MENU; they are kept when the card
 *  has the EF of them (a01d), otherwise left out */
int ss_tk_set_menu_icon(struct ss_toolkit *tk, uint8_t id, uint8_t qualifier, uint8_t icon);
int ss_tk_set_menu_text_attribute(struct ss_toolkit *tk, uint8_t id, const uint8_t attr[4]);
int ss_tk_disable_menu_entry(struct ss_toolkit *tk, uint8_t id);

/*! A timer of the terminal (1 to 8); returns its identifier */
int ss_tk_allocate_timer(struct ss_toolkit *tk);
int ss_tk_release_timer(struct ss_toolkit *tk, uint8_t timer);

/*! Ask for a poll interval (TS 102 223 8.8: unit '00' minutes, '01'
 *  seconds, '02' tenths, interval 1 to 255); interval 0 withdraws the
 *  request. It counts while the application is registered to
 *  SS_TK_EVENT_STATUS_COMMAND. */
int ss_tk_request_poll_interval(struct ss_toolkit *tk, uint8_t unit, uint8_t interval);
/*! The poll interval the card asks of the terminal: unit and interval, or
 *  -ENOENT */
int ss_tk_get_poll_interval(const struct ss_toolkit *tk, uint8_t *unit, uint8_t *interval);

/*! Register to SS_TK_EVENT_EXTERNAL_FILE_UPDATE or _REMOTE_FILE_UPDATE for
 *  one file: the path of FIDs from the MF ('3F00' first) or, with an AID,
 *  from the ADF of that application ('7FFF' first) */
int ss_tk_register_file_event(struct ss_toolkit *tk, int event, const uint8_t *aid, size_t aid_len, const uint8_t *path,
			      size_t path_len);
int ss_tk_deregister_file_event(struct ss_toolkit *tk, int event, const uint8_t *aid, size_t aid_len,
				const uint8_t *path, size_t path_len);

/*! A service identifier (0 to 7, TS 102 223 8.63) for DECLARE SERVICE;
 *  at most the number of services given at installation, each identifier
 *  for one application of the card. The application is triggered on
 *  SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION for a service it declared
 *  with DECLARE SERVICE (add) in this card session (TS 102 241 6.2). */
int ss_tk_allocate_service_identifier(struct ss_toolkit *tk);
int ss_tk_release_service_identifier(struct ss_toolkit *tk, uint8_t id);

/*! Whether another application with the same or a higher priority is
 *  registered to SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE */
bool ss_tk_pha_prioritized(const struct ss_toolkit *tk);

/* -------------------------------------------------- system handlers */

/*! EnvelopeHandler: the COMPREHENSION-TLVs */
int ss_tk_envelope(const struct ss_toolkit *tk, const uint8_t **tlvs, size_t *len);
/*! The TERMINAL PROFILE of the card session of the command or trigger
 *  being processed (the bytes TS 102 223 defines, RFU ones 0), NULL before
 *  it (TerminalProfile of TS 102 241) */
const uint8_t *ss_tk_terminal_profile(size_t *len);
/*! The value of the terminal capability template ('A9') of TERMINAL
 *  CAPABILITY (at most 64 bytes), NULL before it (TerminalCapabilityHandler
 *  of TS 102 241) */
const uint8_t *ss_tk_terminal_capability(size_t *len);
/*! The BER tag of the envelope (TS 101 220 7.2), 'D8' (intra-UICC) for the
 *  file update and deselect events */
uint8_t ss_tk_envelope_tag(const struct ss_toolkit *tk);
/*! The secured data of a _FORMATTED_ event, deciphered and without the
 *  padding: the application data of the command packet (TS 31.130
 *  USATEnvelopeHandler getSecuredDataOffset()/getSecuredDataLength());
 *  -EBUSY on other events */
int ss_tk_secured_data(const struct ss_toolkit *tk, const uint8_t **data, size_t *len);
/*! EnvelopeResponseHandler: the response data of the ENVELOPE, with '9000'
 *  (success) or '6200'; for call control and MO short message control
 *  always '9000'. For SS_TK_EVENT_FORMATTED_SMS_PP_ENV the data are the
 *  additional response data of the response packet (TS 31.115). */
int ss_tk_post(struct ss_toolkit *tk, const uint8_t *tlvs, size_t len, bool success);
/*! Whether the EnvelopeResponseHandler is available */
bool ss_tk_post_available(const struct ss_toolkit *tk);
/*! Whether the ProactiveHandler is available */
bool ss_tk_proactive_available(const struct ss_toolkit *tk);
/*! ProactiveHandler: send the proactive command made of the
 *  COMPREHENSION-TLVs tlvs (command details first); cb gets the TERMINAL
 *  RESPONSE */
int ss_tk_send(struct ss_toolkit *tk, const uint8_t *tlvs, size_t len, ss_tk_response_cb cb);
/*! ProactiveResponseHandler: the COMPREHENSION-TLVs of the TERMINAL
 *  RESPONSE */
int ss_tk_response(const struct ss_toolkit *tk, const uint8_t **tlvs, size_t *len);

/*! The first COMPREHENSION-TLV with tag (CR flag ignored) in tlvs */
bool ss_tk_find_tlv(const uint8_t *tlvs, size_t len, uint8_t tag, const uint8_t **value, size_t *value_len);
