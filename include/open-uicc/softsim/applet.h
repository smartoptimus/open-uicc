/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*! \file applet.h
 *  Card applications ("applets") next to the file system.
 *
 *  An applet is an instance of an executable module that is part of an
 *  executable load file (GlobalPlatform Card Specification v2.3, chapter 5).
 *  The integrator registers native modules written in C with
 *  ss_applet_register_module(). The Issuer Security Domain installs
 *  instances of them with INSTALL [for install] (over SCP03), lists them with
 *  GET STATUS and deletes them with DELETE. The registry of instances is kept
 *  in the file system and survives a reset.
 *
 *  A virtual machine for Java Card or another byte code (not part of this
 *  library) plugs in through the same interface: it registers a load file
 *  handler with ss_applet_register_loader() to receive INSTALL [for load]
 *  and LOAD, and registers one module for each executable module of a load
 *  file it has linked. Its process() callback then runs the byte code.
 *
 *  A selected applet receives all commands of its logical channel, except
 *  SELECT, MANAGE CHANNEL and GET RESPONSE, and the commands of the whole
 *  card with CLA '80': TERMINAL PROFILE ('10'), FETCH ('12'), TERMINAL
 *  RESPONSE ('14'), ENVELOPE ('C2'), SUSPEND UICC ('76') and TERMINAL
 *  CAPABILITY ('AA'). These stay with the card. */

#define SS_APPLET_AID_MAX 16

struct ss_toolkit;

/*! A command for an applet. */
struct ss_applet_cmd {
	/*! command header; the logical channel and secure messaging bits of
	 *  CLA are as received */
	uint8_t cla;
	uint8_t ins;
	uint8_t p1;
	uint8_t p2;
	/*! logical channel number */
	uint8_t channel;
	/*! command data field (Nc bytes) */
	const uint8_t *data;
	size_t lc;
	/*! expected response length (Ne), 0 if absent or not known */
	size_t le;
	/*! response data field, at most rsp_max bytes */
	uint8_t *rsp;
	size_t rsp_max;
	size_t rsp_len;
	/*! the command came with extended length fields (ISO/IEC 7816-4
	 *  5.1); only an instance that takes extended length APDUs (see
	 *  extended_length() of struct ss_applet_ops) gets Nc, Ne and rsp_max
	 *  above 256, up to 32767 */
	bool extended;
};

/*! Callbacks of an executable module. All of them are optional except
 *  process(). The ones that return a status word return 0x9000 on success. */
struct ss_applet_ops {
	/*! A new instance with the given AID is being installed, with the
	 *  application specific parameters (contents of tag 'C9') of INSTALL. */
	uint16_t (*install)(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t params_len);
	/*! The instance is selected on a logical channel. *priv is NULL on entry
	 *  and is handed to the other callbacks of this selection. The response
	 *  to SELECT (e.g. an FCI) goes to rsp, at most *rsp_len bytes; *rsp_len
	 *  is set to the length used. */
	uint16_t (*select)(void **priv, const uint8_t *aid, size_t aid_len, uint8_t *rsp, size_t *rsp_len);
	/*! The selection ends (other SELECT, channel closed, reset). */
	void (*deselect)(void *priv);
	/*! Process a command; returns the status word. */
	uint16_t (*process)(void *priv, struct ss_applet_cmd *cmd);
	/*! The instance is deleted. */
	void (*uninstall)(const uint8_t *aid, size_t aid_len);
	/*! A toolkit application (toolkit.h) is triggered on an event; event
	 *  0 right after INSTALL, to register (ToolkitRegistry only). Returns
	 *  '9000', or SS_TK_REPLY_BUSY. */
	uint16_t (*process_toolkit)(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk);
	/*! A STORE DATA command for the instance that the Issuer Security
	 *  Domain passes on after INSTALL [for personalization] (GlobalPlatform
	 *  Card Specification 11.5.2.3.3), with the secure messaging of the
	 *  ISD removed; the response data goes to cmd->rsp. Without this
	 *  callback INSTALL [for personalization] of an instance of the module
	 *  is refused. */
	uint16_t (*process_data)(const uint8_t *aid, size_t aid_len, struct ss_applet_cmd *cmd);
	/*! Optional, used instead of select(): selection with the SELECT
	 *  command itself, which the instance processes (a Java Card applet
	 *  gets it in process(), Runtime Environment Specification 4.6.2).
	 *  The response data goes to cmd->rsp; it is sent as it is (P2 '0C'
	 *  included). The instance is selected while *priv is not NULL on
	 *  return, whatever the status word. */
	uint16_t (*select_cmd)(void **priv, const uint8_t *aid, size_t aid_len, struct ss_applet_cmd *cmd);
	/*! Optional, used instead of install(): the instance with its module
	 *  AID, privileges and the whole install parameters field of INSTALL
	 *  [for install] (GlobalPlatform Card Specification 11.5.2.3.2). */
	uint16_t (*install_full)(const uint8_t *module_aid, size_t module_aid_len, const uint8_t *aid, size_t aid_len,
				 const uint8_t *privileges, size_t privileges_len, const uint8_t *params,
				 size_t params_len);
	/*! Optional: may the instance be deleted? '9000', or the status word
	 *  of DELETE ('6985' while objects of the instance are referenced
	 *  from elsewhere, Runtime Environment Specification 11.3.4.2). */
	uint16_t (*delete_check)(const uint8_t *aid, size_t aid_len);
	/*! Optional: the selected instance takes extended length APDUs (a
	 *  Java Card applet that implements javacardx.apdu.ExtendedLength,
	 *  Runtime Environment Specification 9.4.4): commands with up to 32767
	 *  bytes of data, responses of up to 32767 bytes, and over T=0 the
	 *  extended APDU in ENVELOPE commands. When the callback is there and
	 *  says no, an extended length APDU is refused with '6700' and an
	 *  ENVELOPE goes to process() as any command; without the callback the
	 *  instance gets extended length APDUs of at most 256 bytes. */
	bool (*extended_length)(void *priv);
	/*! Optional: the outcome of an administration session the instance
	 *  asked for (GlobalPlatform Card Specification Amendment B 4): kind 1
	 *  through its HTTPReportListener, 2 its AdminSessionListener; ok the
	 *  session ended as the server asked, else it failed (its retry policy
	 *  exhausted). */
	void (*admin_report)(const uint8_t *aid, size_t aid_len, uint8_t kind, bool ok);
};

/*! An executable module. */
struct ss_applet_module {
	const char *name;
	/*! AID of the executable load file the module belongs to */
	uint8_t elf_aid[SS_APPLET_AID_MAX];
	uint8_t elf_aid_len;
	/*! AID of the executable module */
	uint8_t module_aid[SS_APPLET_AID_MAX];
	uint8_t module_aid_len;
	const struct ss_applet_ops *ops;
	/*! The module processes commands with secure messaging (CLA b3/b4 or
	 *  b6) itself. Commands with secure messaging for other modules are
	 *  rejected with '6882'. */
	bool secure_messaging;
	/*! The module belongs to a load file that was loaded with LOAD (as
	 *  opposed to one built into the firmware); DELETE of its load file is
	 *  passed to the loader. */
	bool loaded;
};

/*! The steps of SUSPEND UICC for the applications */
enum ss_applet_suspend_phase {
	/*! May the card be suspended for at least min and at most *unit and
	 *  *value (the terminal's maximum)? The applications lower the maximum
	 *  in *unit and *value; false refuses. */
	SS_APPLET_SUSPEND_REQUEST,
	/*! The card is suspended for at most *unit and *value: the state of
	 *  the applications (transient memory, selections) is kept over the
	 *  resets until RESUME */
	SS_APPLET_SUSPEND_OPERATION,
	/*! RESUME: the applications get their state back; they are reselected
	 *  without being deselected and selected */
	SS_APPLET_RESUME_BEGIN,
	/*! RESUME done: the applications are told */
	SS_APPLET_RESUME_END,
	/*! The suspended state is gone (RESUME refused, another command): the
	 *  reset that came in between takes effect */
	SS_APPLET_SUSPEND_DISCARD,
};

/*! Handler of executable load files for INSTALL [for load] and LOAD
 *  (GlobalPlatform Card Specification v2.3, 11.5.2.3.1, 11.6). Each
 *  callback returns a status word. */
struct ss_applet_loader {
	/*! INSTALL [for load]: a load file with the given AID follows. */
	uint16_t (*load_begin)(const uint8_t *elf_aid, size_t elf_aid_len, const uint8_t *params, size_t params_len);
	/*! LOAD: one block of the load file data block. With last set, the
	 *  loader links the load file and registers its modules. */
	uint16_t (*load_block)(uint8_t block_nr, bool last, const uint8_t *data, size_t len);
	/*! DELETE of a loaded load file (its instances are already deleted).
	 *  The loader unregisters its modules. */
	uint16_t (*delete_elf)(const uint8_t *elf_aid, size_t elf_aid_len);
	/*! Optional: the AID of loaded load file number idx (from 0), also of
	 *  one without modules (a library); false past the last. */
	bool (*elf_at)(unsigned int idx, uint8_t *aid, size_t *aid_len);
	/*! Optional: a card reset (power-up) is starting. The selections that
	 *  end with it end without a deselection of the applications. */
	void (*power_up)(void);
	/*! Optional: SUSPEND UICC (ETSI TS 102 241 10.2). The durations are a
	 *  time unit ('00' seconds to '04' ten days) and a count. */
	bool (*suspend)(enum ss_applet_suspend_phase phase, uint8_t min_unit, uint8_t min_value, uint8_t *unit,
			uint8_t *value);
	/*! Optional: INSTALL [for registry update] with Global Service
	 *  Parameters (GlobalPlatform Card Specification v2.3, 11.5.2.3.7,
	 *  tag 'CB'): the service names of an application of this handler
	 *  become names, two bytes each, in place of those of its INSTALL.
	 *  Without it the card refuses such a registry update. */
	uint16_t (*update_services)(const uint8_t *aid, size_t aid_len, const uint8_t *names, size_t len);
};

/*! A card reset starts: tells the load file handler (called by ss_reset). */
void ss_applet_power_up(void);
/*! SUSPEND UICC for the load file handler; true when there is none */
bool ss_applet_suspend(enum ss_applet_suspend_phase phase, uint8_t min_unit, uint8_t min_value, uint8_t *unit,
		       uint8_t *value);

int ss_applet_register_module(const struct ss_applet_module *module);
void ss_applet_unregister_module(const struct ss_applet_module *module);
void ss_applet_register_loader(const struct ss_applet_loader *loader);
