/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The CAT Runtime Environment (TS 102 241 6) with two native toolkit
 * applications, installed by the ISD with UICC toolkit parameters (TS 102
 * 226 8.2.1.3.2.2.1):
 *
 * - registration at installation: menu entries in the positions and with
 *   the identifiers of the parameters, events, a timer, a poll interval,
 *   file events; refused parameters (both kinds, too many menu entries);
 * - EVENT_FIRST_COMMAND_AFTER_ATR, EVENT_PROFILE_DOWNLOAD, the system
 *   proactive commands SET UP MENU (title from EF.SUME, Menu Entries'
 *   list, help), SET UP EVENT LIST, POLL INTERVAL;
 * - MENU SELECTION with and without help, a proactive command with its
 *   TERMINAL RESPONSE, commands an application may not send, TIMER
 *   EXPIRATION to the owner of the timer, an unrecognized ENVELOPE with an
 *   envelope response, EVENT DOWNLOAD, STATUS, EXTERNAL_FILE_UPDATE;
 * - POLL INTERVAL NEGOTIATION: "Modified" to the shorter interval an
 *   application asks for, "Accepted" for a shorter proposal;
 * - PROACTIVE_HANDLER_AVAILABLE while another command is pending;
 * - a disabled menu entry and DELETE: SET UP MENU again, the event list
 *   and the poll interval removed.
 *
 * The ISD takes INSTALL and DELETE here as from remote application
 * management (remote_admin), so that no secure channel is needed.
 */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/applet.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/toolkit.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"

extern uint32_t ss_log_mask;

static struct ss_context *ctx;
static uint8_t rsp[600];
static size_t rsp_len;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300];
	char compact[700];
	size_t len = 0;
	uint16_t sw;

	/* spaces only group the bytes */
	for (; *hex && len + 1 < sizeof(compact); hex++) {
		if (*hex != ' ')
			compact[len++] = *hex;
	}
	compact[len] = 0;
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), compact);

	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x %s\n", name, sw, ss_hexdump(rsp, rsp_len));
	return sw;
}

/* FETCH what '91xx' announced */
static void fetch(uint16_t sw)
{
	char cmd[16];

	assert((sw >> 8) == 0x91);
	snprintf(cmd, sizeof(cmd), "80120000%02x", sw & 0xFF);
	assert(send("  FETCH", cmd) == 0x9000);
}

/* TERMINAL RESPONSE 'performed successfully' for the command just fetched */
static uint16_t answer(void)
{
	char cmd[64];

	size_t o = rsp[1] == 0x81 ? 1 : 0;

	assert(rsp_len >= 8 && rsp[0] == 0xD0);
	snprintf(cmd, sizeof(cmd), "801400000c8103%02x%02x%02x82028281830100", rsp[4 + o], rsp[5 + o], rsp[6 + o]);
	return send("  TERMINAL RESPONSE", cmd);
}

static void hex(const char *what, const uint8_t *d, size_t len)
{
	printf("    %s %s\n", what, ss_hexdump(d, len));
}

/* ------------------------------------------------------------------------
 * Application 1: priority 1, a menu entry with help, a timer, events
 * ---------------------------------------------------------------------- */

static void tk1_display_done(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	const uint8_t *tlvs;
	size_t len;

	(void)aid;
	(void)aid_len;
	if (ss_tk_response(tk, &tlvs, &len) == 0)
		hex("tk1: TERMINAL RESPONSE", tlvs, len);
	else
		printf("    tk1: no TERMINAL RESPONSE\n");
}

static uint16_t tk1_process(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	static const uint8_t display[] = { 0x81, 0x03, 0x01, 0x21, 0x80, 0x82, 0x02, 0x81,
					   0x02, 0x8d, 0x04, 0x04, 'H',	 'i',  '1' };
	static const uint8_t setup_menu[] = { 0x81, 0x03, 0x01, 0x25, 0x00, 0x82, 0x02, 0x81, 0x82 };
	static const uint8_t timer2[] = { 0x81, 0x03, 0x01, 0x27, 0x00, 0x82, 0x02, 0x81, 0x82, 0xa4, 0x01, 0x02 };
	static const uint8_t imsi[] = { 0x7f, 0xff, 0x6f, 0x07 };
	static const uint8_t usim[] = { 0xa0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xff,
					0xff, 0xff, 0xff, 0x89, 0x07, 0x09, 0x00, 0x00 };
	const uint8_t *env;
	size_t env_len;
	int rc;

	(void)aid;
	(void)aid_len;
	printf("    tk1: event %d\n", ss_tk_event(tk));
	switch (ss_tk_event(tk)) {
	case 0:
		rc = ss_tk_init_menu_entry(tk, (const uint8_t *)"Hello", 5, 0x21, true);
		printf("    tk1: menu entry %02x\n", rc);
		assert(ss_tk_init_menu_entry(tk, (const uint8_t *)"text longer than sixteen", 24, 0, false) == -EINVAL);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_PROFILE_DOWNLOAD) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_FIRST_COMMAND_AFTER_ATR) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_STATUS_COMMAND) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_USER_ACTIVITY) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_UNRECOGNIZED_ENVELOPE) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_MEMORY_FAILURE) == -ENOTSUP);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_MENU_SELECTION) == -EPERM);
		printf("    tk1: timer %d\n", ss_tk_allocate_timer(tk));
		assert(ss_tk_allocate_timer(tk) == -ENOSPC);
		assert(ss_tk_request_poll_interval(tk, 0x01, 30) == 0);
		assert(ss_tk_register_file_event(tk, SS_TK_EVENT_EXTERNAL_FILE_UPDATE, usim, sizeof(usim), imsi,
						 sizeof(imsi)) == 0);
		/* no handlers at installation */
		assert(!ss_tk_proactive_available(tk));
		assert(ss_tk_envelope(tk, &env, &env_len) == -EBUSY);
		break;
	case SS_TK_EVENT_MENU_SELECTION:
		assert(ss_tk_envelope(tk, &env, &env_len) == 0);
		hex("tk1: envelope", env, env_len);
		assert(ss_tk_send(tk, setup_menu, sizeof(setup_menu), NULL) == -EPERM);
		assert(ss_tk_send(tk, timer2, sizeof(timer2), NULL) == -EPERM);
		printf("    tk1: DISPLAY TEXT %d\n", ss_tk_send(tk, display, sizeof(display), tk1_display_done));
		assert(ss_tk_send(tk, display, sizeof(display), tk1_display_done) == -EBUSY);
		break;
	case SS_TK_EVENT_UNRECOGNIZED_ENVELOPE:
	case SS_TK_EVENT_EVENT_DOWNLOAD_USER_ACTIVITY:
	case SS_TK_EVENT_TIMER_EXPIRATION:
	case SS_TK_EVENT_EXTERNAL_FILE_UPDATE:
		assert(ss_tk_envelope(tk, &env, &env_len) == 0);
		hex("tk1: envelope", env, env_len);
		if (ss_tk_event(tk) == SS_TK_EVENT_UNRECOGNIZED_ENVELOPE) {
			static const uint8_t r[] = { 0x81, 0x01, 0x02 };

			assert(ss_tk_post(tk, r, sizeof(r), true) == 0);
			assert(ss_tk_post(tk, r, sizeof(r), true) == -EBUSY);
		}
		break;
	default:
		/* FIRST_COMMAND_AFTER_ATR has no proactive handler */
		printf("    tk1: proactive handler %s\n",
		       ss_tk_proactive_available(tk) ? "available" : "not available");
		break;
	}
	return 0x9000;
}

/* ------------------------------------------------------------------------
 * Application 2: priority 2, a menu entry in the first position, waits for
 * the proactive handler, then disables its menu entry
 * ---------------------------------------------------------------------- */

static uint8_t tk2_item;

static void tk2_display_done(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	(void)aid;
	(void)aid_len;
	printf("    tk2: TERMINAL RESPONSE, menu entry disabled %d\n", ss_tk_disable_menu_entry(tk, tk2_item));
}

static uint16_t tk2_process(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	static const uint8_t display[] = { 0x81, 0x03, 0x01, 0x21, 0x80, 0x82, 0x02, 0x81,
					   0x02, 0x8d, 0x04, 0x04, 'H',	 'i',  '2' };
	int rc;

	(void)aid;
	(void)aid_len;
	printf("    tk2: event %d\n", ss_tk_event(tk));
	switch (ss_tk_event(tk)) {
	case 0:
		rc = ss_tk_init_menu_entry(tk, (const uint8_t *)"Second", 6, 0, false);
		printf("    tk2: menu entry %02x\n", rc);
		tk2_item = (uint8_t)rc;
		assert(ss_tk_init_menu_entry(tk, (const uint8_t *)"Third", 5, 0, false) == -ENOSPC);
		assert(ss_tk_allocate_timer(tk) == -ENOSPC);
		break;
	case SS_TK_EVENT_MENU_SELECTION:
	case SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE:
		if (!ss_tk_proactive_available(tk)) {
			printf("    tk2: busy, waits: %d\n",
			       ss_tk_set_event(tk, SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE));
			break;
		}
		printf("    tk2: DISPLAY TEXT %d\n", ss_tk_send(tk, display, sizeof(display), tk2_display_done));
		break;
	default:
		break;
	}
	return 0x9000;
}

static uint16_t no_process(void *priv, struct ss_applet_cmd *cmd)
{
	(void)priv;
	(void)cmd;
	return 0x6D00;
}

static const struct ss_applet_ops tk1_ops = {
	.process = no_process,
	.process_toolkit = tk1_process,
};

static const struct ss_applet_ops tk2_ops = {
	.process = no_process,
	.process_toolkit = tk2_process,
};

static struct ss_applet_module tk1_module = {
	.name = "tk1",
	.elf_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x10 },
	.elf_aid_len = 6,
	.module_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x10, 0x01 },
	.module_aid_len = 7,
	.ops = &tk1_ops,
};

static struct ss_applet_module tk2_module = {
	.name = "tk2",
	.elf_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x20 },
	.elf_aid_len = 6,
	.module_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x20, 0x01 },
	.module_aid_len = 7,
	.ops = &tk2_ops,
};

/* ISD commands as from remote application management */
static uint16_t isd(bool on)
{
	uint16_t sw;

	ctx->remote_admin = on;
	if (on)
		sw = send("SELECT ISD", "00a4040008a000000151000000");
	else
		sw = send("SELECT MF", "00a4000c023f00");
	assert(sw == 0x9000 || (sw >> 8) == 0x91);
	return sw;
}

int main(void)
{
	uint16_t sw;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	assert(ss_applet_register_module(&tk1_module) == 0);
	assert(ss_applet_register_module(&tk2_module) == 0);
	ctx = ss_new_ctx();
	ss_reset(ctx);

	printf("== INSTALL\n");
	isd(true);
	/* UICC toolkit parameters: priority 1, 1 timer, text 16, 2 menu
	 * entries (any position, item '10'; any position, any item), 1
	 * channel, no MSL, no TAR */
	sw = send("INSTALL tk1", "80e60c002d06a00000099910 07a0000009991001 08a000000999100101 0100"
				 "11c900ea0d800b0101100200100000010000 00 00");
	assert(sw == 0x9000);
	/* priority 2, no timer, text 16, 1 entry in position 1 */
	assert(send("INSTALL tk2", "80e60c002b06a00000099920 07a0000009992001 08a000000999200101 0100"
				   "0fc900ea0b800902001001010000000000 00 00") == 0x9000);
	assert(send("INSTALL with SIM and UICC toolkit parameters",
		    "80e60c003006a00000099920 07a0000009992001 08a000000999200102 0100"
		    "14c900ef03ca0100ea0b800902001001010000000000 00 00") == 0x6a80);
	assert(send("INSTALL with 5 menu entries", "80e60c003306a00000099920 07a0000009992001 08a000000999200103 0100"
						   "17c900ea1380110200100500000000000000000000000000 00 00") == 0x6a84);
	/* item '10' is tk1's (TS 102 226 8.2.1.3.2.3) */
	assert(send("INSTALL with an item identifier already allocated",
		    "80e60c002b06a00000099920 07a0000009992001 08a000000999200104 0100"
		    "0fc900ea0b800902001001011000000000 00 00") == 0x6a80);
	/* 8 channels */
	assert(send("INSTALL with 8 channels", "80e60c002b06a00000099920 07a0000009992001 08a000000999200105 0100"
					       "0fc900ea0b800902001001010008000000 00 00") == 0x6a80);
	isd(false);

	printf("== a new card session\n");
	ss_reset(ctx);
	send("SELECT MF (first command after ATR)", "00a4000c023f00");
	sw = send("TERMINAL PROFILE", "8010000014ffffffffffffffffffffffffffffffffffffffff");
	fetch(sw);
	printf("  SET UP MENU, then SET UP EVENT LIST, then POLL INTERVAL\n");
	sw = answer();
	fetch(sw);
	sw = answer();
	fetch(sw);
	assert(answer() == 0x9000);

	printf("== MENU SELECTION\n");
	sw = send("item 10", "80c2000009d307820201811001 10");
	fetch(sw);
	assert(answer() == 0x9000);
	assert(send("help request for item 80 (no help)", "80c200000bd30982020181100180 1500") == 0x9000);
	assert(send("unknown item", "80c2000009d30782020181100133") == 0x9000);

	printf("== other events\n");
	send("TIMER EXPIRATION, timer 1", "80c200000ed70c820282812401 01 2503000030");
	send("TIMER EXPIRATION, timer 2 (nobody's)", "80c200000ed70c820282812401 02 2503000030");
	send("unrecognized ENVELOPE", "80c2000006df0482028281");
	send("EVENT DOWNLOAD user activity", "80c2000009d60799010482028281");
	send("EVENT DOWNLOAD idle screen (not registered)", "80c2000009d60799010582028281");
	send("STATUS", "80f2000000");
	send("SELECT USIM", "00a4040c07a0000000871002");
	send("VERIFY ADM", "0020000a0831323334ffffffff");
	send("SELECT EF.IMSI", "00a4000c026f07");
	send("UPDATE BINARY EF.IMSI", "00d6000009080910100000000010");

	/* tk1 asks for 30 s (TS 102 223 7.5.22, result tag '11', TS 102 241
	 * 6.2: shorter requests win, longer ones are ignored) */
	printf("== POLL INTERVAL NEGOTIATION\n");
	send("proposal 60 s: modified to 30 s", "80c200000dd60b99011c82028281 8402013c");
	send("proposal 10 s: accepted", "80c200000dd60b99011c82028281 8402010a");
	assert(send("without a duration", "80c2000009d60799011c82028281") == 0x6a80);

	printf("== PROACTIVE_HANDLER_AVAILABLE\n");
	sw = send("item 10", "80c2000009d30782020181100110");
	send("item 80 while the command waits", "80c2000009d30782020181100180");
	fetch(sw);
	printf("  the TERMINAL RESPONSE frees the proactive channel for tk2\n");
	sw = answer();
	fetch(sw);
	printf("  tk2 disables its entry: SET UP MENU again\n");
	sw = answer();
	fetch(sw);
	assert(answer() == 0x9000);

	printf("== DELETE tk1\n");
	isd(true);
	/* the SET UP MENU is announced with the response to DELETE */
	sw = send("DELETE", "80e400000a4f08a00000099910010100");
	assert((sw >> 8) == 0x91);
	isd(false);
	printf("  SET UP MENU without items, event list and poll interval removed\n");
	fetch(sw);
	sw = answer();
	fetch(sw);
	sw = answer();
	fetch(sw);
	assert(answer() == 0x9000);

	ss_free_ctx(ctx);
	ss_applet_unregister_module(&tk1_module);
	ss_applet_unregister_module(&tk2_module);
	printf("done\n");
	return 0;
}
