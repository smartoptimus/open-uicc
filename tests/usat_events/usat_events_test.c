/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The (U)SAT events of 3GPP TS 31.130 6.2 with two native toolkit
 * applications: A with TAR 'C00001' and MSL '06', B without a TAR. The
 * registration rules of 6.3 (no formatted event without a TAR, one
 * application for MO short message control), then the ENVELOPEs of
 * gen_vectors.py: formatted and unformatted SMS-PP, Cell Broadcast of one
 * and two pages, a secured Cell Broadcast message, MO SHORT MESSAGE
 * CONTROL, USSD download (formatted for A, single and concatenated, and
 * unformatted), the 3GPP event downloads for B, and short messages stored
 * in EF.SMS of the USIM by UPDATE RECORD. Service identifiers: allocation within the maximum of INSTALL,
 * DECLARE SERVICE only for an allocated one, the local connection event for
 * the application that declared the service, SET UP EVENT LIST with it
 * (TS 102 241 6.2, 6.4). What the applications get is printed and compared with the
 * expected output.
 *
 * The ISD takes INSTALL as from remote application management
 * (remote_admin), so that no secure channel is needed.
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
#include "vectors.h"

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
	if (name)
		printf("%s: %04x %s\n", name, sw, ss_hexdump(rsp, rsp_len));
	return sw;
}

/* FETCH what '91xx' announced, TERMINAL RESPONSE 'performed successfully' */
static uint16_t fetch_answer(uint16_t sw)
{
	char cmd[64];
	size_t o;

	snprintf(cmd, sizeof(cmd), "80120000%02x", sw & 0xFF);
	assert(send("  FETCH", cmd) == 0x9000);
	o = rsp[1] == 0x81 ? 1 : 0;
	assert(rsp_len >= 8 && rsp[0] == 0xD0);
	snprintf(cmd, sizeof(cmd), "801400000c8103%02x%02x%02x82028281830100", rsp[4 + o], rsp[5 + o], rsp[6 + o]);
	return send("  TERMINAL RESPONSE", cmd);
}

static void hex(const char *what, const uint8_t *d, size_t len)
{
	printf("    %s %s\n", what, ss_hexdump(d, len));
}

static void show_env(const char *who, struct ss_toolkit *tk)
{
	const uint8_t *env, *v;
	size_t env_len, l;
	char what[64];

	assert(ss_tk_envelope(tk, &env, &env_len) == 0);
	snprintf(what, sizeof(what), "%s: envelope", who);
	hex(what, env, env_len);
	if (ss_tk_find_tlv(env, env_len, 0x0C, &v, &l))
		printf("    %s: Cell Broadcast page object of %zu bytes\n", who, l);
}

/* Application A: TAR 'C00001', priority 1 */
static uint16_t a_process(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	static const uint8_t cafe[] = { 0xca, 0xfe };
	static const uint8_t ack[] = { 0x01, 0x02 };
	static const uint8_t allowed[] = { 0x00 };
	/* DECLARE SERVICE (add): command details, device identities, service
	 * record (technology independent, service 0 or 5, no record) */
	static const uint8_t declare0[] = { 0x81, 0x03, 0x01, 0x47, 0x00, 0x82, 0x02,
					    0x81, 0x82, 0x41, 0x03, 0x00, 0x00, 0x00 };
	static const uint8_t declare5[] = { 0x81, 0x03, 0x01, 0x47, 0x00, 0x82, 0x02,
					    0x81, 0x82, 0x41, 0x03, 0x00, 0x05, 0x00 };
	const uint8_t *data;
	size_t len;
	int s0, s1, s2;

	(void)aid;
	(void)aid_len;
	printf("    A: event %d\n", ss_tk_event(tk));
	switch (ss_tk_event(tk)) {
	case 0:
		printf("    A: register %d %d %d %d %d %d\n", ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_SMS_PP_ENV),
		       ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV),
		       ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_SMS_CB),
		       ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_SMS_CB),
		       ss_tk_set_event(tk, SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA),
		       ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_SMS_PP_UPD));
		printf("    A: register USSD %d %d\n", ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_USSD),
		       ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_USSD));
		/* two services at most (INSTALL) */
		s0 = ss_tk_allocate_service_identifier(tk);
		s1 = ss_tk_allocate_service_identifier(tk);
		s2 = ss_tk_allocate_service_identifier(tk);
		printf("    A: services %d %d %d\n", s0, s1, s2);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION) == -EPERM);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_USER_ACTIVITY) == 0);
		break;
	case SS_TK_EVENT_FORMATTED_SMS_PP_ENV:
	case SS_TK_EVENT_FORMATTED_SMS_PP_UPD:
	case SS_TK_EVENT_FORMATTED_SMS_CB:
	case SS_TK_EVENT_FORMATTED_USSD:
		assert(ss_tk_secured_data(tk, &data, &len) == 0);
		hex("A: secured data", data, len);
		show_env("A", tk);
		if (ss_tk_event(tk) == SS_TK_EVENT_FORMATTED_USSD && len >= 4 && !memcmp(data, "long", 4)) {
			/* an answer too long for the USSD string: SEND USSD */
			uint8_t many[170];

			for (size_t i = 0; i < sizeof(many); i++)
				many[i] = (uint8_t)i;
			assert(ss_tk_post(tk, many, sizeof(many), true) == 0);
		} else if (ss_tk_event(tk) == SS_TK_EVENT_FORMATTED_SMS_PP_ENV ||
			   ss_tk_event(tk) == SS_TK_EVENT_FORMATTED_USSD) {
			assert(ss_tk_post(tk, cafe, sizeof(cafe), true) == 0);
		} else
			assert(ss_tk_post(tk, cafe, sizeof(cafe), true) == -EBUSY);
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV:
	case SS_TK_EVENT_UNFORMATTED_USSD:
		assert(ss_tk_secured_data(tk, &data, &len) == -EBUSY);
		show_env("A", tk);
		assert(ss_tk_post(tk, ack, sizeof(ack), true) == 0);
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_CB:
		show_env("A", tk);
		break;
	case SS_TK_EVENT_EVENT_DOWNLOAD_USER_ACTIVITY:
		/* service 5 is not A's (TS 102 241 6.4) */
		assert(ss_tk_send(tk, declare5, sizeof(declare5), NULL) == -EPERM);
		printf("    A: DECLARE SERVICE %d\n", ss_tk_send(tk, declare0, sizeof(declare0), NULL));
		break;
	case SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION:
		show_env("A", tk);
		/* service 1 was never declared; 5 is not A's */
		printf("    A: release %d %d\n", ss_tk_release_service_identifier(tk, 1),
		       ss_tk_release_service_identifier(tk, 5));
		break;
	case SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA:
		show_env("A", tk);
		/* the boolean is ignored: '9000' */
		assert(ss_tk_post(tk, allowed, sizeof(allowed), false) == 0);
		break;
	default:
		break;
	}
	return 0x9000;
}

/* Application B: no TAR, priority 2 */
static uint16_t b_process(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	static const uint8_t ack[] = { 0x03 };

	(void)aid;
	(void)aid_len;
	printf("    B: event %d\n", ss_tk_event(tk));
	switch (ss_tk_event(tk)) {
	case 0:
		/* TAR_NOT_DEFINED, EVENT_ALREADY_REGISTERED (TS 31.130 6.3) */
		assert(ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_SMS_PP_ENV) == -ENOENT);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_SMS_CB) == -ENOENT);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA) == -EBUSY);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_SMS_PP_UPD) == -ENOENT);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_FORMATTED_USSD) == -ENOENT);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_USSD) == 0);
		/* the event downloads of TS 31.130 table 1; 113 to 117 are
		 * reserved */
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_NETWORK_REJECTION) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_CSG_CELL_SELECTION) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_IMS_REGISTRATION) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_INCOMING_IMS_DATA) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_EVENT_DOWNLOAD_CAG_CELL_SELECTION) == 0);
		assert(ss_tk_set_event(tk, 113) == -ENOTSUP);
		/* no services at installation */
		assert(ss_tk_allocate_service_identifier(tk) == -ENOSPC);
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD:
		show_env("B", tk);
		/* no EnvelopeResponseHandler for a file update */
		printf("    B: post %d\n", ss_tk_post(tk, ack, sizeof(ack), true));
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV:
	case SS_TK_EVENT_UNFORMATTED_USSD:
		/* A answered already */
		printf("    B: post %d\n", ss_tk_post(tk, ack, sizeof(ack), true));
		break;
	case SS_TK_EVENT_EVENT_DOWNLOAD_NETWORK_REJECTION:
	case SS_TK_EVENT_EVENT_DOWNLOAD_CSG_CELL_SELECTION:
	case SS_TK_EVENT_EVENT_DOWNLOAD_IMS_REGISTRATION:
	case SS_TK_EVENT_EVENT_DOWNLOAD_INCOMING_IMS_DATA:
	case SS_TK_EVENT_EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE:
	case SS_TK_EVENT_EVENT_DOWNLOAD_CAG_CELL_SELECTION:
		show_env("B", tk);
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

static const struct ss_applet_ops a_ops = {
	.process = no_process,
	.process_toolkit = a_process,
};

static const struct ss_applet_ops b_ops = {
	.process = no_process,
	.process_toolkit = b_process,
};

static struct ss_applet_module a_module = {
	.name = "usat-a",
	.elf_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30 },
	.elf_aid_len = 6,
	.module_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30, 0x01 },
	.module_aid_len = 7,
	.ops = &a_ops,
};

static struct ss_applet_module b_module = {
	.name = "usat-b",
	.elf_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x40 },
	.elf_aid_len = 6,
	.module_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x40, 0x01 },
	.module_aid_len = 7,
	.ops = &b_ops,
};

int main(void)
{
	uint16_t sw;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	assert(ss_applet_register_module(&a_module) == 0);
	assert(ss_applet_register_module(&b_module) == 0);
	ctx = ss_new_ctx();
	ss_reset(ctx);

	printf("== INSTALL\n");
	ctx->remote_admin = true;
	assert(send("SELECT ISD", "00a4040008a000000151000000") == 0x9000);
	/* UICC toolkit parameters: priority 1, no timer, text 16, no menu
	 * entry, no channel, MSL '06', TAR 'C00001' */
	/* ... and at most 2 services */
	assert(send("INSTALL A", "80e60c002e06a00000099930 07a0000009993001 08a000000999300101 0100"
				 "12c900ea0e800c0100100000 0106 03c00001 02 00 00") == 0x9000);
	/* priority 2, no TAR */
	assert(send("INSTALL B", "80e60c002706a00000099940 07a0000009994001 08a000000999400101 0100"
				 "0bc900ea0780050200100000 00 00") == 0x9000);
	ctx->remote_admin = false;
	assert(send("SELECT MF", "00a4000c023f00") == 0x9000);

	printf("== a new card session\n");
	ss_reset(ctx);
	sw = send("TERMINAL PROFILE", "8010000014ffffffffffffffffffffffffffffffffffffffff");
	/* SET UP EVENT LIST for A */
	while ((sw >> 8) == 0x91)
		sw = fetch_answer(sw);
	assert(sw == 0x9000);

	for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
		const struct vector *v = &vectors[i];
		uint8_t want[300];
		size_t want_len = ss_binary_from_hexstr(want, sizeof(want), v->rsp);

		printf("== %s\n", v->name);
		sw = send(NULL, v->apdu);
		printf("  %04x%s\n", sw, rsp_len ? ", response as expected" : "");
		if (sw != v->sw || rsp_len != want_len || memcmp(rsp, want, rsp_len) != 0) {
			printf("  want %04x %s\n", v->sw, v->rsp);
			printf("  got  %04x %s\n", sw, ss_hexdump(rsp, rsp_len));
			assert(0);
		}
	}
	printf("== service identifiers\n");
	sw = send("EVENT DOWNLOAD user activity", "80c2000009d607990104820282 81");
	/* DECLARE SERVICE, then SET UP EVENT LIST with local connection */
	while ((sw >> 8) == 0x91)
		sw = fetch_answer(sw);
	assert(sw == 0x9000);
	assert(send("EVENT DOWNLOAD local connection, service 0", "80c200000ed60c99010d82028281c103000000") == 0x9000);
	assert(send("EVENT DOWNLOAD local connection, service 1 (not declared)",
		    "80c200000ed60c99010d82028281c103000100") == 0x9000);
	assert(send("EVENT DOWNLOAD local connection without a service record", "80c2000009d60799010d82028281") ==
	       0x6a80);

	ss_free_ctx(ctx);
	ss_applet_unregister_module(&a_module);
	ss_applet_unregister_module(&b_module);
	printf("done\n");
	return 0;
}
