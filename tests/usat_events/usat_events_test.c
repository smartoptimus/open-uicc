/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The (U)SAT events of 3GPP TS 31.130 6.2 with two native toolkit
 * applications: A with TAR 'C00001' and MSL '06', B without a TAR. The
 * registration rules of 6.3 (no formatted event without a TAR, one
 * application for MO short message control), then the ENVELOPEs of
 * gen_vectors.py: formatted and unformatted SMS-PP, Cell Broadcast of one
 * and two pages, a secured Cell Broadcast message, MO SHORT MESSAGE
 * CONTROL, and short messages stored in EF.SMS of the USIM by UPDATE
 * RECORD. What the applications get is printed and compared with the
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
	const uint8_t *data;
	size_t len;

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
		break;
	case SS_TK_EVENT_FORMATTED_SMS_PP_ENV:
	case SS_TK_EVENT_FORMATTED_SMS_PP_UPD:
	case SS_TK_EVENT_FORMATTED_SMS_CB:
		assert(ss_tk_secured_data(tk, &data, &len) == 0);
		hex("A: secured data", data, len);
		show_env("A", tk);
		if (ss_tk_event(tk) == SS_TK_EVENT_FORMATTED_SMS_PP_ENV)
			assert(ss_tk_post(tk, cafe, sizeof(cafe), true) == 0);
		else
			assert(ss_tk_post(tk, cafe, sizeof(cafe), true) == -EBUSY);
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV:
		assert(ss_tk_secured_data(tk, &data, &len) == -EBUSY);
		show_env("A", tk);
		assert(ss_tk_post(tk, ack, sizeof(ack), true) == 0);
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_CB:
		show_env("A", tk);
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
		assert(ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV) == 0);
		assert(ss_tk_set_event(tk, SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD) == 0);
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD:
		show_env("B", tk);
		/* no EnvelopeResponseHandler for a file update */
		printf("    B: post %d\n", ss_tk_post(tk, ack, sizeof(ack), true));
		break;
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV:
		/* A answered already */
		printf("    B: post %d\n", ss_tk_post(tk, ack, sizeof(ack), true));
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
	assert(send("INSTALL A", "80e60c002d06a00000099930 07a0000009993001 08a000000999300101 0100"
				 "11c900ea0d800b0100100000 0106 03c00001 00 00") == 0x9000);
	/* priority 2, no TAR */
	assert(send("INSTALL B", "80e60c002706a00000099940 07a0000009994001 08a000000999400101 0100"
				 "0bc900ea0780050200100000 00 00") == 0x9000);
	ctx->remote_admin = false;
	assert(send("SELECT MF", "00a4000c023f00") == 0x9000);

	printf("== a new card session\n");
	ss_reset(ctx);
	sw = send("TERMINAL PROFILE", "8010000014ffffffffffffffffffffffffffffffffffffffff");
	assert(sw == 0x9000 || (sw >> 8) == 0x91);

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
	ss_free_ctx(ctx);
	ss_applet_unregister_module(&a_module);
	ss_applet_unregister_module(&b_module);
	printf("done\n");
	return 0;
}
