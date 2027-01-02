/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Supplementary Security Domains (GlobalPlatform Card Specification v2.3.1
 * 7.2, gp_isd.c):
 *
 * - INSTALL of a security domain by the ISD: the module of the security
 *   domains with the Security Domain privilege and no other, Delegated
 *   Management without Authorized Management; INSTALLED, then SELECTABLE; GET STATUS with its associated
 *   security domain ('CC'),
 * - its first key set from the ISD: INSTALL [for personalization] and
 *   STORE DATA with DGI '00B9' and '8113' over two commands, the keys
 *   encrypted with the DEK session key of SCP02, a wrong key check value
 *   ('6982'), not the DGI format, a key without its '8113',
 * - its own SCP03 session on logical channel 1 (card challenge from its
 *   AID), SELECTABLE to PERSONALIZED by itself, card content management
 *   only when PERSONALIZED with Authorized Management, GET STATUS, SET
 *   STATUS and DELETE only of what is associated with it, PUT KEY and STORE
 *   DATA of its own key sets, INSTALL [for extradition],
 * - extradition by the ISD, no loop of security domains, the SecureChannel
 *   of an application with the keys of its security domain, DELETE refused
 *   while selected or with associated content, its key sets gone with it,
 *   the security domains after a card reset;
 * - Delegated Management: a security domain with the privilege, the ISD's
 *   token and receipt keys (PUT KEY of KVN '70' and '71'), INSTALL, make
 *   selectable, extradition and DELETE with tokens and receipts, a wrong
 *   or no token ('6982'), INSTALL [for load] with the Load Token and LOAD
 *   with the Load File Data Block Hash checked (a load file handler that
 *   takes any blocks) and the Load Receipt; no receipt key ('6A88'); RSA
 *   and ECC keys, a 2048-bit RSA receipt in a response fetched by GET
 *   RESPONSE.
 *
 * The commands and the answers come from gen_vectors.py; the card's random
 * values from the ss_utils_random() below, which gen_vectors.py knows.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/applet.h"
#include "vectors.h"

extern uint32_t ss_log_mask;

/* call n (from 1): the bytes n0 n1 n2 ... */
int ss_utils_random(uint8_t *buf, size_t len)
{
	static unsigned int calls;

	calls++;
	for (size_t i = 0; i < len; i++)
		buf[i] = (uint8_t)((calls << 4) | (i & 0x0f));
	return 0;
}

/* 'sc:<AID>:<command>': the SecureChannel of the application on channel 0 */
static size_t sc_command(const char *arg, uint8_t *rsp, size_t max)
{
	uint8_t aid[16], cmd[64];
	const char *colon = strchr(arg, ':');
	char hex[40];
	size_t aid_len, len, n = 0;
	uint16_t sw;

	assert(colon && (size_t)(colon - arg) < sizeof(hex));
	memcpy(hex, arg, (size_t)(colon - arg));
	hex[colon - arg] = '\0';
	aid_len = ss_binary_from_hexstr(aid, sizeof(aid), hex);
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), colon + 1);
	sw = ss_gp_sc_process(0, aid, aid_len, cmd, len, rsp, max - 2, &n);
	rsp[n++] = sw >> 8;
	rsp[n++] = sw & 0xFF;
	return n;
}

/* a load file handler that takes the blocks and keeps nothing */
static uint16_t ldr_begin(const uint8_t *elf_aid, size_t elf_aid_len, const uint8_t *params, size_t params_len)
{
	(void)elf_aid;
	(void)elf_aid_len;
	(void)params;
	(void)params_len;
	return 0x9000;
}

static uint16_t ldr_block(uint8_t block_nr, bool last, const uint8_t *data, size_t len)
{
	(void)block_nr;
	(void)last;
	(void)data;
	(void)len;
	return 0x9000;
}

/* deleting a load file: as if it went */
static uint16_t ldr_delete(const uint8_t *elf_aid, size_t elf_aid_len)
{
	(void)elf_aid;
	(void)elf_aid_len;
	return 0x9000;
}

static const struct ss_applet_loader loader = {
	.load_begin = ldr_begin,
	.load_block = ldr_block,
	.delete_elf = ldr_delete,
};

/* the module of the load file that the combined INSTALL [for load, install
 * and make selectable] loads (A0000001514143 4C04, module ...4C0401): its
 * applications install and select */
static uint16_t comb_install(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t params_len)
{
	(void)aid;
	(void)aid_len;
	(void)params;
	(void)params_len;
	return 0x9000;
}

static uint16_t comb_process(void *priv, struct ss_applet_cmd *cmd)
{
	(void)priv;
	(void)cmd;
	return 0x9000;
}

static const struct ss_applet_ops comb_ops = {
	.install = comb_install,
	.process = comb_process,
};

static const struct ss_applet_module comb_module = {
	.name = "combined",
	.elf_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x04 },
	.elf_aid_len = 9,
	.module_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x04, 0x01 },
	.module_aid_len = 10,
	.ops = &comb_ops,
	.loaded = true,
};

int main(void)
{
	struct ss_context *ctx;
	uint8_t cmd[300], rsp[1100], want[1100];

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_applet_register_loader(&loader);
	assert(ss_applet_register_module(&comb_module) == 0);
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		const struct step *s = &steps[i];
		size_t len, n, want_len;

		if (strcmp(s->apdu, "reset") == 0) {
			ss_reset(ctx);
			printf("card reset\n");
			continue;
		}
		if (strcmp(s->apdu, "sc-end") == 0) {
			ss_gp_sc_end(0);
			printf("%s\n", s->name);
			continue;
		}
		if (strncmp(s->apdu, "sc:", 3) == 0) {
			n = sc_command(s->apdu + 3, rsp, sizeof(rsp));
		} else {
			len = ss_binary_from_hexstr(cmd, sizeof(cmd), s->apdu);
			n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
			/* '61xx': the rest by GET RESPONSE, as a terminal does
			 * (ISO/IEC 7816-4; GP 11.1.5.2) */
			while (n >= 2 && rsp[n - 2] == 0x61) {
				uint8_t get[5] = { cmd[0] & 0x03, 0xC0, 0x00, 0x00, rsp[n - 1] };

				n -= 2;
				len = sizeof(get);
				n += ss_application_apdu_transact(ctx, rsp + n, sizeof(rsp) - n, get, &len);
			}
		}
		assert(n >= 2);
		printf("%s: %02x%02x\n", s->name, rsp[n - 2], rsp[n - 1]);
		want_len = ss_binary_from_hexstr(want, sizeof(want), s->rsp);
		if (n != want_len || memcmp(rsp, want, n) != 0) {
			printf("  want %s\n", s->rsp);
			printf("  got  %s\n", ss_hexdump(rsp, n));
			assert(0);
		}
	}
	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
