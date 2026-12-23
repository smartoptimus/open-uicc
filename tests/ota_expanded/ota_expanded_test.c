/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Remote APDU scripts of ETSI TS 102 226 in secured packets: the expanded
 * format with definite and indefinite length coding for remote file
 * management, its Bad format TLVs, Immediate and Error Actions (proactive
 * commands checked with FETCH), Script Chaining, and remote application
 * management on the ISD (TAR 000000) in both formats: GET STATUS, PUT KEY,
 * a load file over three compact scripts, INSTALL and DELETE.
 *
 * The APDUs and the responses the card must give come from gen_vectors.py,
 * which secures the packets with another Triple DES implementation and
 * takes the expected data from the specifications and the profile; the
 * card's response must equal them byte for byte.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/applet.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "vectors.h"

extern uint32_t ss_log_mask;

/* A load file handler for remote application management: the load file
 * data block is the AID of its one module, which answers every command
 * with '9000' */
static uint16_t mod_process(void *priv, struct ss_applet_cmd *cmd)
{
	(void)priv;
	(void)cmd;
	return 0x9000;
}

static const struct ss_applet_ops mod_ops = {
	.process = mod_process,
};

static struct ss_applet_module loaded = {
	.name = "loaded",
	.ops = &mod_ops,
	.loaded = true,
};

static uint16_t ldr_begin(const uint8_t *elf_aid, size_t elf_aid_len, const uint8_t *params, size_t params_len)
{
	(void)params;
	(void)params_len;
	memcpy(loaded.elf_aid, elf_aid, elf_aid_len);
	loaded.elf_aid_len = (uint8_t)elf_aid_len;
	loaded.module_aid_len = 0;
	return 0x9000;
}

static uint16_t ldr_block(uint8_t block_nr, bool last, const uint8_t *data, size_t len)
{
	(void)block_nr;
	assert(loaded.module_aid_len + len <= SS_APPLET_AID_MAX);
	memcpy(loaded.module_aid + loaded.module_aid_len, data, len);
	loaded.module_aid_len += (uint8_t)len;
	if (last && ss_applet_register_module(&loaded) != 0)
		return 0x6A80;
	return 0x9000;
}

static const struct ss_applet_loader loader = {
	.load_begin = ldr_begin,
	.load_block = ldr_block,
};

/* the terminal does SMS-PP data download and DISPLAY TEXT */
static void terminal_profile(struct ss_context *ctx)
{
	uint8_t cmd[64], rsp[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), "8010000014ffffffffffffffffffffffffffffffffffffffff");
	size_t n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);

	assert(n >= 2 && rsp[n - 2] == 0x90);
}

int main(void)
{
	struct ss_context *ctx;
	uint8_t cmd[300], rsp[600], want[300];

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ss_applet_register_loader(&loader);
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
	terminal_profile(ctx);
	for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
		const struct vector *v = &vectors[i];
		size_t len;

		/* a card reset between two steps */
		if (strcmp(v->apdu, "reset") == 0) {
			ss_reset(ctx);
			terminal_profile(ctx);
			printf("%s\n", v->name);
			continue;
		}
		len = ss_binary_from_hexstr(cmd, sizeof(cmd), v->apdu);
		size_t want_len = ss_binary_from_hexstr(want, sizeof(want), v->rsp);
		size_t n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		uint16_t sw;

		assert(n >= 2);
		n -= 2;
		sw = (uint16_t)(rsp[n] << 8 | rsp[n + 1]);
		printf("%s: %04x%s\n", v->name, sw, n ? ", response as expected" : "");
		if (sw != v->sw || n != want_len || memcmp(rsp, want, n) != 0) {
			printf("  want %04x %s\n", v->sw, v->rsp);
			printf("  got  %04x %s\n", sw, ss_hexdump(rsp, n));
			assert(0);
		}
	}
	ss_free_ctx(ctx);
	ss_applet_register_loader(NULL);
	ss_applet_unregister_module(&loaded);
	printf("done\n");
	return 0;
}
