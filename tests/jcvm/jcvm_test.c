/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The Java Card virtual machine with the test applets of tests/javacard
 * (their load files in caps.h), driven by the scripts *.script of this
 * directory: a line is
 *
 *   load NAME                          LOAD of cap_NAME
 *   install PKG MODULE INSTANCE [C9 [EA [PRIV [EF]]]]
 *                                      INSTALL [for install], C9 the
 *                                      application specific parameters
 *                                      (- for none), EA the UICC system
 *                                      specific ones (toolkit parameters,
 *                                      access domains; - for none), PRIV
 *                                      the privileges ('00' by default,
 *                                      - too), EF the system specific
 *                                      parameters (Global Service
 *                                      Parameters 'CB')
 *   store AID HEX                      STORE DATA (P1 P2 data) for the
 *                                      application of INSTALL [for
 *                                      personalization]
 *   atr                                the ATR
 *   delete AID                         DELETE of a load file with its
 *                                      applications
 *   open NAME                          MANAGE CHANNEL open
 *   close NAME N                       MANAGE CHANNEL close of channel N
 *   suspend HEX                        SUSPEND UICC: the duration and the
 *                                      status, the token kept
 *   resume, resume-bad                 RESUME with the token (or another)
 *   reset                              a card reset
 *   restart                            a card reset, the virtual machine
 *                                      started again from storage
 *   NAME HEX                           a command (a whole APDU, extended
 *                                      length too; a NAME ending in -small
 *                                      with a response buffer of 258 bytes)
 *   t0 NAME HEX                        a T=0 TPDU
 *
 * A NAME ending in >N (N a digit) keeps the remote object identifier of
 * the answer in @N (Java Card RMI: the initial reference of the answer to
 * SELECT, or a remote reference returned by INVOKE), which commands use
 * and the output shows instead of its value.
 *   NAME~ HEX                          a command with random data in its
 *                                      answer (a ciphertext): only the
 *                                      length of the data and the status
 *
 * and the output, one line per step, is compared with the answers of the
 * reference implementation for the same script (the .ok file; the
 * crypto_*.script differences are listed in tests/javacard/README.md). Load,
 * install and delete go to the load file handler and the modules directly,
 * as the Issuer Security Domain passes them on.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/applet.h>
#include <open-uicc/softsim/jcvm.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/applet.h"
#include "src/softsim/uicc/cat_re.h"
#include "src/softsim/uicc/fileview_int.h"
#include "caps.h"

extern uint32_t ss_log_mask;

static const struct {
	const char *name;
	const unsigned char *data;
	size_t len;
} caps[] = {
	{ "basic", cap_basic, sizeof(cap_basic) },
	{ "lib", cap_lib, sizeof(cap_lib) },
	{ "server", cap_server, sizeof(cap_server) },
	{ "client", cap_client, sizeof(cap_client) },
	{ "ints", cap_ints, sizeof(cap_ints) },
	{ "crypto", cap_crypto, sizeof(cap_crypto) },
	{ "uicc", cap_uicc, sizeof(cap_uicc) },
	{ "toolkit", cap_toolkit, sizeof(cap_toolkit) },
	{ "gp", cap_gp, sizeof(cap_gp) },
	{ "usat", cap_usat, sizeof(cap_usat) },
	{ "sim", cap_sim, sizeof(cap_sim) },
	{ "ext", cap_ext, sizeof(cap_ext) },
	{ "rmi", cap_rmi, sizeof(cap_rmi) },
	{ "x", cap_x, sizeof(cap_x) },
	{ "xt", cap_xt, sizeof(cap_xt) },
};

#ifdef JCVM_TEST_SUSPEND
/* jcvm_suspend: without CONFIG_DISABLE_SUSPEND only */
static const char *const scripts[] = { "uicc_suspend" };
#elif defined(JCVM_TEST_USAT)
/* jcvm_usat: secured packets, sim.toolkit, the administration sessions of
 * GP Amendment B 4; without CONFIG_DISABLE_SMS only */
static const char *const scripts[] = { "gp_admin", "usat_toolkit", "sim_toolkit" };
#else
static const char *const scripts[] = { "basic",
				       "shared",
				       "ints",
				       "crypto_digest",
				       "crypto_keys",
				       "crypto_keys2",
				       "crypto_cipher",
				       "crypto_modes",
				       "crypto_mac",
				       "crypto_aead",
				       "crypto_rsa_pkcs1",
				       "crypto_rsa_pss",
				       "crypto_rsa_iso",
				       "crypto_rsa_crt",
				       "crypto_rsa_cipher",
				       "crypto_ec_p224",
				       "crypto_ec_p256",
				       "crypto_ec_p384",
				       "crypto_ec_p521",
				       "crypto_ec_bp320",
				       "crypto_f2m_sect163k1",
				       "crypto_f2m_sect233r1",
				       "crypto_dsa",
				       "crypto_dh",
				       "crypto_xec",
				       "crypto_keypair",
				       "crypto_misc",
				       "crypto_random",
				       "crypto_sm",
				       "uicc_fileview",
				       "uicc_handler",
				       "uicc_toolkit",
				       "gp_api",
				       "ext",
				       "rmi",
				       "javacardx",
				       "javacardx_tlv" };
#endif

static size_t unhex(uint8_t *out, size_t max, const char *s)
{
	return ss_binary_from_hexstr(out, max, s);
}

static uint16_t load(const char *name)
{
	const struct ss_applet_loader *l = ss_applet_loader_get();
	const unsigned char *cap = NULL;
	size_t len = 0, off = 0, i, hl;
	uint8_t nr = 0, aid[16];
	uint16_t sw;

	for (i = 0; i < sizeof(caps) / sizeof(caps[0]); i++)
		if (!strcmp(caps[i].name, name)) {
			cap = caps[i].data;
			len = caps[i].len;
		}
	assert(cap);
	/* the package AID from the Header Component */
	hl = cap[1] < 0x80 ? 2 : 2 + (cap[1] & 0x7F);
	memcpy(aid, cap + hl + 3 + 10, cap[hl + 3 + 9]);
	sw = l->load_begin(aid, cap[hl + 3 + 9], NULL, 0);
	while (sw == 0x9000 && off < len) {
		size_t n = len - off > 239 ? 239 : len - off;

		sw = l->load_block(nr++, off + n == len, cap + off, n);
		off += n;
	}
	return sw;
}

/* INSTALL [for install] as the ISD does it: the registry entry, the
 * toolkit parameters and access domains of the UICC system specific
 * parameters ('EA' after 'C9'), then the module, then the registration of
 * a toolkit application */
static uint16_t install(struct ss_context *ctx, const char *pkg, const char *module, const char *instance,
			const char *c9, const char *ea, const char *privileges, const char *ef, const char *sd)
{
	uint8_t elf[16], mod[16], aid[16], params[260];
	size_t el = unhex(elf, sizeof(elf), pkg), ml = unhex(mod, sizeof(mod), module),
	       al = unhex(aid, sizeof(aid), instance);
	size_t pl = 2;
	const struct ss_applet_module *m = ss_applet_module_find(elf, el, mod, ml);
	struct ss_applet_instance inst;
	uint8_t priv[3] = { 0x00 };
	size_t priv_len = privileges && strcmp(privileges, "-") ? unhex(priv, sizeof(priv), privileges) : 1;
	uint16_t sw;
	int i, n;

	if (!m)
		return 0x6A88;
	params[0] = 0xC9;
	params[1] = 0;
	if (c9 && strcmp(c9, "-")) {
		params[1] = (uint8_t)unhex(params + 2, sizeof(params) - 2, c9);
		pl += params[1];
	}
	if (ea && strcmp(ea, "-")) {
		params[pl] = 0xEA;
		params[pl + 1] = (uint8_t)unhex(params + pl + 2, sizeof(params) - pl - 2, ea);
		pl += 2 + params[pl + 1];
		if (ss_fv_install_check(params, pl) != 0x9000 || ss_cat_re_install_check(params, pl) != 0x9000)
			return 0x6A80;
	}
	if (ef && strcmp(ef, "-")) {
		params[pl] = 0xEF;
		params[pl + 1] = (uint8_t)unhex(params + pl + 2, sizeof(params) - pl - 2, ef);
		pl += 2 + params[pl + 1];
	}
	n = ss_applet_registry_count();
	for (i = 0; i < n && ss_applet_registry_read(i, &inst) == 1; i++)
		;
	assert(i < n);
	memset(&inst, 0, sizeof(inst));
	inst.aid_len = (uint8_t)al;
	memcpy(inst.aid, aid, al);
	inst.module_aid_len = (uint8_t)ml;
	memcpy(inst.module_aid, mod, ml);
	inst.lifecycle = SS_GP_APP_SELECTABLE;
	memcpy(inst.privileges, priv, priv_len);
	/* associated with a Supplementary Security Domain, as when it installs
	 * the application (GP 6.4.1): its registry record + 1 */
	if (sd && strcmp(sd, "-")) {
		uint8_t sd_aid[16];
		size_t sl = unhex(sd_aid, sizeof(sd_aid), sd);
		struct ss_applet_instance sd_inst;
		int rec = ss_applet_registry_find(sd_aid, sl, &sd_inst);

		if (rec < 0)
			return 0x6A88;
		inst.sd = (uint8_t)(rec + 1);
	}
	assert(ss_applet_registry_write(i, &inst) == 0);
	sw = ss_cat_re_install(i, params, pl);
	if (sw == 0x9000)
		sw = ss_fv_install(i, params, pl);
	if (sw == 0x9000 && m->ops->install_full)
		sw = m->ops->install_full(mod, ml, aid, al, priv, priv_len, params, pl);
	else if (sw == 0x9000 && m->ops->install)
		sw = m->ops->install(aid, al, params + 2, params[1]);
	if (sw != 0x9000) {
		ss_cat_re_uninstall(ctx, i);
		ss_fv_uninstall(i);
		assert(ss_applet_registry_write(i, NULL) == 0);
		return sw;
	}
	ss_cat_re_installed(ctx, i);
	return sw;
}

/* DELETE of a load file and its applications (as the ISD does it) */
static uint16_t delete(struct ss_context *ctx, const char *hex)
{
	uint8_t cmd[64] = { 0x80, 0xE4, 0x00, 0x80 }, rsp[16], rsp2[300];
	uint8_t aid[16];
	size_t al = unhex(aid, sizeof(aid), hex), len, n;
	struct ss_applet_instance inst;
	const struct ss_applet_loader *l = ss_applet_loader_get();
	int i, cnt = ss_applet_registry_count();
	static const char isd[] = "00A4040008A00000015100000000";

	/* the ISD is selected on the basic channel first, as for DELETE */
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), isd);
	n = ss_application_apdu_transact(ctx, rsp2, sizeof(rsp2), cmd, &len);
	(void)rsp;
	(void)n;
	for (i = 0; i < cnt; i++) {
		const struct ss_applet_module *m;

		if (ss_applet_registry_read(i, &inst) != 1)
			continue;
		m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
		if (!m || m->elf_aid_len != al || memcmp(m->elf_aid, aid, al))
			continue;
		/* as the ISD: not while selected, not while referenced */
		if (ss_applet_is_selected(ctx, inst.aid, inst.aid_len))
			return 0x6985;
		if (m->ops->delete_check && m->ops->delete_check(inst.aid, inst.aid_len) != 0x9000)
			return 0x6985;
	}
	for (i = 0; i < cnt; i++) {
		const struct ss_applet_module *m;

		if (ss_applet_registry_read(i, &inst) != 1)
			continue;
		m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
		if (!m || m->elf_aid_len != al || memcmp(m->elf_aid, aid, al))
			continue;
		if (m->ops->uninstall)
			m->ops->uninstall(inst.aid, inst.aid_len);
		ss_cat_re_uninstall(ctx, i);
		ss_fv_uninstall(i);
		assert(ss_applet_registry_write(i, NULL) == 0);
	}
	return l->delete_elf(aid, al);
}

/* remote object identifiers of Java Card RMI answers, as 4 hex digits */
static char ids[10][5];

/* @N in a command: the identifier kept */
static void put_ids(char *hex)
{
	char *at;

	while ((at = strchr(hex, '@')) && at[1] >= '0' && at[1] <= '9' && ids[at[1] - '0'][0]) {
		char rest[8192];

		snprintf(rest, sizeof(rest), "%s", at + 2);
		memcpy(at, ids[at[1] - '0'], 4);
		snprintf(at + 4, sizeof(rest), "%s", rest);
	}
}

/* NAME>N: the identifier at the start of the reference (after SELECT, the
 * initial reference in the FCI) kept in @N, and shown so */
static void print_hex_id(const char *name, const uint8_t *p, size_t n)
{
	const char *gt = strchr(name, '>');
	size_t at = n > 12 && p[0] == 0x6F ? 10 : n > 3 && p[0] == 0x81 ? 1 : 0;

	if (!gt || !at) {
		printf("%s: ", name);
		for (size_t i = 0; i < n; i++)
			printf("%02x", p[i]);
		printf("\n");
		return;
	}
	snprintf(ids[gt[1] - '0'], 5, "%02X%02X", p[at], p[at + 1]);
	printf("%s: ", name);
	for (size_t i = 0; i < n; i++) {
		if (i == at) {
			printf("@%c", gt[1]);
			i++;
			continue;
		}
		printf("%02x", p[i]);
	}
	printf("\n");
}

/* NAME: the bytes in hex, all of them */
static void print_hex(const char *name, const uint8_t *p, size_t n)
{
	if (strchr(name, '>')) {
		print_hex_id(name, p, n);
		return;
	}
	printf("%s: ", name);
	for (size_t i = 0; i < n; i++)
		printf("%02x", p[i]);
	printf("\n");
}

static void run(struct ss_context **pctx, const char *path)
{
	FILE *f = fopen(path, "r");
	static char line[8192];

	assert(f);
	while (fgets(line, sizeof(line), f)) {
		char *w[9] = { 0 };
		int n = 0;
		char *p = strtok(line, " \t\r\n");

		while (p && n < 9) {
			w[n++] = p;
			p = strtok(NULL, " \t\r\n");
		}
		if (!n || w[0][0] == '#')
			continue;
		if (!strcmp(w[0], "load")) {
			printf("load %s: %04x\n", w[1], load(w[1]));
		} else if (!strcmp(w[0], "install")) {
			char low[40];
			size_t k;

			for (k = 0; w[3][k] && k < sizeof(low) - 1; k++)
				low[k] = (char)(w[3][k] >= 'A' && w[3][k] <= 'F' ? w[3][k] + 32 : w[3][k]);
			low[k] = 0;
			printf("install %s: %04x\n", low,
			       install(*pctx, w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8]));
		} else if (!strcmp(w[0], "services")) {
			/* INSTALL [for registry update] with Global Service
			 * Parameters ('CB') as the ISD passes them on */
			const struct ss_applet_loader *l = ss_applet_loader_get();
			uint8_t aid[16], names[64];
			size_t al = unhex(aid, sizeof(aid), w[1]), nl = unhex(names, sizeof(names), w[2]);

			assert(l && l->update_services);
			printf("services %s %s: %04x\n", w[1], w[2], l->update_services(aid, al, names, nl));
		} else if (!strcmp(w[0], "delete")) {
			char low[40];
			size_t k;

			for (k = 0; w[1][k] && k < sizeof(low) - 1; k++)
				low[k] = (char)(w[1][k] >= 'A' && w[1][k] <= 'F' ? w[1][k] + 32 : w[1][k]);
			low[k] = 0;
			printf("delete %s: %04x\n", low, delete (*pctx, w[1]));
		} else if (!strcmp(w[0], "open") || !strcmp(w[0], "close")) {
			uint8_t cmd[5] = { 0x00, 0x70, 0x00, 0x00, 0x01 }, rsp[300];
			size_t len = sizeof(cmd), r;

			if (w[0][0] == 'c') {
				cmd[2] = 0x80;
				cmd[3] = (uint8_t)atoi(w[2]);
				len = 4;
			}
			r = ss_application_apdu_transact(*pctx, rsp, sizeof(rsp), cmd, &len);
			printf("%s: %s\n", w[1], ss_hexdump(rsp, r));
		} else if (!strcmp(w[0], "suspend") || !strcmp(w[0], "resume") || !strcmp(w[0], "resume-bad")) {
			/* SUSPEND UICC: the duration of the answer, its token kept for
			 * RESUME (or a wrong one) */
			static uint8_t token[8];
			uint8_t cmd[16] = { 0x80, 0x76, 0x01, 0x00, 0x08 }, rsp[300];
			size_t len = 13, r;

			if (w[0][0] == 's') {
				len = unhex(cmd, sizeof(cmd), w[1]);
			} else {
				memcpy(cmd + 5, token, sizeof(token));
				if (w[0][6])
					cmd[12] ^= 0x01;
			}
			r = ss_application_apdu_transact(*pctx, rsp, sizeof(rsp), cmd, &len);
			if (w[0][0] == 's' && r == 12) {
				memcpy(token, rsp + 2, sizeof(token));
				r = 4;
				rsp[2] = rsp[10];
				rsp[3] = rsp[11];
			}
			printf("%s: %s\n", w[0], ss_hexdump(rsp, r));
		} else if (!strcmp(w[0], "store")) {
			/* STORE DATA for an application as the ISD passes it on
			 * after INSTALL [for personalization]: P1 P2 and the data */
			uint8_t aid[16], d[260], rsp[300];
			size_t al = unhex(aid, sizeof(aid), w[1]), dl = unhex(d, sizeof(d), w[2]);
			struct ss_applet_instance inst;
			const struct ss_applet_module *m = NULL;
			struct ss_applet_cmd c;
			uint16_t sw = 0x6A88;

			if (ss_applet_registry_find(aid, al, &inst) >= 0)
				m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
			memset(&c, 0, sizeof(c));
			c.cla = 0x80;
			c.ins = 0xE2;
			c.p1 = d[0];
			c.p2 = d[1];
			c.data = d + 2;
			c.lc = dl - 2;
			c.rsp = rsp;
			c.rsp_max = 256;
			if (m && m->ops->process_data)
				sw = m->ops->process_data(aid, al, &c);
			rsp[c.rsp_len] = (uint8_t)(sw >> 8);
			rsp[c.rsp_len + 1] = (uint8_t)sw;
			printf("store: %s\n", ss_hexdump(rsp, c.rsp_len + 2));
		} else if (!strcmp(w[0], "atr")) {
			uint8_t atr[40];
			size_t r = ss_atr(*pctx, atr, sizeof(atr));

			printf("atr: %s\n", ss_hexdump(atr, r));
		} else if (!strcmp(w[0], "reset")) {
			ss_reset(*pctx);
			printf("reset\n");
		} else if (!strcmp(w[0], "restart")) {
			/* power off: the virtual machine starts again from storage */
			ss_applet_power_up();
			ss_free_ctx(*pctx);
			ss_jcvm_exit();
			*pctx = ss_new_ctx();
			assert(ss_jcvm_init() == 0);
			ss_reset(*pctx);
			printf("reset\n");
		} else if (!strcmp(w[0], "t0") || !strcmp(w[0], "t0-small")) {
			/* a T=0 TPDU (ss_transact): the response data of a case 2
			 * command and the status, '61xx' for others */
			static uint8_t cmd[300], rsp[300];
			size_t len = unhex(cmd, sizeof(cmd), w[2]), r;

			r = ss_transact(*pctx, rsp, sizeof(rsp), cmd, &len);
			printf("%s: %s\n", w[1], ss_hexdump(rsp, r));
		} else {
			/* a whole APDU, extended length too; "-small" at the end of
			 * the name: a response buffer of 258 bytes */
			static uint8_t cmd[4096], rsp[4096];
			size_t len, r, n = strlen(w[0]);

			put_ids(w[1]);
			len = unhex(cmd, sizeof(cmd), w[1]);
			size_t room = n > 6 && !strcmp(w[0] + n - 6, "-small") ? 258 : sizeof(rsp);

			r = ss_application_apdu_transact(*pctx, rsp, room, cmd, &len);
			if (w[0][strlen(w[0]) - 1] == '~' && r >= 2)
				/* random data (a ciphertext): its length and the status */
				printf("%s: (%zu) %s\n", w[0], r - 2, ss_hexdump(rsp + r - 2, 2));
			else
				print_hex(w[0], rsp, r);
		}
	}
	fclose(f);
}

int main(void)
{
	struct ss_context *ctx;
	char path[512];
	size_t i;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = getenv("JCVM_LOG") ? 0xFFFFFFFF : 0;
	ctx = ss_new_ctx();
	assert(ss_jcvm_init() == 0);
	ss_reset(ctx);
	if (getenv("JCVM_SCRIPT")) {
		/* one script of another place, for writing the tests */
		run(&ctx, getenv("JCVM_SCRIPT"));
		ss_free_ctx(ctx);
		ss_jcvm_exit();
		return 0;
	}
	for (i = 0; i < sizeof(scripts) / sizeof(scripts[0]); i++) {
		snprintf(path, sizeof(path), "%s/%s.script", JCVM_TEST_DIR, scripts[i]);
		printf("== %s\n", scripts[i]);
		run(&ctx, path);
	}
	ss_free_ctx(ctx);
	ss_jcvm_exit();
	printf("done\n");
	return 0;
}
