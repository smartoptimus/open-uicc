/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Applications and the Issuer Security Domain (GlobalPlatform Card
 * Specification v2.3 with Amendment D, SCP03), end to end:
 *
 * - SELECT of the ISD, GET DATA, management commands refused without a
 *   secure channel, INITIALIZE UPDATE / EXTERNAL AUTHENTICATE at security
 *   levels '01', '03' and '33' with a host side written here,
 * - GET STATUS, INSTALL of a native module, selection of the application
 *   on a logical channel, routing of its commands, secure messaging refused
 *   for it, deselection by SELECT of a file and by closing the channel,
 * - SET STATUS (application lock, card lock), PUT KEY (new AES-256 key
 *   set, wrong key check value), DELETE,
 * - the registry and the key sets after a new context,
 * - INSTALL [for load] and LOAD through a load file handler, which
 *   registers the loaded module; DELETE of the load file with its
 *   application,
 * - rejection of plain commands and wrong C-MACs in a session.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/softsim/applet.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_sha1.h"
#include "src/softsim/uicc/scp03.h"
#include "tests/secret_lock.h"

extern uint32_t ss_log_mask;

#define ISD_AID "a000000151000000"
#define ELF_AID "a0000000ff0101"
#define MOD_AID "a0000000ff010101"
#define APP_AID "a0000000ff01010101"
/* the ARA-M of the profile (built-in module, GP SEAC) */
#define ARA_STATUS "e3284f09a00000015141434c009f700107c503000000c408a00000015141434ccc08" ISD_AID

static struct ss_context *ctx;

/* ------------------------------------------------------------------------
 * A native module: echo (INS '30'), number of commands (INS '32')
 * ---------------------------------------------------------------------- */

static unsigned int installs, uninstalls, selects, deselects;
static uint8_t last_params[16];
static size_t last_params_len;

struct echo_state {
	unsigned int commands;
};
static struct echo_state echo_states[4];

static uint16_t echo_install(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t params_len)
{
	(void)aid;
	(void)aid_len;
	installs++;
	assert(params_len <= sizeof(last_params));
	memcpy(last_params, params, params_len);
	last_params_len = params_len;
	return 0x9000;
}

static uint16_t echo_select(void **priv, const uint8_t *aid, size_t aid_len, uint8_t *rsp, size_t *rsp_len)
{
	struct echo_state *st = &echo_states[selects % 4];

	selects++;
	memset(st, 0, sizeof(*st));
	*priv = st;
	/* FCI with the AID */
	rsp[0] = 0x6F;
	rsp[1] = aid_len + 2;
	rsp[2] = 0x84;
	rsp[3] = aid_len;
	memcpy(rsp + 4, aid, aid_len);
	*rsp_len = aid_len + 4;
	return 0x9000;
}

static void echo_deselect(void *priv)
{
	assert(priv);
	deselects++;
}

static uint16_t echo_process(void *priv, struct ss_applet_cmd *cmd)
{
	struct echo_state *st = priv;

	st->commands++;
	switch (cmd->ins) {
	case 0x30:
		memcpy(cmd->rsp, cmd->data, cmd->lc);
		cmd->rsp_len = cmd->lc;
		return 0x9000;
	case 0x32:
		cmd->rsp[0] = st->commands;
		cmd->rsp[1] = cmd->channel;
		cmd->rsp_len = 2;
		return 0x9000;
	default:
		return 0x6D00;
	}
}

static void echo_uninstall(const uint8_t *aid, size_t aid_len)
{
	(void)aid;
	(void)aid_len;
	uninstalls++;
}

static const struct ss_applet_ops echo_ops = {
	.install = echo_install,
	.select = echo_select,
	.deselect = echo_deselect,
	.process = echo_process,
	.uninstall = echo_uninstall,
};

static struct ss_applet_module echo_module = {
	.name = "echo",
	.elf_aid = { 0xa0, 0x00, 0x00, 0x00, 0xff, 0x01, 0x01 },
	.elf_aid_len = 7,
	.module_aid = { 0xa0, 0x00, 0x00, 0x00, 0xff, 0x01, 0x01, 0x01 },
	.module_aid_len = 8,
	.ops = &echo_ops,
};

/* ------------------------------------------------------------------------
 * A load file handler: the load file data block is a module AID; the
 * loaded module behaves like the echo module.
 * ---------------------------------------------------------------------- */

static struct ss_applet_module loaded_module = {
	.name = "loaded",
	.ops = &echo_ops,
	.loaded = true,
};
static unsigned int blocks, elf_deletes;

static uint16_t ldr_begin(const uint8_t *elf_aid, size_t elf_aid_len, const uint8_t *params, size_t params_len)
{
	(void)params;
	(void)params_len;
	memcpy(loaded_module.elf_aid, elf_aid, elf_aid_len);
	loaded_module.elf_aid_len = elf_aid_len;
	loaded_module.module_aid_len = 0;
	blocks = 0;
	return 0x9000;
}

static uint16_t ldr_block(uint8_t block_nr, bool last, const uint8_t *data, size_t len)
{
	assert(block_nr == blocks);
	blocks++;
	assert(loaded_module.module_aid_len + len <= SS_APPLET_AID_MAX);
	memcpy(loaded_module.module_aid + loaded_module.module_aid_len, data, len);
	loaded_module.module_aid_len += len;
	if (last && ss_applet_register_module(&loaded_module) != 0)
		return 0x6A80;
	return 0x9000;
}

static uint16_t ldr_delete(const uint8_t *elf_aid, size_t elf_aid_len)
{
	assert(elf_aid_len == loaded_module.elf_aid_len && !memcmp(elf_aid, loaded_module.elf_aid, elf_aid_len));
	ss_applet_unregister_module(&loaded_module);
	elf_deletes++;
	return 0x9000;
}

static const struct ss_applet_loader loader = {
	.load_begin = ldr_begin,
	.load_block = ldr_block,
	.delete_elf = ldr_delete,
};

/* ------------------------------------------------------------------------
 * Transport
 * ---------------------------------------------------------------------- */

static uint16_t send_raw(const uint8_t *cmd, size_t cmd_len, uint8_t *resp, size_t *resp_len)
{
	uint8_t buf[300];
	size_t len = cmd_len;

	memcpy(buf, cmd, cmd_len);
	*resp_len = ss_application_apdu_transact(ctx, resp, 300, buf, &len);
	assert(*resp_len >= 2);
	*resp_len -= 2;
	return (resp[*resp_len] << 8) | resp[*resp_len + 1];
}

/* Send a plain APDU; check the status word and, unless NULL, the beginning
 * of the response */
static void expect(const char *name, const char *hex, const char *exp_prefix, uint16_t exp_sw)
{
	uint8_t cmd[300], resp[300], exp[300];
	size_t cmd_len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len;
	uint16_t sw = send_raw(cmd, cmd_len, resp, &resp_len);

	printf("%s: %s %04x\n", name, ss_hexdump(resp, resp_len), sw);
	assert(sw == exp_sw);
	if (exp_prefix) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_prefix);
		assert(resp_len >= exp_len && memcmp(resp, exp, exp_len) == 0);
	}
}

/* T=0 TPDU through ss_transact(): no automatic GET RESPONSE */
static void expect_t0(const char *name, const char *hex, const char *exp_prefix, uint16_t exp_sw)
{
	uint8_t cmd[300], resp[300], exp[300];
	size_t cmd_len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len = ss_transact(ctx, resp, sizeof(resp), cmd, &cmd_len);
	uint16_t sw;

	assert(resp_len >= 2);
	resp_len -= 2;
	sw = (resp[resp_len] << 8) | resp[resp_len + 1];
	printf("%s (T=0): %s %04x\n", name, ss_hexdump(resp, resp_len), sw);
	assert(sw == exp_sw);
	if (exp_prefix) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_prefix);
		assert(resp_len >= exp_len && memcmp(resp, exp, exp_len) == 0);
	}
}

/* ------------------------------------------------------------------------
 * Host side of SCP03
 * ---------------------------------------------------------------------- */

struct host {
	uint8_t key_len;
	uint8_t enc[32], mac[32], dek[32];
	uint8_t s_enc[32], s_mac[32], s_rmac[32];
	uint8_t mcv[16];
	uint32_t counter;
	uint8_t sl;
	uint8_t cla; /* class with the channel number */
};

static void host_keys(struct host *h, uint8_t key_len, uint8_t enc0, uint8_t mac0, uint8_t dek0)
{
	unsigned int i;

	memset(h, 0, sizeof(*h));
	h->key_len = key_len;
	for (i = 0; i < key_len; i++) {
		h->enc[i] = enc0 + i;
		h->mac[i] = mac0 + i;
		h->dek[i] = dek0 + i;
	}
}

static void aes_cbc(const uint8_t *key, size_t key_len, const uint8_t icv[16], uint8_t *data, size_t len, bool encrypt)
{
	uint8_t chain[16], next[16];
	size_t pos;
	unsigned int i;
	struct ss_aes_ctx c;

	ss_aes_setkey(&c, key, key_len);

	memcpy(chain, icv, 16);
	for (pos = 0; pos < len; pos += 16) {
		if (encrypt) {
			for (i = 0; i < 16; i++)
				chain[i] ^= data[pos + i];
			ss_aes_encrypt_block(&c, chain, chain);
			memcpy(data + pos, chain, 16);
		} else {
			memcpy(next, data + pos, 16);
			ss_aes_decrypt_block(&c, data + pos, data + pos);
			for (i = 0; i < 16; i++)
				data[pos + i] ^= chain[i];
			memcpy(chain, next, 16);
		}
	}
	ss_aes_clear(&c);
}

static void counter_icv(const struct host *h, uint8_t icv[16], bool response)
{
	uint8_t block[16] = { 0 };
	struct ss_aes_ctx c;

	block[0] = response ? 0x80 : 0x00;
	block[12] = h->counter >> 24;
	block[13] = h->counter >> 16;
	block[14] = h->counter >> 8;
	block[15] = h->counter;
	ss_aes_setkey(&c, h->s_enc, h->key_len);
	ss_aes_encrypt_block(&c, block, icv);
	ss_aes_clear(&c);
}

/* Build a protected command APDU (header, Lc, data, C-MAC, Le '00') */
static size_t host_wrap(struct host *h, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len,
			uint8_t *apdu)
{
	uint8_t body[300], icv[16], mac[16];
	size_t n = len;

	memcpy(body, data, len);
	if (h->sl & SCP03_SL_CDEC) {
		h->counter++;
		if (n) {
			body[n++] = 0x80;
			while (n % 16)
				body[n++] = 0x00;
			counter_icv(h, icv, false);
			aes_cbc(h->s_enc, h->key_len, icv, body, n, true);
		}
	}
	apdu[0] = (h->cla & 0xF3) | 0x04;
	apdu[1] = ins;
	apdu[2] = p1;
	apdu[3] = p2;
	apdu[4] = n + 8;
	memcpy(apdu + 5, body, n);
	{
		/* C-MAC over MCV, the header with CLA '84' (channel 0) and data */
		uint8_t hdr[5 + 300];

		memcpy(hdr, apdu, 5 + n);
		hdr[0] = (h->cla & 0xF0) | 0x04;
		ss_scp03_cmac(mac, h->s_mac, h->key_len, h->mcv, 16, hdr, 5 + n);
	}
	memcpy(h->mcv, mac, 16);
	memcpy(apdu + 5 + n, mac, 8);
	apdu[5 + n + 8] = 0x00;
	return 5 + n + 8 + 1;
}

/* Check and decrypt a protected response in place; returns the plain length */
static size_t host_unwrap(struct host *h, uint8_t *resp, size_t len, uint16_t sw)
{
	uint8_t buf[300], mac[16], icv[16];

	if (sw != 0x9000 && (sw >> 8) != 0x62 && (sw >> 8) != 0x63)
		return len;
	if (h->sl & SCP03_SL_RMAC) {
		assert(len >= 8);
		len -= 8;
		memcpy(buf, resp, len);
		buf[len] = sw >> 8;
		buf[len + 1] = sw;
		ss_scp03_cmac(mac, h->s_rmac, h->key_len, h->mcv, 16, buf, len + 2);
		assert(memcmp(mac, resp + len, 8) == 0);
	}
	if ((h->sl & SCP03_SL_RENC) && len) {
		assert(len % 16 == 0);
		counter_icv(h, icv, true);
		aes_cbc(h->s_enc, h->key_len, icv, resp, len, false);
		while (len && resp[len - 1] == 0x00)
			len--;
		assert(len && resp[len - 1] == 0x80);
		len--;
	}
	return len;
}

/* Send a protected command; returns the status word, the plain response
 * goes to resp */
static uint16_t host_send(struct host *h, uint8_t ins, uint8_t p1, uint8_t p2, const char *data_hex, uint8_t *resp,
			  size_t *resp_len)
{
	uint8_t data[256], apdu[300];
	size_t len = ss_binary_from_hexstr(data, sizeof(data), data_hex);
	size_t apdu_len = host_wrap(h, ins, p1, p2, data, len, apdu);
	uint16_t sw = send_raw(apdu, apdu_len, resp, resp_len);

	*resp_len = host_unwrap(h, resp, *resp_len, sw);
	return sw;
}

static void host_expect(struct host *h, const char *name, uint8_t ins, uint8_t p1, uint8_t p2, const char *data_hex,
			const char *exp_prefix, uint16_t exp_sw)
{
	uint8_t resp[300], exp[300];
	size_t resp_len;
	uint16_t sw = host_send(h, ins, p1, p2, data_hex, resp, &resp_len);

	printf("%s: %s %04x\n", name, ss_hexdump(resp, resp_len), sw);
	assert(sw == exp_sw);
	if (exp_prefix) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_prefix);
		assert(resp_len >= exp_len && memcmp(resp, exp, exp_len) == 0);
	}
}

/* INITIALIZE UPDATE and EXTERNAL AUTHENTICATE; returns the status word of
 * EXTERNAL AUTHENTICATE. With bad_cryptogram the host cryptogram is wrong. */
static uint16_t host_open(struct host *h, uint8_t cla, uint8_t kvn, uint8_t sl, bool bad_cryptogram, uint32_t exp_seq)
{
	uint8_t apdu[32], resp[300], context[16], cryptogram[16], mac[16];
	static const uint8_t host_challenge[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
	size_t resp_len;
	uint16_t sw;

	h->cla = cla;
	h->counter = 0;
	memset(h->mcv, 0, 16);

	apdu[0] = 0x80 | (cla & 0x03);
	apdu[1] = 0x50;
	apdu[2] = kvn;
	apdu[3] = 0x00;
	apdu[4] = 8;
	memcpy(apdu + 5, host_challenge, 8);
	apdu[13] = 0x00;
	sw = send_raw(apdu, 14, resp, &resp_len);
	printf("INITIALIZE UPDATE: %s %04x\n", ss_hexdump(resp, resp_len), sw);
	assert(sw == 0x9000 && resp_len == 32);
	assert(resp[11] == 0x03 && resp[12] == 0x70);
	assert((uint32_t)((resp[29] << 16) | (resp[30] << 8) | resp[31]) == exp_seq);

	/* session keys and cryptograms */
	memcpy(context, host_challenge, 8);
	memcpy(context + 8, resp + 13, 8);
	ss_scp03_kdf(h->s_enc, h->key_len, h->enc, h->key_len, SCP03_DC_S_ENC, context, 16);
	ss_scp03_kdf(h->s_mac, h->key_len, h->mac, h->key_len, SCP03_DC_S_MAC, context, 16);
	ss_scp03_kdf(h->s_rmac, h->key_len, h->mac, h->key_len, SCP03_DC_S_RMAC, context, 16);
	ss_scp03_kdf(cryptogram, 8, h->s_mac, h->key_len, SCP03_DC_CARD_CRYPTOGRAM, context, 16);
	assert(memcmp(cryptogram, resp + 21, 8) == 0);
	ss_scp03_kdf(cryptogram, 8, h->s_mac, h->key_len, SCP03_DC_HOST_CRYPTOGRAM, context, 16);
	if (bad_cryptogram)
		cryptogram[0] ^= 0x01;

	/* EXTERNAL AUTHENTICATE with C-MAC */
	apdu[0] = 0x84 | (cla & 0x03);
	apdu[1] = 0x82;
	apdu[2] = sl;
	apdu[3] = 0x00;
	apdu[4] = 16;
	memcpy(apdu + 5, cryptogram, 8);
	{
		uint8_t hdr[13];

		memcpy(hdr, apdu, 13);
		hdr[0] = 0x84;
		ss_scp03_cmac(mac, h->s_mac, h->key_len, h->mcv, 16, hdr, 13);
	}
	memcpy(h->mcv, mac, 16);
	memcpy(apdu + 13, mac, 8);
	sw = send_raw(apdu, 21, resp, &resp_len);
	printf("EXTERNAL AUTHENTICATE (SL %02x): %04x\n", sl, sw);
	h->sl = sl;
	return sw;
}

/* ------------------------------------------------------------------------
 * PUT KEY data field for an AES key set
 * ---------------------------------------------------------------------- */

static void put_key_data(char *hex, const struct host *session, uint8_t kvn, uint8_t key_len, uint8_t base,
			 bool bad_kcv)
{
	static const uint8_t zero[16];
	uint8_t key[32], block[48], kcv[16], ones[16];
	unsigned int k, i, block_len;
	char *p = hex;
	struct ss_aes_ctx c;

	p += sprintf(p, "%02x", kvn);
	for (k = 0; k < 3; k++) {
		for (i = 0; i < key_len; i++)
			key[i] = base + 0x10 * k + i;
		memcpy(block, key, key_len);
		block_len = (key_len + 15) / 16 * 16;
		memset(block + key_len, 0, block_len - key_len);
		aes_cbc(session->dek, session->key_len, zero, block, block_len, true);
		memset(ones, 0x01, 16);
		ss_aes_setkey(&c, key, key_len);
		ss_aes_encrypt_block(&c, ones, kcv);
		ss_aes_clear(&c);
		if (bad_kcv && k == 1)
			kcv[0] ^= 0xff;
		if (key_len % 16)
			p += sprintf(p, "88%02x%02x", block_len + 1, key_len);
		else
			p += sprintf(p, "88%02x", block_len);
		for (i = 0; i < block_len; i++)
			p += sprintf(p, "%02x", block[i]);
		p += sprintf(p, "03%02x%02x%02x", kcv[0], kcv[1], kcv[2]);
	}
}

/* PUT KEY data field for a PSK TLS key set of SCP81 (GP Amendment B 3.8.1):
 * a PSK of 16 bytes from base, KCV the first 3 bytes of its SHA-1 digest,
 * and an AES-128 DEK from base + 0x10 */
static void put_key_psk_data(char *hex, const struct host *session, uint8_t kvn, uint8_t base, bool bad_kcv)
{
	static const uint8_t zero[16];
	uint8_t key[16], block[16], kcv[SS_SHA1_LEN], ones[16];
	struct ss_aes_ctx c;
	unsigned int i;
	char *p = hex;

	p += sprintf(p, "%02x", kvn);
	for (i = 0; i < 16; i++)
		key[i] = base + i;
	memcpy(block, key, 16);
	aes_cbc(session->dek, session->key_len, zero, block, 16, true);
	ss_sha1(kcv, key, 16);
	if (bad_kcv)
		kcv[0] ^= 0xff;
	p += sprintf(p, "851110");
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", block[i]);
	p += sprintf(p, "03%02x%02x%02x", kcv[0], kcv[1], kcv[2]);
	for (i = 0; i < 16; i++)
		key[i] = base + 0x10 + i;
	memcpy(block, key, 16);
	aes_cbc(session->dek, session->key_len, zero, block, 16, true);
	memset(ones, 0x01, 16);
	ss_aes_setkey(&c, key, 16);
	ss_aes_encrypt_block(&c, ones, kcv);
	ss_aes_clear(&c);
	p += sprintf(p, "8810");
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", block[i]);
	sprintf(p, "03%02x%02x%02x", kcv[0], kcv[1], kcv[2]);
}

/* STORE DATA data field for a PSK TLS key set (GP Amendment B 3.8.2): DGI
 * '00B9' with the CRT of the PSK (16 bytes from base) and, with_dek, of an
 * AES-128 DEK from base + 0x10, then a DGI '8113' with each key encrypted
 * with the session's DEK */
static void store_psk_data(char *hex, const struct host *session, uint8_t kvn, uint8_t base, bool with_dek,
			   bool bad_kcv)
{
	static const uint8_t zero[16];
	uint8_t psk[16], dek[16], block[16], digest[SS_SHA1_LEN], kcv_dek[16], ones[16];
	struct ss_aes_ctx c;
	unsigned int i;
	char *p = hex;

	for (i = 0; i < 16; i++) {
		psk[i] = base + i;
		dek[i] = base + 0x10 + i;
	}
	ss_sha1(digest, psk, 16);
	if (bad_kcv)
		digest[1] ^= 0xff;
	memset(ones, 0x01, 16);
	ss_aes_setkey(&c, dek, 16);
	ss_aes_encrypt_block(&c, ones, kcv_dek);
	ss_aes_clear(&c);
	p += sprintf(p, "00b9%02x", with_dek ? 0x2c : 0x16);
	p += sprintf(p, "b9149501308001858101108201018301%02x8403%02x%02x%02x", kvn, digest[0], digest[1], digest[2]);
	if (with_dek)
		p += sprintf(p, "b9149501488001888101108201028301%02x8403%02x%02x%02x", kvn, kcv_dek[0], kcv_dek[1],
			     kcv_dek[2]);
	memcpy(block, psk, 16);
	aes_cbc(session->dek, session->key_len, zero, block, 16, true);
	p += sprintf(p, "811310");
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", block[i]);
	if (with_dek) {
		memcpy(block, dek, 16);
		aes_cbc(session->dek, session->key_len, zero, block, 16, true);
		p += sprintf(p, "811310");
		for (i = 0; i < 16; i++)
			p += sprintf(p, "%02x", block[i]);
	}
	*p = 0;
}

/* ------------------------------------------------------------------------ */

int main(void)
{
	struct host h, h2;
	char hex[512];
	uint8_t resp[300];
	size_t resp_len;

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	secret_lock();
	assert(ss_applet_register_module(&echo_module) == 0);
	/* the same module twice, and an invalid one */
	assert(ss_applet_register_module(&echo_module) != 0);
	{
		struct ss_applet_module bad = echo_module;

		bad.ops = NULL;
		assert(ss_applet_register_module(&bad) != 0);
	}

	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	printf("== ISD without a secure channel\n");
	expect("SELECT ISD", "00a4040008" ISD_AID "00", "6f5b8408" ISD_AID "a54f734906072a864886fc6b01", 0x9000);
	expect("GET DATA card data", "80ca006600",
	       "664b734906072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03640b06092a864886fc6b040370"
	       "640b06092a864886fc6b040235640b06092a864886fc6b04110b",
	       0x9000);
	expect("GET DATA key information", "80ca00e000",
	       "e030c004013088"
	       "10c004023088"
	       "10c004033088"
	       "10c004012080"
	       "10c004022080"
	       "10c004032080"
	       "10c004014085"
	       "10c004024088"
	       "10",
	       0x9000);
	expect("GET DATA sequence counter", "00ca00c100", "c103000000", 0x9000);
	expect("GET DATA unknown", "80ca9f7f00", NULL, 0x6a88);
	expect("GET STATUS plain", "80f28002024f0000", NULL, 0x6982);
	expect("INSTALL plain", "80e60c0000", NULL, 0x6982);
	expect("C-MAC without session", "84f280020a4f000102030405060708", NULL, 0x6982);
	expect("EXTERNAL AUTHENTICATE without INITIALIZE UPDATE", "8482010010000102030405060708090a0b0c0d0e0f", NULL,
	       0x6985);
	expect("unknown class", "00f2800000", NULL, 0x6e00);
	expect("unknown instruction", "809a000000", NULL, 0x6d00);
	expect("INITIALIZE UPDATE unknown KVN", "805031000811223344556677880000", NULL, 0x6a88);

	printf("== ISD over T=0\n");
	expect_t0("SELECT ISD", "00a4040008" ISD_AID, NULL, 0x615d);
	expect_t0("GET RESPONSE", "00c000005d", "6f5b8408" ISD_AID, 0x9000);
	expect_t0("GET DATA, Le too short", "80ca006610", NULL, 0x6c4d);
	expect_t0("GET DATA, right Le", "80ca00664d", "664b7349", 0x9000);
	expect_t0("GET DATA, Le 00", "80ca006600", "664b7349", 0x9000);
	expect_t0("INITIALIZE UPDATE, unknown KVN", "80503100081122334455667788", NULL, 0x6a88);
	expect_t0("data shorter than P3", "8050000008112233", NULL, 0x6700);

	printf("== secure channel\n");
	host_keys(&h, 16, 0x00, 0x10, 0x20);
	assert(host_open(&h, 0x80, 0x00, 0x01, true, 1) == 0x6300);
	/* the session is gone: no second try of EXTERNAL AUTHENTICATE */
	expect("EXTERNAL AUTHENTICATE again", "8482010010000102030405060708090a0b0c0d0e0f", NULL, 0x6985);
	assert(host_open(&h, 0x80, 0x30, 0x01, false, 2) == 0x9000);
	host_expect(&h, "GET STATUS ISD (SL 01)", 0xf2, 0x80, 0x02, "4f00", "e3134f08" ISD_AID "9f70010fc5039efe80",
		    0x9000);
	/* a wrong C-MAC closes the session */
	{
		uint8_t apdu[64];
		size_t len = host_wrap(&h, 0xf2, 0x80, 0x02, (const uint8_t *)"\x4f\x00", 2, apdu);

		apdu[len - 2] ^= 0x01;
		assert(send_raw(apdu, len, resp, &resp_len) == 0x6982);
		len = host_wrap(&h, 0xf2, 0x80, 0x02, (const uint8_t *)"\x4f\x00", 2, apdu);
		assert(send_raw(apdu, len, resp, &resp_len) == 0x6982);
		printf("wrong C-MAC: session closed\n");
	}

	assert(host_open(&h, 0x80, 0x30, 0x03, false, 3) == 0x9000);
	host_expect(&h, "GET STATUS load files (SL 03)", 0xf2, 0x10, 0x02, "4f00",
		    "e3214f07" ELF_AID "9f700101cc08" ISD_AID "8408" MOD_AID, 0x9000);
	/* a plain command in a session with C-MAC closes it */
	expect("plain command in session", "80f28002024f0000", NULL, 0x6982);
	expect("GET DATA after the session", "80ca00c100", "c103000003", 0x9000);

	assert(host_open(&h, 0x80, 0x30, 0x33, false, 4) == 0x9000);
	host_expect(&h, "GET STATUS applications (SL 33)", 0xf2, 0x40, 0x02, "4f00", ARA_STATUS, 0x9000);
	host_expect(&h, "GET STATUS next without first", 0xf2, 0x40, 0x03, "4f00", NULL, 0x6a88);
	host_expect(&h, "GET STATUS bad P1", 0xf2, 0xc0, 0x02, "4f00", NULL, 0x6a86);

	printf("== INSTALL\n");
	host_expect(&h, "INSTALL unknown module", 0xe6, 0x0c, 0x00,
		    "07" ELF_AID "08a0000000ff010199"
		    "09" APP_AID "0100"
		    "02c900"
		    "00",
		    NULL, 0x6a88);
	host_expect(&h, "INSTALL security domain", 0xe6, 0x0c, 0x00,
		    "07" ELF_AID "08" MOD_AID "09" APP_AID "0180"
		    "02c900"
		    "00",
		    NULL, 0x6a80);
	host_expect(&h, "INSTALL with the ISD AID", 0xe6, 0x0c, 0x00,
		    "07" ELF_AID "08" MOD_AID "08" ISD_AID "0100"
		    "02c900"
		    "00",
		    NULL, 0x6a80);
	host_expect(&h, "INSTALL [for install]", 0xe6, 0x04, 0x00,
		    "07" ELF_AID "08" MOD_AID "09" APP_AID "0100"
		    "06ef00c902abcd"
		    "00",
		    "00", 0x9000);
	assert(installs == 1 && last_params_len == 2 && last_params[0] == 0xab && last_params[1] == 0xcd);
	host_expect(&h, "INSTALL same AID", 0xe6, 0x0c, 0x00,
		    "07" ELF_AID "08" MOD_AID "09" APP_AID "0100"
		    "02c900"
		    "00",
		    NULL, 0x6a80);
	host_expect(&h, "GET STATUS applications", 0xf2, 0x40, 0x02, "4f00",
		    ARA_STATUS "e3274f09" APP_AID "9f700103c5030000"
			       "00c407" ELF_AID "cc08" ISD_AID,
		    0x9000);
	/* INSTALLED is not selectable yet */
	expect("SELECT installed application", "00a4040009" APP_AID "00", NULL, 0x6a82);
	host_expect(&h, "INSTALL [for make selectable]", 0xe6, 0x08, 0x00,
		    "0000"
		    "09" APP_AID "0100"
		    "00"
		    "00",
		    "00", 0x9000);

	printf("== application on a logical channel\n");
	/* the session of channel 0 continues while channel 1 is used */
	expect("MANAGE CHANNEL open", "0070000001", "01", 0x9000);
	expect("SELECT application on channel 1", "01a4040009" APP_AID "00", "6f0b8409" APP_AID, 0x9000);
	assert(selects == 1);
	expect("echo", "813000000401020304", "01020304", 0x9000);
	expect("count", "8132000000", "0201", 0x9000);
	expect("STATUS goes to the application", "81f2000000", NULL, 0x6d00);
	/* CAT commands concern the card: FETCH without a pending command is
	 * answered by the card ('6A81'), not with the module's '6D00' */
	expect("FETCH stays with the card", "8112000000", NULL, 0x6a81);
	expect("secure messaging for the application", "8530000000", NULL, 0x6882);
	expect("GET RESPONSE stays with the card", "01c0000000", NULL, 0x6f00);
	expect("SELECT right-truncated AID", "01a4040007a0000000ff010100", "6f0b8409" APP_AID, 0x9000);
	assert(selects == 2 && deselects == 1);
	expect("SELECT MF on channel 1", "01a40004023f0000", NULL, 0x9000);
	assert(deselects == 2);
	expect("STATUS after SELECT MF (file system)", "81f2000000", NULL, 0x9000);
	expect("SELECT application again", "01a4040c09" APP_AID, NULL, 0x9000);

	printf("== SET STATUS, DELETE\n");
	host_expect(&h, "DELETE selected application", 0xe4, 0x00, 0x00, "4f09" APP_AID, NULL, 0x6985);
	expect("MANAGE CHANNEL close", "0070800100", NULL, 0x9000);
	assert(deselects == 3);
	host_expect(&h, "SET STATUS lock application", 0xf0, 0x40, 0x80, APP_AID, NULL, 0x9000);
	expect("SELECT locked application", "00a4040009" APP_AID "00", NULL, 0x6a82);
	host_expect(&h, "SET STATUS unlock application", 0xf0, 0x40, 0x00, APP_AID, NULL, 0x9000);
	host_expect(&h, "SET STATUS application state", 0xf0, 0x40, 0x0f, APP_AID, NULL, 0x6a80);
	host_expect(&h, "GET STATUS application state", 0xf2, 0x40, 0x02, "4f05a0000000ff",
		    "e3274f09" APP_AID "9f700107", 0x9000);
	host_expect(&h, "SET STATUS card locked", 0xf0, 0x80, 0x7f, "", NULL, 0x9000);
	expect("SELECT application, card locked", "00a4040009" APP_AID "00", NULL, 0x6a82);
	host_expect(&h, "SET STATUS card initialized", 0xf0, 0x80, 0x07, "", NULL, 0x6a80);
	host_expect(&h, "SET STATUS card secured", 0xf0, 0x80, 0x0f, "", NULL, 0x9000);
	host_expect(&h, "DELETE ISD", 0xe4, 0x00, 0x00, "4f08" ISD_AID, NULL, 0x6985);
	host_expect(&h, "DELETE built-in load file", 0xe4, 0x00, 0x80, "4f07" ELF_AID, NULL, 0x6985);

	printf("== PUT KEY\n");
	put_key_data(hex, &h, 0x31, 32, 0x40, true);
	host_expect(&h, "PUT KEY wrong KCV", 0xd8, 0x00, 0x81, hex, NULL, 0x9485);
	put_key_data(hex, &h, 0x30, 32, 0x40, false);
	host_expect(&h, "PUT KEY existing KVN as new", 0xd8, 0x00, 0x81, hex, NULL, 0x6a80);
	put_key_data(hex, &h, 0x31, 32, 0x40, false);
	host_expect(&h, "PUT KEY replace unknown KVN", 0xd8, 0x35, 0x81, hex, NULL, 0x6a88);
	host_expect(&h, "PUT KEY AES-256 key set", 0xd8, 0x00, 0x81, hex, "31", 0x9000);
	put_key_data(hex, &h, 0x32, 24, 0x80, false);
	host_expect(&h, "PUT KEY AES-192 key set", 0xd8, 0x00, 0x81, hex, "32", 0x9000);
	host_expect(&h, "PUT KEY one key", 0xd8, 0x00, 0x01, hex, NULL, 0x6a86);
	put_key_psk_data(hex, &h, 0x41, 0x90, true);
	host_expect(&h, "PUT KEY PSK TLS key set, wrong KCV", 0xd8, 0x00, 0x01, hex, NULL, 0x9485);
	put_key_psk_data(hex, &h, 0x41, 0x90, false);
	host_expect(&h, "PUT KEY PSK TLS key set", 0xd8, 0x00, 0x01, hex, "41", 0x9000);
	store_psk_data(hex, &h, 0x41, 0xc0, true, true);
	host_expect(&h, "STORE DATA PSK TLS key set, wrong KCV", 0xe2, 0x88, 0x00, hex, NULL, 0x6982);
	store_psk_data(hex, &h, 0x41, 0xc0, true, false);
	host_expect(&h, "STORE DATA PSK TLS key set", 0xe2, 0x88, 0x00, hex, NULL, 0x9000);
	store_psk_data(hex, &h, 0x41, 0xd0, false, false);
	host_expect(&h, "STORE DATA PSK alone, the DEK kept", 0xe2, 0x88, 0x00, hex, NULL, 0x9000);
	host_expect(&h, "STORE DATA administration session parameters, first part", 0xe2, 0x10, 0x00,
		    "850b850905636172", NULL, 0x9000);
	host_expect(&h, "STORE DATA administration session parameters, wrong block", 0xe2, 0x90, 0x02, "6473024101",
		    NULL, 0x6a86);
	host_expect(&h, "STORE DATA administration session parameters, first part again", 0xe2, 0x10, 0x00,
		    "850b850905636172", NULL, 0x9000);
	host_expect(&h, "STORE DATA administration session parameters, second part", 0xe2, 0x90, 0x01, "6473024101",
		    NULL, 0x9000);
	host_expect(&h, "GET DATA administration session parameters of two parts", 0xca, 0x00, 0x85, "",
		    "850b8509056361726473024101", 0x9000);
	host_expect(&h, "STORE DATA administration session parameters", 0xe2, 0x90, 0x00, "850b8509056361726473024101",
		    NULL, 0x9000);
	host_expect(&h, "GET DATA administration session parameters", 0xca, 0x00, 0x85, "",
		    "850b8509056361726473024101", 0x9000);
	host_expect(&h, "GET DATA administration session parameters, '89'", 0xca, 0x00, 0x85, "5c0189", NULL, 0x6a88);
	host_expect(&h, "STORE DATA administration session parameters removed", 0xe2, 0x90, 0x00, "8500", NULL, 0x9000);
	host_expect(&h, "GET DATA administration session parameters, none", 0xca, 0x00, 0x85, "", NULL, 0x6a88);
	host_expect(&h, "GET STATUS ISD after PUT KEY", 0xf2, 0x80, 0x02, "4f00", "e313", 0x9000);

	printf("== a new context\n");
	ss_free_ctx(ctx);
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
	expect("SELECT ISD", "00a4040008" ISD_AID "00", NULL, 0x9000);
	expect("GET DATA key information", "80ca00e000",
	       "e060c004013088"
	       "10c004023088"
	       "10c004033088"
	       "10"
	       "c004012080"
	       "10c004022080"
	       "10c004032080"
	       "10"
	       "c004014085"
	       "10c004024088"
	       "10"
	       "c004013188"
	       "20c004023188"
	       "20c004033188"
	       "20"
	       "c004013288"
	       "18",
	       0x9000);
	host_keys(&h2, 32, 0x40, 0x50, 0x60);
	assert(host_open(&h2, 0x80, 0x31, 0x13, false, 1) == 0x9000);
	host_expect(&h2, "GET STATUS applications (AES-256, SL 13)", 0xf2, 0x40, 0x02, "4f00",
		    ARA_STATUS "e3274f09" APP_AID "9f700107", 0x9000);
	host_keys(&h, 24, 0x80, 0x90, 0xa0);
	/* replace the AES-192 key set by itself with a new KVN */
	put_key_data(hex, &h2, 0x33, 24, 0x80, false);
	host_expect(&h2, "PUT KEY replace", 0xd8, 0x32, 0x81, hex, "33", 0x9000);

	printf("== GET STATUS in parts\n");
	{
		unsigned int i;

		/* 6 more applications fill the registry (8 records, one of
		 * them the ARA-M) */
		for (i = 2; i <= 7; i++) {
			sprintf(hex,
				"07" ELF_AID "08" MOD_AID "09a0000000ff010101%02x"
				"0100"
				"02c900"
				"00",
				i);
			host_expect(&h2, "INSTALL", 0xe6, 0x0c, 0x00, hex, "00", 0x9000);
		}
		sprintf(hex, "07" ELF_AID "08" MOD_AID "09a0000000ff01010108"
			     "0100"
			     "02c900"
			     "00");
		host_expect(&h2, "INSTALL, registry full", 0xe6, 0x0c, 0x00, hex, NULL, 0x6a84);
		/* the ARA-M (42 bytes) and 7 entries of 41 bytes: 4 per
		 * response */
		host_expect(&h2, "GET STATUS first", 0xf2, 0x40, 0x02, "4f00", ARA_STATUS "e3274f09" APP_AID, 0x6310);
		host_expect(&h2, "GET STATUS next, other P1", 0xf2, 0x80, 0x03, "4f00", NULL, 0x6a88);
		host_expect(&h2, "GET STATUS next (last)", 0xf2, 0x40, 0x03, "4f00", "e3274f09a0000000ff01010104",
			    0x9000);
		host_expect(&h2, "GET STATUS past the end", 0xf2, 0x40, 0x03, "4f00", NULL, 0x6a88);
		host_expect(&h2, "GET STATUS first again", 0xf2, 0x40, 0x02, "4f00", NULL, 0x6310);
		host_expect(&h2, "GET STATUS with AID qualifier", 0xf2, 0x40, 0x02, "4f09a0000000ff01010107",
			    "e3274f09a0000000ff01010107", 0x9000);
		for (i = 2; i <= 7; i++) {
			sprintf(hex, "4f09a0000000ff010101%02x", i);
			host_expect(&h2, "DELETE", 0xe4, 0x00, 0x00, hex, "00", 0x9000);
		}
		uninstalls -= 6;
	}

	printf("== load file handler\n");
	host_expect(&h2, "INSTALL [for load] without a handler", 0xe6, 0x02, 0x00,
		    "07a0000000ee0101"
		    "00"
		    "00"
		    "00"
		    "00",
		    NULL, 0x6a81);
	ss_applet_register_loader(&loader);
	host_expect(&h2, "LOAD without INSTALL", 0xe8, 0x80, 0x00, "00", NULL, 0x6985);
	host_expect(&h2, "INSTALL [for load]", 0xe6, 0x02, 0x00,
		    "07a0000000ee0101"
		    "08" ISD_AID "00"
		    "00"
		    "00",
		    "00", 0x9000);
	host_expect(&h2, "LOAD block 0", 0xe8, 0x00, 0x00, "a0000000", "00", 0x9000);
	host_expect(&h2, "LOAD block 1 (last)", 0xe8, 0x80, 0x01, "ee010101", "00", 0x9000);
	assert(blocks == 2);
	host_expect(&h2, "INSTALL loaded module", 0xe6, 0x0c, 0x00,
		    "07a0000000ee0101"
		    "08a0000000ee010101"
		    "09a0000000ee01010101"
		    "0100"
		    "02c900"
		    "00",
		    "00", 0x9000);
	expect("SELECT loaded application", "00a4040009a0000000ee01010101", NULL, 0x9000);
	expect("echo", "803000000155", "55", 0x9000);
	expect("SELECT ISD again", "00a4040c08" ISD_AID, NULL, 0x9000);
	/* SELECT ended the session of the previous selection */
	host_expect(&h2, "command of the old session", 0xf2, 0x80, 0x02, "4f00", NULL, 0x6982);
	assert(host_open(&h2, 0x80, 0x31, 0x33, false, 2) == 0x9000);
	host_expect(&h2, "DELETE load file without related objects", 0xe4, 0x00, 0x00, "4f07a0000000ee0101", NULL,
		    0x6985);
	host_expect(&h2, "DELETE load file and its application", 0xe4, 0x00, 0x80, "4f07a0000000ee0101", "00", 0x9000);
	assert(elf_deletes == 1);
	host_expect(&h2, "GET STATUS load files", 0xf2, 0x20, 0x02, "4f05a0000000ee", NULL, 0x6a88);
	host_expect(&h2, "DELETE application", 0xe4, 0x00, 0x00, "4f09" APP_AID, "00", 0x9000);
	assert(uninstalls == 2);
	host_expect(&h2, "DELETE unknown", 0xe4, 0x00, 0x00, "4f09" APP_AID, NULL, 0x6a88);
	/* not in the registry: the file system answers for the unknown AID */
	expect("SELECT deleted application", "00a4040009" APP_AID "00", NULL, 0x6a88);

	printf("== reset\n");
	ss_reset(ctx);
	/* the ISD is no longer selected: no secure messaging */
	host_expect(&h2, "command after reset", 0xf2, 0x80, 0x02, "4f00", NULL, 0x6882);

	ss_free_ctx(ctx);
	ss_applet_register_loader(NULL);
	ss_applet_unregister_module(&echo_module);
	printf("done\n");
	return 0;
}
