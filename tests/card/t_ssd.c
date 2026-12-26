/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Supplementary Security Domains (GlobalPlatform Card Specification v2.3.1
 * 7.2, 11.5, 11.11.4): the ISD installs one from the module of the security
 * domains (A000000151535041) with the Security Domain and Authorized
 * Management privileges and gives it a key set with INSTALL [for
 * personalization] and STORE DATA (DGI '00B9' and '8113', the keys
 * encrypted with the ISD's DEK); the security domain opens its own SCP03
 * session, becomes PERSONALIZED, loads a load file of its own and installs
 * an application from it (with the feature javacard), sees them and not the
 * ISD in GET STATUS; the ISD cannot delete it while it has content, then
 * deletes the content and it.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "crypto/ss_aes.h"
#include "../jcvm/caps.h"
#include "gp.h"
#include "test.h"

static const uint8_t ssd_aid[] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x44, 0x31, 0x03 };
static const uint8_t sd_elf[] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50 };
static const uint8_t sd_module[] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50, 0x41 };
/* the load file and application of t_javacard_basic */
static const uint8_t pkg[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0x10 };
static const uint8_t app[] = { 0xF0, 0x55, 0x49, 0x43, 0x43, 0x10, 0x01 };

static size_t put(uint8_t *p, const uint8_t *v, size_t n)
{
	if (n)
		memcpy(p, v, n);
	return n;
}

static size_t lv(uint8_t *p, const uint8_t *v, size_t n)
{
	p[0] = (uint8_t)n;
	return 1 + put(p + 1, v, n);
}

/* whether the GET STATUS response in rsp[] has the TLV tag|len|value */
static bool has_tlv(uint8_t tag, const uint8_t *v, size_t n)
{
	size_t i;

	for (i = 0; i + 2 + n <= rsp_len; i++) {
		if (rsp[i] == tag && rsp[i + 1] == n && !memcmp(rsp + i + 2, v, n))
			return true;
	}
	return false;
}

void t_ssd(void)
{
	static const uint8_t priv[] = { 0x80, 0x40, 0x00 };
	static const uint8_t params[] = { 0xC9, 0x00 };
	uint8_t keys[3][16], d[200], kcv[16], iv[16] = { 0 };
	struct ss_aes_ctx aes;
	const uint8_t kvn = 0x31;
	size_t n = 0;
	unsigned int i, j;
	bool load = has_feature("javacard");

	if (!conf.have_scp03_dek)
		skip("no scp03_dek in the card description");
	if (!gp_open())
		skip("no SCP03 session with the ISD");
	/* left over from an earlier run */
	gp_delete(pkg, sizeof(pkg), true);
	gp_delete(ssd_aid, sizeof(ssd_aid), false);

	/* INSTALL [for install and make selectable] */
	n += lv(d + n, sd_elf, sizeof(sd_elf));
	n += lv(d + n, sd_module, sizeof(sd_module));
	n += lv(d + n, ssd_aid, sizeof(ssd_aid));
	n += lv(d + n, priv, sizeof(priv));
	n += lv(d + n, params, sizeof(params));
	n += lv(d + n, NULL, 0);
	REQUIRE(gp_cmd(0xE6, 0x0C, 0x00, d, n, true) == 0x9000);

	/* its key set KVN 31: INSTALL [for personalization], STORE DATA */
	n = 0;
	n += lv(d + n, NULL, 0);
	n += lv(d + n, NULL, 0);
	n += lv(d + n, ssd_aid, sizeof(ssd_aid));
	n += lv(d + n, NULL, 0);
	n += lv(d + n, NULL, 0);
	n += lv(d + n, NULL, 0);
	CHECK_SW(gp_cmd(0xE6, 0x20, 0x00, d, n, true), 0x9000);
	for (i = 0; i < 3; i++)
		for (j = 0; j < 16; j++)
			keys[i][j] = (uint8_t)(0x50 + 0x10 * i + j);
	n = 0;
	d[n++] = 0x00;
	d[n++] = 0xB9;
	d[n++] = 3 * 22;
	for (i = 0; i < 3; i++) {
		memset(kcv, 0x01, sizeof(kcv));
		ss_aes_setkey(&aes, keys[i], 16);
		ss_aes_encrypt_block(&aes, kcv, kcv);
		n += put(d + n,
			 (const uint8_t[]){ 0xB9, 20, 0x95, 1, 0x18, 0x80, 1, 0x88, 0x81, 1, 16, 0x82, 1, i + 1, 0x83,
					    1, kvn, 0x84, 3 },
			 19);
		n += put(d + n, kcv, 3);
	}
	ss_aes_setkey(&aes, conf.scp03_dek, 16);
	for (i = 0; i < 3; i++) {
		d[n++] = 0x81;
		d[n++] = 0x13;
		d[n++] = 16;
		memcpy(d + n, keys[i], 16);
		ss_aes_cbc_encrypt(&aes, iv, d + n, 16);
		n += 16;
	}
	ss_aes_clear(&aes);
	CHECK_SW(gp_cmd(0xE2, 0x88, 0x00, d, n, false), 0x9000);

	/* its own session; PERSONALIZED */
	REQUIRE(gp_open_sd(ssd_aid, sizeof(ssd_aid), kvn, keys[0], keys[1]));
	CHECK_SW(gp_cmd(0xF0, 0x40, 0x0F, ssd_aid, sizeof(ssd_aid), false), 0x9000);
	/* the ISD is not its to see */
	CHECK_SW(gp_cmd(0xF2, 0x80, 0x02, (const uint8_t[]){ 0x4F, 0x00 }, 2, true), 0x6A88);
	if (load) {
		/* a load file and an application of its own */
		REQUIRE(gp_load(pkg, sizeof(pkg), cap_basic, sizeof(cap_basic)) == 0x9000);
		REQUIRE(gp_install(pkg, sizeof(pkg), app, sizeof(app), app, sizeof(app), NULL, 0) == 0x9000);
		CHECK_SW(gp_cmd(0xF2, 0x20, 0x02, (const uint8_t[]){ 0x4F, 0x00 }, 2, true), 0x9000);
		CHECK(has_tlv(0x4F, pkg, sizeof(pkg)) && has_tlv(0xCC, ssd_aid, sizeof(ssd_aid)));
		CHECK_SW(gp_cmd(0xF2, 0x40, 0x02, (const uint8_t[]){ 0x4F, 0x00 }, 2, true), 0x9000);
		CHECK(has_tlv(0x4F, app, sizeof(app)) && has_tlv(0x4F, ssd_aid, sizeof(ssd_aid)));
		CHECK(tx("00A4 0400 07 F0554943431001 00") == 0x9000);
	}

	/* the ISD deletes it after its content */
	REQUIRE(gp_open());
	if (load) {
		CHECK_SW(gp_delete(ssd_aid, sizeof(ssd_aid), false), 0x6985);
		CHECK_SW(gp_delete(pkg, sizeof(pkg), true), 0x9000);
	}
	CHECK_SW(gp_delete(ssd_aid, sizeof(ssd_aid), false), 0x9000);
	CHECK(tx("00A4 0400 09 A0000001515344310300") != 0x9000);
}
