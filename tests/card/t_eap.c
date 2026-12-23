/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * EAP clients of a UICC application (ETSI TS 102 310):
 *
 * - eap_dir: EF.DIR names an application with EAP clients (template '73'
 *   with 'A0': types '80', DF_EAPs '81', label '82'); in each DF_EAP
 *   EF.EAPSTATUS has a status of table 7.2 and an EAP-Request/Identity
 *   gets an EAP-Response/Identity with the same identifier; outside a
 *   DF_EAP an EAP packet is no AUTHENTICATE data;
 * - eap_aka: a full EAP-AKA authentication (RFC 4187) in the DF_EAP of type
 *   23 with the keys of the description: SQN_MS from an
 *   AKA-Synchronization-Failure, AKA-Challenge with AT_MAC, AT_RES and the
 *   AT_MAC of the answer, EAP-Success, MSK and EMSK in EF.EAPKEYS.
 *
 * Both move only what normal use moves (SQN, EF.EAPSTATUS, EF.CurID,
 * EF.EAPKEYS).
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "crypto/ss_sha1.h"
#include "milenage/ss_milenage.h"
#include "milenage/ss_tuak.h"
#include "test.h"

#define EAP_AKA 23
#define DF_MAX 8

struct eap_app {
	uint8_t aid[16];
	size_t aid_len;
	uint8_t types[DF_MAX];
	uint16_t dfs[DF_MAX];
	size_t n;
};

/* The first application of EF.DIR with EAP clients */
static bool find_app(struct eap_app *app)
{
	const uint8_t *t61, *aid, *t73, *a0, *types, *dfs, *label;
	size_t l61, laid, l73, la0, ltypes, ldfs, llabel, i, j;
	uint8_t rec;

	select_mf();
	REQUIRE(tx("00A4 000C 02 2F00") == 0x9000);
	for (rec = 1; rec < 255; rec++) {
		if (tx("00B2 %02X 04 00", rec) != 0x9000)
			break;
		t61 = tlv_find(rsp, rsp_len, 0x61, &l61);
		aid = t61 ? tlv_find(t61, l61, 0x4F, &laid) : NULL;
		t73 = t61 ? tlv_find(t61, l61, 0x73, &l73) : NULL;
		a0 = t73 ? tlv_find(t73, l73, 0xA0, &la0) : NULL;
		if (!aid || !a0 || laid > 16)
			continue;
		types = tlv_find(a0, la0, 0x80, &ltypes);
		dfs = tlv_find(a0, la0, 0x81, &ldfs);
		label = tlv_find(a0, la0, 0x82, &llabel);
		/* TS 102 310 table 5.3: all three are mandatory */
		CHECK(types && dfs && label);
		if (!types || !dfs || !ldfs || ldfs % 2)
			continue;
		memcpy(app->aid, aid, laid);
		app->aid_len = laid;
		for (i = 0, j = 0; i < ltypes && j + 2 <= ldfs && app->n < DF_MAX; j += 2) {
			app->types[app->n] = types[i];
			app->dfs[app->n++] = (uint16_t)(dfs[j] << 8 | dfs[j + 1]);
			i += types[i] == 0xFE ? 8 : 1;
		}
		note("EAP clients in application record %u: %zu", rec, app->n);
		return app->n > 0;
	}
	return false;
}

static void select_df(const struct eap_app *app, uint16_t df)
{
	uint8_t cmd[5 + 16] = { 0x00, 0xA4, 0x04, 0x0C, (uint8_t)app->aid_len };

	memcpy(cmd + 5, app->aid, app->aid_len);
	REQUIRE(tx_bin(cmd, 5 + app->aid_len) == 0x9000);
	verify_pin1();
	REQUIRE(tx("00A4 000C 02 %04X", df) == 0x9000);
}

/* AUTHENTICATE with an EAP packet; the answer in rsp */
static uint16_t eap(const uint8_t *pkt, size_t len)
{
	uint8_t cmd[5 + 255 + 1] = { 0x00, 0x88, 0x00, 0x00, (uint8_t)len };

	REQUIRE(len <= 255);
	memcpy(cmd + 5, pkt, len);
	cmd[5 + len] = 0x00;
	return tx_bin(cmd, 6 + len);
}

/* EAP-Request/Identity; the identity in id */
static size_t identity(uint8_t ident, uint8_t *id, size_t max)
{
	const uint8_t req[5] = { 1, ident, 0, 5, 1 };
	size_t n;

	REQUIRE(eap(req, sizeof(req)) == 0x9000);
	REQUIRE(rsp_len >= 5 && rsp[0] == 2 && rsp[1] == ident && rsp[4] == 1);
	n = (size_t)(rsp[2] << 8 | rsp[3]);
	REQUIRE(n == rsp_len && n - 5 <= max);
	memcpy(id, rsp + 5, n - 5);
	return n - 5;
}

void t_eap_dir(void)
{
	struct eap_app app = { 0 };
	uint8_t id[256];
	const uint8_t req[5] = { 1, 1, 0, 5, 1 };
	size_t i, n;

	if (!find_app(&app))
		skip("no application with EAP clients in EF.DIR");
	for (i = 0; i < app.n; i++) {
		select_df(&app, app.dfs[i]);
		CHECK_SW(tx("00B0 8200 01"), 0x9000);
		CHECK(rsp_len == 1 && rsp[0] <= 3);
		n = identity((uint8_t)(i + 1), id, sizeof(id));
		note("DF_EAP %04X, type %u: identity of %zu bytes", app.dfs[i], app.types[i], n);
		CHECK(n > 0);
	}
	/* in the ADF: not EAP data */
	select_df(&app, app.dfs[0]);
	REQUIRE(tx("00A4 030C") == 0x9000);
	CHECK(eap(req, sizeof(req)) != 0x9000 || rsp_len == 0 || rsp[0] != 2);
}

static bool tuak(void)
{
	return !strcmp(conf.aka, "tuak");
}

static struct ss_tuak_params tuak_params(void)
{
	struct ss_tuak_params p = { (uint8_t)conf.k_len, 8, conf.res_len, 16, 16, conf.tuak_iterations };

	return p;
}

/* f1 and f1* */
static void net_f1(const uint8_t rand_[16], const uint8_t sqn[6], const uint8_t amf[2], uint8_t mac_a[8],
		   uint8_t mac_s[8])
{
	struct ss_tuak_params p = tuak_params();

	if (tuak())
		ss_tuak_f1(conf.opc, conf.k, &p, rand_, sqn, amf, mac_a, mac_s);
	else
		ss_milenage_f1(conf.opc, conf.k, rand_, sqn, amf, mac_a, mac_s);
}

/* f2, f3, f4, f5 and f5* */
static void net_f2345(const uint8_t rand_[16], uint8_t res[32], uint8_t ck[16], uint8_t ik[16], uint8_t ak[6],
		      uint8_t ak_s[6])
{
	struct ss_tuak_params p = tuak_params();

	if (tuak())
		ss_tuak_f2345(conf.opc, conf.k, &p, rand_, res, ck, ik, ak, ak_s);
	else
		ss_milenage_f2345(conf.opc, conf.k, rand_, res, ck, ik, ak, ak_s);
}

/* EAP-Request/AKA-Challenge with RAND, AUTN and AT_MAC under k_aut */
static size_t challenge(uint8_t *pkt, uint8_t ident, const uint8_t rand_[16], uint64_t sqn_v, const uint8_t k_aut[16])
{
	static const uint8_t amf[2] = { 0x80, 0x00 };
	uint8_t sqn[6], ak[6], ak_s[6], mac[8], mac_s[8], res[32], ck[16], ik[16], tag[SS_SHA1_LEN];
	size_t n = 8;
	int i;

	for (i = 0; i < 6; i++)
		sqn[i] = (uint8_t)(sqn_v >> (8 * (5 - i)));
	net_f1(rand_, sqn, amf, mac, mac_s);
	net_f2345(rand_, res, ck, ik, ak, ak_s);
	pkt[0] = 1;
	pkt[1] = ident;
	pkt[4] = EAP_AKA;
	pkt[5] = 1;
	pkt[6] = pkt[7] = 0;
	/* AT_RAND, AT_AUTN: reserved bytes, value */
	pkt[n++] = 1;
	pkt[n++] = 5;
	pkt[n++] = 0;
	pkt[n++] = 0;
	memcpy(pkt + n, rand_, 16);
	n += 16;
	pkt[n++] = 2;
	pkt[n++] = 5;
	pkt[n++] = 0;
	pkt[n++] = 0;
	for (i = 0; i < 6; i++)
		pkt[n + i] = sqn[i] ^ ak[i];
	memcpy(pkt + n + 6, amf, 2);
	memcpy(pkt + n + 8, mac, 8);
	n += 16;
	/* AT_MAC */
	pkt[n++] = 11;
	pkt[n++] = 5;
	memset(pkt + n, 0, 18);
	n += 18;
	pkt[2] = (uint8_t)(n >> 8);
	pkt[3] = (uint8_t)n;
	if (k_aut) {
		ss_hmac_sha1(tag, k_aut, 16, pkt, n);
		memcpy(pkt + n - 16, tag, 16);
	}
	return n;
}

void t_eap_aka(void)
{
	struct eap_app app = { 0 };
	uint8_t id[256], pkt[128], rand_[16], res[32], ck[16], ik[16], ak[6], ak_s[6], mac_a[8], mac_s[8], sqn[6];
	uint8_t mk[SS_SHA1_LEN];
	uint8_t x[160], tag[SS_SHA1_LEN], buf[258];
	static const uint8_t amf0[2];
	struct ss_sha1_ctx h;
	size_t id_len, n, i, df = DF_MAX, rl = tuak() ? conf.res_len : 8;
	uint64_t sqn_ms = 0;
	unsigned int seed = (unsigned int)time(NULL);

	if (!find_app(&app))
		skip("no application with EAP clients in EF.DIR");
	for (i = 0; i < app.n; i++)
		if (app.types[i] == EAP_AKA)
			df = i;
	if (df == DF_MAX)
		skip("no EAP-AKA client");
	if (!conf.k_len)
		skip("no keys in the description");
	select_df(&app, app.dfs[df]);
	id_len = identity(1, id, sizeof(id));

	/* SQN 0 is never fresh: AKA-Synchronization-Failure with AT_AUTS */
	for (i = 0; i < 16; i++)
		rand_[i] = (uint8_t)rand_r(&seed);
	n = challenge(pkt, 2, rand_, 0, NULL);
	REQUIRE(eap(pkt, n) == 0x9000);
	REQUIRE(rsp_len == 24 && rsp[0] == 2 && rsp[4] == EAP_AKA && rsp[5] == 4 && rsp[8] == 4 && rsp[9] == 4);
	net_f2345(rand_, res, ck, ik, ak, ak_s);
	for (i = 0; i < 6; i++)
		sqn[i] = rsp[10 + i] ^ ak_s[i];
	/* TS 33.102 6.3.3: MAC-S with AMF all zeros */
	net_f1(rand_, sqn, amf0, mac_a, mac_s);
	CHECK(memcmp(mac_s, rsp + 16, 8) == 0);
	for (i = 0; i < 6; i++)
		sqn_ms = sqn_ms << 8 | sqn[i];
	note("SQN_MS %012llx", (unsigned long long)sqn_ms);

	/* the challenge with the next SQN; MK = SHA1(Identity|IK|CK) */
	for (i = 0; i < 16; i++)
		rand_[i] = (uint8_t)rand_r(&seed);
	net_f2345(rand_, res, ck, ik, ak, ak_s);
	ss_sha1_init(&h);
	ss_sha1_update(&h, id, id_len);
	ss_sha1_update(&h, ik, 16);
	ss_sha1_update(&h, ck, 16);
	ss_sha1_final(&h, mk);
	ss_fips186_2_prf(x, sizeof(x), mk);
	n = challenge(pkt, 3, rand_, ((sqn_ms >> 5) + 1) << 5, x + 16);
	REQUIRE(eap(pkt, n) == 0x9000);
	REQUIRE(rsp_len >= 8 && rsp[0] == 2 && rsp[1] == 3 && rsp[4] == EAP_AKA && rsp[5] == 1);
	n = rsp_len;
	memcpy(buf, rsp, n);
	{
		/* AT_RES and AT_MAC */
		size_t pos = 8, mac_pos = 0;
		bool res_ok = false;

		while (pos + 4 <= n && buf[pos + 1]) {
			if (buf[pos] == 3)
				res_ok = buf[pos + 2] == (uint8_t)((rl * 8) >> 8) &&
					 buf[pos + 3] == (uint8_t)(rl * 8) && !memcmp(buf + pos + 4, res, rl);
			if (buf[pos] == 11)
				mac_pos = pos + 4;
			pos += (size_t)buf[pos + 1] * 4;
		}
		CHECK(res_ok);
		REQUIRE(mac_pos && mac_pos + 16 <= n);
		memcpy(tag, buf + mac_pos, 16);
		memset(buf + mac_pos, 0, 16);
		ss_hmac_sha1(mk, x + 16, 16, buf, n);
		CHECK(memcmp(mk, tag, 16) == 0);
	}
	pkt[0] = 3;
	pkt[1] = 3;
	pkt[2] = 0;
	pkt[3] = 4;
	CHECK_SW(eap(pkt, 4), 0x9000);
	CHECK_SW(tx("00B0 8200 01"), 0x9000);
	CHECK(rsp_len == 1 && rsp[0] == 2);
	CHECK_SW(tx("00B0 8100 84"), 0x9000);
	CHECK(rsp_len == 0x84 && rsp[0] == 0x80 && rsp[1] == 64 && !memcmp(rsp + 2, x + 32, 64) && rsp[66] == 0x81 &&
	      rsp[67] == 64 && !memcmp(rsp + 68, x + 96, 64));
}
