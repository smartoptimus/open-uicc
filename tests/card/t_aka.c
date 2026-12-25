/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE of the USIM (3GPP TS 31.102 7.1.2) checked as the home
 * network does it (TS 33.102 6.3): the test learns the SQN of the card
 * through a resynchronisation (AUTS), then sends a fresh challenge and
 * compares RES, CK and IK with its own computation; also the replay of a
 * challenge, a wrong MAC and the GSM context (TS 33.102 6.8.1.2).
 * The algorithm (MILENAGE or Tuak) and the keys come from the card
 * description.
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "milenage/ss_milenage.h"
#include "milenage/ss_tuak.h"
#include "test.h"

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
static void net_f1(const uint8_t rand[16], const uint8_t sqn[6], const uint8_t amf[2], uint8_t mac_a[8],
		   uint8_t mac_s[8])
{
	struct ss_tuak_params p = tuak_params();

	if (tuak())
		ss_tuak_f1(conf.opc, conf.k, &p, rand, sqn, amf, mac_a, mac_s);
	else
		ss_milenage_f1(conf.opc, conf.k, rand, sqn, amf, mac_a, mac_s);
}

/* f2, f3, f4, f5 and f5*; res is res_len bytes for Tuak, 8 for MILENAGE */
static void net_f2345(const uint8_t rand[16], uint8_t *res, uint8_t ck[16], uint8_t ik[16], uint8_t ak[6],
		      uint8_t ak_s[6])
{
	struct ss_tuak_params p = tuak_params();

	if (tuak())
		ss_tuak_f2345(conf.opc, conf.k, &p, rand, res, ck, ik, ak, ak_s);
	else
		ss_milenage_f2345(conf.opc, conf.k, rand, res, ck, ik, ak, ak_s);
}

static size_t res_len(void)
{
	return tuak() ? conf.res_len : 8;
}

static void random_rand(uint8_t rand_[16])
{
	static unsigned int seed;
	int i;

	if (!seed)
		seed = (unsigned int)time(NULL);
	for (i = 0; i < 16; i++)
		rand_[i] = (uint8_t)rand_r(&seed);
}

/* AUTHENTICATE in the 3G context with this RAND, SQN, AMF; mac_flip
 * changes the MAC */
static uint16_t authenticate(const uint8_t rand_[16], uint64_t sqn, bool mac_flip)
{
	static const uint8_t amf[2] = { 0x80, 0x00 };
	uint8_t cmd[5 + 34] = { 0x00, 0x88, 0x00, 0x81, 34 };
	uint8_t sqn_b[6], ak[6], mac[8];
	int i;

	for (i = 0; i < 6; i++)
		sqn_b[i] = (uint8_t)(sqn >> (8 * (5 - i)));
	net_f2345(rand_, NULL, NULL, NULL, ak, NULL);
	net_f1(rand_, sqn_b, amf, mac, NULL);
	if (mac_flip)
		mac[7] ^= 1;
	cmd[5] = 16;
	memcpy(cmd + 6, rand_, 16);
	cmd[22] = 16;
	for (i = 0; i < 6; i++)
		cmd[23 + i] = sqn_b[i] ^ ak[i];
	memcpy(cmd + 29, amf, 2);
	memcpy(cmd + 31, mac, 8);
	return tx_bin(cmd, sizeof(cmd));
}

/* SQN_MS from an AUTS response ('DC' 0E AUTS), its MAC-S checked */
static bool auts_sqn(const uint8_t rand_[16], uint64_t *sqn_ms)
{
	static const uint8_t amf0[2];
	uint8_t ak_s[6], sqn[6], mac_s[8];
	int i;

	if (rsp_len != 16 || rsp[0] != 0xDC || rsp[1] != 14)
		return false;
	net_f2345(rand_, NULL, NULL, NULL, NULL, ak_s);
	for (i = 0; i < 6; i++)
		sqn[i] = rsp[2 + i] ^ ak_s[i];
	/* TS 33.102 6.3.3: MAC-S with AMF all zeros */
	net_f1(rand_, sqn, amf0, NULL, mac_s);
	CHECK(memcmp(mac_s, rsp + 8, 8) == 0);
	*sqn_ms = 0;
	for (i = 0; i < 6; i++)
		*sqn_ms = *sqn_ms << 8 | sqn[i];
	return true;
}

static void start(void)
{
	select_usim();
	verify_pin1();
}

/* SQN 0 is never fresh: the card answers with AUTS */
static uint64_t learn_sqn(void)
{
	uint8_t r[16];
	uint64_t sqn_ms = 0;

	random_rand(r);
	REQUIRE(authenticate(r, 0, false) == 0x9000);
	REQUIRE(auts_sqn(r, &sqn_ms));
	note("SQN_MS %012llx", (unsigned long long)sqn_ms);
	return sqn_ms;
}

/* The next SQN: SEQ + 1 with IND 0 (TS 33.102 C.3.2, IND of 5 bits) */
static uint64_t next_sqn(uint64_t sqn_ms)
{
	return ((sqn_ms >> 5) + 1) << 5;
}

void t_aka_resync(void)
{
	start();
	learn_sqn();
}

void t_aka_3g(void)
{
	uint8_t r[16], res[16], ck[16], ik[16];
	const uint8_t *p;
	uint64_t sqn;
	uint16_t sw;

	start();
	sqn = next_sqn(learn_sqn());
	random_rand(r);
	sw = authenticate(r, sqn, false);
	REQUIRE(sw == 0x9000 && rsp_len > 2 && rsp[0] == 0xDB);
	net_f2345(r, res, ck, ik, NULL, NULL);
	p = rsp + 1;
	CHECK(p[0] == res_len() && !memcmp(p + 1, res, res_len()));
	p += 1 + p[0];
	CHECK(p[0] == 16 && !memcmp(p + 1, ck, 16));
	p += 1 + p[0];
	CHECK(p[0] == 16 && !memcmp(p + 1, ik, 16));
	p += 1 + p[0];
	/* Kc when service 27 is available */
	if (p < rsp + rsp_len)
		CHECK(p[0] == 8 && p + 9 == rsp + rsp_len);

	/* the same challenge again: resynchronisation */
	CHECK_SW(authenticate(r, sqn, false), 0x9000);
	CHECK(rsp_len == 16 && rsp[0] == 0xDC);
}

void t_aka_mac(void)
{
	uint8_t r[16];

	start();
	random_rand(r);
	CHECK_SW(authenticate(r, 1u << 5, true), 0x9862);
	CHECK(rsp_len == 0);
}

void t_aka_gsm(void)
{
	struct ss_milenage_key key;
	uint8_t cmd[5 + 17] = { 0x00, 0x88, 0x00, 0x80, 17, 16 };
	uint8_t sres[4], kc[8];

	start();
	random_rand(cmd + 6);
	if (tx_bin(cmd, sizeof(cmd)) == 0x9864 || (rsp_len == 0 && has_feature("no_gsm")))
		skip("no GSM context");
	REQUIRE(rsp_len == 14 && rsp[0] == 4 && rsp[5] == 8);
	memset(&key, 0, sizeof(key));
	memcpy(key.k, conf.k, sizeof(key.k));
	memcpy(key.opc, conf.opc, sizeof(key.opc));
	key.alg = tuak() ? SS_AKA_TUAK : SS_AKA_MILENAGE;
	key.tuak = tuak_params();
	REQUIRE(ss_aka_gsm(&key, cmd + 6, sres, kc) == 0);
	CHECK(!memcmp(rsp + 1, sres, 4));
	CHECK(!memcmp(rsp + 6, kc, 8));
}

/* AUTHENTICATE needs PIN1 when it is enabled (TS 31.102 7.1.2) and the USIM */
void t_aka_conditions(void)
{
	uint8_t r[16];
	uint16_t sw;

	select_mf();

	random_rand(r);
	sw = authenticate(r, 1u << 5, false);
	CHECK(sw == 0x6985 || sw == 0x6D00 || sw == 0x6982);
}

/*
 * TS 31.122 7.3.1 (and 7.3.2.1): AUTHENTICATE refused before PIN1 ('6982'
 * when it is enabled), aborted with the MF current, a wrong MAC ('9862'),
 * the GSM context answered or refused with '9864', a stale SQN answered
 * with AUTS ('DC') and a fresh one with RES, CK and IK ('DB')
 */
void t_c31122_authenticate(void)
{
	uint8_t r[16], res[16], ck[16], ik[16], atr[40];
	uint8_t gsm[5 + 17] = { 0x00, 0x88, 0x00, 0x80, 17, 16 };
	size_t atr_len = sizeof(atr);
	uint64_t sqn_ms;
	uint16_t sw;
	const uint8_t *p;

	/* b, c */
	select_usim();
	random_rand(r);
	if (pin_state(0x01) == 1)
		CHECK_SW(authenticate(r, 1u << 5, false), 0x6982);
	else
		note("PIN1 disabled: step c not run");
	/* d to h */
	REQUIRE(card_reset(the_card, atr, &atr_len) == 0);
	start();
	select_mf();
	sw = authenticate(r, 1u << 5, false);
	CHECK(sw != 0x9000 && (sw >> 8) != 0x61);
	/* i, j */
	REQUIRE(tx("00A4 0004 02 7FFF 00") == 0x9000);
	CHECK_SW(authenticate(r, 1u << 5, true), 0x9862);
	/* k */
	random_rand(gsm + 6);
	sw = tx_bin(gsm, sizeof(gsm));
	if (sw == 0x9000)
		note("GSM context supported");
	else
		CHECK_SW(sw, 0x9864);
	/* l: SQN 0 is never in range */
	sqn_ms = learn_sqn();
	/* m */
	random_rand(r);
	REQUIRE(authenticate(r, next_sqn(sqn_ms), false) == 0x9000);
	REQUIRE(rsp_len > 2 && rsp[0] == 0xDB);
	net_f2345(r, res, ck, ik, NULL, NULL);
	p = rsp + 1;
	CHECK(p[0] == res_len() && !memcmp(p + 1, res, res_len()));
	p += 1 + p[0];
	CHECK(p[0] == 16 && !memcmp(p + 1, ck, 16));
	p += 1 + p[0];
	CHECK(p[0] == 16 && !memcmp(p + 1, ik, 16));
}
