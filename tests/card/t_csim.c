/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The CSIM (3GPP2 C.S0065-C) and its CAVE commands:
 *
 * - csim_files: EF.DIR names the CSIM (RID A000000343, application 1002);
 *   it is selected by AID; EF.IMSI_M, EF.IMSI_T, EF.RUIMID, EF.CSIM_ST,
 *   EF.USGIND, EF.ESN_MEID_ME with their sizes;
 * - csim_cave: GENERATE KEY/VPM out of sequence after a reset, RUN CAVE with
 *   the registers saved and GENERATE KEY/VPM against CAVE (S.S0053) with the
 *   SSD of the description, a unique challenge; skipped without cave_ssd;
 * - csim_ssd_order: BASE STATION CHALLENGE, UPDATE SSD and CONFIRM SSD out of
 *   order ('9834') and with a wrong AUTHBS ('6982'): the SSD stays;
 * - csim_ssd_update (destructive): an SSD update with the A-key of the
 *   description; the card keeps the new SSD, which the description no longer
 *   names;
 * - csim_aka: 3G ACCESS AKA with the root key of the description (S.S0055):
 *   SQN_MS from AUTS, RES, CK and IK of a fresh challenge, CONFIRM_KEYS and
 *   EF.3GCIK, UMAC GENERATION when the card has UAK; skipped without
 *   csim_aka_k;
 * - csim_otasp: the configuration of OTASP (C.S0016 via C.S0023 4.5): the
 *   NAM blocks and the PRL dimensions as their formats have them, a PRL
 *   segment, then an MS KEY REQUEST and a KEY GENERATION REQUEST of
 *   A_KEY_P_REV 3 with the 1024-bit prime of C.S0016 5.3.1 (MS_RESULT below
 *   P, one KEY GENERATION REQUEST per MS KEY REQUEST); without COMMIT the
 *   card keeps nothing of it.
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "crypto/ss_bn.h"
#include "milenage/ss_aka3gpp2.h"
#include "milenage/ss_cave.h"
#include "test.h"

static const uint8_t rid_csim[7] = { 0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02 };

/* The CSIM's AID from EF.DIR */
static size_t csim_aid(uint8_t aid[16])
{
	const uint8_t *t61, *a;
	size_t l61, la;
	uint8_t rec;

	select_mf();
	REQUIRE(tx("00A4 000C 02 2F00") == 0x9000);
	for (rec = 1; rec < 255 && tx("00B2 %02X 04 00", rec) == 0x9000; rec++) {
		t61 = tlv_find(rsp, rsp_len, 0x61, &l61);
		a = t61 ? tlv_find(t61, l61, 0x4F, &la) : NULL;
		if (a && la >= sizeof(rid_csim) && la <= 16 && !memcmp(a, rid_csim, sizeof(rid_csim))) {
			memcpy(aid, a, la);
			return la;
		}
	}
	return 0;
}

static void select_csim(void)
{
	uint8_t aid[16], cmd[5 + 16] = { 0x00, 0xA4, 0x04, 0x0C };
	size_t n = csim_aid(aid);

	if (!n)
		skip("no CSIM in EF.DIR");
	cmd[4] = (uint8_t)n;
	memcpy(cmd + 5, aid, n);
	REQUIRE(tx_bin(cmd, 5 + n) == 0x9000);
	verify_pin1();
}

/* The first len bytes of an EF of the CSIM; len or 0 */
static size_t read_ef(uint16_t fid, uint8_t *out, size_t len)
{
	if (tx("00A4 000C 02 %04X", fid) != 0x9000 || tx("00B0 0000 %02X", (unsigned int)len) != 0x9000 ||
	    rsp_len != len)
		return 0;
	memcpy(out, rsp, len);
	return len;
}

void t_csim_files(void)
{
	uint8_t buf[64];

	select_csim();
	CHECK(read_ef(0x6F22, buf, 10) == 10);
	CHECK(read_ef(0x6F23, buf, 10) == 10);
	CHECK(read_ef(0x6F31, buf, 5) == 5 && buf[0] >= 4);
	CHECK(read_ef(0x6F32, buf, 1) == 1);
	CHECK(read_ef(0x6F42, buf, 1) == 1);
	CHECK(read_ef(0x6F38, buf, 8) == 8);
}

/* What RUN CAVE puts into CAVE: the ESN (EF.USGIND, EF.RUIMID or the
 * ESN_ME), IMSI_S1 and IMSI_S2 (EF.IMSI_M or EF.IMSI_T) */
struct inputs {
	uint8_t esn[4];
	uint32_t s1;
	uint8_t s2_low;
};

static void inputs(struct inputs *in, const uint8_t esn_me[4])
{
	uint8_t usg[1], id[5], imsi[10];
	int i;

	REQUIRE(read_ef(0x6F42, usg, 1) == 1);
	if (usg[0] & 1) {
		REQUIRE(read_ef(0x6F31, id, 5) == 5);
		for (i = 0; i < 4; i++)
			in->esn[i] = id[4 - i];
	} else {
		for (i = 0; i < 4; i++)
			in->esn[i] = esn_me[3 - i];
	}
	REQUIRE(read_ef(0x6F22, imsi, 10) == 10);
	if (!(imsi[7] & 0x80))
		REQUIRE(read_ef(0x6F23, imsi, 10) == 10);
	in->s1 = (uint32_t)imsi[5] << 16 | (uint32_t)imsi[4] << 8 | imsi[3];
	in->s2_low = imsi[1];
}

static uint16_t run_cave(uint8_t type, const uint8_t r[4], uint8_t pc, const uint8_t esn_me[4])
{
	return tx("0088 0080 11 %02X %02X%02X%02X%02X 00 000000 %02X %02X%02X%02X%02X 000000 03", type, r[0], r[1],
		  r[2], r[3], pc, esn_me[0], esn_me[1], esn_me[2], esn_me[3]);
}

static void put24(uint8_t b[3], uint32_t v)
{
	b[0] = (uint8_t)(v >> 16);
	b[1] = (uint8_t)(v >> 8);
	b[2] = (uint8_t)v;
}

void t_csim_cave(void)
{
	static const uint8_t esn_me[4] = { 0xEC, 0x96, 0x5A, 0xD7 };
	struct ss_cave_saved saved = { 0 };
	uint8_t r[4], data[3], rc[4], cmea[8], vpm[SS_CAVE_VPM_LEN];
	unsigned int seed = (unsigned int)time(NULL);
	struct inputs in;
	uint32_t sig;
	int i;

	if (!conf.have_cave_ssd)
		skip("no cave_ssd in the description");
	select_csim();
	CHECK_SW(tx("808E 0000 02 FFFF 08"), 0x9834);
	inputs(&in, esn_me);
	for (i = 0; i < 4; i++)
		r[i] = (uint8_t)rand_r(&seed);
	/* RAND, no digits: AUTH_DATA is IMSI_S1 */
	put24(data, in.s1);
	sig = ss_cave_auth_signature(r, in.esn, data, conf.cave_ssd, &saved);
	REQUIRE(run_cave(0, r, 0x10, esn_me) == 0x9000);
	CHECK(rsp_len == 3 && ((uint32_t)rsp[0] << 16 | (uint32_t)rsp[1] << 8 | rsp[2]) == sig);
	ss_cave_key_vpm(&saved, conf.cave_ssd + 8, in.esn, cmea, vpm);
	CHECK_SW(tx("808E 0000 02 0040 49"), 0x9000);
	CHECK(rsp_len == 8 + SS_CAVE_VPM_LEN && !memcmp(rsp, cmea, 8) && !memcmp(rsp + 8, vpm, SS_CAVE_VPM_LEN));
	/* unique challenge: RANDU and the low bits of IMSI_S2 */
	memcpy(rc, r + 1, 3);
	rc[3] = in.s2_low;
	sig = ss_cave_auth_signature(rc, in.esn, data, conf.cave_ssd, NULL);
	CHECK_SW(run_cave(1, r, 0x00, esn_me), 0x9000);
	CHECK(rsp_len == 3 && ((uint32_t)rsp[0] << 16 | (uint32_t)rsp[1] << 8 | rsp[2]) == sig);
}

void t_csim_ssd_order(void)
{
	select_csim();
	CHECK_SW(tx("8082 0001 03 000000"), 0x9834);
	CHECK_SW(tx("8082 0000 0F 01020304050607 00 ECAA5AD7 000000"), 0x9834);
	CHECK_SW(tx("808A 0000 04 A1A2A3A4 04"), 0x9000);
	CHECK(rsp_len == 4);
	CHECK_SW(tx("8082 0001 03 000000"), 0x9834);
	CHECK_SW(tx("808A 0000 04 A1A2A3A4 04"), 0x9000);
	CHECK_SW(tx("8082 0000 0F 01020304050607 00 ECAA5AD7 000000"), 0x9000);
	/* one AUTHBS in 2^18 would be right */
	if (tx("8082 0001 03 000000") == 0x9000)
		note("AUTHBS 000000 happened to be right");
	else
		CHECK_SW(tx("8082 0001 03 000000"), 0x9834);
}

void t_csim_ssd_update(void)
{
	static const uint8_t esn_me[4] = { 0xEC, 0x96, 0x5A, 0xD7 };
	static const uint8_t randssd[7] = { 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69 };
	uint8_t ssd_a[8], ssd_b[8], data[3], randbs[4];
	struct inputs in;
	uint32_t authbs;

	if (!conf.have_cave_a_key)
		skip("no cave_a_key in the description");
	select_csim();
	inputs(&in, esn_me);
	REQUIRE(tx("808A 0000 04 0BADCAFE 04") == 0x9000 && rsp_len == 4);
	memcpy(randbs, rsp, 4);
	REQUIRE(tx("8082 0000 0F 0F1E2D3C4B5A69 00 %02X%02X%02X%02X 000000", esn_me[0], esn_me[1], esn_me[2],
		   esn_me[3]) == 0x9000);
	ss_cave_ssd_generation(conf.cave_a_key, randssd, in.esn, ssd_a, ssd_b);
	put24(data, in.s1);
	authbs = ss_cave_auth_signature(randbs, in.esn, data, ssd_a, NULL);
	CHECK_SW(tx("8082 0001 03 %02X%02X%02X", (authbs >> 16) & 3, (authbs >> 8) & 0xFF, authbs & 0xFF), 0x9000);
	note("new SSD %02X%02X%02X%02X%02X%02X%02X%02X...", ssd_a[0], ssd_a[1], ssd_a[2], ssd_a[3], ssd_a[4], ssd_a[5],
	     ssd_a[6], ssd_a[7]);
	memcpy(conf.cave_ssd, ssd_a, 8);
	memcpy(conf.cave_ssd + 8, ssd_b, 8);
	conf.have_cave_ssd = true;
	t_csim_cave();
}

/* 3G ACCESS AKA with RANDA and SQN (AMF '8000') */
static uint16_t aka3g(const uint8_t r[16], const uint8_t sqn[6], bool bad_mac)
{
	static const uint8_t amf[2] = { 0x80, 0x00 };
	uint8_t cmd[5 + 33 + 1] = { 0x00, 0x88, 0x00, 0x81, 33 }, ak[6];
	int i;

	memcpy(cmd + 5, r, 16);
	cmd[21] = 16;
	ss_aka3gpp2_f2345(conf.csim_aka_k, r, NULL, 0, NULL, NULL, ak, NULL);
	for (i = 0; i < 6; i++)
		cmd[22 + i] = sqn[i] ^ ak[i];
	memcpy(cmd + 28, amf, 2);
	ss_aka3gpp2_f1(conf.csim_aka_k, r, sqn, amf, cmd + 30, NULL);
	if (bad_mac)
		cmd[30] ^= 1;
	return tx_bin(cmd, sizeof(cmd));
}

void t_csim_aka(void)
{
	static const uint8_t amf0[2];
	uint8_t r[16], sqn[6], ak_s[6], mac_s[8], res[16], ck[16], ik[16], uak[16], umac[4], mac_i[4] = { 1, 2, 3, 4 };
	unsigned int seed = (unsigned int)time(NULL);
	size_t res_len = conf.csim_res_len ? conf.csim_res_len : 8;
	uint64_t sqn_ms = 0;
	int i;

	if (!conf.have_csim_aka_k)
		skip("no csim_aka_k in the description");
	select_csim();
	for (i = 0; i < 16; i++)
		r[i] = (uint8_t)rand_r(&seed);
	/* SQN 0 is never fresh */
	memset(sqn, 0, sizeof(sqn));
	REQUIRE(aka3g(r, sqn, false) == 0x9000);
	REQUIRE(rsp_len == 15 && rsp[0] == 0x01);
	ss_aka3gpp2_f2345(conf.csim_aka_k, r, NULL, 0, NULL, NULL, NULL, ak_s);
	for (i = 0; i < 6; i++)
		sqn[i] = rsp[1 + i] ^ ak_s[i];
	ss_aka3gpp2_f1(conf.csim_aka_k, r, sqn, amf0, NULL, mac_s);
	CHECK(memcmp(mac_s, rsp + 7, 8) == 0);
	for (i = 0; i < 6; i++)
		sqn_ms = sqn_ms << 8 | sqn[i];
	note("SQN_MS %012llx", (unsigned long long)sqn_ms);
	sqn_ms = ((sqn_ms >> 5) + 1) << 5;
	for (i = 5; i >= 0; i--) {
		sqn[i] = (uint8_t)sqn_ms;
		sqn_ms >>= 8;
	}
	CHECK_SW(aka3g(r, sqn, true), 0x9862);
	REQUIRE(aka3g(r, sqn, false) == 0x9000);
	ss_aka3gpp2_f2345(conf.csim_aka_k, r, res, res_len, ck, ik, NULL, NULL);
	CHECK(rsp_len == 34 + res_len && rsp[0] == 0x00 && !memcmp(rsp + 1, ck, 16) && !memcmp(rsp + 17, ik, 16) &&
	      rsp[33] == res_len && !memcmp(rsp + 34, res, res_len));
	CHECK_SW(tx("805C 0000"), 0x9000);
	CHECK_SW(tx("00A4 000C 02 6F6B"), 0x9000);
	CHECK_SW(tx("00B0 0000 20"), 0x9000);
	CHECK(rsp_len == 32 && !memcmp(rsp, ck, 16) && !memcmp(rsp + 16, ik, 16));
	CHECK_SW(tx("805E 0000 04 01020304 05"), 0x9000);
	if (rsp_len == 5 && rsp[0] == 0x01) {
		ss_aka3gpp2_f11(conf.csim_aka_k, r, uak);
		ss_aka3gpp2_umac(uak, mac_i, 4, umac);
		CHECK(!memcmp(rsp + 1, umac, 4));
	} else {
		CHECK(rsp_len == 1 && rsp[0] == 0x00);
		note("no UAK");
	}
}

/* The 1024-bit prime of C.S0016 5.3.1 */
static const char p1024[] = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22"
			    "514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6"
			    "F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
			    "FFFFFFFFFFFFFFFF";

void t_csim_otasp(void)
{
	uint8_t p[128], y[32], bs[128], cmd[5 + 1 + 128 + 1] = { 0x80, 0x50, 0x00, 0x01, 129, 128 };
	unsigned int seed = (unsigned int)time(NULL);
	uint8_t block;
	int i;

	select_csim();
	/* the NAM blocks: Block ID, Block Length, Result Code, Param Data */
	for (block = 0; block < 4; block++) {
		CHECK_SW(tx("8054 0000 01 %02X 00", block), 0x9000);
		CHECK(rsp_len >= 3 && rsp[0] == block && rsp_len == 3u + rsp[1]);
		if (rsp_len >= 3 && rsp[2] != 0x00)
			note("NAM block %u: result code %02X", block, rsp[2]);
		else if (block == 3)
			CHECK(rsp[1] == 7);
		else if (block == 1)
			CHECK(rsp_len > 3 && rsp[1] == (4 + 4 * (rsp[3] >> 4) + 7) / 8);
	}
	/* SSPR: the PRL dimensions (9 octets), a first segment */
	CHECK_SW(tx("8054 0001 04 00 0000 00 00"), 0x9000);
	CHECK(rsp_len >= 3 && rsp[0] == 0x00 && rsp_len == 3u + rsp[2]);
	if (rsp_len == 12 && rsp[1] == 0x00) {
		size_t cur = (size_t)rsp[5] << 8 | rsp[6];

		note("PRL of %u octets, identifier %u", (unsigned int)cur, (unsigned int)(rsp[7] << 8 | rsp[8]));
		CHECK_SW(tx("8054 0001 04 01 0000 10 00"), 0x9000);
		CHECK(rsp_len >= 7 && rsp[0] == 0x01 && rsp[1] == 0x00 && rsp[4] == 0 && rsp[5] == 0 &&
		      rsp_len == 7u + rsp[6] && rsp[6] == (cur < 16 ? cur : 16) && (rsp[3] & 1) == (cur <= 16));
	}
	/* PUZL dimensions (17 octets), the home system tag, MMS URI
	 * capabilities (3 octets), the air interfaces of MMSS (8 octets): the
	 * format when the card has them */
	if (tx("8054 0002 01 00 00") == 0x9000) {
		CHECK(rsp_len >= 3 && rsp[0] == 0x00 && rsp_len == 3u + rsp[2]);
		if (rsp_len >= 3 && rsp[1] == 0x00)
			CHECK(rsp[2] == 17);
		else if (rsp_len >= 2)
			note("PUZL dimensions: result code %02X", rsp[1]);
	}
	if (tx("8054 0005 04 00 0000 20 00") == 0x9000) {
		CHECK(rsp_len >= 3 && rsp[0] == 0x00 && rsp_len == 3u + rsp[2]);
		if (rsp_len >= 5 && rsp[1] == 0x00)
			CHECK(rsp[2] == 2 + (rsp[4] & 0x1F));
	}
	if (tx("8054 0004 01 01 00") == 0x9000) {
		CHECK(rsp_len >= 3 && rsp[0] == 0x01 && rsp_len == 3u + rsp[1]);
		if (rsp_len >= 3 && rsp[2] == 0x00)
			CHECK(rsp[1] == 3);
	}
	if (tx("8054 0006 04 00 0000 00 00") == 0x9000) {
		CHECK(rsp_len >= 3 && rsp[0] == 0x00 && rsp_len == 3u + rsp[2]);
		if (rsp_len >= 3 && rsp[1] == 0x00)
			CHECK(rsp[2] == 8);
	}
	/* key exchange of A_KEY_P_REV 3, no COMMIT */
	REQUIRE(hex2bin(p, sizeof(p), p1024) == 128);
	CHECK_SW(tx("8050 0001 02 01 00 00"), 0x9000);
	CHECK(rsp_len == 2 && rsp[0] == 0x06);
	CHECK_SW(tx("8050 0000 17 %08X%08X%08X%08X%08X 03 0000 01", rand_r(&seed), rand_r(&seed), rand_r(&seed),
		    rand_r(&seed), rand_r(&seed)),
		 0x9000);
	if (rsp_len != 1 || rsp[0] != 0x00) {
		note("A_KEY_P_REV 3: result code %02X", rsp_len ? rsp[0] : 0xFF);
		return;
	}
	for (i = 0; i < 32; i++)
		y[i] = (uint8_t)rand_r(&seed);
	REQUIRE(ss_bn_modexp(bs, (const uint8_t *)"\x02", 1, y, sizeof(y), p, sizeof(p)) == 0);
	memcpy(cmd + 6, bs, 128);
	CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
	CHECK(rsp_len == 130 && rsp[0] == 0x00 && rsp[1] == 128 && memcmp(rsp + 2, p, 128) < 0 &&
	      !ss_bn_is_zero(rsp + 2, 128));
	CHECK_SW(tx_bin(cmd, sizeof(cmd)), 0x9000);
	CHECK(rsp_len == 2 && rsp[0] == 0x06);
}

/* BCMCS, application authentication and LCS when the card has them: the
 * errors of a flow without a BAK, of an unknown master secret, of an S-SAFE
 * version, and the format of the CRAM-MD5 answer; nothing changes */
void t_csim_services(void)
{
	uint16_t sw;

	select_csim();
	/* Retrieve SK of a flow without a BAK: '9404', or no BCMCS service */
	sw = tx("8058 0000 0E 01 8002FFFE 810109 8204A1B2C3D4 00");
	CHECK(sw == 0x9404 || sw == 0x6985 || sw == 0x6D00);
	if (sw != 0x9404)
		note("BCMCS: SW %04X", sw);
	/* CRAM-MD5 for MMS: 16 octets and no session keys, '9804' if the card
	 * does not offer it */
	sw = tx("805A 0000 0F 00 00 0001 41 0004 3C313E00 0002 3031 00");
	CHECK(sw == 0x9000 || sw == 0x9804 || sw == 0x6985 || sw == 0x6D00 || sw == 0x6700);
	if (sw == 0x9000)
		CHECK(rsp_len == 21 && rsp[0] == 16 && rsp[17] == 0 && rsp[18] == 0 && rsp[19] == 0 && rsp[20] == 0);
	else
		note("APPLICATION AUTHENTICATION: SW %04X", sw);
	/* the verify data of a master secret never generated: '6A88' */
	sw = tx("8044 0000 2B 00 8A02FFFF 8924 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20212223 "
		"00");
	CHECK(sw == 0x6A88 || sw == 0x6985 || sw == 0x6D00);
	/* S-SAFE version 2: '6985' */
	sw = tx("8040 0000 22 5F5E1000 07 02 001A 0101 000102030405060708090A0B0C0D0E0F 0001020304050607 00");
	CHECK(sw == 0x6985 || sw == 0x6D00);
}
