/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Known answer tests of the crypto library:
 *
 * - AES-128/192/256 encryption and decryption: NIST FIPS 197 Appendix C,
 * - ECB and CBC: NIST SP 800-38A F.1.1, F.2.1,
 * - AES-CMAC: RFC 4493 4 (also split over two buffers),
 * - MILENAGE: 3GPP TS 35.208 4.3 test sets 1, 3, 4, 5 and 6 (OPc, f1, f1*,
 *   f2, f3, f4, f5, f5*), and the GSM conversion of TS 33.102 6.8.1.2,
 * - DES: the example of FIPS 46 (key 133457799BBCDFF1) and the first block
 *   of the TDEA example of NIST SP 800-67; two-key Triple DES in CBC and
 *   three-key Triple DES in ECB against values from another implementation
 *   (tests/ota_des/gen_vectors.py's library); decryption gives the plaintext
 *   back; parts of a CBC message chain like the whole;
 * - CAVE: the vectors of 3GPP2 S.S0053-0 3.1 (A-key entry with check digits,
 *   SSD, AUTH_SIGNATURE, CMEA key and VPM for three RAND_CHALLENGEs);
 * - the SHA-1 based AKA functions of 3GPP2 S.S0055-A 4.2 (f1, f1*, f2, f3,
 *   f4, f5, f5*, f11) and the UMAC of S.S0078-B 4.2, also through the USIM
 *   check with the algorithm SS_AKA_3GPP2;
 * - f0 of S.S0055-A 4.2 (the RAND of its vectors from the seed), f3 with a
 *   family key, ESP_AES of S.S0055-A 4.1 (exhibit 4-1, four bit offsets);
 * - the modular arithmetic of the OTASP key exchanges: small known values,
 *   Fermat's little theorem for the 1024-bit prime of C.S0016 5.3.1, G^X and
 *   an inverse modulo that prime against Python's integers, the modulus
 *   checks;
 * - MD5: the test suite of RFC 1321 A.5, and a long message in parts;
 * - SHA-1: NIST FIPS 180-4 examples "abc" and the 448-bit message, one
 *   million 'a'; HMAC-SHA-1: RFC 2202 test cases 1, 2 and 6;
 * - the FIPS 186-2 generator of EAP-SIM/AKA: RFC 4186 Appendix A (MK to
 *   K_encr, K_aut, MSK, EMSK; XKEY' to the re-authentication MSK, EMSK);
 * - the constant time comparison.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_bn.h"
#include "crypto/ss_des.h"
#include "crypto/ss_md5.h"
#include "crypto/ss_sha1.h"
#include "crypto/ss_tls_prf.h"
#include "milenage/ss_aka3gpp2.h"
#include "milenage/ss_cave.h"
#include "milenage/ss_esp.h"
#include "milenage/ss_milenage.h"

#define h2b(out, hex) ss_binary_from_hexstr(out, sizeof(out), hex)

static void test_aes(void)
{
	static const char *ct[3] = {
		"69c4e0d86a7b0430d8cdb78070b4c55a",
		"dda97ca4864cdfe06eaf70a0ec0d7191",
		"8ea2b7ca516745bfeafc49904b496089",
	};
	struct ss_aes_ctx ctx;
	uint8_t key[32], pt[16], out[16], exp[16], iv[16], buf[64];
	unsigned int i;

	for (i = 0; i < 32; i++)
		key[i] = i;
	h2b(pt, "00112233445566778899aabbccddeeff");
	for (i = 0; i < 3; i++) {
		assert(ss_aes_setkey(&ctx, key, 16 + 8 * i) == 0);
		ss_aes_encrypt_block(&ctx, pt, out);
		h2b(exp, ct[i]);
		assert(memcmp(out, exp, 16) == 0);
		ss_aes_decrypt_block(&ctx, out, out);
		assert(memcmp(out, pt, 16) == 0);
		printf("FIPS 197 AES-%u: ok\n", 128 + 64 * i);
	}
	assert(ss_aes_setkey(&ctx, key, 20) != 0);

	/* SP 800-38A: ECB-AES128 and CBC-AES128, four blocks */
	h2b(key, "2b7e151628aed2a6abf7158809cf4f3c");
	h2b(buf, "6bc1bee22e409f96e93d7e117393172a"
		 "ae2d8a571e03ac9c9eb76fac45af8e51"
		 "30c81c46a35ce411e5fbc1191a0a52ef"
		 "f69f2445df4f9b17ad2b417be66c3710");
	ss_aes_setkey(&ctx, key, 16);
	ss_aes_encrypt_block(&ctx, buf, out);
	h2b(exp, "3ad77bb40d7a3660a89ecaf32466ef97");
	assert(memcmp(out, exp, 16) == 0);
	for (i = 0; i < 16; i++)
		iv[i] = i;
	ss_aes_cbc_encrypt(&ctx, iv, buf, 64);
	{
		uint8_t exp64[64];

		h2b(exp64, "7649abac8119b246cee98e9b12e9197d"
			   "5086cb9b507219ee95db113a917678b2"
			   "73bed6b8e3c1743b7116e69e22229516"
			   "3ff1caa1681fac09120eca307586e1a7");
		assert(memcmp(buf, exp64, 64) == 0);
		ss_aes_cbc_decrypt(&ctx, iv, buf, 64);
		assert(buf[0] == 0x6b && buf[63] == 0x10);
	}
	ss_aes_clear(&ctx);
	printf("SP 800-38A ECB, CBC: ok\n");
}

static void test_cmac(void)
{
	static const char *macs[] = {
		"bb1d6929e95937287fa37d129b756746",
		"070a16b46b4d4144f79bdd9dd04a287c",
		"dfa66747de9ae63030ca32611497c827",
		"51f0bebf7e3b9d92fc49741779363cfe",
	};
	static const size_t lens[] = { 0, 16, 40, 64 };
	uint8_t key[16], msg[64], mac[16], exp[16];
	unsigned int i;

	h2b(key, "2b7e151628aed2a6abf7158809cf4f3c");
	h2b(msg, "6bc1bee22e409f96e93d7e117393172a"
		 "ae2d8a571e03ac9c9eb76fac45af8e51"
		 "30c81c46a35ce411e5fbc1191a0a52ef"
		 "f69f2445df4f9b17ad2b417be66c3710");
	for (i = 0; i < 4; i++) {
		h2b(exp, macs[i]);
		ss_aes_cmac(mac, key, 16, msg, lens[i], NULL, 0);
		assert(memcmp(mac, exp, 16) == 0);
		ss_aes_cmac(mac, key, 16, msg, lens[i] / 2, msg + lens[i] / 2, lens[i] - lens[i] / 2);
		assert(memcmp(mac, exp, 16) == 0);
	}
	printf("RFC 4493 AES-CMAC: ok\n");
}

struct milenage_set {
	const char *k, *rand, *sqn, *amf, *op, *opc, *f1, *f1s, *f2, *f5, *f3, *f4, *f5s;
};

/* 3GPP TS 35.208 4.3 */
static const struct milenage_set sets[] = {
	{ "465b5ce8b199b49faa5f0a2ee238a6bc", "23553cbe9637a89d218ae64dae47bf35", "ff9bb4d0b607", "b9b9",
	  "cdc202d5123e20f62b6d676ac72cb318", "cd63cb71954a9f4e48a5994e37a02baf", "4a9ffac354dfafb3",
	  "01cfaf9ec4e871e9", "a54211d5e3ba50bf", "aa689c648370", "b40ba9a3c58b2a05bbf0d987b21bf8cb",
	  "f769bcd751044604127672711c6d3441", "451e8beca43b" },
	{ "fec86ba6eb707ed08905757b1bb44b8f", "9f7c8d021accf4db213ccff0c7f71a6a", "9d0277595ffc", "725c",
	  "dbc59adcb6f9a0ef735477b7fadf8374", "1006020f0a478bf6b699f15c062e42b3", "9cabc3e99baf7281",
	  "95814ba2b3044324", "8011c48c0c214ed2", "33484dc2136b", "5dbdbb2954e8f3cde665b046179a5098",
	  "59a92d3b476a0443487055cf88b2307b", "deacdd848cc6" },
	{ "9e5944aea94b81165c82fbf9f32db751", "ce83dbc54ac0274a157c17f80d017bd6", "0b604a81eca8", "9e09",
	  "223014c5806694c007ca1eeef57f004f", "a64a507ae1a2a98bb88eb4210135dc87", "74a58220cba84c49",
	  "ac2cc74a96871837", "f365cd683cd92e96", "f0b9c08ad02e", "e203edb3971574f5a94b0d61b816345d",
	  "0c4524adeac041c4dd830d20854fc46b", "6085a86c6f63" },
	{ "4ab1deb05ca6ceb051fc98e77d026a84", "74b0cd6031a1c8339b2b6ce2b8c4a186", "e880a1b580b6", "9f07",
	  "2d16c5cd1fdf6b22383584e3bef2a8d8", "dcf07cbd51855290b92a07a9891e523e", "49e785dd12626ef2",
	  "9e85790336bb3fa2", "5860fc1bce351e7e", "31e11a609118", "7657766b373d1c2138f307e3de9242f9",
	  "1c42e960d89b8fa99f2744e0708ccb53", "fe2555e54aa9" },
	{ "6c38a116ac280c454f59332ee35c8c4f", "ee6466bc96202c5a557abbeff8babf63", "414b98222181", "4464",
	  "1ba00a1a7c6700ac8c3ff3e96ad08725", "3803ef5363b947c6aaa225e58fae3934", "078adfb488241a57",
	  "80246b8d0186bcf1", "16c8233f05a0ac28", "45b0f69ab06c", "3f8c7587fe8e4b233af676aede30ba3b",
	  "a7466cc1e6b2a1337d49d3b66e95d7b4", "1f53cd2b1113" },
};

#define CHECK(hex, buf)                                         \
	do {                                                    \
		uint8_t e_[16];                                 \
		size_t n_ = ss_binary_from_hexstr(e_, 16, hex); \
		assert(memcmp(buf, e_, n_) == 0);               \
	} while (0)

static void test_milenage(void)
{
	static const unsigned int numbers[] = { 1, 3, 4, 5, 6 };
	uint8_t k[16], rand[16], sqn[6], amf[2], op[16], opc[16];
	uint8_t mac_a[8], mac_s[8], res[8], ck[16], ik[16], ak[6], ak_s[6], sres[4], kc[8];
	unsigned int i, j;

	for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
		const struct milenage_set *t = &sets[i];

		h2b(k, t->k);
		h2b(rand, t->rand);
		h2b(sqn, t->sqn);
		h2b(amf, t->amf);
		h2b(op, t->op);
		assert(ss_milenage_opc(opc, k, op) == 0);
		CHECK(t->opc, opc);
		ss_milenage_f1(opc, k, rand, sqn, amf, mac_a, mac_s);
		CHECK(t->f1, mac_a);
		CHECK(t->f1s, mac_s);
		ss_milenage_f2345(opc, k, rand, res, ck, ik, ak, ak_s);
		CHECK(t->f2, res);
		CHECK(t->f3, ck);
		CHECK(t->f4, ik);
		CHECK(t->f5, ak);
		CHECK(t->f5s, ak_s);
		/* GSM: SRES = c2(RES), Kc = c3(CK, IK) */
		ss_milenage_gsm(opc, k, rand, sres, kc);
		for (j = 0; j < 4; j++)
			assert(sres[j] == (res[j] ^ res[j + 4]));
		for (j = 0; j < 8; j++)
			assert(kc[j] == (ck[j] ^ ck[j + 8] ^ ik[j] ^ ik[j + 8]));
		printf("TS 35.208 test set %u: ok\n", numbers[i]);
	}
}

/* USIM side: AUTN of test set 1, success, replay (AUTS) and wrong MAC */
static void test_usim_check(void)
{
	const struct milenage_set *t = &sets[0];
	struct ss_milenage_key key;
	struct ss_milenage_seq seq;
	struct ss_milenage_result res;
	uint8_t rand[16], sqn[6], amf[2], ak[6], mac[8], autn[16], ak_s[6], mac_s[8], sqn_ms[6];
	static const uint8_t amf0[2] = { 0, 0 };
	unsigned int i;
	uint64_t s = 0, seq_rx;

	memset(&key, 0, sizeof(key));
	memset(&seq, 0, sizeof(seq));
	seq.delta = 1ULL << 28;
	h2b(key.k, t->k);
	h2b(key.opc, t->op);
	key.opc_is_op = 1;
	h2b(rand, t->rand);
	/* SQN close to the stored state so that it passes C.2.1 */
	h2b(sqn, "000000000065");
	for (i = 0; i < 6; i++)
		s = (s << 8) | sqn[i];
	seq_rx = s >> SS_MILENAGE_IND_LEN;
	h2b(amf, t->amf);
	{
		uint8_t opc[16];

		h2b(opc, t->opc);
		ss_milenage_f2345(opc, key.k, rand, NULL, NULL, NULL, ak, ak_s);
		ss_milenage_f1(opc, key.k, rand, sqn, amf, mac, NULL);
		for (i = 0; i < 6; i++)
			autn[i] = sqn[i] ^ ak[i];
		memcpy(autn + 6, amf, 2);
		memcpy(autn + 8, mac, 8);

		assert(ss_milenage_usim_check(&key, &seq, &res, rand, autn) == SS_MILENAGE_OK);
		assert(seq.dirty_ind == (int)(s & 0x1f) && seq.seq[s & 0x1f] == seq_rx);
		CHECK(t->f2, res.res);

		/* the same AUTN again: synchronisation failure with AUTS */
		assert(ss_milenage_usim_check(&key, &seq, &res, rand, autn) == SS_MILENAGE_SYNC_FAILURE);
		assert(seq.dirty_ind == -1);
		for (i = 0; i < 6; i++)
			sqn_ms[i] = res.auts[i] ^ ak_s[i];
		assert(memcmp(sqn_ms, sqn, 6) == 0);
		ss_milenage_f1(opc, key.k, rand, sqn_ms, amf0, NULL, mac_s);
		assert(memcmp(res.auts + 6, mac_s, 8) == 0);

		/* a wrong MAC */
		autn[15] ^= 0x01;
		assert(ss_milenage_usim_check(&key, &seq, &res, rand, autn) == SS_MILENAGE_MAC_FAILURE);
	}
	printf("USIM check (TS 33.102 Annex C): ok\n");
}

static void test_des(void)
{
	struct ss_tdes_key ks;
	uint8_t key[24], in[16], out[16], want[16], iv[8] = { 0 };

	printf("== DES\n");
	h2b(key, "133457799BBCDFF1");
	h2b(in, "0123456789ABCDEF");
	h2b(want, "85E813540F0AB405");
	assert(ss_tdes_setkey(&ks, key, 8) == 0);
	ss_tdes_block(&ks, false, in, out);
	assert(!memcmp(out, want, 8));
	ss_tdes_block(&ks, true, out, out);
	assert(!memcmp(out, in, 8));
	printf("FIPS 46 example: ok\n");

	h2b(key, "0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
	h2b(in, "5468652071756663");
	h2b(want, "A826FD8CE53B855F");
	assert(ss_tdes_setkey(&ks, key, 24) == 0);
	ss_tdes_block(&ks, false, in, out);
	assert(!memcmp(out, want, 8));
	ss_tdes_block(&ks, true, out, out);
	assert(!memcmp(out, in, 8));
	printf("SP 800-67 TDEA example, first block: ok\n");

	h2b(key, "61626364656667687172737475767778");
	h2b(in, "000102030405060708090a0b0c0d0e0f");
	h2b(want, "fe8c099a040a28fb64cf97fcc9e95e71");
	assert(ss_tdes_setkey(&ks, key, 16) == 0);
	memcpy(out, in, 16);
	ss_tdes_cbc(&ks, false, iv, out, 8);
	ss_tdes_cbc(&ks, false, iv, out + 8, 8);
	assert(!memcmp(out, want, 16));
	memset(iv, 0, sizeof(iv));
	ss_tdes_cbc(&ks, true, iv, out, 16);
	assert(!memcmp(out, in, 16));
	printf("two keys, CBC in two parts and back: ok\n");

	h2b(key, "010203040506070811121314151617182122232425262728");
	h2b(want, "dbe4039cd6d58b84c5a57d327f71a825");
	assert(ss_tdes_setkey(&ks, key, 24) == 0);
	memcpy(out, in, 16);
	ss_tdes_ecb(&ks, false, out, 16);
	assert(!memcmp(out, want, 16));
	ss_tdes_ecb(&ks, true, out, 16);
	assert(!memcmp(out, in, 16));
	assert(ss_tdes_setkey(&ks, key, 12) < 0);
	ss_tdes_wipe(&ks);
	printf("three keys, ECB and back; a key of 12 bytes refused: ok\n");
}

static void test_sha1(void)
{
	static const char *const prf_want[2] = {
		/* K_encr | K_aut | MSK | EMSK */
		"536e5ebc4465582aa6a8ec9986ebb62025af1942efcbf4bc72b3943421f2a974"
		"39d45aeaf4e30601983e972b6cfd46d1c363773365690d09cd44976b525f47d3"
		"a60a985e955c53b090b2e4b73719196a402542968fd14a888f46b9a7886e4488"
		"5949eab0fff69d52315c6c634fd14a7f0d52023d56f79698fa6596abeed4f93f"
		"bb48eb534d985414ceed0d9a8ed33c387c9dfdab92ffbdf240fcecf65a2c93b9",
		/* MSK | EMSK of the re-authentication */
		"6263f614973895e1335f7e30cff028ee2176f519002c9abe732fe0ef00cf167c"
		"756d9e4ced6d5ed640eb3fe38565ca076e7fb8a817cfe8d9adbce441d47c4f5e"
		"3d8ff7863a630b2b06e2cf209684c13f6b82f992f2b06f1b54bf51ef237f2a40"
		"1ef5e0d7e098a34c533eaebf34578854b772152620a777f0e0340884a294fb73",
	};
	static const char *const prf_key[2] = {
		"e576d5ca332e9930018bf1baee2763c795b3c712",
		"863dc12032e08343c1a2308db48377f6801f58d4",
	};
	struct ss_sha1_ctx c;
	uint8_t out[SS_SHA1_LEN], want[SS_SHA1_LEN], key[80], data[50], x[160], xw[160];
	unsigned int i;

	ss_sha1(out, (const uint8_t *)"abc", 3);
	h2b(want, "a9993e364706816aba3e25717850c26c9cd0d89d");
	assert(!memcmp(out, want, 20));
	ss_sha1(out, (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
	h2b(want, "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
	assert(!memcmp(out, want, 20));
	memset(data, 'a', sizeof(data));
	ss_sha1_init(&c);
	for (i = 0; i < 20000; i++)
		ss_sha1_update(&c, data, sizeof(data));
	ss_sha1_final(&c, out);
	h2b(want, "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
	assert(!memcmp(out, want, 20));
	printf("FIPS 180-4 SHA-1: ok\n");

	memset(key, 0x0b, 20);
	ss_hmac_sha1(out, key, 20, (const uint8_t *)"Hi There", 8);
	h2b(want, "b617318655057264e28bc0b6fb378c8ef146be00");
	assert(!memcmp(out, want, 20));
	ss_hmac_sha1(out, (const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28);
	h2b(want, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
	assert(!memcmp(out, want, 20));
	memset(key, 0xaa, 80);
	ss_hmac_sha1(out, key, 80, (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54);
	h2b(want, "aa4ae5e15272d00e95705637ce8a3b55ed402112");
	assert(!memcmp(out, want, 20));
	printf("RFC 2202 HMAC-SHA-1: ok\n");

	for (i = 0; i < 2; i++) {
		size_t n = i ? 128 : 160;

		h2b(want, prf_key[i]);
		ss_binary_from_hexstr(xw, n, prf_want[i]);
		ss_fips186_2_prf(x, n, want);
		assert(!memcmp(x, xw, n));
	}
	printf("RFC 4186 Appendix A FIPS 186-2 PRF: ok\n");
}

static void test_cave(void)
{
	static const struct {
		const char *rand, *cmea, *vpm;
		uint32_t sig;
	} v[3] = {
		{ "34A2B05F", "A07B1CD102756914",
		  "189394824A1A2F99A539F95B4D22D57CEE32AC216B260D36A7C96388578CB957E2D6CA1D77B61FD5C71A73A417B2121E953470E39"
		  "BCA3FD050BE4FD64780CCB8DF",
		  0x366F6 },
		{ "5375DF99", "F006A85A05CDB32A",
		  "2038016B893CF8A028489875AB18655A496E0BBBD2CBA82846E6D5B412B38C9E766C9ED498C8A14AD2DC94B0F6D43EE0D16C7E9EA"
		  "C6BCA4302C923636F6168E88F",
		  0x0255A },
		{ "6C000258", "5AC8042532FB2D54",
		  "EDA7AA6327EAF83D30268CC518888F6DCD0D1D9721062D911DCF471FDDBEE3E1711826737A5F09CC132A516927552B2B0B305A09F"
		  "6158FA7A9557A0023D8FD4C3E",
		  0x08A8A },
	};
	uint8_t esn[4], randssd[7], data[3], a_key[8], want[SS_CAVE_VPM_LEN], ssd_a[8], ssd_b[8], r[4], cmea[8],
		vpm[SS_CAVE_VPM_LEN];
	struct ss_cave_saved saved = { 0 };
	unsigned int i;

	h2b(esn, "D75A96EC");
	h2b(randssd, "4D18EEAA05895C");
	h2b(data, "792971");
	assert(ss_cave_a_key_verify("14142135623730950488086500", esn, a_key));
	h2b(want, "C442F56BE9E17158");
	assert(!memcmp(a_key, want, 8));
	assert(ss_cave_a_key_checksum(a_key, esn) == 0x151E4);
	assert(!ss_cave_a_key_verify("14142135623730950488086501", esn, a_key));
	ss_cave_ssd_generation(a_key, randssd, esn, ssd_a, ssd_b);
	h2b(want, "CC3812949F4DCD0D");
	assert(!memcmp(ssd_a, want, 8));
	h2b(want, "31050234580E63B4");
	assert(!memcmp(ssd_b, want, 8));
	assert(ss_cave_key_vpm(&saved, ssd_b, esn, cmea, vpm) < 0);
	for (i = 0; i < 3; i++) {
		h2b(r, v[i].rand);
		assert(ss_cave_auth_signature(r, esn, data, ssd_a, &saved) == v[i].sig);
		assert(ss_cave_key_vpm(&saved, ssd_b, esn, cmea, vpm) == 0);
		h2b(want, v[i].cmea);
		assert(!memcmp(cmea, want, 8));
		h2b(want, v[i].vpm);
		assert(!memcmp(vpm, want, SS_CAVE_VPM_LEN));
	}
	printf("S.S0053 CAVE vectors 1, 2, 3: ok\n");
}

static void test_aka3gpp2(void)
{
	struct ss_milenage_key key = { 0 };
	struct ss_milenage_seq seq = { 0 };
	struct ss_milenage_result r;
	uint8_t k[16], rnd[16], sqn[6], amf[2], out[20], want[20], autn[16], ak[6];
	unsigned int i;

	h2b(k, "ad1b5a159be86b2ca66c7ae40bba9b9d");
	h2b(rnd, "4b052b20e2a06c8ff700da512b4e111e");
	h2b(sqn, "000000000001");
	h2b(amf, "0001");
	ss_aka3gpp2_f1(k, rnd, sqn, amf, out, out + 8);
	h2b(want, "6abdc4da73c61b8db017359d5da881a0");
	assert(!memcmp(out, want, 16));
	ss_aka3gpp2_f2345(k, rnd, out, 16, NULL, NULL, NULL, NULL);
	h2b(want, "d82e282adc13c0f1686566339bf27eb6");
	assert(!memcmp(out, want, 16));
	ss_aka3gpp2_f2345(k, rnd, NULL, 0, out, NULL, NULL, NULL);
	h2b(want, "6efdd832f6ffd4dca84a5496fa6e2993");
	assert(!memcmp(out, want, 16));
	ss_aka3gpp2_f2345(k, rnd, NULL, 0, NULL, out, NULL, NULL);
	h2b(want, "c1436525fa607f1792fca89fb2a7bc4a");
	assert(!memcmp(out, want, 16));
	ss_aka3gpp2_f2345(k, rnd, NULL, 0, NULL, NULL, out, out + 6);
	h2b(want, "594cc7c17c06b2d637365cea");
	assert(!memcmp(out, want, 12));
	ss_aka3gpp2_f11(k, rnd, out);
	h2b(want, "5501c020869b8fef7a33bb12a0d02e63");
	assert(!memcmp(out, want, 16));
	printf("S.S0055 f1, f1*, f2, f3, f4, f5, f5*, f11: ok\n");

	h2b(want, "703bded1343d73e980e76a229bc374cd43bbc2e6");
	ss_aka3gpp2_umac(out, want, 20, out);
	h2b(want, "c10454af0b8f6b6b00b43254c28a5a363790ee16");
	assert(!memcmp(out, want, 20));
	printf("S.S0078 UMAC_Generation: ok\n");

	/* the USIM check with these functions: AUTN of SQN 32 (SEQ 1) */
	key.alg = SS_AKA_3GPP2;
	key.xor_res_len = 12;
	memcpy(key.k, k, 16);
	seq.delta = 1ull << 28;
	h2b(sqn, "000000000020");
	ss_aka3gpp2_f2345(k, rnd, NULL, 0, NULL, NULL, ak, NULL);
	for (i = 0; i < 6; i++)
		autn[i] = sqn[i] ^ ak[i];
	memcpy(autn + 6, amf, 2);
	ss_aka3gpp2_f1(k, rnd, sqn, amf, autn + 8, NULL);
	assert(ss_milenage_usim_check(&key, &seq, &r, rnd, autn) == SS_MILENAGE_OK);
	h2b(want, "d82e282adc13c0f168656633");
	assert(r.res_len == 12 && !memcmp(r.res, want, 12));
	assert(ss_milenage_usim_check(&key, &seq, &r, rnd, autn) == SS_MILENAGE_SYNC_FAILURE);
	printf("USIM check with the 3GPP2 functions (RES of 12 bytes, resynchronisation): ok\n");
}

static void test_f0_esp(void)
{
	static const uint8_t fmk[4] = { 0x41, 0x48, 0x41, 0x47 };
	static const struct {
		unsigned int offset, count;
		const char *want;
	} esp[] = {
		{ 0, 328, "ad2308ad191d9371d950f4d7a3a1480c7b9cce3d629a33396167e6a2a0ec3cc67b3a2a73b5f89b0a98" },
		{ 9, 318, "00569184568c8ec9b8eca87a6bd1d0a4063dce671eb14d199cb0b3f35150761e633d9d1539dafc4d84" },
		{ 5, 320, "0569184568c8ec9b8eca87a6bd1d0a4063dce671eb14d199cb0b3f35150761e633d9d1539dafc4d850" },
		{ 3, 259, "15a46115a323b26e3b2a1e9af47429018f7399c7ac5346672c2cfcd4541d8798cc0000000000000000" },
	};
	uint8_t seed[16], out[41], want[41], k[16], rnd[16];
	unsigned int i;

	h2b(seed, "b0abb99d6ac6a74eb98eb6c2dab1a551");
	ss_aka3gpp2_f0(seed, fmk, out, 2);
	h2b(want, "4b052b20e2a06c8ff700da512b4e111e");
	assert(!memcmp(out, want, 16));
	h2b(k, "ad1b5a159be86b2ca66c7ae40bba9b9d");
	h2b(rnd, "4b052b20e2a06c8ff700da512b4e111e");
	ss_aka3gpp2_f3_fmk(k, rnd, fmk, out);
	h2b(want, "6efdd832f6ffd4dca84a5496fa6e2993");
	assert(!memcmp(out, want, 16));
	printf("S.S0055 f0, f3 with a family key: ok\n");

	for (i = 0; i < SS_ARRAY_SIZE(esp); i++) {
		uint8_t fresh[8] = { 0, 0, 0, 0, 0, 0, 0, 1 };

		memset(out, 0, sizeof(out));
		assert(ss_esp_aes((const uint8_t *)"Test key 128bits", fresh, 8, out, esp[i].offset, esp[i].count) ==
		       0);
		h2b(want, esp[i].want);
		assert(!memcmp(out, want, sizeof(out)));
		/* twice: the buffer back */
		assert(ss_esp_aes((const uint8_t *)"Test key 128bits", fresh, 8, out, esp[i].offset, esp[i].count) ==
		       0);
		memset(want, 0, sizeof(want));
		assert(!memcmp(out, want, sizeof(out)));
	}
	assert(ss_esp_aes(k, rnd, 13, out, 0, 8) < 0);
	/* no fresh (S.S0110 6.2.1.6): blocks of the counter alone, here
	 * against the AES of Python's cryptography package */
	memset(out, 0, sizeof(out));
	assert(ss_esp_aes((const uint8_t *)"Test key 128bits", NULL, 0, out, 0, 160) == 0);
	h2b(want, "a589c3ae86a44d7c6ccac88b00cfbcc294251bdb");
	assert(!memcmp(out, want, 20));
	printf("S.S0055 ESP_AES (exhibit 4-1): ok\n");
}

static void test_bn(void)
{
	static const char p1024[] =
		"ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd"
		"ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
		"ee386bfb5a899fa5ae9f24117c4b1fe649286651ece65381ffffffffffffffff";
	uint8_t p[128], e[128], x[48], out[128], want[128], a[144], one[128] = { 0 };
	unsigned int i;

	/* 7^560 mod 561 = 1 (561 is a Carmichael number), 3^5 mod 7 = 5 */
	h2b(e, "0230");
	h2b(p, "0231");
	assert(ss_bn_modexp(out, (const uint8_t *)"\x07", 1, e, 2, p, 2) == 0 && out[0] == 0 && out[1] == 1);
	assert(ss_bn_modexp(out, (const uint8_t *)"\x03", 1, (const uint8_t *)"\x05", 1, (const uint8_t *)"\x07", 1) ==
		       0 &&
	       out[0] == 5);
	/* a zero exponent gives 1; an even, a zero or a too long modulus none */
	assert(ss_bn_modexp(out, (const uint8_t *)"\x09", 1, (const uint8_t *)"\x00", 1, (const uint8_t *)"\x07", 1) ==
		       0 &&
	       out[0] == 1);
	assert(ss_bn_modexp(out, (const uint8_t *)"\x03", 1, (const uint8_t *)"\x05", 1, (const uint8_t *)"\x08", 1) <
	       0);
	assert(ss_bn_modexp(out, (const uint8_t *)"\x03", 1, (const uint8_t *)"\x05", 1, (const uint8_t *)"\x00", 1) <
	       0);
	memset(a, 0xFF, sizeof(a));
	assert(ss_bn_modexp(out, a, 1, a, 1, a, 129) < 0);

	/* Fermat: 2^(P-1) mod P = 1 */
	h2b(p, p1024);
	memcpy(e, p, 128);
	e[127] -= 1;
	assert(ss_bn_modexp(out, (const uint8_t *)"\x02", 1, e, 128, p, 128) == 0);
	one[127] = 1;
	assert(!memcmp(out, one, 128));
	/* 13^X mod P (values from Python's pow) */
	h2b(x, "a5a7a5abadafadaba5a7a5bbbdbfbdbbb5b7b5bba4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
	assert(ss_bn_modexp(out, (const uint8_t *)"\x0d", 1, x, 48, p, 128) == 0);
	h2b(want, "65d2aec4b0068e25ab0b14f8dcaaddc694aa32eaf5acdaf1b562894681fbd99620eb798337f7be4c21664d7cb8477e08"
		  "db93a1e861ec56e4d3f29cd11344c7efde3dabdb0be72060e49a475348c671dc56c8f67a8cde0b5f57d5019ff82045"
		  "9cbadf6df5a23e09fe83ab200d664667e7876c680e29d8f2cc3837dd3b7f28868b");
	assert(!memcmp(out, want, 128));
	/* the inverse of a 1152-bit number 01 02 .. 90, and back to 1 */
	for (i = 0; i < sizeof(a); i++)
		a[i] = (uint8_t)(i + 1);
	assert(ss_bn_modinv_prime(out, a, sizeof(a), p, 128) == 0);
	h2b(want, "c3b1b194fefadc00246b2f78d3d7cd38003fabe7fb0f0cda1ec9f8bafe56b882919b82d23d3e87e623d88dfecea72a6c"
		  "2126a3d126ca4adc0bcac952705709607affdb2d009e279a99e47a9cc16debd53477dee9384a97f1d0472d527771c0"
		  "eee02d61a7c0e2dbaa836b94a13854b7be39c42f69e469d85472380c3bcb00c094");
	assert(!memcmp(out, want, 128));
	assert(ss_bn_modmul(want, out, 128, a, sizeof(a), p, 128) == 0 && !memcmp(want, one, 128));
	assert(ss_bn_modinv_prime(out, p, 128, p, 128) < 0);
	assert(ss_bn_is_zero(one, 127) && !ss_bn_is_zero(one, 128));
	printf("modular arithmetic of the OTASP key exchanges: ok\n");
}

static void test_md5(void)
{
	static const char *const msg[] = { "",
					   "a",
					   "abc",
					   "message digest",
					   "abcdefghijklmnopqrstuvwxyz",
					   "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
					   "1234567890123456789012345678901234567890123456789012345678901234567890"
					   "1234567890" };
	static const char *const want_hex[] = {
		"d41d8cd98f00b204e9800998ecf8427e", "0cc175b9c0f1b6a831c399e269772661",
		"900150983cd24fb0d6963f7d28e17f72", "f96b697d7cb7938d525a2f31aaf161d0",
		"c3fcd3d76192e4007dfb496cca67e13b", "d174ab98d277d9f5a5611c2c9f419d9f",
		"57edf4a22be3c955ac49da2e2107b67a",
	};
	struct ss_md5_ctx ctx;
	uint8_t out[16], want[16];
	unsigned int i;

	for (i = 0; i < SS_ARRAY_SIZE(msg); i++) {
		ss_md5(out, (const uint8_t *)msg[i], strlen(msg[i]));
		h2b(want, want_hex[i]);
		assert(!memcmp(out, want, 16));
	}
	/* the last one in parts of 1, 63 and 16 bytes */
	ss_md5_init(&ctx);
	ss_md5_update(&ctx, (const uint8_t *)msg[6], 1);
	ss_md5_update(&ctx, (const uint8_t *)msg[6] + 1, 63);
	ss_md5_update(&ctx, (const uint8_t *)msg[6] + 64, 16);
	ss_md5_final(&ctx, out);
	assert(!memcmp(out, want, 16));
	printf("MD5 (RFC 1321 A.5): ok\n");
}

/* EHMAC-SHA-1: the test vectors of S.S0078-A 4.2.1 (messages of 12, 510,
 * 511 and 520 bits from offset 0 and from offset 8) */
static void test_ehmac(void)
{
	static const char msg[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopqopqrpqrsqrx";
	static const size_t bits[] = { 12, 510, 511, 520 };
	static const char *const want_hex[2][4] = {
		{ "f36135219151515d4e5d5711b47962dd79c0052b", "a0eaed4b199ea98cf4bc92898943b5e228aab75a",
		  "02815067aca02977ae2e7313fdd6f9d055be37fa", "703bded1343d73e980e76a229bc374cd43bbc2e6" },
		{ "be366430737dbed1a8f0166a8d2022df38117fc1", "97e3891eadcb834622972380ac924436940f534d",
		  "057e38e5689e6c7ccc6e5b16fd1de50d86c23e50", "92b122c27c4e15bb33b80dbb07341662001625c3" },
	};
	uint8_t ik[16], out[20], want[20];
	unsigned int o, i;

	h2b(ik, "c1436525fa607f1792fca89fb2a7bc4a");
	for (o = 0; o < 2; o++)
		for (i = 0; i < 4; i++) {
			ss_aka3gpp2_ehmac(ik, sizeof(ik), (const uint8_t *)msg, 8 * o, bits[i], out, sizeof(out));
			h2b(want, want_hex[o][i]);
			assert(!memcmp(out, want, 20));
		}
	printf("EHMAC-SHA-1 (S.S0078-A 4.2): ok\n");
}

/* HMAC-MD5 (RFC 2202 2, cases 1 and 6) and the PRF of TLS 1.0 against the
 * PRF of RFC 2246 5 written with Python's hmac module */
static void test_tls_prf(void)
{
	uint8_t key[80], out[104], want[104], sec[48], cr[32], sr[32], digest[36];
	unsigned int i;

	memset(key, 0x0b, 16);
	ss_hmac_md5(out, key, 16, (const uint8_t *)"Hi There", 8);
	h2b(want, "9294727a3638bb1c13f48ef8158bfc9d");
	assert(!memcmp(out, want, 16));
	memset(key, 0xaa, 80);
	ss_hmac_md5(out, key, 80, (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54);
	h2b(want, "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd");
	assert(!memcmp(out, want, 16));
	for (i = 0; i < 48; i++)
		sec[i] = (uint8_t)(i + 1);
	for (i = 0; i < 32; i++) {
		cr[i] = (uint8_t)(0x20 + i);
		sr[i] = (uint8_t)(0x40 + i);
	}
	for (i = 0; i < 36; i++)
		digest[i] = (uint8_t)i;
	ss_tls10_prf(out, 104, sec, 48, "key expansion", sr, 32, cr, 32);
	h2b(want, "2c0b7531425418619a1136064f89b73b0fdc64955908fafb6034a7e2b8be57f5cec85dd4e4eaae66e2c858daa7a7ce7888"
		  "2dba706c2299ec50df997d7b6ec2764798e306c6cca50a67a4fe9a5e3541b9c181471079691514850274db2157d25aa06c7c"
		  "90fe9dd067");
	assert(!memcmp(out, want, 104));
	/* a secret of odd length: the halves share a byte */
	ss_tls10_prf(out, 12, sec, 47, "client finished", digest, 36, NULL, 0);
	h2b(want, "0eb76d3bd3364d4153fb625c");
	assert(!memcmp(out, want, 12));
	printf("HMAC-MD5 (RFC 2202), PRF of TLS 1.0: ok\n");
}

int main(void)
{
	uint8_t a[4] = { 1, 2, 3, 4 }, b[4] = { 1, 2, 3, 4 };

	setvbuf(stdout, NULL, _IONBF, 0);
	test_aes();
	test_cmac();
	test_des();
	test_milenage();
	test_usim_check();
	test_sha1();
	test_cave();
	test_aka3gpp2();
	test_f0_esp();
	test_bn();
	test_md5();
	test_ehmac();
	test_tls_prf();
	assert(ss_ct_memcmp(a, b, 4) == 0);
	b[3] = 5;
	assert(ss_ct_memcmp(a, b, 4) == 1);
	assert(ss_ct_memcmp(a, b, 0) == 0);
	printf("constant time comparison: ok\n");
	return 0;
}
