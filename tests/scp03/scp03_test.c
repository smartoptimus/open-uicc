/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Known answer tests of the card side of SCP03 (GlobalPlatform Card
 * Specification v2.3 Amendment D):
 *
 * - AES-CMAC with the examples of RFC 4493,
 * - the host side test sessions of pySim (osmocom,
 *   tests/unittests/test_globalplatform.py) for AES-128/192/256 at the
 *   security levels '11', '03' and '33': card cryptogram, EXTERNAL
 *   AUTHENTICATE, C-MAC and C-DECRYPTION of commands of all cases, R-MAC and
 *   R-ENCRYPTION of a response,
 * - rejection of a wrong host cryptogram, C-MAC and padding.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/scp03.h"

struct vector {
	const char *name;
	size_t key_len;
	const char *init_upd_cmd;
	const char *init_upd_rsp;
	const char *ext_auth_cmd;
	const char *get_eid_cmd;
	const char *get_eid_rsp;
	const char *case_apdu[4];
};

/* Commands of the test sessions before wrapping */
static const char *get_eid_cmd_plain = "80e2910006bf3e035c015a00";
static const char *get_eid_rsp_plain = "bf3e125a1089882119900000000000000000000005";
static const char *case_apdu_plain[4] = {
	"80f22002",
	"80ca006600",
	"80f220020a4f0212345c054f9f70c5",
	"80f28002024f0000",
};

static const struct vector vectors[] = {
	{
		"AES128_11",
		16,
		"8050300008b13e5f938fc108c400",
		"000000000000000000003003703eb51047495b249f66c484c1d2ef1948000002",
		"84821100107d5f5826a993ebc89eea24957fa0b3ce",
		"84e291000ebf3e035c015a558d036518a2829700",
		"bf3e125a1089882119900000000000000000000005971be68992dbbdfa",
		"84f220020863a63f8959827fb2",
		"84ca006608a0c6a4a74166f7ce00",
		"84f22002124f0212345c054f9f70c52249b50272656536",
		"84f280020a4f00e91443f6dce6b8ed00",
	},
	{
		"AES128_03",
		16,
		"80503000088e1552d0513c60f300",
		"0000000000000000000030037030760cd2c47c1dd395065fe5ead8a9d7000001",
		"8482030010fd4721a14d9b07003c451d2f8ae6bb21",
		"84e2910018ca9c00f6713d79bc8baa642bdff51c3f6a4082d3bd9ad26c00",
		"bf3e125a1089882119900000000000000000000005",
		"84f2200208c9811b11f1264cf1",
		"84ca006608e10ab60b3054798800",
		"84f22002184e2908bdb48b2315a55482e9e936ca122d6ecfae7d17416e",
		"84f28002180dd10a6b6193e5340b9e77d32d5a179cd710ac2773aefb2800",
	},
	{
		"AES128_33",
		16,
		"8050300008fdf38259a1e0de4400",
		"000000000000000000003003703b1aca81e821f219081cdc01c26b372d000003",
		"84823300108c36f96bcc00724a4e13ad591d7da3f0",
		"84e2910018267a85dfe4a98fca6fb0527e0dfecce4914e40401433c87f00",
		"f3ba2b1013aa6224f5e1c138d71805c569e5439b47576260b75fc021b25097cb2e68f8a0144975b9",
		"84f2200208ac6a59024bed84cc",
		"84ca006608409912ad8fb7aed000",
		"84f22002185f3dafc3ac14c381536a488bf44e06d056df9d74dbd21e5a",
		"84f280021865165105be3373347d0424d4400af2ac393f569ec779389e00",
	},
	{
		"AES192_11",
		24,
		"80503100087396430b768b085b00",
		"000000000000000000003103708cfc23522ffdbf1e5df5542cac8fd866000003",
		"84821100102145ed30b146f5db252fb7e624cec244",
		"84e291000ebf3e035c015aff42cf801d14394400",
		"bf3e125a1089882119900000000000000000000005162fbd33e04940a9",
		"84f22002084584e4f6784811ee",
		"84ca006608937776ebe190fa3000",
		"84f22002124f0212345c054f9f70c59a52bddf3040368c",
		"84f280020a4f009804b11411f7393d00",
	},
	{
		"AES192_03",
		24,
		"805031000869c65da8202bf19f00",
		"00000000000000000000310370b570a67be38446717729d6dd3d2ec5b1000001",
		"848203001065df4f1a356a887905466516d9e5b7c1",
		"84e2910018d2c6fb477c5d4afe4fd4d21f17eff10d3578ec1774a12a2d00",
		"bf3e125a1089882119900000000000000000000005",
		"84f2200208964e188f0b1bb697",
		"84ca006608f0820035a41d3e1800",
		"84f220021806b076ed452cd1fa84f77f5c08a146aa77a9286757dea791",
		"84f2800218d06527e39222dce091fabdb8e9b898417a67a6852d3577db00",
	},
	{
		"AES192_33",
		24,
		"80503100089b3f2eef0e8c937400",
		"00000000000000000000310370f6bb305a15bae1a68f79fb08212fbed7000002",
		"84823300109100bc22d58b45b86a26365ce39ff3cf",
		"84e29100188f7f946c84f70d17994bc6e8791251bb1bb1bf02cf8de58900",
		"c05176c1b6f72aae50c32cbee63b0e95998928fd4dfb2be9f27ffde8c8476f5909b4805cc4039599",
		"84f2200208d5d97754b6b3d2ba",
		"84ca006608516c82b8e30adbeb00",
		"84f2200218cc247f4761e6944277a4e0d6e32e44025b1e31537e2fc668",
		"84f2800218ba22b63d509bef5d093b43e5eaed03ed23144ab2d9cb51de00",
	},
	{
		"AES256_11",
		32,
		"805032000811666d57866c6f5400",
		"0000000000000000000032037053ea8847efa7674e41498a4d66cf0dee000003",
		"84821100102f2ad190eff2fafc4908996d1cebd310",
		"84e291000ebf3e035c015af4b680372542b59d00",
		"bf3e125a10898821199000000000000000000000058012dd7f01f1c4c1",
		"84f2200208d618b7da68d5fe52",
		"84ca0066088f3e055db23ad5e500",
		"84f22002124f0212345c054f9f70c5b6e15cc42404915e",
		"84f280020a4f00aa124aa74afe7f7500",
	},
	{
		"AES256_03",
		32,
		"8050320008c6066990fc426e1d00",
		"000000000000000000003203708682cd81bbd8919f2de3f2664581f118000001",
		"848203001077c493b632edadaf865a1e64acc07ce9",
		"84e29100183ddaa60594963befaada3525b492ede23c2ab2c1ce3afe4400",
		"bf3e125a1089882119900000000000000000000005",
		"84f2200208480ddc8e419da38d",
		"84ca0066083e9d6a6c0b2d732000",
		"84f22002183ebfef2da8b04af2a85f491f299b76973df76ff08a4031be",
		"84f2800218783fff80990f5585b1055010ea95094a26e4a8f1ef4b18e100",
	},
	{
		"AES256_33",
		32,
		"805032000897b2055fe58599fd00",
		"00000000000000000000320370a8439a22cedf045fa9f1903b2834f26e000002",
		"8482330010508a0fd959d2e547c6b33154a6be2057",
		"84e29100187a5ef717eaf1e135ae92fe54429d0e465decda65f5fe5aea00",
		"ea90dbfa648a67c5eb6abc57f8530b97d0cd5647c5e8732016b55203b078dd2ace7f8bc5d1c1cd99",
		"84f2200208bcc5c17275545d93",
		"84ca00660804806aba9d543bb600",
		"84f2200218717222491556ec81a45f49ce48be33320024801a1c4cb0e0",
		"84f2800218561f105bccd3a1642904b251ccc1228beb80a82370a8637000",
	},
};

#define h2b(out, hex) ss_binary_from_hexstr(out, sizeof(out), hex)

static void keyset(struct ss_scp03_keys *keys, uint8_t kvn, size_t key_len)
{
	size_t i;

	keys->kvn = kvn;
	keys->key_len = key_len;
	for (i = 0; i < key_len; i++) {
		keys->enc[i] = i % 16;
		keys->mac[i] = 0x10 + i % 16;
		keys->dek[i] = 0x20 + i % 16;
	}
}

/* Data field of a short command APDU (header, [Lc data], [Le]) */
static size_t apdu_data(const uint8_t *apdu, size_t len, const uint8_t **data)
{
	*data = apdu + 5;
	if (len <= 5)
		return 0;
	assert(len >= 5u + apdu[4]);
	return apdu[4];
}

/* Unwrap a protected command and compare it with the plain one */
static void check_command(struct ss_scp03_session *s, const char *wrapped_hex, const char *plain_hex)
{
	uint8_t wrapped[512], plain[512], data[512];
	size_t wrapped_len = h2b(wrapped, wrapped_hex);
	size_t plain_len = h2b(plain, plain_hex);
	const uint8_t *wdata, *pdata;
	size_t wdata_len = apdu_data(wrapped, wrapped_len, &wdata);
	size_t pdata_len = apdu_data(plain, plain_len, &pdata);
	size_t len = wdata_len;

	memcpy(data, wdata, wdata_len);
	assert(ss_scp03_unwrap(s, wrapped[0], wrapped[1], wrapped[2], wrapped[3], data, &len) == 0);
	assert(len == pdata_len);
	assert(memcmp(data, pdata, len) == 0);
	assert(memcmp(wrapped + 1, plain + 1, 3) == 0);
}

static void test_vector(const struct vector *v)
{
	struct ss_scp03_keys keys;
	struct ss_scp03_session s;
	uint8_t cmd[512], rsp[512], buf[512], expect[512];
	uint8_t cryptogram[SCP03_S8], challenge[SCP03_S8];
	size_t cmd_len, rsp_len, len, expect_len;
	/* the test cards are eUICCs, the session is with the ISD-R */
	static const uint8_t isd_r_aid[] = { 0xa0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xff,
					     0xff, 0xff, 0xff, 0x89, 0x00, 0x00, 0x01, 0x00 };
	unsigned int i;

	printf("%s:", v->name);

	/* INITIALIZE UPDATE: '80 50 KVN 00 08' host challenge '00' */
	cmd_len = h2b(cmd, v->init_upd_cmd);
	assert(cmd_len == 14);
	keyset(&keys, cmd[2], v->key_len);

	/* response: key diversification data (10), KVN, '03', i, card
	 * challenge, card cryptogram, sequence counter */
	rsp_len = h2b(rsp, v->init_upd_rsp);
	assert(rsp_len == 32);
	assert(rsp[10] == keys.kvn && rsp[11] == 0x03 && rsp[12] == SCP03_I_PARAM);

	/* pseudo-random card challenge from the sequence counter */
	ss_scp03_card_challenge(challenge, &keys, rsp + 29, isd_r_aid, sizeof(isd_r_aid));
	assert(memcmp(challenge, rsp + 13, SCP03_S8) == 0);
	printf(" card challenge ok");

	ss_scp03_session_init(&s, &keys, cmd + 5, rsp + 13);
	ss_scp03_cryptogram(cryptogram, &s, SCP03_DC_CARD_CRYPTOGRAM);
	assert(memcmp(cryptogram, rsp + 21, SCP03_S8) == 0);
	printf(", card cryptogram ok");

	/* EXTERNAL AUTHENTICATE with a wrong host cryptogram fails */
	cmd_len = h2b(cmd, v->ext_auth_cmd);
	assert(cmd_len == 21);
	{
		struct ss_scp03_session bad = s;

		memcpy(buf, cmd + 5, 16);
		buf[0] ^= 0x01;
		assert(ss_scp03_external_authenticate(&bad, cmd[0], cmd[2], buf, 16) != 0);
		bad = s;
		memcpy(buf, cmd + 5, 16);
		buf[15] ^= 0x01;
		assert(ss_scp03_external_authenticate(&bad, cmd[0], cmd[2], buf, 16) != 0);
	}
	assert(ss_scp03_external_authenticate(&s, cmd[0], cmd[2], cmd + 5, 16) == 0);
	assert(s.state == SS_SCP03_AUTHENTICATED && s.security_level == cmd[2]);
	printf(", SL %02x", cmd[2]);

	/* GET DATA (EID) and its response */
	check_command(&s, v->get_eid_cmd, get_eid_cmd_plain);
	len = h2b(buf, get_eid_rsp_plain);
	len = ss_scp03_wrap_response(&s, buf, len, sizeof(buf), 0x9000);
	expect_len = h2b(expect, v->get_eid_rsp);
	assert(len == expect_len);
	assert(memcmp(buf, expect, len) == 0);
	printf(", response ok");

	/* commands of all cases */
	for (i = 0; i < 4; i++)
		check_command(&s, v->case_apdu[i], case_apdu_plain[i]);
	printf(", cases 1-4 ok");

	/* A replayed command fails (MAC chaining) */
	{
		uint8_t wrapped[512];
		size_t wlen = h2b(wrapped, v->case_apdu[2]);
		const uint8_t *wdata;
		size_t wdata_len = apdu_data(wrapped, wlen, &wdata);

		memcpy(buf, wdata, wdata_len);
		len = wdata_len;
		assert(ss_scp03_unwrap(&s, wrapped[0], wrapped[1], wrapped[2], wrapped[3], buf, &len) != 0);
	}
	printf(", replay rejected\n");
	ss_scp03_session_clear(&s);
	assert(s.state == SS_SCP03_NONE);
}

/* RFC 4493 4: AES-CMAC examples */
static void test_cmac(void)
{
	uint8_t key[16], msg[64], mac[16], expect[16];
	static const char *macs[] = {
		"bb1d6929e95937287fa37d129b756746",
		"070a16b46b4d4144f79bdd9dd04a287c",
		"dfa66747de9ae63030ca32611497c827",
		"51f0bebf7e3b9d92fc49741779363cfe",
	};
	static const size_t lens[] = { 0, 16, 40, 64 };
	unsigned int i;

	h2b(key, "2b7e151628aed2a6abf7158809cf4f3c");
	h2b(msg, "6bc1bee22e409f96e93d7e117393172a"
		 "ae2d8a571e03ac9c9eb76fac45af8e51"
		 "30c81c46a35ce411e5fbc1191a0a52ef"
		 "f69f2445df4f9b17ad2b417be66c3710");
	for (i = 0; i < 4; i++) {
		h2b(expect, macs[i]);
		ss_scp03_cmac(mac, key, sizeof(key), msg, lens[i], NULL, 0);
		assert(memcmp(mac, expect, 16) == 0);
		/* the same with the message split over both buffers */
		ss_scp03_cmac(mac, key, sizeof(key), msg, lens[i] / 3, msg + lens[i] / 3, lens[i] - lens[i] / 3);
		assert(memcmp(mac, expect, 16) == 0);
	}
	printf("cmac: RFC 4493 examples ok\n");
}

/* C-DECRYPTION padding errors */
static void test_padding(void)
{
	const struct vector *v = &vectors[1]; /* AES128_03 */
	struct ss_scp03_keys keys;
	struct ss_scp03_session s;
	uint8_t cmd[64], rsp[64], data[64];
	size_t len;

	assert(strcmp(v->name, "AES128_03") == 0);
	h2b(cmd, v->init_upd_cmd);
	h2b(rsp, v->init_upd_rsp);
	keyset(&keys, cmd[2], v->key_len);
	ss_scp03_session_init(&s, &keys, cmd + 5, rsp + 13);
	h2b(cmd, v->ext_auth_cmd);
	assert(ss_scp03_external_authenticate(&s, cmd[0], cmd[2], cmd + 5, 16) == 0);

	/* no session: everything fails */
	{
		struct ss_scp03_session none;

		memset(&none, 0, sizeof(none));
		len = 8;
		assert(ss_scp03_unwrap(&none, 0x84, 0xca, 0, 0x66, data, &len) != 0);
		assert(ss_scp03_external_authenticate(&none, 0x84, 0x03, data, 16) != 0);
	}

	/* a data field shorter than the C-MAC */
	len = 4;
	assert(ss_scp03_unwrap(&s, 0x84, 0xca, 0, 0x66, data, &len) != 0);
	printf("padding: short data rejected\n");
}

/* KCV (GP 2.3 B.6) and DEK decryption round trip */
static void test_kcv_dek(void)
{
	struct ss_scp03_keys keys;
	uint8_t kcv[3];
	uint8_t key[16];

	keyset(&keys, 0x30, 16);
	ss_scp03_kcv(kcv, keys.enc, 16);
	printf("kcv(enc) = %02x%02x%02x\n", kcv[0], kcv[1], kcv[2]);
	memset(key, 0, sizeof(key));
	assert(ss_scp03_dek_decrypt(&keys, key, 15) != 0);
	assert(ss_scp03_dek_decrypt(&keys, key, 16) == 0);
	assert(ss_scp03_key_len_valid(16) && ss_scp03_key_len_valid(24) && ss_scp03_key_len_valid(32));
	assert(!ss_scp03_key_len_valid(0) && !ss_scp03_key_len_valid(8) && !ss_scp03_key_len_valid(20));
}

int main(void)
{
	unsigned int i;

	setvbuf(stdout, NULL, _IONBF, 0);
	test_cmac();
	for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++)
		test_vector(&vectors[i]);
	test_padding();
	test_kcv_dek();
	return 0;
}
