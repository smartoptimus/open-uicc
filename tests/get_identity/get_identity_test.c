/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GET IDENTITY in the SUCI context (3GPP TS 31.102 7.5) as the home network
 * sees it: the SUCI of the profile (IMSI 001 01 0000000001, routing
 * indicator 0) is deconcealed here with the home network private keys of
 * the TS 33.501 C.4 test data, for profile A, profile B and the null
 * scheme, chosen by the priority list of 3F00/A00A. Also the conditions:
 * USIM not selected, services 124/125, identity contexts.
 *
 * The SUCI 5G NSWO context (TS 31.102 7.5.2.2): the SUCI in NAI format of
 * TS 23.003 28.7.12, read back into the binary SUCI and deconcealed; the
 * null scheme as a whole string; a routing indicator of three digits;
 * service 142 off.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_ec.h"
#include "crypto/ss_sha256.h"

extern uint32_t ss_log_mask;
static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	uint16_t sw;

	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x\n", name, sw);
	return sw;
}

/* Deconceal the SUCI in rsp; prints the header and the MSIN */
static void deconceal(void)
{
	static const char *hn_priv_a = "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d";
	static const char *hn_priv_b = "f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda";
	uint8_t priv[32], shared[32], k[64], mac[32], msin[16];
	const uint8_t *suci = rsp + 2, *out = suci + 8;
	size_t out_len, pub_len = 0, msin_len;
	struct ss_aes_ctx aes;

	assert(rsp[0] == 0xa1 && rsp[1] == rsp_len - 2 && rsp_len >= 10);
	out_len = rsp_len - 10;
	printf("  type %02x PLMN %s RI %02x%02x scheme %u key %u\n", suci[0], ss_hexdump(suci + 1, 3), suci[4], suci[5],
	       suci[6], suci[7]);
	if (suci[6] == 0) {
		printf("  MSIN %s\n", ss_hexdump(out, out_len));
		return;
	}
	if (suci[6] == 1) {
		pub_len = 32;
		ss_binary_from_hexstr(priv, sizeof(priv), hn_priv_a);
		assert(ss_x25519(shared, priv, out));
	} else {
		pub_len = 33;
		ss_binary_from_hexstr(priv, sizeof(priv), hn_priv_b);
		assert(ss_p256_ecdh(shared, priv, out, pub_len));
	}
	msin_len = out_len - pub_len - 8;
	ss_x963_kdf_sha256(k, sizeof(k), shared, 32, out, pub_len);
	ss_hmac_sha256(mac, k + 32, 32, out + pub_len, msin_len);
	assert(memcmp(mac, out + pub_len + msin_len, 8) == 0);
	memcpy(msin, out + pub_len, msin_len);
	ss_aes_setkey(&aes, k, 16);
	ss_aes_ctr(&aes, k + 16, msin, msin_len);
	ss_aes_clear(&aes);
	printf("  MAC ok, MSIN %s\n", ss_hexdump(msin, msin_len));
}

/* The NAI of the 5G NSWO context in rsp ('A1' L '01' NAI) as a string */
static const char *nswo_nai(bool show)
{
	static char nai[256];
	size_t off = rsp[1] == 0x81 ? 3 : 2, len = rsp[1] == 0x81 ? rsp[2] : rsp[1];

	assert(rsp[0] == 0xa1 && off + len == rsp_len && rsp[off] == 0x01 && len - 1 < sizeof(nai));
	memcpy(nai, rsp + off + 1, len - 1);
	nai[len - 1] = 0;
	/* the ephemeral keys change from one SUCI to the next */
	if (show)
		printf("  %s\n", nai);
	return nai;
}

/* The hexadecimal digits after label up to the next '.' or '@' into out */
static size_t nai_hex(const char *nai, const char *label, uint8_t *out, size_t max)
{
	const char *p = strstr(nai, label);
	char hex[200];
	size_t n = 0;

	assert(p);
	p += strlen(label);
	while (p[n] && p[n] != '.' && p[n] != '@' && n < sizeof(hex) - 1) {
		hex[n] = p[n];
		n++;
	}
	hex[n] = 0;
	return ss_binary_from_hexstr(out, max, hex);
}

/* The binary SUCI of an NAI of profile A or B back into rsp, for
 * deconceal() */
static void nswo_to_suci(const char *nai, uint8_t scheme, uint8_t key_id)
{
	uint8_t *p = rsp + 2;
	size_t n;

	p[0] = 0x01;
	memcpy(p + 1, "\x00\xf1\x10", 3);
	p[4] = 0xf0;
	p[5] = 0xff;
	p[6] = scheme;
	p[7] = key_id;
	n = 8;
	n += nai_hex(nai, ".ecckey", p + n, 64);
	n += nai_hex(nai, ".cip", p + n, 64);
	n += nai_hex(nai, ".mac", p + n, 64);
	rsp[0] = 0xa1;
	rsp[1] = (uint8_t)n;
	rsp_len = 2 + n;
}

int main(void)
{
	uint8_t first_eph[33];

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	printf("== conditions\n");
	assert(send("GET IDENTITY at the MF", "8078000100") == 0x6985);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("P1 01", "8078010100") == 0x6b00);
	assert(send("context 03", "8078000300") == 0x6a86);

	printf("== profile A (first in the list)\n");
	assert(send("GET IDENTITY", "8078000100") == 0x9000);
	deconceal();
	memcpy(first_eph, rsp + 10, 32);
	/* a fresh ephemeral key each time */
	assert(send("GET IDENTITY again", "8078000100") == 0x9000);
	assert(memcmp(first_eph, rsp + 10, 32) != 0);
	deconceal();

	printf("== 5G NSWO, profile A\n");
	assert(send("GET IDENTITY 5G NSWO", "8078000200") == 0x9000);
	{
		const char *nai = nswo_nai(false);

		assert(strncmp(nai, "type0.rid0.schid1.hnkey1.ecckey", 31) == 0);
		assert(strlen(nai) == 31 + 64 + 4 + 10 + 4 + 16 + 39);
		assert(strcmp(nai + strlen(nai) - 39, "@5gc-nswo.mnc001.mcc001.3gppnetwork.org") == 0);
		nswo_to_suci(nai, 1, 1);
		deconceal();
	}

	assert(send("VERIFY ADM", "0020000a0831323334ffffffff") == 0x9000);
	printf("== profile B first\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("SELECT A00A", "00a4000402a00a") == 0x9000);
	assert(send("UPDATE BINARY: schemes 02/02, 01/01", "00d6000206020201010000") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("GET IDENTITY", "8078000100") == 0x9000);
	deconceal();

	printf("== null scheme first\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("SELECT A00A", "00a4000402a00a") == 0x9000);
	assert(send("UPDATE BINARY: schemes 00/00, 01/01", "00d6000206000001010202") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("GET IDENTITY", "8078000100") == 0x9000);
	deconceal();

	printf("== 5G NSWO, null scheme\n");
	assert(send("GET IDENTITY 5G NSWO", "8078000200") == 0x9000);
	assert(strcmp(nswo_nai(true), "type0.rid0.schid0.userid0000000001@5gc-nswo.mnc001.mcc001.3gppnetwork.org") ==
	       0);
	assert(send("SELECT DF.5GS", "00a40004025fc0") == 0x9000);
	assert(send("SELECT EF.Routing_Indicator", "00a40004024f0a") == 0x9000);
	assert(send("UPDATE BINARY: routing indicator 123", "00d600000421f3ffff") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("GET IDENTITY 5G NSWO", "8078000200") == 0x9000);
	assert(strcmp(nswo_nai(true), "type0.rid123.schid0.userid0000000001@5gc-nswo.mnc001.mcc001.3gppnetwork.org") ==
	       0);
	assert(send("GET IDENTITY", "8078000100") == 0x9000);
	assert(rsp[6] == 0x21 && rsp[7] == 0xf3);
	assert(send("SELECT DF.5GS", "00a40004025fc0") == 0x9000);
	assert(send("SELECT EF.Routing_Indicator", "00a40004024f0a") == 0x9000);
	assert(send("UPDATE BINARY: routing indicator 0", "00d6000004f0ffffff") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);

	printf("== profile A with a key index that does not exist: next entry\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("SELECT A00A", "00a4000402a00a") == 0x9000);
	assert(send("UPDATE BINARY: schemes 01/05, 02/02", "00d6000206010502020000") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("GET IDENTITY", "8078000100") == 0x9000);
	deconceal();

	printf("== 5G NSWO, profile B\n");
	assert(send("GET IDENTITY 5G NSWO", "8078000200") == 0x9000);
	{
		const char *nai = nswo_nai(false);

		assert(strncmp(nai, "type0.rid0.schid2.hnkey2.ecckey", 31) == 0);
		assert(strlen(nai) == 31 + 66 + 4 + 10 + 4 + 16 + 39);
		nswo_to_suci(nai, 2, 2);
		deconceal();
	}

	printf("== service 142 off: no 5G NSWO\n");
	assert(send("SELECT EF.UST", "00a40004026f38") == 0x9000);
	assert(send("UPDATE BINARY byte 18 = 00", "00d600110100") == 0x9000);
	assert(send("GET IDENTITY 5G NSWO", "8078000200") == 0x6985);
	assert(send("GET IDENTITY", "8078000100") == 0x9000);

	printf("== service 125 off: the ME calculates the SUCI\n");
	assert(send("UPDATE BINARY byte 16 = 2e", "00d6000f012e") == 0x9000);
	assert(send("GET IDENTITY", "8078000100") == 0x6985);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
