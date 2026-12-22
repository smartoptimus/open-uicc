/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GET IDENTITY in the SUCI context (3GPP TS 31.102 7.5) as the home network
 * sees it: the SUCI of the profile (IMSI 001 01 0000000001, routing
 * indicator 0) is deconcealed here with the home network private keys of
 * the TS 33.501 C.4 test data, for profile A, profile B and the null
 * scheme, chosen by the priority list of 3F00/A00A. Also the conditions:
 * USIM not selected, services 124/125, identity contexts.
 */

#undef NDEBUG
#include <assert.h>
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
	assert(send("context 5G NSWO", "8078000200") == 0x6985);

	printf("== profile A (first in the list)\n");
	assert(send("GET IDENTITY", "8078000100") == 0x9000);
	deconceal();
	memcpy(first_eph, rsp + 10, 32);
	/* a fresh ephemeral key each time */
	assert(send("GET IDENTITY again", "8078000100") == 0x9000);
	assert(memcmp(first_eph, rsp + 10, 32) != 0);
	deconceal();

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

	printf("== profile A with a key index that does not exist: next entry\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("SELECT A00A", "00a4000402a00a") == 0x9000);
	assert(send("UPDATE BINARY: schemes 01/05, 02/02", "00d6000206010502020000") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("GET IDENTITY", "8078000100") == 0x9000);
	deconceal();

	printf("== service 125 off: the ME calculates the SUCI\n");
	assert(send("SELECT EF.UST", "00a40004026f38") == 0x9000);
	assert(send("UPDATE BINARY byte 16 = 2e", "00d6000f012e") == 0x9000);
	assert(send("GET IDENTITY", "8078000100") == 0x6985);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
