/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SUCI calculated by the USIM (3GPP TS 31.102 7.5, service n°125): GET
 * IDENTITY, then the home network side of TS 33.501 C.3 with the private
 * keys of the card description: shared key, X9.63 KDF, MAC tag, MSIN.
 */

#include <stdio.h>
#include <string.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_ec.h"
#include "crypto/ss_sha256.h"
#include "test.h"

/* SUCI (TS 24.501 9.11.3.4 from octet 4) in rsp after 'A1' L */
static void deconceal(void)
{
	uint8_t shared[32], k[64], mac[32], msin[16];
	const uint8_t *suci, *out;
	size_t out_len, pub_len, msin_len = 0, i;
	char digits[24], imsi[24];
	size_t d = 0;

	REQUIRE(rsp_len >= 10 && rsp[0] == 0xA1 && rsp[1] == rsp_len - 2);
	suci = rsp + 2;
	out = suci + 8;
	out_len = rsp_len - 10;
	note("SUCI SUPI format %u scheme %u key %u", (suci[0] >> 4) & 0x07, suci[6], suci[7]);
	/* TS 24.501 9.11.3.4: type of identity SUCI, SUPI format IMSI */
	CHECK((suci[0] & 0x07) == 1);
	CHECK(((suci[0] >> 4) & 0x07) == 0);
	if (suci[6] == 0) {
		memcpy(msin, out, out_len);
		msin_len = out_len;
	} else if (suci[6] == 1 || suci[6] == 2) {
		bool ok;

		if (suci[6] == 1) {
			if (!conf.have_suci_a)
				skip("no profile A key in the description");
			pub_len = 32;
			REQUIRE(out_len > pub_len + 8);
			ok = ss_x25519(shared, conf.suci_priv_a, out);
		} else {
			if (!conf.have_suci_b)
				skip("no profile B key in the description");
			pub_len = 33;
			REQUIRE(out_len > pub_len + 8);
			ok = ss_p256_ecdh(shared, conf.suci_priv_b, out, pub_len);
		}
		REQUIRE(ok);
		msin_len = out_len - pub_len - 8;
		REQUIRE(msin_len <= sizeof(msin));
		ss_x963_kdf_sha256(k, sizeof(k), shared, 32, out, pub_len);
		ss_hmac_sha256(mac, k + 32, 32, out + pub_len, msin_len);
		CHECK(memcmp(mac, out + pub_len + msin_len, 8) == 0);
		memcpy(msin, out + pub_len, msin_len);
		{
			struct ss_aes_ctx aes;

			ss_aes_setkey(&aes, k, 16);
			ss_aes_ctr(&aes, k + 16, msin, msin_len);
			ss_aes_clear(&aes);
		}
	} else {
		skip("a scheme this test does not know");
	}
	/* MCC, MNC (TS 24.008 10.5.1.13 order), then the MSIN digits */
	digits[d++] = (char)('0' + (suci[1] & 0x0F));
	digits[d++] = (char)('0' + (suci[1] >> 4));
	digits[d++] = (char)('0' + (suci[2] & 0x0F));
	digits[d++] = (char)('0' + (suci[3] & 0x0F));
	digits[d++] = (char)('0' + (suci[3] >> 4));
	if ((suci[2] >> 4) != 0x0F)
		digits[d++] = (char)('0' + (suci[2] >> 4));
	for (i = 0; i < msin_len && d < sizeof(digits) - 2; i++) {
		digits[d++] = (char)('0' + (msin[i] & 0x0F));
		if ((msin[i] >> 4) != 0x0F)
			digits[d++] = (char)('0' + (msin[i] >> 4));
	}
	digits[d] = 0;
	snprintf(imsi, sizeof(imsi), "%s", conf.imsi);
	note("SUPI %s", digits);
	if (imsi[0])
		CHECK(strcmp(digits, imsi) == 0);
}

void t_suci(void)
{
	uint8_t first[33];

	select_usim();
	verify_pin1();
	REQUIRE(tx("8078 0001 00") == 0x9000);
	memcpy(first, rsp + 10, rsp_len >= 43 ? 33 : rsp_len - 10);
	deconceal();
	/* a fresh ephemeral key each time (C.3.2) */
	REQUIRE(tx("8078 0001 00") == 0x9000);
	if (rsp[2 + 6] != 0)
		CHECK(memcmp(first, rsp + 10, 32) != 0);
	deconceal();
}

void t_suci_conditions(void)
{
	select_mf();
	CHECK(tx("8078 0001 00") != 0x9000);
	select_usim();
	verify_pin1();
	/* identity context '03' is reserved */
	CHECK_SW(tx("8078 0003 00"), 0x6A86);
}
