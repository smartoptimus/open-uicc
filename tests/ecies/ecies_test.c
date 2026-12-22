/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Primitives of the SUCI protection schemes against published data:
 * SHA-256 (FIPS 180-4 examples), HMAC-SHA-256 (RFC 4231 case 2), X25519
 * (RFC 7748 6.1), and the implementers' test data of 3GPP TS 33.501 C.4.3
 * (profile A) and C.4.4 (profile B), IMSI-based SUPI: ephemeral and home
 * network keys, shared secret, X9.63 KDF output, AES-128-CTR, HMAC tag.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_ec.h"
#include "crypto/ss_sha256.h"

static size_t hex(uint8_t *out, const char *in)
{
	size_t n = 0;
	unsigned int b;

	while (in[0] && in[1] && sscanf(in, "%2x", &b) == 1) {
		out[n++] = (uint8_t)b;
		in += 2;
	}
	return n;
}

static void expect(const char *name, const uint8_t *got, size_t len, const char *want_hex)
{
	uint8_t want[128];
	size_t want_len = hex(want, want_hex);
	size_t i;

	printf("%s: ", name);
	for (i = 0; i < len; i++)
		printf("%02x", got[i]);
	printf("%s\n", want_len == len && memcmp(got, want, len) == 0 ? "" : "  MISMATCH");
	assert(want_len == len && memcmp(got, want, len) == 0);
}

/* The common part of profiles A and B after the shared secret */
static void ecies_tail(const uint8_t *shared, const uint8_t *eph_pub, size_t eph_pub_len, const char *enc_key,
		       const char *icb, const char *mac_key, const char *plain, const char *cipher, const char *tag)
{
	uint8_t k[64], data[16], mac[SS_SHA256_LEN];
	struct ss_aes_ctx aes;
	size_t len;

	ss_x963_kdf_sha256(k, sizeof(k), shared, 32, eph_pub, eph_pub_len);
	expect(" enc key", k, 16, enc_key);
	expect(" ICB", k + 16, 16, icb);
	expect(" mac key", k + 32, 32, mac_key);
	len = hex(data, plain);
	ss_aes_setkey(&aes, k, 16);
	ss_aes_ctr(&aes, k + 16, data, len);
	ss_aes_clear(&aes);
	expect(" cipher text", data, len, cipher);
	ss_hmac_sha256(mac, k + 32, 32, data, len);
	expect(" MAC tag", mac, 8, tag);
}

int main(void)
{
	uint8_t out[80], a[80], b[80], key[32];
	size_t len;

	printf("== SHA-256\n");
	ss_sha256(out, (const uint8_t *)"abc", 3);
	expect("abc", out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	ss_sha256(out, (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
	expect("448 bits", out, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
	ss_sha256(out, (const uint8_t *)"", 0);
	expect("empty", out, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

	printf("== HMAC-SHA-256\n");
	ss_hmac_sha256(out, (const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28);
	expect("RFC 4231 case 2", out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

	printf("== X25519 (RFC 7748 6.1)\n");
	hex(a, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
	hex(b, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
	assert(ss_x25519(out, a, NULL));
	expect("Alice public", out, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
	assert(ss_x25519(out + 32, b, NULL));
	expect("Bob public", out + 32, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
	assert(ss_x25519(key, a, out + 32));
	expect("shared", key, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

	printf("== TS 33.501 C.4.3 profile A\n");
	hex(a, "c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256");
	hex(b, "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650");
	assert(ss_x25519(out, a, NULL));
	expect(" eph public", out, 32, "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d");
	hex(key, "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d");
	assert(ss_x25519(a + 32, key, NULL));
	expect(" home network public", a + 32, 32, "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650");
	assert(ss_x25519(key, a, b));
	expect(" shared", key, 32, "028ddf890ec83cdf163947ce45f6ec1a0e3070ea5fe57e2b1f05139f3e82422a");
	ecies_tail(key, out, 32, "2ba342cabd2b3b1e5e4e890da11b65f6", "e2622cb0cdd08204e721c8ea9b95a7c6",
		   "d9846966fb7cf5fcf11266c5957dea60b83fff2b7c940690a4bfe57b1eb52bd2", "00012080f6", "cb02352410",
		   "cddd9e730ef3fa87");

	printf("== TS 33.501 C.4.4 profile B\n");
	hex(a, "99798858a1dc6a2c68637149a4b1dbfd1fdff5addd62a2142f06699ed7602529");
	assert(ss_p256_public(out, a));
	expect(" eph public", out, 33, "039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d1");
	hex(key, "f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda");
	assert(ss_p256_public(b, key));
	expect(" home network public", b, 33, "0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1");
	/* compressed and uncompressed home network key give the same secret */
	assert(ss_p256_ecdh(key, a, b, 33));
	expect(" shared", key, 32, "6c7e6518980025b982fbb2ff746e3c2e85a196d252099a7ad23ea7b4c0959cae");
	len = hex(
		b,
		"0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4");
	assert(ss_p256_ecdh(key, a, b, len));
	expect(" shared (uncompressed key)", key, 32,
	       "6c7e6518980025b982fbb2ff746e3c2e85a196d252099a7ad23ea7b4c0959cae");
	ecies_tail(key, out, 33, "8a65c3aed80295c12bd55087e965702a", "ef285b4061c3baee858ab6ec68487dae",
		   "a5ebac0bc48d9cf7ae5ce39cd840ac6c761aec04078fab954d634f923e901c64", "00012080f6", "46a33fc271",
		   "6ac7dae96aa30a4d");

	printf("== invalid input\n");
	/* a point off the curve */
	b[64] ^= 1; /* last byte of y */
	printf("off the curve: %d\n", ss_p256_ecdh(key, a, b, len));
	assert(!ss_p256_ecdh(key, a, b, len));
	/* scalar 0 and n */
	memset(key, 0, 32);
	assert(!ss_p256_scalar_valid(key));
	hex(key, "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
	assert(!ss_p256_scalar_valid(key));
	key[31]--;
	assert(ss_p256_scalar_valid(key));
	printf("done\n");
	return 0;
}
