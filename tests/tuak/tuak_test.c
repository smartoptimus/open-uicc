/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Keccak-f[1600] through SHA3-256 (FIPS 202 examples) and Tuak against the
 * implementers' test data of 3GPP TS 35.232, test sets 1 and 2 (TOPc, f1,
 * f1*, f2, f3, f4, f5, f5*).
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "crypto/ss_keccak.h"
#include "milenage/ss_tuak.h"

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
	uint8_t want[64];
	size_t want_len = hex(want, want_hex), i;

	printf("%s: ", name);
	for (i = 0; i < len; i++)
		printf("%02x", got[i]);
	printf("%s\n", want_len == len && memcmp(got, want, len) == 0 ? "" : "  MISMATCH");
	assert(want_len == len && memcmp(got, want, len) == 0);
}

/* SHA3-256 of a short message (one block) */
static void sha3_256(uint8_t out[32], const uint8_t *msg, size_t len)
{
	uint8_t st[SS_KECCAK_STATE] = { 0 };
	size_t i;

	for (i = 0; i < len; i++)
		st[i] ^= msg[i];
	st[len] ^= 0x06;
	st[135] ^= 0x80;
	ss_keccak_f1600(st);
	memcpy(out, st, 32);
}

struct set {
	const char *name, *k, *rand, *sqn, *amf, *top, *topc, *mac_a, *mac_s, *res, *ck, *ik, *ak, *ak_s;
	struct ss_tuak_params p;
};

static const struct set sets[] = {
	{ "test set 1",
	  "abababababababababababababababab",
	  "42424242424242424242424242424242",
	  "111111111111",
	  "ffff",
	  "5555555555555555555555555555555555555555555555555555555555555555",
	  "bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff",
	  "f9a54e6aeaa8618d",
	  "e94b4dc6c7297df3",
	  "657acd64",
	  "d71a1e5c6caffe986a26f783e5c78be1",
	  "be849fa2564f869aecee6f62d4337e72",
	  "719f1e9b9054",
	  "e7af6b3d0e38",
	  /* f1 with an 8-byte MAC, f2-f5 with a 4-byte RES */
	  { 16, 8, 4, 16, 16, 1 } },
	{ "test set 2",
	  "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0",
	  "0123456789abcdef0123456789abcdef",
	  "0123456789ab",
	  "abcd",
	  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
	  "305425427e18c503c8a4b294ea72c95d0c36c6c6b29d0c65de5974d5977f8524",
	  "c0b8c2d4148ec7aa5f1d78a97e4d1d58",
	  "ef81af7290f7842c6ceafa537fa0745b",
	  "e9d749dc4eea0035",
	  "a4cb6f6529ab17f8337f27baa8234d47",
	  "2274155ccf4199d5e2abcbf621907f90",
	  "480a9345cc1e",
	  "f84eb338848c",
	  { 32, 16, 8, 16, 16, 1 } },
};

int main(void)
{
	uint8_t out[64], k[32], rand[16], sqn[6], amf[2], top[32], topc[32], a[32], b[32], c[32], d[6];
	unsigned int i;

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("== Keccak-f[1600] (SHA3-256)\n");
	sha3_256(out, NULL, 0);
	expect("empty", out, 32, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
	sha3_256(out, (const uint8_t *)"abc", 3);
	expect("abc", out, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

	for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
		const struct set *s = &sets[i];

		printf("== TS 35.232 %s\n", s->name);
		hex(k, s->k);
		hex(rand, s->rand);
		hex(sqn, s->sqn);
		hex(amf, s->amf);
		hex(top, s->top);
		assert(ss_tuak_topc(topc, top, k, &s->p) == 0);
		expect(" TOPc", topc, 32, s->topc);
		assert(ss_tuak_f1(topc, k, &s->p, rand, sqn, amf, a, b) == 0);
		expect(" f1 MAC-A", a, s->p.mac_len, s->mac_a);
		expect(" f1* MAC-S", b, s->p.mac_len, s->mac_s);
		assert(ss_tuak_f2345(topc, k, &s->p, rand, a, b, c, d, out) == 0);
		expect(" f2 RES", a, s->p.res_len, s->res);
		expect(" f3 CK", b, s->p.ck_len, s->ck);
		expect(" f4 IK", c, s->p.ik_len, s->ik);
		expect(" f5 AK", d, 6, s->ak);
		expect(" f5* AK", out, 6, s->ak_s);
	}
	printf("done\n");
	return 0;
}
