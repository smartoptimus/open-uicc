/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAVE of 3GPP2 S.S0053-0 v2.0 section 2 (see ss_cave.h). The state is a
 * 32-bit LFSR (stages A, B, C, D; A the most significant), sixteen mixing
 * registers R00..R15 and two table offsets; the table of exhibit 2-5 gives
 * table0 in its low and table1 in its high nibbles.
 */

#include <string.h>
#include "crypto/ss_aes.h"
#include "ss_cave.h"

/* Authentication Algorithm Version */
#define AAV 0xC7

/* S.S0053 exhibit 2-5 */
static const uint8_t cave_table[256] = {
	0xd9, 0x23, 0x5f, 0xe6, 0xca, 0x68, 0x97, 0xb0, 0x7b, 0xf2, 0x0c, 0x34, 0x11, 0xa5, 0x8d, 0x4e, 0x0a, 0x46,
	0x77, 0x8d, 0x10, 0x9f, 0x5e, 0x62, 0xf1, 0x34, 0xec, 0xa5, 0xc9, 0xb3, 0xd8, 0x2b, 0x59, 0x47, 0xe3, 0xd2,
	0xff, 0xae, 0x64, 0xca, 0x15, 0x8b, 0x7d, 0x38, 0x21, 0xbc, 0x96, 0x00, 0x49, 0x56, 0x23, 0x15, 0x97, 0xe4,
	0xcb, 0x6f, 0xf2, 0x70, 0x3c, 0x88, 0xba, 0xd1, 0x0d, 0xae, 0xe2, 0x38, 0xba, 0x44, 0x9f, 0x83, 0x5d, 0x1c,
	0xde, 0xab, 0xc7, 0x65, 0xf1, 0x76, 0x09, 0x20, 0x86, 0xbd, 0x0a, 0xf1, 0x3c, 0xa7, 0x29, 0x93, 0xcb, 0x45,
	0x5f, 0xe8, 0x10, 0x74, 0x62, 0xde, 0xb8, 0x77, 0x80, 0xd1, 0x12, 0x26, 0xac, 0x6d, 0xe9, 0xcf, 0xf3, 0x54,
	0x3a, 0x0b, 0x95, 0x4e, 0xb1, 0x30, 0xa4, 0x96, 0xf8, 0x57, 0x49, 0x8e, 0x05, 0x1f, 0x62, 0x7c, 0xc3, 0x2b,
	0xda, 0xed, 0xbb, 0x86, 0x0d, 0x7a, 0x97, 0x13, 0x6c, 0x4e, 0x51, 0x30, 0xe5, 0xf2, 0x2f, 0xd8, 0xc4, 0xa9,
	0x91, 0x76, 0xf0, 0x17, 0x43, 0x38, 0x29, 0x84, 0xa2, 0xdb, 0xef, 0x65, 0x5e, 0xca, 0x0d, 0xbc, 0xe7, 0xfa,
	0xd8, 0x81, 0x6f, 0x00, 0x14, 0x42, 0x25, 0x7c, 0x5d, 0xc9, 0x9e, 0xb6, 0x33, 0xab, 0x5a, 0x6f, 0x9b, 0xd9,
	0xfe, 0x71, 0x44, 0xc5, 0x37, 0xa2, 0x88, 0x2d, 0x00, 0xb6, 0x13, 0xec, 0x4e, 0x96, 0xa8, 0x5a, 0xb5, 0xd7,
	0xc3, 0x8d, 0x3f, 0xf2, 0xec, 0x04, 0x60, 0x71, 0x1b, 0x29, 0x04, 0x79, 0xe3, 0xc7, 0x1b, 0x66, 0x81, 0x4a,
	0x25, 0x9d, 0xdc, 0x5f, 0x3e, 0xb0, 0xf8, 0xa2, 0x91, 0x34, 0xf6, 0x5c, 0x67, 0x89, 0x73, 0x05, 0x22, 0xaa,
	0xcb, 0xee, 0xbf, 0x18, 0xd0, 0x4d, 0xf5, 0x36, 0xae, 0x01, 0x2f, 0x94, 0xc3, 0x49, 0x8b, 0xbd, 0x58, 0x12,
	0xe0, 0x77, 0x6c, 0xda,
};

struct cave {
	uint32_t lfsr;
	uint8_t r[16];
	unsigned int offset_1, offset_2;
};

static uint32_t get32(const uint8_t b[4])
{
	return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

static void put32(uint8_t b[4], uint32_t v)
{
	b[0] = (uint8_t)(v >> 24);
	b[1] = (uint8_t)(v >> 16);
	b[2] = (uint8_t)(v >> 8);
	b[3] = (uint8_t)v;
}

/* The LFSR moves one bit to the right; A7 = B6 XOR D2 XOR D1 XOR D0 */
static void lfsr_cycle(struct cave *c)
{
	uint32_t in = ((c->lfsr >> 22) ^ (c->lfsr >> 2) ^ (c->lfsr >> 1) ^ c->lfsr) & 1;

	c->lfsr = (c->lfsr >> 1) | in << 31;
}

/* The LFSR loaded with v, or with alt if v is zero */
static void lfsr_load(struct cave *c, uint32_t v, uint32_t alt)
{
	c->lfsr = v ? v : alt;
}

/* A nibble of the table at the moving offset (stage A with table0, B with
 * table1) that differs from the register's; after 32 equal ones D is
 * incremented (no carry into C) and the last one taken */
static uint8_t nibble(struct cave *c, unsigned int *offset, uint8_t reg, bool high)
{
	uint8_t mask = high ? 0xF0 : 0x0F, stage, n;
	unsigned int fails = 0;

	for (;;) {
		stage = (uint8_t)(c->lfsr >> (high ? 16 : 24));
		*offset = (*offset + (uint8_t)(stage ^ reg)) & 0xFF;
		n = cave_table[*offset] & mask;
		if (n != (reg & mask))
			return n;
		lfsr_cycle(c);
		if (++fails == 32) {
			c->lfsr = (c->lfsr & 0xFFFFFF00u) | (uint8_t)(c->lfsr + 1);
			return n;
		}
	}
}

/* rounds of 2.1 (exhibit 2-4) */
static void cave_rounds(struct cave *c, int rounds)
{
	uint8_t t[16], r0, lo, hi, carry;
	int round, i;

	for (round = rounds - 1; round >= 0; round--) {
		r0 = c->r[0];
		for (i = 0; i < 16; i++) {
			lo = nibble(c, &c->offset_1, c->r[i], false);
			hi = nibble(c, &c->offset_2, c->r[i], true);
			c->r[i] = (uint8_t)((i == 15 ? r0 : c->r[i + 1]) ^ (lo | hi));
			lfsr_cycle(c);
		}
		/* the 128 bits of R00..R15 rotate one bit to the right */
		carry = c->r[15] & 1;
		for (i = 15; i > 0; i--)
			c->r[i] = (uint8_t)(c->r[i] >> 1 | c->r[i - 1] << 7);
		c->r[0] = (uint8_t)(c->r[0] >> 1 | carry << 7);
		/* the permutation of this round from table0 */
		for (i = 0; i < 16; i++)
			t[cave_table[16 * round + i] & 0x0F] = c->r[i];
		memcpy(c->r, t, sizeof(t));
	}
	ss_ct_memzero(t, sizeof(t));
}

/* R00..R07 key, R08 AAV, R09..R11 data, R12..R15 ESN; offsets 128 */
static void load(struct cave *c, const uint8_t key[8], const uint8_t data[3], const uint8_t esn[4])
{
	memcpy(c->r, key, 8);
	c->r[8] = AAV;
	memcpy(c->r + 9, data, 3);
	memcpy(c->r + 12, esn, 4);
	c->offset_1 = c->offset_2 = 128;
}

/* the 18-bit result of 2.2.1 and 2.4 */
static uint32_t signature(const struct cave *c)
{
	return ((uint32_t)(c->r[0] ^ c->r[13]) << 16 | (uint32_t)(c->r[1] ^ c->r[14]) << 8 | (c->r[2] ^ c->r[15])) &
	       0x3FFFF;
}

static void wipe(struct cave *c)
{
	ss_ct_memzero(c, sizeof(*c));
}

uint32_t ss_cave_a_key_checksum(const uint8_t a_key[8], const uint8_t esn[4])
{
	struct cave c;
	uint32_t sum;

	lfsr_load(&c, get32(a_key), get32(esn));
	load(&c, a_key, a_key + 5, esn);
	cave_rounds(&c, 8);
	sum = signature(&c);
	wipe(&c);
	return sum;
}

bool ss_cave_a_key_verify(const char digits[26], const uint8_t esn[4], uint8_t a_key[8])
{
	uint8_t key[8] = { 0 };
	uint32_t check = 0;
	unsigned int carry;
	bool ok;
	int i, j;

	for (i = 0; i < 26; i++)
		if (digits[i] < '0' || digits[i] > '9')
			return false;
	/* the first 20 digits as a 64-bit number */
	for (i = 0; i < 20; i++) {
		carry = (unsigned int)(digits[i] - '0');
		for (j = 7; j >= 0; j--) {
			carry += key[j] * 10u;
			key[j] = (uint8_t)carry;
			carry >>= 8;
		}
	}
	for (i = 20; i < 26; i++)
		check = check * 10 + (uint32_t)(digits[i] - '0');
	ok = ss_cave_a_key_checksum(key, esn) == check;
	if (ok)
		memcpy(a_key, key, 8);
	ss_ct_memzero(key, sizeof(key));
	return ok;
}

void ss_cave_ssd_generation(const uint8_t a_key[8], const uint8_t randssd[7], const uint8_t esn[4], uint8_t ssd_a[8],
			    uint8_t ssd_b[8])
{
	struct cave c;

	lfsr_load(&c, get32(randssd + 3) ^ get32(a_key) ^ get32(a_key + 4), get32(randssd + 3));
	load(&c, a_key, randssd, esn);
	cave_rounds(&c, 8);
	memcpy(ssd_a, c.r, 8);
	memcpy(ssd_b, c.r + 8, 8);
	wipe(&c);
}

uint32_t ss_cave_auth_signature(const uint8_t rand_challenge[4], const uint8_t esn[4], const uint8_t auth_data[3],
				const uint8_t ssd_auth[8], struct ss_cave_saved *saved)
{
	struct cave c;
	uint32_t sig;

	lfsr_load(&c, get32(rand_challenge) ^ get32(ssd_auth) ^ get32(ssd_auth + 4), get32(rand_challenge));
	load(&c, ssd_auth, auth_data, esn);
	cave_rounds(&c, 8);
	sig = signature(&c);
	if (saved) {
		saved->valid = true;
		put32(saved->lfsr, c.lfsr);
		saved->offset_1 = (uint8_t)c.offset_1;
		saved->offset_2 = (uint8_t)c.offset_2;
		memcpy(saved->rand, rand_challenge, 4);
		memcpy(saved->data, auth_data, 3);
	}
	wipe(&c);
	return sig;
}

/* the roll-over RAND of 2.5.1.1: R00, R01, R14, R15 */
static void roll(struct cave *c, const struct ss_cave_saved *saved)
{
	lfsr_load(c, (uint32_t)c->r[0] << 24 | (uint32_t)c->r[1] << 16 | (uint32_t)c->r[14] << 8 | c->r[15],
		  get32(saved->rand));
}

int ss_cave_key_vpm(const struct ss_cave_saved *saved, const uint8_t ssd_b[8], const uint8_t esn[4], uint8_t cmeakey[8],
		    uint8_t vpm[SS_CAVE_VPM_LEN])
{
	struct cave c;
	size_t n = 0;
	int i, j;

	if (!saved || !saved->valid)
		return -1;
	/* iteration 1: 8 rounds from the state after the signature */
	lfsr_load(&c, get32(saved->lfsr) ^ get32(ssd_b) ^ get32(ssd_b + 4), get32(saved->rand));
	load(&c, ssd_b, saved->data, esn);
	c.offset_1 = saved->offset_1;
	c.offset_2 = saved->offset_2;
	cave_rounds(&c, 8);
	/* iterations 2 and 3: the CMEA key */
	for (i = 0; i < 2; i++) {
		roll(&c, saved);
		cave_rounds(&c, 4);
		for (j = 0; j < 4; j++)
			cmeakey[4 * i + j] = c.r[4 + j] ^ c.r[8 + j];
	}
	/* iterations 4..14: six octets each, five from the last */
	for (i = 0; i < 11; i++) {
		roll(&c, saved);
		cave_rounds(&c, 4);
		for (j = 0; j < (i < 10 ? 6 : 5); j++)
			vpm[n++] = c.r[2 + j] ^ c.r[8 + j];
	}
	wipe(&c);
	return 0;
}
