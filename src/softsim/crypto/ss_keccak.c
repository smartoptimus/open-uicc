/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Keccak-f[1600], see ss_keccak.h. The round constants (algorithm 5,
 * rc(t)) and the rho offsets (algorithm 2) are derived as FIPS 202 defines
 * them rather than tabulated.
 */

#include <string.h>
#include "ss_aes.h"
#include "ss_keccak.h"

#define ROUNDS 24

static uint64_t rotl(uint64_t v, unsigned int n)
{
	n &= 63;
	return n ? v << n | v >> (64 - n) : v;
}

/* rc(t) of FIPS 202 algorithm 5: an LFSR with x^8 + x^6 + x^5 + x^4 + 1 */
static unsigned int rc_bit(unsigned int t)
{
	unsigned int r = 1, i;

	for (i = 0; i < t % 255; i++) {
		r <<= 1;
		if (r & 0x100)
			r ^= 0x171;
	}
	return r & 1;
}

static uint64_t round_constant(unsigned int round)
{
	uint64_t rc = 0;
	unsigned int j;

	/* bit 2^j - 1 is rc(j + 7 * round) */
	for (j = 0; j < 7; j++)
		rc |= (uint64_t)rc_bit(j + 7 * round) << ((1u << j) - 1);
	return rc;
}

void ss_keccak_f1600(uint8_t state[SS_KECCAK_STATE])
{
	uint64_t a[25], b[25], c[5], d;
	unsigned int rho[25], round, i, x, y, t, tmp;

	/* rho offsets: (t + 1)(t + 2) / 2 along (x, y) -> (y, 2x + 3y) */
	rho[0] = 0;
	x = 1;
	y = 0;
	for (t = 0; t < 24; t++) {
		rho[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64;
		tmp = y;
		y = (2 * x + 3 * y) % 5;
		x = tmp;
	}

	for (i = 0; i < 25; i++) {
		a[i] = 0;
		for (x = 0; x < 8; x++)
			a[i] |= (uint64_t)state[8 * i + x] << (8 * x);
	}

	for (round = 0; round < ROUNDS; round++) {
		/* theta */
		for (x = 0; x < 5; x++)
			c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
		for (x = 0; x < 5; x++) {
			d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
			for (y = 0; y < 25; y += 5)
				a[x + y] ^= d;
		}
		/* rho and pi: B[y, 2x + 3y] = rot(A[x, y]) */
		for (x = 0; x < 5; x++)
			for (y = 0; y < 5; y++)
				b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[x + 5 * y], rho[x + 5 * y]);
		/* chi */
		for (y = 0; y < 25; y += 5)
			for (x = 0; x < 5; x++)
				a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
		/* iota */
		a[0] ^= round_constant(round);
	}

	for (i = 0; i < 25; i++)
		for (x = 0; x < 8; x++)
			state[8 * i + x] = (uint8_t)(a[i] >> (8 * x));
	ss_ct_memzero(a, sizeof(a));
	ss_ct_memzero(b, sizeof(b));
	ss_ct_memzero(c, sizeof(c));
}
