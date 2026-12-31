/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Elliptic curve domain parameters (ss_curves.c) by their NamedParameterSpec
 * identifier of the Java Card API.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ss_curve {
	uint16_t named; /* NamedParameterSpec, 0 for none */
	uint16_t bits;
	bool f2m;
	uint16_t k[3]; /* binary field: the middle terms */
	const uint8_t *p;
	size_t p_len;
	const uint8_t *a, *b, *g;
	size_t g_len;
	const uint8_t *n;
	size_t n_len;
	uint8_t h;
};

extern const struct ss_curve ss_curves[];
extern const unsigned int ss_curve_count;

/* The curve of a NamedParameterSpec identifier; NULL for none */
const struct ss_curve *ss_curve_named(uint16_t named);
