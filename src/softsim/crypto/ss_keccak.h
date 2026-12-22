/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The permutation Keccak-f[1600] (NIST FIPS 202 3.3, 24 rounds) on a
 * 200-byte state: byte i holds bits 8i..8i+7 of the state, lanes are
 * little endian (FIPS 202 B.1).
 */

#pragma once

#include <stdint.h>

#define SS_KECCAK_STATE 200

void ss_keccak_f1600(uint8_t state[SS_KECCAK_STATE]);
