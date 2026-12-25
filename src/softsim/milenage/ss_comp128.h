/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * COMP128-1, the A3/A8 example algorithm of the GSM Association, as
 * published in 1998 (see ss_comp128.c).
 */

#pragma once

#include <stdint.h>

/*! SRES (32 bits) and Kc (64 bits, the last 10 bits zero) of Ki and RAND */
void ss_comp128v1(const uint8_t ki[16], const uint8_t rand[16], uint8_t sres[4], uint8_t kc[8]);
