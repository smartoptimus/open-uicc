/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAVE (Cellular Authentication and Voice Encryption) of 3GPP2 S.S0053-0
 * v2.0, section 2: the mixing function (2.1), the A-key checksum and its
 * verification (2.2), SSD generation (2.3), the authentication signature
 * (2.4) and the CMEA key with the voice privacy mask (2.5.1).
 *
 * ESN, A-key, SSD and the other numbers are bytes with the most significant
 * byte first.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SS_CAVE_VPM_LEN 65

/* What Auth_Signature keeps for Key_VPM_Generation when its caller sets
 * SAVE_REGISTERS (2.4) */
struct ss_cave_saved {
	bool valid;
	uint8_t lfsr[4];
	uint8_t offset_1, offset_2;
	uint8_t rand[4];
	uint8_t data[3];
};

/* The 18-bit checksum of an A-key (2.2.1); the A-key as a 64-bit number */
uint32_t ss_cave_a_key_checksum(const uint8_t a_key[8], const uint8_t esn[4]);

/* The A-key of 20 decimal digits (ASCII) and its 6 check digits (2.2.2):
 * true and the A-key if they agree */
bool ss_cave_a_key_verify(const char digits[26], const uint8_t esn[4], uint8_t a_key[8]);

/* SSD_A_NEW and SSD_B_NEW from RANDSSD (56 bits) (2.3.1) */
void ss_cave_ssd_generation(const uint8_t a_key[8], const uint8_t randssd[7], const uint8_t esn[4], uint8_t ssd_a[8],
			    uint8_t ssd_b[8]);

/* AUTH_SIGNATURE (18 bits) (2.4); with saved, the state for
 * ss_cave_key_vpm() */
uint32_t ss_cave_auth_signature(const uint8_t rand_challenge[4], const uint8_t esn[4], const uint8_t auth_data[3],
				const uint8_t ssd_auth[8], struct ss_cave_saved *saved);

/* The CMEA key and the VPM (520 bits) from the saved state and SSD_B
 * (2.5.1); -1 without a saved state */
int ss_cave_key_vpm(const struct ss_cave_saved *saved, const uint8_t ssd_b[8], const uint8_t esn[4], uint8_t cmeakey[8],
		    uint8_t vpm[SS_CAVE_VPM_LEN]);
