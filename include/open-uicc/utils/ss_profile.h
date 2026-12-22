/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Personalization string: the values that make a card out of the test
 * profile, as text. It is a sequence of records, each
 *
 *   tag (2 hex characters) | length (2 hex characters) | value
 *
 * where the length counts the characters of the value. Tags:
 *
 *   01 IMSI    18  content of EF.IMSI (9 bytes)
 *   02 ICCID   20  content of EF.ICCID (10 bytes)
 *   03 OPc     32
 *   04 K       32
 *   05 KIc     32  OTA ciphering key (TAR B00011)
 *   06 KID     32  OTA checksum key
 *   07 SMSP   104  record 1 of EF.SMSP (52 bytes)
 *   08 PIN1, 09 PIN2, 0A ADM, 0B PUK (of PIN1 and PIN2):
 *              8 to 16 characters of the 8 byte value (padded with 'F'),
 *              or 32 characters that spell those 16 hex characters
 *   0C SMSC    24  the service centre address inside EF.SMSP record 1
 *   FE CRC32    8  CRC-32 of all characters before this record; it must be
 *                  the last record and not the only one
 *   FF end         the rest is ignored
 *
 * Unknown tags are skipped. Hex is accepted in both cases; the CRC is
 * computed over the characters in lower case (CRC-32/ISO-HDLC, as zlib).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* Tags */
#define IMSI_TAG 0x01
#define ICCID_TAG 0x02
#define OPC_TAG 0x03
#define KI_TAG 0x04
#define KIC_TAG 0x05
#define KID_TAG 0x06
#define SMSP_TAG 0x07
#define PIN_1_TAG 0x08
#define PIN_2_TAG 0x09
#define PIN_ADM_TAG 0x0a
#define PUK_TAG 0x0b
#define SMSC_TAG 0x0c
#define CRC32_TAG 0xFE
#define END_TAG 0xFF

/* Sizes of the values in bytes */
#define SS_PROFILE_IMSI_LEN 9
#define SS_PROFILE_ICCID_LEN 10
#define SS_PROFILE_KEY_LEN 16
#define SS_PROFILE_SMSP_LEN 52
#define SS_PROFILE_SMSC_LEN 12
#define SS_PROFILE_PIN_LEN 8

/* Bits of struct ss_profile.present */
#define SS_PROFILE_HAS_IMSI (1u << 0)
#define SS_PROFILE_HAS_ICCID (1u << 1)
#define SS_PROFILE_HAS_OPC (1u << 2)
#define SS_PROFILE_HAS_K (1u << 3)
#define SS_PROFILE_HAS_KIC (1u << 4)
#define SS_PROFILE_HAS_KID (1u << 5)
#define SS_PROFILE_HAS_SMSP (1u << 6)
#define SS_PROFILE_HAS_PIN1 (1u << 7)
#define SS_PROFILE_HAS_PIN2 (1u << 8)
#define SS_PROFILE_HAS_ADM (1u << 9)
#define SS_PROFILE_HAS_PUK (1u << 10)
#define SS_PROFILE_HAS_SMSC (1u << 11)

/* Results of ss_profile_from_string() */
#define SS_PROFILE_OK 0
#define SS_PROFILE_MALFORMED 1
/* 10 + n: the value of tag n (01 to 07, 0C as 17) has the wrong length */
#define SS_PROFILE_BAD_LENGTH(tag) ((tag) == SMSC_TAG ? 17 : 9 + (tag))
#define SS_PROFILE_BAD_CRC_LENGTH 18
#define SS_PROFILE_BAD_CRC 19
#define SS_PROFILE_BAD_PIN 20

/* The values of a string, as bytes */
struct ss_profile {
	uint32_t present;
	uint8_t imsi[SS_PROFILE_IMSI_LEN];
	uint8_t iccid[SS_PROFILE_ICCID_LEN];
	uint8_t k[SS_PROFILE_KEY_LEN];
	uint8_t opc[SS_PROFILE_KEY_LEN];
	uint8_t kic[SS_PROFILE_KEY_LEN];
	uint8_t kid[SS_PROFILE_KEY_LEN];
	uint8_t smsp[SS_PROFILE_SMSP_LEN];
	uint8_t smsc[SS_PROFILE_SMSC_LEN];
	uint8_t pin1[SS_PROFILE_PIN_LEN];
	uint8_t pin2[SS_PROFILE_PIN_LEN];
	uint8_t adm[SS_PROFILE_PIN_LEN];
	uint8_t puk[SS_PROFILE_PIN_LEN];
};

/*! Decode len characters of a personalization string into profile.
 *  \returns SS_PROFILE_OK, or one of the error values above; on an error
 *           the profile is wiped, so no part of a key stays behind. */
uint8_t ss_profile_from_string(uint16_t len, const char *input_string, struct ss_profile *profile);

/*! Clear a profile (keys) in a way the compiler does not drop. */
void ss_profile_wipe(struct ss_profile *profile);

/*! CRC-32/ISO-HDLC of len characters in lower case: the value a CRC record
 *  in front of which they stand must carry. */
uint32_t ss_profile_crc32(const char *data, size_t len);
