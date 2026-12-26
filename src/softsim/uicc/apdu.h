/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Command and response APDUs inside the card (ISO/IEC 7816-4 5, ETSI TS
 * 102 221 10), and the coding of the class byte.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ss_context;
struct ss_lchan;

/* CLA, INS, P1, P2 */
#define APDU_HEADER_SIZE 4

/* Largest Nc and Nr of an extended length APDU for an application that
 * takes them (Java Card Runtime Environment Specification 9.4.4.1) */
#define SS_APDU_EXT_MAX 32767

struct ss_apdu_hdr {
	uint8_t cla;
	uint8_t ins;
	uint8_t p1;
	uint8_t p2;
	uint8_t p3;
} __attribute__((packed));

struct ss_apdu {
	/* channel of the command (from CLA), NULL if it is not open */
	struct ss_lchan *lchan;
	struct ss_context *ctx;

	struct ss_apdu_hdr hdr;
	/* length of the command data; before the command is known (T=0
	 * TPDU) the number of bytes after the header that may be data */
	uint16_t lc;
	/* expected response length, 0 when absent */
	uint16_t le;
	uint8_t cmd[256];
	uint8_t rsp[256];
	size_t rsp_len;
	uint16_t sw;
	/* bytes of the request that the command took, 0 when not known yet */
	uint16_t processed_bytes;
	/* length fields that do not fit the request: answered '6700' */
	bool malformed;
	/* extended length fields (ISO/IEC 7816-4 5.1); Ne of the extended
	 * Le (1 to 65536), 0 without one */
	bool extended;
	uint32_t ne;
	/* command data of more than 256 bytes (an extended Lc), ext_lc of
	 * them; lc is 0 then */
	uint8_t *ext_cmd;
	size_t ext_lc;
	/* response data of more than 256 bytes of an application that takes
	 * extended length APDUs: ext_rsp_len bytes, ext_rsp_off of them sent */
	uint8_t *ext_rsp;
	size_t ext_rsp_len, ext_rsp_off;
	/* the status word of the command whose response is in ext_rsp */
	uint16_t ext_sw;
};

/* CLA reduced to the first interindustry form without secure messaging
 * and channel number (ISO/IEC 7816-4 5.4.1, TS 102 221 tables 10.3, 10.4a):
 * '0X' and '8X'..'AX' keep b8..b5, '4X'..'7X' and 'CX'..'FX' keep b8 and b5
 * (proprietary class and chaining), so that '41' becomes '00' and 'E1'
 * becomes '80'. */
static inline uint8_t ss_apdu_cla_strip(uint8_t cla)
{
	return (cla & 0x40) ? (uint8_t)(cla & 0x90) : (uint8_t)(cla & 0xF0);
}

/* Secure messaging indication of CLA, 0 for none */
static inline uint8_t ss_apdu_cla_sm(uint8_t cla)
{
	return (cla & 0x40) ? (uint8_t)(cla & 0x20) : (uint8_t)(cla & 0x0C);
}

/* The channel bits of CLA in their own coding with class '00', for a
 * command (GET RESPONSE) that has to go to the same channel */
static inline uint8_t ss_apdu_cla_channel(uint8_t cla)
{
	return (cla & 0x40) ? (uint8_t)(0x40 | (cla & 0x0F)) : (uint8_t)(cla & 0x03);
}

struct ss_apdu *ss_apdu_new(struct ss_context *ctx);
/* Free the APDU with its buffers (NULL: nothing) */
void ss_apdu_free(struct ss_apdu *apdu);
/* Free the APDU, or keep it on its channel when its response can still be
 * fetched with GET RESPONSE; the caller must not use it afterwards */
void ss_apdu_toss(struct ss_apdu *apdu);
/* Parse one complete command APDU (all cases, short and extended length)
 * into hdr, lc, le, cmd and processed_bytes */
void ss_apdu_parse_exhaustive(struct ss_apdu *apdu, uint8_t *buffer, size_t len);
