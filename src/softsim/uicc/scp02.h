/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Card side of Secure Channel Protocol '02' (GlobalPlatform Card
 * Specification v2.3.1 annex E) with the option "i" = '35': explicit
 * initiation, C-MAC on the modified APDU, ICV zero at the start and
 * encrypted afterwards, three keys, R-MAC (E.4.5). */

#define SCP02_I 0x35
#define SCP02_KEY_LEN 16
#define SCP02_BLOCK 8
#define SCP02_CHALLENGE 6

/* Security level (P1 of EXTERNAL AUTHENTICATE) */
#define SCP02_SL_CMAC 0x01
#define SCP02_SL_CDEC 0x02
#define SCP02_SL_RMAC 0x10

/*! Static keys of a key set (double length DES) */
struct ss_scp02_keys {
	uint8_t enc[SCP02_KEY_LEN];
	uint8_t mac[SCP02_KEY_LEN];
	uint8_t dek[SCP02_KEY_LEN];
};

enum ss_scp02_state {
	SS_SCP02_NONE = 0,
	SS_SCP02_INITIATED,
	SS_SCP02_AUTHENTICATED,
};

/*! Secure channel session */
struct ss_scp02_session {
	enum ss_scp02_state state;
	uint8_t security_level;
	uint8_t s_enc[SCP02_KEY_LEN];
	uint8_t c_mac[SCP02_KEY_LEN];
	uint8_t s_dek[SCP02_KEY_LEN];
	uint8_t host_challenge[SCP02_BLOCK];
	uint8_t card_challenge[SCP02_CHALLENGE];
	uint8_t seq[2];
	/* the last C-MAC verified */
	uint8_t icv[SCP02_BLOCK];
	/* R-MAC (E.4.5): the session key, the last R-MAC (the first ICV is
	 * the C-MAC of EXTERNAL AUTHENTICATE), an R-MAC session, an R-MAC in
	 * each response, the command of the response to come (its header,
	 * Lc and clear data; 0 for none) */
	uint8_t r_mac[SCP02_KEY_LEN];
	uint8_t r_icv[SCP02_BLOCK];
	bool rmac;
	bool rmac_each;
	uint8_t rcmd[5 + 255];
	uint16_t rcmd_len;
};

/*! Session keys from the static keys and the sequence counter (E.4.1);
 *  the session is then INITIATED. */
void ss_scp02_session_init(struct ss_scp02_session *s, const struct ss_scp02_keys *keys, const uint8_t seq[2],
			   const uint8_t host_challenge[SCP02_BLOCK], const uint8_t card_challenge[SCP02_CHALLENGE]);
/*! The card cryptogram (E.4.2.1) */
void ss_scp02_card_cryptogram(uint8_t out[SCP02_BLOCK], const struct ss_scp02_session *s);
/*! EXTERNAL AUTHENTICATE: host cryptogram (E.4.2.2) and C-MAC with a zero
 *  ICV. \returns 0 (the session is AUTHENTICATED at the security level),
 *  -1. */
int ss_scp02_external_authenticate(struct ss_scp02_session *s, uint8_t cla, uint8_t security_level, const uint8_t *data,
				   size_t len);
/*! A command of the session: data is the data field with the C-MAC at the
 *  end, ciphered when the security level asks for it (E.4.6); in place it
 *  becomes the clear data field. \returns 0, -1 for a wrong C-MAC or
 *  padding. */
int ss_scp02_unwrap(struct ss_scp02_session *s, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t *data,
		    size_t *len);
/*! Sensitive data, for example keys of PUT KEY: Triple DES ECB with the
 *  data encryption session key (E.4.7). \returns 0, -1 for a length that
 *  is no whole blocks. */
int ss_scp02_dek_decrypt(const struct ss_scp02_session *s, uint8_t *data, size_t len);
/*! Key check value of a DES key: the first 3 bytes of Triple DES ECB of 8
 *  bytes '00' (GP B.6) */
void ss_scp02_kcv(uint8_t out[3], const uint8_t *key, size_t key_len);
void ss_scp02_session_clear(struct ss_scp02_session *s);

/*! An R-MAC session (BEGIN R-MAC SESSION, E.5.3): R-MAC in each response
 *  or only in the one of END R-MAC SESSION; the chain goes on from the last
 *  R-MAC */
void ss_scp02_rmac_begin(struct ss_scp02_session *s, bool each);
void ss_scp02_rmac_end(struct ss_scp02_session *s);
/*! The command of an R-MAC session, with its clear data: the stripped
 *  command (no channel, no C-MAC, Lc '00' without data) */
void ss_scp02_rmac_command(struct ss_scp02_session *s, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
			   const uint8_t *data, size_t lc);
/*! The R-MAC of the command and its response (Li and the data when the
 *  status word is a success or a warning, else Li '00'; the status word),
 *  which becomes the next ICV. \returns 0, -1 without a command. */
int ss_scp02_rmac_response(struct ss_scp02_session *s, const uint8_t *rsp, size_t len, uint16_t sw,
			   uint8_t mac[SCP02_BLOCK]);
