/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Card side of Secure Channel Protocol '03' (GlobalPlatform Card
 * Specification v2.3 Amendment D) in S8 mode. */

#define SCP03_BLOCK 16
#define SCP03_S8 8
#define SCP03_KEY_MAX 32

/* "i" parameter (Amendment D table 5-1): S8 mode, pseudo-random card
 * challenge, R-MAC and R-ENCRYPTION supported */
#define SCP03_I_PSEUDO_RANDOM 0x10
#define SCP03_I_RMAC 0x20
#define SCP03_I_RENC 0x40
#define SCP03_I_PARAM (SCP03_I_PSEUDO_RANDOM | SCP03_I_RMAC | SCP03_I_RENC)

/* Security level (P1 of EXTERNAL AUTHENTICATE) */
#define SCP03_SL_CMAC 0x01
#define SCP03_SL_CDEC 0x02
#define SCP03_SL_RMAC 0x10
#define SCP03_SL_RENC 0x20

/* Derivation constants (Amendment D table 4-1) */
#define SCP03_DC_CARD_CRYPTOGRAM 0x00
#define SCP03_DC_HOST_CRYPTOGRAM 0x01
#define SCP03_DC_CARD_CHALLENGE 0x02
#define SCP03_DC_S_ENC 0x04
#define SCP03_DC_S_MAC 0x06
#define SCP03_DC_S_RMAC 0x07

/*! Static key set */
struct ss_scp03_keys {
	uint8_t kvn;
	uint8_t key_len; /* 16, 24 or 32 */
	uint8_t enc[SCP03_KEY_MAX];
	uint8_t mac[SCP03_KEY_MAX];
	uint8_t dek[SCP03_KEY_MAX];
};

enum ss_scp03_state {
	SS_SCP03_NONE = 0,
	SS_SCP03_INITIATED, /* INITIALIZE UPDATE done, EXTERNAL AUTHENTICATE expected */
	SS_SCP03_AUTHENTICATED,
};

/*! Secure channel session */
struct ss_scp03_session {
	enum ss_scp03_state state;
	uint8_t security_level;
	uint8_t key_len;
	uint8_t s_enc[SCP03_KEY_MAX];
	uint8_t s_mac[SCP03_KEY_MAX];
	uint8_t s_rmac[SCP03_KEY_MAX];
	uint8_t host_challenge[SCP03_S8];
	uint8_t card_challenge[SCP03_S8];
	/* MAC chaining value */
	uint8_t mcv[SCP03_BLOCK];
	/* encryption counter */
	uint32_t enc_counter;
};

bool ss_scp03_key_len_valid(size_t key_len);
void ss_scp03_cmac(uint8_t out[SCP03_BLOCK], const uint8_t *key, size_t key_len, const uint8_t *data1, size_t len1,
		   const uint8_t *data2, size_t len2);
void ss_scp03_kdf(uint8_t *out, size_t out_len, const uint8_t *key, size_t key_len, uint8_t constant,
		  const uint8_t *context, size_t context_len);
void ss_scp03_card_challenge(uint8_t out[SCP03_S8], const struct ss_scp03_keys *keys, const uint8_t seq[3],
			     const uint8_t *aid, size_t aid_len);
void ss_scp03_session_init(struct ss_scp03_session *s, const struct ss_scp03_keys *keys,
			   const uint8_t host_challenge[SCP03_S8], const uint8_t card_challenge[SCP03_S8]);
void ss_scp03_cryptogram(uint8_t out[SCP03_S8], const struct ss_scp03_session *s, uint8_t constant);
int ss_scp03_external_authenticate(struct ss_scp03_session *s, uint8_t cla, uint8_t security_level, const uint8_t *data,
				   size_t len);
int ss_scp03_unwrap(struct ss_scp03_session *s, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t *data,
		    size_t *len);
size_t ss_scp03_wrap_response(struct ss_scp03_session *s, uint8_t *rsp, size_t rsp_len, size_t rsp_max, uint16_t sw);
int ss_scp03_dek_decrypt(const struct ss_scp03_keys *keys, uint8_t *data, size_t len);
int ss_scp03_dek_encrypt(const struct ss_scp03_keys *keys, uint8_t *data, size_t len);
void ss_scp03_kcv(uint8_t out[3], const uint8_t *key, size_t key_len);
void ss_scp03_session_clear(struct ss_scp03_session *s);
