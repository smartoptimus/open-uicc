/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The client side of TLS 1.2 (RFC 5246) with a pre-shared key (RFC 4279)
 * for SCP81 (GlobalPlatform Card Specification Amendment B 3.3.2): the
 * cipher suites TLS_PSK_WITH_AES_128_CBC_SHA256 and TLS_PSK_WITH_NULL_SHA256
 * (RFC 5487), a maximum fragment length of 1024 bytes asked for (RFC 6066
 * 4), no session resumption, no renegotiation.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "crypto/ss_sha256.h"

#define SS_TLS_PSK_AES_128_CBC_SHA256 0x00AE
#define SS_TLS_PSK_NULL_SHA256 0x00B0
/* the plaintext of a record (max_fragment_length 2^10) */
#define SS_TLS_FRAGMENT 1024
/* a record the card takes: header, explicit IV, fragment, MAC, padding of
 * up to 256 bytes (RFC 6066 4: a larger one is refused with
 * record_overflow, without decrypting it) */
#define SS_TLS_RECORD_MAX (5 + 16 + SS_TLS_FRAGMENT + 32 + 256)
#define SS_TLS_PSK_MAX 64
#define SS_TLS_IDENTITY_MAX 128

enum ss_tls_state {
	SS_TLS_HELLO,
	/* ClientKeyExchange, ChangeCipherSpec and Finished sent */
	SS_TLS_FINISHED,
	SS_TLS_OPEN,
	SS_TLS_CLOSED,
	SS_TLS_FAILED,
};

struct ss_tls {
	enum ss_tls_state state;
	uint16_t suite;
	uint8_t client_random[32], server_random[32], master[48];
	uint8_t client_mac[32], server_mac[32], client_key[16], server_key[16];
	uint64_t client_seq, server_seq;
	bool client_enc, server_enc;
	/* the handshake messages so far */
	struct ss_sha256_ctx transcript;
	uint8_t psk[SS_TLS_PSK_MAX];
	size_t psk_len;
	uint8_t identity[SS_TLS_IDENTITY_MAX];
	size_t identity_len;
	/* a record not complete yet, handshake messages not complete yet */
	uint8_t rx[SS_TLS_RECORD_MAX];
	size_t rx_len;
	uint8_t hs[512];
	size_t hs_len;
	/* the last alert received or sent */
	uint8_t alert;
};

/* Start: the ClientHello record in out; its length, 0 on failure */
size_t ss_tls_start(struct ss_tls *t, const uint8_t *psk, size_t psk_len, const uint8_t *identity, size_t identity_len,
		    uint8_t *out, size_t max);
/* Bytes from the server: records to send back in out (*out_len), the
 * application data in app (*app_len added, as much as app_max allows).
 * Returns 0, or -1 when the session failed (out may then hold an alert). */
int ss_tls_input(struct ss_tls *t, const uint8_t *in, size_t len, uint8_t *out, size_t out_max, size_t *out_len,
		 uint8_t *app, size_t app_max, size_t *app_len);
/* Application data as records in out; their length, 0 if it does not
 * fit or the session is not open */
size_t ss_tls_write(struct ss_tls *t, const uint8_t *data, size_t len, uint8_t *out, size_t max);
/* The close_notify alert */
size_t ss_tls_close(struct ss_tls *t, uint8_t *out, size_t max);
/* The PRF of TLS 1.2 with SHA-256 (RFC 5246 5): out_len bytes of
 * P_SHA256(secret, label + seed1 + seed2) */
void ss_tls12_prf(uint8_t *out, size_t out_len, const uint8_t *secret, size_t secret_len, const char *label,
		  const uint8_t *seed1, size_t seed1_len, const uint8_t *seed2, size_t seed2_len);
