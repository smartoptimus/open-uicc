/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * TLS 1.2 with a pre-shared key, client side (RFC 5246, RFC 4279, RFC 5487,
 * RFC 6066 4), for SCP81. The handshake: ClientHello with the two cipher
 * suites, the renegotiation_info extension (RFC 5746 3.4, empty) and
 * max_fragment_length 2^10; ServerHello, an optional ServerKeyExchange with
 * the identity hint (ignored), ServerHelloDone; ClientKeyExchange with the
 * identity, ChangeCipherSpec, Finished; the server's ChangeCipherSpec and
 * Finished. Records: AES-128 in CBC mode with an explicit IV and
 * HMAC-SHA256 (MAC then encrypt, 6.2.3.2), or no encryption with
 * HMAC-SHA256.
 *
 * Resumption (RFC 5246 7.3, 7.4.1.2, F.1.4): the ClientHello carries the
 * session ID of the session kept for the identity and PSK; a ServerHello
 * with the same session ID (and the same cipher suite, else
 * illegal_parameter) resumes it: the keys from its master secret and the
 * new randoms, the server's ChangeCipherSpec and Finished, then the
 * client's. Another session ID is a full handshake, which replaces the
 * session kept once it completes. A fatal alert drops it.
 */

#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include "crypto/ss_aes.h"
#include "tls.h"
#include "utils.h"

#define CT_CHANGE_CIPHER_SPEC 20
#define CT_ALERT 21
#define CT_HANDSHAKE 22
#define CT_APPLICATION_DATA 23

#define HS_HELLO_REQUEST 0
#define HS_CLIENT_HELLO 1
#define HS_SERVER_HELLO 2
#define HS_SERVER_KEY_EXCHANGE 12
#define HS_SERVER_HELLO_DONE 14
#define HS_CLIENT_KEY_EXCHANGE 16
#define HS_FINISHED 20

#define ALERT_WARNING 1
#define ALERT_FATAL 2
#define ALERT_CLOSE_NOTIFY 0
#define ALERT_UNEXPECTED_MESSAGE 10
#define ALERT_BAD_RECORD_MAC 20
#define ALERT_RECORD_OVERFLOW 22
#define ALERT_HANDSHAKE_FAILURE 40
#define ALERT_ILLEGAL_PARAMETER 47
#define ALERT_DECODE_ERROR 50
#define ALERT_DECRYPT_ERROR 51
#define ALERT_UNSUPPORTED_EXTENSION 110
/* the extensions of the ClientHello */
#define EXT_MAX_FRAGMENT_LENGTH 0x0001
#define EXT_RENEGOTIATION_INFO 0xFF01
/* max_fragment_length 2^10 (RFC 6066 4) */
#define MFL_2_10 2

#define VERIFY_LEN 12
#define MAC_LEN 32

static void put16(uint8_t *p, size_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static void put24(uint8_t *p, size_t v)
{
	p[0] = (uint8_t)(v >> 16);
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)v;
}

/* -------- the sessions kept for resumption */

void ss_tls_cache_clear(struct ss_tls_cache *c)
{
	if (c)
		ss_memzero(c, sizeof(*c));
}

static int cache_find(const struct ss_tls *t)
{
	unsigned int i;

	for (i = 0; t->cache && i < SS_TLS_CACHE_N; i++)
		if (t->cache->e[i].used && !memcmp(t->cache->e[i].key, t->cache_key, sizeof(t->cache_key)))
			return (int)i;
	return -1;
}

static void cache_drop(struct ss_tls *t)
{
	int i = cache_find(t);

	if (i >= 0)
		ss_memzero(&t->cache->e[i], sizeof(t->cache->e[i]));
}

/* a full handshake completed: its session kept when the server gave a
 * session ID, in place of the session of the same identity and PSK or of
 * the oldest one */
static void cache_store(struct ss_tls *t)
{
	unsigned int i, slot;
	int found = cache_find(t);

	if (!t->cache)
		return;
	/* no session ID: nothing to resume, not the session offered either */
	if (!t->sid_len) {
		cache_drop(t);
		return;
	}
	if (found >= 0) {
		slot = (unsigned int)found;
	} else {
		slot = 0;
		for (i = 0; i < SS_TLS_CACHE_N; i++) {
			if (!t->cache->e[i].used) {
				slot = i;
				break;
			}
			if (t->cache->e[i].stamp < t->cache->e[slot].stamp)
				slot = i;
		}
	}
	t->cache->e[slot].used = true;
	memcpy(t->cache->e[slot].key, t->cache_key, sizeof(t->cache_key));
	memcpy(t->cache->e[slot].sid, t->sid, t->sid_len);
	t->cache->e[slot].sid_len = (uint8_t)t->sid_len;
	t->cache->e[slot].suite = t->suite;
	memcpy(t->cache->e[slot].master, t->master, sizeof(t->master));
	t->cache->e[slot].stamp = ++t->cache->clock;
}

void ss_tls12_prf(uint8_t *out, size_t out_len, const uint8_t *secret, size_t secret_len, const char *label,
		  const uint8_t *seed1, size_t seed1_len, const uint8_t *seed2, size_t seed2_len)
{
	uint8_t seed[32 + 64], a[SS_SHA256_LEN], buf[SS_SHA256_LEN + sizeof(seed)], block[SS_SHA256_LEN];
	size_t label_len = strlen(label), seed_len = label_len + seed1_len + seed2_len, n;

	if (seed_len > sizeof(seed))
		return;
	memcpy(seed, label, label_len);
	if (seed1_len)
		memcpy(seed + label_len, seed1, seed1_len);
	if (seed2_len)
		memcpy(seed + label_len + seed1_len, seed2, seed2_len);
	/* A(1) = HMAC(secret, seed), then HMAC(secret, A(i) + seed) */
	ss_hmac_sha256(a, secret, secret_len, seed, seed_len);
	while (out_len) {
		memcpy(buf, a, sizeof(a));
		memcpy(buf + sizeof(a), seed, seed_len);
		ss_hmac_sha256(block, secret, secret_len, buf, sizeof(a) + seed_len);
		n = out_len < sizeof(block) ? out_len : sizeof(block);
		memcpy(out, block, n);
		out += n;
		out_len -= n;
		ss_hmac_sha256(a, secret, secret_len, a, sizeof(a));
	}
	ss_memzero(buf, sizeof(buf));
	ss_memzero(block, sizeof(block));
	ss_memzero(a, sizeof(a));
}

/* A record of type in out: plaintext, or protected once the client sent
 * its ChangeCipherSpec; its length, 0 if it does not fit */
static size_t record(struct ss_tls *t, uint8_t type, const uint8_t *data, size_t len, uint8_t *out, size_t max)
{
	uint8_t mac[MAC_LEN];
	struct ss_aes_ctx aes;
	size_t n = 5, frag, pad;
	bool aes_cbc = t->suite == SS_TLS_PSK_AES_128_CBC_SHA256;

	if (len > SS_TLS_FRAGMENT)
		return 0;
	if (!t->client_enc) {
		if (5 + len > max)
			return 0;
		frag = len;
		memcpy(out + 5, data, len);
	} else {
		/* MAC over the sequence number, header and plaintext */
		pad = aes_cbc ? (16 - (len + MAC_LEN + 1) % 16) % 16 : 0;
		frag = (aes_cbc ? 16 : 0) + len + MAC_LEN + (aes_cbc ? pad + 1 : 0);
		if (5 + frag > max || 13 + len > SS_TLS_RECORD_MAX)
			return 0;
		{
			uint8_t in[13 + SS_TLS_FRAGMENT];
			size_t i;

			for (i = 0; i < 8; i++)
				in[i] = (uint8_t)(t->client_seq >> (56 - 8 * i));
			in[8] = type;
			in[9] = 0x03;
			in[10] = 0x03;
			put16(in + 11, len);
			memcpy(in + 13, data, len);
			ss_hmac_sha256(mac, t->client_mac, sizeof(t->client_mac), in, 13 + len);
			ss_memzero(in, sizeof(in));
		}
		if (aes_cbc) {
			/* the explicit IV, then plaintext, MAC and padding,
			 * enciphered */
			if (ss_utils_random(out + n, 16) < 0)
				return 0;
			memcpy(out + n + 16, data, len);
			memcpy(out + n + 16 + len, mac, MAC_LEN);
			memset(out + n + 16 + len + MAC_LEN, (int)pad, pad + 1);
			ss_aes_setkey(&aes, t->client_key, sizeof(t->client_key));
			ss_aes_cbc_encrypt(&aes, out + n, out + n + 16, frag - 16);
			ss_aes_clear(&aes);
		} else {
			memcpy(out + n, data, len);
			memcpy(out + n + len, mac, MAC_LEN);
		}
		ss_memzero(mac, sizeof(mac));
		t->client_seq++;
	}
	out[0] = type;
	out[1] = 0x03;
	out[2] = 0x03;
	put16(out + 3, frag);
	return 5 + frag;
}

static size_t alert(struct ss_tls *t, uint8_t level, uint8_t desc, uint8_t *out, size_t max)
{
	uint8_t a[2] = { level, desc };

	t->alert = desc;
	return record(t, CT_ALERT, a, sizeof(a), out, max);
}

/* a handshake message: into the transcript, as a record into out */
static size_t handshake(struct ss_tls *t, uint8_t type, const uint8_t *body, size_t len, uint8_t *out, size_t max)
{
	uint8_t msg[4 + 300];

	if (len > sizeof(msg) - 4)
		return 0;
	msg[0] = type;
	put24(msg + 1, len);
	memcpy(msg + 4, body, len);
	ss_sha256_update(&t->transcript, msg, 4 + len);
	return record(t, CT_HANDSHAKE, msg, 4 + len, out, max);
}

size_t ss_tls_start(struct ss_tls *t, const uint8_t *psk, size_t psk_len, const uint8_t *identity, size_t identity_len,
		    struct ss_tls_cache *cache, uint8_t *out, size_t max)
{
	static const uint8_t suites_ext[] = {
		/* the cipher suites; compression: null */
		0x00,
		0x04,
		0x00,
		0xAE,
		0x00,
		0xB0,
		0x01,
		0x00,
		/* extensions: renegotiation_info (empty, RFC 5746),
		 * max_fragment_length 2^10 (RFC 6066 4) */
		0x00,
		0x0A,
		0xFF,
		0x01,
		0x00,
		0x01,
		0x00,
		0x00,
		0x01,
		0x00,
		0x01,
		0x02,
	};
	uint8_t body[2 + 32 + 1 + 32 + sizeof(suites_ext)], len2[2];
	struct ss_sha256_ctx h;
	size_t n;
	int i;

	memset(t, 0, sizeof(*t));
	if (!psk_len || psk_len > sizeof(t->psk) || identity_len > sizeof(t->identity))
		return 0;
	memcpy(t->psk, psk, psk_len);
	t->psk_len = psk_len;
	memcpy(t->identity, identity, identity_len);
	t->identity_len = identity_len;
	if (ss_utils_random(t->client_random, sizeof(t->client_random)) < 0)
		return 0;
	/* the session kept for this identity and PSK */
	t->cache = cache;
	put16(len2, identity_len);
	ss_sha256_init(&h);
	ss_sha256_update(&h, len2, sizeof(len2));
	ss_sha256_update(&h, identity, identity_len);
	ss_sha256_update(&h, psk, psk_len);
	ss_sha256_final(&h, t->cache_key);
	i = cache_find(t);
	if (i >= 0) {
		t->offered_len = cache->e[i].sid_len;
		memcpy(t->offered, cache->e[i].sid, t->offered_len);
	}
	ss_sha256_init(&t->transcript);
	body[0] = 0x03;
	body[1] = 0x03;
	memcpy(body + 2, t->client_random, 32);
	n = 34;
	body[n++] = (uint8_t)t->offered_len;
	memcpy(body + n, t->offered, t->offered_len);
	n += t->offered_len;
	memcpy(body + n, suites_ext, sizeof(suites_ext));
	n += sizeof(suites_ext);
	t->state = SS_TLS_HELLO;
	return handshake(t, HS_CLIENT_HELLO, body, n, out, max);
}

/* the hash of the transcript so far */
static void transcript_hash(const struct ss_tls *t, uint8_t out[SS_SHA256_LEN])
{
	struct ss_sha256_ctx c = t->transcript;

	ss_sha256_final(&c, out);
}

/* ServerHello: version, random, session_id, cipher suite, compression,
 * extensions. Of the extensions only those of the ClientHello, each once
 * (RFC 5246 7.4.1.4: else unsupported_extension); renegotiation_info empty
 * (RFC 5746 3.4: else handshake_failure); max_fragment_length 2^10 (RFC
 * 6066 4: another value illegal_parameter). Without max_fragment_length
 * the server keeps records of up to 2^14 bytes, which the card cannot
 * take: handshake_failure (the server shall accept it, GP Amendment B
 * 3.3.2). A resumed session (7.3) keeps the max_fragment_length of its
 * full handshake: the server sends none of the extensions of RFC 6066 then
 * (1.1, 4), and the 2^10 of the session if it does. */
static int server_hello(struct ss_tls *t, const uint8_t *b, size_t len)
{
	size_t pos = 34, sid, end, elen;
	uint16_t type;
	bool mfl = false, reneg = false;

	if (len < 38 || b[0] != 0x03 || b[1] != 0x03)
		return ALERT_HANDSHAKE_FAILURE;
	memcpy(t->server_random, b + 2, 32);
	sid = b[pos++];
	if (sid > 32 || pos + sid + 3 > len)
		return ALERT_DECODE_ERROR;
	memcpy(t->sid, b + pos, sid);
	t->sid_len = sid;
	pos += sid;
	t->suite = (uint16_t)(b[pos] << 8 | b[pos + 1]);
	if ((t->suite != SS_TLS_PSK_AES_128_CBC_SHA256 && t->suite != SS_TLS_PSK_NULL_SHA256) || b[pos + 2] != 0x00)
		return ALERT_ILLEGAL_PARAMETER;
	pos += 3;
	/* the session offered, resumed with its cipher suite (7.4.1.3) */
	if (t->offered_len && sid == t->offered_len && !memcmp(t->sid, t->offered, sid)) {
		int i = cache_find(t);

		if (i < 0 || t->cache->e[i].suite != t->suite)
			return ALERT_ILLEGAL_PARAMETER;
		memcpy(t->master, t->cache->e[i].master, sizeof(t->master));
		t->resumed = true;
	}
	if (pos == len)
		return t->resumed ? 0 : ALERT_HANDSHAKE_FAILURE;
	if (pos + 2 > len || pos + 2 + (size_t)(b[pos] << 8 | b[pos + 1]) != len)
		return ALERT_DECODE_ERROR;
	end = len;
	pos += 2;
	while (pos < end) {
		if (pos + 4 > end)
			return ALERT_DECODE_ERROR;
		type = (uint16_t)(b[pos] << 8 | b[pos + 1]);
		elen = (size_t)b[pos + 2] << 8 | b[pos + 3];
		pos += 4;
		if (pos + elen > end)
			return ALERT_DECODE_ERROR;
		switch (type) {
		case EXT_MAX_FRAGMENT_LENGTH:
			if (mfl)
				return ALERT_ILLEGAL_PARAMETER;
			if (elen != 1 || b[pos] != MFL_2_10)
				return ALERT_ILLEGAL_PARAMETER;
			mfl = true;
			break;
		case EXT_RENEGOTIATION_INFO:
			if (reneg)
				return ALERT_ILLEGAL_PARAMETER;
			if (elen != 1 || b[pos] != 0x00)
				return ALERT_HANDSHAKE_FAILURE;
			reneg = true;
			break;
		default:
			return ALERT_UNSUPPORTED_EXTENSION;
		}
		pos += elen;
	}
	return mfl || t->resumed ? 0 : ALERT_HANDSHAKE_FAILURE;
}

/* MAC keys, then the keys of the cipher, from the master secret (6.3) */
static void key_block(struct ss_tls *t)
{
	uint8_t kb[2 * 32 + 2 * 16];

	ss_tls12_prf(kb, sizeof(kb), t->master, sizeof(t->master), "key expansion", t->server_random, 32,
		     t->client_random, 32);
	memcpy(t->client_mac, kb, 32);
	memcpy(t->server_mac, kb + 32, 32);
	memcpy(t->client_key, kb + 64, 16);
	memcpy(t->server_key, kb + 80, 16);
	ss_memzero(kb, sizeof(kb));
}

/* the client's ChangeCipherSpec and Finished */
static int client_ccs_finished(struct ss_tls *t, uint8_t *out, size_t max, size_t *out_len)
{
	uint8_t hash[SS_SHA256_LEN], fin[VERIFY_LEN];
	static const uint8_t ccs = 0x01;
	size_t n;

	n = record(t, CT_CHANGE_CIPHER_SPEC, &ccs, 1, out + *out_len, max - *out_len);
	if (!n)
		return ALERT_HANDSHAKE_FAILURE;
	*out_len += n;
	t->client_enc = true;
	t->client_seq = 0;
	transcript_hash(t, hash);
	ss_tls12_prf(fin, sizeof(fin), t->master, sizeof(t->master), "client finished", hash, sizeof(hash), NULL, 0);
	n = handshake(t, HS_FINISHED, fin, sizeof(fin), out + *out_len, max - *out_len);
	if (!n)
		return ALERT_HANDSHAKE_FAILURE;
	*out_len += n;
	return 0;
}

/* ServerHelloDone: ClientKeyExchange, ChangeCipherSpec, Finished */
static int client_finish(struct ss_tls *t, uint8_t *out, size_t max, size_t *out_len)
{
	uint8_t cke[2 + SS_TLS_IDENTITY_MAX], pre[4 + 2 * SS_TLS_PSK_MAX];
	size_t n, l = t->psk_len;
	int rc;

	if (!t->suite)
		return ALERT_UNEXPECTED_MESSAGE;
	put16(cke, t->identity_len);
	memcpy(cke + 2, t->identity, t->identity_len);
	n = handshake(t, HS_CLIENT_KEY_EXCHANGE, cke, 2 + t->identity_len, out + *out_len, max - *out_len);
	if (!n)
		return ALERT_HANDSHAKE_FAILURE;
	*out_len += n;
	/* the premaster secret of a plain PSK (RFC 4279 2): N zeros, the PSK */
	put16(pre, l);
	memset(pre + 2, 0, l);
	put16(pre + 2 + l, l);
	memcpy(pre + 4 + l, t->psk, l);
	ss_tls12_prf(t->master, sizeof(t->master), pre, 4 + 2 * l, "master secret", t->client_random, 32,
		     t->server_random, 32);
	ss_memzero(pre, sizeof(pre));
	key_block(t);
	rc = client_ccs_finished(t, out, max, out_len);
	if (!rc)
		t->state = SS_TLS_FINISHED;
	return rc;
}

static int server_finished(struct ss_tls *t, const uint8_t *b, size_t len)
{
	uint8_t hash[SS_SHA256_LEN], fin[VERIFY_LEN];

	if ((t->state != SS_TLS_FINISHED && t->state != SS_TLS_RESUMING) || !t->server_enc)
		return ALERT_UNEXPECTED_MESSAGE;
	if (len != VERIFY_LEN)
		return ALERT_DECODE_ERROR;
	transcript_hash(t, hash);
	ss_tls12_prf(fin, sizeof(fin), t->master, sizeof(t->master), "server finished", hash, sizeof(hash), NULL, 0);
	if (ss_ct_memcmp(fin, b, VERIFY_LEN))
		return ALERT_DECRYPT_ERROR;
	/* a full handshake: the session kept for resumption; a resumed one:
	 * the client's flight follows */
	if (t->state == SS_TLS_FINISHED) {
		t->state = SS_TLS_OPEN;
		cache_store(t);
	}
	return 0;
}

/* Handshake messages of a record: each one whole, in order */
static int handshake_in(struct ss_tls *t, const uint8_t *data, size_t len, uint8_t *out, size_t max, size_t *out_len)
{
	size_t mlen;
	uint8_t type;
	int rc = 0;

	if (t->hs_len + len > sizeof(t->hs))
		return ALERT_RECORD_OVERFLOW;
	memcpy(t->hs + t->hs_len, data, len);
	t->hs_len += len;
	while (!rc && t->hs_len >= 4) {
		type = t->hs[0];
		mlen = (size_t)t->hs[1] << 16 | (size_t)t->hs[2] << 8 | t->hs[3];
		if (4 + mlen > sizeof(t->hs))
			return ALERT_RECORD_OVERFLOW;
		if (t->hs_len < 4 + mlen)
			break;
		switch (type) {
		case HS_HELLO_REQUEST:
			/* no renegotiation: ignored (7.4.1.1) */
			break;
		case HS_SERVER_HELLO:
			rc = t->state != SS_TLS_HELLO || t->suite ? ALERT_UNEXPECTED_MESSAGE :
								    server_hello(t, t->hs + 4, mlen);
			if (!rc && t->resumed) {
				key_block(t);
				t->state = SS_TLS_RESUMING;
			}
			break;
		case HS_SERVER_KEY_EXCHANGE:
			/* the identity hint (RFC 4279 2): not used */
			rc = t->state != SS_TLS_HELLO ? ALERT_UNEXPECTED_MESSAGE : 0;
			break;
		case HS_SERVER_HELLO_DONE:
			rc = t->state != SS_TLS_HELLO ? ALERT_UNEXPECTED_MESSAGE : 0;
			break;
		case HS_FINISHED:
			rc = server_finished(t, t->hs + 4, mlen);
			break;
		default:
			rc = ALERT_UNEXPECTED_MESSAGE;
			break;
		}
		/* the transcript up to and with this message; the client's
		 * flight after ServerHelloDone, or after the server's Finished
		 * of a resumed session */
		if (!rc && type != HS_HELLO_REQUEST)
			ss_sha256_update(&t->transcript, t->hs, 4 + mlen);
		if (!rc && type == HS_SERVER_HELLO_DONE)
			rc = client_finish(t, out, max, out_len);
		if (!rc && type == HS_FINISHED && t->state == SS_TLS_RESUMING) {
			rc = client_ccs_finished(t, out, max, out_len);
			if (!rc)
				t->state = SS_TLS_OPEN;
		}
		memmove(t->hs, t->hs + 4 + mlen, t->hs_len - 4 - mlen);
		t->hs_len -= 4 + mlen;
	}
	return rc;
}

/* Unprotect a record's fragment in place: the plaintext length or -1 */
static int unprotect(struct ss_tls *t, uint8_t type, uint8_t *frag, size_t len, const uint8_t **plain)
{
	uint8_t in[13 + SS_TLS_FRAGMENT], mac[MAC_LEN];
	struct ss_aes_ctx aes;
	size_t plen, pad, i;
	unsigned int bad = 0;

	if (t->suite == SS_TLS_PSK_AES_128_CBC_SHA256) {
		if (len < 16 + 16 + MAC_LEN || (len - 16) % 16)
			return -1;
		ss_aes_setkey(&aes, t->server_key, sizeof(t->server_key));
		ss_aes_cbc_decrypt(&aes, frag, frag + 16, len - 16);
		ss_aes_clear(&aes);
		pad = frag[len - 1];
		if (pad + 1 + MAC_LEN > len - 16)
			return -1;
		for (i = 0; i <= pad; i++)
			bad |= frag[len - 1 - i] ^ pad;
		plen = len - 16 - MAC_LEN - pad - 1;
		*plain = frag + 16;
	} else {
		if (len < MAC_LEN)
			return -1;
		plen = len - MAC_LEN;
		*plain = frag;
	}
	/* more than the negotiated length: record_overflow (RFC 6066 4,
	 * RFC 5246 6.2.1) */
	if (plen > SS_TLS_FRAGMENT)
		return -2;
	for (i = 0; i < 8; i++)
		in[i] = (uint8_t)(t->server_seq >> (56 - 8 * i));
	in[8] = type;
	in[9] = 0x03;
	in[10] = 0x03;
	put16(in + 11, plen);
	memcpy(in + 13, *plain, plen);
	ss_hmac_sha256(mac, t->server_mac, sizeof(t->server_mac), in, 13 + plen);
	bad |= (unsigned int)ss_ct_memcmp(mac, *plain + plen, MAC_LEN);
	ss_memzero(in, sizeof(in));
	t->server_seq++;
	return bad ? -1 : (int)plen;
}

int ss_tls_input(struct ss_tls *t, const uint8_t *in, size_t len, uint8_t *out, size_t out_max, size_t *out_len,
		 uint8_t *app, size_t app_max, size_t *app_len)
{
	size_t rlen, take;
	const uint8_t *plain;
	uint8_t type;
	int rc = 0, plen;

	*out_len = 0;
	if (t->state == SS_TLS_FAILED || t->state == SS_TLS_CLOSED)
		return -1;
	while (len || t->rx_len >= 5) {
		/* the record header, then the rest of the record */
		take = t->rx_len < 5 ? 5 - t->rx_len : 0;
		if (!take) {
			rlen = (size_t)t->rx[3] << 8 | t->rx[4];
			if (5 + rlen > sizeof(t->rx)) {
				rc = ALERT_RECORD_OVERFLOW;
				break;
			}
			take = 5 + rlen - t->rx_len;
		}
		if (take > len)
			take = len;
		memcpy(t->rx + t->rx_len, in, take);
		t->rx_len += take;
		in += take;
		len -= take;
		if (t->rx_len < 5)
			break;
		rlen = (size_t)t->rx[3] << 8 | t->rx[4];
		if (5 + rlen > sizeof(t->rx)) {
			rc = ALERT_RECORD_OVERFLOW;
			break;
		}
		if (t->rx_len < 5 + rlen) {
			if (!len)
				break;
			continue;
		}
		type = t->rx[0];
		if (t->rx[1] != 0x03) {
			rc = ALERT_DECODE_ERROR;
			break;
		}
		plain = t->rx + 5;
		plen = (int)rlen;
		if (t->server_enc) {
			plen = unprotect(t, type, t->rx + 5, rlen, &plain);
			if (plen < 0) {
				rc = plen == -2 ? ALERT_RECORD_OVERFLOW : ALERT_BAD_RECORD_MAC;
				break;
			}
		} else if (rlen > SS_TLS_FRAGMENT) {
			rc = ALERT_RECORD_OVERFLOW;
			break;
		}
		switch (type) {
		case CT_HANDSHAKE:
			rc = handshake_in(t, plain, (size_t)plen, out, out_max, out_len);
			break;
		case CT_CHANGE_CIPHER_SPEC:
			if (plen != 1 || plain[0] != 0x01 ||
			    (t->state != SS_TLS_FINISHED && t->state != SS_TLS_RESUMING) || t->server_enc)
				rc = ALERT_UNEXPECTED_MESSAGE;
			t->server_enc = true;
			t->server_seq = 0;
			break;
		case CT_ALERT:
			if (plen != 2) {
				rc = ALERT_DECODE_ERROR;
				break;
			}
			t->alert = plain[1];
			if (plain[1] == ALERT_CLOSE_NOTIFY) {
				t->state = SS_TLS_CLOSED;
			} else if (plain[0] == ALERT_FATAL) {
				t->state = SS_TLS_FAILED;
				t->rx_len = 0;
				cache_drop(t);
				return -1;
			}
			break;
		case CT_APPLICATION_DATA:
			if (t->state != SS_TLS_OPEN) {
				rc = ALERT_UNEXPECTED_MESSAGE;
				break;
			}
			if (*app_len + (size_t)plen > app_max) {
				rc = ALERT_RECORD_OVERFLOW;
				break;
			}
			memcpy(app + *app_len, plain, (size_t)plen);
			*app_len += (size_t)plen;
			break;
		default:
			rc = ALERT_UNEXPECTED_MESSAGE;
			break;
		}
		t->rx_len = 0;
		if (rc || t->state == SS_TLS_CLOSED)
			break;
	}
	if (rc) {
		*out_len += alert(t, ALERT_FATAL, (uint8_t)rc, out + *out_len, out_max - *out_len);
		t->state = SS_TLS_FAILED;
		t->rx_len = 0;
		cache_drop(t);
		return -1;
	}
	return 0;
}

size_t ss_tls_write(struct ss_tls *t, const uint8_t *data, size_t len, uint8_t *out, size_t max)
{
	size_t n = 0, k, r;

	if (t->state != SS_TLS_OPEN)
		return 0;
	while (len) {
		k = len > SS_TLS_FRAGMENT ? SS_TLS_FRAGMENT : len;
		r = record(t, CT_APPLICATION_DATA, data, k, out + n, max - n);
		if (!r)
			return 0;
		n += r;
		data += k;
		len -= k;
	}
	return n;
}

size_t ss_tls_close(struct ss_tls *t, uint8_t *out, size_t max)
{
	size_t n = 0;

	if (t->state == SS_TLS_OPEN || t->state == SS_TLS_CLOSED)
		n = alert(t, ALERT_WARNING, ALERT_CLOSE_NOTIFY, out, max);
	t->state = SS_TLS_CLOSED;
	return n;
}
