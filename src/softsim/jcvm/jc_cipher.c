/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * javacardx.crypto (Cipher, AEADCipher, Cipher.OneShot) and
 * javacard.security.KeyAgreement.
 *
 * Block ciphers: Triple DES (two or three keys), AES, SEED, SM4 in CBC and ECB
 * with no padding, ISO/IEC 9797-1 methods 1 and 2 and PKCS #5; AES in CTR
 * (the IV is the initial counter block, NIST SP 800-38A), CFB with 128-bit
 * segments (SP 800-38A 6.3, a final partial segment allowed) and XTS (IEEE
 * 1619, the IV is the tweak, ciphertext stealing; the key holds both AES
 * keys); AES-GCM (SP 800-38D) and AES-CCM (SP 800-38C) as AEADCipher. RSA
 * without padding, with PKCS #1 v1.5 and OAEP (RFC 8017). SM2 encryption
 * (GM/T 0003.4-2012: C1 || C2 || C3). What is refused and how follows the
 * reference implementation, the Oracle Java Card simulator.
 *
 * KeyAgreement: ECDH (IEEE 1363 SVDP-DH and DHC, plain and x || y), the
 * generic mapping of PACE, DH, X25519 and X448, and the SM2 key exchange
 * (GM/T 0003.3-2012) with the parameters of an
 * SM2KeyAgreementParameterSpec, which the applet implements: its methods
 * are called at init().
 */

#include <string.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_des.h"
#include "crypto/ss_ec.h"
#include "crypto/ss_ec2m.h"
#include "crypto/ss_ecp.h"
#include "crypto/ss_ed.h"
#include "crypto/ss_hash.h"
#include "crypto/ss_rsa.h"
#include "crypto/ss_seed.h"
#include "crypto/ss_sm2.h"
#include "crypto/ss_sm4.h"
#include "jc_crypto.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define SEC "javacard/security/"
#define CRY "javacardx/crypto/"

/* Cipher constants */
#define C_AES_CBC 1
#define C_AES_ECB 2
#define C_DES_CBC 3
#define C_DES_ECB 4
#define C_SEED_CBC 5
#define C_SEED_ECB 6
#define C_RSA 7
#define C_AES_CTR 8
#define C_AES_CFB 9
#define C_AES_XTS 10
#define C_SM4_ECB 11
#define C_SM4_CBC 12
#define C_SM2 13
#define C_AES_GCM 0xF1
#define C_AES_CCM 0xF2

#define P_NULL 0
#define P_NOPAD 1
#define P_M1 2
#define P_M2 3
#define P_PKCS5 6
#define P_PKCS1 7
#define P_OAEP 9
#define P_OAEP_SHA224 13
#define P_OAEP_SHA512 16
#define P_OAEP_SHA3_224 17
#define P_OAEP_SHA3_512 20
#define P_OAEP_EXT 24

#define MODE_DECRYPT 1
#define MODE_ENCRYPT 2

/* the engine's state words */
enum { CE_ALG, CE_EXT, CE_CIPHER, CE_PAD, CE_CELLS };

/* ------------------------------------------------------------------------
 * Block ciphers from keys
 * ---------------------------------------------------------------------- */

#define blk jc_blk
#define B_DES JC_BLK_DES
#define B_AES JC_BLK_AES
#define B_SEED JC_BLK_SEED
#define B_SM4 JC_BLK_SM4

int jc_blk_setup(struct jc_blk *b, const struct jc_key *k, size_t key_len)
{
	memset(b, 0, sizeof(*b));
	switch (k->kind) {
	case JC_KK_DES:
		b->kind = B_DES;
		b->bs = 8;
		return ss_tdes_setkey(&b->u.des, k->c[JC_KC_KEY], key_len ? key_len : k->len[JC_KC_KEY]);
	case JC_KK_AES:
		b->kind = B_AES;
		b->bs = 16;
		return ss_aes_setkey(&b->u.aes, k->c[JC_KC_KEY], key_len ? key_len : k->len[JC_KC_KEY]);
	case JC_KK_SEED:
		b->kind = B_SEED;
		b->bs = 16;
		ss_seed_setkey(&b->u.seed, k->c[JC_KC_KEY]);
		return 0;
	case JC_KK_SM4:
		b->kind = B_SM4;
		b->bs = 16;
		ss_sm4_setkey(&b->u.sm4, k->c[JC_KC_KEY]);
		return 0;
	default:
		return -1;
	}
}

void jc_blk_crypt(const struct jc_blk *b, bool dec, const uint8_t *in, uint8_t *out)
{
	switch (b->kind) {
	case B_DES:
		ss_tdes_block(&b->u.des, dec, in, out);
		break;
	case B_AES:
		if (dec)
			ss_aes_decrypt_block(&b->u.aes, in, out);
		else
			ss_aes_encrypt_block(&b->u.aes, in, out);
		break;
	case B_SEED:
		if (dec)
			ss_seed_decrypt(&b->u.seed, in, out);
		else
			ss_seed_encrypt(&b->u.seed, in, out);
		break;
	case B_SM4:
		if (dec)
			ss_sm4_decrypt(&b->u.sm4, in, out);
		else
			ss_sm4_encrypt(&b->u.sm4, in, out);
		break;
	}
}

static void blk_wipe(struct blk *b)
{
	ss_ct_memzero(b, sizeof(*b));
}

/* ------------------------------------------------------------------------
 * Algorithms
 * ---------------------------------------------------------------------- */

static const struct {
	int8_t alg;
	uint8_t cipher, pad;
} cipher_algs[] = {
	{ 1, C_DES_CBC, P_NOPAD },
	{ 2, C_DES_CBC, P_M1 },
	{ 3, C_DES_CBC, P_M2 },
	{ 4, C_DES_CBC, P_PKCS5 },
	{ 5, C_DES_ECB, P_NOPAD },
	{ 6, C_DES_ECB, P_M1 },
	{ 7, C_DES_ECB, P_M2 },
	{ 8, C_DES_ECB, P_PKCS5 },
	{ 10, C_RSA, P_PKCS1 },
	{ 12, C_RSA, P_NOPAD },
	{ 13, C_AES_CBC, P_NOPAD },
	{ 14, C_AES_ECB, P_NOPAD },
	{ 15, C_RSA, P_OAEP },
	{ 16, C_SEED_ECB, P_NOPAD },
	{ 17, C_SEED_CBC, P_NOPAD },
	{ 22, C_AES_CBC, P_M1 },
	{ 23, C_AES_CBC, P_M2 },
	{ 24, C_AES_CBC, P_PKCS5 },
	{ 25, C_AES_ECB, P_M1 },
	{ 26, C_AES_ECB, P_M2 },
	{ 27, C_AES_ECB, P_PKCS5 },
	{ 28, C_AES_CFB, P_NULL },
	{ 29, C_AES_XTS, P_NULL },
	{ -16, C_AES_CTR, P_NULL },
	{ -13, C_AES_GCM, P_NULL },
	{ -12, C_AES_CCM, P_NULL },
	/* the forms of the two-argument getInstance() only */
	{ 0, C_RSA, P_OAEP_SHA224 },
	{ 0, C_RSA, 14 },
	{ 0, C_RSA, 15 },
	{ 0, C_RSA, P_OAEP_SHA512 },
	{ 0, C_RSA, P_OAEP_EXT },
	{ 0, C_SM4_ECB, P_NOPAD },
	{ 0, C_SM4_ECB, P_M1 },
	{ 0, C_SM4_ECB, P_M2 },
	{ 0, C_SM4_ECB, P_PKCS5 },
	{ 0, C_SM4_CBC, P_NOPAD },
	{ 0, C_SM4_CBC, P_M1 },
	{ 0, C_SM4_CBC, P_M2 },
	{ 0, C_SM4_CBC, P_PKCS5 },
	{ 0, C_SM2, P_NULL },
};

#define N_CIPHER_ALGS (sizeof(cipher_algs) / sizeof(cipher_algs[0]))

static bool aead(uint8_t cipher)
{
	return cipher == C_AES_GCM || cipher == C_AES_CCM;
}

static uint8_t *ce_state(struct jc_vm *vm, jc_ref r)
{
	struct jc_obj *o = jc_obj(vm, r);

	return o && o->type == JC_T_INSTANCE ? o->data : NULL;
}

static struct jc_class *rt_class(struct jc_vm *vm, const char *name)
{
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	unsigned int i;

	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, name))
			return &hp->classes[i];
	return jc_api_class(vm, name);
}

static jc_ref new_cipher(struct jc_vm *vm, int8_t alg, uint8_t cipher, uint8_t pad, bool ext, bool oneshot)
{
	const char *cls = oneshot ? CRY "Cipher$OneShot" : aead(cipher) ? "jcre/AEADCipherImpl" : "jcre/CipherImpl";
	struct jc_class *c = rt_class(vm, cls);
	uint8_t *s;
	jc_ref o;

	if (!c)
		return (jc_ref)(jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM) & 0);
	o = jc_new_instance(vm, c, oneshot ? JC_CTX_JCRE : vm->caller_ctx);
	if (!o)
		return 0;
	s = jc_obj(vm, o)->data;
	jc_put_short(s + 2 * CE_ALG, alg);
	jc_put_short(s + 2 * CE_EXT, ext);
	jc_put_short(s + 2 * CE_CIPHER, (int8_t)cipher);
	jc_put_short(s + 2 * CE_PAD, pad);
	if (oneshot)
		vm->objs[o].flags |= JC_OF_TEMP_ENTRY;
	if (!jc_engine_of(vm, o, 0))
		return 0;
	return o;
}

static int cipher_get_instance(ARGS)
{
	int8_t alg = (int8_t)a[0];
	unsigned int i;
	jc_ref o;

	for (i = 0; i < N_CIPHER_ALGS; i++) {
		if (cipher_algs[i].alg != alg || !alg)
			continue;
		o = new_cipher(vm, alg, cipher_algs[i].cipher, cipher_algs[i].pad, a[1] != 0, false);
		if (!o)
			return -1;
		r[0] = (jc_word)o;
		return 0;
	}
	return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
}

static int cipher_find2(uint8_t cipher, uint8_t pad, int8_t *alg)
{
	unsigned int i;

	for (i = 0; i < N_CIPHER_ALGS; i++) {
		if (cipher_algs[i].cipher == cipher && cipher_algs[i].pad == pad) {
			*alg = cipher_algs[i].alg;
			return 0;
		}
	}
	return -1;
}

static int cipher_get_instance2(ARGS)
{
	uint8_t cipher = (uint8_t)a[0], pad = (uint8_t)a[1];
	int8_t alg;
	jc_ref o;

	if (cipher_find2(cipher, pad, &alg) < 0)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = new_cipher(vm, alg, cipher, pad, a[2] != 0, false);
	if (!o)
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int cipher_os_open(ARGS)
{
	uint8_t cipher = (uint8_t)a[0], pad = (uint8_t)a[1];
	int8_t alg;
	jc_ref o;

	if (cipher_find2(cipher, pad, &alg) < 0 || aead(cipher))
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = new_cipher(vm, alg, cipher, pad, false, true);
	if (!o)
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int word_getter(struct jc_vm *vm, jc_word *a, jc_word *r, int cell)
{
	uint8_t *s = ce_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = (int8_t)jc_get_short(s + 2 * cell);
	return 0;
}

static int cipher_algorithm(ARGS)
{
	return word_getter(vm, a, r, CE_ALG);
}

static int cipher_cipher_alg(ARGS)
{
	return word_getter(vm, a, r, CE_CIPHER);
}

static int cipher_pad_alg(ARGS)
{
	return word_getter(vm, a, r, CE_PAD);
}

/* ------------------------------------------------------------------------
 * The state between calls
 * ---------------------------------------------------------------------- */

struct cstate {
	uint8_t cipher, pad;
	uint8_t iv[16]; /* initial chaining value or counter, XTS tweak */
	uint8_t chain[16]; /* current one */
	uint8_t buf[48]; /* input not processed yet */
	uint8_t blen;
	uint32_t total; /* bytes since init or the last doFinal */
	uint8_t ks[16]; /* CTR, CFB: the keystream block, its position */
	uint8_t kpos;
	/* AEAD */
	bool aad_done, data_started, finished;
	uint8_t tag[16];
	uint8_t tag_len;
	uint8_t nonce[16];
	uint8_t nonce_len;
	uint8_t ghash[16], h[16], j0[16];
	uint64_t aad_len, msg_len;
	uint16_t ccm_aad, ccm_msg; /* CCM: the lengths announced */
	uint8_t cbc[16]; /* CCM: the CBC-MAC */
	uint8_t abuf[16];
	uint8_t alen;
	/* RSA */
	uint16_t rlen;
	uint8_t rbuf[SS_RSA_MAX_BYTES];
};

static int cs_get(struct jc_vm *vm, jc_ref obj, struct jc_engine **e, struct cstate **cs)
{
	uint8_t *s = ce_state(vm, obj);

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	*e = jc_engine_of(vm, obj, sizeof(struct cstate));
	if (!*e)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	*cs = (struct cstate *)(*e)->data;
	(*cs)->cipher = (uint8_t)jc_get_short(s + 2 * CE_CIPHER);
	(*cs)->pad = (uint8_t)jc_get_short(s + 2 * CE_PAD);
	return 0;
}

static size_t block_size(uint8_t cipher)
{
	return cipher == C_DES_CBC || cipher == C_DES_ECB ? 8 : 16;
}

static bool key_fits(uint8_t cipher, const struct jc_key *k)
{
	switch (cipher) {
	case C_DES_CBC:
	case C_DES_ECB:
		return k->kind == JC_KK_DES;
	case C_SEED_CBC:
	case C_SEED_ECB:
		return k->kind == JC_KK_SEED;
	case C_SM4_CBC:
	case C_SM4_ECB:
		return k->kind == JC_KK_SM4;
	case C_SM2:
		return (k->kind == JC_KK_XEC_PUBLIC || k->kind == JC_KK_XEC_PRIVATE) &&
		       (k->named & 0x7FFF) == JC_NP_SM2;
	case C_AES_XTS:
		return k->kind == JC_KK_AES && (k->bits == 256 || k->bits == 512);
	case C_AES_CBC:
	case C_AES_ECB:
	case C_AES_CTR:
	case C_AES_CFB:
	case C_AES_GCM:
	case C_AES_CCM:
		return k->kind == JC_KK_AES && k->bits <= 256;
	case C_RSA:
		return k->kind == JC_KK_RSA_PUBLIC || k->kind == JC_KK_RSA_PRIVATE || k->kind == JC_KK_RSA_CRT;
	default:
		return false;
	}
}

/* the cipher's key, initialized; and the block cipher for it */
static int cs_key(struct jc_vm *vm, struct jc_engine *e, struct jc_key *k)
{
	return jc_engine_key(vm, e, k);
}

/* at init: the IV; after doFinal the IV is zero (Java Card API,
 * Cipher.doFinal(): the IV is reset to 0) */
static void cs_start(struct cstate *cs)
{
	memcpy(cs->chain, cs->iv, sizeof(cs->chain));
	cs->blen = 0;
	cs->total = 0;
	cs->kpos = 16;
	cs->rlen = 0;
}

static void cs_restart(struct cstate *cs)
{
	memset(cs->iv, 0, sizeof(cs->iv));
	cs_start(cs);
}

/* init(key, mode, iv, off, len) or without an IV (iv NULL) */
static int cipher_init_common(struct jc_vm *vm, jc_ref obj, jc_ref key, int8_t mode, const uint8_t *iv, int16_t ivlen)
{
	struct jc_engine *e;
	struct cstate *cs;
	struct jc_key k;
	size_t bs;

	if (cs_get(vm, obj, &e, &cs) < 0 || jc_init_key(vm, key, &k) < 0)
		return -1;
	if (aead(cs->cipher))
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (!key_fits(cs->cipher, &k))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!jc_key_initialized(&k))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	if (mode != MODE_DECRYPT && mode != MODE_ENCRYPT)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	bs = block_size(cs->cipher);
	if (iv) {
		/* no IV for ECB and RSA; one block for the others */
		if (cs->cipher == C_AES_ECB || cs->cipher == C_DES_ECB || cs->cipher == C_SEED_ECB ||
		    cs->cipher == C_SM4_ECB || cs->cipher == C_RSA || cs->cipher == C_SM2 || (size_t)ivlen != bs)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	}
	if (cs->cipher == C_RSA && cs->pad == P_OAEP_EXT)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	/* SM2: encryption with the public key, decryption with the private */
	if (cs->cipher == C_SM2 && (mode == MODE_ENCRYPT) != (k.kind == JC_KK_XEC_PUBLIC))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	e->init = true;
	e->mode = (uint8_t)mode;
	e->key = key;
	memset(cs->iv, 0, sizeof(cs->iv));
	if (iv)
		memcpy(cs->iv, iv, bs);
	cs_start(cs);
	return 0;
}

static int cipher_init(ARGS)
{
	(void)r;
	return cipher_init_common(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 1), (int8_t)a[2], NULL, 0);
}

static int cipher_init_iv(ARGS)
{
	uint8_t *buf, iv[16];
	uint16_t blen;

	(void)r;
	if (jc_byte_array(vm, jc_arg_ref(a, 3), JC_ACC_READ, &buf, &blen, NULL) < 0)
		return -1;
	if (a[5] < 0 || a[4] < 0 || a[4] + a[5] > blen)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (a[5] > 16) {
		/* refused below without reading it */
		return cipher_init_common(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 1), (int8_t)a[2], buf + a[4], a[5]);
	}
	memcpy(iv, buf + a[4], (size_t)a[5]);
	return cipher_init_common(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 1), (int8_t)a[2], iv, a[5]);
}

/* ------------------------------------------------------------------------
 * Block modes
 * ---------------------------------------------------------------------- */

/* one block in CBC or ECB */
static void mode_block(const struct blk *b, struct cstate *cs, bool dec, bool cbc, const uint8_t *in, uint8_t *out)
{
	uint8_t t[16];
	size_t i, bs = b->bs;

	if (!cbc) {
		jc_blk_crypt(b, dec, in, out);
		return;
	}
	if (dec) {
		memcpy(t, in, bs);
		jc_blk_crypt(b, true, in, out);
		for (i = 0; i < bs; i++)
			out[i] ^= cs->chain[i];
		memcpy(cs->chain, t, bs);
	} else {
		for (i = 0; i < bs; i++)
			t[i] = in[i] ^ cs->chain[i];
		jc_blk_crypt(b, false, t, out);
		memcpy(cs->chain, out, bs);
	}
}

/* the stream modes, byte by byte */
static void stream(const struct blk *b, struct cstate *cs, bool dec, const uint8_t *in, uint8_t *out, size_t n)
{
	size_t i;
	int j;

	for (i = 0; i < n; i++) {
		uint8_t c;

		if (cs->kpos == 16) {
			jc_blk_crypt(b, false, cs->chain, cs->ks);
			cs->kpos = 0;
			if (cs->cipher == C_AES_CTR) {
				for (j = 15; j >= 0 && ++cs->chain[j] == 0; j--)
					;
			}
		}
		c = in[i];
		out[i] = c ^ cs->ks[cs->kpos];
		if (cs->cipher == C_AES_CFB)
			/* the feedback is the ciphertext */
			cs->chain[cs->kpos] = dec ? c : out[i];
		cs->kpos++;
	}
}

/* XTS: multiply the tweak by alpha in GF(2^128), little-endian (IEEE
 * 1619 5.2) */
static void xts_mul(uint8_t t[16])
{
	uint8_t carry = 0;
	int i;

	for (i = 0; i < 16; i++) {
		uint8_t c = t[i] >> 7;

		t[i] = (uint8_t)(t[i] << 1 | carry);
		carry = c;
	}
	if (carry)
		t[0] ^= 0x87;
}

static void xts_block(const struct blk *b, uint8_t t[16], bool dec, const uint8_t *in, uint8_t *out)
{
	uint8_t x[16];
	int i;

	for (i = 0; i < 16; i++)
		x[i] = in[i] ^ t[i];
	jc_blk_crypt(b, dec, x, out);
	for (i = 0; i < 16; i++)
		out[i] ^= t[i];
	xts_mul(t);
}

/* the XTS key halves: b the data key, the tweak encrypted with the second */
static int xts_setup(const struct jc_key *k, struct blk *b, struct cstate *cs)
{
	struct jc_key k2 = *k;
	struct blk t;
	size_t half = k->len[JC_KC_KEY] / 2;

	if (jc_blk_setup(b, k, half) < 0)
		return -1;
	if (cs->total == 0 && cs->blen == 0) {
		/* the encrypted tweak, once at the start */
		uint8_t tw[16];
		int i;

		/* the IV is the data unit's number, big-endian; the tweak
		 * of IEEE 1619 is little-endian */
		for (i = 0; i < 16; i++)
			tw[i] = cs->iv[15 - i];
		k2.c[JC_KC_KEY] = k->c[JC_KC_KEY] + half;
		if (jc_blk_setup(&t, &k2, half) < 0)
			return -1;
		jc_blk_crypt(&t, false, tw, cs->chain);
		cs->kpos = 0;
		blk_wipe(&t);
	}
	return 0;
}

/* pad the buffered data; false if NOPAD and partial */
static bool pad_block(struct cstate *cs, size_t bs, bool final_empty_ok)
{
	size_t n = cs->blen;

	switch (cs->pad) {
	case P_M1:
		/* zeros to a whole block, one block for no data at all */
		(void)final_empty_ok;
		memset(cs->buf + n, 0, bs - n % bs);
		cs->blen = (uint8_t)(n + bs - n % bs);
		return true;
	case P_M2:
		cs->buf[n] = 0x80;
		memset(cs->buf + n + 1, 0, bs - (n + 1) % bs == bs ? 0 : bs - (n + 1) % bs);
		cs->blen = (uint8_t)(n + 1 + ((bs - (n + 1) % bs) % bs));
		return true;
	case P_PKCS5:
		/* RFC 8018 6.1.1 for blocks of 8 bytes, the same padding for
		 * blocks of 16 bytes as RFC 5652 6.3 (RFC 8018 B.2.5) */
		memset(cs->buf + n, (int)(bs - n % bs), bs - n % bs);
		cs->blen = (uint8_t)(n + bs - n % bs);
		return true;
	default:
		return n % bs == 0;
	}
}

/* strip the padding of the decrypted last block; -1 if bad */
static int unpad(uint8_t pad, const uint8_t *out, size_t *len, size_t bs)
{
	size_t n = *len, i;

	switch (pad) {
	case P_M2:
		for (i = n; i > 0 && n - i < bs; i--) {
			if (out[i - 1] == 0x80) {
				*len = i - 1;
				return 0;
			}
			if (out[i - 1])
				return -1;
		}
		return -1;
	case P_PKCS5: {
		uint8_t p = n ? out[n - 1] : 0;

		if (p == 0 || p > bs || p > n)
			return -1;
		for (i = n - p; i < n; i++)
			if (out[i] != p)
				return -1;
		*len = n - p;
		return 0;
	}
	default:
		return 0;
	}
}

/* XTS: one block from the front of the buffer */
static void xts_front(const struct blk *b, struct cstate *cs, bool dec, uint8_t *out)
{
	xts_block(b, cs->chain, dec, cs->buf, out);
	memmove(cs->buf, cs->buf + 16, cs->blen - 16u);
	cs->blen = (uint8_t)(cs->blen - 16);
}

/* XTS keeps back the last full block and a partial one for stealing */
static int xts_run(struct jc_vm *vm, struct cstate *cs, const struct jc_key *k, bool dec, const uint8_t *in, size_t n,
		   uint8_t *out, size_t outmax, bool final, size_t *outlen)
{
	struct blk b;
	size_t o = 0, keep;
	int rc = 0;

	if (xts_setup(k, &b, cs) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	cs->total += (uint32_t)n;
	if (final && cs->blen + n < 16) {
		rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		goto out;
	}
	while (n > 0) {
		cs->buf[cs->blen++] = *in++;
		n--;
		if (cs->blen == sizeof(cs->buf)) {
			if (o + 16 > outmax) {
				rc = jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
				goto out;
			}
			xts_front(&b, cs, dec, out + o);
			o += 16;
		}
	}
	keep = final ? (cs->blen % 16 ? 16u + cs->blen % 16 : 0u) : (cs->blen % 16 ? 16u + cs->blen % 16 : 16u);
	while (cs->blen >= keep + 16) {
		if (o + 16 > outmax) {
			rc = jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
			goto out;
		}
		xts_front(&b, cs, dec, out + o);
		o += 16;
	}
	if (final && cs->blen) {
		/* the last full block and the partial one: ciphertext stealing
		 * (IEEE 1619 5.3.2, 5.4.2) */
		size_t m = cs->blen - 16;
		uint8_t t1[16], t2[16], pp[16], cc[16];

		if (o + cs->blen > outmax) {
			rc = jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
			goto out;
		}
		memcpy(t1, cs->chain, 16);
		memcpy(t2, cs->chain, 16);
		xts_mul(t2);
		if (!dec) {
			xts_block(&b, t1, false, cs->buf, cc);
			memcpy(pp, cs->buf + 16, m);
			memcpy(pp + m, cc + m, 16 - m);
			xts_block(&b, t2, false, pp, out + o);
			memcpy(out + o + 16, cc, m);
		} else {
			xts_block(&b, t2, true, cs->buf, pp);
			memcpy(cc, cs->buf + 16, m);
			memcpy(cc + m, pp + m, 16 - m);
			xts_block(&b, t1, true, cc, out + o);
			memcpy(out + o + 16, pp, m);
		}
		o += cs->blen;
		cs->blen = 0;
	}
	*outlen = o;
	if (final)
		cs_restart(cs);
out:
	if (rc < 0)
		cs_restart(cs);
	blk_wipe(&b);
	return rc;
}

/* process in (n bytes) for update or doFinal into out; the output length */
static int sym_run(struct jc_vm *vm, struct jc_engine *e, struct cstate *cs, const struct jc_key *k, const uint8_t *in,
		   size_t n, uint8_t *out, size_t outmax, bool final, size_t *outlen)
{
	bool dec = e->mode == MODE_DECRYPT, cbc, hold;
	struct blk b;
	size_t bs = block_size(cs->cipher), o = 0, i;
	int rc = 0;

	*outlen = 0;
	if (cs->cipher == C_AES_CTR || cs->cipher == C_AES_CFB) {
		if (final && n == 0 && cs->total == 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		if (n > outmax)
			return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
		if (jc_blk_setup(&b, k, 0) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		stream(&b, cs, dec, in, out, n);
		cs->total += (uint32_t)n;
		blk_wipe(&b);
		*outlen = n;
		if (final)
			cs_restart(cs);
		return 0;
	}
	if (cs->cipher == C_AES_XTS)
		return xts_run(vm, cs, k, dec, in, n, out, outmax, final, outlen);
	cbc = cs->cipher == C_AES_CBC || cs->cipher == C_DES_CBC || cs->cipher == C_SEED_CBC || cs->cipher == C_SM4_CBC;
	if (jc_blk_setup(&b, k, 0) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	/* decryption with a padding to remove keeps a whole last block back
	 * when the buffer was empty, as the reference implementation */
	hold = !final && dec && cs->pad != P_NOPAD && cs->pad != P_M1 && cs->blen == 0 && n % bs == 0;
	cs->total += (uint32_t)n;
	while (n > 0) {
		size_t take = bs - cs->blen;

		if (take > n)
			take = n;
		memcpy(cs->buf + cs->blen, in, take);
		cs->blen = (uint8_t)(cs->blen + take);
		in += take;
		n -= take;
		if (cs->blen < bs || (hold && n == 0))
			continue;
		if (o + bs > outmax) {
			rc = jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
			goto out;
		}
		mode_block(&b, cs, dec, cbc, cs->buf, out + o);
		o += bs;
		cs->blen = 0;
	}
	if (final) {
		if (!dec) {
			if (cs->total == 0 && cs->pad == P_NOPAD) {
				rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
				goto out;
			}
			if ((cs->blen || cs->total == 0 || cs->pad != P_M1) && !pad_block(cs, bs, true)) {
				rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
				goto out;
			}
			if (cs->pad == P_M1 && !cs->blen && cs->total)
				cs->blen = 0;
			for (i = 0; i < cs->blen; i += bs) {
				if (o + bs > outmax) {
					rc = jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
					goto out;
				}
				mode_block(&b, cs, dec, cbc, cs->buf + i, out + o);
				o += bs;
			}
		} else {
			size_t start;

			if (cs->blen % bs || cs->total == 0) {
				rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
				goto out;
			}
			start = o;
			for (i = 0; i < cs->blen; i += bs) {
				if (o + bs > outmax) {
					rc = jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
					goto out;
				}
				mode_block(&b, cs, dec, cbc, cs->buf + i, out + o);
				o += bs;
			}
			if (cs->pad == P_M2 || cs->pad == P_PKCS5) {
				/* the padding is in the last block */
				size_t len = o - start, lb = o >= bs ? o - bs : 0, tail = o - lb;

				(void)len;
				if (o < bs || unpad(cs->pad, out + lb, &tail, bs) < 0) {
					rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
					goto out;
				}
				o = lb + tail;
			}
		}
		cs_restart(cs);
	}
	*outlen = o;
out:
	if (rc < 0)
		cs_restart(cs);
	blk_wipe(&b);
	return rc;
}

/* ------------------------------------------------------------------------
 * RSA
 * ---------------------------------------------------------------------- */

static int oaep_hash(uint8_t pad, enum ss_hash_alg *h)
{
	switch (pad) {
	case P_OAEP:
		*h = SS_HASH_SHA1;
		return 0;
	case P_OAEP_SHA224:
		*h = SS_HASH_SHA224;
		return 0;
	case 14:
		*h = SS_HASH_SHA256;
		return 0;
	case 15:
		*h = SS_HASH_SHA384;
		return 0;
	case P_OAEP_SHA512:
		*h = SS_HASH_SHA512;
		return 0;
	default:
		return -1;
	}
}

/* the RSA operation of a key: out = in^e mod n (k bytes) */
int jc_rsa_op(struct jc_vm *vm, const struct jc_key *k, const uint8_t *in, uint8_t *out, size_t *klen)
{
	struct ss_mpi e, n;
	size_t len;

	if (k->kind == JC_KK_RSA_CRT) {
		struct ss_rsa_crt crt;

		ss_mpi_from_bytes(&crt.p, k->c[JC_KC_P], k->len[JC_KC_P]);
		ss_mpi_from_bytes(&crt.q, k->c[JC_KC_Q], k->len[JC_KC_Q]);
		ss_mpi_from_bytes(&crt.dp, k->c[JC_KC_DP1], k->len[JC_KC_DP1]);
		ss_mpi_from_bytes(&crt.dq, k->c[JC_KC_DQ1], k->len[JC_KC_DQ1]);
		ss_mpi_from_bytes(&crt.qinv, k->c[JC_KC_PQ], k->len[JC_KC_PQ]);
		len = k->bits / 8;
		*klen = len;
		if (!ss_mpi_is_odd(&crt.p) || !ss_mpi_is_odd(&crt.q) || ss_rsa_crt(out, in, len, &crt) < 0) {
			ss_ct_memzero(&crt, sizeof(crt));
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		}
		ss_ct_memzero(&crt, sizeof(crt));
		return 0;
	}
	ss_mpi_from_bytes(&n, k->c[JC_KC_MODULUS], k->len[JC_KC_MODULUS]);
	ss_mpi_from_bytes(&e, k->c[JC_KC_EXPONENT], k->len[JC_KC_EXPONENT]);
	len = k->bits / 8;
	*klen = len;
	if (!ss_mpi_is_odd(&n) || ss_rsa_exp(out, in, len, &e, &n) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	ss_ct_memzero(&e, sizeof(e));
	return 0;
}

static int rsa_final(struct jc_vm *vm, struct jc_engine *e, struct cstate *cs, const struct jc_key *k,
		     const uint8_t *in, size_t n, uint8_t *out, size_t outmax, size_t *outlen)
{
	size_t klen = k->bits / 8, total = cs->rlen + n;
	uint8_t em[SS_RSA_MAX_BYTES], res[SS_RSA_MAX_BYTES], msg[SS_RSA_MAX_BYTES];
	enum ss_hash_alg h;
	int len;

	if (total > sizeof(cs->rbuf)) {
		cs->rlen = 0;
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	}
	memcpy(cs->rbuf + cs->rlen, in, n);
	cs->rlen = 0;
	if (e->mode == MODE_ENCRYPT) {
		switch (cs->pad) {
		case P_NOPAD:
			if (total != klen)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
			memcpy(em, cs->rbuf, klen);
			break;
		case P_PKCS1:
			if (ss_rsa_pkcs1_enc_encode(em, klen, cs->rbuf, total, jc_random, NULL) < 0)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
			break;
		default:
			if (oaep_hash(cs->pad, &h) < 0 ||
			    ss_rsa_oaep_encode(em, klen, h, cs->rbuf, total, jc_random, NULL) < 0)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
			break;
		}
		if (jc_rsa_op(vm, k, em, res, &klen) < 0)
			return -1;
		if (klen > outmax)
			return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
		memcpy(out, res, klen);
		*outlen = klen;
		return 0;
	}
	if (total != klen)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (jc_rsa_op(vm, k, cs->rbuf, em, &klen) < 0)
		return -1;
	switch (cs->pad) {
	case P_NOPAD:
		memcpy(msg, em, klen);
		len = (int)klen;
		break;
	case P_PKCS1:
		len = ss_rsa_pkcs1_enc_decode(msg, sizeof(msg), em, klen);
		break;
	default:
		len = oaep_hash(cs->pad, &h) < 0 ? -1 : ss_rsa_oaep_decode(msg, sizeof(msg), em, klen, h);
		break;
	}
	ss_ct_memzero(em, sizeof(em));
	if (len < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if ((size_t)len > outmax)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	memcpy(out, msg, (size_t)len);
	ss_ct_memzero(msg, sizeof(msg));
	*outlen = (size_t)len;
	return 0;
}

/* ------------------------------------------------------------------------
 * SM2
 * ---------------------------------------------------------------------- */

/* the whole message or ciphertext in doFinal (no update): out holds up to
 * 97 bytes more than in */
static int sm2_final(struct jc_vm *vm, struct jc_engine *e, const struct jc_key *k, const uint8_t *in, size_t n,
		     uint8_t *out, size_t *outlen)
{
	struct ss_ecp_curve c;
	int len;

	if (jc_key_ecp(vm, k, &c) < 0)
		return -1;
	if (e->mode == MODE_ENCRYPT) {
		struct ss_ecp_point p;

		if (ss_ecp_decode(&c, &p, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		len = ss_sm2_encrypt(&c, &p, in, n, out, jc_random, NULL);
		if (len < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	} else {
		struct ss_mpi d;

		ss_mpi_from_bytes(&d, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]);
		len = ss_sm2_decrypt(&c, &d, in, n, out);
		ss_ct_memzero(&d, sizeof(d));
		if (len < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	}
	*outlen = (size_t)len;
	return 0;
}

/* ------------------------------------------------------------------------
 * update and doFinal
 * ---------------------------------------------------------------------- */

static int aead_run(struct jc_vm *vm, struct jc_engine *e, struct cstate *cs, const struct jc_key *k, const uint8_t *in,
		    size_t n, uint8_t *out, size_t outmax, bool final, size_t *outlen);

static int cipher_op(struct jc_vm *vm, jc_word *a, jc_word *r, bool final)
{
	struct jc_engine *e;
	struct cstate *cs;
	struct jc_key k;
	uint8_t *in, *out, tmp[SS_RSA_MAX_BYTES + 64], *ibuf = NULL;
	uint16_t il, ol;
	struct jc_obj *oo;
	int16_t ioff = a[2], ilen = a[3], ooff = a[5];
	size_t outlen = 0, outmax;
	int rc;

	if (cs_get(vm, jc_arg_ref(a, 0), &e, &cs) < 0 || cs_key(vm, e, &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &in, &il, NULL) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 4), JC_ACC_WRITE, &out, &ol, &oo) < 0)
		return -1;
	if (ilen < 0 || ioff < 0 || ioff + ilen > il || ooff < 0 || ooff > ol)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	/* the input may overlap the output: work on a copy */
	ibuf = SS_ALLOC_N((size_t)ilen + 1);
	if (!ibuf)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	memcpy(ibuf, in + ioff, (size_t)ilen);
	outmax = (size_t)(ol - ooff);
	if (cs->cipher == C_SM2) {
		/* the Java Card API, Cipher.CIPHER_SM2: no update */
		uint8_t *obuf = final ? SS_ALLOC_N((size_t)ilen + 2 * SS_ECP_MAX_BYTES + 1 + SS_SM2_HASH) : NULL;

		if (!final) {
			rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		} else if (!obuf) {
			rc = jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		} else {
			rc = sm2_final(vm, e, &k, ibuf, (size_t)ilen, obuf, &outlen);
			if (rc == 0 && outlen > outmax)
				rc = jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
			if (rc == 0)
				rc = jc_heap_write(vm, oo, out + ooff, obuf, outlen, false);
			ss_ct_memzero(obuf, (size_t)ilen + 2 * SS_ECP_MAX_BYTES + 1 + SS_SM2_HASH);
		}
		if (obuf)
			SS_FREE(obuf);
	} else if (cs->cipher == C_RSA) {
		if (!final) {
			if (cs->rlen + ilen > (int)sizeof(cs->rbuf)) {
				rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
			} else {
				memcpy(cs->rbuf + cs->rlen, ibuf, (size_t)ilen);
				cs->rlen = (uint16_t)(cs->rlen + ilen);
				rc = 0;
			}
		} else {
			rc = rsa_final(vm, e, cs, &k, ibuf, (size_t)ilen, tmp, outmax, &outlen);
			if (rc == 0)
				rc = jc_heap_write(vm, oo, out + ooff, tmp, outlen, false);
		}
	} else {
		/* the output goes through a buffer of its own */
		uint8_t *obuf = SS_ALLOC_N((size_t)ilen + 80);

		if (!obuf) {
			SS_FREE(ibuf);
			return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		}
		if (aead(cs->cipher))
			rc = aead_run(vm, e, cs, &k, ibuf, (size_t)ilen, obuf, outmax, final, &outlen);
		else
			rc = sym_run(vm, e, cs, &k, ibuf, (size_t)ilen, obuf, outmax, final, &outlen);
		if (rc == 0)
			rc = jc_heap_write(vm, oo, out + ooff, obuf, outlen, false);
		ss_ct_memzero(obuf, (size_t)ilen + 80);
		SS_FREE(obuf);
	}
	ss_ct_memzero(ibuf, (size_t)ilen + 1);
	SS_FREE(ibuf);
	ss_ct_memzero(tmp, sizeof(tmp));
	if (rc < 0)
		return -1;
	r[0] = (jc_word)outlen;
	return 0;
}

static int cipher_update(ARGS)
{
	return cipher_op(vm, a, r, false);
}

static int cipher_final(ARGS)
{
	return cipher_op(vm, a, r, true);
}

/* ------------------------------------------------------------------------
 * AEAD: GCM and CCM
 * ---------------------------------------------------------------------- */

/* x = x * y in GF(2^128) of GCM (SP 800-38D 6.3) */
static void gf_mul(uint8_t x[16], const uint8_t y[16])
{
	uint8_t z[16], v[16];
	int i, j;

	memset(z, 0, 16);
	memcpy(v, y, 16);
	for (i = 0; i < 128; i++) {
		uint8_t lsb;

		if (x[i / 8] & (0x80 >> (i % 8)))
			for (j = 0; j < 16; j++)
				z[j] ^= v[j];
		lsb = v[15] & 1;
		for (j = 15; j > 0; j--)
			v[j] = (uint8_t)(v[j] >> 1 | v[j - 1] << 7);
		v[0] >>= 1;
		if (lsb)
			v[0] ^= 0xE1;
	}
	memcpy(x, z, 16);
}

static void ghash_block(struct cstate *cs, const uint8_t *blk)
{
	int i;

	for (i = 0; i < 16; i++)
		cs->ghash[i] ^= blk[i];
	gf_mul(cs->ghash, cs->h);
}

/* the AAD or the ciphertext into GHASH, partial blocks kept in abuf */
static void ghash_bytes(struct cstate *cs, const uint8_t *p, size_t n)
{
	while (n > 0) {
		size_t take = (size_t)(16 - cs->alen) < n ? (size_t)(16 - cs->alen) : n;

		memcpy(cs->abuf + cs->alen, p, take);
		cs->alen = (uint8_t)(cs->alen + take);
		p += take;
		n -= take;
		if (cs->alen == 16) {
			ghash_block(cs, cs->abuf);
			cs->alen = 0;
		}
	}
}

static void ghash_flush(struct cstate *cs)
{
	if (cs->alen) {
		memset(cs->abuf + cs->alen, 0, 16 - cs->alen);
		ghash_block(cs, cs->abuf);
		cs->alen = 0;
	}
}

/* CCM: the CBC-MAC over bytes, partial blocks in abuf */
static void cbcmac_bytes(const struct blk *b, struct cstate *cs, const uint8_t *p, size_t n)
{
	size_t i;

	while (n > 0) {
		size_t take = (size_t)(16 - cs->alen) < n ? (size_t)(16 - cs->alen) : n;

		memcpy(cs->abuf + cs->alen, p, take);
		cs->alen = (uint8_t)(cs->alen + take);
		p += take;
		n -= take;
		if (cs->alen == 16) {
			for (i = 0; i < 16; i++)
				cs->cbc[i] ^= cs->abuf[i];
			jc_blk_crypt(b, false, cs->cbc, cs->cbc);
			cs->alen = 0;
		}
	}
}

static void cbcmac_flush(const struct blk *b, struct cstate *cs)
{
	size_t i;

	if (cs->alen) {
		memset(cs->abuf + cs->alen, 0, 16 - cs->alen);
		for (i = 0; i < 16; i++)
			cs->cbc[i] ^= cs->abuf[i];
		jc_blk_crypt(b, false, cs->cbc, cs->cbc);
		cs->alen = 0;
	}
}

/* CCM counter block i: flags L - 1, the nonce, i (SP 800-38C A.3) */
static void ccm_ctr(const struct cstate *cs, uint32_t i, uint8_t out[16])
{
	size_t q = 15 - cs->nonce_len, j;

	memset(out, 0, 16);
	out[0] = (uint8_t)(q - 1);
	memcpy(out + 1, cs->nonce, cs->nonce_len);
	for (j = 0; j < q && j < 4; j++)
		out[15 - j] = (uint8_t)(i >> (8 * j));
}

/* start the AEAD state after init */
static int aead_start(const struct blk *b, struct cstate *cs)
{
	memset(cs->ghash, 0, 16);
	cs->alen = 0;
	cs->aad_len = cs->msg_len = 0;
	cs->aad_done = cs->data_started = cs->finished = false;
	cs->kpos = 16;
	if (cs->cipher == C_AES_GCM) {
		uint8_t z[16];

		memset(z, 0, 16);
		jc_blk_crypt(b, false, z, cs->h);
		/* J0: the IV with 0^31 1 for 96 bits, else GHASH of it */
		if (cs->nonce_len == 12) {
			memset(cs->j0, 0, 16);
			memcpy(cs->j0, cs->nonce, 12);
			cs->j0[15] = 1;
		} else {
			uint8_t lb[16];
			uint64_t bits = (uint64_t)cs->nonce_len * 8;
			int i;

			ghash_bytes(cs, cs->nonce, cs->nonce_len);
			ghash_flush(cs);
			memset(lb, 0, 16);
			for (i = 0; i < 8; i++)
				lb[15 - i] = (uint8_t)(bits >> (8 * i));
			ghash_block(cs, lb);
			memcpy(cs->j0, cs->ghash, 16);
			memset(cs->ghash, 0, 16);
		}
		memcpy(cs->chain, cs->j0, 16);
		/* the counter starts at inc32(J0) */
		for (int i = 15; i >= 12 && ++cs->chain[i] == 0; i--)
			;
	} else {
		/* B0: flags, nonce, message length; then the AAD length */
		uint8_t b0[16], al[2];
		size_t q = 15 - cs->nonce_len, j;

		memset(b0, 0, 16);
		b0[0] = (uint8_t)((cs->ccm_aad ? 0x40 : 0) | ((cs->tag_len - 2) / 2) << 3 | (q - 1));
		memcpy(b0 + 1, cs->nonce, cs->nonce_len);
		for (j = 0; j < q && j < 2; j++)
			b0[15 - j] = (uint8_t)(cs->ccm_msg >> (8 * j));
		memset(cs->cbc, 0, 16);
		cbcmac_bytes(b, cs, b0, 16);
		if (cs->ccm_aad) {
			al[0] = (uint8_t)(cs->ccm_aad >> 8);
			al[1] = (uint8_t)cs->ccm_aad;
			cbcmac_bytes(b, cs, al, 2);
		}
		ccm_ctr(cs, 1, cs->chain);
	}
	return 0;
}

/* AEAD init(key, mode, nonce, off, len[, aad length, message length, tag
 * length]) */
static int aead_init(struct jc_vm *vm, jc_word *a, bool ccm_form)
{
	struct jc_engine *e;
	struct cstate *cs;
	struct jc_key k;
	struct blk b;
	uint8_t *buf;
	uint16_t blen;
	int8_t mode = (int8_t)a[2];
	int16_t nlen = a[5];

	if (cs_get(vm, jc_arg_ref(a, 0), &e, &cs) < 0 || jc_init_key(vm, jc_arg_ref(a, 1), &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 3), JC_ACC_READ, &buf, &blen, NULL) < 0)
		return -1;
	if (nlen < 0 || a[4] < 0 || a[4] + nlen > blen)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (!aead(cs->cipher) || (cs->cipher == C_AES_GCM) == ccm_form)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (!key_fits(cs->cipher, &k))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!jc_key_initialized(&k))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	if (mode != MODE_DECRYPT && mode != MODE_ENCRYPT)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (cs->cipher == C_AES_GCM) {
		if (nlen < 12 || nlen > 16)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		cs->tag_len = 16;
	} else {
		int16_t tag = a[8];

		if (nlen < 7 || nlen > 13 || tag < 4 || tag > 16 || tag % 2 || a[6] < 0 || a[7] < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		cs->ccm_aad = (uint16_t)a[6];
		cs->ccm_msg = (uint16_t)a[7];
		cs->tag_len = (uint8_t)tag;
	}
	if (jc_blk_setup(&b, &k, 0) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	memcpy(cs->nonce, buf + a[4], (size_t)nlen);
	cs->nonce_len = (uint8_t)nlen;
	e->init = true;
	e->mode = (uint8_t)mode;
	e->key = jc_arg_ref(a, 1);
	aead_start(&b, cs);
	blk_wipe(&b);
	return 0;
}

static int aead_init5(ARGS)
{
	(void)r;
	return aead_init(vm, a, false);
}

static int aead_init8(ARGS)
{
	(void)r;
	return aead_init(vm, a, true);
}

static int aead_init2(ARGS)
{
	(void)r;
	(void)a;
	return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
}

static int aead_update_aad(ARGS)
{
	struct jc_engine *e;
	struct cstate *cs;
	struct jc_key k;
	struct blk b;
	uint8_t *in;
	uint16_t il;

	(void)r;
	if (cs_get(vm, jc_arg_ref(a, 0), &e, &cs) < 0 || cs_key(vm, e, &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &in, &il, NULL) < 0)
		return -1;
	if (a[3] < 0 || a[2] < 0 || a[2] + a[3] > il)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (cs->data_started || cs->finished)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (cs->cipher == C_AES_GCM) {
		ghash_bytes(cs, in + a[2], (size_t)a[3]);
	} else {
		if (cs->aad_len + (uint64_t)a[3] > cs->ccm_aad)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		if (jc_blk_setup(&b, &k, 0) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		cbcmac_bytes(&b, cs, in + a[2], (size_t)a[3]);
		blk_wipe(&b);
	}
	cs->aad_len += (uint64_t)a[3];
	return 0;
}

static int aead_run(struct jc_vm *vm, struct jc_engine *e, struct cstate *cs, const struct jc_key *k, const uint8_t *in,
		    size_t n, uint8_t *out, size_t outmax, bool final, size_t *outlen)
{
	bool dec = e->mode == MODE_DECRYPT;
	struct blk b;
	size_t i;

	*outlen = 0;
	if (cs->finished)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (n > outmax)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (jc_blk_setup(&b, k, 0) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!cs->data_started) {
		/* the end of the AAD */
		if (cs->cipher == C_AES_GCM) {
			ghash_flush(cs);
		} else {
			if (cs->aad_len != cs->ccm_aad) {
				blk_wipe(&b);
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
			}
			cbcmac_flush(&b, cs);
		}
		cs->data_started = true;
	}
	if (cs->cipher == C_AES_CCM && cs->msg_len + n > cs->ccm_msg) {
		blk_wipe(&b);
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	}
	for (i = 0; i < n; i++) {
		uint8_t c = in[i], p;

		if (cs->kpos == 16) {
			jc_blk_crypt(&b, false, cs->chain, cs->ks);
			cs->kpos = 0;
			if (cs->cipher == C_AES_GCM) {
				for (int j = 15; j >= 12 && ++cs->chain[j] == 0; j--)
					;
			} else {
				for (int j = 15; j >= 1 + cs->nonce_len && ++cs->chain[j] == 0; j--)
					;
			}
		}
		out[i] = c ^ cs->ks[cs->kpos++];
		p = dec ? out[i] : c;
		if (cs->cipher == C_AES_GCM)
			ghash_bytes(cs, dec ? &c : &out[i], 1);
		else
			cbcmac_bytes(&b, cs, &p, 1);
	}
	cs->msg_len += n;
	*outlen = n;
	if (final) {
		uint8_t s0[16];

		if (cs->cipher == C_AES_GCM) {
			uint8_t lb[16];
			uint64_t ab = cs->aad_len * 8, cb = cs->msg_len * 8;

			ghash_flush(cs);
			for (i = 0; i < 8; i++) {
				lb[7 - i] = (uint8_t)(ab >> (8 * i));
				lb[15 - i] = (uint8_t)(cb >> (8 * i));
			}
			ghash_block(cs, lb);
			jc_blk_crypt(&b, false, cs->j0, s0);
			for (i = 0; i < 16; i++)
				cs->tag[i] = cs->ghash[i] ^ s0[i];
		} else {
			uint8_t a0[16];

			if (cs->msg_len != cs->ccm_msg) {
				blk_wipe(&b);
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
			}
			cbcmac_flush(&b, cs);
			ccm_ctr(cs, 0, a0);
			jc_blk_crypt(&b, false, a0, s0);
			for (i = 0; i < 16; i++)
				cs->tag[i] = cs->cbc[i] ^ s0[i];
		}
		cs->finished = true;
	}
	blk_wipe(&b);
	return 0;
}

static int aead_retrieve_tag(ARGS)
{
	struct jc_engine *e;
	struct cstate *cs;
	uint8_t *out;
	uint16_t ol;
	struct jc_obj *o;
	int16_t len = a[3];

	if (cs_get(vm, jc_arg_ref(a, 0), &e, &cs) < 0)
		return -1;
	if (!e->init)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &out, &ol, &o) < 0)
		return -1;
	if (!cs->finished || e->mode != MODE_ENCRYPT || len < (cs->cipher == C_AES_GCM ? 12 : 4) || len > cs->tag_len)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (a[2] < 0 || a[2] + len > ol)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (jc_heap_write(vm, o, out + a[2], cs->tag, (size_t)len, false) < 0)
		return -1;
	r[0] = len;
	return 0;
}

static int aead_verify_tag(ARGS)
{
	struct jc_engine *e;
	struct cstate *cs;
	uint8_t *in;
	uint16_t il;
	int16_t len = a[3], req = a[4];

	if (cs_get(vm, jc_arg_ref(a, 0), &e, &cs) < 0)
		return -1;
	if (!e->init)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &in, &il, NULL) < 0)
		return -1;
	if (len < 0 || a[2] < 0 || a[2] + len > il)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (!cs->finished || e->mode != MODE_DECRYPT || req < (cs->cipher == C_AES_GCM ? 12 : 4) || req > cs->tag_len ||
	    len > cs->tag_len)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	r[0] = len >= req && ss_ct_memcmp(in + a[2], cs->tag, (size_t)len) == 0;
	return 0;
}

/* ------------------------------------------------------------------------
 * KeyAgreement
 * ---------------------------------------------------------------------- */

#define KA_EC_SVDP_DH 1
#define KA_EC_SVDP_DHC 2
#define KA_EC_SVDP_DH_PLAIN 3
#define KA_EC_SVDP_DHC_PLAIN 4
#define KA_EC_PACE_GM 5
#define KA_EC_SVDP_DH_PLAIN_XY 6
#define KA_DH_PLAIN 7
#define KA_XDH 8
#define KA_SM2 9
#define KA_SM2_CONF 10

/* the parameters of an SM2 key exchange, copied at init() */
struct sm2ka {
	bool initiator, conf_set;
	uint16_t len; /* of the shared key */
	uint8_t r[SS_ECP_MAX_BYTES]; /* the own ephemeral private key */
	uint8_t peer_r[2 * SS_ECP_MAX_BYTES + 1]; /* the other's ephemeral public key */
	uint8_t peer_r_len;
	uint8_t z_own[SS_SM2_HASH]; /* Z of this party */
	uint8_t peer_id[255];
	uint8_t peer_id_len;
	uint8_t conf[SS_SM2_HASH]; /* the other party's confirmation */
};

/* the longest shared key: it and two hashes in one answer */
#define SM2_KEY_MAX (SS_RSA_MAX_BYTES - 2 * SS_SM2_HASH)

static int ka_get_instance(ARGS)
{
	int8_t alg = (int8_t)a[0];
	struct jc_class *c = rt_class(vm, "jcre/KeyAgreementImpl");
	jc_ref o;

	if (alg < KA_EC_SVDP_DH || alg > KA_SM2_CONF || !c)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = jc_new_instance(vm, c, vm->caller_ctx);
	if (!o)
		return -1;
	jc_put_short(jc_obj(vm, o)->data + 2 * CE_ALG, alg);
	jc_put_short(jc_obj(vm, o)->data + 2 * CE_EXT, a[1] != 0);
	if (!jc_engine_of(vm, o, 0))
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int ka_init(ARGS)
{
	uint8_t *s = ce_state(vm, jc_arg_ref(a, 0));
	int8_t alg;
	struct jc_engine *e;
	struct jc_key k;
	bool ok;

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	alg = (int8_t)jc_get_short(s + 2 * CE_ALG);
	if (jc_init_key(vm, jc_arg_ref(a, 1), &k) < 0)
		return -1;
	if (alg == KA_SM2 || alg == KA_SM2_CONF)
		/* these need their parameters (init with an
		 * SM2KeyAgreementParameterSpec) */
		ok = false;
	else if (alg == KA_DH_PLAIN)
		ok = k.kind == JC_KK_DH_PRIVATE;
	else if (alg == KA_XDH)
		ok = k.kind == JC_KK_XEC_PRIVATE && ((k.named & 0x7FFF) == 259 || (k.named & 0x7FFF) == 516);
	else
		ok = k.kind == JC_KK_EC_PRIVATE || (k.kind == JC_KK_XEC_PRIVATE && (k.named & 0x7FFF) >= 4097);
	if (!ok)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!jc_key_initialized(&k))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	e = jc_engine_of(vm, jc_arg_ref(a, 0), 0);
	if (!e)
		return -1;
	e->init = true;
	e->key = k.ref;
	return 0;
}

/* a method of the applet's SM2KeyAgreementParameterSpec without arguments */
static int spec_call(struct jc_vm *vm, jc_ref spec, struct jc_class *iface, uint8_t token, jc_word *ret)
{
	struct jc_obj *o = jc_obj(vm, spec);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL;
	jc_word arg = (jc_word)spec;
	uint8_t caller = vm->caller_ctx;
	struct jc_target t;
	int rc;

	if (!c || jc_resolve_interface(vm, c, iface, token, &t) < 0)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	ret[0] = ret[1] = 0;
	rc = jc_invoke(vm, &t, &arg, 1, ret, o->ctx);
	vm->caller_ctx = caller;
	return rc;
}

/* a byte array of the spec (getInitiatorID(), ...): its bytes, -1 with an
 * exception, 0 with *data NULL for null */
static int spec_bytes(struct jc_vm *vm, jc_ref spec, struct jc_class *iface, uint8_t token, uint8_t **data,
		      uint16_t *len)
{
	jc_word ret[2];

	*data = NULL;
	*len = 0;
	if (spec_call(vm, spec, iface, token, ret) < 0)
		return -1;
	if (!ret[0])
		return 0;
	return jc_byte_array(vm, (jc_ref)ret[0], JC_ACC_READ, data, len, NULL);
}

/* tokens of SM2KeyAgreementParameterSpec */
enum {
	SPEC_INITIATOR_ID,
	SPEC_RESPONDER_ID,
	SPEC_IS_INITIATOR,
	SPEC_LENGTH,
	SPEC_EPH_PRIVATE,
	SPEC_EPH_PUBLIC,
	SPEC_CONFIRMATION
};

/* an initialized SM2 private key of a key exchange */
static int sm2_private(struct jc_vm *vm, jc_ref ref, struct jc_key *k)
{
	if (jc_init_key(vm, ref, k) < 0)
		return -1;
	if (k->kind != JC_KK_XEC_PRIVATE || (k->named & 0x7FFF) != JC_NP_SM2)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!jc_key_initialized(k))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	return 0;
}

/* the public point of an SM2 private key */
static void sm2_public(const struct ss_ecp_curve *c, const uint8_t *d, size_t dl, struct ss_ecp_point *p)
{
	struct ss_mpi s;

	ss_mpi_from_bytes(&s, d, dl);
	ss_ecp_mul(c, p, &s, NULL);
	ss_ct_memzero(&s, sizeof(s));
}

static int ka_init_sm2(struct jc_vm *vm, jc_ref obj, jc_ref key, jc_ref spec)
{
	struct jc_class *iface = jc_api_class(vm, SEC "SM2KeyAgreementParameterSpec");
	struct jc_obj *so = jc_obj(vm, spec);
	struct jc_class *sc = so ? jc_obj_class(vm, so) : NULL;
	struct jc_key k, eph;
	struct jc_engine *e;
	struct sm2ka st;
	struct ss_ecp_curve c;
	struct ss_ecp_point p;
	uint8_t *id, *pub, *conf, id_a[255], id_b[255];
	uint16_t la, lb, lp, lc;
	jc_word ret[2];
	int rc = -1;

	if (sm2_private(vm, key, &k) < 0)
		return -1;
	if (!spec)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!iface || !sc || !jc_class_implements(sc, iface))
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	memset(&st, 0, sizeof(st));
	if (spec_call(vm, spec, iface, SPEC_IS_INITIATOR, ret) < 0)
		return -1;
	st.initiator = ret[0] != 0;
	if (spec_call(vm, spec, iface, SPEC_LENGTH, ret) < 0)
		return -1;
	if ((int16_t)ret[0] <= 0 || (int16_t)ret[0] > SM2_KEY_MAX)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	st.len = (uint16_t)ret[0];
	if (spec_call(vm, spec, iface, SPEC_EPH_PRIVATE, ret) < 0 || sm2_private(vm, (jc_ref)ret[0], &eph) < 0)
		return -1;
	if (jc_key_ecp(vm, &k, &c) < 0)
		return -1;
	memcpy(st.r, eph.c[JC_KC_ENCODED], eph.len[JC_KC_ENCODED]);
	/* the identities, the other's ephemeral key, the confirmation; each
	 * copied before the next call, which may move the heap */
	if (spec_bytes(vm, spec, iface, SPEC_INITIATOR_ID, &id, &la) < 0)
		goto out;
	if (!id || la > sizeof(id_a)) {
		rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		goto out;
	}
	memcpy(id_a, id, la);
	if (spec_bytes(vm, spec, iface, SPEC_RESPONDER_ID, &id, &lb) < 0)
		goto out;
	if (!id || lb > sizeof(id_b)) {
		rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		goto out;
	}
	memcpy(id_b, id, lb);
	sm2_public(&c, k.c[JC_KC_ENCODED], k.len[JC_KC_ENCODED], &p);
	ss_sm2_z(&c, st.initiator ? id_a : id_b, st.initiator ? la : lb, &p, st.z_own);
	st.peer_id_len = (uint8_t)(st.initiator ? lb : la);
	memcpy(st.peer_id, st.initiator ? id_b : id_a, st.peer_id_len);
	if (spec_bytes(vm, spec, iface, SPEC_EPH_PUBLIC, &pub, &lp) < 0)
		goto out;
	if (!pub || lp > sizeof(st.peer_r) || ss_ecp_decode(&c, &p, pub, lp) < 0) {
		rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		goto out;
	}
	memcpy(st.peer_r, pub, lp);
	st.peer_r_len = (uint8_t)lp;
	if (spec_bytes(vm, spec, iface, SPEC_CONFIRMATION, &conf, &lc) < 0)
		goto out;
	if (conf) {
		if (lc != SS_SM2_HASH) {
			rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
			goto out;
		}
		memcpy(st.conf, conf, SS_SM2_HASH);
		st.conf_set = true;
	}
	e = jc_engine_of(vm, obj, sizeof(struct sm2ka));
	if (!e) {
		rc = jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		goto out;
	}
	memcpy(e->data, &st, sizeof(st));
	e->init = true;
	e->key = k.ref;
	rc = 0;
out:
	ss_ct_memzero(&st, sizeof(st));
	return rc;
}

/* the SM2 key exchange: the key, with the confirmations the own one (SA
 * or SB) and for the responder the one it expects from the initiator */
static int ka_sm2(struct jc_vm *vm, struct jc_engine *e, int8_t alg, const struct jc_key *k, const uint8_t *in,
		  size_t n, uint8_t *res, size_t *olen)
{
	struct sm2ka *st = (struct sm2ka *)e->data;
	struct ss_ecp_curve c;
	struct ss_ecp_point own_p, own_r, peer_p, peer_r;
	struct ss_mpi d, rr;
	struct ss_sm2_party party = { &d, &rr, &own_p, &own_r };
	uint8_t z_peer[SS_SM2_HASH], s_own[SS_SM2_HASH], s_peer[SS_SM2_HASH];
	int rc = 0;

	if (e->size < sizeof(struct sm2ka) || jc_key_ecp(vm, k, &c) < 0)
		return -1;
	if (ss_ecp_decode(&c, &peer_p, in, n) < 0 || ss_ecp_decode(&c, &peer_r, st->peer_r, st->peer_r_len) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	ss_sm2_z(&c, st->peer_id, st->peer_id_len, &peer_p, z_peer);
	ss_mpi_from_bytes(&d, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]);
	ss_mpi_from_bytes(&rr, st->r, c.len);
	ss_ecp_mul(&c, &own_p, &d, NULL);
	ss_ecp_mul(&c, &own_r, &rr, NULL);
	if (ss_sm2_exchange(&c, st->initiator, &party, &peer_p, &peer_r, st->initiator ? st->z_own : z_peer,
			    st->initiator ? z_peer : st->z_own, res, st->len, s_own, s_peer) < 0) {
		rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	} else if (alg == KA_SM2_CONF && st->conf_set && ss_ct_memcmp(s_peer, st->conf, SS_SM2_HASH) != 0) {
		/* the other party's confirmation does not hold */
		rc = jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	} else {
		*olen = st->len;
		if (alg == KA_SM2_CONF) {
			memcpy(res + *olen, s_own, SS_SM2_HASH);
			*olen += SS_SM2_HASH;
			if (!st->initiator) {
				memcpy(res + *olen, s_peer, SS_SM2_HASH);
				*olen += SS_SM2_HASH;
			}
		}
	}
	ss_ct_memzero(&d, sizeof(d));
	ss_ct_memzero(&rr, sizeof(rr));
	/* the next exchange needs init() again */
	e->init = false;
	memset(e->data, 0, e->size);
	return rc;
}

static int ka_init_spec(ARGS)
{
	uint8_t *s = ce_state(vm, jc_arg_ref(a, 0));
	int8_t alg;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	alg = (int8_t)jc_get_short(s + 2 * CE_ALG);
	if (alg == KA_SM2 || alg == KA_SM2_CONF) {
		(void)r;
		return ka_init_sm2(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 1), jc_arg_ref(a, 2));
	}
	if (jc_arg_ref(a, 2))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return ka_init(vm, a, r);
}

static int ka_algorithm(ARGS)
{
	return word_getter(vm, a, r, CE_ALG);
}

/* the secret of an EC key with a public point */
static int ka_ec(struct jc_vm *vm, int8_t alg, const struct jc_key *k, const uint8_t *pub, size_t plen, uint8_t *out,
		 size_t *olen)
{
	uint8_t res[2 * SS_ECP_MAX_BYTES + 1];
	struct ss_mpi s, h;
	size_t len;
	int n;

	if (k->kind == JC_KK_XEC_PRIVATE) {
		ss_mpi_from_bytes(&s, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]);
	} else {
		ss_mpi_from_bytes(&s, k->c[JC_KC_ECVAL], k->len[JC_KC_ECVAL]);
	}
	ss_mpi_set_u32(&h, (k->set & (1 << JC_KC_K)) ? (uint16_t)jc_get_short(k->c[JC_KC_K]) : 1);
	if ((alg == KA_EC_SVDP_DHC || alg == KA_EC_SVDP_DHC_PLAIN) && ss_mpi_mul(&s, &s, &h) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (k->f2m) {
		struct ss_ec2m_curve c;
		struct ss_ec2m_point p, q;

		if (jc_key_ec2m(vm, k, &c) < 0)
			return -1;
		if (ss_ec2m_decode(&c, &p, pub, plen) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		ss_ec2m_mul(&c, &q, &s, &p);
		n = ss_ec2m_encode(&c, &q, false, res);
		len = c.len;
	} else {
		struct ss_ecp_curve c;
		struct ss_ecp_point p, q;

		if (jc_key_ecp(vm, k, &c) < 0)
			return -1;
		if (ss_ecp_decode(&c, &p, pub, plen) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		ss_ecp_mul(&c, &q, &s, &p);
		n = ss_ecp_encode(&c, &q, false, res);
		len = c.len;
	}
	ss_ct_memzero(&s, sizeof(s));
	if (n < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	switch (alg) {
	case KA_EC_SVDP_DH:
	case KA_EC_SVDP_DHC:
		/* the SHA-1 of x */
		ss_hash(SS_HASH_SHA1, out, res + 1, len);
		*olen = 20;
		break;
	case KA_EC_SVDP_DH_PLAIN:
	case KA_EC_SVDP_DHC_PLAIN:
		memcpy(out, res + 1, len);
		*olen = len;
		break;
	default:
		memcpy(out, res, (size_t)n);
		*olen = (size_t)n;
		break;
	}
	ss_ct_memzero(res, sizeof(res));
	return 0;
}

/* PACE generic mapping (BSI TR-03110 A.3.4.1): G' = s G + H, the private
 * key s and H the input point */
static int ka_pace_gm(struct jc_vm *vm, const struct jc_key *k, const uint8_t *pub, size_t plen, uint8_t *out,
		      size_t *olen)
{
	struct ss_mpi s;
	int n;

	ss_mpi_from_bytes(&s, k->c[JC_KC_ECVAL], k->len[JC_KC_ECVAL]);
	if (k->f2m) {
		struct ss_ec2m_curve c;
		struct ss_ec2m_point h, g;

		if (jc_key_ec2m(vm, k, &c) < 0)
			return -1;
		if (ss_ec2m_decode(&c, &h, pub, plen) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		ss_ec2m_mul(&c, &g, &s, NULL);
		ss_ec2m_add(&c, &g, &g, &h);
		n = ss_ec2m_encode(&c, &g, false, out);
	} else {
		struct ss_ecp_curve c;
		struct ss_ecp_point h, g;

		if (jc_key_ecp(vm, k, &c) < 0)
			return -1;
		if (ss_ecp_decode(&c, &h, pub, plen) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		ss_ecp_mul(&c, &g, &s, NULL);
		ss_ecp_add(&c, &g, &g, &h);
		n = ss_ecp_encode(&c, &g, false, out);
	}
	ss_ct_memzero(&s, sizeof(s));
	if (n < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	*olen = (size_t)n;
	return 0;
}

static int ka_generate(ARGS)
{
	uint8_t *s = ce_state(vm, jc_arg_ref(a, 0)), *in, res[SS_RSA_MAX_BYTES];
	uint16_t il;
	struct jc_engine *e;
	struct jc_key k;
	int8_t alg;
	size_t olen = 0;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	alg = (int8_t)jc_get_short(s + 2 * CE_ALG);
	e = jc_engine_of(vm, jc_arg_ref(a, 0), 0);
	if (!e)
		return -1;
	if (jc_engine_key(vm, e, &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &in, &il, NULL) < 0)
		return -1;
	if (a[3] < 0 || a[2] < 0 || a[2] + a[3] > il)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	in += a[2];
	if (alg == KA_DH_PLAIN) {
		struct ss_mpi p, x, y, z, one;
		size_t plen = k.bits / 8;

		ss_mpi_from_bytes(&p, k.c[JC_KC_DP], k.len[JC_KC_DP]);
		ss_mpi_from_bytes(&x, k.c[JC_KC_DVAL], k.len[JC_KC_DVAL]);
		/* the public value has the length of the modulus */
		if ((size_t)a[3] != plen || ss_mpi_from_bytes(&y, in, (size_t)a[3]) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		ss_mpi_set_u32(&one, 1);
		ss_mpi_sub_u32(&z, &p, 1);
		/* 1 < y < p - 1 */
		if (ss_mpi_cmp(&y, &one) <= 0 || ss_mpi_cmp(&y, &z) >= 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		if (ss_mpi_mod_exp(&z, &y, &x, &p) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		ss_mpi_to_bytes(&z, res, plen);
		olen = plen;
		ss_ct_memzero(&x, sizeof(x));
	} else if (alg == KA_XDH) {
		size_t n = (k.named & 0x7FFF) == 259 ? SS_X25519_LEN : SS_X448_LEN;
		bool ok;

		if ((size_t)a[3] != n)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		ok = n == SS_X25519_LEN ? ss_x25519(res, k.c[JC_KC_ENCODED], in) : ss_x448(res, k.c[JC_KC_ENCODED], in);
		if (!ok)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		olen = n;
	} else if (alg == KA_EC_PACE_GM) {
		if (ka_pace_gm(vm, &k, in, (size_t)a[3], res, &olen) < 0)
			return -1;
	} else if (alg == KA_SM2 || alg == KA_SM2_CONF) {
		if (ka_sm2(vm, e, alg, &k, in, (size_t)a[3], res, &olen) < 0)
			return -1;
	} else if (ka_ec(vm, alg, &k, in, (size_t)a[3], res, &olen) < 0) {
		return -1;
	}
	{
		uint8_t *out;
		uint16_t ol;
		struct jc_obj *o;

		if (jc_byte_array(vm, jc_arg_ref(a, 4), JC_ACC_WRITE, &out, &ol, &o) < 0)
			return -1;
		if (a[5] < 0 || a[5] + (int32_t)olen > ol)
			return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
		if (jc_heap_write(vm, o, out + a[5], res, olen, false) < 0)
			return -1;
	}
	ss_ct_memzero(res, sizeof(res));
	r[0] = (jc_word)olen;
	return 0;
}

/* ------------------------------------------------------------------------
 * Classes and table
 * ---------------------------------------------------------------------- */

static const struct jc_api_method m_cipher[] = {
	{ 1, 0, "doFinal([BSS[BS)S" },
	{ 2, 0, "getAlgorithm()B" },
	{ 3, 0, "init(Ljavacard/security/Key;B)V" },
	{ 4, 0, "init(Ljavacard/security/Key;B[BSS)V" },
	{ 5, 0, "update([BSS[BS)S" },
	{ 6, 0, "getCipherAlgorithm()B" },
	{ 7, 0, "getPaddingAlgorithm()B" },
};
const struct jc_hidden_def jc_hidden_cipher = { "jcre/CipherImpl", CRY "Cipher", { NULL }, 8, 7, m_cipher };

static const struct jc_api_method m_aead[] = {
	{ 1, 0, "doFinal([BSS[BS)S" },
	{ 2, 0, "getAlgorithm()B" },
	{ 3, 0, "init(Ljavacard/security/Key;B)V" },
	{ 4, 0, "init(Ljavacard/security/Key;B[BSS)V" },
	{ 5, 0, "update([BSS[BS)S" },
	{ 6, 0, "getCipherAlgorithm()B" },
	{ 7, 0, "getPaddingAlgorithm()B" },
	{ 8, 0, "init(Ljavacard/security/Key;B[BSSSSS)V" },
	{ 9, 0, "updateAAD([BSS)V" },
	{ 10, 0, "retrieveTag([BSS)S" },
	{ 11, 0, "verifyTag([BSSS)Z" },
};
const struct jc_hidden_def jc_hidden_aead = { "jcre/AEADCipherImpl", CRY "AEADCipher", { NULL }, 12, 11, m_aead };

static const struct jc_api_method m_ka[] = {
	{ 1, 0, "init(Ljavacard/security/PrivateKey;)V" },
	{ 2, 0, "getAlgorithm()B" },
	{ 3, 0, "generateSecret([BSS[BS)S" },
	{ 4, 0, "init(Ljavacard/security/PrivateKey;Ljavacard/security/AlgorithmParameterSpec;)V" },
};
const struct jc_hidden_def jc_hidden_ka = { "jcre/KeyAgreementImpl", SEC "KeyAgreement", { NULL }, 5, 4, m_ka };

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}
#define CIPHER_METHODS(c)                                                                                             \
	N(c, "doFinal([BSS[BS)S", cipher_final), N(c, "getAlgorithm()B", cipher_algorithm),                           \
		N(c, "init(Ljavacard/security/Key;B)V", cipher_init),                                                 \
		N(c, "init(Ljavacard/security/Key;B[BSS)V", cipher_init_iv), N(c, "update([BSS[BS)S", cipher_update), \
		N(c, "getCipherAlgorithm()B", cipher_cipher_alg), N(c, "getPaddingAlgorithm()B", cipher_pad_alg)

const struct jc_native jc_natives_cipher[] = {
	N(CRY "Cipher", "getInstance(BZ)Ljavacardx/crypto/Cipher;", cipher_get_instance),
	N(CRY "Cipher", "getInstance(BBZ)Ljavacardx/crypto/Cipher;", cipher_get_instance2),
	{ "jcre/CipherImpl", NULL, jc_no_new, CE_CELLS, 0, 0 },
	CIPHER_METHODS("jcre/CipherImpl"),
	{ CRY "Cipher$OneShot", NULL, jc_no_new, CE_CELLS, 0, 0 },
	N(CRY "Cipher$OneShot", "open(BB)Ljavacardx/crypto/Cipher$OneShot;", cipher_os_open),
	CIPHER_METHODS(CRY "Cipher$OneShot"),
	N(CRY "Cipher$OneShot", "close()V", jc_oneshot_close),
	{ "jcre/AEADCipherImpl", NULL, jc_no_new, CE_CELLS, 0, 0 },
	N("jcre/AEADCipherImpl", "doFinal([BSS[BS)S", cipher_final),
	N("jcre/AEADCipherImpl", "getAlgorithm()B", cipher_algorithm),
	N("jcre/AEADCipherImpl", "init(Ljavacard/security/Key;B)V", aead_init2),
	N("jcre/AEADCipherImpl", "init(Ljavacard/security/Key;B[BSS)V", aead_init5),
	N("jcre/AEADCipherImpl", "update([BSS[BS)S", cipher_update),
	N("jcre/AEADCipherImpl", "getCipherAlgorithm()B", cipher_cipher_alg),
	N("jcre/AEADCipherImpl", "getPaddingAlgorithm()B", cipher_pad_alg),
	N("jcre/AEADCipherImpl", "init(Ljavacard/security/Key;B[BSSSSS)V", aead_init8),
	N("jcre/AEADCipherImpl", "updateAAD([BSS)V", aead_update_aad),
	N("jcre/AEADCipherImpl", "retrieveTag([BSS)S", aead_retrieve_tag),
	N("jcre/AEADCipherImpl", "verifyTag([BSSS)Z", aead_verify_tag),
	N(SEC "KeyAgreement", "getInstance(BZ)Ljavacard/security/KeyAgreement;", ka_get_instance),
	{ "jcre/KeyAgreementImpl", NULL, jc_no_new, CE_CELLS, 0, 0 },
	N("jcre/KeyAgreementImpl", "init(Ljavacard/security/PrivateKey;)V", ka_init),
	N("jcre/KeyAgreementImpl", "getAlgorithm()B", ka_algorithm),
	N("jcre/KeyAgreementImpl", "generateSecret([BSS[BS)S", ka_generate),
	N("jcre/KeyAgreementImpl", "init(Ljavacard/security/PrivateKey;Ljavacard/security/AlgorithmParameterSpec;)V",
	  ka_init_spec),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
