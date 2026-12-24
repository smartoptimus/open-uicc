/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * javacard.security.Signature, SignatureMessageRecovery and
 * Signature.OneShot.
 *
 * MACs: the CBC-MAC of Triple DES (ISO/IEC 9797-1 algorithm 1, padding
 * methods 1 and 2 and PKCS #5), algorithm 3 of ISO/IEC 9797-1 with a
 * two-key Triple DES key, the CBC-MAC of AES, AES-CMAC (NIST SP 800-38B),
 * HMAC (RFC 2104). Signatures: RSA with PKCS #1 v1.5 and PSS (RFC 8017; the
 * salt as long as the digest), ISO/IEC 9796-2 scheme 1 (with and without
 * message recovery); DSA (FIPS 186-4) and ECDSA (ANSI X9.62, SEC 1 4.1) in
 * DER or plain r || s; EdDSA (RFC 8032); the CBC-MAC of SM4 and SM2
 * signatures (GM/T 0003.2-2012) with SM3 over Z || M, Z of the default
 * identity of GM/T 0009-2012 ("1234567812345678"), r and s in DER. What is
 * refused and how follows the reference implementation, the Oracle Java
 * Card simulator.
 */

#include <string.h>
#include <open-uicc/softsim/mem.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_ec2m.h"
#include "crypto/ss_ecp.h"
#include "crypto/ss_ed.h"
#include "crypto/ss_hash.h"
#include "crypto/ss_rsa.h"
#include "crypto/ss_sm2.h"
#include "jc_crypto.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define SEC "javacard/security/"

/* Signature constants */
#define S_DES_MAC8 2
#define S_RSA 3
#define S_DSA 4
#define S_ECDSA 5
#define S_AES_MAC128 6
#define S_HMAC 7
#define S_ECDSA_PLAIN 9
#define S_AES_CMAC128 10
#define S_SM2 11
#define S_SM4_MAC128 12
#define S_EDDSA 13
#define S_ED25519 15
#define S_ED448 16

#define P_NULL 0
#define P_NOPAD 1
#define P_M1 2
#define P_M2 3
#define P_M2_ALG3 5
#define P_PKCS5 6
#define P_PKCS1 7
#define P_PSS 8
#define P_ISO9796 10
#define P_ISO9796_MR 11
#define P_PSS_EXT 23
#define P_ISO9796_MR_OPT2 25

#define MODE_SIGN 1
#define MODE_VERIFY 2

/* the engine's state words */
enum { SG_ALG, SG_EXT, SG_MD, SG_CIPHER, SG_PAD, SG_CELLS };

static const struct {
	int8_t alg;
	uint8_t md, cipher, pad;
} sig_algs[] = {
	{ 2, 0, S_DES_MAC8, P_NOPAD },
	{ 4, 0, S_DES_MAC8, P_M1 },
	{ 6, 0, S_DES_MAC8, P_M2 },
	{ 8, 0, S_DES_MAC8, P_PKCS5 },
	{ 9, 1, S_RSA, P_ISO9796 },
	{ 10, 1, S_RSA, P_PKCS1 },
	{ 11, 2, S_RSA, P_PKCS1 },
	{ 13, 3, S_RSA, P_PKCS1 },
	{ 14, 1, S_DSA, P_NULL },
	{ 17, 1, S_ECDSA, P_NULL },
	{ 18, 0, S_AES_MAC128, P_NOPAD },
	{ 20, 0, S_DES_MAC8, P_M2_ALG3 },
	{ 21, 1, S_RSA, P_PSS },
	{ 24, 1, S_HMAC, P_NULL },
	{ 25, 4, S_HMAC, P_NULL },
	{ 26, 5, S_HMAC, P_NULL },
	{ 27, 6, S_HMAC, P_NULL },
	{ 30, 1, S_RSA, P_ISO9796_MR },
	{ 33, 4, S_ECDSA, P_NULL },
	{ 34, 5, S_ECDSA, P_NULL },
	{ 37, 7, S_ECDSA, P_NULL },
	{ 38, 6, S_ECDSA, P_NULL },
	{ 39, 7, S_RSA, P_PKCS1 },
	{ 40, 4, S_RSA, P_PKCS1 },
	{ 41, 5, S_RSA, P_PKCS1 },
	{ 42, 6, S_RSA, P_PKCS1 },
	{ 43, 7, S_RSA, P_PSS },
	{ 44, 4, S_RSA, P_PSS },
	{ 45, 5, S_RSA, P_PSS },
	{ 46, 6, S_RSA, P_PSS },
	{ 49, 0, S_AES_CMAC128, P_M2 },
	/* the three-argument getInstance() only */
	{ 0, 0, S_EDDSA, P_NULL },
	{ 0, 0, S_ED25519, P_NULL },
	{ 0, 0, S_ED448, P_NULL },
	{ 0, 1, S_RSA, P_PSS_EXT },
	{ 0, 4, S_RSA, P_PSS_EXT },
	{ 0, 5, S_RSA, P_PSS_EXT },
	{ 0, 6, S_RSA, P_PSS_EXT },
	{ 0, 7, S_RSA, P_PSS_EXT },
	{ 0, 1, S_RSA, P_ISO9796_MR_OPT2 },
	{ 0, 4, S_DSA, P_NULL },
	{ 0, 7, S_DSA, P_NULL },
	{ 0, 1, S_ECDSA_PLAIN, P_NULL },
	{ 0, 4, S_ECDSA_PLAIN, P_NULL },
	{ 0, 5, S_ECDSA_PLAIN, P_NULL },
	{ 0, 6, S_ECDSA_PLAIN, P_NULL },
	{ 0, 7, S_ECDSA_PLAIN, P_NULL },
	{ 0, 12, S_SM2, P_NULL },
	{ 0, 0, S_SM4_MAC128, P_NOPAD },
	{ 0, 0, S_SM4_MAC128, P_M1 },
	{ 0, 0, S_SM4_MAC128, P_M2 },
	{ 0, 0, S_SM4_MAC128, P_PKCS5 },
};

#define N_SIG_ALGS (sizeof(sig_algs) / sizeof(sig_algs[0]))

static uint8_t *sg_state(struct jc_vm *vm, jc_ref r)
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

static jc_ref new_sig(struct jc_vm *vm, unsigned int i, bool ext, bool oneshot)
{
	const char *cls = oneshot ? SEC "Signature$OneShot" : "jcre/SignatureImpl";
	struct jc_class *c = rt_class(vm, cls);
	uint8_t *s;
	jc_ref o;

	if (!c)
		return (jc_ref)(jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM) & 0);
	o = jc_new_instance(vm, c, oneshot ? JC_CTX_JCRE : vm->caller_ctx);
	if (!o)
		return 0;
	s = jc_obj(vm, o)->data;
	jc_put_short(s + 2 * SG_ALG, sig_algs[i].alg);
	jc_put_short(s + 2 * SG_EXT, ext);
	jc_put_short(s + 2 * SG_MD, sig_algs[i].md);
	jc_put_short(s + 2 * SG_CIPHER, sig_algs[i].cipher);
	jc_put_short(s + 2 * SG_PAD, sig_algs[i].pad);
	if (oneshot)
		vm->objs[o].flags |= JC_OF_TEMP_ENTRY;
	if (!jc_engine_of(vm, o, 0))
		return 0;
	return o;
}

static int sig_get_instance(ARGS)
{
	int8_t alg = (int8_t)a[0];
	unsigned int i;
	jc_ref o;

	for (i = 0; i < N_SIG_ALGS; i++) {
		if (!alg || sig_algs[i].alg != alg)
			continue;
		o = new_sig(vm, i, a[1] != 0, false);
		if (!o)
			return -1;
		r[0] = (jc_word)o;
		return 0;
	}
	return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
}

static int sig_find3(uint8_t md, uint8_t cipher, uint8_t pad, unsigned int *idx)
{
	unsigned int i;

	for (i = 0; i < N_SIG_ALGS; i++) {
		if (sig_algs[i].md == md && sig_algs[i].cipher == cipher && sig_algs[i].pad == pad) {
			*idx = i;
			return 0;
		}
	}
	/* AES-CMAC also with no padding stated */
	return -1;
}

static int sig_get_instance3(ARGS)
{
	unsigned int i;
	jc_ref o;

	if (sig_find3((uint8_t)a[0], (uint8_t)a[1], (uint8_t)a[2], &i) < 0)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = new_sig(vm, i, a[3] != 0, false);
	if (!o)
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int sig_os_open(ARGS)
{
	unsigned int i;
	jc_ref o;

	if (sig_find3((uint8_t)a[0], (uint8_t)a[1], (uint8_t)a[2], &i) < 0)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = new_sig(vm, i, false, true);
	if (!o)
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int word_getter(struct jc_vm *vm, jc_word *a, jc_word *r, int cell)
{
	uint8_t *s = sg_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = (int8_t)jc_get_short(s + 2 * cell);
	return 0;
}

static int sig_algorithm(ARGS)
{
	return word_getter(vm, a, r, SG_ALG);
}

static int sig_md_alg(ARGS)
{
	return word_getter(vm, a, r, SG_MD);
}

static int sig_cipher_alg(ARGS)
{
	return word_getter(vm, a, r, SG_CIPHER);
}

static int sig_pad_alg(ARGS)
{
	uint8_t *s = sg_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	/* option 2 of scheme 1 shows no padding, as the reference
	 * implementation */
	r[0] = jc_get_short(s + 2 * SG_PAD) == P_ISO9796_MR_OPT2 ? 0 : (int8_t)jc_get_short(s + 2 * SG_PAD);
	return 0;
}

/* ------------------------------------------------------------------------
 * State
 * ---------------------------------------------------------------------- */

struct sstate {
	uint8_t md, cipher, pad;
	bool hashing;
	struct ss_hash h; /* the message digest, or HMAC's inner one */
	struct ss_hash outer;
	uint8_t iv[16], chain[16], buf[16];
	uint8_t blen;
	bool any; /* a block went through the MAC */
	uint16_t salt; /* PSS */
	/* message recovery: the recovered message */
	uint16_t rec_len;
	bool rec_full;
	uint8_t rec[SS_RSA_MAX_BYTES];
	/* SM2: Z of the signer */
	uint8_t z[SS_SM2_HASH];
	/* EdDSA: the message */
	uint16_t mlen;
	uint8_t msg[];
};

#define MSG_MAX 2048

static int st_get(struct jc_vm *vm, jc_ref obj, struct jc_engine **e, struct sstate **st)
{
	uint8_t *s = sg_state(vm, obj);
	size_t size;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	size = sizeof(struct sstate);
	if (jc_get_short(s + 2 * SG_CIPHER) == S_EDDSA || jc_get_short(s + 2 * SG_CIPHER) == S_ED25519 ||
	    jc_get_short(s + 2 * SG_CIPHER) == S_ED448)
		size += MSG_MAX;
	*e = jc_engine_of(vm, obj, size);
	if (!*e)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	*st = (struct sstate *)(*e)->data;
	(*st)->md = (uint8_t)jc_get_short(s + 2 * SG_MD);
	(*st)->cipher = (uint8_t)jc_get_short(s + 2 * SG_CIPHER);
	(*st)->pad = (uint8_t)jc_get_short(s + 2 * SG_PAD);
	return 0;
}

static bool is_mac(uint8_t cipher)
{
	return cipher == S_DES_MAC8 || cipher == S_AES_MAC128 || cipher == S_AES_CMAC128 || cipher == S_HMAC ||
	       cipher == S_SM4_MAC128;
}

static bool is_eddsa(uint8_t cipher)
{
	return cipher == S_EDDSA || cipher == S_ED25519 || cipher == S_ED448;
}

static enum ss_hash_alg md_of(const struct sstate *st)
{
	enum ss_hash_alg h = SS_HASH_SHA1;

	jc_md_alg(st->md, &h);
	return h;
}

static bool key_fits(const struct sstate *st, const struct jc_key *k, int8_t mode)
{
	switch (st->cipher) {
	case S_DES_MAC8:
		if (st->pad == P_M2_ALG3)
			return k->kind == JC_KK_DES && k->bits == 128;
		return k->kind == JC_KK_DES;
	case S_AES_MAC128:
		return k->kind == JC_KK_AES && k->bits <= 256;
	case S_SM4_MAC128:
		return k->kind == JC_KK_SM4;
	case S_SM2:
		return (mode == MODE_SIGN ? k->kind == JC_KK_XEC_PRIVATE : k->kind == JC_KK_XEC_PUBLIC) &&
		       (k->named & 0x7FFF) == JC_NP_SM2;
	case S_AES_CMAC128:
		return k->kind == JC_KK_AES && (k->bits == 128 || k->bits == 256);
	case S_HMAC:
		return k->kind == JC_KK_HMAC;
	case S_RSA:
		return mode == MODE_SIGN ? k->kind == JC_KK_RSA_PRIVATE || k->kind == JC_KK_RSA_CRT :
					   k->kind == JC_KK_RSA_PUBLIC;
	case S_DSA:
		return mode == MODE_SIGN ? k->kind == JC_KK_DSA_PRIVATE : k->kind == JC_KK_DSA_PUBLIC;
	case S_ECDSA:
	case S_ECDSA_PLAIN:
		if (k->kind == JC_KK_XEC_PRIVATE || k->kind == JC_KK_XEC_PUBLIC)
			return (k->named & 0x7FFF) >= 4097 && (mode == MODE_SIGN) == (k->kind == JC_KK_XEC_PRIVATE);
		return mode == MODE_SIGN ? k->kind == JC_KK_EC_PRIVATE : k->kind == JC_KK_EC_PUBLIC;
	default: {
		uint16_t named = k->named & 0x7FFF;

		if ((mode == MODE_SIGN) != (k->kind == JC_KK_XEC_PRIVATE) ||
		    (k->kind != JC_KK_XEC_PRIVATE && k->kind != JC_KK_XEC_PUBLIC))
			return false;
		if (st->cipher == S_ED25519)
			return named == 257;
		if (st->cipher == S_ED448)
			return named == 514;
		return named == 257 || named == 514;
	}
	}
}

static void mac_reset(struct sstate *st, const struct jc_key *k)
{
	memcpy(st->chain, st->iv, sizeof(st->chain));
	st->blen = 0;
	st->any = false;
	if (st->cipher == S_HMAC)
		ss_hmac_init((struct ss_hmac *)&st->h, md_of(st), k->c[JC_KC_KEY], k->len[JC_KC_KEY]);
}

/* the digest of a new message: SM2 hashes Z || M */
static void hash_start(struct sstate *st)
{
	ss_hash_init(&st->h, md_of(st));
	if (st->cipher == S_SM2)
		ss_hash_update(&st->h, st->z, SS_SM2_HASH);
}

static void sig_restart(struct sstate *st, const struct jc_key *k)
{
	if (is_mac(st->cipher)) {
		mac_reset(st, k);
	} else {
		hash_start(st);
		st->mlen = 0;
	}
	st->hashing = true;
}

/* SM2: Z of the default identity and the signer's public key */
static int sm2_z(struct jc_vm *vm, const struct jc_key *k, uint8_t z[SS_SM2_HASH])
{
	struct ss_ecp_curve c;
	struct ss_ecp_point p;

	if (jc_key_ecp(vm, k, &c) < 0)
		return -1;
	if (k->kind == JC_KK_XEC_PRIVATE) {
		struct ss_mpi d;

		ss_mpi_from_bytes(&d, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]);
		ss_ecp_mul(&c, &p, &d, NULL);
		ss_ct_memzero(&d, sizeof(d));
	} else if (ss_ecp_decode(&c, &p, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]) < 0) {
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	}
	return ss_sm2_z(&c, ss_sm2_default_id, sizeof(ss_sm2_default_id), &p, z);
}

static int sig_init_common(struct jc_vm *vm, jc_ref obj, jc_ref key, int8_t mode, const uint8_t *param, int16_t plen,
			   bool have_param)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;

	if (st_get(vm, obj, &e, &st) < 0 || jc_init_key(vm, key, &k) < 0)
		return -1;
	if (mode != MODE_SIGN && mode != MODE_VERIFY)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!key_fits(st, &k, mode))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!jc_key_initialized(&k))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	memset(st->iv, 0, sizeof(st->iv));
	st->salt = (uint16_t)ss_hash_len(md_of(st));
	if (have_param) {
		size_t bs = k.kind == JC_KK_DES ? 8 : 16;

		if (st->cipher == S_DES_MAC8 || st->cipher == S_AES_MAC128 || st->cipher == S_SM4_MAC128) {
			if ((size_t)plen != bs)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
			memcpy(st->iv, param, bs);
		} else if (st->pad == P_PSS_EXT) {
			/* the salt length (two bytes) */
			if (plen != 2)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
			st->salt = (uint16_t)(param[0] << 8 | param[1]);
		} else {
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		}
	} else if (st->pad == P_PSS_EXT) {
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	}
	if (st->cipher == S_SM2 && sm2_z(vm, &k, st->z) < 0)
		return -1;
	e->init = true;
	e->mode = (uint8_t)mode;
	e->key = key;
	st->rec_len = 0;
	st->rec_full = false;
	sig_restart(st, &k);
	return 0;
}

static int sig_init(ARGS)
{
	(void)r;
	return sig_init_common(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 1), (int8_t)a[2], NULL, 0, false);
}

static int sig_init_param(ARGS)
{
	uint8_t *buf, p[16];
	uint16_t blen;

	(void)r;
	if (jc_byte_array(vm, jc_arg_ref(a, 3), JC_ACC_READ, &buf, &blen, NULL) < 0)
		return -1;
	if (a[5] < 0 || a[4] < 0 || a[4] + a[5] > blen)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	memset(p, 0, sizeof(p));
	memcpy(p, buf + a[4], a[5] > 16 ? 16 : (size_t)a[5]);
	return sig_init_common(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 1), (int8_t)a[2], p, a[5], true);
}

static int st_key(struct jc_vm *vm, struct jc_engine *e, struct jc_key *k)
{
	return jc_engine_key(vm, e, k);
}

/* ------------------------------------------------------------------------
 * MACs
 * ---------------------------------------------------------------------- */

static void mac_block(const struct jc_blk *b, struct sstate *st, const struct jc_key *k, const uint8_t *in)
{
	size_t bs = k->kind == JC_KK_DES ? 8 : 16, i;
	uint8_t t[16];

	for (i = 0; i < bs; i++)
		t[i] = st->chain[i] ^ in[i];
	if (st->pad == P_M2_ALG3) {
		/* single DES with the first key but for the last block */
		struct jc_key k1 = *k;
		struct jc_blk bb;

		jc_blk_setup(&bb, &k1, 8);
		jc_blk_crypt(&bb, false, t, st->chain);
		ss_ct_memzero(&bb, sizeof(bb));
	} else {
		jc_blk_crypt(b, false, t, st->chain);
	}
	st->any = true;
}

static int mac_update(struct sstate *st, const struct jc_key *k, const uint8_t *in, size_t n)
{
	size_t bs = k->kind == JC_KK_DES ? 8 : 16;
	struct jc_blk b;

	if (st->cipher == S_HMAC) {
		ss_hmac_update((struct ss_hmac *)&st->h, in, n);
		return 0;
	}
	if (jc_blk_setup(&b, k, 0) < 0)
		return -1;
	/* keep the last block back: CMAC and the padding need it */
	while (n > 0) {
		size_t take = bs - st->blen;

		if (st->blen == bs) {
			mac_block(&b, st, k, st->buf);
			st->blen = 0;
			continue;
		}
		if (take > n)
			take = n;
		memcpy(st->buf + st->blen, in, take);
		st->blen = (uint8_t)(st->blen + take);
		in += take;
		n -= take;
	}
	ss_ct_memzero(&b, sizeof(b));
	return 0;
}

/* the MAC of what was given; mac (its length) */
static int mac_final(struct jc_vm *vm, struct sstate *st, const struct jc_key *k, uint8_t *mac, size_t *len)
{
	size_t bs = k->kind == JC_KK_DES ? 8 : 16, i;
	struct jc_blk b;
	uint8_t last[16];

	if (st->cipher == S_HMAC) {
		ss_hmac_final((struct ss_hmac *)&st->h, mac);
		*len = ss_hash_len(md_of(st));
		return 0;
	}
	if (jc_blk_setup(&b, k, 0) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (st->cipher == S_AES_CMAC128) {
		/* the last block with K1 if complete, else padded with K2
		 * (SP 800-38B 6.2) */
		uint8_t k1[16], k2[16], z[16];
		int j;
		uint8_t c;

		memset(z, 0, 16);
		jc_blk_crypt(&b, false, z, k1);
		c = k1[0] >> 7;
		for (j = 0; j < 15; j++)
			k1[j] = (uint8_t)(k1[j] << 1 | k1[j + 1] >> 7);
		k1[15] = (uint8_t)(k1[15] << 1);
		if (c)
			k1[15] ^= 0x87;
		c = k1[0] >> 7;
		for (j = 0; j < 15; j++)
			k2[j] = (uint8_t)(k1[j] << 1 | k1[j + 1] >> 7);
		k2[15] = (uint8_t)(k1[15] << 1);
		if (c)
			k2[15] ^= 0x87;
		if (st->blen == 16) {
			for (i = 0; i < 16; i++)
				last[i] = st->buf[i] ^ k1[i];
		} else {
			memcpy(last, st->buf, st->blen);
			last[st->blen] = 0x80;
			memset(last + st->blen + 1, 0, 15 - st->blen);
			for (i = 0; i < 16; i++)
				last[i] ^= k2[i];
		}
		mac_block(&b, st, k, last);
		memcpy(mac, st->chain, 16);
		*len = 16;
		ss_ct_memzero(&b, sizeof(b));
		return 0;
	}
	/* the padding of the last block */
	switch (st->pad) {
	case P_NOPAD:
		if (st->blen != bs) {
			ss_ct_memzero(&b, sizeof(b));
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		}
		mac_block(&b, st, k, st->buf);
		break;
	case P_M1:
		if (st->blen < bs || !st->any) {
			memset(st->buf + st->blen, 0, bs - st->blen);
			if (st->blen || !st->any)
				mac_block(&b, st, k, st->buf);
		} else {
			mac_block(&b, st, k, st->buf);
		}
		break;
	case P_PKCS5:
	case P_M2:
	case P_M2_ALG3: {
		uint8_t pad[16];
		size_t n = st->blen;

		if (n == bs) {
			mac_block(&b, st, k, st->buf);
			n = 0;
		}
		if (st->pad == P_PKCS5) {
			memset(pad, (int)(bs - n), bs);
		} else {
			memset(pad, 0, bs);
			pad[n] = 0x80;
		}
		memcpy(pad, st->buf, n);
		if (st->pad == P_M2_ALG3) {
			/* the last block with the whole Triple DES key */
			uint8_t t[16];

			for (i = 0; i < bs; i++)
				t[i] = st->chain[i] ^ pad[i];
			jc_blk_crypt(&b, false, t, st->chain);
		} else {
			mac_block(&b, st, k, pad);
		}
		break;
	}
	}
	memcpy(mac, st->chain, bs);
	*len = bs;
	ss_ct_memzero(&b, sizeof(b));
	return 0;
}

/* ------------------------------------------------------------------------
 * The public key signatures
 * ---------------------------------------------------------------------- */

/* the DER of SEQUENCE { INTEGER r, INTEGER s } */
static size_t der_int(uint8_t *out, const struct ss_mpi *v)
{
	uint8_t b[SS_ECP_MAX_BYTES + 2];
	size_t n = ss_mpi_bytes(v), o = 0;

	if (!n)
		n = 1;
	ss_mpi_to_bytes(v, b + 1, n);
	b[0] = 0;
	out[o++] = 0x02;
	if (b[1] & 0x80) {
		out[o++] = (uint8_t)(n + 1);
		memcpy(out + o, b, n + 1);
		return o + n + 1;
	}
	out[o++] = (uint8_t)n;
	memcpy(out + o, b + 1, n);
	return o + n;
}

static size_t der_sig(uint8_t *out, const struct ss_mpi *r, const struct ss_mpi *s)
{
	uint8_t body[2 * SS_ECP_MAX_BYTES + 8];
	size_t n = der_int(body, r), o = 0;

	n += der_int(body + n, s);
	out[o++] = 0x30;
	if (n >= 0x80)
		out[o++] = 0x81;
	out[o++] = (uint8_t)n;
	memcpy(out + o, body, n);
	return o + n;
}

static int der_parse_int(const uint8_t **p, const uint8_t *end, struct ss_mpi *v)
{
	size_t len;

	if (end - *p < 2 || (*p)[0] != 0x02)
		return -1;
	len = (*p)[1];
	*p += 2;
	if (len == 0 || len > (size_t)(end - *p) || ((*p)[0] & 0x80))
		return -1;
	if (len > 1 && (*p)[0] == 0 && !((*p)[1] & 0x80))
		return -1;
	if (ss_mpi_from_bytes(v, *p, len) < 0)
		return -1;
	*p += len;
	return 0;
}

static int der_parse(const uint8_t *sig, size_t n, struct ss_mpi *r, struct ss_mpi *s)
{
	const uint8_t *p = sig, *end = sig + n;
	size_t len;

	if (n < 2 || p[0] != 0x30)
		return -1;
	if (p[1] == 0x81) {
		if (n < 3 || p[2] < 0x80)
			return -1;
		len = p[2];
		p += 3;
	} else {
		len = p[1];
		p += 2;
	}
	if (len != (size_t)(end - p))
		return -1;
	if (der_parse_int(&p, end, r) < 0 || der_parse_int(&p, end, s) < 0 || p != end)
		return -1;
	return 0;
}

/* the leftmost bits of a digest as an integer (bits of the order) */
static void hash_int(struct ss_mpi *e, const uint8_t *h, size_t hl, size_t nbits)
{
	ss_mpi_from_bytes(e, h, hl);
	if (hl * 8 > nbits)
		ss_mpi_shr(e, e, hl * 8 - nbits);
}

/* the EC group of a key: a prime or a binary curve */
struct group {
	bool f2m;
	struct ss_ecp_curve p;
	struct ss_ec2m_curve b;
	const struct ss_mpi *n;
};

static int group_of(struct jc_vm *vm, const struct jc_key *k, struct group *g)
{
	g->f2m = k->f2m;
	if (g->f2m) {
		if (jc_key_ec2m(vm, k, &g->b) < 0)
			return -1;
		g->n = &g->b.n;
	} else {
		if (jc_key_ecp(vm, k, &g->p) < 0)
			return -1;
		g->n = &g->p.n;
	}
	return 0;
}

/* x of k G (or k G + l Q with q given) mod n */
static int group_x(struct group *g, const struct ss_mpi *k, const struct ss_mpi *l, const uint8_t *q, size_t ql,
		   struct ss_mpi *x)
{
	uint8_t enc[2 * SS_ECP_MAX_BYTES + 80];
	int n;

	if (g->f2m) {
		struct ss_ec2m_point p1, p2;

		ss_ec2m_mul(&g->b, &p1, k, NULL);
		if (l) {
			if (ss_ec2m_decode(&g->b, &p2, q, ql) < 0)
				return -1;
			ss_ec2m_mul(&g->b, &p2, l, &p2);
			ss_ec2m_add(&g->b, &p1, &p1, &p2);
		}
		n = ss_ec2m_encode(&g->b, &p1, false, enc);
		if (n < 0)
			return -1;
		ss_mpi_from_bytes(x, enc + 1, g->b.len);
	} else {
		struct ss_ecp_point p1, p2;

		ss_ecp_mul(&g->p, &p1, k, NULL);
		if (l) {
			if (ss_ecp_decode(&g->p, &p2, q, ql) < 0)
				return -1;
			ss_ecp_mul(&g->p, &p2, l, &p2);
			ss_ecp_add(&g->p, &p1, &p1, &p2);
		}
		n = ss_ecp_encode(&g->p, &p1, false, enc);
		if (n < 0)
			return -1;
		ss_mpi_from_bytes(x, enc + 1, g->p.len);
	}
	return ss_mpi_mod(x, x, g->n);
}

/* ECDSA (SEC 1 4.1.3, 4.1.4) and DSA (FIPS 186-4 4.6, 4.7) of a digest;
 * sign: sig and its length, verify: whether it holds */
static int ecdsa(struct jc_vm *vm, const struct sstate *st, const struct jc_key *k, bool sign, const uint8_t *h,
		 size_t hl, uint8_t *sig, size_t *siglen, bool *ok)
{
	struct ss_mpi n, e, kk, rr, ss, w, u1, u2, d;
	struct group g;
	bool plain = st->cipher == S_ECDSA_PLAIN, dsa = st->cipher == S_DSA;
	struct ss_mpi p, gg, y;
	size_t nlen;
	int tries;

	if (dsa) {
		ss_mpi_from_bytes(&p, k->c[JC_KC_DP], k->len[JC_KC_DP]);
		ss_mpi_from_bytes(&n, k->c[JC_KC_DQ], k->len[JC_KC_DQ]);
		ss_mpi_from_bytes(&gg, k->c[JC_KC_DG], k->len[JC_KC_DG]);
		if (!ss_mpi_is_odd(&p) || ss_mpi_cmp_u32(&n, 2) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	} else {
		if (group_of(vm, k, &g) < 0)
			return -1;
		n = *g.n;
	}
	nlen = ss_mpi_bytes(&n);
	hash_int(&e, h, hl, ss_mpi_bits(&n));
	ss_mpi_mod(&e, &e, &n);
	if (sign) {
		if (k->kind == JC_KK_XEC_PRIVATE)
			ss_mpi_from_bytes(&d, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]);
		else
			ss_mpi_from_bytes(&d, k->c[dsa ? JC_KC_DVAL : JC_KC_ECVAL],
					  k->len[dsa ? JC_KC_DVAL : JC_KC_ECVAL]);
		for (tries = 0; tries < 100; tries++) {
			if (ss_mpi_random_below(&kk, &n, jc_random, NULL) < 0)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
			if (dsa) {
				ss_mpi_mod_exp(&rr, &gg, &kk, &p);
				ss_mpi_mod(&rr, &rr, &n);
			} else if (group_x(&g, &kk, NULL, NULL, 0, &rr) < 0) {
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
			}
			if (ss_mpi_is_zero(&rr))
				continue;
			/* s = k^-1 (e + r d) mod n */
			ss_mpi_mod_mul(&ss, &rr, &d, &n);
			ss_mpi_mod_add(&ss, &ss, &e, &n);
			if (ss_mpi_inv(&w, &kk, &n) < 0)
				continue;
			ss_mpi_mod_mul(&ss, &ss, &w, &n);
			if (!ss_mpi_is_zero(&ss))
				break;
		}
		ss_ct_memzero(&d, sizeof(d));
		ss_ct_memzero(&kk, sizeof(kk));
		if (plain) {
			ss_mpi_to_bytes(&rr, sig, nlen);
			ss_mpi_to_bytes(&ss, sig + nlen, nlen);
			*siglen = 2 * nlen;
		} else {
			*siglen = der_sig(sig, &rr, &ss);
		}
		return 0;
	}
	*ok = false;
	if (plain) {
		if (*siglen != 2 * nlen)
			return 0;
		ss_mpi_from_bytes(&rr, sig, nlen);
		ss_mpi_from_bytes(&ss, sig + nlen, nlen);
	} else if (der_parse(sig, *siglen, &rr, &ss) < 0) {
		return 0;
	}
	if (ss_mpi_is_zero(&rr) || ss_mpi_is_zero(&ss) || ss_mpi_cmp(&rr, &n) >= 0 || ss_mpi_cmp(&ss, &n) >= 0)
		return 0;
	if (ss_mpi_inv(&w, &ss, &n) < 0)
		return 0;
	ss_mpi_mod_mul(&u1, &e, &w, &n);
	ss_mpi_mod_mul(&u2, &rr, &w, &n);
	if (dsa) {
		struct ss_mpi v1, v2;

		ss_mpi_from_bytes(&y, k->c[JC_KC_DVAL], k->len[JC_KC_DVAL]);
		ss_mpi_mod_exp(&v1, &gg, &u1, &p);
		ss_mpi_mod_exp(&v2, &y, &u2, &p);
		ss_mpi_mod_mul(&v1, &v1, &v2, &p);
		ss_mpi_mod(&v1, &v1, &n);
		*ok = ss_mpi_cmp(&v1, &rr) == 0;
		return 0;
	}
	{
		const uint8_t *q = k->kind == JC_KK_XEC_PUBLIC ? k->c[JC_KC_ENCODED] : k->c[JC_KC_ECVAL];
		size_t ql = k->kind == JC_KK_XEC_PUBLIC ? k->len[JC_KC_ENCODED] : k->len[JC_KC_ECVAL];

		if (group_x(&g, &u1, &u2, q, ql, &w) < 0)
			return 0;
	}
	*ok = ss_mpi_cmp(&w, &rr) == 0;
	return 0;
}

/* ISO/IEC 9796-2 scheme 1 with the implicit trailer BC: the
 * representative is a header, the recoverable part of the message, its
 * digest and BC. Total recovery (the message fits): 4B BB .. BB BA or a
 * lone 4A before it; partial recovery: 6A and the first k - h - 2 bytes. */
static int iso9796_encode(uint8_t *em, size_t klen, enum ss_hash_alg alg, const uint8_t *m, size_t mlen,
			  const uint8_t *digest)
{
	size_t hl = ss_hash_len(alg), room = klen - hl - 2, head;

	if (klen < hl + 3)
		return -1;
	if (mlen > room) {
		em[0] = 0x6A;
		memcpy(em + 1, m, room);
	} else {
		head = klen - hl - 1 - mlen;
		if (head == 1) {
			em[0] = 0x4A;
		} else {
			em[0] = 0x4B;
			memset(em + 1, 0xBB, head - 2);
			em[head - 1] = 0xBA;
		}
		memcpy(em + head, m, mlen);
	}
	memcpy(em + klen - hl - 1, digest, hl);
	em[klen - 1] = 0xBC;
	return 0;
}

/* sign or verify with the digest h; sig is in/out */
/* SM2 (GM/T 0003.2 6.1, 7.1) of the hash e = SM3(Z || M) */
static int sm2_sig(struct jc_vm *vm, const struct jc_key *k, bool sign, const uint8_t *h, size_t hl, uint8_t *sig,
		   size_t *siglen, bool *ok)
{
	struct ss_ecp_curve c;
	struct ss_mpi rr, ss;

	if (jc_key_ecp(vm, k, &c) < 0)
		return -1;
	if (sign) {
		struct ss_mpi d;
		int rc;

		ss_mpi_from_bytes(&d, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]);
		rc = ss_sm2_sign(&c, &d, h, hl, &rr, &ss, jc_random, NULL);
		ss_ct_memzero(&d, sizeof(d));
		if (rc < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		*siglen = der_sig(sig, &rr, &ss);
		return 0;
	}
	*ok = false;
	{
		struct ss_ecp_point p;

		if (ss_ecp_decode(&c, &p, k->c[JC_KC_ENCODED], k->len[JC_KC_ENCODED]) < 0 ||
		    der_parse(sig, *siglen, &rr, &ss) < 0)
			return 0;
		*ok = ss_sm2_verify(&c, &p, h, hl, &rr, &ss);
	}
	return 0;
}

static int pk_op(struct jc_vm *vm, struct jc_engine *e, struct sstate *st, const struct jc_key *k, const uint8_t *h,
		 size_t hl, uint8_t *sig, size_t *siglen, bool *ok)
{
	enum ss_hash_alg alg = md_of(st);
	uint8_t em[SS_RSA_MAX_BYTES], res[SS_RSA_MAX_BYTES];
	size_t klen;
	bool sign = e->mode == MODE_SIGN;

	if (st->cipher == S_DSA || st->cipher == S_ECDSA || st->cipher == S_ECDSA_PLAIN)
		return ecdsa(vm, st, k, sign, h, hl, sig, siglen, ok);
	if (st->cipher == S_SM2)
		return sm2_sig(vm, k, sign, h, hl, sig, siglen, ok);
	/* RSA */
	klen = k->bits / 8;
	if (sign) {
		size_t modbits = k->bits;

		memset(em, 0, sizeof(em));
		if (st->pad == P_PKCS1) {
			if (ss_rsa_pkcs1_sig_encode(em, klen, alg, h) < 0)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		} else if (st->pad == P_PSS || st->pad == P_PSS_EXT) {
			size_t el = (modbits - 1 + 7) / 8;

			if (ss_rsa_pss_encode(em + klen - el, modbits, alg, h, st->salt, jc_random, NULL) < 0)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		} else {
			if (iso9796_encode(em, klen, alg, st->rec, st->rec_len, h) < 0)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		}
		if (jc_rsa_op(vm, k, em, sig, &klen) < 0)
			return -1;
		*siglen = klen;
		return 0;
	}
	*ok = false;
	if (*siglen != klen)
		return 0;
	{
		if (jc_rsa_op(vm, k, sig, res, &klen) < 0) {
			/* a signature not below the modulus */
			vm->thrown = 0;
			return 0;
		}
	}
	if (st->pad == P_PKCS1) {
		if (ss_rsa_pkcs1_sig_encode(em, klen, alg, h) < 0)
			return 0;
		*ok = ss_ct_memcmp(em, res, klen) == 0;
	} else if (st->pad == P_PSS || st->pad == P_PSS_EXT) {
		size_t el = (k->bits - 1 + 7) / 8;

		*ok = res[0] == 0 || el == klen ? ss_rsa_pss_verify(res + klen - el, k->bits, alg, h, st->salt) : false;
	} else {
		if (iso9796_encode(em, klen, alg, st->rec, st->rec_len, h) < 0)
			return 0;
		*ok = ss_ct_memcmp(em, res, klen) == 0;
	}
	return 0;
}

/* ------------------------------------------------------------------------
 * The methods
 * ---------------------------------------------------------------------- */

static int in_range(struct jc_vm *vm, jc_ref arr, int16_t off, int16_t len, const uint8_t **data)
{
	uint8_t *d;
	uint16_t l;

	*data = NULL;
	if (jc_byte_array(vm, arr, JC_ACC_READ, &d, &l, NULL) < 0)
		return -1;
	if (len < 0 || off < 0 || off + len > l)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	*data = d + off;
	return 0;
}

static int out_bytes(struct jc_vm *vm, jc_ref arr, int16_t off, const uint8_t *src, size_t n)
{
	uint8_t *d;
	uint16_t l;
	struct jc_obj *o;

	if (jc_byte_array(vm, arr, JC_ACC_WRITE, &d, &l, &o) < 0)
		return -1;
	if (off < 0 || off + (int32_t)n > l)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	return jc_heap_write(vm, o, d + off, src, n, false);
}

/* data into the signature (MAC, digest, EdDSA message) */
static int absorb(struct jc_vm *vm, struct sstate *st, const struct jc_key *k, const uint8_t *in, size_t n)
{
	if (is_mac(st->cipher)) {
		if (mac_update(st, k, in, n) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		return 0;
	}
	if (is_eddsa(st->cipher)) {
		if (st->mlen + n > MSG_MAX)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		memcpy(st->msg + st->mlen, in, n);
		st->mlen = (uint16_t)(st->mlen + n);
		return 0;
	}
	if (st->pad == P_ISO9796 || st->pad == P_ISO9796_MR || st->pad == P_ISO9796_MR_OPT2) {
		/* the first bytes of the message go into the representative;
		 * one more tells whether it is all of it */
		size_t room = k->bits / 8 - ss_hash_len(md_of(st)) - 1, take;

		take = st->rec_len < room ? room - st->rec_len : 0;
		if (take > n)
			take = n;
		memcpy(st->rec + st->rec_len, in, take);
		st->rec_len = (uint16_t)(st->rec_len + take);
	}
	ss_hash_update(&st->h, in, n);
	return 0;
}

static int sig_update(ARGS)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;
	const uint8_t *in;

	(void)r;
	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0 ||
	    in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	/* EdDSA (RFC 8032 PureEdDSA) hashes the whole message twice: no update */
	if (is_eddsa(st->cipher))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	return absorb(vm, st, &k, in, (size_t)a[3]);
}

/* the result of the data so far: MAC, digest and signature, or EdDSA */
static int finish(struct jc_vm *vm, struct jc_engine *e, struct sstate *st, const struct jc_key *k, uint8_t *sig,
		  size_t *siglen, bool *ok, const uint8_t *pre, size_t prelen)
{
	uint8_t h[SS_HASH_MAX_LEN], mac[64];
	size_t hl, ml = 0;
	int rc;

	if (is_mac(st->cipher)) {
		rc = mac_final(vm, st, k, mac, &ml);
		mac_reset(st, k);
		if (rc < 0)
			return -1;
		if (e->mode == MODE_SIGN) {
			memcpy(sig, mac, ml);
			*siglen = ml;
		} else {
			*ok = *siglen == ml && ss_ct_memcmp(sig, mac, ml) == 0;
		}
		return 0;
	}
	if (is_eddsa(st->cipher)) {
		enum ss_ed_curve c = (k->named & 0x7FFF) == 257 ? SS_ED25519 : SS_ED448;

		if (e->mode == MODE_SIGN) {
			uint8_t pub[SS_ED_MAX_LEN];

			(void)pub;
			ss_ed_sign(c, sig, k->c[JC_KC_ENCODED], st->msg, st->mlen);
			*siglen = 2 * ss_ed_len(c);
		} else {
			*ok = *siglen == 2 * ss_ed_len(c) &&
			      ss_ed_verify(c, k->c[JC_KC_ENCODED], sig, st->msg, st->mlen);
		}
		st->mlen = 0;
		return 0;
	}
	hl = ss_hash_len(md_of(st));
	if (pre) {
		if (prelen != hl)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		memcpy(h, pre, hl);
	} else {
		ss_hash_final(&st->h, h);
	}
	hash_start(st);
	rc = pk_op(vm, e, st, k, h, hl, sig, siglen, ok);
	st->rec_len = 0;
	return rc;
}

static int sig_sign_common(struct jc_vm *vm, jc_word *a, jc_word *r, bool pre)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;
	const uint8_t *in;
	uint8_t sig[SS_RSA_MAX_BYTES + 16], *copy;
	size_t siglen = 0;
	bool ok;
	int rc;

	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0)
		return -1;
	if (e->mode != MODE_SIGN)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	if (pre && (is_mac(st->cipher) || is_eddsa(st->cipher) || st->pad == P_ISO9796 || st->pad == P_ISO9796_MR))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	copy = SS_ALLOC_N((size_t)a[3] + 1);
	if (!copy)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	memcpy(copy, in, (size_t)a[3]);
	if (pre)
		rc = finish(vm, e, st, &k, sig, &siglen, &ok, copy, (size_t)a[3]);
	else
		rc = absorb(vm, st, &k, copy, (size_t)a[3]) < 0 ? -1 :
								  finish(vm, e, st, &k, sig, &siglen, &ok, NULL, 0);
	SS_FREE(copy);
	if (rc < 0)
		return -1;
	if (out_bytes(vm, jc_arg_ref(a, 4), a[5], sig, siglen) < 0)
		return -1;
	r[0] = (jc_word)siglen;
	return 0;
}

static int sig_sign(ARGS)
{
	return sig_sign_common(vm, a, r, false);
}

static int sig_sign_pre(ARGS)
{
	return sig_sign_common(vm, a, r, true);
}

static int sig_verify_common(struct jc_vm *vm, jc_word *a, jc_word *r, bool pre)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;
	const uint8_t *in, *sg;
	uint8_t sig[SS_RSA_MAX_BYTES + 16], *copy;
	size_t siglen;
	bool ok = false;
	int rc;

	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0)
		return -1;
	if (e->mode != MODE_VERIFY)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0 || in_range(vm, jc_arg_ref(a, 4), a[5], a[6], &sg) < 0)
		return -1;
	if (pre && (is_mac(st->cipher) || is_eddsa(st->cipher) || st->pad == P_ISO9796 || st->pad == P_ISO9796_MR))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	siglen = (size_t)a[6];
	if (siglen > sizeof(sig))
		siglen = sizeof(sig);
	memcpy(sig, sg, siglen);
	if (a[6] > (int16_t)sizeof(sig))
		siglen = (size_t)a[6];
	copy = SS_ALLOC_N((size_t)a[3] + 1);
	if (!copy)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	memcpy(copy, in, (size_t)a[3]);
	if (pre)
		rc = finish(vm, e, st, &k, sig, &siglen, &ok, copy, (size_t)a[3]);
	else
		rc = absorb(vm, st, &k, copy, (size_t)a[3]) < 0 ? -1 :
								  finish(vm, e, st, &k, sig, &siglen, &ok, NULL, 0);
	SS_FREE(copy);
	if (rc < 0)
		return -1;
	r[0] = ok;
	return 0;
}

static int sig_verify(ARGS)
{
	return sig_verify_common(vm, a, r, false);
}

static int sig_verify_pre(ARGS)
{
	return sig_verify_common(vm, a, r, true);
}

static int sig_length(ARGS)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;

	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0)
		return -1;
	switch (st->cipher) {
	case S_DES_MAC8:
		r[0] = 8;
		break;
	case S_AES_MAC128:
	case S_AES_CMAC128:
	case S_SM4_MAC128:
		r[0] = 16;
		break;
	case S_SM2:
		/* r and s of up to 32 bytes, a zero first when the top bit is
		 * set */
		r[0] = 72;
		break;
	case S_HMAC:
		r[0] = (jc_word)ss_hash_len(md_of(st));
		break;
	case S_RSA:
		r[0] = (jc_word)(k.bits / 8);
		break;
	case S_DSA:
		r[0] = (jc_word)(2 * k.len[JC_KC_DQ] + 8);
		break;
	case S_ECDSA: {
		/* the longest DER: r and s as long as the order (a zero first
		 * if its top bit is set) */
		const uint8_t *n = k.kind == JC_KK_XEC_PRIVATE || k.kind == JC_KK_XEC_PUBLIC ? NULL : k.c[JC_KC_R];
		size_t nl = n ? k.len[JC_KC_R] : (k.bits + 7) / 8, il, body;

		while (n && nl > 1 && !*n) {
			n++;
			nl--;
		}
		il = nl + (n ? (*n >> 7) : 1);
		body = 2 * (2 + il);
		r[0] = (jc_word)(body + (body >= 128 ? 3 : 2));
		break;
	}
	case S_ECDSA_PLAIN:
		r[0] = (jc_word)(2 * ((k.bits + 7) / 8));
		break;
	default:
		r[0] = (jc_word)(2 * ss_ed_len((k.named & 0x7FFF) == 257 ? SS_ED25519 : SS_ED448));
		break;
	}
	return 0;
}

static int sig_set_initial(ARGS)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;
	const uint8_t *state, *lb;
	uint64_t total = 0;
	int16_t i;

	(void)r;
	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0 ||
	    in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &state) < 0 ||
	    in_range(vm, jc_arg_ref(a, 4), a[5], a[6], &lb) < 0)
		return -1;
	if (is_mac(st->cipher) || is_eddsa(st->cipher) || st->pad == P_ISO9796 || st->pad == P_ISO9796_MR ||
	    !ss_hash_has_state(md_of(st)))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (a[6] > 8)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	for (i = 0; i < a[6]; i++)
		total = total << 8 | lb[i];
	if (ss_hash_set_state(&st->h, md_of(st), state, (size_t)a[3], total) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return 0;
}

/* ------------------------------------------------------------------------
 * SignatureMessageRecovery (ISO/IEC 9796-2 scheme 1)
 * ---------------------------------------------------------------------- */

/* sign(in, off, len, sig, off, short[] recLen, off) */
static int smr_sign(ARGS)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;
	const uint8_t *in;
	uint8_t sig[SS_RSA_MAX_BYTES], *rl;
	uint16_t rll;
	struct jc_obj *ro;
	size_t siglen = 0, room;
	bool ok;
	int16_t rec;

	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0)
		return -1;
	if (e->mode != MODE_SIGN)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (st->cipher != S_RSA || (st->pad != P_ISO9796_MR && st->pad != P_ISO9796_MR_OPT2))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	if (jc_any_array(vm, jc_arg_ref(a, 6), JC_ACC_WRITE, &rl, &rll, &ro) < 0)
		return -1;
	if (ro->type != JC_T_SHORT)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (a[7] < 0 || a[7] >= rll)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (absorb(vm, st, &k, in, (size_t)a[3]) < 0)
		return -1;
	room = k.bits / 8 - ss_hash_len(md_of(st)) - 2;
	rec = (int16_t)(st->rec_len > room ? room : st->rec_len);
	if (finish(vm, e, st, &k, sig, &siglen, &ok, NULL, 0) < 0)
		return -1;
	{
		uint8_t b[2];

		jc_put_short(b, rec);
		if (jc_heap_write(vm, ro, rl + 2 * a[7], b, 2, false) < 0)
			return -1;
	}
	if (out_bytes(vm, jc_arg_ref(a, 4), a[5], sig, siglen) < 0)
		return -1;
	r[0] = (jc_word)siglen;
	return 0;
}

/* beginVerify(sig, off, len): the length of the recovered message part */
static int smr_begin(ARGS)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;
	const uint8_t *sg;
	uint8_t em[SS_RSA_MAX_BYTES];
	size_t klen, hl, i, start;

	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0)
		return -1;
	if (e->mode != MODE_VERIFY)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (st->cipher != S_RSA)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &sg) < 0)
		return -1;
	klen = k.bits / 8;
	hl = ss_hash_len(md_of(st));
	if ((size_t)a[3] != klen)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	{
		if (jc_rsa_op(vm, &k, sg, em, &klen) < 0)
			return -1;
	}
	if (em[klen - 1] != 0xBC)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (em[0] == 0x6A || em[0] == 0x4A) {
		start = 1;
	} else if (em[0] == 0x4B) {
		for (i = 1; i < klen - hl - 1 && em[i] == 0xBB; i++)
			;
		if (i >= klen - hl - 1 || em[i] != 0xBA)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
		start = i + 1;
	} else {
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	}
	st->rec_full = em[0] != 0x6A;
	st->rec_len = (uint16_t)(klen - hl - 1 - start);
	memcpy(st->rec, em + start, st->rec_len);
	ss_hash_init(&st->h, md_of(st));
	ss_hash_update(&st->h, st->rec, st->rec_len);
	memcpy(st->buf, em + klen - hl - 1, hl > 16 ? 16 : hl);
	/* the digest to compare with, at the end of em, kept in iv/chain */
	memcpy(st->iv, em + klen - hl - 1, hl > 16 ? 16 : hl);
	if (hl > 16)
		memcpy(st->chain, em + klen - hl - 1 + 16, hl - 16);
	r[0] = (jc_word)st->rec_len;
	return 0;
}

/* verify(in, off, len): the rest of the message */
static int smr_verify(ARGS)
{
	struct jc_engine *e;
	struct sstate *st;
	struct jc_key k;
	const uint8_t *in;
	uint8_t h[SS_HASH_MAX_LEN], want[SS_HASH_MAX_LEN];
	size_t hl;

	if (st_get(vm, jc_arg_ref(a, 0), &e, &st) < 0 || st_key(vm, e, &k) < 0)
		return -1;
	if (e->mode != MODE_VERIFY)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	if (in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	hl = ss_hash_len(md_of(st));
	ss_hash_update(&st->h, in, (size_t)a[3]);
	ss_hash_final(&st->h, h);
	memcpy(want, st->iv, hl > 16 ? 16 : hl);
	if (hl > 16)
		memcpy(want + 16, st->chain, hl - 16);
	r[0] = ss_ct_memcmp(h, want, hl) == 0;
	st->rec_len = 0;
	ss_hash_init(&st->h, md_of(st));
	return 0;
}

/* ------------------------------------------------------------------------
 * Classes and table
 * ---------------------------------------------------------------------- */

static const struct jc_api_method m_sig[] = {
	{ 1, 0, "getAlgorithm()B" },
	{ 2, 0, "getLength()S" },
	{ 3, 0, "init(Ljavacard/security/Key;B)V" },
	{ 4, 0, "init(Ljavacard/security/Key;B[BSS)V" },
	{ 5, 0, "sign([BSS[BS)S" },
	{ 6, 0, "update([BSS)V" },
	{ 7, 0, "verify([BSS[BSS)Z" },
	{ 8, 0, "setInitialDigest([BSS[BSS)V" },
	{ 9, 0, "signPreComputedHash([BSS[BS)S" },
	{ 10, 0, "verifyPreComputedHash([BSS[BSS)Z" },
	{ 11, 0, "getMessageDigestAlgorithm()B" },
	{ 12, 0, "getCipherAlgorithm()B" },
	{ 13, 0, "getPaddingAlgorithm()B" },
	/* SignatureMessageRecovery */
	{ 14, 0, "beginVerify([BSS)S" },
	{ 15, 0, "sign([BSS[BS[SS)S" },
	{ 16, 0, "verify([BSS)Z" },
};
const struct jc_hidden_def jc_hidden_sig = {
	"jcre/SignatureImpl", SEC "Signature", { SEC "SignatureMessageRecovery" }, 17, 16, m_sig
};

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}
#define SIG_METHODS(c)                                                                                           \
	N(c, "getAlgorithm()B", sig_algorithm), N(c, "getLength()S", sig_length),                                \
		N(c, "init(Ljavacard/security/Key;B)V", sig_init),                                               \
		N(c, "init(Ljavacard/security/Key;B[BSS)V", sig_init_param), N(c, "sign([BSS[BS)S", sig_sign),   \
		N(c, "update([BSS)V", sig_update), N(c, "verify([BSS[BSS)Z", sig_verify),                        \
		N(c, "setInitialDigest([BSS[BSS)V", sig_set_initial),                                            \
		N(c, "signPreComputedHash([BSS[BS)S", sig_sign_pre),                                             \
		N(c, "verifyPreComputedHash([BSS[BSS)Z", sig_verify_pre),                                        \
		N(c, "getMessageDigestAlgorithm()B", sig_md_alg), N(c, "getCipherAlgorithm()B", sig_cipher_alg), \
		N(c, "getPaddingAlgorithm()B", sig_pad_alg)

const struct jc_native jc_natives_sign[] = {
	N(SEC "Signature", "getInstance(BZ)Ljavacard/security/Signature;", sig_get_instance),
	N(SEC "Signature", "getInstance(BBBZ)Ljavacard/security/Signature;", sig_get_instance3),
	{ "jcre/SignatureImpl", NULL, jc_no_new, SG_CELLS, 0, 0 },
	SIG_METHODS("jcre/SignatureImpl"),
	N("jcre/SignatureImpl", "beginVerify([BSS)S", smr_begin),
	N("jcre/SignatureImpl", "sign([BSS[BS[SS)S", smr_sign),
	N("jcre/SignatureImpl", "verify([BSS)Z", smr_verify),
	{ SEC "Signature$OneShot", NULL, jc_no_new, SG_CELLS, 0, 0 },
	N(SEC "Signature$OneShot", "open(BBB)Ljavacard/security/Signature$OneShot;", sig_os_open),
	SIG_METHODS(SEC "Signature$OneShot"),
	N(SEC "Signature$OneShot", "close()V", jc_oneshot_close),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
