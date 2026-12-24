/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * javacard.security and javacardx.crypto inside the virtual machine: what
 * the key classes (jc_keys.c) and the engines (jc_engines.c, jc_sign.c,
 * jc_cipher.c) share.
 *
 * A key is an instance of a class of the runtime that implements the key
 * interfaces of its type. Its native state is the key type, the size in
 * bits and a byte array that holds the components (persistent, or
 * transient for the transient key types): two bytes with a bit for each
 * component that is set, then each component as a length and its bytes at
 * a fixed place. Clearing a transient key's array uninitializes the key.
 *
 * An engine (Signature, Cipher, ...) is an instance of a class of the
 * runtime with its algorithm in its native state. What it holds between
 * calls (the key it was initialized with, the mode, a digest or a chaining
 * value) is kept outside the heap. A card reset clears it but the engine
 * keeps its key, so that a transient key that the reset cleared is reported
 * as such (CryptoException.UNINITIALIZED_KEY) before the lost
 * initialization (INVALID_INIT). Like the reference implementation, an
 * engine keeps its state when its owner is deselected, also one made
 * without external access, which only allows clear-on-deselect memory.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "jcvm_i.h"

/* NamedParameterSpec.SM2 */
#define JC_NP_SM2 768

/* CryptoException reasons */
#define JC_CE_ILLEGAL_VALUE 1
#define JC_CE_UNINITIALIZED_KEY 2
#define JC_CE_NO_SUCH_ALGORITHM 3
#define JC_CE_INVALID_INIT 4
#define JC_CE_ILLEGAL_USE 5

/* KeyBuilder key types */
enum {
	JC_KT_DES_TRANSIENT_RESET = 1,
	JC_KT_DES_TRANSIENT_DESELECT,
	JC_KT_DES,
	JC_KT_RSA_PUBLIC,
	JC_KT_RSA_PRIVATE,
	JC_KT_RSA_CRT_PRIVATE,
	JC_KT_DSA_PUBLIC,
	JC_KT_DSA_PRIVATE,
	JC_KT_EC_F2M_PUBLIC,
	JC_KT_EC_F2M_PRIVATE,
	JC_KT_EC_FP_PUBLIC,
	JC_KT_EC_FP_PRIVATE,
	JC_KT_AES_TRANSIENT_RESET,
	JC_KT_AES_TRANSIENT_DESELECT,
	JC_KT_AES,
	JC_KT_SEED_TRANSIENT_RESET,
	JC_KT_SEED_TRANSIENT_DESELECT,
	JC_KT_SEED,
	JC_KT_HMAC_TRANSIENT_RESET,
	JC_KT_HMAC_TRANSIENT_DESELECT,
	JC_KT_HMAC,
	JC_KT_RSA_PRIVATE_TRANSIENT_RESET,
	JC_KT_RSA_PRIVATE_TRANSIENT_DESELECT,
	JC_KT_RSA_CRT_PRIVATE_TRANSIENT_RESET,
	JC_KT_RSA_CRT_PRIVATE_TRANSIENT_DESELECT,
	JC_KT_DSA_PRIVATE_TRANSIENT_RESET,
	JC_KT_DSA_PRIVATE_TRANSIENT_DESELECT,
	JC_KT_EC_F2M_PRIVATE_TRANSIENT_RESET,
	JC_KT_EC_F2M_PRIVATE_TRANSIENT_DESELECT,
	JC_KT_EC_FP_PRIVATE_TRANSIENT_RESET,
	JC_KT_EC_FP_PRIVATE_TRANSIENT_DESELECT,
	JC_KT_DH_PUBLIC,
	JC_KT_DH_PUBLIC_TRANSIENT_DESELECT,
	JC_KT_DH_PUBLIC_TRANSIENT_RESET,
	JC_KT_DH_PRIVATE,
	JC_KT_DH_PRIVATE_TRANSIENT_DESELECT,
	JC_KT_DH_PRIVATE_TRANSIENT_RESET,
	JC_KT_DH_PARAMETERS,
	JC_KT_DSA_PARAMETERS,
	JC_KT_EC_F2M_PARAMETERS,
	JC_KT_EC_FP_PARAMETERS,
	JC_KT_GENERIC_SECRET,
	JC_KT_SM4,
	JC_KT_XEC = 0xFF,
};

/* what a key is, whatever its memory */
enum jc_key_kind {
	JC_KK_NONE,
	JC_KK_DES,
	JC_KK_AES,
	JC_KK_SEED,
	JC_KK_HMAC,
	JC_KK_GENERIC,
	JC_KK_RSA_PUBLIC,
	JC_KK_RSA_PRIVATE,
	JC_KK_RSA_CRT,
	JC_KK_DSA_PUBLIC,
	JC_KK_DSA_PRIVATE,
	JC_KK_DH_PUBLIC,
	JC_KK_DH_PRIVATE,
	JC_KK_EC_PUBLIC,
	JC_KK_EC_PRIVATE,
	JC_KK_EC_PARAMS,
	JC_KK_XEC_PUBLIC,
	JC_KK_XEC_PRIVATE,
	JC_KK_SM4,
};

/* components (bits of the set mask) */
enum {
	JC_KC_KEY = 0, /* secret keys */
	/* RSA public and private */
	JC_KC_MODULUS = 0,
	JC_KC_EXPONENT = 1,
	/* RSA CRT */
	JC_KC_P = 0,
	JC_KC_Q = 1,
	JC_KC_DP1 = 2,
	JC_KC_DQ1 = 3,
	JC_KC_PQ = 4,
	/* DSA, DH: P, Q, G, then Y or X */
	JC_KC_DP = 0,
	JC_KC_DQ = 1,
	JC_KC_DG = 2,
	JC_KC_DVAL = 3,
	/* EC */
	JC_KC_FIELD = 0,
	JC_KC_A = 1,
	JC_KC_B = 2,
	JC_KC_G = 3,
	JC_KC_R = 4,
	JC_KC_K = 5,
	JC_KC_ECVAL = 6, /* W or S */
	/* XEC: the encoded key */
	JC_KC_ENCODED = 0,
	JC_KC_MAX = 7,
};

/* a key as the engines use it: the component bytes point into the heap
 * and stay valid until the next allocation */
struct jc_key {
	jc_ref ref;
	enum jc_key_kind kind;
	uint8_t type; /* KeyBuilder type */
	uint16_t bits; /* size */
	bool f2m; /* EC over a binary field */
	uint16_t named; /* XEC: the NamedParameterSpec */
	uint16_t set; /* components set */
	const uint8_t *c[JC_KC_MAX];
	uint16_t len[JC_KC_MAX];
};

/* the key behind a reference; -1 (a NullPointerException or a
 * CryptoException thrown) if it is not a key of the runtime */
int jc_key_get(struct jc_vm *vm, jc_ref r, struct jc_key *k);
/* whether all its components are set */
bool jc_key_initialized(const struct jc_key *k);
/* set a component (the length checked by the caller) */
int jc_key_put(struct jc_vm *vm, const struct jc_key *k, int comp, const uint8_t *val, size_t len);
/* make a key of a type and a size; 0 and a CryptoException if not
 * supported */
jc_ref jc_key_build(struct jc_vm *vm, uint8_t type, uint16_t bits, uint8_t ctx);
/* EC: the domain parameters of a key (default ones if unset): field
 * size in bits for f2m */
struct ss_ecp_curve;
struct ss_ec2m_curve;
int jc_key_ecp(struct jc_vm *vm, const struct jc_key *k, struct ss_ecp_curve *c);
int jc_key_ec2m(struct jc_vm *vm, const struct jc_key *k, struct ss_ec2m_curve *c);

/* domain parameters (jc_curves.c) */
struct jc_curve {
	uint16_t named; /* NamedParameterSpec, 0 for none */
	uint16_t bits;
	bool f2m;
	uint16_t k[3]; /* binary field: the middle terms */
	const uint8_t *p;
	size_t p_len;
	const uint8_t *a, *b, *g;
	size_t g_len;
	const uint8_t *n;
	size_t n_len;
	uint8_t h;
};
extern const struct jc_curve jc_curves[];
extern const unsigned int jc_curve_count;
extern const uint8_t jc_dh1024_p[128], jc_dh1024_q[], jc_dh1024_g[128];
extern const uint8_t jc_dh2048_p[256], jc_dh2048_q[], jc_dh2048_g[256];
extern const size_t jc_dh1024_q_len, jc_dh2048_q_len;

/* block ciphers of the secret keys (jc_cipher.c): Triple DES, AES, SEED, SM4;
 * key_len 0 for the whole key, or the first key_len bytes */
#include "crypto/ss_aes.h"
#include "crypto/ss_des.h"
#include "crypto/ss_hash.h"
#include "crypto/ss_seed.h"
#include "crypto/ss_sm4.h"
struct jc_blk {
	uint8_t bs;
	enum { JC_BLK_DES, JC_BLK_AES, JC_BLK_SEED, JC_BLK_SM4 } kind;
	union {
		struct ss_tdes_key des;
		struct ss_aes_ctx aes;
		struct ss_seed_ctx seed;
		struct ss_sm4_ctx sm4;
	} u;
};
int jc_blk_setup(struct jc_blk *b, const struct jc_key *k, size_t key_len);
void jc_blk_crypt(const struct jc_blk *b, bool dec, const uint8_t *in, uint8_t *out);
/* out (key bytes) = in ^ the key's exponent mod its modulus */
int jc_rsa_op(struct jc_vm *vm, const struct jc_key *k, const uint8_t *in, uint8_t *out, size_t *klen);
/* MessageDigest constants to the digests (jc_engines.c) */
int jc_md_alg(int alg, enum ss_hash_alg *out);
/* close() of the one-shot objects */
int jc_oneshot_close(struct jc_vm *vm, jc_word *a, jc_word *r);

/* the random source of the card */
int jc_random(void *arg, uint8_t *buf, size_t len);

/* ------------------------------------------------------------------------
 * Engine state outside the heap
 * ---------------------------------------------------------------------- */

struct jc_engine {
	struct jc_engine *next;
	jc_ref obj;
	uint8_t ctx; /* owner */
	bool init;
	uint8_t mode;
	jc_ref key;
	size_t size; /* of data */
	uint8_t data[]; /* the algorithm's own state */
};

/* the state of an engine, made zeroed with size bytes of data if missing */
struct jc_engine *jc_engine_of(struct jc_vm *vm, jc_ref obj, size_t size);
/* forget the state (init, key, data) of one engine */
void jc_engine_clear(struct jc_engine *e);
/* the key of an initialized engine: UNINITIALIZED_KEY for a key that is
 * not (or no longer) initialized, then INVALID_INIT for an engine that is
 * not initialized */
int jc_engine_key(struct jc_vm *vm, const struct jc_engine *e, struct jc_key *k);
/* the key given to init(): a null key fits no engine (ILLEGAL_VALUE, as the
 * reference implementation answers for Signature) */
int jc_init_key(struct jc_vm *vm, jc_ref key, struct jc_key *k);

/* hooks of the heap */
void jc_crypto_clear(struct jc_vm *vm, uint8_t mem, int ctx);
void jc_crypto_freed(struct jc_vm *vm, jc_ref r);
void jc_crypto_roots(struct jc_vm *vm, void (*root)(void *g, jc_ref r), void *g);
void jc_crypto_exit(struct jc_vm *vm);

/* throw a CryptoException */
static inline int jc_crypto_throw(struct jc_vm *vm, int16_t reason)
{
	return jc_throw(vm, JC_EXC_CRYPTO, reason);
}

extern const struct jc_native jc_natives_keys[];
extern const struct jc_native jc_natives_engines[];
extern const struct jc_native jc_natives_cipher[];
extern const struct jc_native jc_natives_sign[];
