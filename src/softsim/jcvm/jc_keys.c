/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The keys of javacard.security (Java Card API, Classic Edition 3.2):
 * KeyBuilder, the key classes of the runtime behind the key interfaces,
 * NamedParameterSpec, KeyPair and the generation of key pairs. What is
 * accepted (key sizes, component lengths, the default domain parameters of
 * a key pair) follows the reference implementation, the Oracle Java Card
 * simulator; see jc_crypto.h for the layout of a key.
 */

#include <string.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_ec2m.h"
#include "crypto/ss_ecp.h"
#include "crypto/ss_ed.h"
#include "crypto/ss_mpi.h"
#include "crypto/ss_rsa.h"
#include "crypto/ss_ec.h"
#include <open-uicc/softsim/crypto.h>
#include "jc_crypto.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define SEC "javacard/security/"

/* native state of a key: type, size, named parameters (XEC), the array */
enum { KEY_TYPE, KEY_BITS, KEY_NAMED, KEY_DATA, KEY_CELLS };

/* NamedParameterSpec values */
#define NP_ED25519 257
#define NP_ED448 514
#define NP_X25519 259
#define NP_X448 516
#define NP_SECP192R1 4097
#define NP_SECP521R1 4101
#define NP_BP192R1 8195
#define NP_BP512T1 8206

/* ------------------------------------------------------------------------
 * Curves
 * ---------------------------------------------------------------------- */

#define curves jc_curves
#define N_CURVES jc_curve_count

/* the default curve of an EC key size (NIST P curves, sect113r1,
 * sect163r1, as the reference implementation) */
static const struct jc_curve *default_curve(bool f2m, uint16_t bits)
{
	unsigned int i;

	for (i = 0; i < N_CURVES; i++) {
		const struct jc_curve *c = &curves[i];

		if (c->f2m == f2m && c->bits == bits && (f2m || (c->named >= NP_SECP192R1 && c->named <= NP_SECP521R1)))
			return c;
	}
	return NULL;
}

static const struct jc_curve *named_curve(uint16_t named)
{
	unsigned int i;

	for (i = 0; i < N_CURVES; i++)
		if (curves[i].named == named)
			return &curves[i];
	return NULL;
}

/* ------------------------------------------------------------------------
 * Key layout
 * ---------------------------------------------------------------------- */

static enum jc_key_kind kind_of(uint8_t type, uint16_t named)
{
	switch (type) {
	case JC_KT_DES_TRANSIENT_RESET:
	case JC_KT_DES_TRANSIENT_DESELECT:
	case JC_KT_DES:
		return JC_KK_DES;
	case JC_KT_AES_TRANSIENT_RESET:
	case JC_KT_AES_TRANSIENT_DESELECT:
	case JC_KT_AES:
		return JC_KK_AES;
	case JC_KT_SEED_TRANSIENT_RESET:
	case JC_KT_SEED_TRANSIENT_DESELECT:
	case JC_KT_SEED:
		return JC_KK_SEED;
	case JC_KT_HMAC_TRANSIENT_RESET:
	case JC_KT_HMAC_TRANSIENT_DESELECT:
	case JC_KT_HMAC:
		return JC_KK_HMAC;
	case JC_KT_GENERIC_SECRET:
		return JC_KK_GENERIC;
	case JC_KT_SM4:
		return JC_KK_SM4;
	case JC_KT_RSA_PUBLIC:
		return JC_KK_RSA_PUBLIC;
	case JC_KT_RSA_PRIVATE:
	case JC_KT_RSA_PRIVATE_TRANSIENT_RESET:
	case JC_KT_RSA_PRIVATE_TRANSIENT_DESELECT:
		return JC_KK_RSA_PRIVATE;
	case JC_KT_RSA_CRT_PRIVATE:
	case JC_KT_RSA_CRT_PRIVATE_TRANSIENT_RESET:
	case JC_KT_RSA_CRT_PRIVATE_TRANSIENT_DESELECT:
		return JC_KK_RSA_CRT;
	case JC_KT_DSA_PUBLIC:
		return JC_KK_DSA_PUBLIC;
	case JC_KT_DSA_PRIVATE:
	case JC_KT_DSA_PRIVATE_TRANSIENT_RESET:
	case JC_KT_DSA_PRIVATE_TRANSIENT_DESELECT:
		return JC_KK_DSA_PRIVATE;
	case JC_KT_DH_PUBLIC:
	case JC_KT_DH_PUBLIC_TRANSIENT_DESELECT:
	case JC_KT_DH_PUBLIC_TRANSIENT_RESET:
		return JC_KK_DH_PUBLIC;
	case JC_KT_DH_PRIVATE:
	case JC_KT_DH_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_DH_PRIVATE_TRANSIENT_RESET:
		return JC_KK_DH_PRIVATE;
	case JC_KT_EC_F2M_PUBLIC:
	case JC_KT_EC_FP_PUBLIC:
		return JC_KK_EC_PUBLIC;
	case JC_KT_EC_F2M_PRIVATE:
	case JC_KT_EC_FP_PRIVATE:
	case JC_KT_EC_F2M_PRIVATE_TRANSIENT_RESET:
	case JC_KT_EC_F2M_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_EC_FP_PRIVATE_TRANSIENT_RESET:
	case JC_KT_EC_FP_PRIVATE_TRANSIENT_DESELECT:
		return JC_KK_EC_PRIVATE;
	case JC_KT_EC_F2M_PARAMETERS:
	case JC_KT_EC_FP_PARAMETERS:
		return JC_KK_EC_PARAMS;
	case JC_KT_XEC:
		return (named & 0x8000) ? JC_KK_XEC_PRIVATE : JC_KK_XEC_PUBLIC;
	default:
		return JC_KK_NONE;
	}
}

static bool is_f2m(uint8_t type)
{
	switch (type) {
	case JC_KT_EC_F2M_PUBLIC:
	case JC_KT_EC_F2M_PRIVATE:
	case JC_KT_EC_F2M_PRIVATE_TRANSIENT_RESET:
	case JC_KT_EC_F2M_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_EC_F2M_PARAMETERS:
		return true;
	default:
		return false;
	}
}

static uint8_t mem_of(uint8_t type)
{
	switch (type) {
	case JC_KT_DES_TRANSIENT_RESET:
	case JC_KT_AES_TRANSIENT_RESET:
	case JC_KT_SEED_TRANSIENT_RESET:
	case JC_KT_HMAC_TRANSIENT_RESET:
	case JC_KT_RSA_PRIVATE_TRANSIENT_RESET:
	case JC_KT_RSA_CRT_PRIVATE_TRANSIENT_RESET:
	case JC_KT_DSA_PRIVATE_TRANSIENT_RESET:
	case JC_KT_EC_F2M_PRIVATE_TRANSIENT_RESET:
	case JC_KT_EC_FP_PRIVATE_TRANSIENT_RESET:
	case JC_KT_DH_PUBLIC_TRANSIENT_RESET:
	case JC_KT_DH_PRIVATE_TRANSIENT_RESET:
		return JC_MEM_RESET;
	case JC_KT_DES_TRANSIENT_DESELECT:
	case JC_KT_AES_TRANSIENT_DESELECT:
	case JC_KT_SEED_TRANSIENT_DESELECT:
	case JC_KT_HMAC_TRANSIENT_DESELECT:
	case JC_KT_RSA_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_RSA_CRT_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_DSA_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_EC_F2M_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_EC_FP_PRIVATE_TRANSIENT_DESELECT:
	case JC_KT_DH_PUBLIC_TRANSIENT_DESELECT:
	case JC_KT_DH_PRIVATE_TRANSIENT_DESELECT:
		return JC_MEM_DESELECT;
	default:
		return JC_MEM_PERSISTENT;
	}
}

/* XEC: the encoding length and the size of a named key */
static uint16_t xec_len(uint16_t named, bool priv)
{
	const struct jc_curve *c;

	switch (named) {
	case NP_ED25519:
	case NP_X25519:
		return 32;
	case NP_ED448:
		return 57;
	case NP_X448:
		return 56;
	}
	c = named_curve(named);
	if (!c)
		return 0;
	return priv ? (uint16_t)((c->bits + 7) / 8) : (uint16_t)(1 + 2 * ((c->bits + 7) / 8));
}

static uint16_t xec_bits(uint16_t named)
{
	const struct jc_curve *c;

	switch (named) {
	case NP_ED25519:
	case NP_X25519:
		return 255;
	case NP_ED448:
	case NP_X448:
		return 448;
	}
	c = named_curve(named);
	return c ? c->bits : 0;
}

/* the capacity of each component (0: none) */
static void caps(enum jc_key_kind kind, uint16_t bits, uint16_t named, uint16_t cap[JC_KC_MAX])
{
	uint16_t n = (uint16_t)((bits + 7) / 8), q = bits > 1024 ? 32 : 20;

	memset(cap, 0, sizeof(uint16_t) * JC_KC_MAX);
	switch (kind) {
	case JC_KK_DES:
	case JC_KK_AES:
	case JC_KK_SEED:
	case JC_KK_SM4:
	case JC_KK_HMAC:
	case JC_KK_GENERIC:
		cap[JC_KC_KEY] = n;
		break;
	case JC_KK_RSA_PUBLIC:
	case JC_KK_RSA_PRIVATE:
		cap[JC_KC_MODULUS] = cap[JC_KC_EXPONENT] = n;
		break;
	case JC_KK_RSA_CRT:
		cap[JC_KC_P] = cap[JC_KC_Q] = cap[JC_KC_DP1] = cap[JC_KC_DQ1] = cap[JC_KC_PQ] = n / 2;
		break;
	case JC_KK_DSA_PUBLIC:
	case JC_KK_DSA_PRIVATE:
	case JC_KK_DH_PUBLIC:
	case JC_KK_DH_PRIVATE:
		cap[JC_KC_DP] = cap[JC_KC_DG] = n;
		cap[JC_KC_DQ] = q;
		cap[JC_KC_DVAL] = kind == JC_KK_DSA_PRIVATE ? q : n;
		break;
	case JC_KK_EC_PUBLIC:
	case JC_KK_EC_PRIVATE:
	case JC_KK_EC_PARAMS:
		cap[JC_KC_FIELD] = n > 6 ? n : 6;
		cap[JC_KC_A] = cap[JC_KC_B] = n;
		cap[JC_KC_G] = (uint16_t)(1 + 2 * n);
		cap[JC_KC_R] = (uint16_t)(n + 1);
		cap[JC_KC_K] = 2;
		if (kind == JC_KK_EC_PUBLIC)
			cap[JC_KC_ECVAL] = (uint16_t)(1 + 2 * n);
		else if (kind == JC_KK_EC_PRIVATE)
			cap[JC_KC_ECVAL] = n;
		break;
	case JC_KK_XEC_PUBLIC:
	case JC_KK_XEC_PRIVATE:
		cap[JC_KC_ENCODED] = xec_len(named & 0x7FFF, kind == JC_KK_XEC_PRIVATE);
		break;
	default:
		break;
	}
}

/* offset of a component's length in the array */
static size_t comp_off(const uint16_t cap[JC_KC_MAX], int comp)
{
	size_t off = 2;
	int i;

	for (i = 0; i < comp; i++)
		off += cap[i] ? 2u + cap[i] : 0u;
	return off;
}

static size_t data_size(const uint16_t cap[JC_KC_MAX])
{
	return comp_off(cap, JC_KC_MAX);
}

/* the components every initialized key of a kind has */
static uint16_t required(enum jc_key_kind kind)
{
	switch (kind) {
	case JC_KK_RSA_PUBLIC:
	case JC_KK_RSA_PRIVATE:
		return 1 << JC_KC_MODULUS | 1 << JC_KC_EXPONENT;
	case JC_KK_RSA_CRT:
		return 0x1F;
	case JC_KK_DSA_PUBLIC:
	case JC_KK_DSA_PRIVATE:
		return 0x0F;
	case JC_KK_DH_PUBLIC:
	case JC_KK_DH_PRIVATE:
		return 1 << JC_KC_DP | 1 << JC_KC_DG | 1 << JC_KC_DVAL;
	case JC_KK_EC_PUBLIC:
	case JC_KK_EC_PRIVATE:
		return 0x1F | 1 << JC_KC_ECVAL;
	case JC_KK_EC_PARAMS:
		return 0x1F;
	default:
		return 1;
	}
}

/* ------------------------------------------------------------------------
 * The classes
 * ---------------------------------------------------------------------- */

static const struct jc_api_method m_keydes[] = {
	{ 1, 0, "clearKey()V" },      { 2, 0, "getSize()S" },	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" }, { 5, 0, "getKey([BS)B" }, { 6, 0, "setKey([BS)V" },
};
const struct jc_hidden_def jc_hidden_keydes = {
	"jcre/KeyDES", "java/lang/Object", { SEC "Key", SEC "SecretKey", SEC "DESKey" }, 7, 6, m_keydes
};

static const struct jc_api_method m_keyaes[] = {
	{ 1, 0, "clearKey()V" },      { 2, 0, "getSize()S" },	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" }, { 5, 0, "setKey([BS)V" }, { 6, 0, "getKey([BS)B" },
};
const struct jc_hidden_def jc_hidden_keyaes = {
	"jcre/KeyAES", "java/lang/Object", { SEC "Key", SEC "SecretKey", SEC "AESKey" }, 7, 6, m_keyaes
};

static const struct jc_api_method m_keyseed[] = {
	{ 1, 0, "clearKey()V" },      { 2, 0, "getSize()S" },	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" }, { 5, 0, "setKey([BS)V" }, { 6, 0, "getKey([BS)B" },
};
const struct jc_hidden_def jc_hidden_keyseed = {
	"jcre/KeySEED", "java/lang/Object", { SEC "Key", SEC "SecretKey", SEC "KoreanSEEDKey" }, 7, 6, m_keyseed
};

static const struct jc_api_method m_keysm4[] = {
	{ 1, 0, "clearKey()V" },      { 2, 0, "getSize()S" },	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" }, { 5, 0, "setKey([BS)V" }, { 6, 0, "getKey([BS)B" },
};
const struct jc_hidden_def jc_hidden_keysm4 = {
	"jcre/KeySM4", "java/lang/Object", { SEC "Key", SEC "SecretKey", SEC "SM4Key" }, 7, 6, m_keysm4
};

static const struct jc_api_method m_keyhmac[] = {
	{ 1, 0, "clearKey()V" },      { 2, 0, "getSize()S" },	 { 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" }, { 5, 0, "setKey([BSS)V" }, { 6, 0, "getKey([BS)B" },
};
const struct jc_hidden_def jc_hidden_keyhmac = {
	"jcre/KeyHMAC", "java/lang/Object", { SEC "Key", SEC "SecretKey", SEC "HMACKey" }, 7, 6, m_keyhmac
};

static const struct jc_api_method m_keygeneric[] = {
	{ 1, 0, "clearKey()V" },      { 2, 0, "getSize()S" },	 { 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" }, { 5, 0, "setKey([BSS)V" }, { 6, 0, "getKey([BS)S" },
};
const struct jc_hidden_def jc_hidden_keygeneric = {
	"jcre/KeyGeneric", "java/lang/Object", { SEC "Key", SEC "SecretKey", SEC "GenericSecretKey" }, 7, 6,
	m_keygeneric
};

static const struct jc_api_method m_keyrsapublic[] = {
	{ 1, 0, "clearKey()V" },	{ 2, 0, "getSize()S" },	       { 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" },	{ 5, 0, "getExponent([BS)S" }, { 6, 0, "getModulus([BS)S" },
	{ 7, 0, "setExponent([BSS)V" }, { 8, 0, "setModulus([BSS)V" },
};
const struct jc_hidden_def jc_hidden_keyrsapublic = {
	"jcre/KeyRSAPublic", "java/lang/Object", { SEC "Key", SEC "PublicKey", SEC "RSAPublicKey" }, 9, 8,
	m_keyrsapublic
};

static const struct jc_api_method m_keyrsaprivate[] = {
	{ 1, 0, "clearKey()V" },	{ 2, 0, "getSize()S" },	       { 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" },	{ 5, 0, "getExponent([BS)S" }, { 6, 0, "getModulus([BS)S" },
	{ 7, 0, "setExponent([BSS)V" }, { 8, 0, "setModulus([BSS)V" },
};
const struct jc_hidden_def jc_hidden_keyrsaprivate = {
	"jcre/KeyRSAPrivate", "java/lang/Object", { SEC "Key", SEC "PrivateKey", SEC "RSAPrivateKey" }, 9, 8,
	m_keyrsaprivate
};

static const struct jc_api_method m_keyrsacrt[] = {
	{ 1, 0, "clearKey()V" },   { 2, 0, "getSize()S" },     { 3, 0, "getType()B" },	   { 4, 0, "isInitialized()Z" },
	{ 5, 0, "getDP1([BS)S" },  { 6, 0, "getDQ1([BS)S" },   { 7, 0, "getP([BS)S" },	   { 8, 0, "getPQ([BS)S" },
	{ 9, 0, "getQ([BS)S" },	   { 10, 0, "setDP1([BSS)V" }, { 11, 0, "setDQ1([BSS)V" }, { 12, 0, "setP([BSS)V" },
	{ 13, 0, "setPQ([BSS)V" }, { 14, 0, "setQ([BSS)V" },
};
const struct jc_hidden_def jc_hidden_keyrsacrt = {
	"jcre/KeyRSACrt", "java/lang/Object", { SEC "Key", SEC "PrivateKey", SEC "RSAPrivateCrtKey" }, 15, 14,
	m_keyrsacrt
};

static const struct jc_api_method m_keydsapublic[] = {
	{ 1, 0, "clearKey()V" }, { 2, 0, "getSize()S" },   { 3, 0, "getType()B" },  { 4, 0, "isInitialized()Z" },
	{ 5, 0, "getG([BS)S" },	 { 6, 0, "getP([BS)S" },   { 7, 0, "getQ([BS)S" },  { 8, 0, "setG([BSS)V" },
	{ 9, 0, "setP([BSS)V" }, { 10, 0, "setQ([BSS)V" }, { 11, 0, "getY([BS)S" }, { 12, 0, "setY([BSS)V" },
};
const struct jc_hidden_def jc_hidden_keydsapublic = { "jcre/KeyDSAPublic",
						      "java/lang/Object",
						      { SEC "Key", SEC "PublicKey", SEC "DSAKey", SEC "DSAPublicKey" },
						      13,
						      12,
						      m_keydsapublic };

static const struct jc_api_method m_keydsaprivate[] = {
	{ 1, 0, "clearKey()V" }, { 2, 0, "getSize()S" },   { 3, 0, "getType()B" },  { 4, 0, "isInitialized()Z" },
	{ 5, 0, "getG([BS)S" },	 { 6, 0, "getP([BS)S" },   { 7, 0, "getQ([BS)S" },  { 8, 0, "setG([BSS)V" },
	{ 9, 0, "setP([BSS)V" }, { 10, 0, "setQ([BSS)V" }, { 11, 0, "getX([BS)S" }, { 12, 0, "setX([BSS)V" },
};
const struct jc_hidden_def jc_hidden_keydsaprivate = {
	"jcre/KeyDSAPrivate",
	"java/lang/Object",
	{ SEC "Key", SEC "PrivateKey", SEC "DSAKey", SEC "DSAPrivateKey" },
	13,
	12,
	m_keydsaprivate
};

static const struct jc_api_method m_keydhpublic[] = {
	{ 1, 0, "clearKey()V" }, { 2, 0, "getSize()S" },  { 3, 0, "getType()B" },   { 4, 0, "isInitialized()Z" },
	{ 5, 0, "setP([BSS)V" }, { 6, 0, "setQ([BSS)V" }, { 7, 0, "setG([BSS)V" },  { 8, 0, "getP([BS)S" },
	{ 9, 0, "getQ([BS)S" },	 { 10, 0, "getG([BS)S" }, { 11, 0, "setY([BSS)V" }, { 12, 0, "getY([BS)S" },
};
const struct jc_hidden_def jc_hidden_keydhpublic = {
	"jcre/KeyDHPublic", "java/lang/Object", { SEC "Key", SEC "PublicKey", SEC "DHKey", SEC "DHPublicKey" }, 13, 12,
	m_keydhpublic
};

static const struct jc_api_method m_keydhprivate[] = {
	{ 1, 0, "clearKey()V" }, { 2, 0, "getSize()S" },  { 3, 0, "getType()B" },   { 4, 0, "isInitialized()Z" },
	{ 5, 0, "setP([BSS)V" }, { 6, 0, "setQ([BSS)V" }, { 7, 0, "setG([BSS)V" },  { 8, 0, "getP([BS)S" },
	{ 9, 0, "getQ([BS)S" },	 { 10, 0, "getG([BS)S" }, { 11, 0, "setX([BSS)V" }, { 12, 0, "getX([BS)S" },
};
const struct jc_hidden_def jc_hidden_keydhprivate = { "jcre/KeyDHPrivate",
						      "java/lang/Object",
						      { SEC "Key", SEC "PrivateKey", SEC "DHKey", SEC "DHPrivateKey" },
						      13,
						      12,
						      m_keydhprivate };

static const struct jc_api_method m_keyecpublic[] = {
	{ 1, 0, "clearKey()V" },
	{ 2, 0, "getSize()S" },
	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" },
	{ 5, 0, "setFieldFP([BSS)V" },
	{ 6, 0, "setFieldF2M(S)V" },
	{ 7, 0, "setFieldF2M(SSS)V" },
	{ 8, 0, "setA([BSS)V" },
	{ 9, 0, "setB([BSS)V" },
	{ 10, 0, "setG([BSS)V" },
	{ 11, 0, "setR([BSS)V" },
	{ 12, 0, "setK(S)V" },
	{ 13, 0, "getField([BS)S" },
	{ 14, 0, "getA([BS)S" },
	{ 15, 0, "getB([BS)S" },
	{ 16, 0, "getG([BS)S" },
	{ 17, 0, "getR([BS)S" },
	{ 18, 0, "getK()S" },
	{ 19, 0, "copyDomainParametersFrom(Ljavacard/security/ECKey;)V" },
	{ 20, 0, "setW([BSS)V" },
	{ 21, 0, "getW([BS)S" },
};
const struct jc_hidden_def jc_hidden_keyecpublic = {
	"jcre/KeyECPublic", "java/lang/Object", { SEC "Key", SEC "PublicKey", SEC "ECKey", SEC "ECPublicKey" }, 22, 21,
	m_keyecpublic
};

static const struct jc_api_method m_keyecprivate[] = {
	{ 1, 0, "clearKey()V" },
	{ 2, 0, "getSize()S" },
	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" },
	{ 5, 0, "setFieldFP([BSS)V" },
	{ 6, 0, "setFieldF2M(S)V" },
	{ 7, 0, "setFieldF2M(SSS)V" },
	{ 8, 0, "setA([BSS)V" },
	{ 9, 0, "setB([BSS)V" },
	{ 10, 0, "setG([BSS)V" },
	{ 11, 0, "setR([BSS)V" },
	{ 12, 0, "setK(S)V" },
	{ 13, 0, "getField([BS)S" },
	{ 14, 0, "getA([BS)S" },
	{ 15, 0, "getB([BS)S" },
	{ 16, 0, "getG([BS)S" },
	{ 17, 0, "getR([BS)S" },
	{ 18, 0, "getK()S" },
	{ 19, 0, "copyDomainParametersFrom(Ljavacard/security/ECKey;)V" },
	{ 20, 0, "setS([BSS)V" },
	{ 21, 0, "getS([BS)S" },
};
const struct jc_hidden_def jc_hidden_keyecprivate = { "jcre/KeyECPrivate",
						      "java/lang/Object",
						      { SEC "Key", SEC "PrivateKey", SEC "ECKey", SEC "ECPrivateKey" },
						      22,
						      21,
						      m_keyecprivate };

static const struct jc_api_method m_keyecparams[] = {
	{ 1, 0, "clearKey()V" },
	{ 2, 0, "getSize()S" },
	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" },
	{ 5, 0, "setFieldFP([BSS)V" },
	{ 6, 0, "setFieldF2M(S)V" },
	{ 7, 0, "setFieldF2M(SSS)V" },
	{ 8, 0, "setA([BSS)V" },
	{ 9, 0, "setB([BSS)V" },
	{ 10, 0, "setG([BSS)V" },
	{ 11, 0, "setR([BSS)V" },
	{ 12, 0, "setK(S)V" },
	{ 13, 0, "getField([BS)S" },
	{ 14, 0, "getA([BS)S" },
	{ 15, 0, "getB([BS)S" },
	{ 16, 0, "getG([BS)S" },
	{ 17, 0, "getR([BS)S" },
	{ 18, 0, "getK()S" },
	{ 19, 0, "copyDomainParametersFrom(Ljavacard/security/ECKey;)V" },
};
const struct jc_hidden_def jc_hidden_keyecparams = {
	"jcre/KeyECParams", "java/lang/Object", { SEC "Key", SEC "ECKey" }, 20, 19, m_keyecparams
};

static const struct jc_api_method m_keyxecpublic[] = {
	{ 1, 0, "clearKey()V" },
	{ 2, 0, "getSize()S" },
	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" },
	{ 5, 0, "getParams()Ljavacard/security/NamedParameterSpec;" },
	{ 6, 0, "getEncodingLength()S" },
	{ 7, 0, "getEncoded([BS)S" },
	{ 8, 0, "setEncoded([BSS)V" },
};
const struct jc_hidden_def jc_hidden_keyxecpublic = {
	"jcre/KeyXECPublic", "java/lang/Object", { SEC "Key", SEC "PublicKey", SEC "XECKey", SEC "XECPublicKey" }, 9, 8,
	m_keyxecpublic
};

static const struct jc_api_method m_keyxecprivate[] = {
	{ 1, 0, "clearKey()V" },
	{ 2, 0, "getSize()S" },
	{ 3, 0, "getType()B" },
	{ 4, 0, "isInitialized()Z" },
	{ 5, 0, "getParams()Ljavacard/security/NamedParameterSpec;" },
	{ 6, 0, "getEncodingLength()S" },
	{ 7, 0, "getEncoded([BS)S" },
	{ 8, 0, "setEncoded([BSS)V" },
};
const struct jc_hidden_def jc_hidden_keyxecprivate = {
	"jcre/KeyXECPrivate",
	"java/lang/Object",
	{ SEC "Key", SEC "PrivateKey", SEC "XECKey", SEC "XECPrivateKey" },
	9,
	8,
	m_keyxecprivate
};

static const struct {
	enum jc_key_kind kind;
	const char *cls;
} key_classes[] = {
	{ JC_KK_DES, "jcre/KeyDES" },
	{ JC_KK_AES, "jcre/KeyAES" },
	{ JC_KK_SEED, "jcre/KeySEED" },
	{ JC_KK_SM4, "jcre/KeySM4" },
	{ JC_KK_HMAC, "jcre/KeyHMAC" },
	{ JC_KK_GENERIC, "jcre/KeyGeneric" },
	{ JC_KK_RSA_PUBLIC, "jcre/KeyRSAPublic" },
	{ JC_KK_RSA_PRIVATE, "jcre/KeyRSAPrivate" },
	{ JC_KK_RSA_CRT, "jcre/KeyRSACrt" },
	{ JC_KK_DSA_PUBLIC, "jcre/KeyDSAPublic" },
	{ JC_KK_DSA_PRIVATE, "jcre/KeyDSAPrivate" },
	{ JC_KK_DH_PUBLIC, "jcre/KeyDHPublic" },
	{ JC_KK_DH_PRIVATE, "jcre/KeyDHPrivate" },
	{ JC_KK_EC_PUBLIC, "jcre/KeyECPublic" },
	{ JC_KK_EC_PRIVATE, "jcre/KeyECPrivate" },
	{ JC_KK_EC_PARAMS, "jcre/KeyECParams" },
	{ JC_KK_XEC_PUBLIC, "jcre/KeyXECPublic" },
	{ JC_KK_XEC_PRIVATE, "jcre/KeyXECPrivate" },
};

static struct jc_class *hidden_class(struct jc_vm *vm, const char *name)
{
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	unsigned int i;

	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, name))
			return &hp->classes[i];
	return NULL;
}

/* the native state of a key, NULL if r is not one */
static uint8_t *key_state(struct jc_vm *vm, jc_ref r)
{
	struct jc_obj *o = jc_obj(vm, r);
	struct jc_class *c;

	if (!o || o->type != JC_T_INSTANCE)
		return NULL;
	c = jc_obj_class(vm, o);
	if (!c || c->pkg->slot != JC_HIDDEN_SLOT || strncmp(c->nat->api->name, "jcre/Key", 8))
		return NULL;
	return o->data;
}

int jc_key_get(struct jc_vm *vm, jc_ref r, struct jc_key *k)
{
	uint8_t *s;
	struct jc_obj *d;
	uint16_t cap[JC_KC_MAX], len;
	int i;

	if (!r)
		return jc_throw(vm, JC_EXC_NULL, 0);
	s = key_state(vm, r);
	if (!s)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	memset(k, 0, sizeof(*k));
	k->ref = r;
	k->type = (uint8_t)jc_get_short(s + 2 * KEY_TYPE);
	k->bits = (uint16_t)jc_get_short(s + 2 * KEY_BITS);
	k->named = (uint16_t)jc_get_short(s + 2 * KEY_NAMED);
	k->kind = kind_of(k->type, k->named);
	if (k->kind == JC_KK_NONE) {
		/* a key of a combination without a type constant */
		k->kind = (enum jc_key_kind)(k->named >> 8);
		k->named &= 0xFF;
	}
	k->f2m = is_f2m(k->type) || (k->named & 0x4000);
	d = jc_obj(vm, (jc_ref)jc_get_short(s + 2 * KEY_DATA));
	if (!d || !d->data)
		return jc_throw(vm, JC_EXC_NULL, 0);
	caps(k->kind, k->bits, k->named, cap);
	k->set = (uint16_t)jc_get_short(d->data);
	for (i = 0; i < JC_KC_MAX; i++) {
		size_t off = comp_off(cap, i);

		if (!cap[i])
			continue;
		len = (uint16_t)jc_get_short(d->data + off);
		if (!(k->set & (1 << i)) || len > cap[i])
			len = 0;
		k->c[i] = d->data + off + 2;
		k->len[i] = len;
	}
	return 0;
}

bool jc_key_initialized(const struct jc_key *k)
{
	uint16_t req = required(k->kind);

	return (k->set & req) == req;
}

static struct jc_obj *key_data(struct jc_vm *vm, jc_ref r)
{
	uint8_t *s = key_state(vm, r);

	return s ? jc_obj(vm, (jc_ref)jc_get_short(s + 2 * KEY_DATA)) : NULL;
}

int jc_key_put(struct jc_vm *vm, const struct jc_key *k, int comp, const uint8_t *val, size_t len)
{
	struct jc_obj *d = key_data(vm, k->ref);
	uint16_t cap[JC_KC_MAX];
	size_t off;
	uint8_t hdr[2];

	if (!d)
		return jc_throw(vm, JC_EXC_NULL, 0);
	caps(k->kind, k->bits, k->named, cap);
	if (len > cap[comp])
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	off = comp_off(cap, comp);
	jc_put_short(hdr, (int16_t)len);
	if (jc_heap_write(vm, d, d->data + off, hdr, 2, true) < 0 ||
	    jc_heap_write(vm, d, d->data + off + 2, val, len, true) < 0)
		return -1;
	jc_put_short(hdr, (int16_t)(jc_get_short(d->data) | (1 << comp)));
	return jc_heap_write(vm, d, d->data, hdr, 2, true);
}

static int key_clear(struct jc_vm *vm, jc_ref r)
{
	struct jc_obj *d = key_data(vm, r);
	uint16_t cap[JC_KC_MAX];
	struct jc_key k;
	size_t n;
	uint8_t z[64];

	if (jc_key_get(vm, r, &k) < 0 || !d)
		return -1;
	caps(k.kind, k.bits, k.named, cap);
	memset(z, 0, sizeof(z));
	/* the values too, not only the mask */
	for (n = 0; n < data_size(cap);) {
		size_t c = data_size(cap) - n < sizeof(z) ? data_size(cap) - n : sizeof(z);

		if (jc_heap_write(vm, d, d->data + n, z, c, true) < 0)
			return -1;
		n += c;
	}
	return 0;
}

/* make a key; kind for the combinations without a type constant */
static jc_ref make_key(struct jc_vm *vm, uint8_t type, enum jc_key_kind kind, bool f2m, uint8_t mem, uint16_t bits,
		       uint16_t named, uint8_t ctx)
{
	uint16_t cap[JC_KC_MAX];
	struct jc_class *c = NULL;
	jc_ref obj, data;
	uint8_t *s;
	unsigned int i;

	for (i = 0; i < sizeof(key_classes) / sizeof(key_classes[0]); i++)
		if (key_classes[i].kind == kind)
			c = hidden_class(vm, key_classes[i].cls);
	if (!c)
		return (jc_ref)jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM) & 0;
	caps(kind, bits, named, cap);
	data = jc_new_array(vm, JC_T_BYTE, (uint16_t)data_size(cap), 0, mem, ctx);
	if (!data)
		return 0;
	obj = jc_new_instance(vm, c, ctx);
	if (!obj)
		return 0;
	s = jc_obj(vm, obj)->data;
	jc_put_short(s + 2 * KEY_TYPE, type);
	jc_put_short(s + 2 * KEY_BITS, (int16_t)bits);
	if (kind_of(type, named) == JC_KK_NONE)
		/* remember the kind and the field with the parameters */
		named = (uint16_t)(kind << 8 | (f2m ? 0x40 : 0) | (named & 0xFF));
	jc_put_short(s + 2 * KEY_NAMED, (int16_t)named);
	jc_put_short(s + 2 * KEY_DATA, (int16_t)data);
	return obj;
}

/* sizes the reference implementation accepts */
static bool size_ok(enum jc_key_kind kind, bool f2m, uint16_t bits)
{
	switch (kind) {
	case JC_KK_DES:
		return bits == 128 || bits == 192;
	case JC_KK_AES:
		return bits == 128 || bits == 192 || bits == 256 || bits == 512;
	case JC_KK_SEED:
	case JC_KK_SM4:
		return bits == 128;
	case JC_KK_HMAC:
	case JC_KK_GENERIC:
		return bits >= 8 && bits <= 1024 && bits % 8 == 0;
	case JC_KK_RSA_PUBLIC:
	case JC_KK_RSA_PRIVATE:
	case JC_KK_RSA_CRT:
		return bits >= 512 && bits <= 4096 && bits % 32 == 0;
	case JC_KK_DSA_PUBLIC:
	case JC_KK_DSA_PRIVATE:
	case JC_KK_DH_PUBLIC:
	case JC_KK_DH_PRIVATE:
		return bits == 1024 || bits == 2048;
	case JC_KK_EC_PUBLIC:
	case JC_KK_EC_PRIVATE:
	case JC_KK_EC_PARAMS:
		return f2m ? bits >= 113 && bits <= SS_EC2M_MAX_M - 50 : bits >= 48 && bits <= SS_ECP_MAX_BITS;
	default:
		return false;
	}
}

jc_ref jc_key_build(struct jc_vm *vm, uint8_t type, uint16_t bits, uint8_t ctx)
{
	enum jc_key_kind kind = kind_of(type, 0);

	/* DH public keys in transient memory and the DSA and DH parameters
	 * are not there */
	if (kind == JC_KK_NONE || type == JC_KT_XEC || type == JC_KT_DH_PUBLIC_TRANSIENT_DESELECT ||
	    type == JC_KT_DH_PUBLIC_TRANSIENT_RESET || !size_ok(kind, is_f2m(type), bits)) {
		jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
		return 0;
	}
	return make_key(vm, type, kind, is_f2m(type), mem_of(type), bits, 0, ctx);
}

/* ------------------------------------------------------------------------
 * KeyBuilder
 * ---------------------------------------------------------------------- */

static int kb_build(ARGS)
{
	jc_ref k = jc_key_build(vm, (uint8_t)a[0], (uint16_t)a[1], vm->caller_ctx);

	if (!k)
		return -1;
	r[0] = (jc_word)k;
	return 0;
}

/* algorithmic type and memory type to the key's type, its kind */
static int alg_type(uint8_t alg, uint8_t mem, uint8_t *type, enum jc_key_kind *kind, bool *f2m)
{
	/* types for persistent, CLEAR_ON_RESET, CLEAR_ON_DESELECT */
	static const struct {
		uint8_t alg;
		enum jc_key_kind kind;
		bool f2m;
		uint8_t t[3];
	} map[] = {
		{ 1, JC_KK_DES, false, { JC_KT_DES, JC_KT_DES_TRANSIENT_RESET, JC_KT_DES_TRANSIENT_DESELECT } },
		{ 2, JC_KK_AES, false, { JC_KT_AES, JC_KT_AES_TRANSIENT_RESET, JC_KT_AES_TRANSIENT_DESELECT } },
		{ 3, JC_KK_DSA_PUBLIC, false, { JC_KT_DSA_PUBLIC, 0, 0 } },
		{ 4,
		  JC_KK_DSA_PRIVATE,
		  false,
		  { JC_KT_DSA_PRIVATE, JC_KT_DSA_PRIVATE_TRANSIENT_RESET, JC_KT_DSA_PRIVATE_TRANSIENT_DESELECT } },
		{ 5, JC_KK_EC_PUBLIC, true, { JC_KT_EC_F2M_PUBLIC, 0, 0 } },
		{ 6,
		  JC_KK_EC_PRIVATE,
		  true,
		  { JC_KT_EC_F2M_PRIVATE, JC_KT_EC_F2M_PRIVATE_TRANSIENT_RESET,
		    JC_KT_EC_F2M_PRIVATE_TRANSIENT_DESELECT } },
		{ 7, JC_KK_EC_PUBLIC, false, { JC_KT_EC_FP_PUBLIC, 0, 0 } },
		{ 8,
		  JC_KK_EC_PRIVATE,
		  false,
		  { JC_KT_EC_FP_PRIVATE, JC_KT_EC_FP_PRIVATE_TRANSIENT_RESET,
		    JC_KT_EC_FP_PRIVATE_TRANSIENT_DESELECT } },
		{ 9, JC_KK_HMAC, false, { JC_KT_HMAC, JC_KT_HMAC_TRANSIENT_RESET, JC_KT_HMAC_TRANSIENT_DESELECT } },
		{ 10, JC_KK_SEED, false, { JC_KT_SEED, JC_KT_SEED_TRANSIENT_RESET, JC_KT_SEED_TRANSIENT_DESELECT } },
		{ 11, JC_KK_RSA_PUBLIC, false, { JC_KT_RSA_PUBLIC, 0, 0 } },
		{ 12,
		  JC_KK_RSA_PRIVATE,
		  false,
		  { JC_KT_RSA_PRIVATE, JC_KT_RSA_PRIVATE_TRANSIENT_RESET, JC_KT_RSA_PRIVATE_TRANSIENT_DESELECT } },
		{ 13,
		  JC_KK_RSA_CRT,
		  false,
		  { JC_KT_RSA_CRT_PRIVATE, JC_KT_RSA_CRT_PRIVATE_TRANSIENT_RESET,
		    JC_KT_RSA_CRT_PRIVATE_TRANSIENT_DESELECT } },
		{ 14, JC_KK_DH_PUBLIC, false, { JC_KT_DH_PUBLIC, 0, 0 } },
		{ 15,
		  JC_KK_DH_PRIVATE,
		  false,
		  { JC_KT_DH_PRIVATE, JC_KT_DH_PRIVATE_TRANSIENT_RESET, JC_KT_DH_PRIVATE_TRANSIENT_DESELECT } },
		{ 16, JC_KK_EC_PARAMS, true, { JC_KT_EC_F2M_PARAMETERS, 0, 0 } },
		{ 17, JC_KK_EC_PARAMS, false, { JC_KT_EC_FP_PARAMETERS, 0, 0 } },
		{ 20, JC_KK_GENERIC, false, { JC_KT_GENERIC_SECRET, 0, 0 } },
		/* SM4 has one type, also for the transient keys */
		{ 21, JC_KK_SM4, false, { JC_KT_SM4, JC_KT_SM4, JC_KT_SM4 } },
	};
	unsigned int i;

	if (mem > JC_MEM_DESELECT)
		return -1;
	for (i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
		if (map[i].alg != alg)
			continue;
		*type = map[i].t[mem];
		*kind = map[i].kind;
		*f2m = map[i].f2m;
		return 0;
	}
	return -1;
}

static jc_ref build_alg(struct jc_vm *vm, uint8_t alg, uint8_t mem, uint16_t bits)
{
	enum jc_key_kind kind;
	uint8_t type;
	bool f2m;

	if (alg_type(alg, mem, &type, &kind, &f2m) < 0 || !size_ok(kind, f2m, bits)) {
		jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
		return 0;
	}
	return make_key(vm, type, kind, f2m, mem, bits, 0, vm->caller_ctx);
}

static int kb_build_alg(ARGS)
{
	jc_ref k = build_alg(vm, (uint8_t)a[0], (uint8_t)a[1], (uint16_t)a[2]);

	if (!k)
		return -1;
	r[0] = (jc_word)k;
	return 0;
}

/* copy the components of from that are domain parameters into to */
static int copy_domain(struct jc_vm *vm, const struct jc_key *to, const struct jc_key *from, bool check)
{
	int last, i;

	switch (to->kind) {
	case JC_KK_EC_PUBLIC:
	case JC_KK_EC_PRIVATE:
	case JC_KK_EC_PARAMS:
		if (from->kind != JC_KK_EC_PUBLIC && from->kind != JC_KK_EC_PRIVATE && from->kind != JC_KK_EC_PARAMS)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		last = JC_KC_K;
		break;
	case JC_KK_DSA_PUBLIC:
	case JC_KK_DSA_PRIVATE:
	case JC_KK_DH_PUBLIC:
	case JC_KK_DH_PRIVATE:
		last = JC_KC_DG;
		break;
	default:
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	}
	if (to->f2m != from->f2m || to->bits != from->bits)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (check && (from->set & 0x1F) != 0x1F)
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	if (check && last == JC_KC_K) {
		/* the parameters must make a curve with the generator on it */
		struct ss_ecp_curve cp;
		struct ss_ec2m_curve cb;

		if ((from->f2m ? jc_key_ec2m(vm, from, &cb) : jc_key_ecp(vm, from, &cp)) < 0) {
			vm->thrown = 0;
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		}
	}
	for (i = 0; i <= last; i++) {
		uint8_t buf[2 * SS_ECP_MAX_BYTES + 2];

		if (!(from->set & (1 << i)))
			continue;
		/* the bytes move between heap objects: copy them first */
		memcpy(buf, from->c[i], from->len[i]);
		if (jc_key_put(vm, to, i, buf, from->len[i]) < 0)
			return -1;
	}
	return 0;
}

static int kb_build_shared(ARGS)
{
	struct jc_key to, from;
	jc_ref k;

	if (jc_key_get(vm, jc_arg_ref(a, 2), &from) < 0)
		return -1;
	k = build_alg(vm, (uint8_t)a[0], (uint8_t)a[1], from.bits);
	if (!k || jc_key_get(vm, k, &to) < 0 || jc_key_get(vm, jc_arg_ref(a, 2), &from) < 0)
		return -1;
	if (copy_domain(vm, &to, &from, false) < 0)
		return -1;
	r[0] = (jc_word)k;
	return 0;
}

static int16_t spec_name(struct jc_vm *vm, jc_ref spec)
{
	uint8_t *s = jc_native_state(vm, spec, jc_api_class(vm, SEC "NamedParameterSpec"));

	return s ? jc_get_short(s) : 0;
}

static bool xec_supported(uint16_t named)
{
	return named == NP_ED25519 || named == NP_X25519 || named == NP_ED448 || named == NP_X448 ||
	       named_curve(named) != NULL;
}

static int kb_build_xec(ARGS)
{
	jc_ref spec = jc_arg_ref(a, 0);
	uint16_t named, attr = (uint16_t)a[1];
	jc_ref k;

	if (!spec)
		return jc_throw(vm, JC_EXC_NULL, 0);
	named = (uint16_t)spec_name(vm, spec);
	if (!xec_supported(named))
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	/* the attributes: private or public, and the memory type */
	if ((attr & 0x7FFF) > JC_MEM_DESELECT)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	k = make_key(vm, JC_KT_XEC, (attr & 0x8000) ? JC_KK_XEC_PRIVATE : JC_KK_XEC_PUBLIC, false,
		     (uint8_t)(attr & 0x7FFF), xec_bits(named), (uint16_t)(named | (attr & 0x8000)), vm->caller_ctx);
	if (!k)
		return -1;
	r[0] = (jc_word)k;
	return 0;
}

static int kb_memory_type(ARGS)
{
	struct jc_key k;
	struct jc_obj *d;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	d = key_data(vm, k.ref);
	r[0] = d ? d->mem : 0;
	return 0;
}

/* ------------------------------------------------------------------------
 * The key methods
 * ---------------------------------------------------------------------- */

static int key_m_clear(ARGS)
{
	(void)r;
	return key_clear(vm, jc_arg_ref(a, 0));
}

static int key_m_size(ARGS)
{
	struct jc_key k;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	r[0] = (jc_word)k.bits;
	return 0;
}

static int key_m_type(ARGS)
{
	struct jc_key k;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	r[0] = (int8_t)k.type;
	return 0;
}

static int key_m_initialized(ARGS)
{
	struct jc_key k;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	r[0] = jc_key_initialized(&k);
	return 0;
}

/* get(byte[] buf, short off) of a component: its length */
static int get_comp(struct jc_vm *vm, jc_word *a, jc_word *r, int comp)
{
	struct jc_key k;
	uint8_t *buf;
	uint16_t blen;
	struct jc_obj *o;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &buf, &blen, &o) < 0)
		return -1;
	if (!(k.set & (1 << comp)))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	if (jc_check_range(vm, a[2], k.len[comp], blen) < 0)
		return -1;
	if (jc_heap_write(vm, o, buf + a[2], k.c[comp], k.len[comp], false) < 0)
		return -1;
	r[0] = (jc_word)k.len[comp];
	return 0;
}

/* set(byte[] buf, short off, short len) of a component, 1 to cap bytes */
static int set_comp(struct jc_vm *vm, jc_word *a, int comp)
{
	struct jc_key k;
	uint8_t *buf, tmp[SS_MPI_BYTES / 2 + 8];
	uint16_t blen, cap[JC_KC_MAX];
	int16_t len = a[3];

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &buf, &blen, NULL) < 0)
		return -1;
	if (len < 0 || jc_check_range(vm, a[2], len, blen) < 0)
		return len < 0 ? jc_throw(vm, JC_EXC_ARRAY_INDEX, 0) : -1;
	caps(k.kind, k.bits, k.named, cap);
	if (len == 0 || len > cap[comp] || (size_t)len > sizeof(tmp))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	memcpy(tmp, buf + a[2], (size_t)len);
	return jc_key_put(vm, &k, comp, tmp, (size_t)len);
}

/* setKey(byte[], short) of DES, AES, SEED, SM4: the whole key */
static int secret_set(ARGS)
{
	struct jc_key k;
	uint8_t *buf, tmp[64];
	uint16_t blen, n;

	(void)r;
	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &buf, &blen, NULL) < 0)
		return -1;
	n = (uint16_t)(k.bits / 8);
	if (jc_check_range(vm, a[2], n, blen) < 0)
		return -1;
	memcpy(tmp, buf + a[2], n);
	return jc_key_put(vm, &k, JC_KC_KEY, tmp, n);
}

/* getKey(byte[], short) returning a byte or a short */
static int secret_get(ARGS)
{
	return get_comp(vm, a, r, JC_KC_KEY);
}

/* setKey(byte[], short, short) of HMAC and generic keys */
static int secret_set_len(ARGS)
{
	(void)r;
	return set_comp(vm, a, JC_KC_KEY);
}

#define GETSET(name, comp)                       \
	static int get_##name(ARGS)              \
	{                                        \
		return get_comp(vm, a, r, comp); \
	}                                        \
	static int set_##name(ARGS)              \
	{                                        \
		(void)r;                         \
		return set_comp(vm, a, comp);    \
	}

GETSET(modulus, JC_KC_MODULUS)
GETSET(exponent, JC_KC_EXPONENT)
GETSET(dp1, JC_KC_DP1)
GETSET(dq1, JC_KC_DQ1)
GETSET(pq, JC_KC_PQ)
GETSET(dsa_p, JC_KC_DP)
GETSET(dsa_q, JC_KC_DQ)
GETSET(dsa_g, JC_KC_DG)
GETSET(dsa_val, JC_KC_DVAL)
GETSET(ec_a, JC_KC_A)
GETSET(ec_b, JC_KC_B)
GETSET(ec_r, JC_KC_R)

/* EC: the field */
static int ec_set_fp(ARGS)
{
	struct jc_key k;

	(void)r;
	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (k.f2m)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	if (a[3] != (k.bits + 7) / 8)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return set_comp(vm, a, JC_KC_FIELD);
}

static int ec_set_f2m(struct jc_vm *vm, jc_ref key, int16_t e1, int16_t e2, int16_t e3)
{
	struct jc_key k;
	uint8_t f[6];

	if (jc_key_get(vm, key, &k) < 0)
		return -1;
	if (!k.f2m)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	if (e1 <= 0 || e1 >= (int)k.bits || e2 < 0 || e3 < 0 || ((e2 || e3) && !(e1 > e2 && e2 > e3 && e3 > 0)))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	jc_put_short(f, e1);
	jc_put_short(f + 2, e2);
	jc_put_short(f + 4, e3);
	return jc_key_put(vm, &k, JC_KC_FIELD, f, 6);
}

static int ec_set_f2m_tri(ARGS)
{
	(void)r;
	return ec_set_f2m(vm, jc_arg_ref(a, 0), a[1], 0, 0);
}

static int ec_set_f2m_penta(ARGS)
{
	(void)r;
	return ec_set_f2m(vm, jc_arg_ref(a, 0), a[1], a[2], a[3]);
}

/* the field: p, or the reduction polynomial of (m + 8) / 8 bytes */
static int ec_get_field(ARGS)
{
	struct jc_key k;
	uint8_t *buf, f[SS_EC2M_LIMBS * 4 + 1];
	uint16_t blen, n;
	struct jc_obj *o;
	int i;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (!k.f2m)
		return get_comp(vm, a, r, JC_KC_FIELD);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &buf, &blen, &o) < 0)
		return -1;
	if (!(k.set & 1))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	n = (uint16_t)((k.bits + 8) / 8);
	memset(f, 0, sizeof(f));
	f[n - 1 - k.bits / 8] |= (uint8_t)(1 << (k.bits % 8));
	for (i = 0; i < 3; i++) {
		int e = jc_get_short(k.c[JC_KC_FIELD] + 2 * i);

		if (e > 0)
			f[n - 1 - e / 8] |= (uint8_t)(1 << (e % 8));
	}
	f[n - 1] |= 1;
	if (jc_check_range(vm, a[2], n, blen) < 0 || jc_heap_write(vm, o, buf + a[2], f, n, false) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

/* G and W: uncompressed points only, as the reference implementation */
static int ec_set_point(struct jc_vm *vm, jc_word *a, int comp)
{
	struct jc_key k;
	uint8_t *buf;
	uint16_t blen;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &buf, &blen, NULL) < 0)
		return -1;
	if (a[3] < 0 || jc_check_range(vm, a[2], a[3], blen) < 0)
		return a[3] < 0 ? jc_throw(vm, JC_EXC_ARRAY_INDEX, 0) : -1;
	if (a[3] != 1 + 2 * ((k.bits + 7) / 8) || buf[a[2]] != 0x04)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return set_comp(vm, a, comp);
}

static int ec_set_g(ARGS)
{
	(void)r;
	return ec_set_point(vm, a, JC_KC_G);
}

static int ec_get_g(ARGS)
{
	return get_comp(vm, a, r, JC_KC_G);
}

static int ec_set_w(ARGS)
{
	(void)r;
	return ec_set_point(vm, a, JC_KC_ECVAL);
}

static int ec_get_val(ARGS)
{
	return get_comp(vm, a, r, JC_KC_ECVAL);
}

static int ec_set_s(ARGS)
{
	(void)r;
	return set_comp(vm, a, JC_KC_ECVAL);
}

static int ec_set_k(ARGS)
{
	struct jc_key k;
	uint8_t v[2];

	(void)r;
	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	jc_put_short(v, a[1]);
	return jc_key_put(vm, &k, JC_KC_K, v, 2);
}

static int ec_get_k(ARGS)
{
	struct jc_key k;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (!(k.set & (1 << JC_KC_K)))
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	r[0] = jc_get_short(k.c[JC_KC_K]);
	return 0;
}

static int ec_copy_domain(ARGS)
{
	struct jc_key to, from;

	(void)r;
	if (jc_key_get(vm, jc_arg_ref(a, 0), &to) < 0 || jc_key_get(vm, jc_arg_ref(a, 1), &from) < 0)
		return -1;
	return copy_domain(vm, &to, &from, true);
}

/* XEC */
static int xec_params(ARGS)
{
	struct jc_key k;
	struct jc_class *c = jc_api_class(vm, SEC "NamedParameterSpec");
	jc_ref spec;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	spec = c ? jc_new_instance(vm, c, vm->caller_ctx) : 0;
	if (!spec)
		return -1;
	jc_put_short(jc_obj(vm, spec)->data, (int16_t)(k.named & 0x7FFF));
	r[0] = (jc_word)spec;
	return 0;
}

static int xec_enc_len(ARGS)
{
	struct jc_key k;

	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	r[0] = (jc_word)xec_len(k.named & 0x7FFF, k.kind == JC_KK_XEC_PRIVATE);
	return 0;
}

static int xec_get(ARGS)
{
	return get_comp(vm, a, r, JC_KC_ENCODED);
}

static int xec_set(ARGS)
{
	struct jc_key k;

	(void)r;
	if (jc_key_get(vm, jc_arg_ref(a, 0), &k) < 0)
		return -1;
	if (a[3] != xec_len(k.named & 0x7FFF, k.kind == JC_KK_XEC_PRIVATE))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return set_comp(vm, a, JC_KC_ENCODED);
}

/* ------------------------------------------------------------------------
 * NamedParameterSpec, CryptoException
 * ---------------------------------------------------------------------- */

static int np_get_instance(ARGS)
{
	struct jc_class *c = jc_api_class(vm, SEC "NamedParameterSpec");
	uint16_t named = (uint16_t)a[0];
	jc_ref spec;

	/* any value: what is not supported fails where it is used */
	spec = c ? jc_new_instance(vm, c, vm->caller_ctx) : 0;
	if (!spec)
		return -1;
	jc_put_short(jc_obj(vm, spec)->data, (int16_t)named);
	r[0] = (jc_word)spec;
	return 0;
}

static int np_get_name(ARGS)
{
	r[0] = spec_name(vm, jc_arg_ref(a, 0));
	return 0;
}

static int ce_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), jc_api_class(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int ce_throw(ARGS)
{
	(void)r;
	return jc_crypto_throw(vm, a[0]);
}

/* ------------------------------------------------------------------------
 * Domain parameters of the engines
 * ---------------------------------------------------------------------- */

int jc_key_ecp(struct jc_vm *vm, const struct jc_key *k, struct ss_ecp_curve *c)
{
	const struct jc_curve *d;
	int rc;

	if (k->kind == JC_KK_XEC_PUBLIC || k->kind == JC_KK_XEC_PRIVATE) {
		d = named_curve(k->named & 0x7FFF);
		if (!d || d->f2m)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
		rc = ss_ecp_curve_init(c, d->p, d->p_len, d->a, d->p_len, d->b, d->p_len, d->g, d->g_len, d->n,
				       d->n_len);
	} else {
		if (k->f2m || (k->set & 0x1F) != 0x1F)
			return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
		rc = ss_ecp_curve_init(c, k->c[JC_KC_FIELD], k->len[JC_KC_FIELD], k->c[JC_KC_A], k->len[JC_KC_A],
				       k->c[JC_KC_B], k->len[JC_KC_B], k->c[JC_KC_G], k->len[JC_KC_G], k->c[JC_KC_R],
				       k->len[JC_KC_R]);
	}
	if (rc < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return 0;
}

int jc_key_ec2m(struct jc_vm *vm, const struct jc_key *k, struct ss_ec2m_curve *c)
{
	const uint8_t *f = k->c[JC_KC_FIELD];

	if (!k->f2m || (k->set & 0x1F) != 0x1F)
		return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	if (ss_ec2m_curve_init(c, k->bits, (size_t)jc_get_short(f), (size_t)jc_get_short(f + 2),
			       (size_t)jc_get_short(f + 4), k->c[JC_KC_A], k->len[JC_KC_A], k->c[JC_KC_B],
			       k->len[JC_KC_B], k->c[JC_KC_G], k->len[JC_KC_G], k->c[JC_KC_R], k->len[JC_KC_R]) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return 0;
}

int jc_random(void *arg, uint8_t *buf, size_t len)
{
	(void)arg;
	return ss_utils_random(buf, len) < 0 ? -1 : 0;
}

/* ------------------------------------------------------------------------
 * KeyPair
 * ---------------------------------------------------------------------- */

enum { KP_ALG, KP_PUB, KP_PRIV, KP_CELLS };

#define KP_RSA 1
#define KP_RSA_CRT 2
#define KP_DSA 3
#define KP_EC_F2M 4
#define KP_EC_FP 5
#define KP_DH 6

static uint8_t *kp_state(struct jc_vm *vm, jc_ref r)
{
	return jc_native_state(vm, r, jc_api_class(vm, SEC "KeyPair"));
}

static int kp_set(struct jc_vm *vm, jc_ref kp, uint8_t *s, int i, int16_t v)
{
	uint8_t b[2];

	jc_put_short(b, v);
	return jc_heap_write(vm, jc_obj(vm, kp), s + 2 * i, b, 2, true);
}

static int kp_init(ARGS)
{
	jc_ref kp = jc_arg_ref(a, 0);
	uint8_t *s = kp_state(vm, kp), alg = (uint8_t)a[1], tpub, tpriv;
	uint16_t bits = (uint16_t)a[2];
	jc_ref pub, priv;

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	switch (alg) {
	case KP_RSA:
		tpub = JC_KT_RSA_PUBLIC;
		tpriv = JC_KT_RSA_PRIVATE;
		break;
	case KP_RSA_CRT:
		tpub = JC_KT_RSA_PUBLIC;
		tpriv = JC_KT_RSA_CRT_PRIVATE;
		break;
	case KP_DSA:
		tpub = JC_KT_DSA_PUBLIC;
		tpriv = JC_KT_DSA_PRIVATE;
		break;
	case KP_EC_F2M:
		tpub = JC_KT_EC_F2M_PUBLIC;
		tpriv = JC_KT_EC_F2M_PRIVATE;
		break;
	case KP_EC_FP:
		tpub = JC_KT_EC_FP_PUBLIC;
		tpriv = JC_KT_EC_FP_PRIVATE;
		break;
	case KP_DH:
		tpub = JC_KT_DH_PUBLIC;
		tpriv = JC_KT_DH_PRIVATE;
		break;
	default:
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	}
	pub = jc_key_build(vm, tpub, bits, jc_obj(vm, kp)->ctx);
	if (!pub)
		return -1;
	priv = jc_key_build(vm, tpriv, bits, jc_obj(vm, kp)->ctx);
	if (!priv)
		return -1;
	if (kp_set(vm, kp, s, KP_ALG, alg) < 0 || kp_set(vm, kp, s, KP_PUB, (int16_t)pub) < 0 ||
	    kp_set(vm, kp, s, KP_PRIV, (int16_t)priv) < 0)
		return -1;
	return 0;
}

static int kp_init_keys(ARGS)
{
	jc_ref kp = jc_arg_ref(a, 0);
	uint8_t *s = kp_state(vm, kp), alg;
	struct jc_key pub, priv;

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_key_get(vm, jc_arg_ref(a, 1), &pub) < 0 || jc_key_get(vm, jc_arg_ref(a, 2), &priv) < 0)
		return -1;
	switch (pub.kind) {
	case JC_KK_RSA_PUBLIC:
		alg = priv.kind == JC_KK_RSA_CRT ? KP_RSA_CRT : KP_RSA;
		if (priv.kind != JC_KK_RSA_CRT && priv.kind != JC_KK_RSA_PRIVATE)
			alg = 0;
		break;
	case JC_KK_DSA_PUBLIC:
		alg = priv.kind == JC_KK_DSA_PRIVATE ? KP_DSA : 0;
		break;
	case JC_KK_EC_PUBLIC:
		alg = priv.kind == JC_KK_EC_PRIVATE && pub.f2m == priv.f2m ? (pub.f2m ? KP_EC_F2M : KP_EC_FP) : 0;
		break;
	case JC_KK_DH_PUBLIC:
		alg = priv.kind == JC_KK_DH_PRIVATE ? KP_DH : 0;
		break;
	case JC_KK_XEC_PUBLIC:
		alg = priv.kind == JC_KK_XEC_PRIVATE ? 0x80 : 0;
		break;
	default:
		alg = 0;
	}
	if (!alg || pub.bits != priv.bits)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (kp_set(vm, kp, s, KP_ALG, alg) < 0 || kp_set(vm, kp, s, KP_PUB, (int16_t)pub.ref) < 0 ||
	    kp_set(vm, kp, s, KP_PRIV, (int16_t)priv.ref) < 0)
		return -1;
	return 0;
}

static int kp_get_public(ARGS)
{
	uint8_t *s = kp_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = jc_get_short(s + 2 * KP_PUB);
	return 0;
}

static int kp_get_private(ARGS)
{
	uint8_t *s = kp_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = jc_get_short(s + 2 * KP_PRIV);
	return 0;
}

/* put an integer as a component of len bytes (0: its own length) */
static int put_mpi(struct jc_vm *vm, const struct jc_key *k, int comp, const struct ss_mpi *v, size_t len)
{
	uint8_t buf[SS_MPI_BYTES];

	if (!len)
		len = ss_mpi_bytes(v);
	if (!len)
		len = 1;
	ss_mpi_to_bytes(v, buf, len);
	return jc_key_put(vm, k, comp, buf, len);
}

static int gen_rsa(struct jc_vm *vm, const struct jc_key *pub, const struct jc_key *priv)
{
	struct ss_mpi e, n, d;
	struct ss_rsa_crt crt;
	size_t k = pub->bits / 8;

	if (pub->set & (1 << JC_KC_EXPONENT))
		ss_mpi_from_bytes(&e, pub->c[JC_KC_EXPONENT], pub->len[JC_KC_EXPONENT]);
	else
		ss_mpi_set_u32(&e, 65537);
	if (ss_rsa_generate(pub->bits, &e, &n, &d, &crt, jc_random, NULL) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (put_mpi(vm, pub, JC_KC_MODULUS, &n, k) < 0)
		return -1;
	if (!(pub->set & (1 << JC_KC_EXPONENT)) && put_mpi(vm, pub, JC_KC_EXPONENT, &e, 0) < 0)
		return -1;
	if (priv->kind == JC_KK_RSA_CRT) {
		if (put_mpi(vm, priv, JC_KC_P, &crt.p, k / 2) < 0 || put_mpi(vm, priv, JC_KC_Q, &crt.q, k / 2) < 0 ||
		    put_mpi(vm, priv, JC_KC_DP1, &crt.dp, k / 2) < 0 ||
		    put_mpi(vm, priv, JC_KC_DQ1, &crt.dq, k / 2) < 0 ||
		    put_mpi(vm, priv, JC_KC_PQ, &crt.qinv, k / 2) < 0)
			return -1;
	} else if (put_mpi(vm, priv, JC_KC_MODULUS, &n, k) < 0 || put_mpi(vm, priv, JC_KC_EXPONENT, &d, k) < 0) {
		return -1;
	}
	ss_ct_memzero(&d, sizeof(d));
	ss_ct_memzero(&crt, sizeof(crt));
	return 0;
}

/* DSA domain parameters (FIPS 186-4 A.1 in outline: a prime q of N bits,
 * then p = 2 q c + 1 of L bits, g = h^((p - 1) / q)) */
static int dsa_params(size_t lbits, size_t nbits, struct ss_mpi *p, struct ss_mpi *q, struct ss_mpi *g)
{
	struct ss_mpi t, c, two, e, h;
	int tries;

	if (ss_mpi_gen_prime(q, nbits, NULL, jc_random, NULL) < 0)
		return -1;
	ss_mpi_set_u32(&two, 2);
	for (tries = 0; tries < 100000; tries++) {
		uint8_t buf[SS_MPI_BYTES / 2];

		/* a random X of L bits, p = X - (X mod 2q) + 1 */
		if (jc_random(NULL, buf, lbits / 8) < 0)
			return -1;
		buf[0] |= 0x80;
		ss_mpi_from_bytes(&t, buf, lbits / 8);
		ss_mpi_mul(&c, q, &two);
		ss_mpi_mod(&e, &t, &c);
		ss_mpi_sub(&t, &t, &e);
		ss_mpi_add_u32(p, &t, 1);
		if (ss_mpi_bits(p) != lbits)
			continue;
		if (ss_mpi_is_prime(p, lbits >= 2048 ? 4 : 5, jc_random, NULL))
			break;
	}
	if (tries == 100000)
		return -1;
	ss_mpi_sub_u32(&t, p, 1);
	ss_mpi_div(&e, NULL, &t, q);
	for (ss_mpi_set_u32(&h, 2);; ss_mpi_add_u32(&h, &h, 1)) {
		ss_mpi_mod_exp(g, &h, &e, p);
		if (ss_mpi_cmp_u32(g, 1) > 0)
			return 0;
	}
}

/* DSA and DH: x random below q (or a 256-bit or (p bits - 1) one without
 * q), y = g^x mod p */
static int gen_dl(struct jc_vm *vm, const struct jc_key *pub, const struct jc_key *priv, bool dsa)
{
	struct ss_mpi p, q, g, x, y, lim;
	bool have = (pub->set & 0x07) == 0x07 || (!dsa && (pub->set & 0x05) == 0x05);
	size_t n = pub->bits / 8;

	if (!have && !dsa) {
		/* the groups of RFC 5114 */
		const uint8_t *dp = pub->bits == 1024 ? jc_dh1024_p : jc_dh2048_p,
			      *dq = pub->bits == 1024 ? jc_dh1024_q : jc_dh2048_q,
			      *dg = pub->bits == 1024 ? jc_dh1024_g : jc_dh2048_g;
		size_t ql = pub->bits == 1024 ? jc_dh1024_q_len : jc_dh2048_q_len;

		ss_mpi_from_bytes(&p, dp, n);
		ss_mpi_from_bytes(&q, dq, ql);
		ss_mpi_from_bytes(&g, dg, n);
	} else if (!have) {
		if (dsa_params(pub->bits, pub->bits > 1024 ? 256 : 160, &p, &q, &g) < 0)
			return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	} else {
		ss_mpi_from_bytes(&p, pub->c[JC_KC_DP], pub->len[JC_KC_DP]);
		ss_mpi_from_bytes(&g, pub->c[JC_KC_DG], pub->len[JC_KC_DG]);
		if (pub->set & (1 << JC_KC_DQ))
			ss_mpi_from_bytes(&q, pub->c[JC_KC_DQ], pub->len[JC_KC_DQ]);
		else
			ss_mpi_zero(&q);
	}
	if (!ss_mpi_is_odd(&p) || ss_mpi_cmp_u32(&g, 1) <= 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (ss_mpi_is_zero(&q))
		ss_mpi_sub_u32(&lim, &p, 1);
	else
		lim = q;
	if (ss_mpi_random_below(&x, &lim, jc_random, NULL) < 0 || ss_mpi_mod_exp(&y, &g, &x, &p) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (!have) {
		if (put_mpi(vm, pub, JC_KC_DP, &p, n) < 0 || put_mpi(vm, pub, JC_KC_DQ, &q, 0) < 0 ||
		    put_mpi(vm, pub, JC_KC_DG, &g, n) < 0)
			return -1;
	}
	if (put_mpi(vm, pub, JC_KC_DVAL, &y, n) < 0)
		return -1;
	if (jc_key_get(vm, pub->ref, (struct jc_key *)pub) < 0 || copy_domain(vm, priv, pub, false) < 0)
		return -1;
	return put_mpi(vm, priv, JC_KC_DVAL, &x, ss_mpi_is_zero(&q) ? n : ss_mpi_bytes(&q));
}

/* the default curve into the domain parameters of a key */
static int put_curve(struct jc_vm *vm, const struct jc_key *k, const struct jc_curve *d)
{
	size_t len = (d->bits + 7) / 8;
	uint8_t v[2];

	if (d->f2m) {
		uint8_t f[6];

		jc_put_short(f, (int16_t)d->k[0]);
		jc_put_short(f + 2, (int16_t)d->k[1]);
		jc_put_short(f + 4, (int16_t)d->k[2]);
		if (jc_key_put(vm, k, JC_KC_FIELD, f, 6) < 0)
			return -1;
	} else if (jc_key_put(vm, k, JC_KC_FIELD, d->p, d->p_len) < 0) {
		return -1;
	}
	jc_put_short(v, d->h);
	if (jc_key_put(vm, k, JC_KC_A, d->a, len) < 0 || jc_key_put(vm, k, JC_KC_B, d->b, len) < 0 ||
	    jc_key_put(vm, k, JC_KC_G, d->g, d->g_len) < 0 || jc_key_put(vm, k, JC_KC_R, d->n, d->n_len) < 0 ||
	    jc_key_put(vm, k, JC_KC_K, v, 2) < 0)
		return -1;
	return 0;
}

static int gen_ec(struct jc_vm *vm, struct jc_key *pub, struct jc_key *priv)
{
	uint8_t w[2 * SS_ECP_MAX_BYTES + 1 + 80];
	struct ss_mpi s;
	size_t len = (pub->bits + 7) / 8;
	int wl;

	if ((pub->set & 0x1F) != 0x1F) {
		if ((priv->set & 0x1F) == 0x1F) {
			if (copy_domain(vm, pub, priv, false) < 0)
				return -1;
		} else {
			const struct jc_curve *d = default_curve(pub->f2m, pub->bits);

			if (!d)
				return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
			if (put_curve(vm, pub, d) < 0)
				return -1;
		}
		if (jc_key_get(vm, pub->ref, pub) < 0)
			return -1;
	}
	if (pub->f2m) {
		struct ss_ec2m_curve c;
		struct ss_ec2m_point pt;

		if (jc_key_ec2m(vm, pub, &c) < 0 || ss_mpi_random_below(&s, &c.n, jc_random, NULL) < 0)
			return -1;
		ss_ec2m_mul(&c, &pt, &s, NULL);
		wl = ss_ec2m_encode(&c, &pt, false, w);
	} else {
		struct ss_ecp_curve c;
		struct ss_ecp_point pt;

		if (jc_key_ecp(vm, pub, &c) < 0 || ss_mpi_random_below(&s, &c.n, jc_random, NULL) < 0)
			return -1;
		ss_ecp_mul(&c, &pt, &s, NULL);
		wl = ss_ecp_encode(&c, &pt, false, w);
	}
	if (wl < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (jc_key_put(vm, pub, JC_KC_ECVAL, w, (size_t)wl) < 0)
		return -1;
	if (jc_key_get(vm, pub->ref, pub) < 0 || copy_domain(vm, priv, pub, false) < 0)
		return -1;
	if (put_mpi(vm, priv, JC_KC_ECVAL, &s, len) < 0)
		return -1;
	ss_ct_memzero(&s, sizeof(s));
	return 0;
}

static int gen_xec(struct jc_vm *vm, struct jc_key *pub, struct jc_key *priv, uint16_t named)
{
	uint8_t sk[SS_ED_MAX_LEN + 8], pk[2 * SS_ECP_MAX_BYTES + 1];
	size_t sl = xec_len(named, true), pl = xec_len(named, false);

	if ((pub->named & 0x7FFF) != named || (priv->named & 0x7FFF) != named)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	if (named == NP_X25519 || named == NP_X448 || named == NP_ED25519 || named == NP_ED448) {
		if (jc_random(NULL, sk, sl) < 0)
			return -1;
		if (named == NP_X25519)
			ss_x25519(pk, sk, NULL);
		else if (named == NP_X448)
			ss_x448(pk, sk, NULL);
		else
			ss_ed_public(named == NP_ED25519 ? SS_ED25519 : SS_ED448, pk, sk);
	} else {
		struct ss_ecp_curve c;
		struct ss_ecp_point pt;
		struct ss_mpi s;

		if (jc_key_ecp(vm, pub, &c) < 0 || ss_mpi_random_below(&s, &c.n, jc_random, NULL) < 0)
			return -1;
		ss_mpi_to_bytes(&s, sk, sl);
		ss_ecp_mul(&c, &pt, &s, NULL);
		ss_ecp_encode(&c, &pt, false, pk);
		ss_ct_memzero(&s, sizeof(s));
	}
	if (jc_key_put(vm, pub, JC_KC_ENCODED, pk, pl) < 0 || jc_key_put(vm, priv, JC_KC_ENCODED, sk, sl) < 0)
		return -1;
	ss_ct_memzero(sk, sizeof(sk));
	return 0;
}

static int kp_generate(struct jc_vm *vm, jc_ref kp, uint16_t named)
{
	uint8_t *s = kp_state(vm, kp);
	struct jc_key pub, priv;
	uint8_t alg;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	alg = (uint8_t)jc_get_short(s + 2 * KP_ALG);
	if (jc_key_get(vm, (jc_ref)jc_get_short(s + 2 * KP_PUB), &pub) < 0 ||
	    jc_key_get(vm, (jc_ref)jc_get_short(s + 2 * KP_PRIV), &priv) < 0)
		return -1;
	switch (alg) {
	case KP_RSA:
	case KP_RSA_CRT:
		return gen_rsa(vm, &pub, &priv);
	case KP_DSA:
		return gen_dl(vm, &pub, &priv, true);
	case KP_DH:
		return gen_dl(vm, &pub, &priv, false);
	case KP_EC_F2M:
	case KP_EC_FP:
		return gen_ec(vm, &pub, &priv);
	case 0x80:
		return gen_xec(vm, &pub, &priv, named ? named : (uint16_t)(pub.named & 0x7FFF));
	default:
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	}
}

static int kp_gen(ARGS)
{
	(void)r;
	return kp_generate(vm, jc_arg_ref(a, 0), 0);
}

static int kp_gen_spec(ARGS)
{
	jc_ref spec = jc_arg_ref(a, 1);
	uint16_t named;

	(void)r;
	if (!spec)
		return kp_generate(vm, jc_arg_ref(a, 0), 0);
	named = (uint16_t)spec_name(vm, spec);
	if (!named)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return kp_generate(vm, jc_arg_ref(a, 0), named);
}

/* ------------------------------------------------------------------------
 * Table
 * ---------------------------------------------------------------------- */

#define N(c, s, f)                   \
	{                            \
		SEC c, s, f, 0, 0, 0 \
	}
#define K(s, f)                            \
	{                                  \
		"jcre/Key*", s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_keys[] = {
	{ SEC "CryptoException", "<init>(S)V", ce_init, 0, 0, 0 },
	N("CryptoException", "throwIt(S)V", ce_throw),
	N("KeyBuilder", "buildKey(BSZ)Ljavacard/security/Key;", kb_build),
	N("KeyBuilder", "buildKey(BBSZ)Ljavacard/security/Key;", kb_build_alg),
	N("KeyBuilder", "buildKeyWithSharedDomain(BBLjavacard/security/Key;Z)Ljavacard/security/Key;", kb_build_shared),
	N("KeyBuilder", "buildXECKey(Ljavacard/security/NamedParameterSpec;SZ)Ljavacard/security/Key;", kb_build_xec),
	N("KeyBuilder", "getMemoryType(Ljavacard/security/Key;)B", kb_memory_type),
	{ SEC "NamedParameterSpec", NULL, NULL, 1, 0, 0 },
	N("NamedParameterSpec", "getInstance(S)Ljavacard/security/NamedParameterSpec;", np_get_instance),
	N("NamedParameterSpec", "getName()S", np_get_name),
	{ SEC "KeyPair", NULL, NULL, KP_CELLS, KP_PUB, 2 },
	N("KeyPair", "<init>(BS)V", kp_init),
	N("KeyPair", "<init>(Ljavacard/security/PublicKey;Ljavacard/security/PrivateKey;)V", kp_init_keys),
	N("KeyPair", "genKeyPair()V", kp_gen),
	N("KeyPair", "genKeyPair(Ljavacard/security/AlgorithmParameterSpec;)V", kp_gen_spec),
	N("KeyPair", "getPrivate()Ljavacard/security/PrivateKey;", kp_get_private),
	N("KeyPair", "getPublic()Ljavacard/security/PublicKey;", kp_get_public),
	/* the key classes: state words, the key methods by signature */
	{ "jcre/Key*", NULL, jc_no_new, KEY_CELLS, KEY_DATA, 1 },
	K("clearKey()V", key_m_clear),
	K("getSize()S", key_m_size),
	K("getType()B", key_m_type),
	K("isInitialized()Z", key_m_initialized),
	K("getKey([BS)B", secret_get),
	K("getKey([BS)S", secret_get),
	K("setKey([BS)V", secret_set),
	K("setKey([BSS)V", secret_set_len),
	K("getModulus([BS)S", get_modulus),
	K("setModulus([BSS)V", set_modulus),
	K("getExponent([BS)S", get_exponent),
	K("setExponent([BSS)V", set_exponent),
	K("getDP1([BS)S", get_dp1),
	K("setDP1([BSS)V", set_dp1),
	K("getDQ1([BS)S", get_dq1),
	K("setDQ1([BSS)V", set_dq1),
	K("getPQ([BS)S", get_pq),
	K("setPQ([BSS)V", set_pq),
	/* EC before DSA and DH: G is not at the same place */
	{ "jcre/KeyEC*", "setG([BSS)V", ec_set_g, 0, 0, 0 },
	{ "jcre/KeyEC*", "getG([BS)S", ec_get_g, 0, 0, 0 },
	/* DSA and DH, the P and Q of RSA CRT keys */
	K("getP([BS)S", get_dsa_p),
	K("setP([BSS)V", set_dsa_p),
	K("getQ([BS)S", get_dsa_q),
	K("setQ([BSS)V", set_dsa_q),
	K("getG([BS)S", get_dsa_g),
	K("setG([BSS)V", set_dsa_g),
	K("getX([BS)S", get_dsa_val),
	K("setX([BSS)V", set_dsa_val),
	K("getY([BS)S", get_dsa_val),
	K("setY([BSS)V", set_dsa_val),
	/* EC */
	K("setFieldFP([BSS)V", ec_set_fp),
	K("setFieldF2M(S)V", ec_set_f2m_tri),
	K("setFieldF2M(SSS)V", ec_set_f2m_penta),
	K("getField([BS)S", ec_get_field),
	K("setA([BSS)V", set_ec_a),
	K("getA([BS)S", get_ec_a),
	K("setB([BSS)V", set_ec_b),
	K("getB([BS)S", get_ec_b),
	K("setR([BSS)V", set_ec_r),
	K("getR([BS)S", get_ec_r),
	K("setK(S)V", ec_set_k),
	K("getK()S", ec_get_k),
	K("setW([BSS)V", ec_set_w),
	K("getW([BS)S", ec_get_val),
	K("setS([BSS)V", ec_set_s),
	K("getS([BS)S", ec_get_val),
	K("copyDomainParametersFrom(Ljavacard/security/ECKey;)V", ec_copy_domain),
	/* XEC */
	K("getParams()Ljavacard/security/NamedParameterSpec;", xec_params),
	K("getEncodingLength()S", xec_enc_len),
	K("getEncoded([BS)S", xec_get),
	K("setEncoded([BSS)V", xec_set),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
