/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The state of the cryptographic engines outside the heap (see
 * jc_crypto.h), and the simple engines of javacard.security:
 * MessageDigest, InitializedMessageDigest, RandomData, Checksum and their
 * one-shot forms.
 *
 * MessageDigest and InitializedMessageDigest give the same methods
 * different virtual method tokens (doIntermediateMessageDigest() came
 * later); their implementations here are two classes of the runtime, and
 * the binding maps the tokens of the subclass onto its superclass's
 * (jc_native.c).
 */

#include <string.h>
#include <open-uicc/softsim/mem.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_hash.h"
#include "jc_crypto.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define SEC "javacard/security/"

/* ------------------------------------------------------------------------
 * Engine state
 * ---------------------------------------------------------------------- */

struct jc_engine *jc_engine_of(struct jc_vm *vm, jc_ref obj, size_t size)
{
	struct jc_engine *e;
	struct jc_obj *o = jc_obj(vm, obj);

	for (e = vm->engines; e; e = e->next) {
		if (e->obj != obj)
			continue;
		if (e->size >= size)
			return e;
		/* a larger state for another algorithm of the same object */
		break;
	}
	if (e) {
		struct jc_engine *n = SS_ALLOC_N(sizeof(*n) + size), **pp;

		if (!n)
			return NULL;
		memcpy(n, e, sizeof(*n) + e->size);
		memset(n->data + e->size, 0, size - e->size);
		n->size = size;
		for (pp = &vm->engines; *pp != e; pp = &(*pp)->next)
			;
		*pp = n;
		ss_ct_memzero(e, sizeof(*e) + e->size);
		SS_FREE(e);
		return n;
	}
	e = SS_ALLOC_N(sizeof(*e) + size);
	if (!e)
		return NULL;
	memset(e, 0, sizeof(*e) + size);
	e->obj = obj;
	e->ctx = o ? o->ctx : 0;
	e->size = size;
	e->next = vm->engines;
	vm->engines = e;
	return e;
}

void jc_engine_clear(struct jc_engine *e)
{
	e->init = false;
	e->mode = 0;
	e->key = 0;
	ss_ct_memzero(e->data, e->size);
}

int jc_engine_key(struct jc_vm *vm, const struct jc_engine *e, struct jc_key *k)
{
	if (e->key) {
		if (jc_key_get(vm, e->key, k) < 0)
			return -1;
		if (!jc_key_initialized(k))
			return jc_crypto_throw(vm, JC_CE_UNINITIALIZED_KEY);
	}
	if (!e->init || !e->key)
		return jc_crypto_throw(vm, JC_CE_INVALID_INIT);
	return 0;
}

int jc_init_key(struct jc_vm *vm, jc_ref key, struct jc_key *k)
{
	if (!key)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return jc_key_get(vm, key, k);
}

void jc_crypto_clear(struct jc_vm *vm, uint8_t mem, int ctx)
{
	struct jc_engine *e;

	(void)ctx;
	if (mem != JC_MEM_RESET)
		return;
	for (e = vm->engines; e; e = e->next) {
		e->init = false;
		ss_ct_memzero(e->data, e->size);
	}
}

void jc_crypto_freed(struct jc_vm *vm, jc_ref r)
{
	struct jc_engine **pp = &vm->engines;

	while (*pp) {
		struct jc_engine *e = *pp;

		if (e->obj == r) {
			*pp = e->next;
			ss_ct_memzero(e, sizeof(*e) + e->size);
			SS_FREE(e);
		} else {
			pp = &e->next;
		}
	}
}

void jc_crypto_roots(struct jc_vm *vm, void (*root)(void *g, jc_ref r), void *g)
{
	struct jc_engine *e;

	for (e = vm->engines; e; e = e->next)
		if (e->key)
			root(g, e->key);
}

void jc_crypto_exit(struct jc_vm *vm)
{
	while (vm->engines)
		jc_crypto_freed(vm, vm->engines->obj);
}

/* the engine's state words: algorithm, external access */
enum { ENG_ALG, ENG_EXT, ENG_CELLS };

static uint8_t *eng_state(struct jc_vm *vm, jc_ref r)
{
	struct jc_obj *o = jc_obj(vm, r);

	if (!o || o->type != JC_T_INSTANCE)
		return NULL;
	return o->data;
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

/* a new engine object of a class with its algorithm; one-shot objects
 * are temporary entry points of the JCRE */
static jc_ref new_engine(struct jc_vm *vm, const char *cls, int16_t alg, bool ext, bool oneshot)
{
	struct jc_class *c = rt_class(vm, cls);
	jc_ref o;

	if (!c)
		return (jc_ref)(jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM) & 0);
	o = jc_new_instance(vm, c, oneshot ? JC_CTX_JCRE : vm->caller_ctx);
	if (!o)
		return 0;
	jc_put_short(jc_obj(vm, o)->data + 2 * ENG_ALG, alg);
	jc_put_short(jc_obj(vm, o)->data + 2 * ENG_EXT, ext);
	if (oneshot)
		vm->objs[o].flags |= JC_OF_TEMP_ENTRY;
	if (!jc_engine_of(vm, o, 0))
		return 0;
	return o;
}

static int16_t eng_alg(struct jc_vm *vm, jc_ref r)
{
	uint8_t *s = eng_state(vm, r);

	return s ? jc_get_short(s + 2 * ENG_ALG) : 0;
}

/* in(buf, off, len) of the caller: data and length checked */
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

/* write n bytes to out(buf, off) of the caller */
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

/* ------------------------------------------------------------------------
 * MessageDigest
 * ---------------------------------------------------------------------- */

/* the digests by their constants 1..11 */
static const enum ss_hash_alg md_algs[] = {
	SS_HASH_SHA1,	SS_HASH_MD5,	  SS_HASH_RIPEMD160, SS_HASH_SHA256,   SS_HASH_SHA384,	 SS_HASH_SHA512,
	SS_HASH_SHA224, SS_HASH_SHA3_224, SS_HASH_SHA3_256,  SS_HASH_SHA3_384, SS_HASH_SHA3_512, SS_HASH_SM3,
};

int jc_md_alg(int alg, enum ss_hash_alg *out)
{
	if (alg < 1 || alg > (int)(sizeof(md_algs) / sizeof(md_algs[0])))
		return -1;
	*out = md_algs[alg - 1];
	return 0;
}

struct md_state {
	bool started;
	struct ss_hash h;
};

static int md_get(struct jc_vm *vm, jc_ref obj, struct md_state **st, enum ss_hash_alg *alg)
{
	struct jc_engine *e;

	*st = NULL;
	*alg = SS_HASH_SHA1;
	if (!eng_state(vm, obj))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_md_alg(eng_alg(vm, obj), alg) < 0)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	e = jc_engine_of(vm, obj, sizeof(struct md_state));
	if (!e)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	*st = (struct md_state *)e->data;
	if (!(*st)->started) {
		ss_hash_init(&(*st)->h, *alg);
		(*st)->started = true;
	}
	return 0;
}

static int md_new(struct jc_vm *vm, jc_word *a, jc_word *r, const char *cls, bool oneshot)
{
	enum ss_hash_alg h;
	jc_ref o;

	if (jc_md_alg((int8_t)a[0], &h) < 0)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = new_engine(vm, cls, (int8_t)a[0], oneshot ? false : a[1] != 0, oneshot);
	if (!o)
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int md_get_instance(ARGS)
{
	return md_new(vm, a, r, "jcre/MessageDigestImpl", false);
}

static int md_get_init_instance(ARGS)
{
	return md_new(vm, a, r, "jcre/InitializedMessageDigestImpl", false);
}

static int md_os_open(ARGS)
{
	return md_new(vm, a, r, SEC "MessageDigest$OneShot", true);
}

static int imd_os_open(ARGS)
{
	return md_new(vm, a, r, SEC "InitializedMessageDigest$OneShot", true);
}

static int md_intermediate_supported(ARGS)
{
	enum ss_hash_alg h;

	(void)vm;
	r[0] = jc_md_alg((int8_t)a[0], &h) == 0;
	return 0;
}

static int md_algorithm(ARGS)
{
	if (!eng_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = eng_alg(vm, jc_arg_ref(a, 0));
	return 0;
}

static int md_length(ARGS)
{
	enum ss_hash_alg h;

	if (!eng_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_md_alg(eng_alg(vm, jc_arg_ref(a, 0)), &h) < 0)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	r[0] = (jc_word)ss_hash_len(h);
	return 0;
}

static int md_reset(ARGS)
{
	struct md_state *st;
	enum ss_hash_alg h;

	(void)r;
	if (md_get(vm, jc_arg_ref(a, 0), &st, &h) < 0)
		return -1;
	ss_hash_init(&st->h, h);
	return 0;
}

static int md_update(ARGS)
{
	struct md_state *st;
	enum ss_hash_alg h;
	const uint8_t *in;

	(void)r;
	if (md_get(vm, jc_arg_ref(a, 0), &st, &h) < 0 || in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	ss_hash_update(&st->h, in, (size_t)a[3]);
	return 0;
}

static int md_final(ARGS)
{
	struct md_state *st;
	enum ss_hash_alg h;
	const uint8_t *in;
	uint8_t d[SS_HASH_MAX_LEN];
	size_t n;

	if (md_get(vm, jc_arg_ref(a, 0), &st, &h) < 0 || in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	ss_hash_update(&st->h, in, (size_t)a[3]);
	n = ss_hash_len(h);
	ss_hash_final(&st->h, d);
	ss_hash_init(&st->h, h);
	if (out_bytes(vm, jc_arg_ref(a, 4), a[5], d, n) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int md_intermediate(ARGS)
{
	struct md_state *st;
	enum ss_hash_alg h;
	struct ss_hash copy;
	uint8_t d[SS_HASH_MAX_LEN];
	size_t n;

	if (md_get(vm, jc_arg_ref(a, 0), &st, &h) < 0)
		return -1;
	copy = st->h;
	n = ss_hash_len(h);
	ss_hash_final(&copy, d);
	if (out_bytes(vm, jc_arg_ref(a, 1), a[2], d, n) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

/* setInitialDigest(state, off, len, digested length, off, len) */
static int md_set_initial(ARGS)
{
	struct md_state *st;
	enum ss_hash_alg h;
	const uint8_t *state, *lb;
	uint64_t total = 0;
	int16_t i;

	(void)r;
	if (md_get(vm, jc_arg_ref(a, 0), &st, &h) < 0 || in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &state) < 0 ||
	    in_range(vm, jc_arg_ref(a, 4), a[5], a[6], &lb) < 0)
		return -1;
	if (a[6] > 8)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	for (i = 0; i < a[6]; i++)
		total = total << 8 | lb[i];
	if (!ss_hash_has_state(h))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_USE);
	if (ss_hash_set_state(&st->h, h, state, (size_t)a[3], total) < 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	return 0;
}

int jc_oneshot_close(ARGS)
{
	jc_ref o = jc_arg_ref(a, 0);

	(void)r;
	if (!eng_state(vm, o))
		return jc_throw(vm, JC_EXC_NULL, 0);
	jc_crypto_freed(vm, o);
	/* the object stays until it is collected; it does nothing more */
	jc_put_short(jc_obj(vm, o)->data + 2 * ENG_ALG, 0);
	vm->gc_requested = true;
	return 0;
}

/* ------------------------------------------------------------------------
 * RandomData
 * ---------------------------------------------------------------------- */

static int rd_new(struct jc_vm *vm, jc_word *a, jc_word *r, bool ext, bool oneshot)
{
	int8_t alg = (int8_t)a[0];
	jc_ref o;

	if (alg < 1 || alg > 6)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = new_engine(vm, oneshot ? SEC "RandomData$OneShot" : "jcre/RandomDataImpl", alg, ext, oneshot);
	if (!o)
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int rd_get_instance(ARGS)
{
	return rd_new(vm, a, r, false, false);
}

static int rd_get_instance_ext(ARGS)
{
	return rd_new(vm, a, r, a[1] != 0, false);
}

static int rd_os_open(ARGS)
{
	return rd_new(vm, a, r, false, true);
}

static int rd_fill(struct jc_vm *vm, jc_word *a)
{
	uint8_t buf[256];
	int16_t off = a[2], len = a[3];
	uint8_t *d;
	uint16_t l;
	struct jc_obj *o;

	if (!eng_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &l, &o) < 0)
		return -1;
	if (len < 0 || off < 0 || off + len > l)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	/* no random bytes asked for (as the reference implementation) */
	if (len == 0)
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	while (len > 0) {
		size_t n = len > (int16_t)sizeof(buf) ? sizeof(buf) : (size_t)len;

		if (jc_random(NULL, buf, n) < 0)
			return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		if (jc_heap_write(vm, o, d + off, buf, n, false) < 0)
			return -1;
		off = (int16_t)(off + n);
		len = (int16_t)(len - n);
	}
	return 0;
}

static int rd_generate(ARGS)
{
	(void)r;
	return rd_fill(vm, a);
}

/* nextBytes(): the offset after the bytes */
static int rd_next(ARGS)
{
	if (rd_fill(vm, a) < 0)
		return -1;
	r[0] = (jc_word)(a[2] + a[3]);
	return 0;
}

/* setSeed(): supplements the seed of the card's source */
static int rd_seed(ARGS)
{
	const uint8_t *in;

	(void)r;
	if (!eng_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	return in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in);
}

/* ------------------------------------------------------------------------
 * Checksum: ISO 3309 CRC-16 (x^16 + x^12 + x^5 + 1, MSB first) and CRC-32
 * (the reflected polynomial of ISO 3309), both with the final value
 * complemented; the initial value is 0 unless init() sets it
 * ---------------------------------------------------------------------- */

struct ck_state {
	uint32_t init, crc;
	bool started;
};

static int ck_get(struct jc_vm *vm, jc_ref obj, struct ck_state **st, int8_t *alg)
{
	struct jc_engine *e;

	if (!eng_state(vm, obj))
		return jc_throw(vm, JC_EXC_NULL, 0);
	*alg = (int8_t)eng_alg(vm, obj);
	e = jc_engine_of(vm, obj, sizeof(struct ck_state));
	if (!e)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	*st = (struct ck_state *)e->data;
	if (!(*st)->started) {
		(*st)->started = true;
		(*st)->crc = (*st)->init;
	}
	return 0;
}

static uint32_t crc_update(int8_t alg, uint32_t crc, const uint8_t *p, size_t n)
{
	size_t i;
	int b;

	for (i = 0; i < n; i++) {
		if (alg == 1) {
			crc ^= (uint32_t)p[i] << 8;
			for (b = 0; b < 8; b++)
				crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xFFFF : (crc << 1) & 0xFFFF;
		} else {
			crc ^= p[i];
			for (b = 0; b < 8; b++)
				crc = (crc & 1) ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
		}
	}
	return crc;
}

static int ck_get_instance(ARGS)
{
	int8_t alg = (int8_t)a[0];
	jc_ref o;

	if (alg != 1 && alg != 2)
		return jc_crypto_throw(vm, JC_CE_NO_SUCH_ALGORITHM);
	o = new_engine(vm, "jcre/ChecksumImpl", alg, a[1] != 0, false);
	if (!o)
		return -1;
	r[0] = (jc_word)o;
	return 0;
}

static int ck_init(ARGS)
{
	struct ck_state *st;
	const uint8_t *in;
	int8_t alg;
	int16_t i;

	(void)r;
	if (ck_get(vm, jc_arg_ref(a, 0), &st, &alg) < 0 || in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	if (a[3] != (alg == 1 ? 2 : 4))
		return jc_crypto_throw(vm, JC_CE_ILLEGAL_VALUE);
	st->init = 0;
	for (i = 0; i < a[3]; i++)
		st->init = st->init << 8 | in[i];
	st->crc = st->init;
	return 0;
}

static int ck_update(ARGS)
{
	struct ck_state *st;
	const uint8_t *in;
	int8_t alg;

	(void)r;
	if (ck_get(vm, jc_arg_ref(a, 0), &st, &alg) < 0 || in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	st->crc = crc_update(alg, st->crc, in, (size_t)a[3]);
	return 0;
}

static int ck_final(ARGS)
{
	struct ck_state *st;
	const uint8_t *in;
	uint8_t out[4];
	uint32_t v;
	int8_t alg;
	size_t n;

	if (ck_get(vm, jc_arg_ref(a, 0), &st, &alg) < 0 || in_range(vm, jc_arg_ref(a, 1), a[2], a[3], &in) < 0)
		return -1;
	v = crc_update(alg, st->crc, in, (size_t)a[3]);
	n = alg == 1 ? 2 : 4;
	v ^= alg == 1 ? 0xFFFFu : 0xFFFFFFFFu;
	out[0] = (uint8_t)(v >> (8 * (n - 1)));
	out[1] = (uint8_t)(v >> (8 * (n - 2)));
	if (n == 4) {
		out[2] = (uint8_t)(v >> 8);
		out[3] = (uint8_t)v;
	}
	st->crc = st->init;
	if (out_bytes(vm, jc_arg_ref(a, 4), a[5], out, n) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int eng_algorithm(ARGS)
{
	if (!eng_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = (int8_t)eng_alg(vm, jc_arg_ref(a, 0));
	return 0;
}

/* ------------------------------------------------------------------------
 * The classes of the runtime and the table
 * ---------------------------------------------------------------------- */

static const struct jc_api_method m_md[] = {
	{ 1, 0, "doFinal([BSS[BS)S" }, { 2, 0, "getAlgorithm()B" }, { 3, 0, "getLength()B" },
	{ 4, 0, "reset()V" },	       { 5, 0, "update([BSS)V" },   { 6, 0, "doIntermediateMessageDigest([BS)S" },
};
const struct jc_hidden_def jc_hidden_md = { "jcre/MessageDigestImpl", SEC "MessageDigest", { NULL }, 7, 6, m_md };

static const struct jc_api_method m_imd[] = {
	{ 1, 0, "doFinal([BSS[BS)S" },
	{ 2, 0, "getAlgorithm()B" },
	{ 3, 0, "getLength()B" },
	{ 4, 0, "reset()V" },
	{ 5, 0, "update([BSS)V" },
	{ 6, 0, "setInitialDigest([BSS[BSS)V" },
	{ 7, 0, "doIntermediateMessageDigest([BS)S" },
};
const struct jc_hidden_def jc_hidden_imd = {
	"jcre/InitializedMessageDigestImpl", SEC "InitializedMessageDigest", { NULL }, 8, 7, m_imd
};

static const struct jc_api_method m_rd[] = {
	{ 1, 0, "generateData([BSS)V" },
	{ 2, 0, "setSeed([BSS)V" },
	{ 3, 0, "nextBytes([BSS)S" },
	{ 4, 0, "getAlgorithm()B" },
};
const struct jc_hidden_def jc_hidden_rd = { "jcre/RandomDataImpl", SEC "RandomData", { NULL }, 5, 4, m_rd };

static const struct jc_api_method m_ck[] = {
	{ 1, 0, "init([BSS)V" },
	{ 2, 0, "getAlgorithm()B" },
	{ 3, 0, "doFinal([BSS[BS)S" },
	{ 4, 0, "update([BSS)V" },
};
const struct jc_hidden_def jc_hidden_ck = { "jcre/ChecksumImpl", SEC "Checksum", { NULL }, 5, 4, m_ck };

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}
#define MD_METHODS(c)                                                                                                \
	N(c, "doFinal([BSS[BS)S", md_final), N(c, "getAlgorithm()B", md_algorithm), N(c, "getLength()B", md_length), \
		N(c, "reset()V", md_reset), N(c, "update([BSS)V", md_update),                                        \
		N(c, "doIntermediateMessageDigest([BS)S", md_intermediate)

const struct jc_native jc_natives_engines[] = {
	N(SEC "MessageDigest", "getInstance(BZ)Ljavacard/security/MessageDigest;", md_get_instance),
	N(SEC "MessageDigest", "getInitializedMessageDigestInstance(BZ)Ljavacard/security/InitializedMessageDigest;",
	  md_get_init_instance),
	N(SEC "MessageDigest", "isIntermediateMessageDigestSupported(B)Z", md_intermediate_supported),
	{ "jcre/MessageDigestImpl", NULL, jc_no_new, ENG_CELLS, 0, 0 },
	MD_METHODS("jcre/MessageDigestImpl"),
	{ "jcre/InitializedMessageDigestImpl", NULL, jc_no_new, ENG_CELLS, 0, 0 },
	MD_METHODS("jcre/InitializedMessageDigestImpl"),
	N("jcre/InitializedMessageDigestImpl", "setInitialDigest([BSS[BSS)V", md_set_initial),
	{ SEC "MessageDigest$OneShot", NULL, jc_no_new, ENG_CELLS, 0, 0 },
	N(SEC "MessageDigest$OneShot", "open(B)Ljavacard/security/MessageDigest$OneShot;", md_os_open),
	MD_METHODS(SEC "MessageDigest$OneShot"),
	N(SEC "MessageDigest$OneShot", "close()V", jc_oneshot_close),
	{ SEC "InitializedMessageDigest$OneShot", NULL, jc_no_new, ENG_CELLS, 0, 0 },
	N(SEC "InitializedMessageDigest$OneShot", "open(B)Ljavacard/security/InitializedMessageDigest$OneShot;",
	  imd_os_open),
	MD_METHODS(SEC "InitializedMessageDigest$OneShot"),
	N(SEC "InitializedMessageDigest$OneShot", "setInitialDigest([BSS[BSS)V", md_set_initial),
	N(SEC "InitializedMessageDigest$OneShot", "close()V", jc_oneshot_close),
	/* RandomData */
	N(SEC "RandomData", "getInstance(B)Ljavacard/security/RandomData;", rd_get_instance),
	N(SEC "RandomData", "getInstance(BZ)Ljavacard/security/RandomData;", rd_get_instance_ext),
	{ "jcre/RandomDataImpl", NULL, jc_no_new, ENG_CELLS, 0, 0 },
	N("jcre/RandomDataImpl", "generateData([BSS)V", rd_generate),
	N("jcre/RandomDataImpl", "setSeed([BSS)V", rd_seed),
	N("jcre/RandomDataImpl", "nextBytes([BSS)S", rd_next),
	N("jcre/RandomDataImpl", "getAlgorithm()B", eng_algorithm),
	{ SEC "RandomData$OneShot", NULL, jc_no_new, ENG_CELLS, 0, 0 },
	N(SEC "RandomData$OneShot", "open(B)Ljavacard/security/RandomData$OneShot;", rd_os_open),
	N(SEC "RandomData$OneShot", "generateData([BSS)V", rd_generate),
	N(SEC "RandomData$OneShot", "setSeed([BSS)V", rd_seed),
	N(SEC "RandomData$OneShot", "nextBytes([BSS)S", rd_next),
	N(SEC "RandomData$OneShot", "getAlgorithm()B", eng_algorithm),
	N(SEC "RandomData$OneShot", "close()V", jc_oneshot_close),
	/* Checksum */
	N(SEC "Checksum", "getInstance(BZ)Ljavacard/security/Checksum;", ck_get_instance),
	{ "jcre/ChecksumImpl", NULL, jc_no_new, ENG_CELLS, 0, 0 },
	N("jcre/ChecksumImpl", "init([BSS)V", ck_init),
	N("jcre/ChecksumImpl", "getAlgorithm()B", eng_algorithm),
	N("jcre/ChecksumImpl", "doFinal([BSS[BS)S", ck_final),
	N("jcre/ChecksumImpl", "update([BSS)V", ck_update),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
