/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The TLV handlers of ETSI TS 102 241 (uicc.toolkit ViewHandler,
 * EditHandler, BERTLVViewHandler, BERTLVEditHandler) and uicc.system
 * (HandlerBuilder, UICCPlatform, UICCSystemException), ToolkitException.
 *
 * A handler is a list of COMPREHENSION-TLVs (TS 102 223 7.2: a tag of one
 * byte, or '7F' and two bytes, with the comprehension required flag in b8
 * of a one byte tag; a length of one byte, or '81' and a byte from 128)
 * with a current TLV that findTLV() sets and the value methods use. The
 * handlers of HandlerBuilder keep the list in a byte array of their own,
 * an edit handler (EDIT_HANDLER) or one with a BER tag (BER_EDIT_HANDLER).
 */

#include <string.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define TK "uicc/toolkit/"
#define SYS "uicc/system/"

/* ToolkitException reasons */
#define TE_HANDLER_OVERFLOW 1
#define TE_HANDLER_NOT_AVAILABLE 2
#define TE_UNAVAILABLE_ELEMENT 3
#define TE_OUT_OF_TLV_BOUNDARIES 8
#define TE_BAD_INPUT_PARAMETER 14

/* findTLV() */
#define TLV_NOT_FOUND 0
#define TLV_FOUND_CR_SET 1
#define TLV_FOUND_CR_NOT_SET 2

/* HandlerBuilder types */
#define EDIT_HANDLER 1
#define BER_EDIT_HANDLER 2

/* the words of a handler of HandlerBuilder: the length of the list, the
 * offset of the current TLV (-1: none), the BER tag, then the buffer */
enum { H_LEN, H_CUR, H_TAG, H_BUF, H_CELLS };

/* a list of TLVs to work on */
struct tlv {
	uint8_t *d;
	uint16_t len, cap;
	int16_t cur;
	uint8_t tag; /* BER tag, 0 for none */
	struct jc_obj *o; /* the heap object holding d */
	jc_ref h;
};

/* ------------------------------------------------------------------------
 * Exceptions
 * ---------------------------------------------------------------------- */

static int ex_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), jc_api_class(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int te_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_TOOLKIT, a[0]);
}

static int use_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_UICC_SYSTEM, a[0]);
}

static int tk_throw(struct jc_vm *vm, int16_t reason)
{
	return jc_throw(vm, JC_EXC_TOOLKIT, reason);
}

/* ------------------------------------------------------------------------
 * The list of a handler
 * ---------------------------------------------------------------------- */

static struct jc_class *rt_class(struct jc_vm *vm, const char *name)
{
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	unsigned int i;

	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, name))
			return &hp->classes[i];
	return NULL;
}

static int tlv_get(struct jc_vm *vm, jc_ref h, struct tlv *t)
{
	struct jc_obj *o = jc_obj(vm, h), *b;
	uint8_t *s;

	memset(t, 0, sizeof(*t));
	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type != JC_T_INSTANCE)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	s = o->data;
	b = jc_obj(vm, (jc_ref)jc_get_short(s + 2 * H_BUF));
	if (!b)
		return tk_throw(vm, TE_HANDLER_NOT_AVAILABLE);
	t->d = jc_array_data(vm, b, &t->cap);
	t->len = (uint16_t)jc_get_short(s + 2 * H_LEN);
	t->cur = jc_get_short(s + 2 * H_CUR);
	t->tag = (uint8_t)jc_get_short(s + 2 * H_TAG);
	t->o = b;
	t->h = h;
	if (t->len > t->cap)
		t->len = t->cap;
	return 0;
}

static void tlv_put(struct jc_vm *vm, const struct tlv *t)
{
	struct jc_obj *o = jc_obj(vm, t->h);

	if (!o)
		return;
	jc_put_short(o->data + 2 * H_LEN, (int16_t)t->len);
	jc_put_short(o->data + 2 * H_CUR, t->cur);
	jc_put_short(o->data + 2 * H_TAG, t->tag);
	jc_heap_dirty(vm);
}

/* the TLV at off: its tag (one byte, or '7F' and two), the length and the
 * offset of the value; false if it does not fit */
static bool tlv_at(const struct tlv *t, uint16_t off, uint8_t *tag, uint16_t *vlen, uint16_t *voff)
{
	uint16_t p = off, l;

	if (p >= t->len)
		return false;
	*tag = t->d[p];
	p += *tag == 0x7F ? 3 : 1;
	if (p >= t->len)
		return false;
	l = t->d[p++];
	if (l == 0x81) {
		if (p >= t->len)
			return false;
		l = t->d[p++];
	} else if (l > 0x80) {
		return false;
	}
	if (p + l > t->len)
		return false;
	*vlen = l;
	*voff = p;
	return true;
}

/* the occurrence of tag (CR flag ignored), from 1; the offset or -1 */
static int tlv_find(const struct tlv *t, uint8_t tag, int occurrence, uint8_t *found)
{
	uint16_t off = 0, vlen, voff;
	uint8_t tg;

	while (tlv_at(t, off, &tg, &vlen, &voff)) {
		if ((tg & 0x7F) == (tag & 0x7F) && tg != 0x7F && --occurrence == 0) {
			*found = tg;
			return off;
		}
		off = (uint16_t)(voff + vlen);
	}
	return -1;
}

/* the current TLV's value */
static int tlv_cur(struct jc_vm *vm, const struct tlv *t, uint16_t *voff, uint16_t *vlen)
{
	uint8_t tag;

	if (t->cur < 0 || !tlv_at(t, (uint16_t)t->cur, &tag, vlen, voff))
		return tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
	return 0;
}

/* bytes to the caller's array at (arr, off, len), range checked */
static int out_bytes(struct jc_vm *vm, jc_ref arr, int16_t off, int16_t len, const uint8_t *src)
{
	struct jc_obj *o;
	uint8_t *d;
	uint16_t l;

	if (jc_byte_array(vm, arr, JC_ACC_WRITE, &d, &l, &o) < 0 || jc_check_range(vm, off, len, l) < 0)
		return -1;
	return len ? jc_heap_write(vm, o, d + off, src, (size_t)len, false) : 0;
}

static int in_bytes(struct jc_vm *vm, jc_ref arr, int16_t off, int16_t len, const uint8_t **d)
{
	uint8_t *p;
	uint16_t l;

	if (jc_byte_array(vm, arr, JC_ACC_READ, &p, &l, NULL) < 0 || jc_check_range(vm, off, len, l) < 0)
		return -1;
	*d = p + off;
	return 0;
}

/* Util.arrayCompare of the value with the caller's bytes */
static int8_t cmp_bytes(const uint8_t *x, const uint8_t *y, uint16_t n)
{
	uint16_t i;

	for (i = 0; i < n; i++)
		if (x[i] != y[i])
			return x[i] < y[i] ? -1 : 1;
	return 0;
}

/* ------------------------------------------------------------------------
 * ViewHandler
 * ---------------------------------------------------------------------- */

static int vh_length(ARGS)
{
	struct tlv t;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	r[0] = t.len;
	return 0;
}

static int vh_capacity(ARGS)
{
	struct tlv t;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	r[0] = t.cap;
	return 0;
}

/* copy(byte[] dst, short off, short len) */
static int vh_copy(ARGS)
{
	struct tlv t;
	uint8_t *d;
	uint16_t l;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &l, NULL) < 0 ||
	    jc_check_range(vm, a[2], a[3], l) < 0)
		return -1;
	if (a[3] > t.len)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	if (out_bytes(vm, jc_arg_ref(a, 1), a[2], a[3], t.d) < 0)
		return -1;
	r[0] = (jc_word)(a[2] + a[3]);
	return 0;
}

/* findTLV(byte tag, byte occurrence) */
static int vh_find(ARGS)
{
	struct tlv t;
	uint8_t found;
	int off;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	if ((int8_t)a[2] < 1)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	off = tlv_find(&t, (uint8_t)a[1], (int8_t)a[2], &found);
	t.cur = (int16_t)off;
	tlv_put(vm, &t);
	r[0] = off < 0 ? TLV_NOT_FOUND : (found & 0x80) ? TLV_FOUND_CR_SET : TLV_FOUND_CR_NOT_SET;
	return 0;
}

static int vh_value_length(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || tlv_cur(vm, &t, &voff, &vlen) < 0)
		return -1;
	r[0] = vlen;
	return 0;
}

static int vh_value_byte(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || tlv_cur(vm, &t, &voff, &vlen) < 0)
		return -1;
	if (a[1] < 0 || a[1] >= vlen)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	r[0] = (int8_t)t.d[voff + a[1]];
	return 0;
}

static int vh_value_short(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || tlv_cur(vm, &t, &voff, &vlen) < 0)
		return -1;
	if (a[1] < 0 || a[1] + 2 > vlen)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	r[0] = (int16_t)(t.d[voff + a[1]] << 8 | t.d[voff + a[1] + 1]);
	return 0;
}

/* the value of the TLV at (voff, vlen) from vo, n bytes to the caller */
static int copy_part(struct jc_vm *vm, const struct tlv *t, uint16_t voff, uint16_t vlen, int16_t vo, jc_ref dst,
		     int16_t doff, int16_t n, jc_word *r)
{
	uint8_t *d;
	uint16_t l;

	if (jc_byte_array(vm, dst, JC_ACC_WRITE, &d, &l, NULL) < 0 || jc_check_range(vm, doff, n, l) < 0)
		return -1;
	if (vo < 0 || vo + n > vlen)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	if (out_bytes(vm, dst, doff, n, t->d + voff + vo) < 0)
		return -1;
	r[0] = (jc_word)(doff + n);
	return 0;
}

static int cmp_part(struct jc_vm *vm, const struct tlv *t, uint16_t voff, uint16_t vlen, int16_t vo, jc_ref cmp,
		    int16_t coff, int16_t n, jc_word *r)
{
	const uint8_t *c;

	if (in_bytes(vm, cmp, coff, n, &c) < 0)
		return -1;
	if (vo < 0 || vo + n > vlen)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	r[0] = (jc_word)cmp_bytes(t->d + voff + vo, c, (uint16_t)n);
	return 0;
}

/* copyValue(short valueOffset, byte[] dst, short off, short len) */
static int vh_copy_value(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || tlv_cur(vm, &t, &voff, &vlen) < 0)
		return -1;
	return copy_part(vm, &t, voff, vlen, a[1], jc_arg_ref(a, 2), a[3], a[4], r);
}

/* compareValue(short valueOffset, byte[] cmp, short off, short len) */
static int vh_compare_value(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || tlv_cur(vm, &t, &voff, &vlen) < 0)
		return -1;
	return cmp_part(vm, &t, voff, vlen, a[1], jc_arg_ref(a, 2), a[3], a[4], r);
}

/* find the occurrence of tag and make it the current TLV */
static int find_cur(struct jc_vm *vm, struct tlv *t, uint8_t tag, int8_t occ, uint16_t *voff, uint16_t *vlen)
{
	uint8_t found;
	int off;

	if (occ < 1)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	off = tlv_find(t, tag, occ, &found);
	t->cur = (int16_t)off;
	tlv_put(vm, t);
	if (off < 0)
		return tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
	return tlv_cur(vm, t, voff, vlen);
}

/* findAndCopyValue(byte tag, byte[] dst, short off): the whole value */
static int vh_find_copy(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || find_cur(vm, &t, (uint8_t)a[1], 1, &voff, &vlen) < 0)
		return -1;
	return copy_part(vm, &t, voff, vlen, 0, jc_arg_ref(a, 2), a[3], (int16_t)vlen, r);
}

/* findAndCopyValue(byte tag, byte occurrence, short valueOffset, byte[] dst,
 * short off, short len) */
static int vh_find_copy_occ(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || find_cur(vm, &t, (uint8_t)a[1], (int8_t)a[2], &voff, &vlen) < 0)
		return -1;
	return copy_part(vm, &t, voff, vlen, a[3], jc_arg_ref(a, 4), a[5], a[6], r);
}

/* findAndCompareValue(byte tag, byte[] cmp, short off): the whole value */
static int vh_find_cmp(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || find_cur(vm, &t, (uint8_t)a[1], 1, &voff, &vlen) < 0)
		return -1;
	return cmp_part(vm, &t, voff, vlen, 0, jc_arg_ref(a, 2), a[3], (int16_t)vlen, r);
}

/* findAndCompareValue(byte tag, byte occurrence, short valueOffset, byte[]
 * cmp, short off, short len) */
static int vh_find_cmp_occ(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || find_cur(vm, &t, (uint8_t)a[1], (int8_t)a[2], &voff, &vlen) < 0)
		return -1;
	return cmp_part(vm, &t, voff, vlen, a[3], jc_arg_ref(a, 4), a[5], a[6], r);
}

/* ------------------------------------------------------------------------
 * EditHandler
 * ---------------------------------------------------------------------- */

static int eh_clear(ARGS)
{
	struct tlv t;

	(void)r;
	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	t.len = 0;
	t.cur = -1;
	tlv_put(vm, &t);
	return 0;
}

/* append bytes to the list */
static int put_bytes(struct jc_vm *vm, struct tlv *t, const uint8_t *src, size_t n)
{
	if (t->len + n > t->cap)
		return tk_throw(vm, TE_HANDLER_OVERFLOW);
	if (n && jc_heap_write(vm, t->o, t->d + t->len, src, n, false) < 0)
		return -1;
	t->len = (uint16_t)(t->len + n);
	return 0;
}

/* a TLV of tag with the value parts v1 and v2 */
static int put_tlv(struct jc_vm *vm, jc_ref h, uint8_t tag, const uint8_t *v1, size_t n1, const uint8_t *v2, size_t n2)
{
	struct tlv t;
	uint8_t hdr[3];
	size_t hl = 0, vl = n1 + n2;
	uint8_t *copy;
	int rc;

	if (tlv_get(vm, h, &t) < 0)
		return -1;
	if (vl > 255)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	hdr[hl++] = tag;
	if (vl > 127)
		hdr[hl++] = 0x81;
	hdr[hl++] = (uint8_t)vl;
	if (t.len + hl + vl > t.cap)
		return tk_throw(vm, TE_HANDLER_OVERFLOW);
	/* the value first into a buffer of its own: it may be the list */
	copy = vl ? SS_ALLOC_N(vl) : NULL;
	if (vl && !copy)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	if (n1)
		memcpy(copy, v1, n1);
	if (n2)
		memcpy(copy + n1, v2, n2);
	rc = put_bytes(vm, &t, hdr, hl);
	if (rc == 0)
		rc = put_bytes(vm, &t, copy, vl);
	if (copy)
		SS_FREE(copy);
	if (rc < 0)
		return -1;
	tlv_put(vm, &t);
	return 0;
}

/* appendArray(byte[] buf, short off, short len) */
static int eh_append_array(ARGS)
{
	struct tlv t;
	const uint8_t *d;
	uint8_t *copy;
	int rc;

	(void)r;
	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0 || in_bytes(vm, jc_arg_ref(a, 1), a[2], a[3], &d) < 0)
		return -1;
	copy = a[3] ? SS_ALLOC_N((size_t)a[3]) : NULL;
	if (a[3] && !copy)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	if (copy)
		memcpy(copy, d, (size_t)a[3]);
	rc = put_bytes(vm, &t, copy, (size_t)a[3]);
	if (copy)
		SS_FREE(copy);
	if (rc < 0)
		return -1;
	tlv_put(vm, &t);
	return 0;
}

/* appendTLV(byte tag, byte[] value, short off, short len) */
static int eh_tlv_array(ARGS)
{
	const uint8_t *d;

	(void)r;
	if (in_bytes(vm, jc_arg_ref(a, 2), a[3], a[4], &d) < 0)
		return -1;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], d, (size_t)a[4], NULL, 0);
}

static int eh_tlv_b(ARGS)
{
	uint8_t v = (uint8_t)a[2];

	(void)r;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], &v, 1, NULL, 0);
}

static int eh_tlv_s(ARGS)
{
	uint8_t v[2] = { (uint8_t)(a[2] >> 8), (uint8_t)a[2] };

	(void)r;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], v, 2, NULL, 0);
}

static int eh_tlv_bb(ARGS)
{
	uint8_t v[2] = { (uint8_t)a[2], (uint8_t)a[3] };

	(void)r;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], v, 2, NULL, 0);
}

static int eh_tlv_bs(ARGS)
{
	uint8_t v[3] = { (uint8_t)a[2], (uint8_t)(a[3] >> 8), (uint8_t)a[3] };

	(void)r;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], v, 3, NULL, 0);
}

static int eh_tlv_ss(ARGS)
{
	uint8_t v[4] = { (uint8_t)(a[2] >> 8), (uint8_t)a[2], (uint8_t)(a[3] >> 8), (uint8_t)a[3] };

	(void)r;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], v, 4, NULL, 0);
}

/* appendTLV(byte tag, byte value1, byte[] value2, short off, short len) */
static int eh_tlv_b_array(ARGS)
{
	const uint8_t *d;
	uint8_t v = (uint8_t)a[2];

	(void)r;
	if (in_bytes(vm, jc_arg_ref(a, 3), a[4], a[5], &d) < 0)
		return -1;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], &v, 1, d, (size_t)a[5]);
}

/* appendTLV(byte tag, byte[] v1, short o1, short l1, byte[] v2, short o2,
 * short l2) */
static int eh_tlv_array2(ARGS)
{
	const uint8_t *d1, *d2;
	uint8_t c1[256];

	(void)r;
	if (in_bytes(vm, jc_arg_ref(a, 2), a[3], a[4], &d1) < 0 || a[4] > 255)
		return a[4] > 255 ? tk_throw(vm, TE_BAD_INPUT_PARAMETER) : -1;
	memcpy(c1, d1, (size_t)a[4]);
	if (in_bytes(vm, jc_arg_ref(a, 5), a[6], a[7], &d2) < 0)
		return -1;
	return put_tlv(vm, jc_arg_ref(a, 0), (uint8_t)a[1], c1, (size_t)a[4], d2, (size_t)a[7]);
}

/* ------------------------------------------------------------------------
 * BERTLVViewHandler, BERTLVEditHandler
 * ---------------------------------------------------------------------- */

static int bh_tag(ARGS)
{
	struct tlv t;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	r[0] = (int8_t)t.tag;
	return 0;
}

/* the size of the BER-TLV: the tag, the length and the list */
static int bh_size(ARGS)
{
	struct tlv t;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	r[0] = (jc_word)(1 + (t.len > 255 ? 3 : t.len > 127 ? 2 : 1) + t.len);
	return 0;
}

static int bh_set_tag(ARGS)
{
	struct tlv t;

	(void)r;
	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	t.tag = (uint8_t)a[1];
	tlv_put(vm, &t);
	return 0;
}

int jc_tk_handler_bytes(struct jc_vm *vm, jc_ref h, uint8_t *buf, size_t max, size_t *len)
{
	struct jc_obj *o = jc_obj(vm, h);
	struct tlv t;
	size_t n = 0;

	*len = 0;
	if (tlv_get(vm, h, &t) < 0)
		return -1;
	/* a BER handler with its tag, an edit handler as an FCP template */
	buf[n++] = o && jc_obj_class(vm, o) == rt_class(vm, "jcre/TkBerEdit") && t.tag ? t.tag : 0x62;
	if (t.len > 127)
		buf[n++] = 0x81;
	buf[n++] = (uint8_t)t.len;
	if (t.len > 255 || n + t.len > max)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	memcpy(buf + n, t.d, t.len);
	*len = n + t.len;
	return 0;
}

/* ------------------------------------------------------------------------
 * uicc.system
 * ---------------------------------------------------------------------- */

static int build_handler(struct jc_vm *vm, int8_t type, int16_t cap, const uint8_t *init, int16_t init_len, jc_word *r)
{
	struct jc_class *c;
	jc_ref h, b;
	uint8_t *s, *d;
	uint16_t bl;

	if ((type != EDIT_HANDLER && type != BER_EDIT_HANDLER) || cap < 0)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (init_len > cap)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	c = rt_class(vm, type == EDIT_HANDLER ? "jcre/TkEdit" : "jcre/TkBerEdit");
	if (!c)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	b = jc_new_array(vm, JC_T_BYTE, (uint16_t)cap, 0, JC_MEM_PERSISTENT, vm->caller_ctx);
	if (!b)
		return -1;
	d = jc_array_data(vm, jc_obj(vm, b), &bl);
	if (init_len)
		memcpy(d, init, (size_t)init_len);
	h = jc_new_instance(vm, c, vm->caller_ctx);
	if (!h)
		return -1;
	s = jc_obj(vm, h)->data;
	jc_put_short(s + 2 * H_LEN, init_len);
	jc_put_short(s + 2 * H_CUR, -1);
	jc_put_short(s + 2 * H_TAG, 0);
	jc_put_short(s + 2 * H_BUF, (int16_t)b);
	jc_heap_dirty(vm);
	r[0] = (jc_word)h;
	return 0;
}

static int hb_build(ARGS)
{
	return build_handler(vm, (int8_t)a[0], a[1], NULL, 0, r);
}

/* buildTLVHandler(byte type, short capacity, byte[] buf, short off, short len) */
static int hb_build_init(ARGS)
{
	const uint8_t *d;
	uint8_t *copy;
	int rc;

	if (in_bytes(vm, jc_arg_ref(a, 2), a[3], a[4], &d) < 0)
		return -1;
	copy = a[4] > 0 ? SS_ALLOC_N((size_t)a[4]) : NULL;
	if (a[4] > 0 && !copy)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	if (copy)
		memcpy(copy, d, (size_t)a[4]);
	rc = build_handler(vm, (int8_t)a[0], a[1], copy, a[4], r);
	if (copy)
		SS_FREE(copy);
	return rc;
}

/* the volatile byte array (TS 102 241 9.1.2): a global array of the JCRE,
 * cleared at a reset; for the selected or triggered applet */
static int up_volatile(ARGS)
{
	(void)a;
	if (!vm->volatile_buf) {
		vm->volatile_buf = jc_new_array(vm, JC_T_BYTE, 256, 0, JC_MEM_RESET, JC_CTX_JCRE);
		if (!vm->volatile_buf)
			return -1;
		vm->objs[vm->volatile_buf].flags |= JC_OF_TEMP_ENTRY | JC_OF_GLOBAL;
	}
	r[0] = (jc_word)vm->volatile_buf;
	return 0;
}

/* ------------------------------------------------------------------------
 * Classes and table
 * ---------------------------------------------------------------------- */

#define VIEW_METHODS                                                                                                \
	{ 1, 0, "getLength()S" }, { 2, 0, "copy([BSS)S" }, { 3, 0, "findTLV(BB)B" }, { 4, 0, "getValueLength()S" }, \
		{ 5, 0, "getValueByte(S)B" }, { 6, 0, "getValueShort(S)S" }, { 7, 0, "copyValue(S[BSS)S" },         \
		{ 8, 0, "compareValue(S[BSS)B" }, { 9, 0, "findAndCopyValue(B[BS)S" },                              \
		{ 10, 0, "findAndCopyValue(BBS[BSS)S" }, { 11, 0, "findAndCompareValue(B[BS)B" },                   \
		{ 12, 0, "findAndCompareValue(BBS[BSS)B" },                                                         \
	{                                                                                                           \
		13, 0, "getCapacity()S"                                                                             \
	}
#define EDIT_METHODS                                                                                         \
	{ 14, 0, "clear()V" }, { 15, 0, "appendArray([BSS)V" }, { 16, 0, "appendTLV(B[BSS)V" },              \
		{ 17, 0, "appendTLV(BB)V" }, { 18, 0, "appendTLV(BS)V" }, { 19, 0, "appendTLV(BBB)V" },      \
		{ 20, 0, "appendTLV(BBS)V" }, { 21, 0, "appendTLV(BSS)V" }, { 22, 0, "appendTLV(BB[BSS)V" }, \
	{                                                                                                    \
		23, 0, "appendTLV(B[BSS[BSS)V"                                                               \
	}

static const struct jc_api_method m_edit[] = { VIEW_METHODS, EDIT_METHODS };
const struct jc_hidden_def jc_hidden_tkedit = {
	"jcre/TkEdit", "java/lang/Object", { TK "ViewHandler", TK "EditHandler" }, 24, 23, m_edit
};

static const struct jc_api_method m_beredit[] = {
	VIEW_METHODS, EDIT_METHODS, { 24, 0, "getTag()B" }, { 25, 0, "getSize()S" }, { 26, 0, "setTag(B)V" },
};
const struct jc_hidden_def jc_hidden_tkberedit = { "jcre/TkBerEdit",
						   "java/lang/Object",
						   { TK "ViewHandler", TK "EditHandler", TK "BERTLVViewHandler",
						     TK "BERTLVEditHandler" },
						   27,
						   26,
						   m_beredit };

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}
#define H(s, f)                           \
	{                                 \
		"jcre/Tk*", s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_toolkit[] = {
	{ TK "ToolkitException", "<init>(S)V", ex_init, 0, 0, 0 },
	N(TK "ToolkitException", "throwIt(S)V", te_throw),
	{ SYS "UICCSystemException", "<init>(S)V", ex_init, 0, 0, 0 },
	N(SYS "UICCSystemException", "throwIt(S)V", use_throw),
	N(SYS "HandlerBuilder", "buildTLVHandler(BS)Luicc/toolkit/ViewHandler;", hb_build),
	N(SYS "HandlerBuilder", "buildTLVHandler(BS[BSS)Luicc/toolkit/ViewHandler;", hb_build_init),
	N(SYS "UICCPlatform", "getTheVolatileByteArray()[B", up_volatile),
	{ "jcre/TkEdit", NULL, jc_no_new, H_CELLS, H_BUF, 1 },
	{ "jcre/TkBerEdit", NULL, jc_no_new, H_CELLS, H_BUF, 1 },
	H("getLength()S", vh_length),
	H("copy([BSS)S", vh_copy),
	H("findTLV(BB)B", vh_find),
	H("getValueLength()S", vh_value_length),
	H("getValueByte(S)B", vh_value_byte),
	H("getValueShort(S)S", vh_value_short),
	H("copyValue(S[BSS)S", vh_copy_value),
	H("compareValue(S[BSS)B", vh_compare_value),
	H("findAndCopyValue(B[BS)S", vh_find_copy),
	H("findAndCopyValue(BBS[BSS)S", vh_find_copy_occ),
	H("findAndCompareValue(B[BS)B", vh_find_cmp),
	H("findAndCompareValue(BBS[BSS)B", vh_find_cmp_occ),
	H("getCapacity()S", vh_capacity),
	H("clear()V", eh_clear),
	H("appendArray([BSS)V", eh_append_array),
	H("appendTLV(B[BSS)V", eh_tlv_array),
	H("appendTLV(BB)V", eh_tlv_b),
	H("appendTLV(BS)V", eh_tlv_s),
	H("appendTLV(BBB)V", eh_tlv_bb),
	H("appendTLV(BBS)V", eh_tlv_bs),
	H("appendTLV(BSS)V", eh_tlv_ss),
	H("appendTLV(BB[BSS)V", eh_tlv_b_array),
	H("appendTLV(B[BSS[BSS)V", eh_tlv_array2),
	H("getTag()B", bh_tag),
	H("getSize()S", bh_size),
	H("setTag(B)V", bh_set_tag),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
