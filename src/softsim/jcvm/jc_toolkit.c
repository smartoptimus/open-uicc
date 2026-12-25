/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The TLV handlers of ETSI TS 102 241 (uicc.toolkit ViewHandler,
 * EditHandler, BERTLVViewHandler, BERTLVEditHandler) and uicc.system
 * (HandlerBuilder, UICCPlatform, UICCSystemException), ToolkitException,
 * and the CAT Runtime Environment for applets on the one of the card
 * (toolkit.h): the ToolkitRegistry of an applet, the system handlers, the
 * trigger of an applet through its ToolkitInterface and its thread waiting
 * in ProactiveHandler.send() for the TERMINAL RESPONSE.
 *
 * A handler is a list of COMPREHENSION-TLVs (TS 102 223 7.2: a tag of one
 * byte, or '7F' and two bytes, with the comprehension required flag in b8
 * of a one byte tag; a length of one byte, or '81' and a byte from 128)
 * with a current TLV that findTLV() sets and the value methods use. The
 * handlers of HandlerBuilder keep the list in a byte array of their own,
 * an edit handler (EDIT_HANDLER) or one with a BER tag (BER_EDIT_HANDLER).
 *
 * The SIM API for Java Card of 3GPP TS 43.019 (sim.toolkit) runs on the
 * same runtime: its system handlers are objects of the classes of
 * sim.toolkit sharing the lists of those of uicc.toolkit, its registry is
 * the one of the applet, also before Applet.register() (the applet calls
 * ToolkitRegistry.getEntry() in its constructor), and an applet that
 * implements sim.toolkit.ToolkitInterface is triggered with
 * processToolkit(byte) on its Applet object. Its methods throw the
 * ToolkitException of sim.toolkit (tk_sim).
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/fileview.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/toolkit.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define TK "uicc/toolkit/"
#define SYS "uicc/system/"
#define SIMTK "sim/toolkit/"

/* ToolkitException reasons */
#define TE_HANDLER_OVERFLOW 1
#define TE_HANDLER_NOT_AVAILABLE 2
#define TE_UNAVAILABLE_ELEMENT 3
#define TE_OUT_OF_TLV_BOUNDARIES 8
#define TE_MENU_ENTRY_NOT_FOUND 4
#define TE_REGISTRY_ERROR 5
#define TE_EVENT_NOT_SUPPORTED 6
#define TE_EVENT_ALREADY_REGISTERED 7
#define TE_ALLOWED_LENGTH_EXCEEDED 10
#define TE_NO_TIMER_AVAILABLE 11
#define TE_INVALID_TIMER_ID 12
#define TE_EVENT_NOT_ALLOWED 13
#define TE_BAD_INPUT_PARAMETER 14
#define TE_COMMAND_NOT_ALLOWED 15
#define TE_NO_SERVICE_ID_AVAILABLE 16
#define TE_INVALID_SERVICE_ID 17
#define TE_TAR_NOT_DEFINED 18
#define TE_TERMINAL_PROFILE_NOT_AVAILABLE 9
/* the reason TAR_NOT_DEFINED in sim.toolkit (TS 43.019) */
#define STE_TAR_NOT_DEFINED 16

/* UICCSystemException reasons */
#define USE_TERMINAL_CAPABILITY_NOT_AVAILABLE 1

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

static int ste_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_SIM_TOOLKIT, a[0]);
}

static int tk_throw(struct jc_vm *vm, int16_t reason)
{
	SS_LOGP(SJCVM, LDEBUG, "ToolkitException %d\n", reason);
	if (vm->tk_sim)
		return jc_throw(vm, JC_EXC_SIM_TOOLKIT, reason == TE_TAR_NOT_DEFINED ? STE_TAR_NOT_DEFINED : reason);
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
 * The CAT Runtime Environment for applets (TS 102 241 6)
 *
 * The system handlers are JCRE temporary entry points with a transient
 * buffer of their own (S_KEEP); H_BUF holds it while the handler is
 * available, 0 otherwise. The registry entry of an applet is a permanent
 * entry point holding the AID object of the applet.
 * ---------------------------------------------------------------------- */

enum { SH_PRO, SH_PRSP, SH_ENV, SH_ENVRSP, SH_TCAP, SH_COUNT };
/* the handlers of sim.toolkit: SH_SIM + SH_PRO .. SH_ENVRSP */
#define SH_SIM SH_COUNT
#define SH_SIM_COUNT 4
#define SH_ALL (SH_COUNT + SH_SIM_COUNT)
#define S_KEEP H_CELLS
#define S_CELLS (H_CELLS + 1)

/* the status word of a trigger that does not run the applet */
#define TK_SW_OK 0x9000

/* the cells of a registry entry */
enum { R_AID, R_CELLS };

static const char *const sh_class[SH_COUNT] = { "jcre/TkPro", "jcre/TkPRsp", "jcre/TkEnv", "jcre/TkEnvRsp",
						"jcre/TkTCap" };
static const char *const sh_sim_class[SH_SIM_COUNT] = { SIMTK "ProactiveHandler", SIMTK "ProactiveResponseHandler",
							SIMTK "EnvelopeHandler", SIMTK "EnvelopeResponseHandler" };
/* a proactive command fits in '91xx' with its BER tag and length (255 - 3) */
static const uint16_t sh_cap[SH_COUNT] = { 252, 255, 255, 255, 64 };

/* COMPREHENSION-TLV tags (TS 101 220 7.2), CR flag set */
#define CT_CMD_DETAILS 0x81
#define CT_DEV_ID 0x82
#define CT_RESULT 0x03
#define CT_TEXT 0x0D
#define CT_ITEM_ID 0x10
#define CT_RESPONSE_LEN 0x91
#define CT_CHANNEL_DATA 0x36
#define CT_CHANNEL_STATUS 0x38

/* devices (TS 102 223 8.7) */
#define DEV_DISPLAY 0x02
#define DEV_UICC 0x81
#define DEV_TERMINAL 0x82
#define DEV_CHANNEL1 0x21

/* types of command (TS 102 223 9.4) */
#define TOC_MORE_TIME 0x02
#define TOC_DISPLAY_TEXT 0x21
#define TOC_GET_INKEY 0x22
#define TOC_GET_INPUT 0x23
#define TOC_CLOSE_CHANNEL 0x41

/* ToolkitConstants */
#define EV_MENU_SELECTION 7
#define EV_MENU_SELECTION_HELP_REQUEST 8
#define EV_TIMER_EXPIRATION 11
#define EV_STATUS_COMMAND 19
#define EV_LOCAL_CONNECTION 27
#define EV_EXTERNAL_FILE_UPDATE 124
#define EV_REMOTE_FILE_UPDATE 125

/* the longest poll interval, in seconds (255 minutes) */
#define POLL_MAX 15300

static struct jc_obj *sh_obj(struct jc_vm *vm, int n)
{
	return jc_obj(vm, vm->tk_h[n]);
}

/* the system handler n, made when first needed; one of sim.toolkit
 * shares the buffer of the one of uicc.toolkit */
static bool sh_make(struct jc_vm *vm, int n)
{
	struct jc_class *c;
	jc_ref h, b;
	uint8_t *s;

	if (sh_obj(vm, n))
		return true;
	if (n >= SH_SIM) {
		if (!sh_make(vm, n - SH_SIM))
			return false;
		c = jc_api_class(vm, sh_sim_class[n - SH_SIM]);
		b = (jc_ref)jc_get_short(sh_obj(vm, n - SH_SIM)->data + 2 * S_KEEP);
	} else {
		c = rt_class(vm, sh_class[n]);
		b = c ? jc_new_array(vm, JC_T_BYTE, sh_cap[n], 0, JC_MEM_RESET, JC_CTX_JCRE) : 0;
	}
	if (!c || !b)
		return false;
	h = jc_new_instance(vm, c, JC_CTX_JCRE);
	if (!h)
		return false;
	vm->objs[h].flags |= JC_OF_TEMP_ENTRY;
	s = vm->objs[h].data;
	jc_put_short(s + 2 * H_CUR, -1);
	jc_put_short(s + 2 * S_KEEP, (int16_t)b);
	vm->tk_h[n] = h;
	return true;
}

static bool sh_available(struct jc_vm *vm, int n)
{
	struct jc_obj *o = sh_obj(vm, n);

	return o && jc_get_short(o->data + 2 * H_BUF) != 0;
}

/* a handler of uicc.toolkit and the one of sim.toolkit with it */
static void sh_set_available(struct jc_vm *vm, int n, bool on)
{
	struct jc_obj *o = sh_obj(vm, n);

	if (o)
		jc_put_short(o->data + 2 * H_BUF, on ? jc_get_short(o->data + 2 * S_KEEP) : 0);
	if (n < SH_SIM_COUNT)
		sh_set_available(vm, SH_SIM + n, on);
}

/* the list of handler n (and its sim.toolkit one): empty, or a copy of
 * len bytes */
static void sh_fill(struct jc_vm *vm, int n, const uint8_t *d, size_t len, uint8_t tag)
{
	struct jc_obj *o = n < SH_SIM_COUNT ? sh_obj(vm, SH_SIM + n) : NULL, *b;
	uint8_t *buf;
	uint16_t cap;

	if (o) {
		jc_put_short(o->data + 2 * H_LEN, (int16_t)(len <= sh_cap[n] ? len : 0));
		jc_put_short(o->data + 2 * H_CUR, -1);
		jc_put_short(o->data + 2 * H_TAG, tag);
	}
	o = sh_obj(vm, n);
	if (!o)
		return;
	b = jc_obj(vm, (jc_ref)jc_get_short(o->data + 2 * S_KEEP));
	buf = b ? jc_array_data(vm, b, &cap) : NULL;
	if (!buf || len > cap)
		len = 0;
	if (len)
		memcpy(buf, d, len);
	jc_put_short(o->data + 2 * H_LEN, (int16_t)len);
	jc_put_short(o->data + 2 * H_CUR, -1);
	jc_put_short(o->data + 2 * H_TAG, tag);
}

static void sh_none(struct jc_vm *vm)
{
	int n;

	for (n = 0; n < SH_COUNT; n++)
		sh_set_available(vm, n, false);
}

void jc_tk_done(struct jc_vm *vm)
{
	sh_none(vm);
	vm->tk = NULL;
	vm->tk_applet = -1;
}

void jc_tk_forget(struct jc_vm *vm, int applet)
{
	int i;

	if (applet < 0 || vm->tk_wait == applet) {
		jc_drop_suspended(vm);
		vm->tk_wait = -1;
		vm->tk_avail = 0;
		vm->geo_wait = false;
	}
	for (i = 0; i < JC_MAX_APPLETS; i++)
		if (applet < 0 || i == applet)
			vm->tk_sio[i] = 0;
	if (applet < 0)
		jc_tk_done(vm);
}

void jc_tk_roots(struct jc_vm *vm, void (*cb)(void *arg, jc_ref r), void *arg)
{
	int i;

	for (i = 0; i < SH_ALL; i++)
		if (sh_obj(vm, i))
			cb(arg, vm->tk_h[i]);
	for (i = 0; i < JC_MAX_APPLETS; i++)
		if (jc_obj(vm, vm->tk_sio[i]))
			cb(arg, vm->tk_sio[i]);
}

/* after the call of processToolkit() or its resumption */
static int tk_after(struct jc_vm *vm, int rc)
{
	int n;

	if (rc != JC_SUSPEND)
		return rc;
	/* the applet waits: its handlers are not available to others */
	vm->tk_avail = 0;
	for (n = 0; n < SH_COUNT; n++)
		if (sh_available(vm, n))
			vm->tk_avail |= (uint8_t)(1u << n);
	vm->tk_wait = vm->tk_applet;
	jc_tk_done(vm);
	return JC_SUSPEND;
}

/* the ToolkitInterface object of applet (TS 102 241 6.7.0: asked for with
 * no AID and parameter 1 before the first trigger) and processToolkit() */
static jc_ref tk_sio(struct jc_vm *vm, int applet, struct jc_target *t, uint8_t *ctx)
{
	struct jc_class *ti = jc_api_class(vm, TK "ToolkitInterface"), *c;
	jc_ref sio = vm->tk_sio[applet];
	struct jc_obj *o = jc_obj(vm, sio);
	jc_word r[2] = { 0, 0 };

	if (!o) {
		vm->ctx = JC_CTX_JCRE;
		if (jc_applet_shareable(vm, vm->applets[applet].aid_obj, 1, r) < 0) {
			vm->thrown = 0;
			return 0;
		}
		sio = (jc_ref)r[0];
		o = jc_obj(vm, sio);
		if (!o)
			return 0;
		vm->tk_sio[applet] = sio;
	}
	c = jc_obj_class(vm, o);
	if (!c || !ti || !jc_class_implements(c, ti) || jc_resolve_interface(vm, c, ti, 0, t) < 0)
		return 0;
	*ctx = o->ctx;
	return sio;
}

/* an applet of 3GPP TS 43.019: its Applet object implements
 * sim.toolkit.ToolkitInterface, processToolkit(byte) */
static jc_ref tk_sim_target(struct jc_vm *vm, int applet, struct jc_target *t, uint8_t *ctx)
{
	struct jc_class *ti = jc_api_class(vm, SIMTK "ToolkitInterface"), *c;
	jc_ref obj = vm->applets[applet].obj;
	struct jc_obj *o = jc_obj(vm, obj);

	if (!o || !ti)
		return 0;
	c = jc_obj_class(vm, o);
	if (!c || !jc_class_implements(c, ti) || jc_resolve_interface(vm, c, ti, 0, t) < 0)
		return 0;
	*ctx = o->ctx;
	return obj;
}

int jc_tk_trigger(struct jc_vm *vm, int applet, struct ss_toolkit *tk)
{
	struct jc_target t;
	const uint8_t *d;
	size_t len;
	jc_word a[2];
	uint8_t ctx = 0;
	jc_ref sio;
	int event = ss_tk_event(tk), n, rc;
	bool pro;

	/* the registration of an applet is made by its install() */
	if (event == 0)
		return TK_SW_OK;
	/* an applet waiting in ProactiveHandler.send() cannot run again */
	if (vm->tk_wait == applet)
		return SS_TK_REPLY_BUSY;
	if (vm->tk || vm->native_depth) {
		SS_LOGP(SJCVM, LERROR, "toolkit event %d while the runtime is busy\n", event);
		return TK_SW_OK;
	}
	for (n = 0; n < SH_ALL; n++) {
		if (!sh_make(vm, n)) {
			vm->thrown = 0;
			return TK_SW_OK;
		}
	}
	sio = tk_sio(vm, applet, &t, &ctx);
	/* processToolkit(byte) of sim.toolkit: the events up to 127 and
	 * EVENT_UNRECOGNIZED_ENVELOPE */
	if (!sio && event <= 127)
		sio = tk_sim_target(vm, applet, &t, &ctx);
	if (!sio)
		return TK_SW_OK;
	jc_uicc_sim_activate(vm, applet);
	for (n = 0; n < SH_COUNT; n++)
		sh_fill(vm, n, NULL, 0, 0);
	sh_none(vm);
	if (ss_tk_envelope(tk, &d, &len) == 0) {
		sh_fill(vm, SH_ENV, d, len, ss_tk_envelope_tag(tk));
		sh_set_available(vm, SH_ENV, true);
	}
	sh_set_available(vm, SH_ENVRSP, ss_tk_post_available(tk));
	pro = ss_tk_proactive_available(tk);
	sh_set_available(vm, SH_PRO, pro);
	sh_set_available(vm, SH_PRSP, pro);

	vm->tk = tk;
	vm->tk_applet = (int8_t)applet;
	vm->current_applet = (int8_t)applet;
	vm->suspendable = vm->n_frames == 0;
	a[0] = (jc_word)sio;
	a[1] = (jc_word)event;
	vm->ctx = JC_CTX_JCRE;
	rc = jc_invoke(vm, &t, a, 2, NULL, ctx);
	vm->suspendable = false;
	return tk_after(vm, rc);
}

int jc_tk_resume(struct jc_vm *vm, struct ss_toolkit *tk)
{
	const uint8_t *d, *v;
	size_t len, l;
	jc_word res = 0;
	enum jc_exc exc = JC_EXC_NONE;
	int16_t reason = 0;
	int applet = vm->tk_wait, n, rc;

	if (applet < 0 || !vm->susp.on || vm->tk || vm->native_depth)
		return TK_SW_OK;
	for (n = 0; n < SH_COUNT; n++)
		sh_set_available(vm, n, (vm->tk_avail >> n) & 1);
	/* the ProactiveResponseHandler: the TERMINAL RESPONSE; send()
	 * returns the general result (TS 102 241 6.6), a Geographical
	 * Location Request succeeds or throws (TS 31.130) */
	if (vm->geo_wait) {
		int result = -1;

		if (ss_tk_response(tk, &d, &len) == 0) {
			sh_fill(vm, SH_PRSP, d, len, 0);
			if (ss_tk_find_tlv(d, len, CT_RESULT, &v, &l) && l >= 1)
				result = v[0];
		} else {
			sh_fill(vm, SH_PRSP, NULL, 0, 0);
		}
		vm->geo_wait = false;
		exc = jc_usim_geo_result(vm, result, &reason);
	} else if (ss_tk_response(tk, &d, &len) == 0) {
		sh_fill(vm, SH_PRSP, d, len, 0);
		if (!ss_tk_find_tlv(d, len, CT_RESULT, &v, &l)) {
			exc = JC_EXC_TOOLKIT;
			reason = TE_UNAVAILABLE_ELEMENT;
		} else if (l < 1) {
			exc = JC_EXC_TOOLKIT;
			reason = TE_OUT_OF_TLV_BOUNDARIES;
		} else {
			res = (int8_t)v[0];
		}
	} else {
		/* the command was given up: no TERMINAL RESPONSE */
		sh_fill(vm, SH_PRSP, NULL, 0, 0);
		exc = JC_EXC_TOOLKIT;
		reason = TE_UNAVAILABLE_ELEMENT;
	}
	if (exc == JC_EXC_TOOLKIT && vm->tk_wait_sim)
		exc = JC_EXC_SIM_TOOLKIT;
	vm->tk_wait_sim = false;
	vm->tk_wait = -1;
	vm->tk_avail = 0;
	vm->tk = tk;
	vm->tk_applet = (int8_t)applet;
	vm->current_applet = (int8_t)applet;
	vm->suspendable = true;
	rc = jc_resume(vm, &res, exc, reason);
	vm->suspendable = false;
	return tk_after(vm, rc);
}

/* -------- system handlers */

static int sys_handler(struct jc_vm *vm, int n, jc_word *r)
{
	if (!vm->tk || !sh_available(vm, n))
		return tk_throw(vm, TE_HANDLER_NOT_AVAILABLE);
	r[0] = (jc_word)vm->tk_h[n];
	return 0;
}

static int ph_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_PRO, r);
}

static int prh_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_PRSP, r);
}

static int eh_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_ENV, r);
}

static int erh_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_ENVRSP, r);
}

/* -------- USATEnvelopeHandler (3GPP TS 31.130): the EnvelopeHandler with
 * the fields of the short message, Cell Broadcast message or USSD string
 * of a (U)SAT event; offsets in the value of the object, which becomes
 * the selected TLV */

#define TAG_USSD_STRING 0x0A
#define TAG_SMS_TPDU 0x0B
#define TAG_CB_PAGE 0x0C
/* Cell Broadcast page: SN, MID, DCS, PP, then the content (TS 23.041
 * 9.4.1.2); message identifiers of a command packet (TS 31.115 5.2) */
#define CB_HDR_LEN 6
#define CB_MID_SECURED_FIRST 0x1080
#define CB_MID_SECURED_LAST 0x109F
/* the CPI of a USSD string and its PFI (TS 31.115 6.1, annex A) */
#define USSD_CPI 0x03
#define USSD_PFI_CCF 0x04
/* the UDH information element of a command packet (TS 31.115 4.2) */
#define IEI_CPI 0x70
/* command header: CHL, then SPI(2) KIc KID TAR(3) CNTR(5) PCNTR */
#define CHL_MIN 13
#define CH_PCNTR 12

static int usat_handler(struct jc_vm *vm, jc_word *a, struct tlv *t)
{
	return tlv_get(vm, jc_arg_ref(a, 0), t);
}

/* the first object of tag, selected: the offset of its value in the list
 * and its length; -1 if there is none */
static int usat_object(struct jc_vm *vm, struct tlv *t, uint8_t tag, uint16_t *voff, uint16_t *vlen)
{
	uint8_t found, tg;
	int off = tlv_find(t, tag, 1, &found);

	if (off < 0 || !tlv_at(t, (uint16_t)off, &tg, vlen, voff))
		return -1;
	t->cur = (int16_t)off;
	tlv_put(vm, t);
	return 0;
}

/* an SMS TPDU (TS 23.040 9.2.2): the offset of TP-UDL, TP-DCS, TP-UDHI;
 * false if it is no SMS-DELIVER or SMS-SUBMIT or too short */
static bool tpdu_fields(const uint8_t *v, uint16_t n, uint16_t *udl, uint8_t *dcs, bool *udhi)
{
	uint16_t p;

	if (n < 3)
		return false;
	*udhi = (v[0] & 0x40) != 0;
	if ((v[0] & 0x03) == 0x00) {
		/* SMS-DELIVER: TP-OA (digits, TON/NPI, BCD), PID, DCS, SCTS */
		p = (uint16_t)(1 + 2 + (v[1] + 1) / 2);
		if (p + 2 > n)
			return false;
		*dcs = v[p + 1];
		p += 2 + 7;
	} else if ((v[0] & 0x03) == 0x01) {
		/* SMS-SUBMIT: MR, TP-DA, PID, DCS, VP of TP-VPF */
		uint8_t vpf = (v[0] >> 3) & 0x03;

		p = (uint16_t)(2 + 2 + (v[2] + 1) / 2);
		if (p + 2 > n)
			return false;
		*dcs = v[p + 1];
		p += 2 + (vpf == 2 ? 1 : vpf ? 7 : 0);
	} else {
		return false;
	}
	if (p >= n)
		return false;
	*udl = p;
	return true;
}

/* the default alphabet of 7 bit characters (TS 23.038 4) */
static bool dcs_gsm7(uint8_t dcs)
{
	if ((dcs & 0x80) == 0x00)
		return (dcs & 0x0C) == 0x00;
	if ((dcs & 0xF0) == 0xF0)
		return !(dcs & 0x04);
	return dcs >= 0xC0 && dcs <= 0xDF;
}

/* the user data of an SMS TPDU: offset after the UDH, length without it
 * (septets for 7 bit data) */
static bool sms_user_data(const uint8_t *v, uint16_t n, uint16_t *off, uint16_t *len)
{
	uint16_t udl, h = 0;
	uint8_t dcs;
	bool udhi;

	if (!tpdu_fields(v, n, &udl, &dcs, &udhi))
		return false;
	if (udhi) {
		if (udl + 1 >= n)
			return false;
		h = (uint16_t)(1 + v[udl + 1]);
		if (udl + 1 + h > n)
			return false;
	}
	*off = (uint16_t)(udl + 1 + h);
	if (dcs_gsm7(dcs))
		h = (uint16_t)((h * 8 + 6) / 7);
	*len = v[udl] > h ? (uint16_t)(v[udl] - h) : 0;
	return true;
}

/* the Cell Broadcast message after its UDH (DCS group '1001', TS 23.038
 * 5) */
static bool cb_content(const uint8_t *v, uint16_t n, uint16_t *off, uint16_t *len)
{
	uint16_t h = 0;

	if (n < CB_HDR_LEN)
		return false;
	if ((v[4] & 0xF0) == 0x90) {
		if (n <= CB_HDR_LEN || CB_HDR_LEN + 1 + v[CB_HDR_LEN] > n)
			return false;
		h = (uint16_t)(1 + v[CB_HDR_LEN]);
	}
	*off = (uint16_t)(CB_HDR_LEN + h);
	*len = (uint16_t)(n - *off);
	return true;
}

/* the TP-UDL of the first SMS TPDU */
static int usat_tpudl(ARGS)
{
	struct tlv t;
	uint16_t voff, vlen, udl;
	uint8_t dcs;
	bool udhi;

	if (usat_handler(vm, a, &t) < 0)
		return -1;
	if (usat_object(vm, &t, TAG_SMS_TPDU, &voff, &vlen) < 0 || !tpdu_fields(t.d + voff, vlen, &udl, &dcs, &udhi))
		return tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
	r[0] = (jc_word)udl;
	return 0;
}

static int usat_ud_length(ARGS)
{
	struct tlv t;
	uint16_t voff, vlen, udl;
	uint8_t dcs;
	bool udhi;

	if (usat_handler(vm, a, &t) < 0)
		return -1;
	if (usat_object(vm, &t, TAG_SMS_TPDU, &voff, &vlen) < 0 || !tpdu_fields(t.d + voff, vlen, &udl, &dcs, &udhi))
		return tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
	r[0] = t.d[voff + udl];
	return 0;
}

/* the short message of the first SMS TPDU, else of the first Cell
 * Broadcast page: offset (want_len false) or length */
static int usat_message(struct jc_vm *vm, jc_word *a, jc_word *r, bool want_len)
{
	struct tlv t;
	uint16_t voff, vlen, off, len;
	bool ok;

	if (usat_handler(vm, a, &t) < 0)
		return -1;
	if (usat_object(vm, &t, TAG_SMS_TPDU, &voff, &vlen) == 0)
		ok = sms_user_data(t.d + voff, vlen, &off, &len);
	else if (usat_object(vm, &t, TAG_CB_PAGE, &voff, &vlen) == 0)
		ok = cb_content(t.d + voff, vlen, &off, &len);
	else
		ok = false;
	if (!ok)
		return tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
	r[0] = (jc_word)(want_len ? len : off);
	return 0;
}

static int usat_sm_offset(ARGS)
{
	return usat_message(vm, a, r, false);
}

static int usat_sm_length(ARGS)
{
	return usat_message(vm, a, r, true);
}

/* the command packet (CPL first) of TS 31.115 in the first SMS TPDU, Cell
 * Broadcast page or USSD string: the offset of the secured data and its
 * length without the padding */
static int usat_secured(struct jc_vm *vm, jc_word *a, jc_word *r, bool want_len)
{
	struct tlv t;
	uint16_t voff, vlen, cp = 0, len, i;
	const uint8_t *v;
	bool ok = false;

	if (usat_handler(vm, a, &t) < 0)
		return -1;
	if (usat_object(vm, &t, TAG_SMS_TPDU, &voff, &vlen) == 0) {
		uint16_t udl;
		uint8_t dcs;
		bool udhi;

		v = t.d + voff;
		/* the UDH holds the CPI */
		if (tpdu_fields(v, vlen, &udl, &dcs, &udhi) && udhi && sms_user_data(v, vlen, &cp, &len)) {
			for (i = (uint16_t)(udl + 2); i + 1 < cp; i = (uint16_t)(i + 2 + v[i + 1]))
				ok |= v[i] == IEI_CPI;
		}
	} else if (usat_object(vm, &t, TAG_CB_PAGE, &voff, &vlen) == 0) {
		uint16_t mid;

		v = t.d + voff;
		mid = vlen >= CB_HDR_LEN ? (uint16_t)(v[2] << 8 | v[3]) : 0;
		ok = mid >= CB_MID_SECURED_FIRST && mid <= CB_MID_SECURED_LAST;
		cp = CB_HDR_LEN;
	} else if (usat_object(vm, &t, TAG_USSD_STRING, &voff, &vlen) == 0) {
		/* DCS, PFI, CCF, the CPI */
		v = t.d + voff;
		i = vlen >= 2 && (v[1] & USSD_PFI_CCF) ? 5 : 2;
		ok = vlen > i && v[i] == USSD_CPI;
		cp = (uint16_t)(i + 1);
	} else {
		v = NULL;
	}
	/* CPL(2) CHL(1), the header of CHL bytes, the secured data */
	if (ok && (cp + 3 > vlen || v[cp + 2] < CHL_MIN || cp + 3 + v[cp + 2] > vlen))
		ok = false;
	if (ok) {
		uint16_t cpl = (uint16_t)(v[cp] << 8 | v[cp + 1]), chl = v[cp + 2], pcntr = v[cp + 3 + CH_PCNTR];

		if (cpl < 1 + chl + pcntr)
			ok = false;
		len = (uint16_t)(cpl - 1 - chl - pcntr);
		r[0] = (jc_word)(want_len ? len : cp + 3 + chl);
	}
	return ok ? 0 : tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
}

static int usat_secured_offset(ARGS)
{
	return usat_secured(vm, a, r, false);
}

static int usat_secured_length(ARGS)
{
	return usat_secured(vm, a, r, true);
}

/* -------- ProactiveHandler */

/* the command details and device identities of a new command */
static int pro_init(struct jc_vm *vm, jc_ref h, uint8_t type, uint8_t qualifier, uint8_t dst)
{
	struct tlv t;
	uint8_t det[3], dev[2] = { DEV_UICC, dst };

	if (tlv_get(vm, h, &t) < 0)
		return -1;
	t.len = 0;
	t.cur = -1;
	tlv_put(vm, &t);
	/* the command number (TS 102 223 8.6, chosen by the UICC): '01', as for
	 * the commands of the runtime; there is one proactive command at a time */
	det[0] = 0x01;
	det[1] = type;
	det[2] = qualifier;
	if (put_tlv(vm, h, CT_CMD_DETAILS, det, 3, NULL, 0) < 0 || put_tlv(vm, h, CT_DEV_ID, dev, 2, NULL, 0) < 0)
		return -1;
	return 0;
}

/* init(byte type, byte qualifier, byte dstDevice) */
static int ph_init(ARGS)
{
	(void)r;
	return pro_init(vm, jc_arg_ref(a, 0), (uint8_t)a[1], (uint8_t)a[2], (uint8_t)a[3]);
}

/* a command with a text string: DCS and text from the caller's array */
static int pro_text(struct jc_vm *vm, jc_word *a, uint8_t type, uint8_t dst)
{
	const uint8_t *d;
	uint8_t dcs = (uint8_t)a[2];

	if (in_bytes(vm, jc_arg_ref(a, 3), a[4], a[5], &d) < 0 ||
	    pro_init(vm, jc_arg_ref(a, 0), type, (uint8_t)a[1], dst) < 0)
		return -1;
	return put_tlv(vm, jc_arg_ref(a, 0), 0x80 | CT_TEXT, &dcs, 1, d, (size_t)a[5]);
}

/* initDisplayText(byte qualifier, byte dcs, byte[] buf, short off, short len) */
static int ph_display_text(ARGS)
{
	(void)r;
	return pro_text(vm, a, TOC_DISPLAY_TEXT, DEV_DISPLAY);
}

static int ph_get_inkey(ARGS)
{
	(void)r;
	return pro_text(vm, a, TOC_GET_INKEY, DEV_TERMINAL);
}

/* initGetInput(..., short minRespLength, short maxRespLength) */
static int ph_get_input(ARGS)
{
	uint8_t len[2] = { (uint8_t)a[6], (uint8_t)a[7] };

	(void)r;
	if (pro_text(vm, a, TOC_GET_INPUT, DEV_TERMINAL) < 0)
		return -1;
	return put_tlv(vm, jc_arg_ref(a, 0), CT_RESPONSE_LEN, len, 2, NULL, 0);
}

static int ph_close_channel(ARGS)
{
	(void)r;
	return pro_init(vm, jc_arg_ref(a, 0), TOC_CLOSE_CHANNEL, 0, (uint8_t)(0x20 + (uint8_t)a[1]));
}

static int ph_more_time(ARGS)
{
	(void)r;
	return pro_init(vm, jc_arg_ref(a, 0), TOC_MORE_TIME, 0, DEV_TERMINAL);
}

/* send(): the applet waits for the TERMINAL RESPONSE (jc_tk_resume()) */
static int ph_send(ARGS)
{
	struct tlv t;

	(void)r;
	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	return jc_tk_send(vm, t.d, t.len);
}

int jc_tk_send(struct jc_vm *vm, const uint8_t *tlvs, size_t len)
{
	int rc;

	if (!vm->tk || !jc_can_suspend(vm))
		return tk_throw(vm, TE_HANDLER_NOT_AVAILABLE);
	rc = ss_tk_send(vm->tk, tlvs, len, jc_tk_response);
	if (rc == -EBUSY)
		return tk_throw(vm, TE_HANDLER_NOT_AVAILABLE);
	if (rc < 0)
		return tk_throw(vm, TE_COMMAND_NOT_ALLOWED);
	/* a transaction of the applet is aborted (TS 102 241 6.7.0) */
	if (vm->tx_depth)
		jc_tx_abort(vm);
	/* no envelope response after the first command */
	sh_set_available(vm, SH_ENVRSP, false);
	return JC_SUSPEND;
}

/* -------- ProactiveResponseHandler and EnvelopeHandler */

/* the first TLV of tag becomes the current one; UNAVAILABLE_ELEMENT if
 * there is none */
static int first_tlv(struct jc_vm *vm, jc_ref h, struct tlv *t, uint8_t tag, uint16_t *voff, uint16_t *vlen)
{
	uint8_t found;
	int off;

	if (tlv_get(vm, h, t) < 0)
		return -1;
	off = tlv_find(t, tag, 1, &found);
	t->cur = (int16_t)off;
	tlv_put(vm, t);
	if (off < 0 || !tlv_at(t, (uint16_t)off, &found, vlen, voff))
		return tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
	return 0;
}

/* the first byte of the first TLV of tag */
static int first_byte(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t tag, uint8_t mask)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (first_tlv(vm, jc_arg_ref(a, 0), &t, tag, &voff, &vlen) < 0)
		return -1;
	if (!vlen)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	r[0] = (int8_t)(t.d[voff] & mask);
	return 0;
}

static int rh_general_result(ARGS)
{
	return first_byte(vm, a, r, CT_RESULT, 0xFF);
}

static int xh_item_id(ARGS)
{
	return first_byte(vm, a, r, CT_ITEM_ID, 0xFF);
}

/* the channel identifier: bits 1 to 3 of the channel status */
static int xh_channel_id(ARGS)
{
	return first_byte(vm, a, r, CT_CHANNEL_STATUS, 0x07);
}

/* getChannelStatus(byte channelIdentifier) */
static int xh_channel_status(ARGS)
{
	struct tlv t;
	uint16_t voff, vlen;
	uint8_t found;
	int off, occ;

	if (tlv_get(vm, jc_arg_ref(a, 0), &t) < 0)
		return -1;
	for (occ = 1;; occ++) {
		off = tlv_find(&t, CT_CHANNEL_STATUS, occ, &found);
		if (off < 0 || !tlv_at(&t, (uint16_t)off, &found, &vlen, &voff)) {
			t.cur = -1;
			tlv_put(vm, &t);
			return tk_throw(vm, TE_UNAVAILABLE_ELEMENT);
		}
		if (vlen && (t.d[voff] & 0x07) == (uint8_t)a[1])
			break;
	}
	t.cur = (int16_t)off;
	tlv_put(vm, &t);
	if (vlen < 2)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	r[0] = (int16_t)(t.d[voff] << 8 | t.d[voff + 1]);
	return 0;
}

static int rh_add_info_length(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (first_tlv(vm, jc_arg_ref(a, 0), &t, CT_RESULT, &voff, &vlen) < 0)
		return -1;
	r[0] = vlen ? vlen - 1 : 0;
	return 0;
}

/* the value of the first TLV of tag from skip, n bytes to the caller */
static int first_copy(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t tag, uint16_t skip)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;
	uint8_t *d;
	uint16_t l;

	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &l, NULL) < 0 ||
	    jc_check_range(vm, a[2], a[3], l) < 0)
		return -1;
	if (first_tlv(vm, jc_arg_ref(a, 0), &t, tag, &voff, &vlen) < 0)
		return -1;
	if (vlen < skip || a[3] > vlen - skip)
		return tk_throw(vm, TE_OUT_OF_TLV_BOUNDARIES);
	if (out_bytes(vm, jc_arg_ref(a, 1), a[2], a[3], t.d + voff + skip) < 0)
		return -1;
	r[0] = (jc_word)(a[2] + a[3]);
	return 0;
}

static int rh_copy_add_info(ARGS)
{
	return first_copy(vm, a, r, CT_RESULT, 1);
}

static int rh_copy_channel_data(ARGS)
{
	return first_copy(vm, a, r, CT_CHANNEL_DATA, 0);
}

static int rh_text_length(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0;

	if (first_tlv(vm, jc_arg_ref(a, 0), &t, CT_TEXT, &voff, &vlen) < 0)
		return -1;
	r[0] = vlen ? vlen - 1 : 0;
	return 0;
}

static int rh_text_dcs(ARGS)
{
	return first_byte(vm, a, r, CT_TEXT, 0xFF);
}

/* copyTextString(byte[] dst, short off): the text without the DCS */
static int rh_copy_text(ARGS)
{
	struct tlv t;
	uint16_t voff = 0, vlen = 0, n;

	if (first_tlv(vm, jc_arg_ref(a, 0), &t, CT_TEXT, &voff, &vlen) < 0)
		return -1;
	n = vlen ? vlen - 1 : 0;
	if (out_bytes(vm, jc_arg_ref(a, 1), a[2], (int16_t)n, t.d + voff + 1) < 0)
		return -1;
	r[0] = (jc_word)(a[2] + n);
	return 0;
}

/* -------- EnvelopeResponseHandler */

static int erh_post(struct jc_vm *vm, jc_ref h, bool ok, int tag)
{
	struct tlv t;
	uint8_t buf[260];
	size_t n = 0;

	if (tlv_get(vm, h, &t) < 0)
		return -1;
	if (!vm->tk)
		return tk_throw(vm, TE_HANDLER_NOT_AVAILABLE);
	if (tag >= 0) {
		buf[n++] = (uint8_t)tag;
		if (t.len > 127)
			buf[n++] = 0x81;
		buf[n++] = (uint8_t)t.len;
	}
	/* no more than 256 bytes that GET RESPONSE would have to give */
	if (n + t.len > 256)
		return jc_throw(vm, JC_EXC_APDU, JC_AE_BAD_LENGTH);
	memcpy(buf + n, t.d, t.len);
	n += t.len;
	if (ss_tk_post(vm->tk, buf, n, ok) < 0)
		return tk_throw(vm, TE_HANDLER_NOT_AVAILABLE);
	sh_set_available(vm, SH_ENVRSP, false);
	return 0;
}

static int erh_post_n(ARGS)
{
	(void)r;
	return erh_post(vm, jc_arg_ref(a, 0), a[1] != 0, -1);
}

static int erh_post_ber(ARGS)
{
	(void)r;
	return erh_post(vm, jc_arg_ref(a, 0), a[1] != 0, (uint8_t)a[2]);
}

/* -------- ToolkitRegistry */

static struct jc_class *reg_class(struct jc_vm *vm)
{
	return rt_class(vm, "jcre/TkReg");
}

/* the applet that calls: the one installing itself once registered */
static int caller_applet(struct jc_vm *vm)
{
	if (vm->install_aid && vm->installing_slot >= 0 && vm->caller_ctx == vm->pkgs[vm->installing_slot].ctx)
		return vm->installed ? jc_applet_find(vm, vm->install_aid, vm->install_aid_len) : -1;
	return jc_ctx_applet(vm, vm->caller_ctx);
}

/* ToolkitRegistrySystem.getEntry(): null before Applet.register() and for
 * an applet that is not a toolkit applet */
static int reg_entry(ARGS)
{
	struct jc_class *c = reg_class(vm);
	struct ss_toolkit *tk;
	jc_ref aid, h;
	unsigned int i;
	int k = caller_applet(vm);

	(void)a;
	r[0] = 0;
	if (k < 0)
		return 0;
	if (!c)
		return tk_throw(vm, TE_REGISTRY_ERROR);
	tk = ss_tk_open(vm->applets[k].aid, vm->applets[k].aid_len);
	if (!tk)
		return 0;
	ss_tk_close(tk);
	aid = vm->applets[k].aid_obj;
	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *o = &vm->objs[i];

		if (o->type == JC_T_INSTANCE && !(o->flags & JC_OF_DEAD) && jc_obj_class(vm, o) == c &&
		    (jc_ref)jc_get_short(o->data + 2 * R_AID) == aid) {
			r[0] = (jc_word)i;
			return 0;
		}
	}
	h = jc_new_instance(vm, c, JC_CTX_JCRE);
	if (!h)
		return -1;
	vm->objs[h].flags |= JC_OF_PERM_ENTRY;
	jc_put_short(vm->objs[h].data + 2 * R_AID, (int16_t)aid);
	jc_heap_dirty(vm);
	r[0] = (jc_word)h;
	return 0;
}

/* the registry of an entry of sim.toolkit, by the AID bytes it holds */
static struct ss_toolkit *sreg_tk(struct jc_vm *vm, struct jc_obj *o, bool *opened)
{
	struct jc_obj *b = jc_obj(vm, (jc_ref)jc_get_short(o->data + 2 * R_AID));
	struct ss_toolkit *tk;
	const uint8_t *aid;
	uint16_t len;

	aid = b ? jc_array_data(vm, b, &len) : NULL;
	if (!aid) {
		tk_throw(vm, TE_REGISTRY_ERROR);
		return NULL;
	}
	if (vm->tk && vm->tk_applet >= 0 && vm->applets[vm->tk_applet].aid_len == len &&
	    !memcmp(vm->applets[vm->tk_applet].aid, aid, len))
		return vm->tk;
	tk = ss_tk_open(aid, len);
	if (!tk) {
		tk_throw(vm, TE_REGISTRY_ERROR);
		return NULL;
	}
	*opened = true;
	return tk;
}

/* the handle on the registry of the applet of entry h: the one of its
 * trigger, or one of its own (*opened, to be closed) */
static struct ss_toolkit *reg_tk(struct jc_vm *vm, jc_ref h, bool *opened)
{
	struct jc_obj *o = jc_obj(vm, h);
	struct ss_toolkit *tk;
	jc_ref aid;
	int k;

	*opened = false;
	if (!o) {
		jc_throw(vm, JC_EXC_NULL, 0);
		return NULL;
	}
	if (jc_obj_class(vm, o) == jc_api_class(vm, SIMTK "ToolkitRegistry"))
		return sreg_tk(vm, o, opened);
	aid = (jc_ref)jc_get_short(o->data + 2 * R_AID);
	for (k = 0; k < JC_MAX_APPLETS; k++)
		if (vm->applets[k].used && vm->applets[k].aid_obj == aid)
			break;
	if (k == JC_MAX_APPLETS) {
		tk_throw(vm, TE_REGISTRY_ERROR);
		return NULL;
	}
	if (vm->tk && vm->tk_applet == k)
		return vm->tk;
	tk = ss_tk_open(vm->applets[k].aid, vm->applets[k].aid_len);
	if (!tk) {
		tk_throw(vm, TE_REGISTRY_ERROR);
		return NULL;
	}
	*opened = true;
	return tk;
}

static int reg_done(struct ss_toolkit *tk, bool opened, int rc)
{
	if (opened)
		ss_tk_close(tk);
	return rc;
}

#define REG_TK(tk, opened)                                             \
	bool opened;                                                   \
	struct ss_toolkit *tk = reg_tk(vm, jc_arg_ref(a, 0), &opened); \
	if (!tk)                                                       \
	return -1

/* setEvent(): the events set only by the other methods are refused */
static int ev_set(struct jc_vm *vm, struct ss_toolkit *tk, int16_t ev)
{
	int rc;

	if (ev == EV_STATUS_COMMAND)
		return tk_throw(vm, TE_EVENT_NOT_ALLOWED);
	rc = ss_tk_set_event(tk, ev);
	if (rc == 0)
		return 0;
	if (rc == -EPERM)
		return tk_throw(vm, TE_EVENT_NOT_ALLOWED);
	if (rc == -EBUSY)
		return tk_throw(vm, TE_EVENT_ALREADY_REGISTERED);
	if (rc == -ENOENT)
		return tk_throw(vm, TE_TAR_NOT_DEFINED);
	return tk_throw(vm, TE_EVENT_NOT_SUPPORTED);
}

static int reg_set_event(ARGS)
{
	REG_TK(tk, opened);

	(void)r;
	return reg_done(tk, opened, ev_set(vm, tk, a[1]));
}

/* setEventList(short[] list, short off, short len): all or none */
static int reg_set_event_list(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 1));
	uint8_t *d;
	uint16_t l;
	bool before[64];
	int16_t i, n = a[3];
	int rc = 0;

	(void)r;
	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type != JC_T_SHORT)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (jc_any_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &l, NULL) < 0 || jc_check_range(vm, a[2], n, l) < 0)
		return -1;
	{
		REG_TK(tk, opened);

		for (i = 0; i < n && rc == 0; i++) {
			int16_t ev = jc_get_short(d + 2 * (a[2] + i));

			if (i < (int16_t)sizeof(before))
				before[i] = ss_tk_is_event_set(tk, ev);
			rc = ev_set(vm, tk, ev);
		}
		/* the events set before the one refused are cleared again */
		if (rc < 0) {
			int16_t k;

			for (k = 0; k < i - 1 && k < (int16_t)sizeof(before); k++)
				if (!before[k])
					ss_tk_clear_event(tk, jc_get_short(d + 2 * (a[2] + k)));
		}
		return reg_done(tk, opened, rc);
	}
}

static int reg_clear_event(ARGS)
{
	int16_t ev = a[1];
	REG_TK(tk, opened);

	(void)r;
	if (ev == EV_MENU_SELECTION || ev == EV_MENU_SELECTION_HELP_REQUEST || ev == EV_TIMER_EXPIRATION ||
	    ev == EV_STATUS_COMMAND || ev == EV_LOCAL_CONNECTION)
		return reg_done(tk, opened, tk_throw(vm, TE_EVENT_NOT_ALLOWED));
	ss_tk_clear_event(tk, ev);
	return reg_done(tk, opened, 0);
}

static int reg_is_event_set(ARGS)
{
	REG_TK(tk, opened);

	r[0] = ss_tk_is_event_set(tk, a[1]);
	return reg_done(tk, opened, 0);
}

static int menu_err(struct jc_vm *vm, int rc)
{
	if (rc >= 0)
		return 0;
	if (rc == -ENOENT)
		return tk_throw(vm, TE_MENU_ENTRY_NOT_FOUND);
	if (rc == -EINVAL)
		return tk_throw(vm, TE_ALLOWED_LENGTH_EXCEEDED);
	return tk_throw(vm, TE_REGISTRY_ERROR);
}

static int reg_disable_menu(ARGS)
{
	REG_TK(tk, opened);

	(void)r;
	return reg_done(tk, opened, menu_err(vm, ss_tk_disable_menu_entry(tk, (uint8_t)a[1])));
}

static int reg_enable_menu(ARGS)
{
	REG_TK(tk, opened);

	(void)r;
	return reg_done(tk, opened, menu_err(vm, ss_tk_enable_menu_entry(tk, (uint8_t)a[1])));
}

/* initMenuEntry(byte[] text, short off, short len, byte nextAction,
 * boolean help, byte iconQualifier, short iconIdentifier) */
static int reg_init_menu(ARGS)
{
	const uint8_t *d;
	int rc;

	if (in_bytes(vm, jc_arg_ref(a, 1), a[2], a[3], &d) < 0)
		return -1;
	{
		REG_TK(tk, opened);

		rc = ss_tk_init_menu_entry(tk, d, (size_t)a[3], (uint8_t)a[4], a[5] != 0);
		if (rc > 0) {
			r[0] = (int8_t)rc;
			if (a[7])
				ss_tk_set_menu_icon(tk, (uint8_t)rc, (uint8_t)a[6], (uint8_t)a[7]);
		}
		return reg_done(tk, opened, menu_err(vm, rc));
	}
}

/* changeMenuEntry(byte id, byte[] text, short off, short len, ...) */
static int reg_change_menu(ARGS)
{
	const uint8_t *d;
	int rc;

	(void)r;
	if (in_bytes(vm, jc_arg_ref(a, 2), a[3], a[4], &d) < 0)
		return -1;
	{
		REG_TK(tk, opened);

		rc = ss_tk_change_menu_entry(tk, (uint8_t)a[1], d, (size_t)a[4], (uint8_t)a[5], a[6] != 0);
		if (rc == 0)
			ss_tk_set_menu_icon(tk, (uint8_t)a[1], (uint8_t)a[7], (uint8_t)a[8]);
		return reg_done(tk, opened, menu_err(vm, rc));
	}
}

/* setMenuEntryTextAttribute(byte id, byte[] attr, short off, short len) */
static int reg_menu_attribute(ARGS)
{
	const uint8_t *d;

	(void)r;
	if (in_bytes(vm, jc_arg_ref(a, 2), a[3], a[4], &d) < 0)
		return -1;
	{
		REG_TK(tk, opened);

		if (!ss_tk_has_menu_entry(tk, (uint8_t)a[1]))
			return reg_done(tk, opened, tk_throw(vm, TE_MENU_ENTRY_NOT_FOUND));
		if (a[4] != 4)
			return reg_done(tk, opened, tk_throw(vm, TE_BAD_INPUT_PARAMETER));
		ss_tk_set_menu_text_attribute(tk, (uint8_t)a[1], d);
		return reg_done(tk, opened, 0);
	}
}

static int reg_allocate_timer(ARGS)
{
	int rc;
	REG_TK(tk, opened);

	rc = ss_tk_allocate_timer(tk);
	if (rc < 0)
		return reg_done(tk, opened, tk_throw(vm, TE_NO_TIMER_AVAILABLE));
	r[0] = (jc_word)rc;
	return reg_done(tk, opened, 0);
}

static int reg_release_timer(ARGS)
{
	REG_TK(tk, opened);

	(void)r;
	if (ss_tk_release_timer(tk, (uint8_t)a[1]) < 0)
		return reg_done(tk, opened, tk_throw(vm, TE_INVALID_TIMER_ID));
	return reg_done(tk, opened, 0);
}

/* requestPollInterval(short duration): seconds; POLL_NO_DURATION (0)
 * deregisters from EVENT_STATUS_COMMAND, POLL_SYSTEM_DURATION (-1)
 * registers and lets the runtime choose */
static int reg_request_poll(ARGS)
{
	int16_t d = a[1];
	uint8_t unit = 1, interval = 0;
	REG_TK(tk, opened);

	(void)r;
	if (d < -1 || d > POLL_MAX)
		return reg_done(tk, opened, tk_throw(vm, TE_REGISTRY_ERROR));
	if (d > 255) {
		/* in minutes (TS 102 223 8.8), the nearest */
		unit = 0;
		interval = (uint8_t)((d + 30) / 60);
	} else if (d > 0) {
		interval = (uint8_t)d;
	}
	ss_tk_request_poll_interval(tk, unit, interval);
	if (d == 0)
		ss_tk_clear_event(tk, EV_STATUS_COMMAND);
	else
		ss_tk_set_event(tk, EV_STATUS_COMMAND);
	return reg_done(tk, opened, 0);
}

/* getPollInterval(): the seconds of the system poll interval */
static int reg_get_poll(ARGS)
{
	uint8_t unit, interval;
	REG_TK(tk, opened);

	r[0] = 0;
	if (ss_tk_is_event_set(tk, EV_STATUS_COMMAND) && ss_tk_get_poll_interval(tk, &unit, &interval) == 0)
		r[0] = (jc_word)(unit == 0 ? interval * 60 : unit == 1 ? interval : (interval + 9) / 10);
	return reg_done(tk, opened, 0);
}

static int reg_allocate_service(ARGS)
{
	int rc;
	REG_TK(tk, opened);

	rc = ss_tk_allocate_service_identifier(tk);
	if (rc < 0)
		return reg_done(tk, opened, tk_throw(vm, TE_NO_SERVICE_ID_AVAILABLE));
	r[0] = (jc_word)rc;
	return reg_done(tk, opened, 0);
}

static int reg_release_service(ARGS)
{
	REG_TK(tk, opened);

	(void)r;
	if (ss_tk_release_service_identifier(tk, (uint8_t)a[1]) < 0)
		return reg_done(tk, opened, tk_throw(vm, TE_INVALID_SERVICE_ID));
	return reg_done(tk, opened, 0);
}

static int file_event_check(struct jc_vm *vm, int16_t ev)
{
	if (ev == EV_MENU_SELECTION || ev == EV_MENU_SELECTION_HELP_REQUEST || ev == EV_TIMER_EXPIRATION ||
	    ev == EV_STATUS_COMMAND)
		return tk_throw(vm, TE_EVENT_NOT_ALLOWED);
	if (ev != EV_EXTERNAL_FILE_UPDATE && ev != EV_REMOTE_FILE_UPDATE)
		return tk_throw(vm, TE_EVENT_NOT_SUPPORTED);
	return 0;
}

/* (de)registerFileEvent(short event, byte[] fileList, short off, short len,
 * byte[] aid, short aidOff, byte aidLen): the value of a File List
 * (TS 102 223 8.18), the number of files and their paths, each from the
 * MF ('3F00') or from the ADF ('7FFF') */
static int reg_file_list(struct jc_vm *vm, jc_word *a, bool reg)
{
	const uint8_t *list, *aid = NULL;
	size_t aid_len = 0;
	uint16_t p, start, files = 0;
	int rc = 0;

	if (file_event_check(vm, a[1]) < 0 || in_bytes(vm, jc_arg_ref(a, 2), a[3], a[4], &list) < 0)
		return -1;
	if (jc_obj(vm, jc_arg_ref(a, 5))) {
		if ((int8_t)a[7] < 5 || (int8_t)a[7] > 16)
			return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
		if (in_bytes(vm, jc_arg_ref(a, 5), a[6], (int8_t)a[7], &aid) < 0)
			return -1;
		aid_len = (size_t)(int8_t)a[7];
	}
	if (a[4] < 3 || (a[4] - 1) % 2)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	{
		REG_TK(tk, opened);

		/* each path ends where the next one starts */
		for (start = p = 1; p <= a[4] && rc == 0; p += 2) {
			bool root = p + 1 < a[4] && ((list[p] == 0x3F && list[p + 1] == 0x00) ||
						     (list[p] == 0x7F && list[p + 1] == 0xFF));

			if (p == a[4] || (root && p > start)) {
				rc = reg ? ss_tk_register_file_event(tk, a[1], aid, aid_len, list + start,
								     (size_t)(p - start)) :
					   ss_tk_deregister_file_event(tk, a[1], aid, aid_len, list + start,
								       (size_t)(p - start));
				files++;
				start = p;
			}
		}
		if (rc == -ENOSPC)
			rc = tk_throw(vm, TE_REGISTRY_ERROR);
		else if (rc < 0 || files != list[0])
			rc = tk_throw(vm, TE_BAD_INPUT_PARAMETER);
		return reg_done(tk, opened, rc);
	}
}

static int reg_register_files(ARGS)
{
	(void)r;
	return reg_file_list(vm, a, true);
}

static int reg_deregister_files(ARGS)
{
	(void)r;
	return reg_file_list(vm, a, false);
}

/* (de)registerFileEvent(short event, FileView view): its current file */
static int reg_file_view(struct jc_vm *vm, jc_word *a, bool reg)
{
	struct ss_fileview *fv;
	uint8_t path[8], aid[16];
	size_t path_len, aid_len;
	int rc;

	if (file_event_check(vm, a[1]) < 0)
		return -1;
	fv = jc_uicc_view(vm, jc_arg_ref(a, 2));
	if (!fv)
		return -1;
	if (!ss_fv_path(fv, path, &path_len, aid, &aid_len))
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	{
		REG_TK(tk, opened);

		rc = reg ? ss_tk_register_file_event(tk, a[1], aid, aid_len, path, path_len) :
			   ss_tk_deregister_file_event(tk, a[1], aid, aid_len, path, path_len);
		if (rc == -ENOSPC)
			rc = tk_throw(vm, TE_REGISTRY_ERROR);
		else if (rc < 0)
			rc = tk_throw(vm, TE_BAD_INPUT_PARAMETER);
		return reg_done(tk, opened, rc);
	}
}

static int reg_register_view(ARGS)
{
	(void)r;
	return reg_file_view(vm, a, true);
}

static int reg_deregister_view(ARGS)
{
	(void)r;
	return reg_file_view(vm, a, false);
}

/* ToolkitRegistrySystem.isPrioritizedProactiveHandlerAvailableEventSet() */
static int reg_pha_prioritized(ARGS)
{
	struct ss_toolkit *tk;
	int k = caller_applet(vm);

	(void)a;
	r[0] = 0;
	if (k < 0)
		return 0;
	if (vm->tk && vm->tk_applet == k) {
		r[0] = ss_tk_pha_prioritized(vm->tk);
		return 0;
	}
	tk = ss_tk_open(vm->applets[k].aid, vm->applets[k].aid_len);
	if (tk) {
		r[0] = ss_tk_pha_prioritized(tk);
		ss_tk_close(tk);
	}
	return 0;
}

/* -------- TerminalProfile and TerminalCapabilityHandler */

static const uint8_t *tp_get(struct jc_vm *vm, size_t *len)
{
	const uint8_t *tp = ss_tk_terminal_profile(len);

	if (!tp)
		tk_throw(vm, TE_TERMINAL_PROFILE_NOT_AVAILABLE);
	return tp;
}

/* bit index of the profile, 0 outside it */
static int tp_bit(const uint8_t *tp, size_t len, int32_t index)
{
	return (size_t)(index / 8) < len ? (tp[index / 8] >> (index % 8)) & 1 : 0;
}

static int tp_check_index(struct jc_vm *vm, int32_t index, jc_word *r)
{
	const uint8_t *tp;
	size_t len;

	tp = tp_get(vm, &len);
	if (!tp)
		return -1;
	if (index < 0)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	r[0] = (jc_word)tp_bit(tp, len, index);
	return 0;
}

static int tp_check_b(ARGS)
{
	return tp_check_index(vm, (int8_t)a[0], r);
}

static int tp_check_s(ARGS)
{
	return tp_check_index(vm, a[0], r);
}

/* check(byte[] mask, short off, short len): the bits set in the mask */
static int tp_check_mask(ARGS)
{
	const uint8_t *m, *tp;
	size_t len;
	int16_t i;

	if (in_bytes(vm, jc_arg_ref(a, 0), a[1], a[2], &m) < 0)
		return -1;
	tp = tp_get(vm, &len);
	if (!tp)
		return -1;
	r[0] = 1;
	for (i = 0; i < a[2]; i++)
		if ((((size_t)i < len ? tp[i] : 0) & m[i]) != m[i])
			r[0] = 0;
	return 0;
}

/* getValue(short indexMSB, short indexLSB) */
static int tp_value(ARGS)
{
	const uint8_t *tp;
	size_t len;
	int32_t msb = a[0], lsb = a[1], i;
	uint16_t v = 0;

	tp = tp_get(vm, &len);
	if (!tp)
		return -1;
	if (msb >= lsb + 16 || msb < lsb || msb < 0 || lsb < 0)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	for (i = msb; i >= lsb; i--)
		v = (uint16_t)(v << 1 | tp_bit(tp, len, i));
	r[0] = (jc_word)v;
	return 0;
}

/* copy(short start, byte[] dst, short off, short len), 0 past the profile */
static int tp_copy(ARGS)
{
	const uint8_t *tp;
	uint8_t buf[256];
	size_t len;
	int16_t i;

	if (a[3] < 0 || a[2] < 0) {
		jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
		return -1;
	}
	tp = tp_get(vm, &len);
	if (!tp)
		return -1;
	if (a[0] < 0)
		return tk_throw(vm, TE_BAD_INPUT_PARAMETER);
	if (a[3] > (int16_t)sizeof(buf))
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	for (i = 0; i < a[3]; i++)
		buf[i] = (size_t)(a[0] + i) < len ? tp[a[0] + i] : 0;
	if (out_bytes(vm, jc_arg_ref(a, 1), a[2], a[3], buf) < 0)
		return -1;
	r[0] = (jc_word)(a[2] + a[3]);
	return 0;
}

/* TerminalCapabilityHandler.getTheHandler(): the terminal capability
 * template ('A9') */
static int tc_get(ARGS)
{
	const uint8_t *d;
	size_t len;

	(void)a;
	d = ss_tk_terminal_capability(&len);
	if (!d)
		return jc_throw(vm, JC_EXC_UICC_SYSTEM, USE_TERMINAL_CAPABILITY_NOT_AVAILABLE);
	if (!sh_make(vm, SH_TCAP))
		return jc_obj(vm, vm->thrown) ? -1 : jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	sh_fill(vm, SH_TCAP, d, len, 0xA9);
	sh_set_available(vm, SH_TCAP, true);
	r[0] = (jc_word)vm->tk_h[SH_TCAP];
	return 0;
}

/* -------- uicc.suspendresume: SuspendUtil, SuspendException */

#define SUE_UNEXPECTED_TIME_UNIT 1
#define SUE_UNEXPECTED_COMPARE 2
#define SUE_UNEXPECTED_OVERFLOW 3
/* 256 times ten days less a second */
#define SU_MAX_SECONDS 221183999u

static const uint32_t su_unit[5] = { 1, 60, 3600, 86400, 864000 };

static int su_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_SUSPEND, a[0]);
}

/* timeCompare(byte unit1, short value1, short op, byte unit2, short value2) */
static int su_compare(ARGS)
{
	uint8_t u1 = (uint8_t)a[0], u2 = (uint8_t)a[3];
	uint32_t t1, t2;

	if (u1 > 4 || u2 > 4)
		return jc_throw(vm, JC_EXC_SUSPEND, SUE_UNEXPECTED_TIME_UNIT);
	t1 = su_unit[u1] * (uint16_t)a[1];
	t2 = su_unit[u2] * (uint16_t)a[4];
	switch (a[2]) {
	case 1:
		r[0] = t1 == t2;
		break;
	case 2:
		r[0] = t1 < t2;
		break;
	case 3:
		r[0] = t1 > t2;
		break;
	case 4:
		r[0] = t1 != t2;
		break;
	default:
		return jc_throw(vm, JC_EXC_SUSPEND, SUE_UNEXPECTED_COMPARE);
	}
	return 0;
}

/* timeToSeconds(byte unit, short value, byte[] dst, short off): the seconds
 * in as few bytes as they need (1 to 4) */
static int su_to_seconds(ARGS)
{
	uint8_t u = (uint8_t)a[0], b[4];
	uint32_t t;
	int16_t n = 1, i;

	if (u > 4)
		return jc_throw(vm, JC_EXC_SUSPEND, SUE_UNEXPECTED_TIME_UNIT);
	t = su_unit[u] * (uint16_t)a[1];
	while (n < 4 && (t >> (8 * n)))
		n++;
	for (i = 0; i < n; i++)
		b[i] = (uint8_t)(t >> (8 * (n - 1 - i)));
	if (out_bytes(vm, jc_arg_ref(a, 2), a[3], n, b) < 0)
		return -1;
	r[0] = (jc_word)(a[3] + n);
	return 0;
}

/* secondsToTime(byte[] src, short off, short len): the unit of the
 * smallest error, the smaller one of two as good, its count at most 255
 * (TS 102 241 Annex A: 0..277 seconds, 278..16650 minutes, ...) */
static int su_to_time(ARGS)
{
	const uint8_t *d;
	uint32_t t = 0, best_err = 0;
	int16_t i;
	int u, best = 0;
	uint32_t best_v = 0;

	if (in_bytes(vm, jc_arg_ref(a, 0), a[1], a[2], &d) < 0)
		return -1;
	for (i = 0; i < a[2]; i++) {
		if (t > (SU_MAX_SECONDS >> 8))
			return jc_throw(vm, JC_EXC_SUSPEND, SUE_UNEXPECTED_OVERFLOW);
		t = t << 8 | d[i];
	}
	if (t > SU_MAX_SECONDS)
		return jc_throw(vm, JC_EXC_SUSPEND, SUE_UNEXPECTED_OVERFLOW);
	for (u = 0; u < 5; u++) {
		uint32_t v = (t + su_unit[u] / 2) / su_unit[u], e;

		if (v > 255)
			v = 255;
		e = v * su_unit[u] > t ? v * su_unit[u] - t : t - v * su_unit[u];
		if (u == 0 || e < best_err) {
			best = u;
			best_v = v;
			best_err = e;
		}
	}
	r[0] = (jc_word)(best << 8 | best_v);
	return 0;
}

/* ------------------------------------------------------------------------
 * sim.toolkit (3GPP TS 43.019)
 * ---------------------------------------------------------------------- */

/* ToolkitRegistry.getEntry(): the entry of the applet calling, also in its
 * constructor before Applet.register() (the AID of the INSTALL, whose
 * toolkit parameters are registered first); it holds the AID bytes */
static int sreg_entry(ARGS)
{
	struct jc_class *c = jc_api_class(vm, SIMTK "ToolkitRegistry");
	const uint8_t *aid = NULL;
	struct ss_toolkit *tk;
	unsigned int i;
	size_t len = 0;
	jc_ref arr, h;
	uint8_t *d;
	uint16_t l;
	int k;

	(void)a;
	if (vm->install_aid && vm->installing_slot >= 0 && vm->caller_ctx == vm->pkgs[vm->installing_slot].ctx) {
		aid = vm->install_aid;
		len = vm->install_aid_len;
	} else {
		k = jc_ctx_applet(vm, vm->caller_ctx);
		if (k >= 0) {
			aid = vm->applets[k].aid;
			len = vm->applets[k].aid_len;
		}
	}
	if (!aid || !c)
		return tk_throw(vm, TE_REGISTRY_ERROR);
	tk = ss_tk_open(aid, len);
	if (!tk)
		return tk_throw(vm, TE_REGISTRY_ERROR);
	ss_tk_close(tk);
	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *o = &vm->objs[i], *b;

		if (o->type != JC_T_INSTANCE || (o->flags & JC_OF_DEAD) || jc_obj_class(vm, o) != c)
			continue;
		b = jc_obj(vm, (jc_ref)jc_get_short(o->data + 2 * R_AID));
		d = b ? jc_array_data(vm, b, &l) : NULL;
		if (d && l == len && !memcmp(d, aid, len)) {
			r[0] = (jc_word)i;
			return 0;
		}
	}
	arr = jc_new_array(vm, JC_T_BYTE, (uint16_t)len, 0, JC_MEM_PERSISTENT, JC_CTX_JCRE);
	if (!arr)
		return -1;
	d = jc_array_data(vm, jc_obj(vm, arr), &l);
	memcpy(d, aid, len);
	h = jc_new_instance(vm, c, JC_CTX_JCRE);
	if (!h)
		return -1;
	vm->objs[h].flags |= JC_OF_PERM_ENTRY;
	jc_put_short(vm->objs[h].data + 2 * R_AID, (int16_t)arr);
	jc_heap_dirty(vm);
	r[0] = (jc_word)h;
	return 0;
}

/* setEventList(byte[] list, short off, short len): all or none */
static int sreg_set_event_list(ARGS)
{
	uint8_t *d;
	uint16_t l;
	bool before[64];
	int16_t i, n = a[3];
	int rc = 0;

	(void)r;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &l, NULL) < 0 || jc_check_range(vm, a[2], n, l) < 0)
		return -1;
	{
		REG_TK(tk, opened);

		for (i = 0; i < n && rc == 0; i++) {
			int8_t ev = (int8_t)d[a[2] + i];

			if (i < (int16_t)sizeof(before))
				before[i] = ss_tk_is_event_set(tk, ev);
			if (ev == EV_MENU_SELECTION || ev == EV_MENU_SELECTION_HELP_REQUEST ||
			    ev == EV_TIMER_EXPIRATION)
				rc = tk_throw(vm, TE_EVENT_NOT_ALLOWED);
			else
				rc = ev_set(vm, tk, ev);
		}
		if (rc < 0) {
			int16_t k;

			for (k = 0; k < i - 1 && k < (int16_t)sizeof(before); k++)
				if (!before[k])
					ss_tk_clear_event(tk, (int8_t)d[a[2] + k]);
		}
		return reg_done(tk, opened, rc);
	}
}

/* setEvent(byte): menu selections and timer expirations are set by the
 * methods of the menu entries and timers */
static int sreg_set_event(ARGS)
{
	int16_t ev = (int8_t)a[1];

	if (ev == EV_MENU_SELECTION || ev == EV_MENU_SELECTION_HELP_REQUEST || ev == EV_TIMER_EXPIRATION)
		return tk_throw(vm, TE_EVENT_NOT_ALLOWED);
	return reg_set_event(vm, a, r);
}

/* EnvelopeResponseHandler.post(byte statusType): SW1_RP_ERROR ('9E') or
 * the acknowledgement */
#define SW1_RP_ERROR 0x9E

static int serh_post(ARGS)
{
	(void)r;
	return erh_post(vm, jc_arg_ref(a, 0), (uint8_t)a[1] != SW1_RP_ERROR, -1);
}

static int serh_post_ber(ARGS)
{
	(void)r;
	return erh_post(vm, jc_arg_ref(a, 0), (uint8_t)a[1] != SW1_RP_ERROR, (uint8_t)a[2]);
}

static int sph_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_SIM + SH_PRO, r);
}

static int sprh_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_SIM + SH_PRSP, r);
}

static int seh_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_SIM + SH_ENV, r);
}

static int serh_get(ARGS)
{
	(void)a;
	return sys_handler(vm, SH_SIM + SH_ENVRSP, r);
}

/* send(): the applet may wait for the TERMINAL RESPONSE */
static int sph_send(ARGS)
{
	int rc = ph_send(vm, a, r);

	if (rc == JC_SUSPEND)
		vm->tk_wait_sim = true;
	return rc;
}

/* the methods of sim.toolkit throw its ToolkitException */
#define SIM(fn)                    \
	static int sim_##fn(ARGS)  \
	{                          \
		int rc;            \
		vm->tk_sim++;      \
		rc = fn(vm, a, r); \
		vm->tk_sim--;      \
		return rc;         \
	}

SIM(sreg_entry)
SIM(sreg_set_event_list)
SIM(sreg_set_event)
SIM(reg_clear_event)
SIM(reg_is_event_set)
SIM(reg_disable_menu)
SIM(reg_enable_menu)
SIM(reg_init_menu)
SIM(reg_change_menu)
SIM(reg_allocate_timer)
SIM(reg_release_timer)
SIM(reg_request_poll)
SIM(reg_get_poll)
SIM(tp_check_b)
SIM(tp_check_s)
SIM(tp_check_mask)
SIM(tp_value)
SIM(tp_copy)
SIM(sph_get)
SIM(sprh_get)
SIM(seh_get)
SIM(serh_get)
SIM(sph_send)
SIM(ph_init)
SIM(ph_display_text)
SIM(ph_get_inkey)
SIM(ph_get_input)
SIM(ph_close_channel)
SIM(rh_general_result)
SIM(rh_add_info_length)
SIM(rh_copy_add_info)
SIM(rh_text_length)
SIM(rh_text_dcs)
SIM(rh_copy_text)
SIM(rh_copy_channel_data)
SIM(xh_item_id)
SIM(xh_channel_id)
SIM(usat_tpudl)
SIM(usat_secured_offset)
SIM(usat_secured_length)
SIM(usat_ud_length)
SIM(bh_tag)
SIM(serh_post)
SIM(serh_post_ber)
SIM(vh_length)
SIM(vh_copy)
SIM(vh_find)
SIM(vh_value_length)
SIM(vh_value_byte)
SIM(vh_copy_value)
SIM(vh_compare_value)
SIM(vh_find_copy)
SIM(vh_find_copy_occ)
SIM(vh_find_cmp)
SIM(vh_find_cmp_occ)
SIM(vh_capacity)
SIM(eh_clear)
SIM(eh_append_array)
SIM(eh_tlv_array)
SIM(eh_tlv_b)
SIM(eh_tlv_bb)
SIM(eh_tlv_b_array)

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

static const struct jc_api_method m_pro[] = {
	VIEW_METHODS,
	EDIT_METHODS,
	{ 24, 0, "init(BBB)V" },
	{ 25, 0, "send()B" },
	{ 26, 0, "initDisplayText(BB[BSS)V" },
	{ 27, 0, "initGetInkey(BB[BSS)V" },
	{ 28, 0, "initGetInput(BB[BSSSS)V" },
	{ 29, 0, "initCloseChannel(B)V" },
	{ 30, 0, "initMoreTime()V" },
};
const struct jc_hidden_def jc_hidden_tkpro = {
	"jcre/TkPro", "java/lang/Object", { TK "ViewHandler", TK "EditHandler", TK "ProactiveHandler" }, 31, 30, m_pro
};

static const struct jc_api_method m_prsp[] = {
	VIEW_METHODS,
	{ 14, 0, "getGeneralResult()B" },
	{ 15, 0, "getAdditionalInformationLength()S" },
	{ 16, 0, "copyAdditionalInformation([BSS)S" },
	{ 17, 0, "getItemIdentifier()B" },
	{ 18, 0, "getTextStringLength()S" },
	{ 19, 0, "getTextStringCodingScheme()B" },
	{ 20, 0, "copyTextString([BS)S" },
	{ 21, 0, "getChannelIdentifier()B" },
	{ 22, 0, "getChannelStatus(B)S" },
	{ 23, 0, "copyChannelData([BSS)S" },
};
const struct jc_hidden_def jc_hidden_tkprsp = {
	"jcre/TkPRsp", "java/lang/Object", { TK "ViewHandler", TK "ProactiveResponseHandler" }, 24, 23, m_prsp
};

static const struct jc_api_method m_env[] = {
	VIEW_METHODS,
	{ 14, 0, "getTag()B" },
	{ 15, 0, "getSize()S" },
	{ 16, 0, "getItemIdentifier()B" },
	{ 17, 0, "getChannelIdentifier()B" },
	{ 18, 0, "getChannelStatus(B)S" },
	{ 19, 0, "getTPUDLOffset()S" },
	{ 20, 0, "getSecuredDataOffset()S" },
	{ 21, 0, "getSecuredDataLength()S" },
	{ 22, 0, "getUserDataLength()S" },
	{ 23, 0, "getShortMessageOffset()S" },
	{ 24, 0, "getShortMessageLength()S" },
};
const struct jc_hidden_def jc_hidden_tkenv = { "jcre/TkEnv",
					       "java/lang/Object",
					       { TK "ViewHandler", TK "BERTLVViewHandler", TK "EnvelopeHandler",
						 "uicc/usim/toolkit/USATEnvelopeHandler" },
					       25,
					       24,
					       m_env };

static const struct jc_api_method m_envrsp[] = {
	VIEW_METHODS,
	EDIT_METHODS,
	{ 24, 0, "post(Z)V" },
	{ 25, 0, "postAsBERTLV(ZB)V" },
};
const struct jc_hidden_def jc_hidden_tkenvrsp = { "jcre/TkEnvRsp",
						  "java/lang/Object",
						  { TK "ViewHandler", TK "EditHandler", TK "EnvelopeResponseHandler" },
						  26,
						  25,
						  m_envrsp };

static const struct jc_api_method m_reg[] = {
	{ 1, 0, "setEvent(S)V" },
	{ 2, 0, "setEventList([SSS)V" },
	{ 3, 0, "clearEvent(S)V" },
	{ 4, 0, "isEventSet(S)Z" },
	{ 5, 0, "disableMenuEntry(B)V" },
	{ 6, 0, "enableMenuEntry(B)V" },
	{ 7, 0, "initMenuEntry([BSSBZBS)B" },
	{ 8, 0, "changeMenuEntry(B[BSSBZBS)V" },
	{ 9, 0, "allocateTimer()B" },
	{ 10, 0, "releaseTimer(B)V" },
	{ 11, 0, "requestPollInterval(S)V" },
	{ 12, 0, "getPollInterval()S" },
	{ 13, 0, "allocateServiceIdentifier()B" },
	{ 14, 0, "releaseServiceIdentifier(B)V" },
	{ 15, 0, "registerFileEvent(S[BSS[BSB)V" },
	{ 16, 0, "deregisterFileEvent(S[BSS[BSB)V" },
	{ 17, 0, "registerFileEvent(SLuicc/access/FileView;)V" },
	{ 18, 0, "deregisterFileEvent(SLuicc/access/FileView;)V" },
	{ 19, 0, "setMenuEntryTextAttribute(B[BSS)V" },
};
static const struct jc_api_method m_tcap[] = {
	VIEW_METHODS,
	{ 14, 0, "getTag()B" },
	{ 15, 0, "getSize()S" },
};
const struct jc_hidden_def jc_hidden_tktcap = {
	"jcre/TkTCap", "java/lang/Object", { TK "ViewHandler", TK "BERTLVViewHandler" }, 16, 15, m_tcap
};

const struct jc_hidden_def jc_hidden_tkreg = {
	"jcre/TkReg", "java/lang/Object", { TK "ToolkitRegistry" }, 20, 19, m_reg
};

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}
#define H(s, f)                           \
	{                                 \
		"jcre/Tk*", s, f, 0, 0, 0 \
	}
#define S(s, f)                                \
	{                                      \
		"sim/toolkit/*", s, f, 0, 0, 0 \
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
	{ "jcre/TkPro", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ "jcre/TkPRsp", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ "jcre/TkEnv", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ "jcre/TkEnvRsp", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ "jcre/TkReg", NULL, jc_no_new, R_CELLS, R_AID, 1 },
	{ "jcre/TkTCap", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ "uicc/suspendresume/SuspendException", "<init>(S)V", ex_init, 0, 0, 0 },
	N("uicc/suspendresume/SuspendException", "throwIt(S)V", su_throw),
	N("uicc/suspendresume/SuspendUtil", "timeCompare(BSSBS)Z", su_compare),
	N("uicc/suspendresume/SuspendUtil", "timeToSeconds(BS[BS)S", su_to_seconds),
	N("uicc/suspendresume/SuspendUtil", "secondsToTime([BSS)S", su_to_time),
	N(TK "TerminalProfile", "check(B)Z", tp_check_b),
	N(TK "TerminalProfile", "check(S)Z", tp_check_s),
	N(TK "TerminalProfile", "check([BSS)Z", tp_check_mask),
	N(TK "TerminalProfile", "getValue(SS)S", tp_value),
	N(TK "TerminalProfile", "copy(S[BSS)S", tp_copy),
	N(SYS "TerminalCapabilityHandler", "getTheHandler()Luicc/toolkit/BERTLVViewHandler;", tc_get),
	N(TK "ToolkitRegistrySystem", "getEntry()Luicc/toolkit/ToolkitRegistry;", reg_entry),
	N(TK "ToolkitRegistrySystem", "isPrioritizedProactiveHandlerAvailableEventSet()Z", reg_pha_prioritized),
	N(TK "ProactiveHandlerSystem", "getTheHandler()Luicc/toolkit/ProactiveHandler;", ph_get),
	N(TK "ProactiveResponseHandlerSystem", "getTheHandler()Luicc/toolkit/ProactiveResponseHandler;", prh_get),
	N(TK "EnvelopeHandlerSystem", "getTheHandler()Luicc/toolkit/EnvelopeHandler;", eh_get),
	N(TK "EnvelopeResponseHandlerSystem", "getTheHandler()Luicc/toolkit/EnvelopeResponseHandler;", erh_get),
	N("uicc/usim/toolkit/USATEnvelopeHandlerSystem", "getTheHandler()Luicc/usim/toolkit/USATEnvelopeHandler;",
	  eh_get),
	N("jcre/TkEnv", "getTPUDLOffset()S", usat_tpudl),
	N("jcre/TkEnv", "getSecuredDataOffset()S", usat_secured_offset),
	N("jcre/TkEnv", "getSecuredDataLength()S", usat_secured_length),
	N("jcre/TkEnv", "getUserDataLength()S", usat_ud_length),
	N("jcre/TkEnv", "getShortMessageOffset()S", usat_sm_offset),
	N("jcre/TkEnv", "getShortMessageLength()S", usat_sm_length),
	N("jcre/TkPro", "init(BBB)V", ph_init),
	N("jcre/TkPro", "send()B", ph_send),
	N("jcre/TkPro", "initDisplayText(BB[BSS)V", ph_display_text),
	N("jcre/TkPro", "initGetInkey(BB[BSS)V", ph_get_inkey),
	N("jcre/TkPro", "initGetInput(BB[BSSSS)V", ph_get_input),
	N("jcre/TkPro", "initCloseChannel(B)V", ph_close_channel),
	N("jcre/TkPro", "initMoreTime()V", ph_more_time),
	N("jcre/TkPRsp", "getGeneralResult()B", rh_general_result),
	N("jcre/TkPRsp", "getAdditionalInformationLength()S", rh_add_info_length),
	N("jcre/TkPRsp", "copyAdditionalInformation([BSS)S", rh_copy_add_info),
	N("jcre/TkPRsp", "getTextStringLength()S", rh_text_length),
	N("jcre/TkPRsp", "getTextStringCodingScheme()B", rh_text_dcs),
	N("jcre/TkPRsp", "copyTextString([BS)S", rh_copy_text),
	N("jcre/TkPRsp", "copyChannelData([BSS)S", rh_copy_channel_data),
	H("getItemIdentifier()B", xh_item_id),
	H("getChannelIdentifier()B", xh_channel_id),
	H("getChannelStatus(B)S", xh_channel_status),
	N("jcre/TkEnvRsp", "post(Z)V", erh_post_n),
	N("jcre/TkEnvRsp", "postAsBERTLV(ZB)V", erh_post_ber),
	N("jcre/TkReg", "setEvent(S)V", reg_set_event),
	N("jcre/TkReg", "setEventList([SSS)V", reg_set_event_list),
	N("jcre/TkReg", "clearEvent(S)V", reg_clear_event),
	N("jcre/TkReg", "isEventSet(S)Z", reg_is_event_set),
	N("jcre/TkReg", "disableMenuEntry(B)V", reg_disable_menu),
	N("jcre/TkReg", "enableMenuEntry(B)V", reg_enable_menu),
	N("jcre/TkReg", "initMenuEntry([BSSBZBS)B", reg_init_menu),
	N("jcre/TkReg", "changeMenuEntry(B[BSSBZBS)V", reg_change_menu),
	N("jcre/TkReg", "allocateTimer()B", reg_allocate_timer),
	N("jcre/TkReg", "releaseTimer(B)V", reg_release_timer),
	N("jcre/TkReg", "requestPollInterval(S)V", reg_request_poll),
	N("jcre/TkReg", "getPollInterval()S", reg_get_poll),
	N("jcre/TkReg", "allocateServiceIdentifier()B", reg_allocate_service),
	N("jcre/TkReg", "releaseServiceIdentifier(B)V", reg_release_service),
	N("jcre/TkReg", "registerFileEvent(S[BSS[BSB)V", reg_register_files),
	N("jcre/TkReg", "deregisterFileEvent(S[BSS[BSB)V", reg_deregister_files),
	N("jcre/TkReg", "registerFileEvent(SLuicc/access/FileView;)V", reg_register_view),
	N("jcre/TkReg", "deregisterFileEvent(SLuicc/access/FileView;)V", reg_deregister_view),
	N("jcre/TkReg", "setMenuEntryTextAttribute(B[BSS)V", reg_menu_attribute),
	{ SIMTK "ToolkitException", "<init>(S)V", ex_init, 0, 0, 0 },
	N(SIMTK "ToolkitException", "throwIt(S)V", ste_throw),
	{ SIMTK "ProactiveHandler", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ SIMTK "ProactiveResponseHandler", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ SIMTK "EnvelopeHandler", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ SIMTK "EnvelopeResponseHandler", NULL, jc_no_new, S_CELLS, H_BUF, 2 },
	{ SIMTK "ToolkitRegistry", NULL, jc_no_new, R_CELLS, R_AID, 1 },
	N(SIMTK "ToolkitRegistry", "getEntry()Lsim/toolkit/ToolkitRegistry;", sim_sreg_entry),
	N(SIMTK "ToolkitRegistry", "setEventList([BSS)V", sim_sreg_set_event_list),
	N(SIMTK "ToolkitRegistry", "setEvent(B)V", sim_sreg_set_event),
	N(SIMTK "ToolkitRegistry", "clearEvent(B)V", sim_reg_clear_event),
	N(SIMTK "ToolkitRegistry", "isEventSet(B)Z", sim_reg_is_event_set),
	N(SIMTK "ToolkitRegistry", "disableMenuEntry(B)V", sim_reg_disable_menu),
	N(SIMTK "ToolkitRegistry", "enableMenuEntry(B)V", sim_reg_enable_menu),
	N(SIMTK "ToolkitRegistry", "initMenuEntry([BSSBZBS)B", sim_reg_init_menu),
	N(SIMTK "ToolkitRegistry", "changeMenuEntry(B[BSSBZBS)V", sim_reg_change_menu),
	N(SIMTK "ToolkitRegistry", "allocateTimer()B", sim_reg_allocate_timer),
	N(SIMTK "ToolkitRegistry", "releaseTimer(B)V", sim_reg_release_timer),
	N(SIMTK "ToolkitRegistry", "requestPollInterval(S)V", sim_reg_request_poll),
	N(SIMTK "ToolkitRegistry", "getPollInterval()S", sim_reg_get_poll),
	N(SIMTK "MEProfile", "check(B)Z", sim_tp_check_b),
	N(SIMTK "MEProfile", "check(S)Z", sim_tp_check_s),
	N(SIMTK "MEProfile", "check([BSS)Z", sim_tp_check_mask),
	N(SIMTK "MEProfile", "getValue(SS)S", sim_tp_value),
	N(SIMTK "MEProfile", "copy(S[BSS)S", sim_tp_copy),
	N(SIMTK "ProactiveHandler", "getTheHandler()Lsim/toolkit/ProactiveHandler;", sim_sph_get),
	N(SIMTK "ProactiveResponseHandler", "getTheHandler()Lsim/toolkit/ProactiveResponseHandler;", sim_sprh_get),
	N(SIMTK "EnvelopeHandler", "getTheHandler()Lsim/toolkit/EnvelopeHandler;", sim_seh_get),
	N(SIMTK "EnvelopeResponseHandler", "getTheHandler()Lsim/toolkit/EnvelopeResponseHandler;", sim_serh_get),
	N(SIMTK "ProactiveHandler", "init(BBB)V", sim_ph_init),
	N(SIMTK "ProactiveHandler", "send()B", sim_sph_send),
	N(SIMTK "ProactiveHandler", "initDisplayText(BB[BSS)V", sim_ph_display_text),
	N(SIMTK "ProactiveHandler", "initGetInkey(BB[BSS)V", sim_ph_get_inkey),
	N(SIMTK "ProactiveHandler", "initGetInput(BB[BSSSS)V", sim_ph_get_input),
	N(SIMTK "ProactiveHandler", "initCloseChannel(B)V", sim_ph_close_channel),
	N(SIMTK "ProactiveResponseHandler", "getGeneralResult()B", sim_rh_general_result),
	N(SIMTK "ProactiveResponseHandler", "getAdditionalInformationLength()S", sim_rh_add_info_length),
	N(SIMTK "ProactiveResponseHandler", "copyAdditionalInformation([BSS)S", sim_rh_copy_add_info),
	N(SIMTK "ProactiveResponseHandler", "getTextStringLength()S", sim_rh_text_length),
	N(SIMTK "ProactiveResponseHandler", "getTextStringCodingScheme()B", sim_rh_text_dcs),
	N(SIMTK "ProactiveResponseHandler", "copyTextString([BS)S", sim_rh_copy_text),
	N(SIMTK "ProactiveResponseHandler", "copyChannelData([BSS)S", sim_rh_copy_channel_data),
	N(SIMTK "EnvelopeHandler", "getTPUDLOffset()S", sim_usat_tpudl),
	N(SIMTK "EnvelopeHandler", "getSecuredDataOffset()S", sim_usat_secured_offset),
	N(SIMTK "EnvelopeHandler", "getSecuredDataLength()S", sim_usat_secured_length),
	N(SIMTK "EnvelopeHandler", "getUserDataLength()S", sim_usat_ud_length),
	N(SIMTK "EnvelopeHandler", "getEnvelopeTag()B", sim_bh_tag),
	N(SIMTK "EnvelopeResponseHandler", "post(B)V", sim_serh_post),
	N(SIMTK "EnvelopeResponseHandler", "postAsBERTLV(BB)V", sim_serh_post_ber),
	S("getItemIdentifier()B", sim_xh_item_id),
	S("getChannelIdentifier()B", sim_xh_channel_id),
	S("getLength()S", sim_vh_length),
	S("copy([BSS)S", sim_vh_copy),
	S("findTLV(BB)B", sim_vh_find),
	S("getValueLength()S", sim_vh_value_length),
	S("getValueByte(S)B", sim_vh_value_byte),
	S("copyValue(S[BSS)S", sim_vh_copy_value),
	S("compareValue(S[BSS)B", sim_vh_compare_value),
	S("findAndCopyValue(B[BS)S", sim_vh_find_copy),
	S("findAndCopyValue(BBS[BSS)S", sim_vh_find_copy_occ),
	S("findAndCompareValue(B[BS)B", sim_vh_find_cmp),
	S("findAndCompareValue(BBS[BSS)B", sim_vh_find_cmp_occ),
	S("getCapacity()S", sim_vh_capacity),
	S("clear()V", sim_eh_clear),
	S("appendArray([BSS)V", sim_eh_append_array),
	S("appendTLV(B[BSS)V", sim_eh_tlv_array),
	S("appendTLV(BB)V", sim_eh_tlv_b),
	S("appendTLV(BBB)V", sim_eh_tlv_bb),
	S("appendTLV(BB[BSS)V", sim_eh_tlv_b_array),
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
