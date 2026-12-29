/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * javacardx.framework.tlv (Java Card Platform 3.2 API): BER tags and TLVs
 * as objects and in byte arrays (ISO/IEC 8825-1, definite lengths), as the
 * reference implementation reads and writes them:
 *
 * - a tag of at most 3 bytes (numbers up to 16383, ILLEGAL_SIZE beyond); a
 *   number below 31 in the long form, or a first subsequent byte '80', is
 *   MALFORMED_TAG;
 * - lengths of up to 32767 in 1 to 4 length bytes when read, written as one
 *   byte below 128 and as '82' with two bytes from 128 on;
 * - a BERTag holds its bytes; a PrimitiveBERTLV its tag object and a byte
 *   array with the value; a ConstructedBERTLV its tag object and an array
 *   of references to the TLV objects it contains. Objects given to init and
 *   append are kept by reference (a change of them shows); arrays that are
 *   too small are made larger (automatic expansion).
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r

#define TLV "javacardx/framework/tlv/"

/* TLVException reasons */
#define TE_INVALID_PARAM 1
#define TE_ILLEGAL_SIZE 2
#define TE_EMPTY_TAG 3
#define TE_EMPTY_TLV 4
#define TE_MALFORMED_TAG 5
#define TE_MALFORMED_TLV 6
#define TE_TLV_SIZE_GREATER 10
#define TE_TLV_LENGTH_GREATER 11

#define TAG_MAX 3
#define TAG_NUMBER_MAX 0x3FFF
#define LEN_MAX 32767
/* the TLVs of a constructed TLV in a byte array, and its nesting */
#define DEPTH_MAX 16

/* errors of the parsers: an ArrayIndexOutOfBoundsException, or a
 * TLVException with its reason */
#define E_AIO (-1)
#define E_TLV(reason) (-(0x100 | (reason)))

static int fail(struct jc_vm *vm, int e)
{
	if (e == E_AIO)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	return jc_throw(vm, JC_EXC_TLV, (int16_t)(-e & 0xFF));
}

static struct jc_class *cls(struct jc_vm *vm, const char *name)
{
	return jc_api_class(vm, name);
}

/* ------------------------------------------------------------------------
 * Tags and TLVs in bytes
 * ---------------------------------------------------------------------- */

/* the tag at d (avail bytes to the end of the array): its size, or an error */
static int tag_parse(const uint8_t *d, size_t avail, uint16_t *number)
{
	size_t n = 1;
	uint32_t num = 0;

	if (!avail)
		return E_AIO;
	if ((d[0] & 0x1F) != 0x1F) {
		if (number)
			*number = d[0] & 0x1F;
		return 1;
	}
	for (;;) {
		if (n >= avail)
			return E_AIO;
		num = num << 7 | (d[n] & 0x7F);
		if (!(d[n++] & 0x80))
			break;
		if (n >= TAG_MAX)
			return E_TLV(TE_ILLEGAL_SIZE);
	}
	if (d[1] == 0x80 || num < 0x1F)
		return E_TLV(TE_MALFORMED_TAG);
	if (number)
		*number = (uint16_t)num;
	return (int)n;
}

/* the bytes of a tag: class (0 to 3), constructed, number; 0 or an error */
static int tag_encode(int16_t tclass, bool constructed, int16_t number, uint8_t *out)
{
	uint8_t first;

	if (tclass < 0 || tclass > 3 || number < 0)
		return E_TLV(TE_INVALID_PARAM);
	if (number > TAG_NUMBER_MAX)
		return E_TLV(TE_ILLEGAL_SIZE);
	first = (uint8_t)(tclass << 6 | (constructed ? 0x20 : 0));
	if (number < 0x1F) {
		out[0] = (uint8_t)(first | number);
		return 1;
	}
	out[0] = first | 0x1F;
	if (number < 0x80) {
		out[1] = (uint8_t)number;
		return 2;
	}
	out[1] = (uint8_t)(0x80 | number >> 7);
	out[2] = (uint8_t)(number & 0x7F);
	return 3;
}

/* the length at d (avail bytes): its value and its size, or an error */
static int len_parse(const uint8_t *d, size_t avail, size_t *len)
{
	size_t n;
	uint32_t v = 0;

	if (!avail)
		return E_AIO;
	if (d[0] < 0x80) {
		*len = d[0];
		return 1;
	}
	n = d[0] & 0x7F;
	if (!n || n > 4)
		return E_TLV(TE_MALFORMED_TLV);
	if (n >= avail)
		return E_AIO;
	for (size_t i = 1; i <= n; i++) {
		if (v > 0xFFFFFF)
			return E_TLV(TE_TLV_LENGTH_GREATER);
		v = v << 8 | d[i];
	}
	if (v > LEN_MAX)
		return E_TLV(TE_TLV_LENGTH_GREATER);
	*len = v;
	return (int)(n + 1);
}

/* the size of a length field */
static size_t len_size(size_t len)
{
	return len < 0x80 ? 1 : 3;
}

static size_t len_encode(size_t len, uint8_t *out)
{
	if (len < 0x80) {
		out[0] = (uint8_t)len;
		return 1;
	}
	out[0] = 0x82;
	out[1] = (uint8_t)(len >> 8);
	out[2] = (uint8_t)len;
	return 3;
}

struct tlv_at {
	size_t tag_len, hdr, len, size;
	bool constructed;
};

/* The TLV at d[off], no further than end (an offset in the array, alen the
 * array's length): its parts; with deep, the value of a constructed TLV is
 * a sequence of TLVs. Reading past the array is E_AIO for the header, a
 * value past end MALFORMED_TLV. */
static int tlv_parse(const uint8_t *d, size_t alen, size_t off, size_t end, bool deep, struct tlv_at *t, int depth)
{
	size_t pos;
	int n;

	n = tag_parse(d + off, alen - off, NULL);
	if (n < 0)
		return n == E_AIO ? n : E_TLV(TE_MALFORMED_TLV);
	t->tag_len = (size_t)n;
	t->constructed = (d[off] & 0x20) != 0;
	if (off + t->tag_len >= end && end < alen)
		return E_TLV(TE_MALFORMED_TLV);
	n = len_parse(d + off + t->tag_len, alen - off - t->tag_len, &t->len);
	if (n < 0)
		return n;
	t->hdr = t->tag_len + (size_t)n;
	t->size = t->hdr + t->len;
	if (off + t->size > end)
		return E_TLV(TE_MALFORMED_TLV);
	if (t->size > LEN_MAX)
		return E_TLV(TE_TLV_SIZE_GREATER);
	if (!deep || !t->constructed)
		return 0;
	if (depth >= DEPTH_MAX)
		return E_TLV(TE_MALFORMED_TLV);
	for (pos = off + t->hdr; pos < off + t->size;) {
		struct tlv_at c = { 0 };
		int rc = tlv_parse(d, alen, pos, off + t->size, true, &c, depth + 1);

		if (rc < 0)
			return rc == E_AIO ? E_TLV(TE_MALFORMED_TLV) : rc;
		pos += c.size;
	}
	return 0;
}

/* a whole TLV at d[off] of exactly len bytes */
static int tlv_exact(const uint8_t *d, size_t alen, size_t off, size_t len, struct tlv_at *t)
{
	int rc;

	if (!len)
		return E_TLV(TE_MALFORMED_TLV);
	rc = tlv_parse(d, alen, off, off + len, true, t, 0);
	if (rc == E_AIO)
		return E_TLV(TE_MALFORMED_TLV);
	if (!rc && t->size != len)
		return E_TLV(TE_MALFORMED_TLV);
	return rc;
}

/* ------------------------------------------------------------------------
 * BERTag: the tag's length and bytes (2 cells)
 * ---------------------------------------------------------------------- */

#define TAG_CELLS 2

static uint8_t *tag_state(struct jc_vm *vm, jc_ref p)
{
	return jc_native_state(vm, p, cls(vm, TLV "BERTag"));
}

/* the bytes of a tag object: NullPointerException, EMPTY_TAG */
static const uint8_t *tag_bytes(struct jc_vm *vm, jc_ref p, size_t *len)
{
	uint8_t *s = tag_state(vm, p);

	if (!s) {
		jc_throw(vm, JC_EXC_NULL, 0);
		return NULL;
	}
	if (!s[0] || s[0] > TAG_MAX) {
		jc_throw(vm, JC_EXC_TLV, TE_EMPTY_TAG);
		return NULL;
	}
	*len = s[0];
	return s + 1;
}

static int tag_store(struct jc_vm *vm, jc_ref p, const uint8_t *t, size_t len)
{
	uint8_t v[4] = { (uint8_t)len, 0, 0, 0 };
	uint8_t *s = tag_state(vm, p);

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	memcpy(v + 1, t, len);
	return jc_heap_write(vm, jc_obj(vm, p), s, v, 4, true);
}

static int tag_init_bytes(struct jc_vm *vm, jc_word *a, bool constructed)
{
	uint8_t *d;
	uint16_t dl;
	int n;

	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &dl, NULL) < 0 || jc_check_range(vm, a[2], 0, dl) < 0)
		return -1;
	n = tag_parse(d + a[2], dl - (size_t)a[2], NULL);
	if (n < 0)
		return fail(vm, n);
	if (((d[a[2]] & 0x20) != 0) != constructed)
		return jc_throw(vm, JC_EXC_TLV, TE_MALFORMED_TAG);
	return tag_store(vm, jc_arg_ref(a, 0), d + a[2], (size_t)n);
}

static int tag_init_number(struct jc_vm *vm, jc_word *a, bool constructed)
{
	uint8_t t[TAG_MAX];
	int n = tag_encode((int8_t)a[1], constructed, a[2], t);

	if (n < 0)
		return fail(vm, n);
	return tag_store(vm, jc_arg_ref(a, 0), t, (size_t)n);
}

static int ptag_init_bytes(ARGS)
{
	(void)r;
	return tag_init_bytes(vm, a, false);
}

static int ctag_init_bytes(ARGS)
{
	(void)r;
	return tag_init_bytes(vm, a, true);
}

static int ptag_init_number(ARGS)
{
	(void)r;
	return tag_init_number(vm, a, false);
}

static int ctag_init_number(ARGS)
{
	(void)r;
	return tag_init_number(vm, a, true);
}

static int nop(ARGS)
{
	(void)vm;
	(void)a;
	(void)r;
	return 0;
}

static int tag_size(ARGS)
{
	size_t n;

	if (!tag_bytes(vm, jc_arg_ref(a, 0), &n))
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int tag_to_bytes(ARGS)
{
	const uint8_t *t = NULL;
	uint8_t *d;
	uint16_t dl;
	size_t n;
	struct jc_obj *o;

	if (!(t = tag_bytes(vm, jc_arg_ref(a, 0), &n)) ||
	    jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &dl, &o) < 0 ||
	    jc_check_range(vm, a[2], (int32_t)n, dl) < 0 || jc_heap_write(vm, o, d + a[2], t, n, true) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int tag_number(ARGS)
{
	const uint8_t *t = NULL;
	uint16_t num = 0;
	size_t n;

	if (!(t = tag_bytes(vm, jc_arg_ref(a, 0), &n)))
		return -1;
	tag_parse(t, n, &num);
	r[0] = (jc_word)num;
	return 0;
}

static int tag_is_constructed(ARGS)
{
	const uint8_t *t = NULL;
	size_t n;

	if (!(t = tag_bytes(vm, jc_arg_ref(a, 0), &n)))
		return -1;
	r[0] = (t[0] & 0x20) != 0;
	return 0;
}

static int tag_class(ARGS)
{
	const uint8_t *t = NULL;
	size_t n;

	if (!(t = tag_bytes(vm, jc_arg_ref(a, 0), &n)))
		return -1;
	r[0] = t[0] >> 6;
	return 0;
}

/* equals(BERTag) and equals(Object): another tag object of the same bytes */
static int tag_equals(ARGS)
{
	uint8_t *s = tag_state(vm, jc_arg_ref(a, 0)), *o = tag_state(vm, jc_arg_ref(a, 1));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = o && s[0] && s[0] <= TAG_MAX && s[0] == o[0] && !memcmp(s + 1, o + 1, s[0]);
	return 0;
}

/* a new tag object of the bytes at t: its reference, 0 on failure */
static jc_ref tag_new(struct jc_vm *vm, const uint8_t *t, size_t len)
{
	struct jc_class *c = cls(vm, (t[0] & 0x20) ? TLV "ConstructedBERTag" : TLV "PrimitiveBERTag");
	jc_ref p = c ? jc_new_instance(vm, c, vm->ctx) : 0;

	if (p && tag_store(vm, p, t, len) < 0)
		return 0;
	return p;
}

/* the tag at the arguments a[i] (array) and a[i + 1] (offset) */
static int tag_arg(struct jc_vm *vm, const jc_word *a, int i, const uint8_t **t, uint16_t *num)
{
	uint8_t *d;
	uint16_t dl;
	int n;

	if (jc_byte_array(vm, jc_arg_ref(a, i), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[i + 1], 0, dl) < 0)
		return -1;
	n = tag_parse(d + a[i + 1], dl - (size_t)a[i + 1], num);
	if (n < 0)
		return fail(vm, n);
	*t = d + a[i + 1];
	return n;
}

static int tag_s_get_instance(ARGS)
{
	const uint8_t *t = NULL;
	int n = tag_arg(vm, a, 0, &t, NULL);
	jc_ref p;

	if (n < 0)
		return -1;
	p = tag_new(vm, t, (size_t)n);
	if (!p)
		return -1;
	r[0] = (jc_word)p;
	return 0;
}

static int tag_s_to_bytes(ARGS)
{
	uint8_t t[TAG_MAX], *d;
	uint16_t dl;
	struct jc_obj *o;
	int n = tag_encode(a[0], a[1] != 0, a[2], t);

	if (n < 0)
		return fail(vm, n);
	if (jc_byte_array(vm, jc_arg_ref(a, 3), JC_ACC_WRITE, &d, &dl, &o) < 0 || jc_check_range(vm, a[4], n, dl) < 0 ||
	    jc_heap_write(vm, o, d + a[4], t, (size_t)n, true) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int tag_s_size(ARGS)
{
	const uint8_t *t = NULL;
	int n = tag_arg(vm, a, 0, &t, NULL);

	if (n < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int tag_s_number(ARGS)
{
	const uint8_t *t = NULL;
	uint16_t num = 0;

	if (tag_arg(vm, a, 0, &t, &num) < 0)
		return -1;
	r[0] = (jc_word)num;
	return 0;
}

/* isConstructed and tagClass of the first byte */
static int tag_first(struct jc_vm *vm, const jc_word *a, uint8_t *b)
{
	uint8_t *d;
	uint16_t dl;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL) < 0 || jc_check_range(vm, a[1], 1, dl) < 0)
		return -1;
	*b = d[a[1]];
	return 0;
}

static int tag_s_is_constructed(ARGS)
{
	uint8_t b;

	if (tag_first(vm, a, &b) < 0)
		return -1;
	r[0] = (b & 0x20) != 0;
	return 0;
}

static int tag_s_class(ARGS)
{
	uint8_t b;

	if (tag_first(vm, a, &b) < 0)
		return -1;
	r[0] = b >> 6;
	return 0;
}

static int tag_s_verify(ARGS)
{
	uint8_t *d;
	uint16_t dl;
	int n;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL) < 0 || jc_check_range(vm, a[1], 0, dl) < 0)
		return -1;
	n = tag_parse(d + a[1], dl - (size_t)a[1], NULL);
	if (n == E_AIO)
		return fail(vm, n);
	r[0] = n > 0;
	return 0;
}

/* ------------------------------------------------------------------------
 * BERTLV objects: the tag object, the value (a byte array) or the
 * contained TLVs (an array of references), its count of bytes or TLVs
 * ---------------------------------------------------------------------- */

#define TV_TAG 0
#define TV_DATA 1
#define TV_COUNT 2
#define TV_CELLS 3

static uint8_t *tlv_state(struct jc_vm *vm, jc_ref p)
{
	return jc_native_state(vm, p, cls(vm, TLV "BERTLV"));
}

static jc_ref cell_ref(const uint8_t *s, int i)
{
	return (jc_ref)jc_get_short(s + 2 * i);
}

static int cell_put(struct jc_vm *vm, jc_ref p, uint8_t *s, int i, int16_t v)
{
	uint8_t b[2];

	jc_put_short(b, v);
	return jc_heap_write(vm, jc_obj(vm, p), s + 2 * i, b, 2, true);
}

static bool is_constructed_tlv(struct jc_vm *vm, jc_ref p)
{
	return jc_native_state(vm, p, cls(vm, TLV "ConstructedBERTLV")) != NULL;
}

/* the contained TLV i of a constructed TLV object */
static jc_ref child(struct jc_vm *vm, const uint8_t *s, uint16_t i)
{
	struct jc_obj *arr = jc_obj(vm, cell_ref(s, TV_DATA));

	return arr && arr->data && i < arr->len ? (jc_ref)jc_get_short(arr->data + 2 * i) : 0;
}

/* the size of a TLV object in bytes and the length of its value; an error
 * (EMPTY_TLV, TLV_SIZE_GREATER_THAN_32767) */
static int tlv_measure(struct jc_vm *vm, jc_ref p, size_t *size, size_t *vlen, int depth)
{
	uint8_t *s = tlv_state(vm, p), *ts;
	size_t len = 0;

	if (!s)
		return E_TLV(TE_EMPTY_TLV);
	ts = tag_state(vm, cell_ref(s, TV_TAG));
	if (!ts || !ts[0] || ts[0] > TAG_MAX || depth > DEPTH_MAX)
		return E_TLV(TE_EMPTY_TLV);
	if (is_constructed_tlv(vm, p)) {
		for (uint16_t i = 0; i < (uint16_t)jc_get_short(s + 2 * TV_COUNT); i++) {
			size_t cs, cv;
			int rc = tlv_measure(vm, child(vm, s, i), &cs, &cv, depth + 1);

			if (rc < 0)
				return rc;
			len += cs;
		}
	} else {
		len = (uint16_t)jc_get_short(s + 2 * TV_COUNT);
	}
	if (vlen)
		*vlen = len;
	*size = ts[0] + len_size(len) + len;
	if (len > LEN_MAX || *size > LEN_MAX)
		return E_TLV(TE_TLV_SIZE_GREATER);
	return 0;
}

/* write a TLV object (its size known) to out */
static void tlv_write(struct jc_vm *vm, jc_ref p, uint8_t *out, size_t *pos)
{
	uint8_t *s = tlv_state(vm, p), *ts = tag_state(vm, cell_ref(s, TV_TAG));
	size_t size, vlen;

	tlv_measure(vm, p, &size, &vlen, 0);
	memcpy(out + *pos, ts + 1, ts[0]);
	*pos += ts[0];
	*pos += len_encode(vlen, out + *pos);
	if (is_constructed_tlv(vm, p)) {
		for (uint16_t i = 0; i < (uint16_t)jc_get_short(s + 2 * TV_COUNT); i++)
			tlv_write(vm, child(vm, s, i), out, pos);
	} else {
		struct jc_obj *v = jc_obj(vm, cell_ref(s, TV_DATA));

		memcpy(out + *pos, v->data, vlen);
		*pos += vlen;
	}
}

/* a TLV object as bytes in a new buffer of the JCRE (freed by the caller) */
static uint8_t *tlv_bytes(struct jc_vm *vm, jc_ref p, size_t *size)
{
	uint8_t *buf;
	size_t pos = 0;
	int rc = tlv_measure(vm, p, size, NULL, 0);

	if (rc < 0) {
		fail(vm, rc);
		return NULL;
	}
	buf = SS_ALLOC_N(*size);
	if (!buf) {
		jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		return NULL;
	}
	tlv_write(vm, p, buf, &pos);
	return buf;
}

static int tlv_to_bytes(ARGS)
{
	uint8_t *d, *buf;
	uint16_t dl;
	struct jc_obj *o;
	size_t size;
	int rc = -1;

	if (!tlv_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	buf = tlv_bytes(vm, jc_arg_ref(a, 0), &size);
	if (!buf)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &dl, &o) == 0 &&
	    jc_check_range(vm, a[2], (int32_t)size, dl) == 0 && jc_heap_write(vm, o, d + a[2], buf, size, true) == 0) {
		r[0] = (jc_word)size;
		rc = 0;
	}
	SS_FREE(buf);
	return rc;
}

static int tlv_get_tag(ARGS)
{
	uint8_t *s = tlv_state(vm, jc_arg_ref(a, 0));
	size_t size;
	int rc;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	rc = tlv_measure(vm, jc_arg_ref(a, 0), &size, NULL, 0);
	if (rc < 0 && rc != E_TLV(TE_TLV_SIZE_GREATER))
		return fail(vm, rc);
	r[0] = (jc_word)cell_ref(s, TV_TAG);
	return 0;
}

static int tlv_get_length(ARGS)
{
	size_t size, vlen;
	int rc;

	if (!tlv_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	rc = tlv_measure(vm, jc_arg_ref(a, 0), &size, &vlen, 0);
	if (rc < 0)
		return fail(vm, rc);
	r[0] = (jc_word)vlen;
	return 0;
}

static int tlv_size(ARGS)
{
	size_t size;
	int rc;

	if (!tlv_state(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	rc = tlv_measure(vm, jc_arg_ref(a, 0), &size, NULL, 0);
	if (rc < 0)
		return fail(vm, rc);
	r[0] = (jc_word)size;
	return 0;
}

/* the data array of a TLV object with room for n elements (made larger if
 * needed); 0 or an exception */
static int tlv_room(struct jc_vm *vm, jc_ref p, uint8_t *s, size_t n, bool refs)
{
	struct jc_obj *arr = jc_obj(vm, cell_ref(s, TV_DATA)), *o = jc_obj(vm, p);
	uint16_t keep = (uint16_t)jc_get_short(s + 2 * TV_COUNT);
	size_t es = refs ? 2 : 1;
	jc_ref x;

	if (arr && arr->len >= n)
		return 0;
	if (n > LEN_MAX)
		return jc_throw(vm, JC_EXC_TLV, TE_TLV_SIZE_GREATER);
	x = refs ? jc_new_array(vm, JC_T_REFERENCE, (uint16_t)n, 0, o->mem, o->ctx) :
		   jc_new_array(vm, JC_T_BYTE, (uint16_t)n, 0, o->mem, o->ctx);
	if (!x)
		return -1;
	/* jc_new_array may move nothing, but s and arr are read again */
	s = tlv_state(vm, p);
	arr = jc_obj(vm, cell_ref(s, TV_DATA));
	if (arr && keep && keep <= arr->len)
		jc_heap_write(vm, jc_obj(vm, x), jc_obj(vm, x)->data, arr->data, es * keep, true);
	return cell_put(vm, p, s, TV_DATA, (int16_t)x);
}

/* a new TLV object of the bytes d[off] (whole and well formed) */
static jc_ref tlv_new(struct jc_vm *vm, const uint8_t *d, size_t alen, size_t off);

/* fill a TLV object p from the well formed TLV at d[off] */
static int tlv_fill(struct jc_vm *vm, jc_ref p, const uint8_t *d, size_t alen, size_t off, const struct tlv_at *t)
{
	uint8_t *s;
	jc_ref tag = tag_new(vm, d + off, t->tag_len);
	size_t pos;
	uint16_t n = 0;

	if (!tag)
		return -1;
	s = tlv_state(vm, p);
	if (cell_put(vm, p, s, TV_TAG, (int16_t)tag) < 0)
		return -1;
	if (!t->constructed) {
		struct jc_obj *v;

		if (tlv_room(vm, p, s, t->len, false) < 0)
			return -1;
		s = tlv_state(vm, p);
		v = jc_obj(vm, cell_ref(s, TV_DATA));
		if ((t->len && jc_heap_write(vm, v, v->data, d + off + t->hdr, t->len, true) < 0) ||
		    cell_put(vm, p, s, TV_COUNT, (int16_t)t->len) < 0)
			return -1;
		return 0;
	}
	for (pos = off + t->hdr; pos < off + t->size; n++) {
		struct tlv_at c = { 0 };

		tlv_parse(d, alen, pos, off + t->size, false, &c, 0);
		pos += c.size;
	}
	if (cell_put(vm, p, s, TV_COUNT, 0) < 0 || tlv_room(vm, p, s, n, true) < 0)
		return -1;
	n = 0;
	for (pos = off + t->hdr; pos < off + t->size; n++) {
		struct tlv_at c = { 0 };
		jc_ref x;
		uint8_t ref[2];
		struct jc_obj *arr;

		tlv_parse(d, alen, pos, off + t->size, false, &c, 0);
		x = tlv_new(vm, d, alen, pos);
		if (!x)
			return -1;
		s = tlv_state(vm, p);
		arr = jc_obj(vm, cell_ref(s, TV_DATA));
		jc_put_short(ref, (int16_t)x);
		if (jc_heap_write(vm, arr, arr->data + 2 * n, ref, 2, true) < 0 ||
		    cell_put(vm, p, s, TV_COUNT, (int16_t)(n + 1)) < 0)
			return -1;
		pos += c.size;
	}
	return 0;
}

static jc_ref tlv_new(struct jc_vm *vm, const uint8_t *d, size_t alen, size_t off)
{
	struct tlv_at t = { 0 };
	struct jc_class *c;
	jc_ref p;

	tlv_parse(d, alen, off, alen, false, &t, 0);
	c = cls(vm, t.constructed ? TLV "ConstructedBERTLV" : TLV "PrimitiveBERTLV");
	p = c ? jc_new_instance(vm, c, vm->ctx) : 0;
	if (!p || tlv_fill(vm, p, d, alen, off, &t) < 0)
		return 0;
	return p;
}

/* init(byte[], short, short) of a TLV object of one kind */
static int tlv_init_bytes(struct jc_vm *vm, jc_word *a, jc_word *r, bool constructed)
{
	jc_ref p = jc_arg_ref(a, 0);
	struct tlv_at t = { 0 };
	uint8_t *d;
	uint16_t dl;
	size_t size;
	int rc;

	if (!tlv_state(vm, p))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[2], a[3], dl) < 0)
		return -1;
	rc = tlv_exact(d, dl, (size_t)a[2], (size_t)a[3], &t);
	if (rc < 0)
		return fail(vm, rc);
	if (t.constructed != constructed)
		return jc_throw(vm, JC_EXC_TLV, TE_MALFORMED_TLV);
	if (tlv_fill(vm, p, d, dl, (size_t)a[2], &t) < 0)
		return -1;
	tlv_measure(vm, p, &size, NULL, 0);
	r[0] = (jc_word)size;
	return 0;
}

/* the size of a TLV object as the result */
static int tlv_result(struct jc_vm *vm, jc_ref p, jc_word *r)
{
	size_t size;
	int rc = tlv_measure(vm, p, &size, NULL, 0);

	if (rc < 0)
		return fail(vm, rc);
	r[0] = (jc_word)size;
	return 0;
}

static int tlv_s_get_instance(ARGS)
{
	struct tlv_at t = { 0 };
	uint8_t *d;
	uint16_t dl;
	jc_ref p;
	int rc;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[1], a[2], dl) < 0)
		return -1;
	rc = tlv_exact(d, dl, (size_t)a[1], (size_t)a[2], &t);
	if (rc < 0)
		return fail(vm, rc);
	p = tlv_new(vm, d, dl, (size_t)a[1]);
	if (!p)
		return -1;
	r[0] = (jc_word)p;
	return 0;
}

static int tlv_s_verify(ARGS)
{
	struct tlv_at t = { 0 };
	uint8_t *d;
	uint16_t dl;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[1], a[2], dl) < 0)
		return -1;
	r[0] = tlv_exact(d, dl, (size_t)a[1], (size_t)a[2], &t) == 0;
	return 0;
}

/* the header of the TLV at the arguments a[i], a[i + 1] */
static int tlv_head(struct jc_vm *vm, const jc_word *a, int i, uint8_t **d, uint16_t *dl, struct tlv_at *t)
{
	int n;

	if (jc_byte_array(vm, jc_arg_ref(a, i), JC_ACC_READ, d, dl, NULL) < 0 ||
	    jc_check_range(vm, a[i + 1], 0, *dl) < 0)
		return -1;
	n = tag_parse(*d + a[i + 1], *dl - (size_t)a[i + 1], NULL);
	if (n < 0)
		return fail(vm, n == E_AIO ? n : E_TLV(TE_MALFORMED_TLV));
	t->tag_len = (size_t)n;
	t->constructed = ((*d)[a[i + 1]] & 0x20) != 0;
	n = len_parse(*d + a[i + 1] + t->tag_len, *dl - (size_t)a[i + 1] - t->tag_len, &t->len);
	if (n < 0)
		return fail(vm, n);
	t->hdr = t->tag_len + (size_t)n;
	t->size = t->hdr + t->len;
	return 0;
}

static int tlv_s_get_tag(ARGS)
{
	struct tlv_at t = { 0 };
	uint8_t *d, *o;
	uint16_t dl, ol;
	struct jc_obj *oo;
	int n;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL) < 0 || jc_check_range(vm, a[1], 0, dl) < 0)
		return -1;
	n = tag_parse(d + a[1], dl - (size_t)a[1], NULL);
	if (n < 0)
		return fail(vm, n == E_AIO ? n : E_TLV(TE_MALFORMED_TLV));
	t.tag_len = (size_t)n;
	if (jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_WRITE, &o, &ol, &oo) < 0 ||
	    jc_check_range(vm, a[3], n, ol) < 0 || jc_heap_write(vm, oo, o + a[3], d + a[1], t.tag_len, true) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int tlv_s_get_length(ARGS)
{
	struct tlv_at t = { 0 };
	uint8_t *d;
	uint16_t dl;

	if (tlv_head(vm, a, 0, &d, &dl, &t) < 0)
		return -1;
	r[0] = (jc_word)t.len;
	return 0;
}

/* ------------------------------------------------------------------------
 * ConstructedBERTLV
 * ---------------------------------------------------------------------- */

#define TLV_CAPACITY_MAX 1024

static int ct_new(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = tlv_state(vm, p);

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (a[1] < 0 || a[1] > TLV_CAPACITY_MAX)
		return jc_throw(vm, JC_EXC_TLV, TE_INVALID_PARAM);
	return tlv_room(vm, p, s, (size_t)a[1], true);
}

static int ct_init_bytes(ARGS)
{
	return tlv_init_bytes(vm, a, r, true);
}

/* whether TLV object p is x or contains it */
static bool tlv_holds(struct jc_vm *vm, jc_ref p, jc_ref x, int depth)
{
	uint8_t *s;

	if (p == x)
		return true;
	if (depth > DEPTH_MAX || !is_constructed_tlv(vm, p) || !(s = tlv_state(vm, p)))
		return false;
	for (uint16_t i = 0; i < (uint16_t)jc_get_short(s + 2 * TV_COUNT); i++) {
		if (tlv_holds(vm, child(vm, s, i), x, depth + 1))
			return true;
	}
	return false;
}

/* add x at the end of p's TLVs */
static int ct_add(struct jc_vm *vm, jc_ref p, jc_ref x)
{
	uint8_t *s = tlv_state(vm, p), ref[2];
	uint16_t n = (uint16_t)jc_get_short(s + 2 * TV_COUNT);
	struct jc_obj *arr;

	if (tlv_room(vm, p, s, (size_t)n + 1, true) < 0)
		return -1;
	s = tlv_state(vm, p);
	arr = jc_obj(vm, cell_ref(s, TV_DATA));
	jc_put_short(ref, (int16_t)x);
	if (jc_heap_write(vm, arr, arr->data + 2 * n, ref, 2, true) < 0)
		return -1;
	return cell_put(vm, p, s, TV_COUNT, (int16_t)(n + 1));
}

static int ct_init_tlv(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0), tag = jc_arg_ref(a, 1), x = jc_arg_ref(a, 2);
	uint8_t *s = tlv_state(vm, p);

	if (!s || !tag_state(vm, tag) || !tlv_state(vm, x))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (tlv_holds(vm, x, p, 0))
		return jc_throw(vm, JC_EXC_TLV, TE_INVALID_PARAM);
	if (cell_put(vm, p, s, TV_TAG, (int16_t)tag) < 0 || cell_put(vm, p, s, TV_COUNT, 0) < 0 || ct_add(vm, p, x) < 0)
		return -1;
	return tlv_result(vm, p, r);
}

static int ct_init_value(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0), tag = jc_arg_ref(a, 1);
	uint8_t *s = tlv_state(vm, p), *d;
	uint16_t dl;
	size_t pos, end;

	if (!s || !tag_state(vm, tag))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[3], a[4], dl) < 0)
		return -1;
	end = (size_t)a[3] + (size_t)a[4];
	/* the value: TLVs that fill it */
	for (pos = (size_t)a[3]; pos < end;) {
		struct tlv_at t = { 0 };
		int rc = tlv_parse(d, dl, pos, end, true, &t, 0);

		if (rc < 0)
			return jc_throw(vm, JC_EXC_TLV, TE_ILLEGAL_SIZE);
		pos += t.size;
	}
	if (cell_put(vm, p, s, TV_TAG, (int16_t)tag) < 0 || cell_put(vm, p, s, TV_COUNT, 0) < 0)
		return -1;
	for (pos = (size_t)a[3]; pos < end;) {
		struct tlv_at t = { 0 };
		jc_ref x;

		tlv_parse(d, dl, pos, end, false, &t, 0);
		x = tlv_new(vm, d, dl, pos);
		if (!x || ct_add(vm, p, x) < 0)
			return -1;
		pos += t.size;
	}
	return tlv_result(vm, p, r);
}

static int ct_append(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0), x = jc_arg_ref(a, 1);

	if (!tlv_state(vm, p) || !tlv_state(vm, x))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (tlv_holds(vm, x, p, 0))
		return jc_throw(vm, JC_EXC_TLV, TE_INVALID_PARAM);
	if (ct_add(vm, p, x) < 0)
		return -1;
	return tlv_result(vm, p, r);
}

/* the index of occurrence occ (from 1) of x among p's TLVs, -1 if none */
static int ct_index(struct jc_vm *vm, const uint8_t *s, jc_ref x, int16_t occ)
{
	if (occ <= 0)
		return -1;
	for (uint16_t i = 0; i < (uint16_t)jc_get_short(s + 2 * TV_COUNT); i++) {
		if (child(vm, s, i) == x && !--occ)
			return i;
	}
	return -1;
}

static int ct_delete(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0), x = jc_arg_ref(a, 1);
	uint8_t *s = tlv_state(vm, p);
	struct jc_obj *arr;
	uint16_t n;
	int i;

	if (!s || !jc_obj(vm, x))
		return jc_throw(vm, JC_EXC_NULL, 0);
	i = ct_index(vm, s, x, a[2]);
	if (i < 0)
		return jc_throw(vm, JC_EXC_TLV, TE_INVALID_PARAM);
	n = (uint16_t)jc_get_short(s + 2 * TV_COUNT);
	arr = jc_obj(vm, cell_ref(s, TV_DATA));
	if (jc_heap_write(vm, arr, arr->data + 2 * i, arr->data + 2 * (i + 1), 2 * (size_t)(n - 1 - i), true) < 0 ||
	    cell_put(vm, p, s, TV_COUNT, (int16_t)(n - 1)) < 0)
		return -1;
	return tlv_result(vm, p, r);
}

/* the first TLV of tag (any for 0) from index i on, 0 if none */
static jc_ref ct_search(struct jc_vm *vm, const uint8_t *s, jc_ref tag, uint16_t i)
{
	uint8_t *ts = tag ? tag_state(vm, tag) : NULL;

	for (; i < (uint16_t)jc_get_short(s + 2 * TV_COUNT); i++) {
		jc_ref x = child(vm, s, i);
		uint8_t *xs = tlv_state(vm, x), *xt = xs ? tag_state(vm, cell_ref(xs, TV_TAG)) : NULL;

		if (!tag || (ts && xt && ts[0] && ts[0] == xt[0] && !memcmp(ts + 1, xt + 1, ts[0])))
			return x;
	}
	return 0;
}

static int ct_find(ARGS)
{
	uint8_t *s = tlv_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = (jc_word)ct_search(vm, s, jc_arg_ref(a, 1), 0);
	return 0;
}

static int ct_find_next(ARGS)
{
	uint8_t *s = tlv_state(vm, jc_arg_ref(a, 0));
	int i;

	if (!s || !jc_obj(vm, jc_arg_ref(a, 2)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	i = ct_index(vm, s, jc_arg_ref(a, 2), a[3]);
	if (i < 0)
		return jc_throw(vm, JC_EXC_TLV, TE_INVALID_PARAM);
	r[0] = (jc_word)ct_search(vm, s, jc_arg_ref(a, 1), (uint16_t)(i + 1));
	return 0;
}

/* the constructed TLV at a[i], a[i + 1] in an array, well formed */
static int ct_in_bytes(struct jc_vm *vm, const jc_word *a, int i, uint8_t **d, uint16_t *dl, struct tlv_at *t)
{
	int rc;

	if (jc_byte_array(vm, jc_arg_ref(a, i), JC_ACC_READ, d, dl, NULL) < 0 ||
	    jc_check_range(vm, a[i + 1], 0, *dl) < 0)
		return -1;
	rc = tlv_parse(*d, *dl, (size_t)a[i + 1], *dl, true, t, 0);
	if (rc < 0)
		return fail(vm, rc == E_AIO ? rc : E_TLV(TE_MALFORMED_TLV));
	if (!t->constructed)
		return jc_throw(vm, JC_EXC_TLV, TE_MALFORMED_TLV);
	return 0;
}

/* the offset of the first TLV of the tag at a[ti], a[ti + 1] (any with a
 * null array) in the constructed TLV at off, from the TLV at from on */
static int ct_bytes_search(struct jc_vm *vm, const jc_word *a, int ti, const uint8_t *d, uint16_t dl, size_t off,
			   const struct tlv_at *t, size_t from, jc_word *r)
{
	const uint8_t *tag = NULL;
	int tl = 0;

	if (jc_obj(vm, jc_arg_ref(a, ti))) {
		uint8_t *td;
		uint16_t tdl;

		if (jc_byte_array(vm, jc_arg_ref(a, ti), JC_ACC_READ, &td, &tdl, NULL) < 0 ||
		    jc_check_range(vm, a[ti + 1], 0, tdl) < 0)
			return -1;
		tl = tag_parse(td + a[ti + 1], tdl - (size_t)a[ti + 1], NULL);
		if (tl < 0)
			return fail(vm, tl == E_AIO ? tl : E_TLV(TE_MALFORMED_TAG));
		tag = td + a[ti + 1];
	}
	r[0] = -1;
	for (size_t pos = from; pos < off + t->size;) {
		struct tlv_at c = { 0 };

		tlv_parse(d, dl, pos, off + t->size, false, &c, 0);
		if (!tag || (c.tag_len == (size_t)tl && !memcmp(d + pos, tag, (size_t)tl))) {
			r[0] = (jc_word)pos;
			break;
		}
		pos += c.size;
	}
	return 0;
}

static int ct_s_find(ARGS)
{
	struct tlv_at t = { 0 };
	uint8_t *d;
	uint16_t dl;

	if (ct_in_bytes(vm, a, 0, &d, &dl, &t) < 0)
		return -1;
	return ct_bytes_search(vm, a, 2, d, dl, (size_t)a[1], &t, (size_t)a[1] + t.hdr, r);
}

static int ct_s_find_next(ARGS)
{
	struct tlv_at t = { 0 }, c = { 0 };
	uint8_t *d;
	uint16_t dl;
	size_t pos, off = (size_t)a[1];

	if (ct_in_bytes(vm, a, 0, &d, &dl, &t) < 0)
		return -1;
	if (a[2] < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	/* startOffset: a TLV at the top level */
	for (pos = off + t.hdr; pos < off + t.size && pos != (size_t)a[2];) {
		tlv_parse(d, dl, pos, off + t.size, false, &c, 0);
		pos += c.size;
	}
	if (pos != (size_t)a[2] || pos >= off + t.size)
		return jc_throw(vm, JC_EXC_TLV, TE_INVALID_PARAM);
	tlv_parse(d, dl, pos, off + t.size, false, &c, 0);
	return ct_bytes_search(vm, a, 3, d, dl, off, &t, pos + c.size, r);
}

/* write the TLV of tag bytes t (tl) with the value v (vl) and then v2
 * (vl2) at out[off], as the reference implementation does: with a v2 (an
 * append, v the old value in out) the value moved to its place first, then
 * the tag and the length, then v2 */
static int write_tlv(struct jc_vm *vm, struct jc_obj *oo, uint8_t *out, uint16_t ol, size_t off, const uint8_t *t,
		     size_t tl, const uint8_t *v, size_t vl, const uint8_t *v2, size_t vl2, size_t *size)
{
	size_t len = vl + vl2, n, ls;
	uint8_t hdr[TAG_MAX + 3];

	ls = len_size(len);
	n = tl + ls + len;
	if (len > LEN_MAX || n > LEN_MAX)
		return jc_throw(vm, JC_EXC_TLV, TE_TLV_SIZE_GREATER);
	if (jc_check_range(vm, (int32_t)off, (int32_t)n, ol) < 0)
		return -1;
	memcpy(hdr, t, tl);
	len_encode(len, hdr + tl);
	/* a new TLV: the header first, then the value from its array as it
	 * is then (they may overlap) */
	if (!v2 && jc_heap_write(vm, oo, out + off, hdr, tl + ls, true) < 0)
		return -1;
	if ((!vl || jc_heap_write(vm, oo, out + off + tl + ls, v, vl, true) == 0) &&
	    (!v2 || jc_heap_write(vm, oo, out + off, hdr, tl + ls, true) == 0) &&
	    (!vl2 || jc_heap_write(vm, oo, out + off + tl + ls + vl, v2, vl2, true) == 0)) {
		*size = n;
		return 0;
	}
	return -1;
}

static int ct_s_append(ARGS)
{
	struct tlv_at in = { 0 }, out = { 0 };
	uint8_t *d, *o;
	uint16_t dl, ol;
	struct jc_obj *oo;
	size_t size;
	int rc;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL) < 0 || jc_check_range(vm, a[1], 0, dl) < 0)
		return -1;
	rc = tlv_parse(d, dl, (size_t)a[1], dl, true, &in, 0);
	if (rc < 0)
		return fail(vm, rc == E_AIO ? rc : E_TLV(TE_MALFORMED_TLV));
	if (ct_in_bytes(vm, a, 2, &o, &ol, &out) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_WRITE, &o, &ol, &oo) < 0)
		return -1;
	if (write_tlv(vm, oo, o, ol, (size_t)a[3], o + a[3], out.tag_len, o + a[3] + out.hdr, out.len, d + a[1],
		      in.size, &size) < 0)
		return -1;
	r[0] = (jc_word)size;
	return 0;
}

/* ------------------------------------------------------------------------
 * PrimitiveBERTLV
 * ---------------------------------------------------------------------- */

static int pt_new(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = tlv_state(vm, p);

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (a[1] < 0)
		return jc_throw(vm, JC_EXC_TLV, TE_INVALID_PARAM);
	return tlv_room(vm, p, s, (size_t)a[1], false);
}

static int pt_init_bytes(ARGS)
{
	return tlv_init_bytes(vm, a, r, false);
}

/* the value of a primitive TLV object from v (vl bytes) at offset at */
static int pt_put(struct jc_vm *vm, jc_ref p, size_t at, const uint8_t *v, size_t vl)
{
	uint8_t *s = tlv_state(vm, p);
	struct jc_obj *arr;

	if (at + vl > LEN_MAX)
		return jc_throw(vm, JC_EXC_TLV, TE_TLV_SIZE_GREATER);
	if (tlv_room(vm, p, s, at + vl, false) < 0)
		return -1;
	s = tlv_state(vm, p);
	arr = jc_obj(vm, cell_ref(s, TV_DATA));
	if ((vl && jc_heap_write(vm, arr, arr->data + at, v, vl, true) < 0) ||
	    cell_put(vm, p, s, TV_COUNT, (int16_t)(at + vl)) < 0)
		return -1;
	return 0;
}

static int pt_init_value(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0), tag = jc_arg_ref(a, 1);
	uint8_t *s = tlv_state(vm, p), *d;
	uint16_t dl;

	if (!s || !tag_state(vm, tag))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[3], a[4], dl) < 0 || cell_put(vm, p, s, TV_TAG, (int16_t)tag) < 0 ||
	    pt_put(vm, p, 0, d + a[3], (size_t)a[4]) < 0)
		return -1;
	return tlv_result(vm, p, r);
}

/* the value bytes of the arguments a[1], a[2], a[3] for a TLV object that
 * is not empty */
static int pt_value_arg(struct jc_vm *vm, const jc_word *a, uint8_t **d, uint8_t **s)
{
	uint16_t dl;
	size_t size;
	int rc;

	*s = tlv_state(vm, jc_arg_ref(a, 0));
	if (!*s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	rc = tlv_measure(vm, jc_arg_ref(a, 0), &size, NULL, 0);
	if (rc == E_TLV(TE_EMPTY_TLV))
		return fail(vm, rc);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[2], a[3], dl) < 0)
		return -1;
	return 0;
}

static int pt_append_value(ARGS)
{
	uint8_t *d, *s;

	if (pt_value_arg(vm, a, &d, &s) < 0 ||
	    pt_put(vm, jc_arg_ref(a, 0), (uint16_t)jc_get_short(s + 2 * TV_COUNT), d + a[2], (size_t)a[3]) < 0)
		return -1;
	return tlv_result(vm, jc_arg_ref(a, 0), r);
}

static int pt_replace_value(ARGS)
{
	uint8_t *d, *s;

	if (pt_value_arg(vm, a, &d, &s) < 0 || pt_put(vm, jc_arg_ref(a, 0), 0, d + a[2], (size_t)a[3]) < 0)
		return -1;
	return tlv_result(vm, jc_arg_ref(a, 0), r);
}

static int pt_get_value(ARGS)
{
	uint8_t *s = tlv_state(vm, jc_arg_ref(a, 0)), *o;
	uint16_t ol, n;
	struct jc_obj *oo, *arr;
	size_t size;
	int rc;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	rc = tlv_measure(vm, jc_arg_ref(a, 0), &size, NULL, 0);
	if (rc == E_TLV(TE_EMPTY_TLV))
		return fail(vm, rc);
	n = (uint16_t)jc_get_short(s + 2 * TV_COUNT);
	arr = jc_obj(vm, cell_ref(s, TV_DATA));
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &o, &ol, &oo) < 0 ||
	    jc_check_range(vm, a[2], n, ol) < 0 || (n && jc_heap_write(vm, oo, o + a[2], arr->data, n, true) < 0))
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

/* the primitive TLV at a[i], a[i + 1] in an array */
static int pt_in_bytes(struct jc_vm *vm, const jc_word *a, int i, uint8_t **d, uint16_t *dl, struct tlv_at *t)
{
	int rc;

	if (jc_byte_array(vm, jc_arg_ref(a, i), JC_ACC_READ, d, dl, NULL) < 0 ||
	    jc_check_range(vm, a[i + 1], 0, *dl) < 0)
		return -1;
	rc = tlv_parse(*d, *dl, (size_t)a[i + 1], *dl, false, t, 0);
	if (rc < 0)
		return fail(vm, rc == E_AIO ? rc : E_TLV(TE_MALFORMED_TLV));
	if (t->constructed)
		return jc_throw(vm, JC_EXC_TLV, TE_MALFORMED_TLV);
	return 0;
}

static int pt_s_value_offset(ARGS)
{
	struct tlv_at t = { 0 };
	uint8_t *d;
	uint16_t dl;

	if (pt_in_bytes(vm, a, 0, &d, &dl, &t) < 0)
		return -1;
	r[0] = (jc_word)(a[1] + t.hdr);
	return 0;
}

static int pt_s_to_bytes(ARGS)
{
	const uint8_t *t = NULL;
	uint8_t *v, *o;
	uint16_t vl, ol;
	struct jc_obj *oo;
	size_t size;
	int n = tag_arg(vm, a, 0, &t, NULL);

	if (n < 0)
		return -1;
	if (t[0] & 0x20)
		return jc_throw(vm, JC_EXC_TLV, TE_MALFORMED_TAG);
	if (jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_READ, &v, &vl, NULL) < 0 ||
	    jc_check_range(vm, a[3], a[4], vl) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 5), JC_ACC_WRITE, &o, &ol, &oo) < 0 ||
	    write_tlv(vm, oo, o, ol, (size_t)a[6], t, (size_t)n, v + a[3], (size_t)a[4], NULL, 0, &size) < 0)
		return -1;
	r[0] = (jc_word)size;
	return 0;
}

static int pt_s_append_value(ARGS)
{
	struct tlv_at t = { 0 };
	uint8_t *d, *v;
	uint16_t dl, vl;
	struct jc_obj *oo;
	size_t size;

	if (pt_in_bytes(vm, a, 0, &d, &dl, &t) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_READ, &v, &vl, NULL) < 0 ||
	    jc_check_range(vm, a[3], a[4], vl) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &dl, &oo) < 0)
		return -1;
	if (write_tlv(vm, oo, d, dl, (size_t)a[1], d + a[1], t.tag_len, d + a[1] + t.hdr, t.len, v + a[3], (size_t)a[4],
		      &size) < 0)
		return -1;
	r[0] = (jc_word)size;
	return 0;
}

/* ------------------------------------------------------------------------
 * TLVException
 * ---------------------------------------------------------------------- */

static int te_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), cls(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int te_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_TLV, a[0]);
}

#define N(c, s, f)                   \
	{                            \
		TLV c, s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_tlv[] = {
	{ TLV "BERTag", NULL, NULL, TAG_CELLS, 0, 0 },
	N("BERTag", "<init>()V", nop),
	N("BERTag", "size()B", tag_size),
	N("BERTag", "toBytes([BS)S", tag_to_bytes),
	N("BERTag", "tagNumber()S", tag_number),
	N("BERTag", "isConstructed()Z", tag_is_constructed),
	N("BERTag", "tagClass()B", tag_class),
	N("BERTag", "equals(Ljavacardx/framework/tlv/BERTag;)Z", tag_equals),
	N("BERTag", "equals(Ljava/lang/Object;)Z", tag_equals),
	N("BERTag", "getInstance([BS)Ljavacardx/framework/tlv/BERTag;", tag_s_get_instance),
	N("BERTag", "toBytes(SZS[BS)S", tag_s_to_bytes),
	N("BERTag", "size([BS)B", tag_s_size),
	N("BERTag", "tagNumber([BS)S", tag_s_number),
	N("BERTag", "isConstructed([BS)Z", tag_s_is_constructed),
	N("BERTag", "tagClass([BS)B", tag_s_class),
	N("BERTag", "verifyFormat([BS)Z", tag_s_verify),
	N("PrimitiveBERTag", "<init>()V", nop),
	N("PrimitiveBERTag", "init([BS)V", ptag_init_bytes),
	N("PrimitiveBERTag", "init(BS)V", ptag_init_number),
	N("ConstructedBERTag", "<init>()V", nop),
	N("ConstructedBERTag", "init([BS)V", ctag_init_bytes),
	N("ConstructedBERTag", "init(BS)V", ctag_init_number),
	{ TLV "BERTLV", NULL, NULL, TV_CELLS, TV_TAG, 2 },
	N("BERTLV", "<init>()V", nop),
	N("BERTLV", "toBytes([BS)S", tlv_to_bytes),
	N("BERTLV", "getTag()Ljavacardx/framework/tlv/BERTag;", tlv_get_tag),
	N("BERTLV", "getLength()S", tlv_get_length),
	N("BERTLV", "size()S", tlv_size),
	N("BERTLV", "getInstance([BSS)Ljavacardx/framework/tlv/BERTLV;", tlv_s_get_instance),
	N("BERTLV", "verifyFormat([BSS)Z", tlv_s_verify),
	N("BERTLV", "getTag([BS[BS)S", tlv_s_get_tag),
	N("BERTLV", "getLength([BS)S", tlv_s_get_length),
	N("ConstructedBERTLV", "<init>(S)V", ct_new),
	N("ConstructedBERTLV", "init([BSS)S", ct_init_bytes),
	N("ConstructedBERTLV", "init(Ljavacardx/framework/tlv/ConstructedBERTag;Ljavacardx/framework/tlv/BERTLV;)S",
	  ct_init_tlv),
	N("ConstructedBERTLV", "init(Ljavacardx/framework/tlv/ConstructedBERTag;[BSS)S", ct_init_value),
	N("ConstructedBERTLV", "append(Ljavacardx/framework/tlv/BERTLV;)S", ct_append),
	N("ConstructedBERTLV", "delete(Ljavacardx/framework/tlv/BERTLV;S)S", ct_delete),
	N("ConstructedBERTLV", "find(Ljavacardx/framework/tlv/BERTag;)Ljavacardx/framework/tlv/BERTLV;", ct_find),
	N("ConstructedBERTLV",
	  "findNext(Ljavacardx/framework/tlv/BERTag;Ljavacardx/framework/tlv/BERTLV;S)Ljavacardx/framework/tlv/BERTLV;",
	  ct_find_next),
	N("ConstructedBERTLV", "append([BS[BS)S", ct_s_append),
	N("ConstructedBERTLV", "find([BS[BS)S", ct_s_find),
	N("ConstructedBERTLV", "findNext([BSS[BS)S", ct_s_find_next),
	N("PrimitiveBERTLV", "<init>(S)V", pt_new),
	N("PrimitiveBERTLV", "init([BSS)S", pt_init_bytes),
	N("PrimitiveBERTLV", "init(Ljavacardx/framework/tlv/PrimitiveBERTag;[BSS)S", pt_init_value),
	N("PrimitiveBERTLV", "appendValue([BSS)S", pt_append_value),
	N("PrimitiveBERTLV", "replaceValue([BSS)S", pt_replace_value),
	N("PrimitiveBERTLV", "getValue([BS)S", pt_get_value),
	N("PrimitiveBERTLV", "getValueOffset([BS)S", pt_s_value_offset),
	N("PrimitiveBERTLV", "toBytes([BS[BSS[BS)S", pt_s_to_bytes),
	N("PrimitiveBERTLV", "appendValue([BS[BSS)S", pt_s_append_value),
	N("TLVException", "<init>(S)V", te_init),
	N("TLVException", "throwIt(S)V", te_throw),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
