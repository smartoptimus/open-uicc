/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Optional packages of the Java Card platform (Application Programming
 * Interface, Java Card Platform 3.2):
 *
 * - javacardx.framework.util: ArrayLogic (the arrays of bytes, shorts and
 *   ints as their big-endian bytes: a copy repacks them, as memmove), and
 *   UtilException;
 * - javacardx.framework.util.intx: JCint;
 * - javacardx.framework.math: BCDUtil (packed BCD, up to 32 bytes in
 *   hexadecimal), ParityBit, BigNumber (unsigned, up to 32 bytes; the
 *   operands of init, add, subtract, multiply and setMaximum no longer
 *   than the instance's size in the format, as the reference
 *   implementation has it);
 * - javacardx.security.util: MonotonicCounter;
 * - javacardx.framework.time: TimeDuration (a signed count of
 *   microseconds), SysTime (ss_port_uptime_us()), DateTimeException.
 *
 * The values are written as the byte codes write fields and arrays: in a
 * transaction they go back with it.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/utils.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r

#define UTIL "javacardx/framework/util/"
#define MATH "javacardx/framework/math/"
#define TIME "javacardx/framework/time/"

/* the reasons of UtilException and DateTimeException */
#define UE_ILLEGAL_VALUE 1
#define UE_TYPE_MISMATCHED 2
#define DE_INVALID_UNIT 2

/* the clock of SysTime: microseconds since power-up; a port gives it */
__attribute__((weak)) uint64_t ss_port_uptime_us(void)
{
	return 0;
}

static struct jc_class *cls(struct jc_vm *vm, const char *name)
{
	return jc_api_class(vm, name);
}

static int nop(ARGS)
{
	(void)vm;
	(void)a;
	(void)r;
	return 0;
}

/* the reason of a CardRuntimeException subclass at construction */
static int exc_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), cls(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int throw_util(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_UTIL, a[0]);
}

static int throw_datetime(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_DATETIME, a[0]);
}

/* ------------------------------------------------------------------------
 * javacardx.framework.util.ArrayLogic
 * ---------------------------------------------------------------------- */

/* an array of bytes, shorts or ints: its contents and element size;
 * NullPointerException, UtilException.ILLEGAL_VALUE for anything else */
static int prim_array(struct jc_vm *vm, jc_ref ref, int access, uint8_t **d, uint16_t *len, struct jc_obj **o,
		      size_t *es)
{
	struct jc_obj *x = jc_obj(vm, ref);

	if (!x)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (x->type != JC_T_BYTE && x->type != JC_T_SHORT && x->type != JC_T_INT)
		return jc_throw(vm, JC_EXC_UTIL, UE_ILLEGAL_VALUE);
	if (jc_any_array(vm, ref, access, d, len, o) < 0)
		return -1;
	*es = jc_elem_size(x->type);
	return 0;
}

static int repack(struct jc_vm *vm, jc_word *a, jc_word *r, bool atomic)
{
	int16_t soff = a[1], slen = a[2], doff = a[4];
	uint8_t *s, *d;
	uint16_t sl, dl;
	struct jc_obj *dst;
	size_t ses = 1, des = 1, n;

	if (prim_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &s, &sl, NULL, &ses) < 0 ||
	    prim_array(vm, jc_arg_ref(a, 3), JC_ACC_WRITE, &d, &dl, &dst, &des) < 0 ||
	    jc_check_range(vm, soff, slen, sl) < 0)
		return -1;
	n = (size_t)slen * ses;
	if (n % des)
		return jc_throw(vm, JC_EXC_UTIL, UE_ILLEGAL_VALUE);
	if (jc_check_range(vm, doff, (int32_t)(n / des), dl) < 0 ||
	    jc_heap_write(vm, dst, d + (size_t)doff * des, s + (size_t)soff * ses, n, atomic) < 0)
		return -1;
	r[0] = (jc_word)(doff + n / des);
	return 0;
}

static int al_copy(ARGS)
{
	return repack(vm, a, r, true);
}

static int al_copy_nonatomic(ARGS)
{
	return repack(vm, a, r, false);
}

/* the arrays of a fill or a comparison: of one type */
static int two_arrays(struct jc_vm *vm, jc_ref x, jc_ref y, int xacc, uint8_t **xd, uint16_t *xl, struct jc_obj **xo,
		      uint8_t **yd, uint16_t *yl, size_t *es)
{
	size_t yes;

	if (prim_array(vm, x, xacc, xd, xl, xo, es) < 0 || prim_array(vm, y, JC_ACC_READ, yd, yl, NULL, &yes) < 0)
		return -1;
	if (jc_obj(vm, x)->type != jc_obj(vm, y)->type)
		return jc_throw(vm, JC_EXC_UTIL, UE_TYPE_MISMATCHED);
	return 0;
}

static int fill(struct jc_vm *vm, jc_word *a, jc_word *r, bool atomic)
{
	int16_t off = a[1], len = a[2], voff = a[4];
	uint8_t *d, *v;
	uint16_t dl, vl;
	struct jc_obj *dst;
	size_t es = 1;

	if (two_arrays(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 3), JC_ACC_WRITE, &d, &dl, &dst, &v, &vl, &es) < 0 ||
	    jc_check_range(vm, off, len, dl) < 0 || jc_check_range(vm, voff, 1, vl) < 0)
		return -1;
	for (int16_t i = 0; i < len; i++) {
		if (jc_heap_write(vm, dst, d + (size_t)(off + i) * es, v + (size_t)voff * es, es, atomic) < 0)
			return -1;
	}
	r[0] = (jc_word)(off + len);
	return 0;
}

static int al_fill(ARGS)
{
	return fill(vm, a, r, true);
}

static int al_fill_nonatomic(ARGS)
{
	return fill(vm, a, r, false);
}

/* a signed element */
static int32_t elem(const uint8_t *p, size_t es)
{
	if (es == 1)
		return (int8_t)p[0];
	if (es == 2)
		return jc_get_short(p);
	return (int32_t)((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]);
}

static int al_compare(ARGS)
{
	int16_t soff = a[1], doff = a[3], len = a[4];
	uint8_t *s, *d;
	uint16_t sl, dl;
	size_t es = 1;

	if (two_arrays(vm, jc_arg_ref(a, 0), jc_arg_ref(a, 2), JC_ACC_READ, &s, &sl, NULL, &d, &dl, &es) < 0 ||
	    jc_check_range(vm, soff, len, sl) < 0 || jc_check_range(vm, doff, len, dl) < 0)
		return -1;
	r[0] = 0;
	for (int16_t i = 0; i < len; i++) {
		int32_t x = elem(s + (size_t)(soff + i) * es, es), y = elem(d + (size_t)(doff + i) * es, es);

		if (x != y) {
			r[0] = x < y ? -1 : 1;
			break;
		}
	}
	return 0;
}

static int al_find(ARGS)
{
	int16_t off = a[1], voff = a[3];
	uint8_t *d, *v;
	uint16_t dl, vl;
	size_t es = 1;

	if (prim_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL, &es) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_READ, &v, &vl, NULL) < 0 ||
	    jc_check_range(vm, voff, (int32_t)es, vl) < 0 || jc_check_range(vm, off, 0, dl) < 0)
		return -1;
	r[0] = -1;
	for (int16_t i = off; i < (int16_t)dl; i++) {
		if (!memcmp(d + (size_t)i * es, v + voff, es)) {
			r[0] = i;
			break;
		}
	}
	return 0;
}

/* ------------------------------------------------------------------------
 * javacardx.framework.util.intx.JCint
 * ---------------------------------------------------------------------- */

static int ji_make_bytes(ARGS)
{
	(void)vm;
	jc_ret_int(r, (int32_t)((uint32_t)(uint8_t)a[0] << 24 | (uint32_t)(uint8_t)a[1] << 16 |
				(uint32_t)(uint8_t)a[2] << 8 | (uint8_t)a[3]));
	return 0;
}

static int ji_make_shorts(ARGS)
{
	(void)vm;
	jc_ret_int(r, (int32_t)((uint32_t)(uint16_t)a[0] << 16 | (uint16_t)a[1]));
	return 0;
}

static int ji_get(ARGS)
{
	uint8_t *d;
	uint16_t len;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[1], 4, len) < 0)
		return -1;
	jc_ret_int(r, elem(d + a[1], 4));
	return 0;
}

static int ji_set(ARGS)
{
	int32_t v = jc_arg_int(a, 2);
	uint8_t *d, b[4];
	uint16_t len;
	struct jc_obj *o;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &len, &o) < 0 || jc_check_range(vm, a[1], 4, len) < 0)
		return -1;
	b[0] = (uint8_t)((uint32_t)v >> 24);
	b[1] = (uint8_t)((uint32_t)v >> 16);
	b[2] = (uint8_t)((uint32_t)v >> 8);
	b[3] = (uint8_t)v;
	if (jc_heap_write(vm, o, d + a[1], b, 4, true) < 0)
		return -1;
	r[0] = (jc_word)(a[1] + 4);
	return 0;
}

static int ji_transient(ARGS)
{
	return jc_make_transient_array(vm, a, r, JC_T_INT);
}

static int ji_view(ARGS)
{
	return jc_make_array_view(vm, a, r, JC_T_INT);
}

/* ------------------------------------------------------------------------
 * Unsigned numbers of up to 32 bytes (big-endian), BCD
 * ---------------------------------------------------------------------- */

#define NUM 32
#define BCD_MAX 39 /* the BCD bytes of 2^256 - 1 (78 digits) */

/* the bytes a number takes, at least 1 */
static size_t num_len(const uint8_t *x, size_t n)
{
	size_t i = 0;

	while (i + 1 < n && !x[i])
		i++;
	return n - i;
}

/* x (NUM bytes) = y of len bytes; -1 if it does not fit */
static int num_from(uint8_t *x, const uint8_t *y, size_t len)
{
	while (len > NUM && !*y) {
		y++;
		len--;
	}
	if (len > NUM)
		return -1;
	memset(x, 0, NUM);
	memcpy(x + NUM - len, y, len);
	return 0;
}

/* x += y (n bytes); the carry out */
static int num_add(uint8_t *x, const uint8_t *y, size_t n)
{
	unsigned int c = 0;

	for (size_t i = n; i-- > 0;) {
		c += (unsigned int)x[i] + y[i];
		x[i] = (uint8_t)c;
		c >>= 8;
	}
	return (int)c;
}

/* x -= y (n bytes); the borrow out */
static int num_sub(uint8_t *x, const uint8_t *y, size_t n)
{
	int c = 0;

	for (size_t i = n; i-- > 0;) {
		int d = (int)x[i] - y[i] - c;

		c = d < 0;
		x[i] = (uint8_t)d;
	}
	return c;
}

/* out (2 * NUM bytes) = x * y */
static void num_mul(uint8_t *out, const uint8_t *x, const uint8_t *y)
{
	uint32_t acc[2 * NUM];

	memset(acc, 0, sizeof(acc));
	for (size_t i = 0; i < NUM; i++)
		for (size_t j = 0; j < NUM; j++)
			acc[i + j + 1] += (uint32_t)x[i] * y[j];
	for (size_t k = 2 * NUM; k-- > 0;) {
		if (k)
			acc[k - 1] += acc[k] >> 8;
		out[k] = (uint8_t)acc[k];
	}
}

/* x /= 10 (n bytes), the remainder */
static unsigned int num_div10(uint8_t *x, size_t n)
{
	unsigned int rem = 0;

	for (size_t i = 0; i < n; i++) {
		unsigned int v = rem << 8 | x[i];

		x[i] = (uint8_t)(v / 10);
		rem = v % 10;
	}
	return rem;
}

/* x = x * 10 + d (n bytes); the overflow */
static int num_mul10(uint8_t *x, size_t n, unsigned int d)
{
	unsigned int c = d;

	for (size_t i = n; i-- > 0;) {
		c += (unsigned int)x[i] * 10;
		x[i] = (uint8_t)c;
		c >>= 8;
	}
	return c != 0;
}

/* the packed BCD digits of x (NUM bytes), right-justified in out with a
 * leading 0 for an odd count; the bytes written (at least 1) */
static size_t num_to_bcd(const uint8_t *x, uint8_t *out)
{
	uint8_t t[NUM], digits[2 * BCD_MAX];
	size_t n = 0, len;

	memcpy(t, x, NUM);
	do {
		digits[n++] = (uint8_t)num_div10(t, NUM);
	} while (num_len(t, NUM) > 1 || t[NUM - 1]);
	len = (n + 1) / 2;
	memset(out, 0, len);
	for (size_t i = 0; i < n; i++)
		out[len - 1 - i / 2] |= (uint8_t)(digits[i] << (4 * (i & 1)));
	return len;
}

static bool is_bcd(const uint8_t *d, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if ((d[i] >> 4) > 9 || (d[i] & 0x0F) > 9)
			return false;
	}
	return true;
}

/* x (NUM bytes) from packed BCD; -1 not BCD, -2 too big */
static int num_from_bcd(uint8_t *x, const uint8_t *d, size_t len)
{
	if (!is_bcd(d, len))
		return -1;
	memset(x, 0, NUM);
	for (size_t i = 0; i < 2 * len; i++) {
		if (num_mul10(x, NUM, (i & 1) ? (d[i / 2] & 0x0F) : (d[i / 2] >> 4)))
			return -2;
	}
	return 0;
}

/* the BCD bytes of the largest number of n bytes */
static size_t bcd_len_of(size_t n)
{
	uint8_t m[NUM], out[BCD_MAX];

	memset(m, 0, NUM);
	memset(m + NUM - n, 0xFF, n);
	return num_to_bcd(m, out);
}

/* ------------------------------------------------------------------------
 * javacardx.framework.math: BCDUtil, ParityBit
 * ---------------------------------------------------------------------- */

static int bcd_max(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = NUM;
	return 0;
}

/* the two arrays of a conversion: the input range checked */
static int conv_arrays(struct jc_vm *vm, jc_word *a, uint8_t **in, uint8_t **out, uint16_t *ol, struct jc_obj **oo)
{
	uint16_t il;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, in, &il, NULL) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 3), JC_ACC_WRITE, out, ol, oo) < 0 ||
	    jc_check_range(vm, a[1], a[2], il) < 0)
		return -1;
	return 0;
}

static int bcd_to_bcd(ARGS)
{
	uint8_t *in, *out, x[NUM], bcd[BCD_MAX];
	uint16_t ol;
	struct jc_obj *oo;
	size_t n;

	if (conv_arrays(vm, a, &in, &out, &ol, &oo) < 0)
		return -1;
	if (a[2] == 0 || a[2] > NUM)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	num_from(x, in + a[1], (size_t)a[2]);
	n = num_to_bcd(x, bcd);
	if (jc_check_range(vm, a[4], (int32_t)n, ol) < 0 || jc_heap_write(vm, oo, out + a[4], bcd, n, true) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int bcd_to_hex(ARGS)
{
	uint8_t *in, *out, x[NUM];
	uint16_t ol;
	struct jc_obj *oo;
	size_t n;

	if (conv_arrays(vm, a, &in, &out, &ol, &oo) < 0)
		return -1;
	if (a[2] == 0 || num_from_bcd(x, in + a[1], (size_t)a[2]) < 0)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	n = num_len(x, NUM);
	if (jc_check_range(vm, a[4], (int32_t)n, ol) < 0 || jc_heap_write(vm, oo, out + a[4], x + NUM - n, n, true) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int bcd_is(ARGS)
{
	uint8_t *d;
	uint16_t len;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[1], a[2], len) < 0)
		return -1;
	r[0] = is_bcd(d + a[1], (size_t)a[2]);
	return 0;
}

static int parity_set(ARGS)
{
	uint8_t *d;
	uint16_t len;
	struct jc_obj *o;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &len, &o) < 0 ||
	    jc_check_range(vm, a[1], a[2], len) < 0)
		return -1;
	for (int16_t i = 0; i < a[2]; i++) {
		uint8_t v = d[a[1] + i] & 0xFE;
		unsigned int ones = (unsigned int)__builtin_popcount(v);

		/* bit 1 makes the count of ones even (a[3] true) or odd */
		if ((ones & 1) == (a[3] ? 1u : 0u))
			v |= 1;
		if (jc_heap_write(vm, o, d + a[1] + i, &v, 1, true) < 0)
			return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------------
 * javacardx.framework.math.BigNumber: its size (2 bytes), the value and
 * the maximum (NUM bytes each)
 * ---------------------------------------------------------------------- */

#define BN_SIZE 0
#define BN_VALUE 2
#define BN_MAX (2 + NUM)
#define BN_CELLS ((2 + 2 * NUM) / 2)
#define FORMAT_BCD 1
#define FORMAT_HEX 2

static uint8_t *bn_state(struct jc_vm *vm, jc_ref r)
{
	return jc_native_state(vm, r, cls(vm, MATH "BigNumber"));
}

static int bn_put(struct jc_vm *vm, jc_ref p, uint8_t *s, size_t at, const uint8_t *v, size_t len)
{
	return jc_heap_write(vm, jc_obj(vm, p), s + at, v, len, true);
}

static int bn_init(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = bn_state(vm, p), max[NUM], zero[NUM], size[2];

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (a[1] <= 0 || a[1] > NUM)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	memset(zero, 0, NUM);
	memset(max, 0, NUM);
	memset(max + NUM - a[1], 0xFF, (size_t)a[1]);
	jc_put_short(size, a[1]);
	if (bn_put(vm, p, s, BN_SIZE, size, 2) < 0 || bn_put(vm, p, s, BN_VALUE, zero, NUM) < 0 ||
	    bn_put(vm, p, s, BN_MAX, max, NUM) < 0)
		return -1;
	return 0;
}

static int bn_max_supported(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = NUM;
	return 0;
}

/* the operand at a[i] (array, offset, length, format) as a number; limit:
 * no longer than the instance's size in the format (Arithmetic) */
static int bn_operand(struct jc_vm *vm, const jc_word *a, int i, const uint8_t *s, bool limit, uint8_t *x)
{
	int16_t off = a[i + 1], len = a[i + 2];
	uint8_t fmt = (uint8_t)a[i + 3], *d;
	uint16_t dl;
	size_t size = s ? (size_t)jc_get_short(s + BN_SIZE) : NUM;
	int rc;

	if (jc_byte_array(vm, jc_arg_ref(a, i), JC_ACC_READ, &d, &dl, NULL) < 0 || jc_check_range(vm, off, len, dl) < 0)
		return -1;
	if ((fmt != FORMAT_BCD && fmt != FORMAT_HEX) || !len ||
	    (limit && (size_t)len > (fmt == FORMAT_HEX ? size : bcd_len_of(size))))
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	if (fmt == FORMAT_HEX)
		rc = num_from(x, d + off, (size_t)len);
	else
		rc = num_from_bcd(x, d + off, (size_t)len);
	if (rc == -1 && fmt == FORMAT_BCD)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	return rc < 0 ? 1 : 0;
}

/* the value or an error: init, setMaximum, add, subtract, multiply */
enum bn_op { BN_INIT, BN_SETMAX, BN_ADD, BN_SUB, BN_MUL };

static int bn_apply(struct jc_vm *vm, jc_word *a, enum bn_op op)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = bn_state(vm, p), x[NUM], v[NUM], prod[2 * NUM];
	int rc;
	bool bad = false;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	rc = bn_operand(vm, a, 1, s, true, x);
	if (rc < 0)
		return -1;
	memcpy(v, s + BN_VALUE, NUM);
	switch (op) {
	case BN_INIT:
		memcpy(v, x, NUM);
		bad = rc || memcmp(v, s + BN_MAX, NUM) > 0;
		break;
	case BN_SETMAX:
		/* not below the value, not above the size */
		memset(prod, 0, NUM);
		memset(prod + NUM - jc_get_short(s + BN_SIZE), 0xFF, (size_t)jc_get_short(s + BN_SIZE));
		bad = rc || memcmp(x, v, NUM) < 0 || memcmp(x, prod, NUM) > 0;
		break;
	case BN_ADD:
		bad = rc || num_add(v, x, NUM) || memcmp(v, s + BN_MAX, NUM) > 0;
		break;
	case BN_SUB:
		bad = rc || num_sub(v, x, NUM);
		break;
	case BN_MUL:
		num_mul(prod, v, x);
		memcpy(v, prod + NUM, NUM);
		bad = rc || num_len(prod, NUM) > 1 || prod[NUM - 1] || memcmp(v, s + BN_MAX, NUM) > 0;
		break;
	}
	if (bad)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	if (op == BN_SETMAX)
		return bn_put(vm, p, s, BN_MAX, x, NUM);
	return bn_put(vm, p, s, BN_VALUE, v, NUM);
}

static int bn_set_maximum(ARGS)
{
	(void)r;
	return bn_apply(vm, a, BN_SETMAX);
}

static int bn_initialize(ARGS)
{
	(void)r;
	return bn_apply(vm, a, BN_INIT);
}

static int bn_add(ARGS)
{
	(void)r;
	return bn_apply(vm, a, BN_ADD);
}

static int bn_subtract(ARGS)
{
	(void)r;
	return bn_apply(vm, a, BN_SUB);
}

static int bn_multiply(ARGS)
{
	(void)r;
	return bn_apply(vm, a, BN_MUL);
}

static int bn_compare(ARGS)
{
	uint8_t *s = bn_state(vm, jc_arg_ref(a, 0)), *o = bn_state(vm, jc_arg_ref(a, 1));
	int c;

	if (!s || !o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	c = memcmp(s + BN_VALUE, o + BN_VALUE, NUM);
	r[0] = c < 0 ? -1 : c > 0;
	return 0;
}

static int bn_compare_bytes(ARGS)
{
	uint8_t *s = bn_state(vm, jc_arg_ref(a, 0)), x[NUM];
	int rc, c;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	rc = bn_operand(vm, a, 1, s, false, x);
	if (rc < 0)
		return -1;
	/* an operand of more than NUM bytes is the larger */
	c = rc ? -1 : memcmp(s + BN_VALUE, x, NUM);
	r[0] = c < 0 ? -1 : c > 0;
	return 0;
}

/* the bytes of the value in a format, 0 for another format */
static size_t bn_len(const uint8_t *s, uint8_t fmt)
{
	uint8_t bcd[BCD_MAX];

	if (fmt == FORMAT_HEX)
		return num_len(s + BN_VALUE, NUM);
	if (fmt == FORMAT_BCD)
		return num_to_bcd(s + BN_VALUE, bcd);
	return 0;
}

static int bn_to_bytes(ARGS)
{
	uint8_t *s = bn_state(vm, jc_arg_ref(a, 0)), *d, fmt = (uint8_t)a[4], out[BCD_MAX];
	int16_t off = a[2], len = a[3];
	uint16_t dl;
	struct jc_obj *o;
	size_t size, need;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &dl, &o) < 0 || jc_check_range(vm, off, len, dl) < 0)
		return -1;
	need = bn_len(s, fmt);
	size = (size_t)jc_get_short(s + BN_SIZE);
	if (!need || !len || (size_t)len < need || (size_t)len > (fmt == FORMAT_HEX ? size : bcd_len_of(size)))
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	memset(out, 0, sizeof(out));
	if (fmt == FORMAT_HEX)
		memcpy(out + len - need, s + BN_VALUE + NUM - need, need);
	else
		num_to_bcd(s + BN_VALUE, out + len - need);
	return jc_heap_write(vm, o, d + off, out, (size_t)len, true);
}

static int bn_byte_length(ARGS)
{
	uint8_t *s = bn_state(vm, jc_arg_ref(a, 0));
	size_t n;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	n = bn_len(s, (uint8_t)a[1]);
	if (!n)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	r[0] = (jc_word)n;
	return 0;
}

static int bn_reset(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = bn_state(vm, p), zero[NUM];

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	memset(zero, 0, NUM);
	return bn_put(vm, p, s, BN_VALUE, zero, NUM);
}

/* ------------------------------------------------------------------------
 * Objects of the runtime with a value array in a memory type:
 * MonotonicCounter (its size) and TimeDuration (8 bytes)
 * ---------------------------------------------------------------------- */

/* the cells: the size, the memory type, the value array */
#define VO_SIZE 0
#define VO_MEM 1
#define VO_VALUE 2
#define VO_CELLS 3

static int vo_new(struct jc_vm *vm, const char *name, int16_t size, int8_t mem, jc_word *r)
{
	struct jc_class *c = cls(vm, name);
	jc_ref p, v;
	uint8_t *s;

	if (mem != JC_MEM_PERSISTENT && mem != JC_MEM_RESET && mem != JC_MEM_DESELECT)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	/* CLEAR_ON_DESELECT only for the context of the selected applet */
	if (mem == JC_MEM_DESELECT && vm->ctx != JC_CTX_JCRE &&
	    (vm->current_applet < 0 || jc_applet_ctx(vm, vm->current_applet) != vm->ctx) && !vm->install_aid)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_TRANSIENT);
	p = c ? jc_new_instance(vm, c, vm->ctx) : 0;
	if (!p)
		return -1;
	v = jc_new_array(vm, JC_T_BYTE, (uint16_t)size, 0, (uint8_t)mem, vm->ctx);
	if (!v)
		return -1;
	s = jc_native_state(vm, p, c);
	jc_put_short(s + 2 * VO_SIZE, size);
	jc_put_short(s + 2 * VO_MEM, mem);
	jc_put_short(s + 2 * VO_VALUE, (int16_t)v);
	r[0] = (jc_word)p;
	return 0;
}

/* the state and the value array of an instance; NullPointerException */
static uint8_t *vo_state(struct jc_vm *vm, jc_ref p, const char *name, struct jc_obj **val)
{
	uint8_t *s = jc_native_state(vm, p, cls(vm, name));

	*val = s ? jc_obj(vm, (jc_ref)jc_get_short(s + 2 * VO_VALUE)) : NULL;
	if (!s || !*val || !(*val)->data) {
		jc_throw(vm, JC_EXC_NULL, 0);
		return NULL;
	}
	return s;
}

static int vo_write(struct jc_vm *vm, struct jc_obj *val, const uint8_t *v, size_t len)
{
	return jc_heap_write(vm, val, val->data, v, len, true);
}

static int vo_memory_type(struct jc_vm *vm, jc_word *a, jc_word *r, const char *name)
{
	struct jc_obj *val;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), name, &val);

	if (!s)
		return -1;
	r[0] = jc_get_short(s + 2 * VO_MEM);
	return 0;
}

/* ------------------------------------------------------------------------
 * javacardx.security.util.MonotonicCounter
 * ---------------------------------------------------------------------- */

#define MC "javacardx/security/util/MonotonicCounter"
#define MC_SIZE_MAX NUM

static int mc_get_instance(ARGS)
{
	if (a[0] <= 0 || a[0] > MC_SIZE_MAX)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	return vo_new(vm, MC, a[0], (int8_t)a[1], r);
}

static int mc_memory_type(ARGS)
{
	return vo_memory_type(vm, a, r, MC);
}

static int mc_size(ARGS)
{
	struct jc_obj *val;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), MC, &val);

	if (!s)
		return -1;
	r[0] = (jc_word)val->len;
	return 0;
}

/* -1, 0 or 1 for the counter against a big-endian number */
static int mc_cmp(const struct jc_obj *val, const uint8_t *y, size_t len)
{
	uint8_t x[NUM], z[NUM];
	int c;

	num_from(x, val->data, val->len);
	if (num_from(z, y, len) < 0)
		return -1;
	c = memcmp(x, z, NUM);
	return c < 0 ? -1 : c > 0;
}

static int mc_set_value(ARGS)
{
	struct jc_obj *val;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), MC, &val), *d, v[NUM];
	int16_t off = a[2], len = a[3];
	uint16_t dl;

	if (!s || jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, off, len, dl) < 0)
		return -1;
	if (len > (int16_t)val->len)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (!len || mc_cmp(val, d + off, (size_t)len) > 0)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	memset(v, 0, val->len);
	memcpy(v + val->len - len, d + off, (size_t)len);
	if (vo_write(vm, val, v, val->len) < 0)
		return -1;
	r[0] = (jc_word)(off + len);
	return 0;
}

static int mc_get(ARGS)
{
	struct jc_obj *val;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), MC, &val), *d;
	uint16_t dl;
	struct jc_obj *o;

	if (!s || jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &dl, &o) < 0 ||
	    jc_check_range(vm, a[2], val->len, dl) < 0 || jc_heap_write(vm, o, d + a[2], val->data, val->len, true) < 0)
		return -1;
	r[0] = (jc_word)(a[2] + val->len);
	return 0;
}

static int mc_increment(ARGS)
{
	struct jc_obj *val;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), MC, &val), v[NUM + 2], inc[NUM + 2];
	size_t n;

	if (!s)
		return -1;
	if (a[1] <= 0)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	n = val->len;
	memset(v, 0, sizeof(v));
	memset(inc, 0, sizeof(inc));
	memcpy(v + 2, val->data, n);
	jc_put_short(inc + n, a[1]);
	/* beyond the size of the counter */
	if (num_add(v, inc, n + 2) || v[0] || v[1])
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	if (vo_write(vm, val, v + 2, n) < 0)
		return -1;
	r[0] = a[1];
	return 0;
}

static int mc_compare_bytes(ARGS)
{
	struct jc_obj *val;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), MC, &val), *d;
	uint16_t dl;

	if (!s || jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[2], a[3], dl) < 0)
		return -1;
	r[0] = (jc_word)mc_cmp(val, d + a[2], (size_t)a[3]);
	return 0;
}

static int mc_compare(ARGS)
{
	struct jc_obj *val, *oval;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), MC, &val);

	if (!s || !vo_state(vm, jc_arg_ref(a, 1), MC, &oval))
		return -1;
	r[0] = (jc_word)mc_cmp(val, oval->data, oval->len);
	return 0;
}

static int mc_equals_max(ARGS)
{
	struct jc_obj *val;
	uint8_t *s = vo_state(vm, jc_arg_ref(a, 0), MC, &val);

	if (!s)
		return -1;
	r[0] = 1;
	for (uint16_t i = 0; i < val->len; i++) {
		if (val->data[i] != 0xFF)
			r[0] = 0;
	}
	return 0;
}

/* ------------------------------------------------------------------------
 * javacardx.framework.time: TimeDuration (microseconds, signed, 8 bytes)
 * and SysTime
 * ---------------------------------------------------------------------- */

#define TD TIME "TimeDuration"
#define UNIT_MICROS 2
#define UNIT_DAYS 7

static const int64_t unit_us[] = { 1, 1000, 1000000, 60000000LL, 3600000000LL, 86400000000LL };

/* microseconds per unit; DateTimeException.INVALID_UNIT */
static int unit_of(struct jc_vm *vm, int16_t unit, int64_t *us)
{
	if (unit < UNIT_MICROS || unit > UNIT_DAYS)
		return jc_throw(vm, JC_EXC_DATETIME, DE_INVALID_UNIT);
	*us = unit_us[unit - UNIT_MICROS];
	return 0;
}

static int64_t td_get(const struct jc_obj *val)
{
	uint64_t v = 0;

	for (int i = 0; i < 8; i++)
		v = v << 8 | val->data[i];
	return (int64_t)v;
}

static int td_put(struct jc_vm *vm, struct jc_obj *val, int64_t v)
{
	uint8_t b[8];

	for (int i = 7; i >= 0; i--) {
		b[i] = (uint8_t)v;
		v = (int64_t)((uint64_t)v >> 8);
	}
	return vo_write(vm, val, b, 8);
}

static struct jc_obj *td_val(struct jc_vm *vm, jc_ref p)
{
	struct jc_obj *val;

	return vo_state(vm, p, TD, &val) ? val : NULL;
}

/* the instance as the result: this */
static int td_this(struct jc_vm *vm, jc_word *a, jc_word *r, struct jc_obj *val, int64_t v)
{
	if (td_put(vm, val, v) < 0)
		return -1;
	r[0] = a[0];
	return 0;
}

static int td_get_instance(ARGS)
{
	return vo_new(vm, TD, 8, (int8_t)a[0], r);
}

static int td_get_instance_value(ARGS)
{
	int64_t us = 1, v;

	if (unit_of(vm, a[2], &us) < 0 || vo_new(vm, TD, 8, (int8_t)a[0], r) < 0)
		return -1;
	v = (int64_t)a[1] * us;
	return td_put(vm, td_val(vm, (jc_ref)r[0]), v);
}

static int td_memory_type(ARGS)
{
	return vo_memory_type(vm, a, r, TD);
}

static int td_is_negative(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));

	if (!val)
		return -1;
	r[0] = td_get(val) < 0;
	return 0;
}

static int td_abs(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));
	int64_t v;

	if (!val)
		return -1;
	v = td_get(val);
	if (v == INT64_MIN)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	return td_this(vm, a, r, val, v < 0 ? -v : v);
}

static int td_neg(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));
	int64_t v;

	if (!val)
		return -1;
	v = td_get(val);
	if (v == INT64_MIN)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	return td_this(vm, a, r, val, -v);
}

static int td_reset(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));

	if (!val)
		return -1;
	return td_this(vm, a, r, val, 0);
}

static jc_word cmp64(int64_t x, int64_t y)
{
	return x < y ? -1 : x > y;
}

static int td_compare(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0)), *o;

	if (!val || !(o = td_val(vm, jc_arg_ref(a, 1))))
		return -1;
	r[0] = cmp64(td_get(val), td_get(o));
	return 0;
}

/* the value of (short, unit) in microseconds */
static int short_us(struct jc_vm *vm, int16_t v, int16_t unit, int64_t *out)
{
	int64_t us = 1;

	if (unit_of(vm, unit, &us) < 0)
		return -1;
	*out = (int64_t)v * us;
	return 0;
}

static int td_compare_value(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));
	int64_t v;

	if (!val || short_us(vm, a[1], a[2], &v) < 0)
		return -1;
	r[0] = cmp64(td_get(val), v);
	return 0;
}

static int td_sum(struct jc_vm *vm, jc_word *a, jc_word *r, struct jc_obj *val, int64_t y, bool minus)
{
	int64_t v;

	if (minus ? __builtin_sub_overflow(td_get(val), y, &v) : __builtin_add_overflow(td_get(val), y, &v))
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	return td_this(vm, a, r, val, v);
}

static int td_plus_minus(struct jc_vm *vm, jc_word *a, jc_word *r, bool minus)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0)), *o;

	if (!val || !(o = td_val(vm, jc_arg_ref(a, 1))))
		return -1;
	return td_sum(vm, a, r, val, td_get(o), minus);
}

static int td_plus_minus_value(struct jc_vm *vm, jc_word *a, jc_word *r, bool minus)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));
	int64_t y;

	if (!val || short_us(vm, a[1], a[2], &y) < 0)
		return -1;
	return td_sum(vm, a, r, val, y, minus);
}

static int td_minus(ARGS)
{
	return td_plus_minus(vm, a, r, true);
}

static int td_minus_value(ARGS)
{
	return td_plus_minus_value(vm, a, r, true);
}

static int td_plus(ARGS)
{
	return td_plus_minus(vm, a, r, false);
}

static int td_plus_value(ARGS)
{
	return td_plus_minus_value(vm, a, r, false);
}

/* set(bArray, bOff, bLen, unit): a signed big-endian number of 1 to 8
 * bytes in the unit */
static int td_set(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));
	int16_t off = a[2], len = a[3];
	uint8_t *d;
	uint16_t dl;
	int64_t us = 1, v;
	uint64_t x;

	if (!val || jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, off, len, dl) < 0 || unit_of(vm, a[4], &us) < 0)
		return -1;
	if (len > 8)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (!len)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	x = (d[off] & 0x80) ? UINT64_MAX : 0;
	for (int16_t i = 0; i < len; i++)
		x = x << 8 | d[off + i];
	if (__builtin_mul_overflow((int64_t)x, us, &v))
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	return td_this(vm, a, r, val, v);
}

/* the bytes of a signed number, at least 1 */
static size_t signed_len(int64_t v)
{
	size_t n = 1;

	while (n < 8 && (v < -((int64_t)1 << (8 * n - 1)) || v >= ((int64_t)1 << (8 * n - 1))))
		n++;
	return n;
}

static int td_to_bytes(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0)), *o;
	int16_t off = a[2], len = a[3];
	uint8_t *d, b[8];
	uint16_t dl;
	int64_t us = 1, v;

	if (!val || jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &dl, &o) < 0 ||
	    jc_check_range(vm, off, len, dl) < 0 || unit_of(vm, a[4], &us) < 0)
		return -1;
	if (!len)
		return jc_throw(vm, JC_EXC_ARITHMETIC, 0);
	v = td_get(val) / us;
	if (len > 8 || (size_t)len < signed_len(v))
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	for (int i = len - 1; i >= 0; i--) {
		b[i] = (uint8_t)v;
		v >>= 8;
	}
	if (jc_heap_write(vm, o, d + off, b, (size_t)len, true) < 0)
		return -1;
	r[0] = (jc_word)(off + len);
	return 0;
}

static int td_byte_length(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));
	int64_t us = 1;

	if (!val || unit_of(vm, a[1], &us) < 0)
		return -1;
	r[0] = (jc_word)signed_len(td_get(val) / us);
	return 0;
}

static int st_uptime(ARGS)
{
	struct jc_obj *val = td_val(vm, jc_arg_ref(a, 0));
	uint64_t t = ss_port_uptime_us();

	(void)r;
	if (!val)
		return -1;
	return td_put(vm, val, t > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)t);
}

/* ------------------------------------------------------------------------
 * The table
 * ---------------------------------------------------------------------- */

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_x[] = {
	/* javacardx.framework.util */
	{ UTIL "ArrayLogic", NULL, jc_no_new, 0, 0, 0 },
	N(UTIL "ArrayLogic", "arrayCopyRepack(Ljava/lang/Object;SSLjava/lang/Object;S)S", al_copy),
	N(UTIL "ArrayLogic", "arrayCopyRepackNonAtomic(Ljava/lang/Object;SSLjava/lang/Object;S)S", al_copy_nonatomic),
	N(UTIL "ArrayLogic", "arrayFillGeneric(Ljava/lang/Object;SSLjava/lang/Object;S)S", al_fill),
	N(UTIL "ArrayLogic", "arrayFillGenericNonAtomic(Ljava/lang/Object;SSLjava/lang/Object;S)S", al_fill_nonatomic),
	N(UTIL "ArrayLogic", "arrayCompareGeneric(Ljava/lang/Object;SLjava/lang/Object;SS)B", al_compare),
	N(UTIL "ArrayLogic", "arrayFindGeneric(Ljava/lang/Object;S[BS)S", al_find),
	N(UTIL "UtilException", "<init>(S)V", exc_init),
	N(UTIL "UtilException", "throwIt(S)V", throw_util),
	/* javacardx.framework.util.intx */
	{ UTIL "intx/JCint", NULL, jc_no_new, 0, 0, 0 },
	N(UTIL "intx/JCint", "makeInt(BBBB)I", ji_make_bytes),
	N(UTIL "intx/JCint", "makeInt(SS)I", ji_make_shorts),
	N(UTIL "intx/JCint", "getInt([BS)I", ji_get),
	N(UTIL "intx/JCint", "setInt([BSI)S", ji_set),
	N(UTIL "intx/JCint", "makeTransientIntArray(SB)[I", ji_transient),
	N(UTIL "intx/JCint", "makeIntArrayView([ISSSLjavacard/framework/Shareable;)[I", ji_view),
	/* javacardx.framework.math */
	N(MATH "BCDUtil", "<init>()V", nop),
	N(MATH "BCDUtil", "getMaxBytesSupported()S", bcd_max),
	N(MATH "BCDUtil", "convertToHex([BSS[BS)S", bcd_to_hex),
	N(MATH "BCDUtil", "convertToBCD([BSS[BS)S", bcd_to_bcd),
	N(MATH "BCDUtil", "isBCDFormat([BSS)Z", bcd_is),
	N(MATH "ParityBit", "<init>()V", nop),
	N(MATH "ParityBit", "set([BSSZ)V", parity_set),
	{ MATH "BigNumber", NULL, NULL, BN_CELLS, 0, 0 },
	N(MATH "BigNumber", "<init>(S)V", bn_init),
	N(MATH "BigNumber", "getMaxBytesSupported()S", bn_max_supported),
	N(MATH "BigNumber", "setMaximum([BSSB)V", bn_set_maximum),
	N(MATH "BigNumber", "init([BSSB)V", bn_initialize),
	N(MATH "BigNumber", "add([BSSB)V", bn_add),
	N(MATH "BigNumber", "subtract([BSSB)V", bn_subtract),
	N(MATH "BigNumber", "multiply([BSSB)V", bn_multiply),
	N(MATH "BigNumber", "compareTo(Ljavacardx/framework/math/BigNumber;)B", bn_compare),
	N(MATH "BigNumber", "compareTo([BSSB)B", bn_compare_bytes),
	N(MATH "BigNumber", "toBytes([BSSB)V", bn_to_bytes),
	N(MATH "BigNumber", "getByteLength(B)S", bn_byte_length),
	N(MATH "BigNumber", "reset()V", bn_reset),
	/* javacardx.security.util */
	{ MC, NULL, jc_no_new, VO_CELLS, VO_VALUE, 1 },
	N(MC, "getInstance(SB)Ljavacardx/security/util/MonotonicCounter;", mc_get_instance),
	N(MC, "getMemoryType()B", mc_memory_type),
	N(MC, "getSize()S", mc_size),
	N(MC, "setValue([BSS)S", mc_set_value),
	N(MC, "get([BS)S", mc_get),
	N(MC, "incrementBy(S)S", mc_increment),
	N(MC, "compareTo([BSS)S", mc_compare_bytes),
	N(MC, "compareTo(Ljavacardx/security/util/MonotonicCounter;)S", mc_compare),
	N(MC, "equalsMax()Z", mc_equals_max),
	/* javacardx.framework.time */
	N(TIME "DateTimeException", "<init>(S)V", exc_init),
	N(TIME "DateTimeException", "throwIt(S)V", throw_datetime),
	{ TIME "SysTime", NULL, jc_no_new, 0, 0, 0 },
	N(TIME "SysTime", "uptime(Ljavacardx/framework/time/TimeDuration;)V", st_uptime),
	{ TD, NULL, jc_no_new, VO_CELLS, VO_VALUE, 1 },
	N(TD, "getInstance(B)Ljavacardx/framework/time/TimeDuration;", td_get_instance),
	N(TD, "getInstance(BSS)Ljavacardx/framework/time/TimeDuration;", td_get_instance_value),
	N(TD, "getMemoryType()B", td_memory_type),
	N(TD, "isNegative()Z", td_is_negative),
	N(TD, "abs()Ljavacardx/framework/time/TimeDuration;", td_abs),
	N(TD, "neg()Ljavacardx/framework/time/TimeDuration;", td_neg),
	N(TD, "reset()Ljavacardx/framework/time/TimeDuration;", td_reset),
	N(TD, "compareTo(Ljavacardx/framework/time/TimeDuration;)S", td_compare),
	N(TD, "compareTo(SS)S", td_compare_value),
	N(TD, "minus(Ljavacardx/framework/time/TimeDuration;)Ljavacardx/framework/time/TimeDuration;", td_minus),
	N(TD, "minus(SS)Ljavacardx/framework/time/TimeDuration;", td_minus_value),
	N(TD, "plus(Ljavacardx/framework/time/TimeDuration;)Ljavacardx/framework/time/TimeDuration;", td_plus),
	N(TD, "plus(SS)Ljavacardx/framework/time/TimeDuration;", td_plus_value),
	N(TD, "set([BSSS)Ljavacardx/framework/time/TimeDuration;", td_set),
	N(TD, "toBytes([BSSS)S", td_to_bytes),
	N(TD, "getByteLength(S)S", td_byte_length),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
