/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * javacardx.framework.string (Java Card Platform 3.2 API): StringUtil on
 * UTF-8 byte sequences, as its description and the reference
 * implementation have it: indexes and offsets in bytes unless they count
 * code points; an ill-formed or incomplete sequence is one code point of
 * one byte; case mappings of Basic Latin only, other bytes copied as they
 * are; numbers in decimal or, after "0x", "0X" or "#", in hexadecimal,
 * with an optional '-'; the encodings UTF-8 and UCS-2 (big-endian, no byte
 * order mark), others UNSUPPORTED_ENCODING. Index errors are
 * ArrayIndexOutOfBoundsExceptions.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r

#define STR "javacardx/framework/string/"

/* StringException reasons, the encodings */
#define SE_UNSUPPORTED_ENCODING 1
#define SE_ILLEGAL_NUMBER_FORMAT 2
#define SE_INVALID_BYTE_SEQUENCE 3
#define ENC_UTF_8 1
#define ENC_UCS_2 5

/* a string argument: array a[i], offset a[i + 1], length a[i + 2] */
struct str {
	const uint8_t *d;
	size_t len;
};

static int str_arg(struct jc_vm *vm, const jc_word *a, int i, struct str *s)
{
	uint8_t *d;
	uint16_t dl;

	if (jc_byte_array(vm, jc_arg_ref(a, i), JC_ACC_READ, &d, &dl, NULL) < 0 ||
	    jc_check_range(vm, a[i + 1], a[i + 2], dl) < 0)
		return -1;
	s->d = d + a[i + 1];
	s->len = (size_t)a[i + 2];
	return 0;
}

/* write n bytes of buf to the array a[i] at offset a[i + 1]; the count */
static int out_put(struct jc_vm *vm, const jc_word *a, int i, const uint8_t *buf, size_t n, jc_word *r)
{
	uint8_t *d;
	uint16_t dl;
	struct jc_obj *o;

	if (jc_byte_array(vm, jc_arg_ref(a, i), JC_ACC_WRITE, &d, &dl, &o) < 0 ||
	    jc_check_range(vm, a[i + 1], (int32_t)n, dl) < 0 ||
	    (n && jc_heap_write(vm, o, d + a[i + 1], buf, n, true) < 0))
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

/* a buffer for an output of up to n bytes */
static uint8_t *buf_new(struct jc_vm *vm, size_t n)
{
	uint8_t *b = SS_ALLOC_N(n ? n : 1);

	if (!b)
		jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	return b;
}

/* ------------------------------------------------------------------------
 * UTF-8
 * ---------------------------------------------------------------------- */

/* the sequence at s[i] (n bytes to the end): its length, its code point;
 * 0 if it is ill-formed or incomplete */
static size_t utf8_seq(const uint8_t *s, size_t n, uint32_t *cp)
{
	uint8_t b = s[0];
	size_t len;
	uint32_t v, min;

	if (b < 0x80) {
		*cp = b;
		return 1;
	}
	if ((b & 0xE0) == 0xC0) {
		len = 2;
		v = b & 0x1F;
		min = 0x80;
	} else if ((b & 0xF0) == 0xE0) {
		len = 3;
		v = b & 0x0F;
		min = 0x800;
	} else if ((b & 0xF8) == 0xF0) {
		len = 4;
		v = b & 0x07;
		min = 0x10000;
	} else {
		return 0;
	}
	if (len > n)
		return 0;
	for (size_t i = 1; i < len; i++) {
		if ((s[i] & 0xC0) != 0x80)
			return 0;
		v = v << 6 | (s[i] & 0x3F);
	}
	if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF))
		return 0;
	*cp = v;
	return len;
}

/* the length of a sequence by its first byte, 1 for a byte that is not one */
static size_t lead_len(uint8_t b)
{
	return (b & 0xE0) == 0xC0 ? 2 : (b & 0xF0) == 0xE0 ? 3 : (b & 0xF8) == 0xF0 ? 4 : 1;
}

/* the bytes of the code point at s[i]: a sequence, or one byte */
static size_t cp_len(const uint8_t *s, size_t n)
{
	uint32_t cp;
	size_t len = utf8_seq(s, n, &cp);

	return len ? len : 1;
}

/* the start of the code point that ends at s[i] (i >= 1) */
static size_t cp_before(const uint8_t *s, size_t i)
{
	for (size_t k = 2; k <= 4 && k <= i; k++) {
		uint32_t cp;

		if (utf8_seq(s + i - k, k, &cp) == k)
			return i - k;
	}
	return i - 1;
}

static size_t utf8_put(uint32_t cp, uint8_t *out)
{
	if (cp < 0x80) {
		out[0] = (uint8_t)cp;
		return 1;
	}
	if (cp < 0x800) {
		out[0] = (uint8_t)(0xC0 | cp >> 6);
		out[1] = (uint8_t)(0x80 | (cp & 0x3F));
		return 2;
	}
	out[0] = (uint8_t)(0xE0 | cp >> 12);
	out[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
	out[2] = (uint8_t)(0x80 | (cp & 0x3F));
	return 3;
}

/* the byte offset count code points from index (back for a negative
 * count); -1 if there are not as many */
static int32_t by_code_points(const struct str *s, size_t index, int32_t count)
{
	size_t i = index;

	for (; count > 0; count--) {
		if (i >= s->len)
			return -1;
		i += cp_len(s->d + i, s->len - i);
	}
	for (; count < 0; count++) {
		if (!i)
			return -1;
		i = cp_before(s->d, i);
	}
	return (int32_t)i;
}

static int check(ARGS)
{
	struct str s;
	size_t i = 0;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	r[0] = 1;
	while (i < s.len) {
		uint32_t cp;
		size_t n = utf8_seq(s.d + i, s.len - i, &cp);

		if (!n) {
			r[0] = 0;
			break;
		}
		i += n;
	}
	return 0;
}

static int code_point_count(ARGS)
{
	struct str s;
	jc_word n = 0;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	for (size_t i = 0; i < s.len; n++)
		i += cp_len(s.d + i, s.len - i);
	r[0] = n;
	return 0;
}

static int code_point_at(ARGS)
{
	struct str s;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	if (a[3] < 0 || (size_t)a[3] >= s.len)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	return out_put(vm, a, 4, s.d + a[3], cp_len(s.d + a[3], s.len - (size_t)a[3]), r);
}

static int code_point_before(ARGS)
{
	struct str s;
	size_t start;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	if (a[3] < 1 || (size_t)a[3] > s.len)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	start = cp_before(s.d, (size_t)a[3]);
	return out_put(vm, a, 4, s.d + start, (size_t)a[3] - start, r);
}

static int offset_by_code_points(ARGS)
{
	struct str s;
	int32_t i;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	if (a[3] < 0 || (size_t)a[3] > s.len || (i = by_code_points(&s, (size_t)a[3], a[4])) < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	r[0] = (jc_word)i;
	return 0;
}

static uint8_t lower(uint8_t c)
{
	return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c;
}

static uint8_t upper(uint8_t c)
{
	return c >= 'a' && c <= 'z' ? (uint8_t)(c - 32) : c;
}

static int compare(ARGS)
{
	struct str s, t;

	if (str_arg(vm, a, 1, &s) < 0 || str_arg(vm, a, 4, &t) < 0)
		return -1;
	for (size_t i = 0; i < s.len && i < t.len; i++) {
		uint8_t x = s.d[i], y = t.d[i];

		if (a[0]) {
			x = lower(upper(x));
			y = lower(upper(y));
		}
		if (x != y) {
			r[0] = (jc_word)(x - y);
			return 0;
		}
	}
	r[0] = (jc_word)((int32_t)s.len - (int32_t)t.len);
	return 0;
}

/* the first occurrence of t in s from 0, -1 if none */
static int32_t find(const struct str *s, const struct str *t, size_t from)
{
	for (size_t i = from; i + t->len <= s->len; i++) {
		if (!memcmp(s->d + i, t->d, t->len))
			return (int32_t)i;
	}
	return -1;
}

static int index_of(ARGS)
{
	struct str s, t;

	if (str_arg(vm, a, 0, &s) < 0 || str_arg(vm, a, 3, &t) < 0)
		return -1;
	r[0] = (jc_word)find(&s, &t, 0);
	return 0;
}

/* the bytes of the first count code points of p (all of it for a
 * negative count); -1 with an exception */
static int32_t prefix_len(struct jc_vm *vm, const struct str *p, int16_t count)
{
	int32_t n;

	if (count < 0)
		return (int32_t)p->len;
	n = by_code_points(p, 0, count);
	if (n < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	return n;
}

static int starts_ends(struct jc_vm *vm, jc_word *a, jc_word *r, bool end)
{
	struct str s, p;
	int32_t n;

	if (str_arg(vm, a, 0, &s) < 0 || str_arg(vm, a, 3, &p) < 0 || (n = prefix_len(vm, &p, a[6])) < 0)
		return -1;
	r[0] = (int32_t)s.len >= n && !memcmp(end ? s.d + s.len - (size_t)n : s.d, p.d, (size_t)n);
	return 0;
}

static int starts_with(ARGS)
{
	return starts_ends(vm, a, r, false);
}

static int ends_with(ARGS)
{
	return starts_ends(vm, a, r, true);
}

static int substring(ARGS)
{
	struct str s;
	int32_t b, e;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	b = a[3] < 0 ? -1 : by_code_points(&s, 0, a[3]);
	e = a[4] < 0 ? (int32_t)s.len : by_code_points(&s, 0, a[4]);
	if (b < 0 || e < 0 || e < b)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	return out_put(vm, a, 5, s.d + b, (size_t)(e - b), r);
}

static int change_case(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t (*f)(uint8_t))
{
	struct str s;
	uint8_t *b;
	int rc;

	if (str_arg(vm, a, 0, &s) < 0 || !(b = buf_new(vm, s.len)))
		return -1;
	for (size_t i = 0; i < s.len; i++)
		b[i] = f(s.d[i]);
	rc = out_put(vm, a, 3, b, s.len, r);
	SS_FREE(b);
	return rc;
}

static int to_lower(ARGS)
{
	return change_case(vm, a, r, lower);
}

static int to_upper(ARGS)
{
	return change_case(vm, a, r, upper);
}

static int trim(ARGS)
{
	struct str s;
	size_t b = 0, e;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	e = s.len;
	while (b < e && s.d[b] <= 0x20)
		b++;
	while (e > b && s.d[e - 1] <= 0x20)
		e--;
	return out_put(vm, a, 3, s.d + b, e - b, r);
}

static int replace(ARGS)
{
	struct str s, o, n;
	uint8_t *b;
	size_t len = 0, i = 0, max;
	int rc;

	if (str_arg(vm, a, 0, &s) < 0 || str_arg(vm, a, 3, &o) < 0 || str_arg(vm, a, 6, &n) < 0)
		return -1;
	max = o.len ? s.len / o.len * (n.len > o.len ? n.len : o.len) + s.len : s.len;
	if (!(b = buf_new(vm, max)))
		return -1;
	while (i < s.len) {
		int32_t at = o.len ? find(&s, &o, i) : -1;

		if (at < 0) {
			memcpy(b + len, s.d + i, s.len - i);
			len += s.len - i;
			break;
		}
		memcpy(b + len, s.d + i, (size_t)at - i);
		len += (size_t)at - i;
		memcpy(b + len, n.d, n.len);
		len += n.len;
		i = (size_t)at + o.len;
	}
	rc = out_put(vm, a, 9, b, len, r);
	SS_FREE(b);
	return rc;
}

static int value_of_boolean(ARGS)
{
	return a[0] ? out_put(vm, a, 1, (const uint8_t *)"true", 4, r) :
		      out_put(vm, a, 1, (const uint8_t *)"false", 5, r);
}

/* the decimal digits of v */
static size_t decimal(int64_t v, uint8_t *out)
{
	uint8_t d[20];
	uint64_t u = v < 0 ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
	size_t n = 0, len = 0;

	do {
		d[n++] = (uint8_t)('0' + u % 10);
		u /= 10;
	} while (u);
	if (v < 0)
		out[len++] = '-';
	while (n)
		out[len++] = d[--n];
	return len;
}

static int value_of_short(ARGS)
{
	uint8_t b[8];

	return out_put(vm, a, 1, b, decimal(a[0], b), r);
}

static int value_of_long(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));
	uint8_t *d, b[24];
	uint16_t dl;
	uint64_t v = 0;

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type != JC_T_SHORT || jc_any_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &dl, NULL) < 0)
		return o->type != JC_T_SHORT ? jc_throw(vm, JC_EXC_SECURITY, 0) : -1;
	if (dl > 4)
		return jc_throw(vm, JC_EXC_STRING, SE_ILLEGAL_NUMBER_FORMAT);
	for (uint16_t i = 0; i < dl; i++)
		v = v << 16 | (uint16_t)jc_get_short(d + 2 * i);
	/* sign-extended from its shorts */
	if (dl && dl < 4 && (d[0] & 0x80))
		v |= ~(uint64_t)0 << (16 * dl);
	return out_put(vm, a, 1, b, decimal((int64_t)v, b), r);
}

static int parse_boolean(ARGS)
{
	struct str s;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	r[0] = s.len == 4 && lower(s.d[0]) == 't' && lower(s.d[1]) == 'r' && lower(s.d[2]) == 'u' &&
	       lower(s.d[3]) == 'e';
	return 0;
}

/* a number of the grammar of parseShortInteger: its magnitude up to max
 * (more for a '-'), its sign; -1 if it is not one */
static int parse_number(const struct str *s, uint64_t max, uint64_t *mag, bool *neg)
{
	size_t i = 0;
	unsigned int base = 10;
	uint64_t v = 0, limit;

	*neg = false;
	if (i < s->len && s->d[i] == '-') {
		*neg = true;
		i++;
	}
	limit = max + (*neg ? 1 : 0);
	if (i + 1 < s->len && s->d[i] == '0' && (s->d[i + 1] == 'x' || s->d[i + 1] == 'X')) {
		base = 16;
		i += 2;
	} else if (i < s->len && s->d[i] == '#') {
		base = 16;
		i++;
	} else if (i + 1 < s->len && s->d[i] == '0') {
		/* no leading zero before other digits */
		return -1;
	}
	if (i >= s->len)
		return -1;
	for (; i < s->len; i++) {
		uint8_t c = s->d[i];
		unsigned int dv;

		if (c >= '0' && c <= '9')
			dv = c - '0';
		else if (base == 16 && lower(c) >= 'a' && lower(c) <= 'f')
			dv = lower(c) - 'a' + 10;
		else
			return -1;
		if (v > (limit - dv) / base)
			return -1;
		v = v * base + dv;
	}
	*mag = v;
	return 0;
}

static int parse_short(ARGS)
{
	struct str s;
	uint64_t v;
	bool neg;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	if (parse_number(&s, 0x7FFF, &v, &neg) < 0)
		return jc_throw(vm, JC_EXC_STRING, SE_ILLEGAL_NUMBER_FORMAT);
	r[0] = (jc_word)(neg ? -(int32_t)v : (int32_t)v);
	return 0;
}

static int parse_long(ARGS)
{
	struct str s;
	uint64_t v;
	bool neg;
	struct jc_obj *o;
	uint8_t *d, b[8];
	uint16_t dl;
	size_t n;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	o = jc_obj(vm, jc_arg_ref(a, 3));
	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type != JC_T_SHORT)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (jc_any_array(vm, jc_arg_ref(a, 3), JC_ACC_WRITE, &d, &dl, &o) < 0 || jc_check_range(vm, a[4], 0, dl) < 0)
		return -1;
	if (parse_number(&s, INT64_MAX, &v, &neg) < 0)
		return jc_throw(vm, JC_EXC_STRING, SE_ILLEGAL_NUMBER_FORMAT);
	if (neg)
		v = (uint64_t)0 - v;
	/* the shorts of the value, most significant first: all four for a
	 * negative one, else without the leading zero shorts */
	n = 4;
	while (!neg && n > 1 && !(v >> (16 * (n - 1))))
		n--;
	if ((size_t)a[4] + n > dl)
		return jc_throw(vm, JC_EXC_STRING, SE_ILLEGAL_NUMBER_FORMAT);
	for (size_t i = 0; i < n; i++)
		jc_put_short(b + 2 * i, (int16_t)(v >> (16 * (n - 1 - i))));
	if (jc_heap_write(vm, o, d + 2 * a[4], b, 2 * n, true) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int convert_to(ARGS)
{
	struct str s;
	uint8_t *b;
	size_t len = 0;
	int rc;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	if ((int8_t)a[5] != ENC_UTF_8 && (int8_t)a[5] != ENC_UCS_2)
		return jc_throw(vm, JC_EXC_STRING, SE_UNSUPPORTED_ENCODING);
	if (!(b = buf_new(vm, 2 * s.len)))
		return -1;
	for (size_t i = 0; i < s.len;) {
		uint32_t cp;
		size_t n = utf8_seq(s.d + i, s.len - i, &cp);

		if (!n && (int8_t)a[5] == ENC_UCS_2 && lead_len(s.d[i]) > s.len - i) {
			/* a sequence past the string */
			SS_FREE(b);
			return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
		}
		if (!n || ((int8_t)a[5] == ENC_UCS_2 && cp > 0xFFFF)) {
			SS_FREE(b);
			return jc_throw(vm, JC_EXC_STRING, SE_INVALID_BYTE_SEQUENCE);
		}
		if ((int8_t)a[5] == ENC_UCS_2) {
			b[len++] = (uint8_t)(cp >> 8);
			b[len++] = (uint8_t)cp;
		} else {
			memcpy(b + len, s.d + i, n);
			len += n;
		}
		i += n;
	}
	rc = out_put(vm, a, 3, b, len, r);
	SS_FREE(b);
	return rc;
}

static int convert_from(ARGS)
{
	struct str s;
	uint8_t *b;
	size_t len = 0;
	int rc;

	if (str_arg(vm, a, 0, &s) < 0)
		return -1;
	if ((int8_t)a[5] == ENC_UTF_8) {
		for (size_t i = 0; i < s.len;) {
			uint32_t cp;
			size_t n = utf8_seq(s.d + i, s.len - i, &cp);

			if (!n)
				return jc_throw(vm, JC_EXC_STRING, SE_INVALID_BYTE_SEQUENCE);
			i += n;
		}
		return out_put(vm, a, 3, s.d, s.len, r);
	}
	if ((int8_t)a[5] != ENC_UCS_2)
		return jc_throw(vm, JC_EXC_STRING, SE_UNSUPPORTED_ENCODING);
	if (s.len & 1)
		return jc_throw(vm, JC_EXC_STRING, SE_INVALID_BYTE_SEQUENCE);
	if (!(b = buf_new(vm, s.len / 2 * 3)))
		return -1;
	for (size_t i = 0; i < s.len; i += 2)
		len += utf8_put((uint32_t)s.d[i] << 8 | s.d[i + 1], b + len);
	rc = out_put(vm, a, 3, b, len, r);
	SS_FREE(b);
	return rc;
}

static int se_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), jc_api_class(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int se_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_STRING, a[0]);
}

#define N(c, s, f)                   \
	{                            \
		STR c, s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_string[] = {
	{ STR "StringUtil", NULL, jc_no_new, 0, 0, 0 },
	N("StringUtil", "codePointCount([BSS)S", code_point_count),
	N("StringUtil", "codePointAt([BSSS[BS)S", code_point_at),
	N("StringUtil", "codePointBefore([BSSS[BS)S", code_point_before),
	N("StringUtil", "offsetByCodePoints([BSSSS)S", offset_by_code_points),
	N("StringUtil", "compare(Z[BSS[BSS)S", compare),
	N("StringUtil", "indexOf([BSS[BSS)S", index_of),
	N("StringUtil", "replace([BSS[BSS[BSS[BS)S", replace),
	N("StringUtil", "toLowerCase([BSS[BS)S", to_lower),
	N("StringUtil", "toUpperCase([BSS[BS)S", to_upper),
	N("StringUtil", "trim([BSS[BS)S", trim),
	N("StringUtil", "valueOf(Z[BS)S", value_of_boolean),
	N("StringUtil", "parseBoolean([BSS)Z", parse_boolean),
	N("StringUtil", "valueOf(S[BS)S", value_of_short),
	N("StringUtil", "parseShortInteger([BSS)S", parse_short),
	N("StringUtil", "valueOf([S[BS)S", value_of_long),
	N("StringUtil", "parseLongInteger([BSS[SS)S", parse_long),
	N("StringUtil", "convertTo([BSS[BSB)S", convert_to),
	N("StringUtil", "convertFrom([BSS[BSB)S", convert_from),
	N("StringUtil", "check([BSS)Z", check),
	N("StringUtil", "startsWith([BSS[BSSS)Z", starts_with),
	N("StringUtil", "endsWith([BSS[BSSS)Z", ends_with),
	N("StringUtil", "substring([BSSSS[BS)S", substring),
	N("StringException", "<init>(S)V", se_init),
	N("StringException", "throwIt(S)V", se_throw),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
