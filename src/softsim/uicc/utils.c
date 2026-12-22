/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/utils.h>
#include "utils.h"

/* ss_hexdump(): number of buffers used in turn, and size of each (the text of
 * HEXDUMP_MAX_BYTES bytes, "..." and the terminating NUL) */
#define HEXDUMP_BUFFERS 4
#define HEXDUMP_MAX_BYTES 510
#define HEXDUMP_BUF_LEN (2 * HEXDUMP_MAX_BYTES + 3 + 1)

static const char hex_digits[] = "0123456789abcdef";

char *ss_hexdump(const uint8_t *data, size_t len)
{
	static char bufs[HEXDUMP_BUFFERS][HEXDUMP_BUF_LEN];
	static unsigned int turn;
	char *out;
	size_t n, i;

	if (!data)
		return "(null)";

	turn = (turn + 1) % HEXDUMP_BUFFERS;
	out = bufs[turn];

	n = len > HEXDUMP_MAX_BYTES ? HEXDUMP_MAX_BYTES : len;
	for (i = 0; i < n; i++) {
		out[2 * i] = hex_digits[data[i] >> 4];
		out[2 * i + 1] = hex_digits[data[i] & 0x0f];
	}
	out += 2 * n;
	if (n < len) {
		memcpy(out, "...", 3);
		out += 3;
	}
	*out = '\0';
	return bufs[turn];
}

/* Value of a hex digit, or -1 */
static int hex_value(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

size_t ss_binary_from_hexstr(uint8_t *binary, size_t binary_len, const char *hexstr)
{
	size_t written = 0;

	memset(binary, 0, binary_len);
	while (written < binary_len && hexstr[0] != '\0' && hexstr[1] != '\0') {
		int high = hex_value(hexstr[0]);
		int low = hex_value(hexstr[1]);

		binary[written++] = (high < 0 || low < 0) ? 0xff : (uint8_t)(high << 4 | low);
		hexstr += 2;
	}
	return written;
}

struct ss_buf *ss_buf_from_hexstr(const char *hexstr)
{
	struct ss_buf *buf = ss_buf_alloc(strlen(hexstr) / 2);

	ss_binary_from_hexstr(buf->data, buf->len, hexstr);
	return buf;
}

uint64_t ss_uint64_from_array(const uint8_t *array, size_t len)
{
	uint64_t value = 0;
	size_t i;

	if (len > sizeof(value))
		len = sizeof(value);
	for (i = 0; i < len; i++)
		value = value << 8 | array[i];
	return value;
}

uint32_t ss_uint32_from_array(const uint8_t *array, size_t len)
{
	if (len > sizeof(uint32_t))
		len = sizeof(uint32_t);
	return (uint32_t)ss_uint64_from_array(array, len);
}

void ss_array_from_uint64(uint8_t *array, size_t len, uint64_t in)
{
	/* fill from the last (least significant) byte towards the first */
	while (len--) {
		array[len] = (uint8_t)in;
		in >>= 8;
	}
}

void ss_array_from_uint32(uint8_t *array, size_t len, uint32_t in)
{
	ss_array_from_uint64(array, len, in);
}

size_t ss_optimal_len_for_uint32(uint32_t in)
{
	size_t len = 1;

	while (len < sizeof(in) && (in >> (8 * len)) != 0)
		len++;
	return len;
}

uint64_t ss_uint64_load_from_be(const uint8_t *storage)
{
	return ss_uint64_from_array(storage, 8);
}

void ss_uint64_store_to_be(uint8_t *storage, uint64_t number)
{
	ss_array_from_uint64(storage, 8, number);
}

size_t ss_strnlen(const char *s, size_t maxlen)
{
	const char *end = memchr(s, '\0', maxlen);

	return end ? (size_t)(end - s) : 0;
}

void ss_memzero(void *ptr, size_t len)
{
	volatile uint8_t *p = ptr;

	while (len--)
		*p++ = 0;
}
