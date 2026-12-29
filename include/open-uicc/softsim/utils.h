/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Small helpers used across the library: heap buffers, hex strings and
 * big-endian integers.
 */

#pragma once

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "mem.h"

/*! Number of elements of an array (not of a pointer). */
#define SS_ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

/*! A byte buffer on the heap. The header and the data are one allocation:
 *  data points right behind the header, so ss_buf_free() releases both. */
struct ss_buf {
	uint8_t *data;
	size_t len;
};

/*! Allocate a buffer of len bytes (content undefined).
 *  \returns the buffer, NULL when the heap is exhausted. */
static inline struct ss_buf *ss_buf_try_alloc(size_t len)
{
	struct ss_buf *buf;

	if (len > SIZE_MAX - sizeof(*buf))
		return NULL;
	buf = SS_ALLOC_N(sizeof(*buf) + len);
	if (!buf)
		return NULL;
	buf->data = (uint8_t *)(buf + 1);
	buf->len = len;
	return buf;
}

/*! As ss_buf_try_alloc(), but an exhausted heap is a fatal error. */
static inline struct ss_buf *ss_buf_alloc(size_t len)
{
	struct ss_buf *buf = ss_buf_try_alloc(len);

	assert(buf);
	return buf;
}

/*! Allocate a buffer that holds a copy of len bytes at in. */
static inline struct ss_buf *ss_buf_alloc_and_cpy(const uint8_t *in, size_t len)
{
	struct ss_buf *buf = ss_buf_alloc(len);

	if (len)
		memcpy(buf->data, in, len);
	return buf;
}

/*! Allocate a copy of a buffer. */
static inline struct ss_buf *ss_buf_dup(const struct ss_buf *buf)
{
	return ss_buf_alloc_and_cpy(buf->data, buf->len);
}

/*! Free a buffer; NULL is allowed. */
static inline void ss_buf_free(struct ss_buf *buf)
{
	SS_FREE(buf);
}

/*! Lowercase hex text of len bytes, for log messages. The text is in one of
 *  a few static buffers that are reused in turn, so a result stays valid only
 *  for the next few calls; data that does not fit ends with "...". Not
 *  thread safe. NULL data gives "(null)". */
char *ss_hexdump(const uint8_t *data, size_t len);

/*! Parse hex text into binary_len bytes at binary. The whole of binary is
 *  zeroed first. Each pair of characters gives one byte; a pair that is not
 *  two hex digits gives 'FF'; a single character left at the end is ignored.
 *  \returns the number of bytes written. */
size_t ss_binary_from_hexstr(uint8_t *binary, size_t binary_len, const char *hexstr);

/*! A new buffer with the bytes of hex text (see ss_binary_from_hexstr()). */
struct ss_buf *ss_buf_from_hexstr(const char *hexstr);

/*! Big-endian unsigned number of len bytes. Only the first 4 (or 8) bytes are
 *  used when len is larger. */
uint32_t ss_uint32_from_array(const uint8_t *array, size_t len);
uint64_t ss_uint64_from_array(const uint8_t *array, size_t len);

/*! Write in as a big-endian number of len bytes: the high bytes are cut off
 *  when len is too short, bytes beyond the width of in are zero. */
void ss_array_from_uint32(uint8_t *array, size_t len, uint32_t in);
void ss_array_from_uint64(uint8_t *array, size_t len, uint64_t in);

/*! The smallest number of bytes (1 to 4) that holds in. */
size_t ss_optimal_len_for_uint32(uint32_t in);

/*! Read or write an 8-byte big-endian number. */
uint64_t ss_uint64_load_from_be(const uint8_t *storage);
void ss_uint64_store_to_be(uint8_t *storage, uint64_t number);

/*! Length of the string s if it ends within the first maxlen characters,
 *  otherwise 0. */
size_t ss_strnlen(const char *s, size_t maxlen);

/*! Microseconds since power-up, for javacardx.framework.time.SysTime of the
 *  Java Card VM. A port may provide it; the library's default (weak) answers
 *  0, the host build counts from its first call. */
uint64_t ss_port_uptime_us(void);
