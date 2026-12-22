/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Storage of the card's file system on the host (or target) file system,
 * through the port functions of include/open-uicc/softsim/fs.h.
 *
 * Every card file is stored as two host files below the storage path:
 *
 *   <storage>/<fid>/<fid>/.../<fid>       content (a DF: a directory)
 *   <storage>/<fid>/<fid>/.../<fid>.def   FCP of the file
 *
 * <fid> is %04x, or %08x for the 32-bit internal FIDs. With
 * CONFIG_ALT_FILE_SEPARATOR the hops are joined with '_' (no directories).
 * All files with a FID of the form a1xx share one FCP, a100.def (the SQN
 * files of uicc_auth.c).
 *
 * Encoding: hex text by default (two characters per byte, readable and
 * editable), raw bytes with CONFIG_COMPACT_STORAGE.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef IS_WINDOWS
#include <unistd.h>
#else
/* <unistd.h> is missing in some embedded toolchains (ARM DS-5 on Windows) */
#define W_OK 2
#endif
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/fs.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>

#ifdef CONFIG_COMPACT_STORAGE
#define STORED_PER_BYTE 1
#else
#define STORED_PER_BYTE 2
#endif

#ifdef SS_DEFAULT_FILE_PORT
/* pulls the default port (fs.c) out of the storage library */
extern const char ss_default_file_port[];
const char *const ss_storage_file_port = ss_default_file_port;
#endif

/* FIDs a100..a1ff share the FCP a100.def */
#define SHARED_DEF_MASK 0xff00
#define SHARED_DEF_FID 0xa100

/* bytes converted per port call when encoding or decoding hex */
#define CHUNK 32

/* Clear memory that held file content, in a way the compiler keeps (the
 * storage library does not depend on the uicc library) */
static void wipe(void *p, size_t len)
{
	volatile uint8_t *v = p;

	while (len--)
		*v++ = 0;
}

/* The file at the tip of a path (the storage library does not depend on the
 * uicc library) */
static struct ss_file *tip(const struct ss_list *path)
{
	if (!path || ss_list_empty(path))
		return NULL;
	return SS_LIST_GET(path->previous, struct ss_file, list);
}

/* A file whose FCP is the shared a100.def but is not a100 itself: it exists
 * only with its content; creating or deleting it leaves the shared FCP
 * alone */
static bool borrows_def(const struct ss_list *path)
{
	const struct ss_file *file = tip(path);

	return file && file->fid <= 0xffff && (file->fid & SHARED_DEF_MASK) == SHARED_DEF_FID &&
	       file->fid != SHARED_DEF_FID;
}

/* The storage path and its accessors are weak: an integrator that defined
 * them for an earlier version of this library keeps its own. */
__attribute__((weak)) char storage_path[SS_STORAGE_PATH_MAX] = SS_STORAGE_PATH_DEFAULT;

__attribute__((weak)) int ss_storage_set_path(const char *path)
{
	size_t len;

	if (!path)
		return -1;
	len = strlen(path);
	if (len == 0 || len >= SS_STORAGE_PATH_MAX)
		return -1;
	memcpy(storage_path, path, len + 1);
	return 0;
}

__attribute__((weak)) const char *ss_storage_get_path(void)
{
	return storage_path;
}

/* Host path of the content (def false) or the FCP (def true) of the file at
 * the tip of path. Host paths are shorter than SS_STORAGE_PATH_MAX, the size
 * of the buffers of the callers and of the ports. */
static int host_path(char *out, size_t out_len, const struct ss_list *path, bool def)
{
	const struct ss_file *hop;
	size_t used;
	int n;

	if (!path || ss_list_empty(path)) {
		SS_LOGP(SSTORAGE, LERROR, "no file to build a host path for\n");
		return -EINVAL;
	}

	n = snprintf(out, out_len, "%s", storage_path);
	if (n < 0 || (size_t)n >= out_len)
		goto too_long;
	used = (size_t)n;

	SS_LIST_FOR_EACH(path, hop, const struct ss_file, list) {
		uint32_t fid = hop->fid;
		bool last = hop->list.next == path;

		if (def && last && (fid & SHARED_DEF_MASK) == SHARED_DEF_FID)
			fid = SHARED_DEF_FID;
		n = snprintf(out + used, out_len - used, fid > 0xffff ? "%s%08x" : "%s%04x", PATH_SEPARATOR,
			     (unsigned int)fid);
		if (n < 0 || (size_t)n >= out_len - used)
			goto too_long;
		used += (size_t)n;
	}

	if (def) {
		n = snprintf(out + used, out_len - used, ".def");
		if (n < 0 || (size_t)n >= out_len - used)
			goto too_long;
	}
	SS_LOGP(SSTORAGE, LDEBUG, "host path: %s\n", out);
	return 0;

too_long:
	SS_LOGP(SSTORAGE, LERROR, "host path longer than %u characters\n", (unsigned int)out_len - 1);
	return -EINVAL;
}

#ifdef CONFIG_COMPACT_STORAGE

static int write_bytes(ss_FILE f, const uint8_t *data, size_t len)
{
	if (len == 0)
		return 0;
	return ss_fwrite(data, 1, len, f) == len ? 0 : -EIO;
}

static int read_bytes(ss_FILE f, uint8_t *out, size_t len)
{
	if (len == 0)
		return 0;
	return ss_fread(out, 1, len, f) == len ? 0 : -EIO;
}

/* Decode a stored FCP of stored_len bytes in place; returns the byte count */
static size_t decode_fcp(uint8_t *buf, size_t stored_len)
{
	(void)buf;
	return stored_len;
}

#else /* hex text */

static const char hex_chars[] = "0123456789abcdef";

static int hex_nibble(uint8_t c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int write_bytes(ss_FILE f, const uint8_t *data, size_t len)
{
	char text[2 * CHUNK];

	while (len > 0) {
		size_t n = len < CHUNK ? len : CHUNK;
		size_t i;

		for (i = 0; i < n; i++) {
			text[2 * i] = hex_chars[data[i] >> 4];
			text[2 * i + 1] = hex_chars[data[i] & 0x0f];
		}
		if (ss_fwrite(text, 1, 2 * n, f) != 2 * n)
			return -EIO;
		data += n;
		len -= n;
	}
	return 0;
}

static int read_bytes(ss_FILE f, uint8_t *out, size_t len)
{
	uint8_t text[2 * CHUNK];
	int rc = 0;

	while (len > 0) {
		size_t n = len < CHUNK ? len : CHUNK;
		size_t i;

		if (ss_fread(text, 1, 2 * n, f) != 2 * n) {
			rc = -EIO;
			break;
		}
		for (i = 0; i < n; i++) {
			int hi = hex_nibble(text[2 * i]);
			int lo = hex_nibble(text[2 * i + 1]);

			if (hi < 0 || lo < 0) {
				rc = -EINVAL;
				break;
			}
			out[i] = (uint8_t)(hi << 4 | lo);
		}
		if (rc)
			break;
		out += n;
		len -= n;
	}
	/* the text may hold key material */
	wipe(text, sizeof(text));
	return rc;
}

/* Decode stored FCP text in place, ignoring white space; returns the byte
 * count, 0 if the text is not hex */
static size_t decode_fcp(uint8_t *buf, size_t stored_len)
{
	size_t in, out = 0;
	int hi = -1;

	for (in = 0; in < stored_len; in++) {
		int v;

		if (buf[in] == ' ' || buf[in] == '\t' || buf[in] == '\r' || buf[in] == '\n')
			continue;
		v = hex_nibble(buf[in]);
		if (v < 0)
			return 0;
		if (hi < 0) {
			hi = v;
		} else {
			buf[out++] = (uint8_t)(hi << 4 | v);
			hi = -1;
		}
	}
	return hi < 0 ? out : 0;
}

#endif

/* Read and decode the FCP file at hpath into a new buffer. A stored FCP must
 * be shorter than FCP_MAX_LEN bytes. */
static int read_fcp(const char *hpath, struct ss_buf **fci)
{
	uint8_t stored[FCP_MAX_LEN];
	ss_FILE f;
	size_t n, len;

	f = ss_fopen((char *)hpath, "r");
	if (!f) {
		SS_LOGP(SSTORAGE, LDEBUG, "cannot open FCP file %s\n", hpath);
		return -EINVAL;
	}
	n = ss_fread(stored, 1, sizeof(stored), f);
	ss_fclose(f);
	if (n == 0 || n >= sizeof(stored)) {
		SS_LOGP(SSTORAGE, LERROR, "FCP file %s is empty or too large\n", hpath);
		return -EINVAL;
	}
	len = decode_fcp(stored, n);
	if (len == 0) {
		SS_LOGP(SSTORAGE, LERROR, "FCP file %s is malformed\n", hpath);
		return -EINVAL;
	}
	*fci = ss_buf_alloc_and_cpy(stored, len);
	return 0;
}

int ss_storage_get_file_def(struct ss_list *path)
{
	char hpath[SS_STORAGE_PATH_MAX];
	struct ss_file *file = tip(path);

	if (!file)
		return -EINVAL;
	if (borrows_def(path) && (host_path(hpath, sizeof(hpath), path, false) < 0 || ss_access(hpath, R_OK) != 0))
		return -EINVAL;
	if (host_path(hpath, sizeof(hpath), path, true) < 0)
		return -EINVAL;
	/* the caller owns and frees file->fci */
	return read_fcp(hpath, &file->fci);
}

struct ss_buf *ss_storage_read_file(const struct ss_list *path, size_t read_offset, size_t read_len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	struct ss_buf *result;
	ss_FILE f;
	int rc;

	if (host_path(hpath, sizeof(hpath), path, false) < 0)
		return NULL;
	if (read_offset > (size_t)LONG_MAX / STORED_PER_BYTE)
		return NULL;

	/* read straight into the result, so no second copy of the content
	 * (key files included) stays on the heap */
	result = ss_buf_try_alloc(read_len);
	if (!result) {
		SS_LOGP(SSTORAGE, LERROR, "no memory to read %zu bytes of %s\n", read_len, hpath);
		return NULL;
	}

	f = ss_fopen(hpath, "r");
	if (!f) {
		SS_LOGP(SSTORAGE, LERROR, "cannot open %s\n", hpath);
		ss_buf_free(result);
		return NULL;
	}
	rc = ss_fseek(f, (long)(read_offset * STORED_PER_BYTE), SEEK_SET);
	if (rc == 0)
		rc = read_bytes(f, result->data, read_len);
	ss_fclose(f);
	if (rc != 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot read %zu bytes at offset %zu of %s\n", read_len, read_offset, hpath);
		wipe(result->data, read_len);
		ss_buf_free(result);
		return NULL;
	}
	return result;
}

int ss_storage_write_file(const struct ss_list *path, const uint8_t *data, size_t write_offset, size_t write_len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	ss_FILE f;
	int rc;

	if (host_path(hpath, sizeof(hpath), path, false) < 0)
		return -EINVAL;
	if (write_offset > (size_t)LONG_MAX / STORED_PER_BYTE)
		return -EINVAL;

	f = ss_fopen(hpath, "r+");
	if (!f) {
		SS_LOGP(SSTORAGE, LERROR, "cannot open %s for writing\n", hpath);
		return -EINVAL;
	}
	rc = ss_fseek(f, (long)(write_offset * STORED_PER_BYTE), SEEK_SET);
	if (rc == 0)
		rc = write_bytes(f, data, write_len);
	ss_fclose(f);
	if (rc != 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot write %zu bytes at offset %zu of %s\n", write_len, write_offset,
			hpath);
		return -EINVAL;
	}
	return 0;
}

size_t ss_storage_get_file_len(const struct ss_list *path)
{
	char hpath[SS_STORAGE_PATH_MAX];
	int size;

	if (host_path(hpath, sizeof(hpath), path, false) < 0)
		return 0;
	size = ss_file_size(hpath);
	if (size < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot get the size of %s\n", hpath);
		return 0;
	}
	return (size_t)size / STORED_PER_BYTE;
}

int ss_storage_delete(const struct ss_list *path)
{
	char def_path[SS_STORAGE_PATH_MAX];
	char content_path[SS_STORAGE_PATH_MAX];

	if (!tip(path))
		return -EINVAL;
	if (host_path(def_path, sizeof(def_path), path, true) < 0 ||
	    host_path(content_path, sizeof(content_path), path, false) < 0)
		return -EINVAL;

	if (!borrows_def(path) && ss_delete_file(def_path) < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot delete %s\n", def_path);
		return -EINVAL;
	}
	/* the content is a file (EF) or a directory (DF) */
	if (ss_delete_file(content_path) < 0 && ss_delete_dir(content_path) < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot delete %s\n", content_path);
		return -EINVAL;
	}
	return 0;
}

int ss_storage_update_def(const struct ss_list *path)
{
	char hpath[SS_STORAGE_PATH_MAX];
	struct ss_file *file = tip(path);
	ss_FILE f;
	int rc;

	if (!file)
		return -EINVAL;
	if (!file->fci) {
		SS_LOGP(SSTORAGE, LERROR, "file %04x has no FCP to store\n", (unsigned int)file->fid);
		return -EINVAL;
	}
	if (host_path(hpath, sizeof(hpath), path, true) < 0)
		return -EINVAL;

	f = ss_fopen(hpath, "w");
	if (!f) {
		SS_LOGP(SSTORAGE, LERROR, "cannot create %s\n", hpath);
		return -EINVAL;
	}
	rc = write_bytes(f, file->fci->data, file->fci->len);
	/* close before a delete: on some ports the handle lives in the file */
	ss_fclose(f);
	if (rc != 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot write %s\n", hpath);
		ss_storage_delete(path);
		return -EINVAL;
	}
	return 0;
}

/* Fill an open file with len bytes 'FF' */
static int fill_erased(ss_FILE f, size_t len)
{
	uint8_t erased[CHUNK];

	memset(erased, 0xff, sizeof(erased));
	while (len > 0) {
		size_t n = len < CHUNK ? len : CHUNK;

		if (write_bytes(f, erased, n) < 0)
			return -EIO;
		len -= n;
	}
	return 0;
}

int ss_storage_set_file_len(const struct ss_list *path, size_t new_len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	size_t old_len;
	ss_FILE f;
	int rc;

	if (host_path(hpath, sizeof(hpath), path, false) < 0)
		return -EINVAL;
	if (ss_file_size(hpath) < 0)
		return -EINVAL;
	old_len = ss_storage_get_file_len(path);

	if (new_len < old_len) {
		if (!ss_truncate)
			return -ENOTSUP;
		if (new_len > SIZE_MAX / STORED_PER_BYTE || ss_truncate(hpath, new_len * STORED_PER_BYTE) != 0) {
			SS_LOGP(SSTORAGE, LERROR, "cannot cut %s to %zu bytes\n", hpath, new_len);
			return -EINVAL;
		}
		return 0;
	}
	if (new_len == old_len)
		return 0;
	if (old_len > (size_t)LONG_MAX / STORED_PER_BYTE)
		return -EINVAL;

	/* grow: append erased bytes */
	f = ss_fopen(hpath, "r+");
	if (!f)
		return -EINVAL;
	rc = ss_fseek(f, (long)(old_len * STORED_PER_BYTE), SEEK_SET);
	if (rc == 0)
		rc = fill_erased(f, new_len - old_len);
	ss_fclose(f);
	if (rc != 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot extend %s to %zu bytes\n", hpath, new_len);
		return -EINVAL;
	}
	return 0;
}

int ss_storage_create_file(const struct ss_list *path, size_t file_len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	ss_FILE f;
	int rc;

	/* the SQN files a101.. use the FCP of a100 once it is there */
	if (borrows_def(path) && host_path(hpath, sizeof(hpath), path, true) == 0 && ss_access(hpath, R_OK) == 0) {
		/* nothing to store */
	} else if (ss_storage_update_def(path) < 0) {
		return -EINVAL;
	}
	if (host_path(hpath, sizeof(hpath), path, false) < 0) {
		ss_storage_delete(path);
		return -EINVAL;
	}

	f = ss_fopen(hpath, "w");
	if (!f) {
		SS_LOGP(SSTORAGE, LERROR, "cannot create %s\n", hpath);
		ss_storage_delete(path);
		return -EINVAL;
	}
	rc = fill_erased(f, file_len);
	ss_fclose(f);
	if (rc < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot fill %s\n", hpath);
		ss_storage_delete(path);
		return -EINVAL;
	}
	return 0;
}

int ss_storage_create_dir(const struct ss_list *path)
{
	char hpath[SS_STORAGE_PATH_MAX];

	if (ss_storage_update_def(path) < 0)
		return -EINVAL;
	if (host_path(hpath, sizeof(hpath), path, false) < 0) {
		ss_storage_delete(path);
		return -EINVAL;
	}
	/* a directory left from an earlier file is reused */
	if (ss_access(hpath, W_OK) == 0)
		return 0;
	if (ss_create_dir(hpath, 0700) < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot create directory %s\n", hpath);
		ss_storage_delete(path);
		return -EINVAL;
	}
	return 0;
}
