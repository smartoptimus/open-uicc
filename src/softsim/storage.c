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
 *
 * File body sharing: a link EF has no content of its own, it uses that of a
 * data EF (a SIM's EF of DF_GSM and the USIM's, as the COS of commercial
 * cards shares them). In 'A5' of the FCPs (storage.h): the link EF has the
 * path of the data EF from the MF ('93', set by CREATE FILE from the file
 * mirroring object '91'), the data EF the number of its link EFs and its
 * flags ('92'). A data EF deleted while link EFs use it is deleted
 * logically: its FCP is flagged, it is found by no selection and counted in
 * no DF, its content stays for the link EFs; when the last of them is
 * deleted it goes.
 *
 * Transactions (storage.h): an undo journal, <storage>/journal. Before a
 * change, what it changes is appended to the journal as a record:
 *
 *   'W' plen path off(4) len(4) old(len)   old stored bytes of a write
 *   'L' plen path old_len(4)               stored length before a resize
 *   'C' plen path def(1)                   a file created (def: its FCP too)
 *
 * each with a CRC-32 (ISO 3309) of the record. path is the host path
 * relative to the storage path, offsets and lengths count stored bytes,
 * numbers are big-endian. The journal is closed before the change is made,
 * so a record is complete before its change starts; a torn record at the
 * end (bad CRC) belongs to a change that never started. Commit deletes the
 * journal. Abort, and recovery at power-up, undo the records from the last
 * to the first and then delete the journal; undoing twice gives the same
 * result, so a power loss during recovery is harmless. Without
 * CONFIG_DISABLE_ATOMIC_WRITES a write outside a transaction is a
 * transaction of its own.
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
#define F_OK 0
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

/* The value of the first object with a one-byte tag in [p, end), NULL if
 * there is none or the objects are malformed */
static const uint8_t *find_object(const uint8_t *p, const uint8_t *end, uint8_t tag, size_t *len)
{
	while (p && p + 2 <= end) {
		size_t l = p[1], hdr = 2;

		if (l == 0x81) {
			if (p + 3 > end)
				return NULL;
			l = p[2];
			hdr = 3;
		} else if (l > 0x7f) {
			return NULL;
		}
		if (p + hdr + l > end)
			return NULL;
		if (p[0] == tag) {
			*len = l;
			return p + hdr;
		}
		p += hdr + l;
	}
	return NULL;
}

int ss_storage_link_of(const struct ss_buf *fci, uint16_t fids[SS_STORAGE_LINK_MAX], size_t *n)
{
	const uint8_t *v;
	size_t len = 0, i;

	if (!fci)
		return 0;
	v = find_object(fci->data, fci->data + fci->len, 0x62, &len);
	v = v ? find_object(v, v + len, 0xA5, &len) : NULL;
	v = v ? find_object(v, v + len, SS_STORAGE_TAG_LINK_PATH, &len) : NULL;
	if (!v)
		return 0;
	if (len < 2 || len % 2 || len / 2 > SS_STORAGE_LINK_MAX)
		return -1;
	*n = len / 2;
	for (i = 0; i < *n; i++)
		fids[i] = (uint16_t)(v[2 * i] << 8 | v[2 * i + 1]);
	return 1;
}

void ss_storage_link_state(const struct ss_buf *fci, unsigned int *links, bool *deleted)
{
	const uint8_t *v;
	size_t len = 0;

	*links = 0;
	*deleted = false;
	if (!fci)
		return;
	v = find_object(fci->data, fci->data + fci->len, 0x62, &len);
	v = v ? find_object(v, v + len, 0xA5, &len) : NULL;
	v = v ? find_object(v, v + len, SS_STORAGE_TAG_LINK_STATE, &len) : NULL;
	if (v && len == 2) {
		*links = v[0];
		*deleted = (v[1] & SS_STORAGE_LINK_DELETED) != 0;
	}
}

/* The header and value length of the object at p before end; false if it
 * does not fit or has a length of more than one byte */
static bool object_at(const uint8_t *p, const uint8_t *end, size_t *hdr, size_t *len)
{
	if (p + 2 > end)
		return false;
	*hdr = 2;
	*len = p[1];
	if (*len == 0x81) {
		if (p + 3 > end)
			return false;
		*hdr = 3;
		*len = p[2];
	} else if (*len > 0x7f) {
		return false;
	}
	return p + *hdr + *len <= end;
}

/* Append a BER-TLV object with a one-byte tag (values below 256 bytes) */
static size_t put_object(uint8_t *out, uint8_t tag, const uint8_t *v, size_t len)
{
	size_t n = 0;

	out[n++] = tag;
	if (len > 0x7f)
		out[n++] = 0x81;
	out[n++] = (uint8_t)len;
	if (len)
		memcpy(out + n, v, len);
	return n + len;
}

struct ss_buf *ss_storage_fcp_set(const struct ss_buf *fci, bool in_a5, uint8_t tag, const uint8_t *v, size_t len)
{
	uint8_t body[256], a5[200];
	const uint8_t *t, *p, *end;
	size_t tlen = 0, bn = 0, an = 0, ins = 0;
	bool a5_seen = false;

	t = fci ? find_object(fci->data, fci->data + fci->len, 0x62, &tlen) : NULL;
	if (!t || len > 120)
		return NULL;
	for (p = t, end = t + tlen; p < end;) {
		size_t l, hdr;

		if (!object_at(p, end, &hdr, &l))
			return NULL;
		if (in_a5 && p[0] == 0xA5) {
			const uint8_t *q, *qend = p + hdr + l;

			/* the objects of 'A5' but tag, then tag */
			for (q = p + hdr; q < qend;) {
				size_t ql, qh;

				if (!object_at(q, qend, &qh, &ql))
					return NULL;
				if (q[0] != tag) {
					if (an + qh + ql > sizeof(a5))
						return NULL;
					memcpy(a5 + an, q, qh + ql);
					an += qh + ql;
				}
				q += qh + ql;
			}
			if (v) {
				if (an + 3 + len > sizeof(a5))
					return NULL;
				an += put_object(a5 + an, tag, v, len);
			}
			if (bn + 3 + an > sizeof(body))
				return NULL;
			if (an)
				bn += put_object(body + bn, 0xA5, a5, an);
			a5_seen = true;
		} else if (!in_a5 && p[0] == tag) {
			if (v) {
				if (bn + 3 + len > sizeof(body))
					return NULL;
				bn += put_object(body + bn, tag, v, len);
			}
			a5_seen = true;
		} else {
			if (bn + hdr + l > sizeof(body))
				return NULL;
			memcpy(body + bn, p, hdr + l);
			bn += hdr + l;
			/* a new 'A5' goes after the descriptor, FID and DF name */
			if (p[0] == 0x82 || p[0] == 0x83 || p[0] == 0x84)
				ins = bn;
		}
		p += hdr + l;
	}
	/* not there yet: a new object (in a new 'A5') at the end */
	if (!a5_seen && v) {
		if (in_a5) {
			uint8_t obj[sizeof(a5) + 3];
			size_t on;

			an = put_object(a5, tag, v, len);
			on = put_object(obj, 0xA5, a5, an);
			if (bn + on > sizeof(body))
				return NULL;
			memmove(body + ins + on, body + ins, bn - ins);
			memcpy(body + ins, obj, on);
			bn += on;
		} else {
			if (bn + 3 + len > sizeof(body))
				return NULL;
			bn += put_object(body + bn, tag, v, len);
		}
	}
	{
		uint8_t out[260];
		size_t on = put_object(out, 0x62, body, bn);

		return ss_buf_alloc_and_cpy(out, on);
	}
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

/* Host path of the content of the file at the tip of path: for a link EF
 * that of its data EF */
static int content_path(char *out, size_t out_len, const struct ss_list *path)
{
	const struct ss_file *file = tip(path);
	uint16_t fids[SS_STORAGE_LINK_MAX];
	size_t n = 0, used, i;
	int rc;

	rc = file ? ss_storage_link_of(file->fci, fids, &n) : 0;
	if (rc < 0)
		return -EINVAL;
	if (rc == 0)
		return host_path(out, out_len, path, false);
	rc = snprintf(out, out_len, "%s%s3f00", storage_path, PATH_SEPARATOR);
	if (rc < 0 || (size_t)rc >= out_len)
		return -EINVAL;
	used = (size_t)rc;
	for (i = 0; i < n; i++) {
		rc = snprintf(out + used, out_len - used, "%s%04x", PATH_SEPARATOR, (unsigned int)fids[i]);
		if (rc < 0 || (size_t)rc >= out_len - used)
			return -EINVAL;
		used += (size_t)rc;
	}
	SS_LOGP(SSTORAGE, LDEBUG, "content of the data EF: %s\n", out);
	return 0;
}

/* Whether the file at the tip of path is a link EF */
static bool is_link(const struct ss_list *path)
{
	const struct ss_file *file = tip(path);
	uint16_t fids[SS_STORAGE_LINK_MAX];
	size_t n;

	return file && ss_storage_link_of(file->fci, fids, &n) != 0;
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

/* Whether an FCP is that of a data EF deleted logically */
static bool hidden(const struct ss_buf *fci)
{
	unsigned int links;
	bool deleted;

	ss_storage_link_state(fci, &links, &deleted);
	return deleted;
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
	if (read_fcp(hpath, &file->fci) < 0)
		return -EINVAL;
	/* a data EF deleted while link EFs use it is found no more */
	if (hidden(file->fci)) {
		ss_buf_free(file->fci);
		file->fci = NULL;
		return -ENOENT;
	}
	return 0;
}

struct ss_buf *ss_storage_read_file(const struct ss_list *path, size_t read_offset, size_t read_len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	struct ss_buf *result;
	ss_FILE f;
	int rc;

	if (content_path(hpath, sizeof(hpath), path) < 0)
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

/* ----------------------------------------------------------- transactions */

static int fill_erased(ss_FILE f, size_t len);

#ifndef SS_STORAGE_JOURNAL_MAX
#define SS_STORAGE_JOURNAL_MAX 8192
#endif

#define REC_WRITE 'W'
#define REC_LEN 'L'
#define REC_CREATE 'C'

static struct {
	bool open;
	size_t used; /* bytes in the journal */
} tx;

static int journal_path(char *out, size_t out_len)
{
	int n = snprintf(out, out_len, "%s%sjournal", storage_path, PATH_SEPARATOR);

	return n < 0 || (size_t)n >= out_len ? -EINVAL : 0;
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *p, size_t len)
{
	while (len--) {
		crc ^= *p++;
		for (int i = 0; i < 8; i++)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
	}
	return crc;
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* write and add to the CRC */
static int jwrite(ss_FILE j, uint32_t *crc, const void *p, size_t len)
{
	*crc = crc32_update(*crc, p, len);
	return len == 0 || ss_fwrite(p, 1, len, j) == len ? 0 : -EIO;
}

/* Append a record: type, the path relative to the storage path, fields,
 * then src_len bytes of the host file src from src_off. */
static int journal_append(uint8_t type, const char *hpath, const uint8_t *fields, size_t fields_len, const char *src,
			  size_t src_off, size_t src_len)
{
	char jpath[SS_STORAGE_PATH_MAX];
	size_t root = strlen(storage_path), plen = strlen(hpath), total;
	uint8_t head[2], buf[CHUNK], crc_be[4];
	uint32_t crc = 0xffffffffu;
	ss_FILE j, f = NULL;
	int rc;

	if (plen <= root || plen - root > 0xff || journal_path(jpath, sizeof(jpath)) < 0)
		return -EINVAL;
	plen -= root;
	total = 2 + plen + fields_len + src_len + 4;
	if (total > SS_STORAGE_JOURNAL_MAX - tx.used) {
		SS_LOGP(SSTORAGE, LERROR, "journal full (%zu of %u bytes)\n", tx.used,
			(unsigned int)SS_STORAGE_JOURNAL_MAX);
		return -ENOSPC;
	}
	j = ss_fopen(jpath, "r+");
	if (!j)
		return -EIO;
	head[0] = type;
	head[1] = (uint8_t)plen;
	rc = ss_fseek(j, (long)tx.used, SEEK_SET) == 0 ? 0 : -EIO;
	if (rc == 0)
		rc = jwrite(j, &crc, head, 2);
	if (rc == 0)
		rc = jwrite(j, &crc, hpath + root, plen);
	if (rc == 0)
		rc = jwrite(j, &crc, fields, fields_len);
	if (rc == 0 && src_len) {
		f = ss_fopen((char *)src, "r");
		if (!f || ss_fseek(f, (long)src_off, SEEK_SET) != 0)
			rc = -EIO;
		while (rc == 0 && src_len) {
			size_t n = src_len < sizeof(buf) ? src_len : sizeof(buf);

			if (ss_fread(buf, 1, n, f) != n)
				rc = -EIO;
			else
				rc = jwrite(j, &crc, buf, n);
			src_len -= n;
		}
		if (f)
			ss_fclose(f);
	}
	if (rc == 0) {
		put32(crc_be, ~crc);
		rc = ss_fwrite(crc_be, 1, 4, j) == 4 ? 0 : -EIO;
	}
	/* closed before the change it protects is made */
	ss_fclose(j);
	wipe(buf, sizeof(buf));
	if (rc == 0)
		tx.used += total;
	return rc;
}

/* A record read back: where it ends and, for 'W', where its old bytes are */
struct jrec {
	uint8_t type;
	char path[SS_STORAGE_PATH_MAX];
	uint32_t a, b; /* W: off, len; L: old length; C: def */
	long data;
	long next;
};

/* Read the record at pos; 0 if it is whole and its CRC is right */
static int journal_read(ss_FILE j, long pos, struct jrec *r)
{
	uint8_t head[2], f[8], buf[CHUNK], crc_be[4];
	uint32_t crc = 0xffffffffu;
	size_t root = strlen(storage_path), flen, left;

	if (ss_fseek(j, pos, SEEK_SET) != 0 || ss_fread(head, 1, 2, j) != 2)
		return -EIO;
	crc = crc32_update(crc, head, 2);
	r->type = head[0];
	flen = r->type == REC_WRITE ? 8 : r->type == REC_LEN ? 4 : r->type == REC_CREATE ? 1 : 0;
	if (!flen || root + head[1] >= sizeof(r->path))
		return -EIO;
	memcpy(r->path, storage_path, root);
	if (ss_fread(r->path + root, 1, head[1], j) != head[1] || ss_fread(f, 1, flen, j) != flen)
		return -EIO;
	r->path[root + head[1]] = '\0';
	crc = crc32_update(crc, (uint8_t *)r->path + root, head[1]);
	crc = crc32_update(crc, f, flen);
	r->a = flen >= 4 ? get32(f) : f[0];
	r->b = flen == 8 ? get32(f + 4) : 0;
	r->data = pos + 2 + head[1] + (long)flen;
	for (left = r->type == REC_WRITE ? r->b : 0; left;) {
		size_t n = left < sizeof(buf) ? left : sizeof(buf);

		if (ss_fread(buf, 1, n, j) != n)
			return -EIO;
		crc = crc32_update(crc, buf, n);
		left -= n;
	}
	if (ss_fread(crc_be, 1, 4, j) != 4 || get32(crc_be) != ~crc)
		return -EIO;
	r->next = r->data + (r->type == REC_WRITE ? (long)r->b : 0) + 4;
	return 0;
}

/* Undo one record */
static int journal_undo(ss_FILE j, const struct jrec *r)
{
	uint8_t buf[CHUNK];
	ss_FILE f;
	int size, rc = 0;

	switch (r->type) {
	case REC_WRITE:
		f = ss_fopen((char *)r->path, "r+");
		if (!f)
			return -EIO;
		if (ss_fseek(f, (long)r->a, SEEK_SET) != 0 || ss_fseek(j, r->data, SEEK_SET) != 0)
			rc = -EIO;
		for (size_t left = r->b; rc == 0 && left;) {
			size_t n = left < sizeof(buf) ? left : sizeof(buf);

			if (ss_fread(buf, 1, n, j) != n || ss_fwrite(buf, 1, n, f) != n)
				rc = -EIO;
			left -= n;
		}
		ss_fclose(f);
		wipe(buf, sizeof(buf));
		return rc;
	case REC_LEN:
		size = ss_file_size(r->path);
		if (size < 0)
			return -EIO;
		if ((uint32_t)size > r->a)
			return ss_truncate && ss_truncate(r->path, r->a) == 0 ? 0 : -EIO;
		if ((uint32_t)size < r->a) {
			f = ss_fopen((char *)r->path, "r+");
			if (!f)
				return -EIO;
			if (ss_fseek(f, size, SEEK_SET) != 0 ||
			    fill_erased(f, (r->a - (uint32_t)size) / STORED_PER_BYTE))
				rc = -EIO;
			ss_fclose(f);
		}
		return rc;
	case REC_CREATE: {
		char def[SS_STORAGE_PATH_MAX];

		if (r->a && snprintf(def, sizeof(def), "%s.def", r->path) < (int)sizeof(def) &&
		    ss_access(def, F_OK) == 0)
			ss_delete_file(def);
		if (ss_access(r->path, F_OK) == 0)
			ss_delete_file(r->path);
		return 0;
	}
	}
	return -EIO;
}

/* Undo all whole records of the journal, last first, then delete it */
static int rollback(void)
{
	char jpath[SS_STORAGE_PATH_MAX];
	struct jrec r;
	ss_FILE j;
	size_t n = 0;
	long pos = 0;
	int rc = 0;

	if (journal_path(jpath, sizeof(jpath)) < 0)
		return -EINVAL;
	if (ss_access(jpath, F_OK) != 0)
		return 0;
	j = ss_fopen(jpath, "r");
	if (!j)
		return -EIO;
	while (journal_read(j, pos, &r) == 0) {
		pos = r.next;
		n++;
	}
	if (n)
		SS_LOGP(SSTORAGE, LINFO, "undoing %zu changes of the journal\n", n);
	/* last to first: a second write to the same bytes is undone before the first */
	while (n--) {
		pos = 0;
		for (size_t i = 0; i <= n; i++) {
			if (journal_read(j, pos, &r) != 0) {
				rc = -EIO;
				break;
			}
			if (i < n)
				pos = r.next;
		}
		if (rc == 0)
			rc = journal_undo(j, &r);
		if (rc != 0)
			break;
	}
	ss_fclose(j);
	if (rc != 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot undo the journal, it is kept\n");
		return rc;
	}
	return ss_delete_file(jpath) == 0 ? 0 : -EIO;
}

int ss_storage_begin(void)
{
	char jpath[SS_STORAGE_PATH_MAX];
	ss_FILE j;

	if (tx.open)
		return -EBUSY;
	if (rollback() < 0 || journal_path(jpath, sizeof(jpath)) < 0)
		return -EIO;
	j = ss_fopen(jpath, "w");
	if (!j)
		return -EIO;
	ss_fclose(j);
	tx.open = true;
	tx.used = 0;
	return 0;
}

int ss_storage_commit(void)
{
	char jpath[SS_STORAGE_PATH_MAX];

	if (!tx.open)
		return -EINVAL;
	if (journal_path(jpath, sizeof(jpath)) < 0 || ss_delete_file(jpath) != 0)
		return -EIO;
	tx.open = false;
	return 0;
}

int ss_storage_abort(void)
{
	int rc = rollback();

	tx.open = false;
	return rc;
}

int ss_storage_recover(void)
{
	return ss_storage_abort();
}

bool ss_storage_in_transaction(void)
{
	return tx.open;
}

size_t ss_storage_journal_room(void)
{
	return tx.open ? SS_STORAGE_JOURNAL_MAX - tx.used : SS_STORAGE_JOURNAL_MAX;
}

/* Run a change as a transaction of its own unless one is open */
#ifdef CONFIG_DISABLE_ATOMIC_WRITES
#define OWN_TX() false
#else
#define OWN_TX() (!tx.open)
#endif

static int end_own_tx(bool own, int rc)
{
	if (!own)
		return rc;
	if (rc == 0)
		return ss_storage_commit() == 0 ? 0 : -EINVAL;
	ss_storage_abort();
	return rc;
}

int ss_storage_write_file(const struct ss_list *path, const uint8_t *data, size_t write_offset, size_t write_len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	bool own;
	ss_FILE f;
	int rc;

	if (content_path(hpath, sizeof(hpath), path) < 0)
		return -EINVAL;
	if (write_offset > (size_t)LONG_MAX / STORED_PER_BYTE || write_len > (size_t)LONG_MAX / STORED_PER_BYTE)
		return -EINVAL;

	own = OWN_TX();
	if (own && ss_storage_begin() < 0)
		return -EINVAL;
	if (tx.open) {
		int size = ss_file_size(hpath);
		size_t off = write_offset * STORED_PER_BYTE, end = off + write_len * STORED_PER_BYTE;
		uint8_t fields[8];

		rc = size < 0 ? -EINVAL : 0;
		if (rc == 0 && end > (size_t)size) {
			/* the write makes the file longer: undo cuts it back */
			put32(fields, (uint32_t)size);
			rc = journal_append(REC_LEN, hpath, fields, 4, NULL, 0, 0);
		}
		if (rc == 0 && off < (size_t)size) {
			size_t old = (end < (size_t)size ? end : (size_t)size) - off;

			put32(fields, (uint32_t)off);
			put32(fields + 4, (uint32_t)old);
			rc = journal_append(REC_WRITE, hpath, fields, 8, hpath, off, old);
		}
		if (rc != 0)
			return end_own_tx(own, rc == -ENOSPC ? -ENOSPC : -EINVAL);
	}

	f = ss_fopen(hpath, "r+");
	if (!f) {
		SS_LOGP(SSTORAGE, LERROR, "cannot open %s for writing\n", hpath);
		return end_own_tx(own, -EINVAL);
	}
	rc = ss_fseek(f, (long)(write_offset * STORED_PER_BYTE), SEEK_SET);
	if (rc == 0)
		rc = write_bytes(f, data, write_len);
	ss_fclose(f);
	if (rc != 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot write %zu bytes at offset %zu of %s\n", write_len, write_offset,
			hpath);
		return end_own_tx(own, -EINVAL);
	}
	return end_own_tx(own, 0);
}

size_t ss_storage_get_file_len(const struct ss_list *path)
{
	char hpath[SS_STORAGE_PATH_MAX];
	int size;

	if (content_path(hpath, sizeof(hpath), path) < 0)
		return 0;
	size = ss_file_size(hpath);
	if (size < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot get the size of %s\n", hpath);
		return 0;
	}
	return (size_t)size / STORED_PER_BYTE;
}

static int remove_file(const struct ss_list *path);

int ss_storage_delete(const struct ss_list *path)
{
	if (tx.open)
		return -EBUSY;
	return remove_file(path);
}

static int write_def_host(const char *hdef, const struct ss_buf *fci);
static int set_link_state(const char *hdef, const struct ss_buf *fci, unsigned int links, bool deleted);

static int remove_file(const struct ss_list *path)
{
	char def_path[SS_STORAGE_PATH_MAX];
	char content_path[SS_STORAGE_PATH_MAX];
	const struct ss_file *file = tip(path);
	unsigned int links;
	bool deleted;

	if (!file)
		return -EINVAL;
	if (host_path(def_path, sizeof(def_path), path, true) < 0 ||
	    host_path(content_path, sizeof(content_path), path, false) < 0)
		return -EINVAL;

	/* a link EF: its FCP, and one link EF less for the data EF */
	if (is_link(path)) {
		if (ss_delete_file(def_path) < 0) {
			SS_LOGP(SSTORAGE, LERROR, "cannot delete %s\n", def_path);
			return -EINVAL;
		}
		return ss_storage_link_adjust(path, -1);
	}
	/* a data EF with link EFs: deleted logically, the content stays */
	ss_storage_link_state(file->fci, &links, &deleted);
	if (links > 0)
		return set_link_state(def_path, file->fci, links, true);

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

/* Write a stored FCP; in a transaction the old one comes back on abort */
static int write_def_host(const char *hdef, const struct ss_buf *fci)
{
	ss_FILE f;
	int rc;

	if (tx.open) {
		int size = ss_file_size(hdef);
		uint8_t fields[8];

		if (size < 0)
			return -EINVAL;
		put32(fields, (uint32_t)size);
		rc = journal_append(REC_LEN, hdef, fields, 4, NULL, 0, 0);
		if (rc == 0) {
			put32(fields, 0);
			put32(fields + 4, (uint32_t)size);
			rc = journal_append(REC_WRITE, hdef, fields, 8, hdef, 0, (size_t)size);
		}
		if (rc != 0)
			return rc == -ENOSPC ? -ENOSPC : -EINVAL;
	}
	f = ss_fopen((char *)hdef, "w");
	if (!f)
		return -EINVAL;
	rc = write_bytes(f, fci->data, fci->len);
	ss_fclose(f);
	return rc == 0 ? 0 : -EINVAL;
}

/* Store the number of link EFs and the deleted flag of a data EF ('92'; no
 * object for none and not deleted) */
static int set_link_state(const char *hdef, const struct ss_buf *fci, unsigned int links, bool deleted)
{
	uint8_t v[2] = { (uint8_t)(links > 0xff ? 0xff : links), deleted ? SS_STORAGE_LINK_DELETED : 0 };
	struct ss_buf *upd =
		ss_storage_fcp_set(fci, true, SS_STORAGE_TAG_LINK_STATE, links || deleted ? v : NULL, sizeof(v));
	int rc;

	if (!upd)
		return -EINVAL;
	rc = write_def_host(hdef, upd);
	ss_buf_free(upd);
	return rc;
}

int ss_storage_link_adjust(const struct ss_list *link_path, int delta)
{
	char content[SS_STORAGE_PATH_MAX], hdef[SS_STORAGE_PATH_MAX];
	struct ss_buf *fci = NULL;
	unsigned int links;
	bool deleted;
	int rc, n;

	if (content_path(content, sizeof(content), link_path) < 0)
		return -EINVAL;
	n = snprintf(hdef, sizeof(hdef), "%s.def", content);
	if (n < 0 || (size_t)n >= sizeof(hdef) || read_fcp(hdef, &fci) < 0)
		return -EINVAL;
	ss_storage_link_state(fci, &links, &deleted);
	if (delta < 0 && links < (unsigned int)-delta)
		links = 0;
	else
		links = (unsigned int)((int)links + delta);
	if (links == 0 && deleted) {
		/* the last link EF of a deleted data EF: it goes too */
		ss_buf_free(fci);
		if (ss_delete_file(hdef) < 0 || ss_delete_file(content) < 0)
			return -EINVAL;
		return 0;
	}
	rc = set_link_state(hdef, fci, links, deleted);
	ss_buf_free(fci);
	return rc;
}

struct link_scan {
	char dir[SS_STORAGE_PATH_MAX];
	bool found;
	int depth;
};

static int scan_links(const char *name, void *arg)
{
	struct link_scan *ls = arg;
	char hpath[SS_STORAGE_PATH_MAX];
	size_t len = strlen(name);
	int n;

	if (ls->found)
		return 0;
	n = snprintf(hpath, sizeof(hpath), "%s%s%s", ls->dir, PATH_SEPARATOR, name);
	if (n < 0 || (size_t)n >= sizeof(hpath))
		return 0;
	if (len > 4 && !strcmp(name + len - 4, ".def")) {
		struct ss_buf *fci = NULL;
		unsigned int links;
		bool deleted;

		if (read_fcp(hpath, &fci) == 0) {
			ss_storage_link_state(fci, &links, &deleted);
			ls->found = links > 0;
			ss_buf_free(fci);
		}
	} else if (ss_file_size(hpath) < 0 && ls->depth < 8) {
		/* a DF: its files too */
		struct link_scan sub = { .found = false, .depth = ls->depth + 1 };

		memcpy(sub.dir, hpath, (size_t)n + 1);
		if (ss_list_dir(sub.dir, scan_links, &sub) == 0)
			ls->found = sub.found;
	}
	return 0;
}

bool ss_storage_df_has_links(const struct ss_list *path)
{
	struct link_scan ls = { .found = false, .depth = 0 };

	if (!ss_list_dir || host_path(ls.dir, sizeof(ls.dir), path, false) < 0)
		return false;
	ss_list_dir(ls.dir, scan_links, &ls);
	return ls.found;
}

static int store_def(const struct ss_list *path);

int ss_storage_update_def(const struct ss_list *path)
{
	if (tx.open)
		return -EBUSY;
	return store_def(path);
}

static int store_def(const struct ss_list *path)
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
		remove_file(path);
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

	if (is_link(path))
		return -ENOTSUP;
	if (host_path(hpath, sizeof(hpath), path, false) < 0)
		return -EINVAL;
	if (ss_file_size(hpath) < 0)
		return -EINVAL;
	old_len = ss_storage_get_file_len(path);
	if (new_len == old_len)
		return 0;
	if (new_len < old_len && !ss_truncate)
		return -ENOTSUP;
	if (new_len > SIZE_MAX / STORED_PER_BYTE || old_len > UINT32_MAX / STORED_PER_BYTE)
		return -EINVAL;
	if (tx.open) {
		uint8_t fields[8];

		/* undo: the old length back, then the bytes that were cut */
		put32(fields, (uint32_t)(old_len * STORED_PER_BYTE));
		rc = journal_append(REC_LEN, hpath, fields, 4, NULL, 0, 0);
		if (rc == 0 && new_len < old_len) {
			put32(fields, (uint32_t)(new_len * STORED_PER_BYTE));
			put32(fields + 4, (uint32_t)((old_len - new_len) * STORED_PER_BYTE));
			rc = journal_append(REC_WRITE, hpath, fields, 8, hpath, new_len * STORED_PER_BYTE,
					    (old_len - new_len) * STORED_PER_BYTE);
		}
		if (rc != 0)
			return rc == -ENOSPC ? -ENOSPC : -EINVAL;
	}

	if (new_len < old_len) {
		if (new_len > SIZE_MAX / STORED_PER_BYTE || ss_truncate(hpath, new_len * STORED_PER_BYTE) != 0) {
			SS_LOGP(SSTORAGE, LERROR, "cannot cut %s to %zu bytes\n", hpath, new_len);
			return -EINVAL;
		}
		return 0;
	}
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

/* Whether the FID at the tip of path is that of a data EF deleted
 * logically, which keeps it */
static bool fid_taken(const struct ss_list *path)
{
	char hpath[SS_STORAGE_PATH_MAX];
	struct ss_buf *old = NULL;
	bool taken;

	if (borrows_def(path) || host_path(hpath, sizeof(hpath), path, true) < 0 || ss_access(hpath, R_OK) != 0)
		return false;
	taken = read_fcp(hpath, &old) == 0 && hidden(old);
	ss_buf_free(old);
	return taken;
}

int ss_storage_create_file(const struct ss_list *path, size_t file_len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	bool def;
	ss_FILE f;
	int rc;

	if (fid_taken(path))
		return -EEXIST;
	/* the SQN files a101.. use the FCP of a100 once it is there */
	def = !(borrows_def(path) && host_path(hpath, sizeof(hpath), path, true) == 0 && ss_access(hpath, R_OK) == 0);
	if (host_path(hpath, sizeof(hpath), path, false) < 0)
		return -EINVAL;
	if (tx.open) {
		uint8_t flag = def;

		rc = journal_append(REC_CREATE, hpath, &flag, 1, NULL, 0, 0);
		if (rc != 0)
			return rc == -ENOSPC ? -ENOSPC : -EINVAL;
	}
	if (def && store_def(path) < 0)
		return -EINVAL;
	/* a link EF: only its FCP, its data EF must be there */
	if (is_link(path)) {
		char target[SS_STORAGE_PATH_MAX];

		if (content_path(target, sizeof(target), path) < 0 || ss_file_size(target) < 0) {
			SS_LOGP(SSTORAGE, LERROR, "the data EF of the link EF is not there\n");
			if (host_path(target, sizeof(target), path, true) == 0)
				ss_delete_file(target);
			return -EINVAL;
		}
		return 0;
	}

	f = ss_fopen(hpath, "w");
	if (!f) {
		SS_LOGP(SSTORAGE, LERROR, "cannot create %s\n", hpath);
		remove_file(path);
		return -EINVAL;
	}
	rc = fill_erased(f, file_len);
	ss_fclose(f);
	if (rc < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot fill %s\n", hpath);
		remove_file(path);
		return -EINVAL;
	}
	return 0;
}

int ss_storage_create_dir(const struct ss_list *path)
{
	char hpath[SS_STORAGE_PATH_MAX];

	if (tx.open)
		return -EBUSY;
	if (fid_taken(path))
		return -EEXIST;
	if (store_def(path) < 0)
		return -EINVAL;
	if (host_path(hpath, sizeof(hpath), path, false) < 0) {
		remove_file(path);
		return -EINVAL;
	}
	/* a directory left from an earlier file is reused */
	if (ss_access(hpath, W_OK) == 0)
		return 0;
	if (ss_create_dir(hpath, 0700) < 0) {
		SS_LOGP(SSTORAGE, LERROR, "cannot create directory %s\n", hpath);
		remove_file(path);
		return -EINVAL;
	}
	return 0;
}

struct child_count {
	const char *dir;
	bool adfs;
	unsigned int dfs, efs;
};

static int count_child(const char *name, void *arg)
{
	struct child_count *cc = arg;
	char hpath[SS_STORAGE_PATH_MAX];
	unsigned int fid = 0;
	int i, n;

	/* a FID of four hex digits; the .def files (but those of link EFs,
	 * which have no content), the journal and the longer names of the
	 * internal files are left out */
	if (strlen(name) == 8 && !strcmp(name + 4, ".def")) {
		n = snprintf(hpath, sizeof(hpath), "%s%s%.4s", cc->dir, PATH_SEPARATOR, name);
		if (n > 0 && (size_t)n < sizeof(hpath) && ss_access(hpath, F_OK) != 0)
			cc->efs++;
		return 0;
	}
	if (strlen(name) != 4)
		return 0;
	for (i = 0; i < 4; i++) {
		const char c = name[i];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
			return 0;
		fid = fid << 4 | (unsigned int)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
	}
	n = snprintf(hpath, sizeof(hpath), "%s%s%s", cc->dir, PATH_SEPARATOR, name);
	if (n < 0 || (size_t)n >= sizeof(hpath))
		return 0;
	if (ss_file_size(hpath) >= 0) {
		char hdef[SS_STORAGE_PATH_MAX];
		struct ss_buf *fci = NULL;
		bool gone = false;

		/* a data EF deleted logically is in no DF */
		n = snprintf(hdef, sizeof(hdef), "%s.def", hpath);
		if (n > 0 && (size_t)n < sizeof(hdef) && read_fcp(hdef, &fci) == 0)
			gone = hidden(fci);
		ss_buf_free(fci);
		if (!gone)
			cc->efs++;
	} else if (cc->adfs || (fid & 0xFFF0) != 0x7FF0)
		cc->dfs++;
	return 0;
}

int ss_storage_count_children(const struct ss_list *path, bool adfs, unsigned int *dfs, unsigned int *efs)
{
	char hpath[SS_STORAGE_PATH_MAX];
	struct child_count cc = { .dir = hpath, .adfs = adfs };

	*dfs = *efs = 0;
	if (!ss_list_dir || host_path(hpath, sizeof(hpath), path, false) < 0 ||
	    ss_list_dir(hpath, count_child, &cc) < 0)
		return -EINVAL;
	*dfs = cc.dfs;
	*efs = cc.efs;
	return 0;
}

/* ------------------------------------------------------------------------
 * Blobs: internal data of the card that is no file of the file system (the
 * Java Card heap and load files, src/softsim/jcvm), stored as
 * <storage>/3f00/<id> with id %08x: like the 32-bit internal FIDs, without
 * an FCP, and never selected.
 * ---------------------------------------------------------------------- */

static int blob_path(char *out, size_t out_len, uint32_t id)
{
	int n = snprintf(out, out_len, "%s%s3f00%s%08x", storage_path, PATH_SEPARATOR, PATH_SEPARATOR,
			 (unsigned int)id);

	return n < 0 || (size_t)n >= out_len ? -EINVAL : 0;
}

long ss_storage_blob_size(uint32_t id)
{
	char hpath[SS_STORAGE_PATH_MAX];
	int n;

	if (blob_path(hpath, sizeof(hpath), id) < 0)
		return -EINVAL;
	n = ss_file_size(hpath);
	if (n < 0)
		return -ENOENT;
	return (long)(n / STORED_PER_BYTE);
}

int ss_storage_blob_read(uint32_t id, size_t offset, uint8_t *out, size_t len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	ss_FILE f;
	int rc;

	if (blob_path(hpath, sizeof(hpath), id) < 0)
		return -EINVAL;
	f = ss_fopen(hpath, "r");
	if (!f)
		return -ENOENT;
	rc = ss_fseek(f, (long)(offset * STORED_PER_BYTE), SEEK_SET) ? -EIO : read_bytes(f, out, len);
	ss_fclose(f);
	return rc;
}

int ss_storage_blob_write(uint32_t id, const uint8_t *data, size_t len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	ss_FILE f;
	int rc;

	if (blob_path(hpath, sizeof(hpath), id) < 0)
		return -EINVAL;
	f = ss_fopen(hpath, "w");
	if (!f)
		return -EIO;
	rc = write_bytes(f, data, len);
	if (ss_fclose(f))
		rc = -EIO;
	return rc;
}

int ss_storage_blob_append(uint32_t id, const uint8_t *data, size_t len)
{
	char hpath[SS_STORAGE_PATH_MAX];
	ss_FILE f;
	int rc;

	if (blob_path(hpath, sizeof(hpath), id) < 0)
		return -EINVAL;
	f = ss_fopen(hpath, "r+");
	if (!f)
		return -ENOENT;
	rc = ss_fseek(f, 0, SEEK_END) ? -EIO : write_bytes(f, data, len);
	if (ss_fclose(f))
		rc = -EIO;
	return rc;
}

int ss_storage_blob_delete(uint32_t id)
{
	char hpath[SS_STORAGE_PATH_MAX];

	if (blob_path(hpath, sizeof(hpath), id) < 0)
		return -EINVAL;
	return ss_delete_file(hpath) < 0 ? -ENOENT : 0;
}
