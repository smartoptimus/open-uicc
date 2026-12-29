/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * BER-TLV structured EFs (ETSI TS 102 221 8.2.2.4, 11.3): RETRIEVE DATA and
 * SET DATA.
 *
 * The body of a BER-TLV EF holds its data objects back to back, DER encoded
 * (tag of 1 to 3 bytes, length of 1 to 4 bytes); the unused rest is 'FF',
 * which never starts a valid tag. Objects are located by reading their
 * headers from storage, so the file is never held in memory as a whole.
 *
 * A transfer that spans several blocks keeps its state in the tag pointer of
 * the logical channel. It is aborted by a first block on that channel, by a
 * change of the current EF (SELECT, or an SFI) and by closing the channel or
 * a reset; an aborted SET DATA removes its object (11.3.2).
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "access.h"
#include "apdu.h"
#include "command.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "fs_chg.h"
#include "fs_utils.h"
#include "sfi.h"
#include "sw.h"
#include "uicc_btlv_file.h"
#include "uicc_lchan.h"

/* P2 b8-b7 (TS 102 221 table 11.35) */
enum btlv_block {
	BLOCK_NEXT = 0,
	BLOCK_RETRANSMIT = 1,
	BLOCK_FIRST = 2,
};

/* Tag that asks RETRIEVE DATA for the list of tags in the file */
#define TAG_LIST 0x5c

/* 3 tag bytes and a length of up to '83 xx xx xx' */
#define BTLV_HDR_MAX 7

/* Chunk size used when objects are moved inside the file */
#define BTLV_MOVE_CHUNK 64

struct btlv_obj {
	size_t off;
	uint32_t tag;
	uint8_t tag_len;
	uint8_t hdr_len;
	size_t value_len;
};

/* Decode a tag that is allowed in a BER-TLV EF (TS 102 221 11.3.0):
 * primitive '80'-'9E', '9F1F'-'9F7F', '9F81XX'-'9FFFXX' and constructed
 * 'A0'-'BE', 'BF1F'-'BF7F', 'BF81XX'-'BFFFXX'.
 * \returns the tag length, or 0 if the tag is not allowed or truncated. */
static uint8_t parse_tag(const uint8_t *data, size_t len, uint32_t *tag)
{
	if (len < 1)
		return 0;
	if (data[0] >= 0x80 && data[0] <= 0xbe && data[0] != 0x9f) {
		*tag = data[0];
		return 1;
	}
	if (data[0] != 0x9f && data[0] != 0xbf)
		return 0;
	if (len < 2)
		return 0;
	if (data[1] >= 0x1f && data[1] <= 0x7f) {
		*tag = (data[0] << 8) | data[1];
		return 2;
	}
	if (data[1] >= 0x81 && len >= 3 && data[2] < 0x80) {
		*tag = (data[0] << 16) | (data[1] << 8) | data[2];
		return 3;
	}
	return 0;
}

/* Decode a DER length of 1 to 4 bytes. \returns the number of length bytes,
 * or 0 if the encoding is invalid or truncated. */
static uint8_t parse_len(const uint8_t *data, size_t len, size_t *value_len)
{
	uint8_t n, i;

	if (len < 1)
		return 0;
	if (data[0] < 0x80) {
		*value_len = data[0];
		return 1;
	}
	n = data[0] & 0x7f;
	if (n < 1 || n > 3 || len < 1u + n)
		return 0;
	*value_len = 0;
	for (i = 0; i < n; i++)
		*value_len = (*value_len << 8) | data[1 + i];
	return 1 + n;
}

/* Encode a tag of tag_len bytes */
static void put_tag(uint8_t *out, uint32_t tag, uint8_t tag_len)
{
	uint8_t i;

	for (i = 0; i < tag_len; i++)
		out[i] = tag >> (8 * (tag_len - 1 - i));
}

/* DER length encoding. \returns the number of bytes written to out (max 4) */
static uint8_t put_len(uint8_t *out, size_t len)
{
	if (len < 0x80) {
		out[0] = len;
		return 1;
	}
	if (len <= 0xff) {
		out[0] = 0x81;
		out[1] = len;
		return 2;
	}
	if (len <= 0xffff) {
		out[0] = 0x82;
		out[1] = len >> 8;
		out[2] = len;
		return 3;
	}
	out[0] = 0x83;
	out[1] = len >> 16;
	out[2] = len >> 8;
	out[3] = len;
	return 4;
}

/* Decode the header of the object at off.
 * \returns 0 for an object, 1 at the end of the objects, -EINVAL if the
 * body is corrupt. */
static int obj_at(const struct ss_list *path, size_t file_len, size_t off, struct btlv_obj *obj)
{
	uint8_t hdr[BTLV_HDR_MAX];
	struct ss_buf *buf;
	size_t n;
	uint8_t len_len;

	if (off >= file_len)
		return 1;
	n = file_len - off < sizeof(hdr) ? file_len - off : sizeof(hdr);
	buf = ss_storage_read_file(path, off, n);
	if (!buf || buf->len != n) {
		ss_buf_free(buf);
		return -EINVAL;
	}
	memcpy(hdr, buf->data, n);
	ss_buf_free(buf);

	if (hdr[0] == 0xff)
		return 1;

	obj->off = off;
	obj->tag_len = parse_tag(hdr, n, &obj->tag);
	if (!obj->tag_len)
		return -EINVAL;
	len_len = parse_len(hdr + obj->tag_len, n - obj->tag_len, &obj->value_len);
	if (!len_len)
		return -EINVAL;
	obj->hdr_len = obj->tag_len + len_len;
	if (obj->value_len > file_len - off - obj->hdr_len)
		return -EINVAL;
	return 0;
}

/* Walk the objects. Finds the object with the given tag (if tag != 0) and
 * the end of the used part of the body.
 * \returns 0 on success, -EINVAL if the body is corrupt. */
static int scan(const struct ss_list *path, size_t file_len, uint32_t tag, struct btlv_obj *found, bool *is_found,
		size_t *used_end)
{
	struct btlv_obj obj;
	size_t off = 0;
	int rc;

	*is_found = false;
	while ((rc = obj_at(path, file_len, off, &obj)) == 0) {
		if (tag && obj.tag == tag && !*is_found) {
			*found = obj;
			*is_found = true;
		}
		off += obj.hdr_len + obj.value_len;
	}
	*used_end = off;
	return rc < 0 ? rc : 0;
}

/* a size as a number of at least 2 bytes, most significant first */
static size_t put_size(uint8_t out[4], size_t v)
{
	size_t n = v > 0xffffff ? 4 : v > 0xffff ? 3 : 2, i;

	for (i = 0; i < n; i++)
		out[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
	return n;
}

struct ss_buf *ss_uicc_btlv_fcp(const struct ss_list *path, const struct ss_buf *fcp)
{
	static const uint8_t der_only = 0x01;
	size_t file_len = ss_storage_get_file_len(path), used, n;
	struct ss_buf *a, *b;
	struct btlv_obj obj;
	uint8_t v[4];
	bool found;

	if (scan(path, file_len, 0, &obj, &found, &used) < 0)
		return NULL;
	/* '80': the memory the objects take (11.1.1.4.1) */
	n = put_size(v, used);
	a = ss_storage_fcp_set(fcp, false, 0x80, v, n);
	/* 'A5': '83' the memory for the next object, tag and length included
	 * (11.1.1.4.6.4), '84' DER coding only, '85' the memory reserved for
	 * the file, all of its body (11.1.1.4.6.6) */
	n = put_size(v, file_len - used);
	b = a ? ss_storage_fcp_set(a, true, 0x83, v, n) : NULL;
	ss_buf_free(a);
	a = b ? ss_storage_fcp_set(b, true, 0x84, &der_only, 1) : NULL;
	ss_buf_free(b);
	n = put_size(v, file_len);
	b = a ? ss_storage_fcp_set(a, true, 0x85, v, n) : NULL;
	ss_buf_free(a);
	return b;
}

/* Write 'FF' over a range of the body */
static int fill_ff(const struct ss_list *path, size_t off, size_t len)
{
	static const uint8_t ff[BTLV_MOVE_CHUNK] = {
		[0 ... BTLV_MOVE_CHUNK - 1] = 0xff,
	};

	while (len) {
		size_t n = len < sizeof(ff) ? len : sizeof(ff);

		if (ss_storage_write_file(path, ff, off, n) < 0)
			return -EINVAL;
		off += n;
		len -= n;
	}
	return 0;
}

/* Remove an object: the objects behind it move to the front, and the freed
 * space at the end of the used part becomes 'FF'. */
static int obj_delete(const struct ss_list *path, const struct btlv_obj *obj, size_t used_end)
{
	size_t total = obj->hdr_len + obj->value_len;
	size_t src = obj->off + total;
	size_t dst = obj->off;

	while (src < used_end) {
		size_t n = used_end - src < BTLV_MOVE_CHUNK ? used_end - src : BTLV_MOVE_CHUNK;
		struct ss_buf *buf = ss_storage_read_file(path, src, n);
		int rc;

		if (!buf || buf->len != n) {
			ss_buf_free(buf);
			return -EINVAL;
		}
		rc = ss_storage_write_file(path, buf->data, dst, n);
		ss_buf_free(buf);
		if (rc < 0)
			return -EINVAL;
		src += n;
		dst += n;
	}
	return fill_ff(path, dst, used_end - dst);
}

/* Record a change of the current EF, so that the terminal can be told about
 * it later (REFRESH after an RFM operation). */
static void record_file_change(struct ss_apdu *apdu)
{
#ifndef CONFIG_DISABLE_SMS
	if (apdu->ctx->fs_chg_record && ss_fs_chg_add(apdu->ctx->fs_chg_filelist, &apdu->lchan->fs_path) < 0) {
		SS_LOGP(SFILE, LERROR, "file change not recorded!\n");
	}
#else
	(void)apdu;
#endif
}

static void tp_clear(struct ss_btlv_tag_pointer *tp)
{
	if (tp->path.next != NULL)
		ss_path_reset(&tp->path);
	memset(tp, 0, sizeof(*tp));
}

/*! Abort the transfer on a channel. An incomplete SET DATA removes its
 *  object (TS 102 221 11.3.2).
 *  \param[inout] lchan channel whose tag pointer is reset. */
void ss_uicc_btlv_abort(struct ss_lchan *lchan)
{
	struct ss_btlv_tag_pointer *tp = &lchan->btlv;
	struct ss_list path;
	struct btlv_obj obj;
	struct btlv_obj unused;
	size_t file_len;
	size_t used_end;
	bool found;

	if (tp->op == SS_BTLV_OP_SET && !tp->complete) {
		if (ss_fs_utils_path_select(&path, &tp->path) == 0) {
			file_len = ss_storage_get_file_len(&path);
			if (obj_at(&path, file_len, tp->obj_off, &obj) == 0 && obj.tag == tp->tag &&
			    scan(&path, file_len, 0, &unused, &found, &used_end) == 0) {
				if (obj_delete(&path, &obj, used_end) < 0) {
					SS_LOGP(SFILE, LERROR, "cannot remove incomplete data object %x\n", tp->tag);
				} else {
					SS_LOGP(SFILE, LINFO, "incomplete data object %x removed\n", tp->tag);
				}
			}
		}
		ss_path_reset(&path);
	}
	tp_clear(tp);
}

/* Abort the transfers of channels whose current EF is no longer the file of
 * their transfer. */
static void check_aborts_lchan(struct ss_lchan *lchan)
{
	if (lchan && lchan->btlv.op != SS_BTLV_OP_NONE && !ss_fs_utils_path_equals(&lchan->fs_path, &lchan->btlv.path))
		ss_uicc_btlv_abort(lchan);
}

static void check_aborts(struct ss_context *ctx)
{
	unsigned int nr;

	check_aborts_lchan(&ctx->lchan);
	for (nr = 1; nr < SS_LCHAN_MAX; nr++)
		check_aborts_lchan(ctx->lchan_ext[nr - 1]);
}

/* Whether a channel other than lchan has an unfinished transfer on the given
 * object of the current EF of lchan; the object then may not be used (11.3.1/11.3.2:
 * "conditions of use not satisfied"). */
static bool object_busy(struct ss_context *ctx, const struct ss_lchan *lchan, uint32_t tag)
{
	unsigned int nr;

	for (nr = 0; nr < SS_LCHAN_MAX; nr++) {
		const struct ss_lchan *other = nr == 0 ? &ctx->lchan : ctx->lchan_ext[nr - 1];

		if (!other || other == lchan || other->btlv.op == SS_BTLV_OP_NONE)
			continue;
		/* finished transfers do not hold the object */
		if (other->btlv.op == SS_BTLV_OP_SET ? other->btlv.complete : other->btlv.done >= other->btlv.total)
			continue;
		if (other->btlv.tag == tag && !other->btlv.tag_list &&
		    ss_fs_utils_path_equals(&other->btlv.path, &lchan->fs_path))
			return true;
	}
	return false;
}

/* Remember the current EF in the tag pointer */
static int tp_start(struct ss_lchan *lchan, enum ss_btlv_op op, uint32_t tag)
{
	struct ss_btlv_tag_pointer *tp = &lchan->btlv;

	tp_clear(tp);
	if (ss_fs_utils_path_clone(&tp->path, &lchan->fs_path) != 0) {
		tp_clear(tp);
		return -ENOMEM;
	}
	tp->op = op;
	tp->tag = tag;
	return 0;
}

/* Checks shared by RETRIEVE DATA and SET DATA: parameters, SFI, file
 * structure, life cycle and access condition. */
static int prologue(struct ss_apdu *apdu, enum btlv_block *block, enum ss_access_intention intention, size_t *file_len)
{
	struct ss_file *file;
	uint8_t sfi;
	int rc;

	if (apdu->hdr.p1 != 0x00 || (apdu->hdr.p2 >> 6) == 3 || (apdu->hdr.p2 & 0x20))
		return SS_SW_ERR_P1P2;
	*block = apdu->hdr.p2 >> 6;

	sfi = apdu->hdr.p2 & 0x1f;
	if (sfi) {
		rc = ss_sfi_resolve(&apdu->lchan->fs_path, sfi);
		if (rc < 0)
			return SS_SW_ERR_NO_EF;
		ss_fs_select(&apdu->lchan->fs_path, rc);
		ss_access_populate(apdu->lchan);
		apdu->lchan->current_record = 0;
	}

	/* A transfer whose file is no longer current is aborted */
	check_aborts(apdu->ctx);

	file = ss_get_file_from_path(&apdu->lchan->fs_path);
	if (!file || file->fcp_file_descr->type == SS_FCP_DF_OR_ADF)
		return SS_SW_ERR_NO_EF;
	if (file->fcp_file_descr->type != SS_FCP_WORKING_EF || file->fcp_file_descr->structure != SS_FCP_BTLV)
		return SS_SW_ERR_FILE_STRUCTURE;
	if (!ss_fs_utils_path_is_available(&apdu->lchan->fs_path))
		return SS_SW_ERR_DATA_INVALIDATED;
	if (!ss_access_check_command(apdu, intention))
		return SS_SW_ERR_SECURITY_STATUS;

	*file_len = ss_storage_get_file_len(&apdu->lchan->fs_path);
	return 0;
}

/* The tags of the top level objects one after the other: the bytes [start,
 * start + len) of them into out (NULL: none), their number of bytes to
 * *tags_len */
static int tags_chunk(const struct ss_list *path, size_t file_len, size_t start, size_t len, uint8_t *out,
		      size_t *tags_len)
{
	struct btlv_obj obj;
	size_t off = 0;
	size_t pos = 0;
	int rc;

	while ((rc = obj_at(path, file_len, off, &obj)) == 0) {
		uint8_t tag[3];
		uint8_t i;

		put_tag(tag, obj.tag, obj.tag_len);
		for (i = 0; i < obj.tag_len; i++, pos++) {
			if (out && pos >= start && pos < start + len)
				out[pos - start] = tag[i];
		}
		off += obj.hdr_len + obj.value_len;
	}
	*tags_len = pos;
	return rc < 0 ? rc : 0;
}

/* Copy the bytes [start, start + len) of the tag list TLV into out (NULL:
 * none): tag '5C', its length (DER) and the tags as value (TS 102 221
 * 11.3.0, "the value part of this TLV contains the concatenation of all
 * top level tags"); its length to *list_len */
static int tag_list_chunk(const struct ss_list *path, size_t file_len, size_t start, size_t len, uint8_t *out,
			  size_t *list_len)
{
	uint8_t hdr[BTLV_HDR_MAX];
	size_t tags_len, hl, i;

	if (tags_chunk(path, file_len, 0, 0, NULL, &tags_len) < 0)
		return -1;
	hdr[0] = TAG_LIST;
	hl = 1 + put_len(hdr + 1, tags_len);
	*list_len = hl + tags_len;
	if (!out)
		return 0;
	for (i = 0; i < hl; i++) {
		if (i >= start && i < start + len)
			out[i - start] = hdr[i];
	}
	if (start + len <= hl)
		return 0;
	if (start >= hl)
		return tags_chunk(path, file_len, start - hl, len, out, &tags_len);
	return tags_chunk(path, file_len, 0, start + len - hl, out + (hl - start), &tags_len);
}

/* Deliver the next block of a RETRIEVE DATA transfer */
static int retrieve_block(struct ss_apdu *apdu, size_t file_len)
{
	struct ss_btlv_tag_pointer *tp = &apdu->lchan->btlv;
	size_t max = apdu->le && apdu->le < sizeof(apdu->rsp) ? apdu->le : sizeof(apdu->rsp);
	size_t n = tp->total - tp->done < max ? tp->total - tp->done : max;
	size_t list_len;

	if (tp->tag_list) {
		if (tag_list_chunk(&apdu->lchan->fs_path, file_len, tp->done, n, apdu->rsp, &list_len) < 0)
			return SS_SW_ERR_MEMORY;
	} else if (n) {
		struct ss_buf *buf = ss_storage_read_file(&apdu->lchan->fs_path, tp->obj_off + tp->done, n);

		if (!buf || buf->len != n) {
			ss_buf_free(buf);
			return SS_SW_ERR_MEMORY;
		}
		memcpy(apdu->rsp, buf->data, n);
		ss_buf_free(buf);
	}
	apdu->rsp_len = n;
	tp->last_start = tp->done;
	tp->done += n;

	return tp->done < tp->total ? SS_SW_WARN_MORE_DATA : 0;
}

static int retrieve_data(struct ss_apdu *apdu)
{
	struct ss_btlv_tag_pointer *tp = &apdu->lchan->btlv;
	enum btlv_block block;
	struct btlv_obj obj;
	size_t file_len;
	size_t used_end;
	size_t list_len;
	uint32_t tag;
	uint8_t tag_len;
	bool found;
	int rc;

	rc = prologue(apdu, &block, SS_ACCESS_INTENTION_EF_READ, &file_len);
	if (rc)
		return rc;

	switch (block) {
	case BLOCK_FIRST:
		if (apdu->lc == 0)
			return SS_SW_ERR_LENGTH;
		if (apdu->lc == 1 && apdu->cmd[0] == TAG_LIST) {
			tag = TAG_LIST;
		} else {
			tag_len = parse_tag(apdu->cmd, apdu->lc, &tag);
			if (!tag_len || tag_len != apdu->lc)
				return SS_SW_ERR_DATA;
			if (object_busy(apdu->ctx, apdu->lchan, tag))
				return SS_SW_ERR_CONDITIONS;
		}

		/* A successful first block aborts any transfer of this channel; an
		 * error changes nothing (11.3.0) */
		if (tag != TAG_LIST) {
			if (scan(&apdu->lchan->fs_path, file_len, tag, &obj, &found, &used_end) < 0)
				return SS_SW_ERR_MEMORY;
			if (!found)
				return SS_SW_ERR_REF_NOT_FOUND;
		}
		ss_uicc_btlv_abort(apdu->lchan);

		if (tag == TAG_LIST) {
			if (tag_list_chunk(&apdu->lchan->fs_path, file_len, 0, 0, NULL, &list_len) < 0)
				return SS_SW_ERR_MEMORY;
			if (tp_start(apdu->lchan, SS_BTLV_OP_RETRIEVE, tag) < 0)
				return SS_SW_ERR_MEMORY;
			tp->tag_list = true;
			tp->total = list_len;
		} else {
			/* again: an aborted SET DATA may have moved the objects */
			if (scan(&apdu->lchan->fs_path, file_len, tag, &obj, &found, &used_end) < 0)
				return SS_SW_ERR_MEMORY;
			if (!found)
				return SS_SW_ERR_REF_NOT_FOUND;
			if (tp_start(apdu->lchan, SS_BTLV_OP_RETRIEVE, tag) < 0)
				return SS_SW_ERR_MEMORY;
			tp->obj_off = obj.off;
			tp->total = obj.hdr_len + obj.value_len;
		}
		return retrieve_block(apdu, file_len);
	case BLOCK_NEXT:
		if (tp->op != SS_BTLV_OP_RETRIEVE || tp->done >= tp->total)
			return SS_SW_ERR_P1P2_INCORRECT;
		return retrieve_block(apdu, file_len);
	case BLOCK_RETRANSMIT:
		if (tp->op != SS_BTLV_OP_RETRIEVE || tp->done == 0)
			return SS_SW_ERR_P1P2_INCORRECT;
		if (tp->last_error)
			return SS_SW_ERR_CONDITIONS;
		tp->done = tp->last_start;
		return retrieve_block(apdu, file_len);
	}

	return SS_SW_ERR_P1P2;
}

/* Store value bytes of a SET DATA transfer */
static int set_value(struct ss_apdu *apdu, const uint8_t *data, size_t len)
{
	struct ss_btlv_tag_pointer *tp = &apdu->lchan->btlv;
	struct btlv_obj obj;
	size_t file_len = ss_storage_get_file_len(&apdu->lchan->fs_path);

	if (tp->done + len > tp->total)
		return SS_SW_ERR_LENGTH;
	if (obj_at(&apdu->lchan->fs_path, file_len, tp->obj_off, &obj) != 0 || obj.tag != tp->tag)
		return SS_SW_ERR_MEMORY;
	if (len && ss_storage_write_file(&apdu->lchan->fs_path, data, tp->obj_off + obj.hdr_len + tp->done, len) < 0)
		return SS_SW_ERR_MEMORY;

	tp->last_start = tp->done;
	tp->done += len;
	if (tp->done < tp->total)
		return SS_SW_WARN_DATA_EXPECTED;

	/* The object is complete; the tag pointer stays on it */
	tp->complete = true;
	return 0;
}

static int set_data(struct ss_apdu *apdu)
{
	struct ss_btlv_tag_pointer *tp = &apdu->lchan->btlv;
	enum btlv_block block;
	struct btlv_obj old;
	uint8_t hdr[BTLV_HDR_MAX];
	size_t file_len;
	size_t used_end;
	size_t value_len;
	size_t new_total;
	size_t rx_value_part;
	uint32_t tag;
	uint8_t tag_len;
	uint8_t rx_len_len;
	uint8_t len_len;
	bool found;
	int rc;

	rc = prologue(apdu, &block, SS_ACCESS_INTENTION_EF_UPDATE_ERASE, &file_len);
	if (rc)
		return rc;

	switch (block) {
	case BLOCK_FIRST:
		tag_len = parse_tag(apdu->cmd, apdu->lc, &tag);
		if (!tag_len)
			return SS_SW_ERR_DATA;
		if (object_busy(apdu->ctx, apdu->lchan, tag))
			return SS_SW_ERR_CONDITIONS;

		if (apdu->lc == tag_len) {
			/* Tag only: delete the object; a missing object is fine */
			ss_uicc_btlv_abort(apdu->lchan);
			if (scan(&apdu->lchan->fs_path, file_len, tag, &old, &found, &used_end) < 0)
				return SS_SW_ERR_MEMORY;
			if (found && obj_delete(&apdu->lchan->fs_path, &old, used_end) < 0)
				return SS_SW_ERR_MEMORY;
			if (found)
				record_file_change(apdu);
			return 0;
		}

		rx_len_len = parse_len(apdu->cmd + tag_len, apdu->lc - tag_len, &value_len);
		if (!rx_len_len)
			return SS_SW_ERR_DATA;
		rx_value_part = apdu->lc - tag_len - rx_len_len;
		if (rx_value_part > value_len)
			return SS_SW_ERR_LENGTH;

		/* The new object must fit, counting the space of the object it
		 * replaces; nothing changes if it does not. */
		ss_uicc_btlv_abort(apdu->lchan);
		if (scan(&apdu->lchan->fs_path, file_len, tag, &old, &found, &used_end) < 0)
			return SS_SW_ERR_MEMORY;
		/* stored with the shortest length encoding */
		new_total = tag_len + put_len(hdr + tag_len, value_len) + value_len;
		if (new_total > file_len - used_end + (found ? old.hdr_len + old.value_len : 0))
			return SS_SW_ERR_NO_SPACE;

		if (found) {
			if (obj_delete(&apdu->lchan->fs_path, &old, used_end) < 0)
				return SS_SW_ERR_MEMORY;
			used_end -= old.hdr_len + old.value_len;
		}

		/* Header first; value bytes not received yet stay 'FF' */
		put_tag(hdr, tag, tag_len);
		len_len = put_len(hdr + tag_len, value_len);
		if (ss_storage_write_file(&apdu->lchan->fs_path, hdr, used_end, tag_len + len_len) < 0)
			return SS_SW_ERR_MEMORY;

		if (tp_start(apdu->lchan, SS_BTLV_OP_SET, tag) < 0)
			return SS_SW_ERR_MEMORY;
		tp->obj_off = used_end;
		tp->total = value_len;
		record_file_change(apdu);
		return set_value(apdu, apdu->cmd + tag_len + rx_len_len, rx_value_part);
	case BLOCK_NEXT:
		if (tp->op != SS_BTLV_OP_SET || tp->complete)
			return SS_SW_ERR_P1P2_INCORRECT;
		return set_value(apdu, apdu->cmd, apdu->lc);
	case BLOCK_RETRANSMIT:
		if (tp->op != SS_BTLV_OP_SET || tp->done == 0)
			return SS_SW_ERR_P1P2_INCORRECT;
		if (tp->last_error)
			return SS_SW_ERR_CONDITIONS;
		tp->done = tp->last_start;
		tp->complete = false;
		return set_value(apdu, apdu->cmd, apdu->lc);
	}

	return SS_SW_ERR_P1P2;
}

/* Remember whether the command failed, for "retransmit previous block" */
static int finish(struct ss_apdu *apdu, int rc)
{
	apdu->lchan->btlv.last_error = !(rc == 0 || rc == SS_SW_WARN_MORE_DATA || rc == SS_SW_WARN_DATA_EXPECTED);
	if (apdu->lchan->btlv.last_error) {
		apdu->le = 0;
		apdu->rsp_len = 0;
	}
	return rc;
}

/*! RETRIEVE DATA (TS 102 221 Section 11.3.1) */
int ss_uicc_btlv_cmd_retrieve_data(struct ss_apdu *apdu)
{
	return finish(apdu, retrieve_data(apdu));
}

/*! SET DATA (TS 102 221 Section 11.3.2) */
int ss_uicc_btlv_cmd_set_data(struct ss_apdu *apdu)
{
	return finish(apdu, set_data(apdu));
}

/*! Command case of RETRIEVE DATA: the first block carries a tag (case 4),
 *  next and retransmitted blocks carry no data (case 2). */
enum ss_command_case ss_uicc_btlv_retrieve_case(const struct ss_apdu *apdu)
{
	return (apdu->hdr.p2 >> 6) == BLOCK_FIRST ? SS_COMMAND_CASE_4 : SS_COMMAND_CASE_2;
}

int ss_uicc_btlv_prepare_resize(struct ss_apdu *apdu, size_t new_len, bool delete_all)
{
	const struct ss_list *path = &apdu->lchan->fs_path;
	size_t file_len = ss_storage_get_file_len(path);
	struct btlv_obj unused;
	size_t used_end;
	unsigned int nr;
	bool found;

	if (scan(path, file_len, 0, &unused, &found, &used_end) < 0)
		return SS_SW_ERR_MEMORY;
	if (new_len >= used_end)
		return 0;
	if (!delete_all)
		return SS_SW_ERR_CONDITIONS;

	/* the tag pointers of this file become undefined */
	for (nr = 0; nr < SS_LCHAN_MAX; nr++) {
		struct ss_lchan *l = nr == 0 ? &apdu->ctx->lchan : apdu->ctx->lchan_ext[nr - 1];

		if (l && l->btlv.op != SS_BTLV_OP_NONE && ss_fs_utils_path_equals(path, &l->btlv.path))
			ss_uicc_btlv_abort(l);
	}
	if (fill_ff(path, 0, used_end) < 0)
		return SS_SW_ERR_MEMORY;
	SS_LOGP(SFILE, LINFO, "all data objects deleted for RESIZE FILE\n");
	return 0;
}
