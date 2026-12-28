/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Administrative commands, ETSI TS 102 222 V15.0.0 section 6.
 *
 * On failure a command may leave the channel's path changed; the dispatcher
 * (softsim.c) restores the previous path for every unsuccessful command.
 *
 * Filling ('C1') and repeat ('C2') patterns in 'A5' initialize new EFs and
 * the space that RESIZE FILE adds (6.3.1, 6.10.1); without them it is 'FF'.
 * A DF has no memory budget, so resizing it only stores the new total size
 * ('81'). RESIZE FILE changes the file in place: content that stays is never
 * rewritten (only a port without ss_truncate() falls back to rewriting the
 * file when it shrinks).
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "access.h"
#include "apdu.h"
#include "btlv.h"
#include "df_name.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sfi.h"
#include "sw.h"
#include "uicc_admin.h"
#include "uicc_btlv_file.h"
#include "uicc_ins.h"
#include "uicc_lchan.h"

#define FID_MF 0x3F00
#define FID_CURRENT_ADF 0x7FFF
#define FID_RESERVED_3FFF 0x3FFF
#define FID_RESERVED_FFFF 0xFFFF

/* LCSI values (TS 102 221 table 11.6) */
#define LCSI_TERMINATED 0x0C

/* RESIZE FILE P1 for BER-TLV EFs (table 16A) */
#define RESIZE_MODE_0 0x00
#define RESIZE_MODE_1 0x01

static struct ss_file *tip(const struct ss_apdu *apdu)
{
	return ss_get_file_from_path(&apdu->lchan->fs_path);
}

static bool is_df(const struct ss_file *file)
{
	return file && file->fcp_file_descr && file->fcp_file_descr->type == SS_FCP_DF_OR_ADF;
}

static bool is_record_file(const struct ss_fcp_file_descr *fd)
{
	return fd->structure == SS_FCP_LINEAR_FIXED || fd->structure == SS_FCP_CYCLIC;
}

/* Make the current DF the tip (an EF at the tip is dropped) */
static void to_current_df(struct ss_apdu *apdu)
{
	struct ss_file *file = tip(apdu);

	if (file && !is_df(file))
		ss_fs_select_parent(&apdu->lchan->fs_path);
}

/* Access check on the tip, loading its rule first */
static bool allowed(struct ss_apdu *apdu, enum ss_access_intention intention)
{
	if (tip(apdu))
		ss_access_populate(apdu->lchan);
	return ss_access_check_command(apdu, intention);
}

/* ============================== patterns ============================== */

/* Tags in the proprietary template 'A5' (TS 102 222 6.3.1) */
#define TAG_PROPRIETARY 0xA5
#define TAG_FILLING_PATTERN 0xC1
#define TAG_REPEAT_PATTERN 0xC2
#define TAG_MAX_FILE_SIZE 0x86

struct pattern {
	const uint8_t *data;
	size_t len;
	bool repeat; /* 'C2'; else 'C1' */
};

/* The pattern in the 'A5' of an FCP list, if any; -EINVAL if both or an
 * empty one are given */
static int find_pattern(const struct ss_list *fcp, struct pattern *p, bool *present)
{
	struct ber_tlv_ie *a5 = ss_btlv_get_ie(fcp, TAG_PROPRIETARY);
	struct ber_tlv_ie *c1 = (a5 && a5->nested) ? ss_btlv_get_ie(a5->nested, TAG_FILLING_PATTERN) : NULL;
	struct ber_tlv_ie *c2 = (a5 && a5->nested) ? ss_btlv_get_ie(a5->nested, TAG_REPEAT_PATTERN) : NULL;
	struct ber_tlv_ie *ie = c1 ? c1 : c2;

	*present = false;
	if (c1 && c2)
		return -EINVAL;
	if (!ie)
		return 0;
	if (!ie->value || ie->value->len == 0)
		return -EINVAL;
	p->data = ie->value->data;
	p->len = ie->value->len;
	p->repeat = ie == c2;
	*present = true;
	return 0;
}

/* Byte i of an area filled with a pattern: 'C1' gives its bytes, then its
 * last byte for the rest; 'C2' repeats it */
static uint8_t pattern_byte(const struct pattern *p, size_t i)
{
	if (p->repeat)
		return p->data[i % p->len];
	return p->data[i < p->len ? i : p->len - 1];
}

/* Write a pattern over len bytes at off of the file at the tip */
static int fill_area(const struct ss_list *path, size_t off, size_t len, const struct pattern *p)
{
	uint8_t chunk[64];
	size_t done = 0;

	while (done < len) {
		size_t n = len - done < sizeof(chunk) ? len - done : sizeof(chunk);
		size_t i;

		for (i = 0; i < n; i++)
			chunk[i] = pattern_byte(p, done + i);
		if (ss_storage_write_file(path, chunk, off + done, n) < 0)
			return -EIO;
		done += n;
	}
	return 0;
}

/* Fill new space: bytes [first, end) of a transparent EF, or records first+1
 * to end of a record EF (the pattern starts again in each record) */
static int fill_new_space(const struct ss_list *path, const struct ss_fcp_file_descr *fd, size_t first, size_t end,
			  const struct pattern *p)
{
	size_t rec;

	if (!is_record_file(fd))
		return fill_area(path, first, end - first, p);
	for (rec = first; rec < end; rec++) {
		if (fill_area(path, rec * fd->record_len, fd->record_len, p) < 0)
			return -EIO;
	}
	return 0;
}

/* =========================== CREATE FILE ============================== */

/* A record file may be given with a 4-byte file descriptor without the
 * number of records; it is completed from the file size ('80'). Returns 0
 * and the decoded descriptor, -EINVAL. */
static int complete_fd(struct ber_tlv_ie *fd_ie, const struct ss_list *fcp, struct ss_fcp_file_descr *fd)
{
	struct ber_tlv_ie *size_ie;
	struct ss_buf *full;
	uint32_t size, n;

	if (ss_fcp_dec_file_descr(fd, fd_ie->value) == 0)
		return 0;
	size_ie = ss_btlv_get_ie_minlen(fcp, TS_102_221_IEI_FCP_FILE_SIZE, 1);
	if (fd_ie->value->len != 4 || !size_ie)
		return -EINVAL;

	full = ss_buf_alloc(5);
	memcpy(full->data, fd_ie->value->data, 4);
	full->data[4] = 0;
	if (ss_fcp_dec_file_descr(fd, full) < 0 || !is_record_file(fd) || fd->record_len == 0) {
		ss_buf_free(full);
		return -EINVAL;
	}
	size = ss_uint32_from_array(size_ie->value->data, size_ie->value->len);
	n = size / fd->record_len;
	full->data[4] = (uint8_t)(n > 254 ? 254 : n);
	fd->number_of_records = full->data[4];
	ss_buf_free(fd_ie->value);
	fd_ie->value = full;
	SS_LOGP(SADMIN, LINFO, "4-byte file descriptor completed: %s\n", ss_hexdump(full->data, full->len));
	return 0;
}

/* Check the content of an FCP template for CREATE FILE (TS 102 222 6.3);
 * returns 0 and the file descriptor and FID, or -EINVAL */
static int check_create_fcp(struct ss_list *fcp, struct ss_fcp_file_descr *fd, uint16_t *fid)
{
	struct ber_tlv_ie *fd_ie, *fid_ie;

	fd_ie = ss_btlv_get_ie_minlen(fcp, TS_102_221_IEI_FCP_FILE_DESCR, 2);
	if (!fd_ie || complete_fd(fd_ie, fcp, fd) < 0) {
		SS_LOGP(SADMIN, LERROR, "CREATE FILE: no valid file descriptor\n");
		return -EINVAL;
	}
	fid_ie = ss_btlv_get_ie(fcp, TS_102_221_IEI_FCP_FILE_ID);
	if (!fid_ie || !fid_ie->value || fid_ie->value->len != 2) {
		SS_LOGP(SADMIN, LERROR, "CREATE FILE: no 2-byte FID\n");
		return -EINVAL;
	}
	*fid = (uint16_t)ss_uint32_from_array(fid_ie->value->data, 2);
	if (*fid == FID_MF || *fid == FID_CURRENT_ADF || *fid == FID_RESERVED_3FFF || *fid == FID_RESERVED_FFFF) {
		SS_LOGP(SADMIN, LERROR, "CREATE FILE: reserved FID %04x\n", *fid);
		return -EINVAL;
	}
	if (!ss_btlv_get_ie_minlen(fcp, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, 1)) {
		SS_LOGP(SADMIN, LERROR, "CREATE FILE: no life cycle status\n");
		return -EINVAL;
	}
	{
		struct pattern p;
		bool present;

		if (find_pattern(fcp, &p, &present) < 0) {
			SS_LOGP(SADMIN, LERROR, "CREATE FILE: invalid filling or repeat pattern\n");
			return -EINVAL;
		}
	}
	/* security attributes: exactly one of '8C' (compact), 'AB' (expanded)
	 * and '8B' (referenced) (TS 102 222 6.3) */
	if (!!ss_btlv_get_ie(fcp, TS_102_221_IEI_FCP_SEC_ATTR_8C) +
		    !!ss_btlv_get_ie(fcp, TS_102_221_IEI_FCP_SEC_ATTR_AB) +
		    !!ss_btlv_get_ie(fcp, TS_102_221_IEI_FCP_SEC_ATTR_8B) !=
	    1) {
		SS_LOGP(SADMIN, LERROR, "CREATE FILE: not exactly one of the security attributes '8C', 'AB', '8B'\n");
		return -EINVAL;
	}

	switch (fd->type) {
	case SS_FCP_DF_OR_ADF:
		return 0;
	case SS_FCP_WORKING_EF:
		if (!ss_btlv_get_ie_minlen(fcp, TS_102_221_IEI_FCP_FILE_SIZE, 1)) {
			SS_LOGP(SADMIN, LERROR, "CREATE FILE: EF without file size\n");
			return -EINVAL;
		}
		switch (fd->structure) {
		case SS_FCP_TRANSPARENT:
		case SS_FCP_BTLV:
			return 0;
		case SS_FCP_LINEAR_FIXED:
		case SS_FCP_CYCLIC:
			if (fd->record_len == 0 || fd->number_of_records == 0) {
				SS_LOGP(SADMIN, LERROR, "CREATE FILE: record file without records\n");
				return -EINVAL;
			}
			return 0;
		default:
			break;
		}
		break;
	default:
		break;
	}
	SS_LOGP(SADMIN, LERROR, "CREATE FILE: unsupported file type %u or structure %u\n", fd->type, fd->structure);
	return -EINVAL;
}

/* File body sharing (storage.c): CREATE FILE of a link EF has the file
 * mirroring object '91' in 'A5', with '9A' the AID of an ADF (else the MF)
 * and '9B' the path of the data EF from it (not beginning with the MF).
 * The link EF gets the structure and size of the data EF (its own '82'
 * record length and '80' are not used) and its path from the MF in '93'.
 * The data EF must be an EF of the same type and structure, no link EF, no
 * EF.DIR or EF.ARR; a link EF is no EF.ARR. fcp is the FCP as given (the
 * card's own '92' and '93' removed); *out the FCP to create, or NULL for an
 * EF of its own. Returns 0, or -EINVAL. */
#define TAG_MIRROR 0x91
#define TAG_MIRROR_AID 0x9A
#define TAG_MIRROR_PATH 0x9B

static bool is_arr_or_dir(uint32_t fid)
{
	return fid == 0x2F06 || fid == 0x6F06 || fid == 0x2F00;
}

static int resolve_link(const struct ss_buf *fcp, struct ss_list *tmpl, struct ss_buf **out)
{
	struct ber_tlv_ie *a5 = ss_btlv_get_ie(tmpl, TAG_PROPRIETARY);
	struct ber_tlv_ie *mirror = a5 && a5->nested ? ss_btlv_get_ie(a5->nested, TAG_MIRROR) : NULL;
	struct ber_tlv_ie *fd_ie = ss_btlv_get_ie_minlen(tmpl, TS_102_221_IEI_FCP_FILE_DESCR, 2);
	struct ber_tlv_ie *fid_ie = ss_btlv_get_ie_minlen(tmpl, TS_102_221_IEI_FCP_FILE_ID, 2);
	const uint8_t *aid = NULL, *rel = NULL, *v;
	size_t aid_len = 0, rel_len = 0, i, n;
	uint8_t abs[2 * SS_STORAGE_LINK_MAX], size[2];
	size_t abs_len = 0;
	struct ss_buf descr = { NULL, 0 }, *a = NULL, *b = NULL;
	struct ss_file *t;
	struct ss_list path;
	int rc = -EINVAL;

	*out = NULL;
	if (!mirror)
		return 0;
	if (!mirror->value || !fd_ie || !fid_ie)
		return -EINVAL;
	/* '9A' (optional) and '9B' */
	v = mirror->value->data;
	n = mirror->value->len;
	for (i = 0; i + 2 <= n && i + 2 + v[i + 1] <= n; i += 2 + v[i + 1]) {
		if (v[i] == TAG_MIRROR_AID) {
			aid = v + i + 2;
			aid_len = v[i + 1];
		} else if (v[i] == TAG_MIRROR_PATH) {
			rel = v + i + 2;
			rel_len = v[i + 1];
		}
	}
	if (i != n || !rel || rel_len < 2 || rel_len % 2 || (rel[0] == 0x3F && rel[1] == 0x00) ||
	    (fd_ie->value->data[0] & 0x38) == 0x38 || is_arr_or_dir(ss_uint32_from_array(fid_ie->value->data, 2)))
		return -EINVAL;

	/* the data EF: from the ADF of the AID or from the MF, one level at a
	 * time */
	ss_fs_init(&path);
	if (aid) {
		int fid = ss_df_name_resolve(&path, aid, aid_len);

		if (fid < 0 || ss_fs_select(&path, (uint32_t)fid) < 0)
			goto out;
	}
	for (i = 0; i < rel_len; i += 2) {
		uint16_t fid = (uint16_t)(rel[i] << 8 | rel[i + 1]);
		const struct ss_file *f;
		size_t before = 0, after = 0;

		SS_LIST_FOR_EACH(&path, f, const struct ss_file, list)
			before++;
		if (ss_fs_select(&path, fid) < 0)
			goto out;
		SS_LIST_FOR_EACH(&path, f, const struct ss_file, list)
			after++;
		if (after != before + 1 || ss_get_file_from_path(&path)->fid != fid)
			goto out;
	}
	/* an EF, no link EF, no EF.ARR or EF.DIR, of the same type and
	 * structure */
	t = ss_get_file_from_path(&path);
	if (!t || is_df(t) || !t->fcp_file_descr || !t->fci || is_arr_or_dir(t->fid) ||
	    t->fcp_file_descr->structure == SS_FCP_BTLV ||
	    ss_fcp_get_tag_min_len(t->fci, TS_102_221_IEI_FCP_FILE_DESCR, 2, &descr) < 0 ||
	    (descr.data[0] & 0x3F) != (fd_ie->value->data[0] & 0x3F))
		goto out;
	{
		uint16_t fids[SS_STORAGE_LINK_MAX];
		size_t m;

		if (ss_storage_link_of(t->fci, fids, &m) != 0)
			goto out;
	}
	/* its path from the MF */
	{
		const struct ss_file *f;
		bool first = true;

		SS_LIST_FOR_EACH(&path, f, const struct ss_file, list) {
			if (first) {
				first = false;
				continue;
			}
			if (abs_len + 2 > sizeof(abs))
				goto out;
			abs[abs_len++] = (uint8_t)(f->fid >> 8);
			abs[abs_len++] = (uint8_t)f->fid;
		}
	}
	size[0] = (uint8_t)(ss_storage_get_file_len(&path) >> 8);
	size[1] = (uint8_t)ss_storage_get_file_len(&path);
	a = ss_storage_fcp_set(fcp, false, TS_102_221_IEI_FCP_FILE_DESCR, descr.data, descr.len);
	b = a ? ss_storage_fcp_set(a, false, TS_102_221_IEI_FCP_FILE_SIZE, size, sizeof(size)) : NULL;
	*out = b ? ss_storage_fcp_set(b, true, SS_STORAGE_TAG_LINK_PATH, abs, abs_len) : NULL;
	rc = *out ? 0 : -EINVAL;
out:
	if (rc < 0)
		SS_LOGP(SADMIN, LERROR, "CREATE FILE: the link names no data EF it can share\n");
	ss_buf_free(a);
	ss_buf_free(b);
	ss_path_reset(&path);
	return rc;
}

/* True if the current DF has a child fid */
static bool child_exists(const struct ss_apdu *apdu, uint16_t fid)
{
	struct ss_list probe;
	bool exists;

	if (ss_fs_utils_path_clone(&probe, &apdu->lchan->fs_path) < 0)
		return true; /* fail safe: do not overwrite */
	exists = ss_fs_select(&probe, fid) == 0;
	ss_path_reset(&probe);
	return exists;
}

int ss_uicc_admin_cmd_create_file(struct ss_apdu *apdu)
{
	struct ss_list *decoded;
	struct ber_tlv_ie *tmpl;
	struct ss_fcp_file_descr fd;
	struct ss_buf *fcp;
	bool is_link = false;
	uint16_t fid;
	int rc, sw;

	apdu->lchan->current_record = 0;
	if (apdu->hdr.p1 != 0 || apdu->hdr.p2 != 0)
		return SS_SW_ERR_P1P2;

	decoded = ss_btlv_decode(apdu->cmd, apdu->lc, ss_fcp_get_descr());
	tmpl = ss_btlv_get_ie(decoded, TS_102_221_IEI_FCP_TMPL);
	if (!tmpl || tmpl->padded || !tmpl->nested) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	/* the card's own objects of file body sharing are not given; a link EF
	 * gets those of its data EF */
	{
		struct ss_buf *given = ss_btlv_encode_to_ss_buf(decoded), *x, *y, *linked;

		x = given ? ss_storage_fcp_set(given, true, SS_STORAGE_TAG_LINK_PATH, NULL, 0) : NULL;
		y = x ? ss_storage_fcp_set(x, true, SS_STORAGE_TAG_LINK_STATE, NULL, 0) : NULL;
		ss_buf_free(given);
		ss_buf_free(x);
		if (!y || resolve_link(y, tmpl->nested, &linked) < 0) {
			ss_buf_free(y);
			sw = SS_SW_ERR_DATA;
			goto out;
		}
		ss_btlv_free(decoded);
		decoded = ss_btlv_decode(linked ? linked->data : y->data, linked ? linked->len : y->len,
					 ss_fcp_get_descr());
		is_link = linked != NULL;
		ss_buf_free(linked);
		ss_buf_free(y);
		tmpl = ss_btlv_get_ie(decoded, TS_102_221_IEI_FCP_TMPL);
	}
	if (!tmpl || tmpl->padded || !tmpl->nested || check_create_fcp(tmpl->nested, &fd, &fid) < 0) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	ss_btlv_dump(decoded, 0, SADMIN, LDEBUG);

	to_current_df(apdu);
	if (!allowed(apdu, fd.type == SS_FCP_DF_OR_ADF ? SS_ACCESS_INTENTION_DF_CREATE_DF :
							 SS_ACCESS_INTENTION_DF_CREATE_EF)) {
		sw = SS_SW_ERR_SECURITY_STATUS;
		goto out;
	}
	if (child_exists(apdu, fid)) {
		sw = SS_SW_ERR_FILE_EXISTS;
		goto out;
	}

	/* store the FCP as checked (with a completed file descriptor) */
	fcp = ss_btlv_encode_to_ss_buf(decoded);
	rc = ss_fs_create(&apdu->lchan->fs_path, fcp->data, fcp->len);
	ss_buf_free(fcp);
	if (rc < 0) {
		/* the FID of a data EF deleted logically is still taken */
		sw = rc == -EEXIST ? SS_SW_ERR_FILE_EXISTS : SS_SW_ERR_MEMORY;
		goto out;
	}

	/* the new file becomes the current file */
	if (ss_fs_select(&apdu->lchan->fs_path, fid) < 0) {
		ss_fs_delete_child(&apdu->lchan->fs_path, fid);
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	if (fd.type == SS_FCP_DF_OR_ADF) {
		rc = (ss_sfi_create(&apdu->lchan->fs_path) < 0 || ss_df_name_update(&apdu->lchan->fs_path) < 0) ? -1 :
														  0;
	} else {
		struct pattern p;
		bool present;

		rc = ss_sfi_update(&apdu->lchan->fs_path);
		/* one more link EF for the data EF */
		if (rc == 0 && is_link && ss_storage_link_adjust(&apdu->lchan->fs_path, 1) < 0)
			rc = -1;
		/* initial content from a pattern (not for BER-TLV EFs) */
		find_pattern(tmpl->nested, &p, &present);
		if (rc == 0 && present && fd.structure != SS_FCP_BTLV)
			rc = fill_new_space(&apdu->lchan->fs_path, &fd, 0,
					    is_record_file(&fd) ? fd.number_of_records :
								  ss_storage_get_file_len(&apdu->lchan->fs_path),
					    &p);
	}
	if (rc < 0) {
		ss_storage_delete(&apdu->lchan->fs_path);
		ss_fs_select_parent(&apdu->lchan->fs_path);
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	/* the new file is the current file, with its access rule */
	ss_access_populate(apdu->lchan);
	SS_LOGP(SADMIN, LINFO, "created %s\n", ss_fs_utils_dump_path(&apdu->lchan->fs_path));
	sw = 0;
out:
	ss_btlv_free(decoded);
	return sw;
}

/* =========================== DELETE FILE ============================== */

int ss_uicc_admin_cmd_delete_file(struct ss_apdu *apdu)
{
	uint16_t fid;

	if (apdu->hdr.p1 != 0 || apdu->hdr.p2 != 0)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != 2)
		return SS_SW_ERR_LENGTH;
	fid = (uint16_t)ss_uint32_from_array(apdu->cmd, 2);
	if (fid == FID_MF)
		return SS_SW_ERR_CONDITIONS;

	/* TS 102 222 6.4.1: the access condition DELETE FILE (self) of the
	 * file decides, not the one of the parent */
	to_current_df(apdu);
	/* the current DF itself, or one of its children */
	if (tip(apdu)->fid != fid && ss_fs_select(&apdu->lchan->fs_path, fid) < 0)
		return SS_SW_ERR_FILE_NOT_FOUND;
	if (!allowed(apdu, SS_ACCESS_INTENTION_EFDF_DELETE_FILE_SELF))
		return SS_SW_ERR_SECURITY_STATUS;
	/* a DF with data EFs that link EFs elsewhere use is kept */
	if (is_df(tip(apdu)) && ss_storage_df_has_links(&apdu->lchan->fs_path))
		return SS_SW_ERR_CONDITIONS;
	if (ss_storage_delete(&apdu->lchan->fs_path) < 0)
		return SS_SW_ERR_MEMORY;
	ss_fs_select_parent(&apdu->lchan->fs_path);
	apdu->lchan->current_record = 0;
	SS_LOGP(SADMIN, LINFO, "deleted %04x\n", fid);
	return 0;
}

/* ============================ TERMINATE =============================== */

/* Put the file at the tip into the termination state (irreversible) */
static int terminate_tip(struct ss_apdu *apdu)
{
	struct ss_file *file = tip(apdu);
	struct ss_buf lcsi;
	uint8_t terminated = LCSI_TERMINATED;
	struct ss_buf value = { .data = &terminated, .len = 1 };

	if (!allowed(apdu, SS_ACCESS_INTENTION_EFDF_TERMINATE_CARD_OR_DF))
		return SS_SW_ERR_SECURITY_STATUS;

	if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, 1, &lcsi) == 0)
		lcsi.data[0] = LCSI_TERMINATED;
	else if (ss_fcp_add_ie(file, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, &value) < 0)
		return SS_SW_ERR_MEMORY;
	if (ss_storage_update_def(&apdu->lchan->fs_path) < 0)
		return SS_SW_ERR_MEMORY;
	ss_uicc_lchan_sync_lcsi(apdu->ctx, &apdu->lchan->fs_path, LCSI_TERMINATED);
	SS_LOGP(SADMIN, LINFO, "terminated %s\n", ss_fs_utils_dump_path(&apdu->lchan->fs_path));
	return 0;
}

int ss_uicc_admin_cmd_terminate_df(struct ss_apdu *apdu)
{
	if (apdu->hdr.p1 != 0 || apdu->hdr.p2 != 0)
		return SS_SW_ERR_P1P2;
	to_current_df(apdu);
	if (!tip(apdu))
		return SS_SW_ERR_CONDITIONS;
	apdu->lchan->current_record = 0;
	return terminate_tip(apdu);
}

int ss_uicc_admin_cmd_terminate_ef(struct ss_apdu *apdu)
{
	struct ss_file *file = tip(apdu);

	if (apdu->hdr.p1 != 0 || apdu->hdr.p2 != 0)
		return SS_SW_ERR_P1P2;
	if (!file || is_df(file))
		return SS_SW_ERR_NO_EF;
	return terminate_tip(apdu);
}

int ss_uicc_admin_cmd_terminate_card_usage(struct ss_apdu *apdu)
{
	if (apdu->hdr.p1 != 0 || apdu->hdr.p2 != 0)
		return SS_SW_ERR_P1P2;
	/* implicit selection of the MF */
	if (ss_fs_select(&apdu->lchan->fs_path, FID_MF) < 0)
		return SS_SW_ERR_MEMORY;
	apdu->lchan->current_record = 0;
	return terminate_tip(apdu);
}

bool ss_uicc_admin_card_terminated(const struct ss_apdu *apdu)
{
	const struct ss_list *path = &apdu->lchan->fs_path;
	const struct ss_file *mf;

	if (ss_list_empty(path))
		return false;
	mf = SS_LIST_GET(path->next, const struct ss_file, list);
	return mf->fid == FID_MF && mf->fci && ss_fs_utils_lcsi_state(mf) == SS_LCSI_TERMINATED;
}

/* ============================ RESIZE FILE ============================= */

/* Set the value of a primitive data object directly in the FCP template of
 * file->fci (added when missing) */
static int set_fcp_value(struct ss_file *file, uint8_t tag, const uint8_t *value, size_t len)
{
	struct ss_list *decoded = ss_btlv_decode(file->fci->data, file->fci->len, NULL);
	struct ber_tlv_ie *tmpl = ss_btlv_get_ie(decoded, TS_102_221_IEI_FCP_TMPL);
	struct ber_tlv_ie *obj;
	struct ss_buf *fci;

	if (!tmpl || !tmpl->nested) {
		ss_btlv_free(decoded);
		return -EINVAL;
	}
	obj = ss_btlv_get_ie(tmpl->nested, tag);
	if (obj) {
		ss_buf_free(obj->value);
		obj->value = ss_buf_alloc_and_cpy(value, len);
	} else if (!ss_btlv_new_ie(tmpl->nested, NULL, tag, len, value)) {
		ss_btlv_free(decoded);
		return -EINVAL;
	}
	fci = ss_btlv_encode_to_ss_buf(decoded);
	ss_btlv_free(decoded);
	if (ss_fcp_normalize(fci) < 0) {
		ss_buf_free(fci);
		return -EINVAL;
	}
	ss_buf_free(file->fci);
	file->fci = fci;
	return 0;
}

static int set_fcp_size(struct ss_file *file, uint8_t tag, uint32_t size)
{
	uint8_t enc[4];
	size_t n = ss_optimal_len_for_uint32(size);

	ss_array_from_uint32(enc, n, size);
	return set_fcp_value(file, tag, enc, n);
}

/* Recreate the EF at the tip with new_len bytes, keeping the first bytes of
 * its content: only for a port that cannot shrink files in place */
static int rewrite_ef(struct ss_apdu *apdu, size_t old_len, size_t new_len)
{
	size_t keep = old_len < new_len ? old_len : new_len;
	struct ss_buf *content = NULL;
	int rc;

	if (keep) {
		content = ss_storage_read_file(&apdu->lchan->fs_path, 0, keep);
		if (!content)
			return -EIO;
	}
	rc = ss_storage_create_file(&apdu->lchan->fs_path, new_len);
	if (rc == 0 && keep)
		rc = ss_storage_write_file(&apdu->lchan->fs_path, content->data, 0, keep);
	ss_buf_free(content);
	return rc;
}

/* Change the size of the EF at the tip whose new FCP is in file->fci. The
 * order keeps the content that stays safe from a power loss: when growing,
 * the content first, then the FCP; when shrinking, the FCP first. */
static int change_ef_size(struct ss_apdu *apdu, size_t old_len, size_t new_len)
{
	int rc;

	if (new_len >= old_len) {
		if (ss_storage_set_file_len(&apdu->lchan->fs_path, new_len) < 0)
			return -EIO;
		return ss_storage_update_def(&apdu->lchan->fs_path);
	}
	if (ss_storage_update_def(&apdu->lchan->fs_path) < 0)
		return -EIO;
	rc = ss_storage_set_file_len(&apdu->lchan->fs_path, new_len);
	if (rc == -ENOTSUP)
		rc = rewrite_ef(apdu, old_len, new_len);
	return rc;
}

/* Set a primitive object inside the proprietary template 'A5' of the FCP in
 * file->fci (both are added when missing) */
static int set_fcp_proprietary(struct ss_file *file, uint8_t tag, const uint8_t *value, size_t len)
{
	struct ss_list *decoded = ss_btlv_decode(file->fci->data, file->fci->len, NULL);
	struct ber_tlv_ie *tmpl = ss_btlv_get_ie(decoded, TS_102_221_IEI_FCP_TMPL);
	struct ber_tlv_ie *a5, *obj;
	struct ss_buf *fci;

	if (!tmpl || !tmpl->nested) {
		ss_btlv_free(decoded);
		return -EINVAL;
	}
	a5 = ss_btlv_get_ie(tmpl->nested, TAG_PROPRIETARY);
	if (!a5)
		a5 = ss_btlv_new_ie_constr(tmpl->nested, NULL, TAG_PROPRIETARY);
	if (!a5 || !a5->nested) {
		ss_btlv_free(decoded);
		return -EINVAL;
	}
	obj = ss_btlv_get_ie(a5->nested, tag);
	if (obj) {
		ss_buf_free(obj->value);
		obj->value = ss_buf_alloc_and_cpy(value, len);
	} else {
		ss_btlv_new_ie(a5->nested, NULL, tag, len, value);
	}
	fci = ss_btlv_encode_to_ss_buf(decoded);
	ss_btlv_free(decoded);
	if (ss_fcp_normalize(fci) < 0) {
		ss_buf_free(fci);
		return -EINVAL;
	}
	ss_buf_free(file->fci);
	file->fci = fci;
	return 0;
}

/* Reload the tip from storage after a change of its FCP */
static int reselect_tip(struct ss_apdu *apdu)
{
	uint32_t fid = tip(apdu)->fid;

	if (fid == FID_MF)
		return ss_fs_select(&apdu->lchan->fs_path, FID_MF);
	ss_fs_select_parent(&apdu->lchan->fs_path);
	return ss_fs_select(&apdu->lchan->fs_path, fid);
}

/* Select the target of RESIZE FILE: '7FFF' the ADF of the channel, the
 * current DF itself, or a child of it */
static int select_resize_target(struct ss_apdu *apdu, uint16_t fid)
{
	struct ss_file *df;

	if (fid == FID_CURRENT_ADF) {
		struct ss_list adf;

		if (ss_list_empty(&apdu->lchan->adf_path))
			return SS_SW_ERR_FILE_NOT_FOUND;
		if (ss_fs_utils_path_select(&adf, &apdu->lchan->adf_path) < 0) {
			ss_path_reset(&adf);
			return SS_SW_ERR_FILE_NOT_FOUND;
		}
		ss_path_reset(&apdu->lchan->fs_path);
		/* move the nodes over */
		while (!ss_list_empty(&adf)) {
			struct ss_list *node = adf.next;

			ss_list_remove(node);
			ss_list_put(&apdu->lchan->fs_path, node);
		}
		return 0;
	}
	to_current_df(apdu);
	df = tip(apdu);
	if (df && df->fid == fid)
		return 0;
	if (fid == FID_MF)
		return ss_fs_select(&apdu->lchan->fs_path, FID_MF) < 0 ? SS_SW_ERR_FILE_NOT_FOUND : 0;
	return ss_fs_select(&apdu->lchan->fs_path, fid) < 0 ? SS_SW_ERR_FILE_NOT_FOUND : 0;
}

static int resize_df(struct ss_apdu *apdu, struct ss_list *req)
{
	struct ber_tlv_ie *total = ss_btlv_get_ie_minlen(req, TS_102_221_IEI_FCP_TOTAL_FILE_SIZE, 1);

	if (ss_btlv_get_ie(req, TS_102_221_IEI_FCP_FILE_SIZE))
		return SS_SW_ERR_DATA; /* '80' is for EFs */
	if (!total)
		return 0;
	if (set_fcp_value(tip(apdu), TS_102_221_IEI_FCP_TOTAL_FILE_SIZE, total->value->data, total->value->len) < 0 ||
	    ss_storage_update_def(&apdu->lchan->fs_path) < 0)
		return SS_SW_ERR_MEMORY;
	return 0;
}

/* Size value of a data object (up to 4 bytes); -1 if malformed */
static long size_value(const struct ber_tlv_ie *ie)
{
	if (!ie->value || ie->value->len == 0 || ie->value->len > 4)
		return -1;
	return (long)ss_uint32_from_array(ie->value->data, ie->value->len);
}

static int resize_ef(struct ss_apdu *apdu, struct ss_list *req)
{
	struct ss_file *file = tip(apdu);
	uint16_t link[SS_STORAGE_LINK_MAX];
	size_t link_len;
	struct ss_fcp_file_descr fd = *file->fcp_file_descr;
	struct ber_tlv_ie *size_ie = ss_btlv_get_ie(req, TS_102_221_IEI_FCP_FILE_SIZE);
	struct ber_tlv_ie *a5 = ss_btlv_get_ie(req, TAG_PROPRIETARY);
	struct ber_tlv_ie *max_ie = (a5 && a5->nested) ? ss_btlv_get_ie(a5->nested, TAG_MAX_FILE_SIZE) : NULL;
	size_t old_len = ss_storage_get_file_len(&apdu->lchan->fs_path);
	uint8_t old_records = fd.number_of_records;
	struct pattern p;
	bool present;
	long new_len;
	int rc;

	if (ss_btlv_get_ie(req, TS_102_221_IEI_FCP_TOTAL_FILE_SIZE))
		return SS_SW_ERR_DATA; /* '81' is for DFs */
	/* a link EF has the size of its data EF, which keeps it */
	{
		unsigned int links;
		bool deleted;

		ss_storage_link_state(file->fci, &links, &deleted);
		if (ss_storage_link_of(file->fci, link, &link_len) != 0 || links > 0)
			return SS_SW_ERR_CONDITIONS;
	}
	if (max_ie && fd.structure != SS_FCP_BTLV)
		return SS_SW_ERR_DATA; /* '86' is for BER-TLV EFs */
	if (apdu->hdr.p1 != RESIZE_MODE_0 && fd.structure != SS_FCP_BTLV)
		return SS_SW_ERR_P1P2; /* modes are for BER-TLV EFs */
	if (find_pattern(req, &p, &present) < 0)
		return SS_SW_ERR_DATA;

	/* the length kept in storage: '80', or for a BER-TLV EF the maximum
	 * file size '86' when it is given */
	if (max_ie)
		new_len = size_value(max_ie);
	else if (size_ie)
		new_len = size_value(size_ie);
	else
		return 0;
	if (new_len < 0)
		return SS_SW_ERR_DATA;

	if (fd.structure == SS_FCP_BTLV) {
		int sw = ss_uicc_btlv_prepare_resize(apdu, (size_t)new_len, apdu->hdr.p1 == RESIZE_MODE_0);

		if (sw)
			return sw;
		if (max_ie && set_fcp_proprietary(file, TAG_MAX_FILE_SIZE, max_ie->value->data, max_ie->value->len) < 0)
			return SS_SW_ERR_MEMORY;
		present = false; /* patterns do not apply */
	} else if (fd.structure == SS_FCP_LINEAR_FIXED) {
		struct ss_buf *fd_enc;

		/* only the number of records changes, at least one stays */
		if (fd.record_len == 0 || new_len % fd.record_len || new_len / fd.record_len == 0 ||
		    new_len / fd.record_len > 0xff)
			return SS_SW_ERR_DATA;
		fd.number_of_records = (uint8_t)(new_len / fd.record_len);
		fd_enc = ss_fcp_gen_file_descr(&fd);
		rc = set_fcp_value(file, TS_102_221_IEI_FCP_FILE_DESCR, fd_enc->data, fd_enc->len);
		ss_buf_free(fd_enc);
		if (rc < 0)
			return SS_SW_ERR_MEMORY;
		if (apdu->lchan->current_record > fd.number_of_records)
			apdu->lchan->current_record = 0; /* undefined */
	}
	if (set_fcp_size(file, TS_102_221_IEI_FCP_FILE_SIZE, (uint32_t)new_len) < 0)
		return SS_SW_ERR_MEMORY;
	if (change_ef_size(apdu, old_len, (size_t)new_len) < 0)
		return SS_SW_ERR_MEMORY;

	/* a pattern only fills the new space */
	if (present && (size_t)new_len > old_len) {
		if (is_record_file(&fd))
			rc = fill_new_space(&apdu->lchan->fs_path, &fd, old_records, fd.number_of_records, &p);
		else
			rc = fill_new_space(&apdu->lchan->fs_path, &fd, old_len, (size_t)new_len, &p);
		if (rc < 0)
			return SS_SW_ERR_MEMORY;
	}
	return 0;
}

int ss_uicc_admin_cmd_resize_file(struct ss_apdu *apdu)
{
	struct ss_list *decoded;
	struct ber_tlv_ie *tmpl, *fid_ie;
	struct ss_file *file;
	int sw;

	if (apdu->hdr.p2 != 0 || (apdu->hdr.p1 != RESIZE_MODE_0 && apdu->hdr.p1 != RESIZE_MODE_1))
		return SS_SW_ERR_P1P2;

	decoded = ss_btlv_decode(apdu->cmd, apdu->lc, ss_fcp_get_descr());
	tmpl = ss_btlv_get_ie(decoded, TS_102_221_IEI_FCP_TMPL);
	fid_ie = tmpl ? ss_btlv_get_ie(tmpl->nested, TS_102_221_IEI_FCP_FILE_ID) : NULL;
	if (!fid_ie || !fid_ie->value || fid_ie->value->len != 2) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	sw = select_resize_target(apdu, (uint16_t)ss_uint32_from_array(fid_ie->value->data, 2));
	if (sw)
		goto out;
	file = tip(apdu);

	/* TS 102 222 6.10: the access rule names RESIZE FILE by its header
	 * (AM_DO '84' with INS 'D4'), no AM byte covers it */
	if (!allowed(apdu, SS_ACCESS_INTENTION_OTHER)) {
		sw = SS_SW_ERR_SECURITY_STATUS;
		goto out;
	}

	if (is_df(file)) {
		sw = resize_df(apdu, tmpl->nested);
	} else {
		switch (file->fcp_file_descr->structure) {
		case SS_FCP_TRANSPARENT:
		case SS_FCP_LINEAR_FIXED:
		case SS_FCP_BTLV:
			sw = resize_ef(apdu, tmpl->nested);
			break;
		case SS_FCP_CYCLIC:
			sw = SS_SW_ERR_FILE_STRUCTURE;
			break;
		default:
			sw = SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
			break;
		}
	}
	if (sw == 0 && reselect_tip(apdu) < 0)
		sw = SS_SW_ERR_MEMORY;
	if (sw == 0) {
		ss_access_populate(apdu->lchan);
		SS_LOGP(SADMIN, LINFO, "resized %s\n", ss_fs_utils_dump_path(&apdu->lchan->fs_path));
	}
out:
	ss_btlv_free(decoded);
	return sw;
}
