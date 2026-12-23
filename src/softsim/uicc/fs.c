/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Card file system on top of the storage layer (ETSI TS 102 221 V17.4.0
 * section 8: file types, selection, records).
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "btlv.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"

#define FID_MF 0x3f00

static void file_free(struct ss_file *file)
{
	ss_buf_free(file->fci);
	ss_buf_free(file->aid);
	ss_buf_free(file->access);
	SS_FREE(file->fcp_file_descr);
	SS_FREE(file);
}

/* Append a file with only its FID set */
static struct ss_file *append_fid(struct ss_list *path, uint32_t fid)
{
	struct ss_file *file = SS_ALLOC(*file);

	if (!file)
		return NULL;
	memset(file, 0, sizeof(*file));
	file->fid = fid;
	ss_list_put(path, &file->list);
	return file;
}

static bool is_df(const struct ss_file *file)
{
	return file->fcp_file_descr && file->fcp_file_descr->type == SS_FCP_DF_OR_ADF;
}

int ss_fs_select_parent(const struct ss_list *path)
{
	struct ss_file *tip = ss_get_file_from_path(path);

	if (!tip)
		return -EINVAL;
	ss_list_remove(&tip->list);
	file_free(tip);
	return ss_list_empty(path) ? -EINVAL : 0;
}

void ss_path_reset(struct ss_list *path)
{
	while (ss_fs_select_parent(path) == 0)
		;
}

/* Load and check the FCP of the file at the tip; 0 or a negative errno */
static int load_tip(struct ss_list *path)
{
	struct ss_file *file = ss_get_file_from_path(path);
	struct ss_buf fd;

	if (ss_storage_get_file_def(path) < 0)
		return -EINVAL;
	if (ss_fcp_normalize(file->fci) < 0) {
		SS_LOGP(SFS, LERROR, "%s: malformed FCP\n", ss_fs_utils_dump_path(path));
		return -EINVAL;
	}
	if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_FILE_DESCR, 2, &fd) < 0) {
		SS_LOGP(SFS, LERROR, "%s: FCP without file descriptor\n", ss_fs_utils_dump_path(path));
		return -EINVAL;
	}
	file->fcp_file_descr = SS_ALLOC(*file->fcp_file_descr);
	if (!file->fcp_file_descr)
		return -ENOMEM;
	if (ss_fcp_dec_file_descr(file->fcp_file_descr, &fd) < 0) {
		SS_LOGP(SFS, LERROR, "%s: invalid file descriptor\n", ss_fs_utils_dump_path(path));
		return -EINVAL;
	}
	return 0;
}

int ss_fs_select(struct ss_list *path, uint32_t fid)
{
	struct ss_file *tip;
	int rc;

	if (fid == FID_MF) {
		ss_path_reset(path);
	} else {
		/* an EF has no children: select from its DF */
		tip = ss_get_file_from_path(path);
		if (tip && !is_df(tip))
			ss_fs_select_parent(path);
	}

	if (!append_fid(path, fid))
		return -ENOMEM;
	rc = load_tip(path);
	if (rc < 0) {
		SS_LOGP(SFS, LINFO, "select fid=%04x failed, path=%s\n", (unsigned int)fid,
			ss_fs_utils_dump_path(path));
		ss_fs_select_parent(path);
		return rc;
	}
	return 0;
}

void ss_fs_init(struct ss_list *path)
{
	ss_list_init(path);
	ss_fs_select(path, FID_MF);
}

int ss_fs_delete_child(struct ss_list *path, uint32_t fid)
{
	int rc;

	if (!append_fid(path, fid))
		return -ENOMEM;
	rc = ss_storage_delete(path);
	ss_fs_select_parent(path);
	return rc;
}

/* The record file at the tip if record_no exists in it, else NULL */
static struct ss_file *record_file(const struct ss_list *path, size_t record_no, const char *what)
{
	struct ss_file *file = ss_get_file_from_path(path);
	const struct ss_fcp_file_descr *fd;

	if (!file || !file->fcp_file_descr)
		return NULL;
	fd = file->fcp_file_descr;
	if (fd->structure != SS_FCP_LINEAR_FIXED && fd->structure != SS_FCP_CYCLIC) {
		SS_LOGP(SFS, LINFO, "cannot %s a record of %04x, not a record file\n", what, (unsigned int)file->fid);
		return NULL;
	}
	/* record 0 ("current record") is resolved by the caller */
	if (record_no == 0 || record_no > fd->number_of_records) {
		SS_LOGP(SFS, LINFO, "cannot %s record %zu of %04x, it has %u records\n", what, record_no,
			(unsigned int)file->fid, fd->number_of_records);
		return NULL;
	}
	return file;
}

struct ss_buf *ss_fs_read_file_record(const struct ss_list *path, size_t record_no)
{
	struct ss_file *file = record_file(path, record_no, "read");
	size_t len;

	if (!file)
		return NULL;
	len = file->fcp_file_descr->record_len;
	return ss_storage_read_file(path, (record_no - 1) * len, len);
}

int ss_fs_write_file_record(const struct ss_list *path, size_t record_no, const uint8_t *data, size_t len)
{
	struct ss_file *file = record_file(path, record_no, "write");

	if (!file)
		return -EINVAL;
	if (len != file->fcp_file_descr->record_len) {
		SS_LOGP(SFS, LINFO, "record of %04x is %u bytes, not %zu\n", (unsigned int)file->fid,
			file->fcp_file_descr->record_len, len);
		return -EINVAL;
	}
	return ss_storage_write_file(path, data, (record_no - 1) * len, len);
}

int ss_fs_cyclic_push_record(const struct ss_list *path, const uint8_t *data, size_t len)
{
	struct ss_file *file = ss_get_file_from_path(path);
	bool own = !ss_storage_in_transaction();
	int rc = 0;
	size_t n;

	if (!file || !file->fcp_file_descr || file->fcp_file_descr->structure != SS_FCP_CYCLIC ||
	    len != file->fcp_file_descr->record_len) {
		SS_LOGP(SFS, LINFO, "cannot push a record of %zu bytes\n", len);
		return -EINVAL;
	}
	/* all records move: a power loss must not leave half of them moved */
	if (own && ss_storage_begin() < 0)
		return -EINVAL;
	/* shift from the oldest end: record n-1 becomes record n */
	for (n = file->fcp_file_descr->number_of_records; n > 1 && rc == 0; n--) {
		struct ss_buf *rec = ss_fs_read_file_record(path, n - 1);

		if (!rec) {
			rc = -EINVAL;
			break;
		}
		rc = ss_fs_write_file_record(path, n, rec->data, rec->len);
		ss_buf_free(rec);
	}
	if (rc == 0)
		rc = ss_fs_write_file_record(path, 1, data, len);
	if (own) {
		if (rc == 0 && ss_storage_commit() < 0)
			rc = -EINVAL;
		if (rc != 0)
			ss_storage_abort();
	}
	return rc < 0 ? -EINVAL : 0;
}

int ss_fs_create(struct ss_list *path, const uint8_t *fcp_data, size_t fcp_len)
{
	struct ss_list *decoded;
	struct ber_tlv_ie *tmpl, *fid_ie, *fd_ie, *size_ie;
	struct ss_fcp_file_descr fd;
	struct ss_file *tip, *file;
	uint32_t fid;
	int rc = -EINVAL;

	decoded = ss_btlv_decode(fcp_data, fcp_len, NULL);
	if (!decoded) {
		SS_LOGP(SFS, LERROR, "create: FCP cannot be decoded\n");
		return -EINVAL;
	}
	tmpl = ss_btlv_get_ie(decoded, TS_102_221_IEI_FCP_TMPL);
	fid_ie = tmpl ? ss_btlv_get_ie_minlen(tmpl->nested, TS_102_221_IEI_FCP_FILE_ID, 2) : NULL;
	fd_ie = tmpl ? ss_btlv_get_ie_minlen(tmpl->nested, TS_102_221_IEI_FCP_FILE_DESCR, 2) : NULL;
	if (!fid_ie || !fd_ie || ss_fcp_dec_file_descr(&fd, fd_ie->value) < 0) {
		SS_LOGP(SFS, LERROR, "create: FCP without FID or valid file descriptor\n");
		goto out;
	}
	fid = ss_uint32_from_array(fid_ie->value->data, fid_ie->value->len);

	size_ie = NULL;
	if (fd.type != SS_FCP_DF_OR_ADF) {
		size_ie = ss_btlv_get_ie_minlen(tmpl->nested, TS_102_221_IEI_FCP_FILE_SIZE, 1);
		if (!size_ie) {
			SS_LOGP(SFS, LERROR, "create: FCP of an EF without file size\n");
			goto out;
		}
	}

	/* create in the current DF */
	tip = ss_get_file_from_path(path);
	if (tip && !is_df(tip))
		ss_fs_select_parent(path);

	/* the new file goes on the path only for the storage call, with the
	 * FCP as given */
	file = append_fid(path, fid);
	if (!file) {
		rc = -ENOMEM;
		goto out;
	}
	file->fci = ss_buf_alloc_and_cpy(fcp_data, fcp_len);
	if (fd.type == SS_FCP_DF_OR_ADF)
		rc = ss_storage_create_dir(path);
	else
		rc = ss_storage_create_file(path, ss_uint32_from_array(size_ie->value->data, size_ie->value->len));
	ss_fs_select_parent(path);

out:
	ss_btlv_free(decoded);
	return rc;
}

struct ss_buf *ss_fs_read_relative_file_record(const struct ss_list *path, uint16_t file_id, uint8_t record_number)
{
	struct ss_file *tip = ss_get_file_from_path(path);
	struct ss_list search;
	struct ss_buf *record = NULL;

	if (!tip || ss_fs_utils_path_clone(&search, path) < 0) {
		SS_LOGP(SFS, LERROR, "cannot search for file %04x\n", file_id);
		return NULL;
	}

	/* where the search starts: the DF of an EF is the parent anyway once the
	 * EF is replaced by the selection; for a DF or ADF it is the parent,
	 * except for the MF */
	if (is_df(tip) && tip->fid != FID_MF)
		ss_fs_select_parent(&search);

	while (!ss_list_empty(&search)) {
		if (ss_fs_select(&search, file_id) == 0) {
			record = ss_fs_read_file_record(&search, record_number);
			break;
		}
		/* not here: one level up */
		ss_fs_select_parent(&search);
	}
	if (!record) {
		SS_LOGP(SFS, LERROR, "referenced file %04x not found\n", file_id);
	}
	ss_path_reset(&search);
	return record;
}
