/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "df_name.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"

#define DF_NAME_TABLE_FID 0xA1DF1D01
#define NAME_MAX_LEN 16
#define FID_LEN 2
#define RECORD_LEN (NAME_MAX_LEN + FID_LEN)
#define TABLE_RECORDS 16

int ss_df_name_update(struct ss_list *path)
{
	struct ss_file *file = ss_get_file_from_path(path);
	struct ss_buf fid, name;
	uint8_t record[RECORD_LEN];
	struct ss_list table;
	size_t free_rec;
	int rc = -EINVAL;

	if (!file || ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_FILE_ID, FID_LEN, &fid) < 0)
		return -EINVAL;
	if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &name) < 0)
		return 0; /* no DF name */
	if (name.len > NAME_MAX_LEN || fid.len != FID_LEN) {
		SS_LOGP(SDFNAME, LERROR, "DF name %s or FID cannot be registered\n", ss_hexdump(name.data, name.len));
		return -EINVAL;
	}
	memset(record, 0xff, sizeof(record));
	memcpy(record, name.data, name.len);
	memcpy(record + NAME_MAX_LEN, fid.data, FID_LEN);

	/* the table is in the parent */
	if (ss_fs_utils_path_clone(&table, path) < 0)
		return -EINVAL;
	if (ss_fs_select_parent(&table) < 0)
		goto out;
	if (ss_fs_select(&table, DF_NAME_TABLE_FID) < 0) {
		SS_LOGP(SDFNAME, LINFO, "%s: creating DF name table\n", ss_fs_utils_dump_path(&table));
		if (ss_fs_utils_create_record_file(&table, DF_NAME_TABLE_FID, RECORD_LEN, TABLE_RECORDS) < 0 ||
		    ss_fs_select(&table, DF_NAME_TABLE_FID) < 0)
			goto out;
	}
	free_rec = ss_fs_utils_find_free_record(&table);
	if (!free_rec || ss_fs_write_file_record(&table, free_rec, record, sizeof(record)) < 0) {
		SS_LOGP(SDFNAME, LERROR, "%s: no room for DF name %s\n", ss_fs_utils_dump_path(&table),
			ss_hexdump(name.data, name.len));
		goto out;
	}
	SS_LOGP(SDFNAME, LDEBUG, "%s: DF name %s -> FID %s in record %zu\n", ss_fs_utils_dump_path(&table),
		ss_hexdump(name.data, name.len), ss_hexdump(fid.data, FID_LEN), free_rec);
	rc = 0;
out:
	ss_path_reset(&table);
	return rc;
}

/* FID of the first DF whose name starts with df_name, -EINVAL if none;
 * errors are logged unless quiet */
static int lookup(struct ss_list *path, const uint8_t *df_name, size_t df_name_len, bool quiet)
{
	uint8_t template[RECORD_LEN], mask[RECORD_LEN];
	struct ss_list table;
	struct ss_buf *rec;
	size_t n;
	int fid = -EINVAL;

	if (df_name_len > NAME_MAX_LEN)
		return -EINVAL;
	if (ss_fs_utils_path_clone(&table, path) < 0)
		return -EINVAL;
	if (ss_fs_select(&table, DF_NAME_TABLE_FID) < 0) {
		if (!quiet)
			SS_LOGP(SDFNAME, LERROR, "%s: no DF name table\n", ss_fs_utils_dump_path(&table));
		goto out;
	}

	/* compare the given bytes only: a partial DF name matches its start */
	memset(template, 0, sizeof(template));
	memset(mask, 0, sizeof(mask));
	memcpy(template, df_name, df_name_len);
	memset(mask, 0xff, df_name_len);
	n = ss_fs_utils_find_record(&table, template, mask, sizeof(template));
	rec = n ? ss_fs_read_file_record(&table, n) : NULL;
	if (!rec) {
		if (!quiet)
			SS_LOGP(SDFNAME, LERROR, "%s: DF name %s unknown\n", ss_fs_utils_dump_path(&table),
				ss_hexdump(df_name, df_name_len));
		goto out;
	}
	fid = (int)ss_uint32_from_array(rec->data + NAME_MAX_LEN, FID_LEN);
	ss_buf_free(rec);
	SS_LOGP(SDFNAME, LDEBUG, "DF name %s -> FID %04x\n", ss_hexdump(df_name, df_name_len), (unsigned int)fid);
out:
	ss_path_reset(&table);
	return fid;
}

int ss_df_name_resolve(struct ss_list *path, const uint8_t *df_name, size_t df_name_len)
{
	return lookup(path, df_name, df_name_len, false);
}

int ss_df_name_lookup(struct ss_list *path, const uint8_t *df_name, size_t df_name_len)
{
	return lookup(path, df_name, df_name_len, true);
}
