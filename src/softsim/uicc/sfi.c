/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#include <errno.h>
#include <stdint.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sfi.h"

#define SFI_TABLE_FID 0x5F100001
#define SFI_RECORD_LEN 2
#define SFI_MAX 0x1f
/* SFI in a 1-byte '88' value: bits b8..b4 */
#define SFI_SHIFT 3

int ss_sfi_create(const struct ss_list *path)
{
	return ss_fs_utils_create_record_file(path, SFI_TABLE_FID, SFI_RECORD_LEN, SFI_MAX);
}

/* Select the SFI table of the current DF of path into table (a copy) */
static int open_table(struct ss_list *table, const struct ss_list *path)
{
	if (ss_fs_utils_path_clone(table, path) < 0)
		return -EINVAL;
	if (ss_fs_select(table, SFI_TABLE_FID) < 0) {
		SS_LOGP(SSFI, LERROR, "%s: no SFI table\n", ss_fs_utils_dump_path(table));
		ss_path_reset(table);
		return -EINVAL;
	}
	return 0;
}

int ss_sfi_update(const struct ss_list *path)
{
	struct ss_file *file = ss_get_file_from_path(path);
	struct ss_buf fid, sfi_do;
	struct ss_list table;
	uint8_t sfi;
	int rc;

	if (!file || ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_FILE_ID, 2, &fid) < 0)
		return -EINVAL;

	if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_SHORT_FILE_ID, 0, &sfi_do) < 0)
		sfi = fid.data[1] & SFI_MAX; /* no '88': from the FID */
	else if (sfi_do.len == 0)
		return 0; /* empty '88': no SFI */
	else
		sfi = sfi_do.data[0] >> SFI_SHIFT;

	if (open_table(&table, path) < 0)
		return -EINVAL;
	rc = ss_fs_write_file_record(&table, sfi, fid.data, fid.len);
	if (rc == 0)
		SS_LOGP(SSFI, LDEBUG, "%s: SFI %02x -> FID %s\n", ss_fs_utils_dump_path(&table), sfi,
			ss_hexdump(fid.data, fid.len));
	ss_path_reset(&table);
	return rc < 0 ? -EINVAL : 0;
}

int ss_sfi_resolve(const struct ss_list *path, uint8_t sfi)
{
	struct ss_list table;
	struct ss_buf *rec;
	int fid;

	if (open_table(&table, path) < 0)
		return -EINVAL;
	rec = ss_fs_read_file_record(&table, sfi);
	if (!rec) {
		SS_LOGP(SSFI, LERROR, "%s: SFI %02x not readable\n", ss_fs_utils_dump_path(&table), sfi);
		fid = -EINVAL;
	} else {
		fid = (int)ss_uint32_from_array(rec->data, rec->len);
		SS_LOGP(SSFI, LDEBUG, "%s: SFI %02x -> FID %04x\n", ss_fs_utils_dump_path(&table), sfi,
			(unsigned int)fid);
		ss_buf_free(rec);
	}
	ss_path_reset(&table);
	return fid;
}
