/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Helpers on paths and record files of the card file system.
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"

/* LCSI coding (TS 102 221 table 11.6, ISO/IEC 7816-4 table 13) */
#define LCSI_PROPRIETARY 0xf0
#define LCSI_OPERATIONAL 0x04
#define LCSI_TERMINATED 0x0c
#define LCSI_ACTIVE 0x01

char *ss_fs_utils_dump_path(const struct ss_list *path)
{
	/* "/" and 8 digits for each of a few dozen levels */
	static char text[512];
	const struct ss_file *file;
	size_t used = 0;

	assert(path);
	if (ss_list_empty(path))
		return "(no file selected)";
	text[0] = '\0';
	SS_LIST_FOR_EACH(path, file, const struct ss_file, list) {
		int n = snprintf(text + used, sizeof(text) - used, "/%04x", (unsigned int)file->fid);

		if (n < 0 || (size_t)n >= sizeof(text) - used)
			break;
		used += (size_t)n;
	}
	return text;
}

/* Number of records of the record file at the tip, 0 if it is none */
static size_t record_count(const struct ss_list *path)
{
	const struct ss_file *file = ss_get_file_from_path(path);

	if (!file || !file->fcp_file_descr)
		return 0;
	return file->fcp_file_descr->number_of_records;
}

size_t ss_fs_utils_find_free_record(const struct ss_list *path)
{
	size_t n, count = record_count(path);

	for (n = 1; n <= count; n++) {
		struct ss_buf *rec = ss_fs_read_file_record(path, n);
		bool erased = true;
		size_t i;

		if (!rec || rec->len == 0) {
			SS_LOGP(SFS, LERROR, "%s: record %zu cannot be read\n", ss_fs_utils_dump_path(path), n);
			ss_buf_free(rec);
			return 0;
		}
		for (i = 0; i < rec->len && erased; i++)
			erased = rec->data[i] == 0xff;
		ss_buf_free(rec);
		if (erased)
			return n;
	}
	return 0;
}

size_t ss_fs_utils_find_record(const struct ss_list *path, const uint8_t *template, const uint8_t *mask, size_t len)
{
	const struct ss_file *file = ss_get_file_from_path(path);
	size_t n, count = record_count(path);

	if (!file || !file->fcp_file_descr || len > file->fcp_file_descr->record_len)
		return 0;
	for (n = 1; n <= count; n++) {
		struct ss_buf *rec = ss_fs_read_file_record(path, n);
		bool match = true;
		size_t i;

		if (!rec) {
			SS_LOGP(SFS, LERROR, "%s: record %zu cannot be read\n", ss_fs_utils_dump_path(path), n);
			return 0;
		}
		for (i = 0; i < len && match; i++)
			match = ((rec->data[i] ^ template[i]) & mask[i]) == 0;
		ss_buf_free(rec);
		if (match)
			return n;
	}
	return 0;
}

int ss_fs_utils_create_record_file(const struct ss_list *path, uint32_t fid, uint16_t record_len,
				   uint8_t number_of_records)
{
	struct ss_fcp_file_descr fd = {
		.type = SS_FCP_WORKING_EF,
		.structure = SS_FCP_LINEAR_FIXED,
		.record_len = record_len,
		.number_of_records = number_of_records,
	};
	struct ss_list where;
	struct ss_buf *fcp;
	int rc;

	/* internal files have 32-bit FIDs, out of reach of SELECT */
	assert(fid > 0xffff);

	fcp = ss_fcp_gen(&fd, fid, 0);
	if (!fcp)
		return -EINVAL;
	rc = ss_fs_utils_path_clone(&where, path);
	if (rc == 0)
		rc = ss_fs_create(&where, fcp->data, fcp->len) < 0 ? -EINVAL : 0;
	if (rc == 0)
		SS_LOGP(SFS, LDEBUG, "%s: internal file %08x created\n", ss_fs_utils_dump_path(path),
			(unsigned int)fid);
	else
		SS_LOGP(SFS, LERROR, "%s: internal file %08x cannot be created\n", ss_fs_utils_dump_path(path),
			(unsigned int)fid);
	ss_path_reset(&where);
	ss_buf_free(fcp);
	return rc < 0 ? -EINVAL : 0;
}

int ss_fs_utils_path_clone(struct ss_list *path_copy, const struct ss_list *path)
{
	const struct ss_file *file;

	ss_list_init(path_copy);
	SS_LIST_FOR_EACH(path, file, const struct ss_file, list) {
		struct ss_file *copy = SS_ALLOC(*copy);

		if (!copy) {
			ss_path_reset(path_copy);
			return -ENOMEM;
		}
		memset(copy, 0, sizeof(*copy));
		copy->fid = file->fid;
		/* put on the path first, so a reset frees it on failure */
		ss_list_put(path_copy, &copy->list);
		if (file->fcp_file_descr) {
			copy->fcp_file_descr = SS_ALLOC(*copy->fcp_file_descr);
			if (!copy->fcp_file_descr) {
				ss_path_reset(path_copy);
				return -ENOMEM;
			}
			*copy->fcp_file_descr = *file->fcp_file_descr;
		}
	}
	return 0;
}

int ss_fs_utils_path_select(struct ss_list *path_out, const struct ss_list *path)
{
	const struct ss_file *file;

	ss_list_init(path_out);
	SS_LIST_FOR_EACH(path, file, const struct ss_file, list) {
		if (ss_fs_select(path_out, file->fid) < 0)
			return -EINVAL;
	}
	return 0;
}

/* Compare the FIDs of two paths from the MF. Returns the number of FIDs of
 * prefix matched, or -1 at the first difference or when path is shorter. */
static int match_fids(const struct ss_list *path, const struct ss_list *prefix)
{
	const struct ss_list *a = path->next, *b;
	int n = 0;

	for (b = prefix->next; b != prefix; b = b->next, a = a->next, n++) {
		if (a == path)
			return -1;
		if (SS_LIST_GET(a, const struct ss_file, list)->fid != SS_LIST_GET(b, const struct ss_file, list)->fid)
			return -1;
	}
	return n;
}

bool ss_fs_utils_path_equals(const struct ss_list *path_a, const struct ss_list *path_b)
{
	/* same FIDs as far as b goes, and a is not longer */
	int n = match_fids(path_a, path_b);
	const struct ss_list *a = path_a->next;

	if (n < 0)
		return false;
	while (n-- > 0)
		a = a->next;
	return a == path_a;
}

bool ss_fs_utils_path_starts_with(const struct ss_list *path, const struct ss_list *prefix)
{
	return !ss_list_empty(prefix) && match_fids(path, prefix) >= 0;
}

enum ss_lcsi_state ss_fs_utils_lcsi_state(const struct ss_file *file)
{
	struct ss_buf lcsi;
	uint8_t v;

	if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, 1, &lcsi) < 0)
		return SS_LCSI_ACTIVATED;
	v = lcsi.data[0];
	if (v & LCSI_PROPRIETARY)
		return SS_LCSI_ACTIVATED;
	if ((v & LCSI_TERMINATED) == LCSI_TERMINATED)
		return SS_LCSI_TERMINATED;
	if ((v & LCSI_TERMINATED) == LCSI_OPERATIONAL)
		return (v & LCSI_ACTIVE) ? SS_LCSI_ACTIVATED : SS_LCSI_DEACTIVATED;
	/* '00' to '03': no information, creation, initialization */
	return SS_LCSI_PERSONALIZATION;
}

bool ss_fs_utils_path_is_available(const struct ss_list *path)
{
	const struct ss_file *file;

	SS_LIST_FOR_EACH(path, file, const struct ss_file, list) {
		enum ss_lcsi_state s = ss_fs_utils_lcsi_state(file);

		if (s == SS_LCSI_DEACTIVATED || s == SS_LCSI_TERMINATED)
			return false;
	}
	return true;
}

struct ss_file *ss_fs_utils_get_current_df_from_path(const struct ss_list *path)
{
	struct ss_file *tip = ss_get_file_from_path(path);

	if (!tip)
		return NULL;
	if (tip->fcp_file_descr && tip->fcp_file_descr->type == SS_FCP_DF_OR_ADF)
		return tip;
	return ss_get_parent_file_from_path(path);
}
