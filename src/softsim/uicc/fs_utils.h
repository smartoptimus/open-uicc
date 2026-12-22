/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Helpers on paths and record files of the card file system.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ss_file;
struct ss_list;

/*! The FIDs of a path as text, "/3f00/7ff0/6f07", for log messages. The
 *  text is in a static buffer, valid until the next call. */
char *ss_fs_utils_dump_path(const struct ss_list *path);

/*! First record that holds only 'FF' bytes in the record file at the tip.
 *  \returns its number, 0 if none. */
size_t ss_fs_utils_find_free_record(const struct ss_list *path);

/*! First record whose first len bytes match template where mask has bits set.
 *  \returns its number, 0 if none. */
size_t ss_fs_utils_find_record(const struct ss_list *path, const uint8_t *template, const uint8_t *mask, size_t len);

/*! Create an internal linear fixed EF (32-bit fid) in the DF at the tip.
 *  \returns 0, -EINVAL. */
int ss_fs_utils_create_record_file(const struct ss_list *path, uint32_t fid, uint16_t record_len,
				   uint8_t number_of_records);

/*! Copy a path: FIDs and file descriptors, not FCI, DF name or access rule.
 *  \returns 0, -ENOMEM (path_copy is then empty). */
int ss_fs_utils_path_clone(struct ss_list *path_copy, const struct ss_list *path);

/*! Select the FIDs of path one after the other into a new path_out.
 *  \returns 0, -EINVAL. */
int ss_fs_utils_path_select(struct ss_list *path_out, const struct ss_list *path);

/*! True if both paths have the same FIDs. */
bool ss_fs_utils_path_equals(const struct ss_list *path_a, const struct ss_list *path_b);

/*! True if prefix is not empty and path starts with its FIDs. */
bool ss_fs_utils_path_starts_with(const struct ss_list *path, const struct ss_list *prefix);

/*! Life cycle states of a file (TS 102 221 11.1.1.4.9, table 11.6) */
enum ss_lcsi_state {
	SS_LCSI_PERSONALIZATION, /*!< creation or initialization state */
	SS_LCSI_ACTIVATED,
	SS_LCSI_DEACTIVATED,
	SS_LCSI_TERMINATED,
};

/*! Life cycle state from FCP tag '8A'; a missing tag or a proprietary value
 *  counts as activated. */
enum ss_lcsi_state ss_fs_utils_lcsi_state(const struct ss_file *file);

/*! False if a file on the path is deactivated or terminated (TS 102 221
 *  11.1.14: such files and the files below them are only available for
 *  SELECT and ACTIVATE FILE). */
bool ss_fs_utils_path_is_available(const struct ss_list *path);

/*! The DF or ADF at the tip, or the parent of an EF at the tip; NULL for an
 *  empty path. */
struct ss_file *ss_fs_utils_get_current_df_from_path(const struct ss_list *path);
