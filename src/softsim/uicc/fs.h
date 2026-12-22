/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Card file system: paths of selected files, records, creation and
 * deletion, on top of the storage layer (include/open-uicc/softsim/storage.h).
 * A path is a list of struct ss_file (include/open-uicc/softsim/file.h) from
 * the MF to the selected file.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_buf;
struct ss_file;
struct ss_list;

/*! Start a path at the MF (an empty path if there is no MF in storage). */
void ss_fs_init(struct ss_list *path);

/*! Select fid relative to the path: the MF from anywhere, otherwise a child
 *  of the current DF (an EF at the tip is replaced). The file's FCP is
 *  loaded, checked and its file descriptor decoded.
 *  \returns 0; -EINVAL if the file is missing or its FCP is malformed (the
 *           path is then unchanged, apart from an EF at the tip that is
 *           left), -ENOMEM. */
int ss_fs_select(struct ss_list *path, uint32_t fid);

/*! Remove the tip of a path.
 *  \returns 0, -EINVAL if the path is empty or became empty. */
int ss_fs_select_parent(const struct ss_list *path);

/*! Remove all files of a path; the path is empty afterwards. */
void ss_path_reset(struct ss_list *path);

/*! Read record record_no (1 is the first) of the linear fixed or cyclic EF at
 *  the tip. \returns a new buffer, NULL on failure. */
struct ss_buf *ss_fs_read_file_record(const struct ss_list *path, size_t record_no);

/*! Write a whole record (len must be the record length).
 *  \returns 0, -EINVAL. */
int ss_fs_write_file_record(const struct ss_list *path, size_t record_no, const uint8_t *data, size_t len);

/*! Cyclic EF: move every record one position down (the oldest is lost) and
 *  write data as record 1. \returns 0, -EINVAL. */
int ss_fs_cyclic_push_record(const struct ss_list *path, const uint8_t *data, size_t len);

/*! Create a file from an encoded FCP ('62' with '82', '83' and, for EFs,
 *  '80') in the current DF of path (the DF of an EF at the tip). The file is
 *  not selected, and no SFI or DF name is registered.
 *  \returns 0, -EINVAL. */
int ss_fs_create(struct ss_list *path, const uint8_t *fcp_data, size_t fcp_len);

/*! Delete the child fid of the DF at the tip of path from storage. */
int ss_fs_delete_child(struct ss_list *path, uint32_t fid);

/*! Read a record of an EF referenced from the file at the tip, for example
 *  EF.ARR from FCP tag '8B': searched in the DF of an EF, in the parent of a
 *  DF or ADF, then upwards to the MF (TS 102 221 9.2.7).
 *  \returns a new buffer, NULL if not found. */
struct ss_buf *ss_fs_read_relative_file_record(const struct ss_list *path, uint16_t file_id, uint8_t record_number);
