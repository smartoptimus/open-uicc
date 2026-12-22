/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Storage of the card file system (src/softsim/storage.c). Files are given
 * as paths (lists of struct ss_file, include/open-uicc/softsim/file.h); the
 * file at the tip of the path is meant. Layout and encoding on the host:
 * header comment of storage.c and docs/architecture.md.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_buf;
struct ss_list;

/*! Storage path used until ss_storage_set_path() */
#ifndef SS_STORAGE_PATH_DEFAULT
#define SS_STORAGE_PATH_DEFAULT "./files"
#endif

/*! Size of the path buffers: storage path and host paths are shorter. A
 *  larger value allows deeper paths and costs stack. */
#ifndef SS_STORAGE_PATH_MAX
#define SS_STORAGE_PATH_MAX 100
#endif

/*! Separator between the FIDs of a host path */
#ifdef CONFIG_ALT_FILE_SEPARATOR
#define PATH_SEPARATOR "_"
#else
#define PATH_SEPARATOR "/"
#endif

/*! Size of the buffer for a stored FCP (hex text: two characters per byte) */
#ifdef CONFIG_COMPACT_STORAGE
#define FCP_MAX_LEN 200
#else
#define FCP_MAX_LEN 1024
#endif

/*! The storage path (weak in storage.c, an integrator may define its own) */
extern char storage_path[SS_STORAGE_PATH_MAX];

/*! Set the storage path.
 *  \returns 0, or -1 if path is NULL, empty or not shorter than
 *           SS_STORAGE_PATH_MAX. */
int ss_storage_set_path(const char *path);

/*! The storage path. */
const char *ss_storage_get_path(void);

/*! Load the FCP of a file into its .fci (the caller frees an earlier one).
 *  \returns 0, -EINVAL if it is missing or malformed. */
int ss_storage_get_file_def(struct ss_list *path);

/*! Read read_len bytes from read_offset.
 *  \returns a new buffer, NULL if the file is missing or shorter. */
struct ss_buf *ss_storage_read_file(const struct ss_list *path, size_t read_offset, size_t read_len);

/*! Size of the content in bytes, 0 if the file is missing. */
size_t ss_storage_get_file_len(const struct ss_list *path);

/*! Write write_len bytes at write_offset of an existing file.
 *  \returns 0, -EINVAL on failure. */
int ss_storage_write_file(const struct ss_list *path, const uint8_t *data, size_t write_offset, size_t write_len);

/*! Change the length of a file in place: new bytes at the end are 'FF', bytes
 *  beyond new_len are removed. The content before min(old, new) length is not
 *  touched, so a power loss cannot destroy it. The FCP is not changed.
 *  \returns 0, -ENOTSUP if the port cannot shrink files (no ss_truncate()),
 *           -EINVAL on failure. */
int ss_storage_set_file_len(const struct ss_list *path, size_t new_len);

/*! Delete a file, or a directory with its content, and its FCP.
 *  \returns 0, -EINVAL on failure. */
int ss_storage_delete(const struct ss_list *path);

/*! Store the .fci of a file as its FCP.
 *  \returns 0, -EINVAL on failure (the file is then deleted). */
int ss_storage_update_def(const struct ss_list *path);

/*! Create a file of file_len bytes 'FF' with the FCP from its .fci. Not for
 *  DFs. \returns 0, -EINVAL on failure (nothing is left behind). */
int ss_storage_create_file(const struct ss_list *path, size_t file_len);

/*! Create a directory with the FCP from its .fci; an existing directory is
 *  reused. \returns 0, -EINVAL on failure (nothing is left behind). */
int ss_storage_create_dir(const struct ss_list *path);
