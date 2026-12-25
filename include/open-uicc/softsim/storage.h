/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Storage of the card file system (src/softsim/storage.c). Files are given
 * as paths (lists of struct ss_file, include/open-uicc/softsim/file.h); the
 * file at the tip of the path is meant. Layout and encoding on the host:
 * header comment of storage.c and docs/architecture.md.
 */

#pragma once

#include <stdbool.h>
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

/*! File body sharing (link EFs and data EFs, storage.c): proprietary
 *  objects in 'A5' of the FCP. '91' (file mirroring, given to CREATE FILE:
 *  '9A' the AID of an ADF, '9B' the path of the data EF from it or from the
 *  MF) is kept as given; the card adds '93', the path of the data EF from
 *  the MF (the MF left out, 2 bytes per FID), to the link EF, and '92', the
 *  number of link EFs and the flags, to the data EF. */
#define SS_STORAGE_TAG_LINK_PATH 0x93
#define SS_STORAGE_TAG_LINK_STATE 0x92
#define SS_STORAGE_LINK_DELETED 0x01
#define SS_STORAGE_LINK_MAX 8

/*! The path of the data EF of a link EF ('93' of its FCP fci). Returns 1 and
 *  the FIDs, 0 for no link EF, -1 for a malformed path. */
int ss_storage_link_of(const struct ss_buf *fci, uint16_t fids[SS_STORAGE_LINK_MAX], size_t *n);

/*! The number of link EFs of a data EF and whether it is deleted ('92') */
void ss_storage_link_state(const struct ss_buf *fci, unsigned int *links, bool *deleted);

/*! A copy of the FCP fci with the object tag (in 'A5' with in_a5) set to v
 *  (len bytes), or removed when v is NULL; NULL if it does not fit */
struct ss_buf *ss_storage_fcp_set(const struct ss_buf *fci, bool in_a5, uint8_t tag, const uint8_t *v, size_t len);

/*! Add delta to the number of link EFs of the data EF of the link EF at
 *  the tip of link_path; a deleted data EF goes with its last link EF */
int ss_storage_link_adjust(const struct ss_list *link_path, int delta);

/*! Whether a data EF in the DF at the tip of path or below it has link EFs */
bool ss_storage_df_has_links(const struct ss_list *path);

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

/*! The files of the DF at the tip of path with a FID of 4 hex digits:
 *  directories (DFs, ADFs among them when adfs is true) and files with
 *  content (EFs). \returns 0, -EINVAL if the port cannot list a directory
 *  (both counts are then 0). */
int ss_storage_count_children(const struct ss_list *path, bool adfs, unsigned int *dfs, unsigned int *efs);

/*
 * Transactions: changes made between ss_storage_begin() and
 * ss_storage_commit() take effect all or none, also over a power loss
 * (storage.c: the undo journal). Inside a transaction the changes are
 * visible at once; ss_storage_abort() takes them back. Writes, length
 * changes and new files can be part of a transaction; deleting a file,
 * a new directory and a new FCP cannot (-EBUSY). One transaction at a time.
 * Unless built with CONFIG_DISABLE_ATOMIC_WRITES, every write outside a
 * transaction is a transaction of its own, so it is done whole or not at
 * all.
 */

/*! Size of the undo journal in stored bytes (hex text: two per byte) */
#ifndef SS_STORAGE_JOURNAL_MAX
#define SS_STORAGE_JOURNAL_MAX 8192
#endif

/*! Begin a transaction (an interrupted one is undone first).
 *  \returns 0, -EBUSY if one is open, -EIO. */
int ss_storage_begin(void);
/*! Make the changes of the open transaction final.
 *  \returns 0, -EINVAL if none is open, -EIO (the transaction stays open). */
int ss_storage_commit(void);
/*! Undo the changes of the open transaction and end it.
 *  \returns 0, -EIO if the journal could not be undone (it is kept and undone
 *           at the next recovery). */
int ss_storage_abort(void);
/*! At power-up: undo a transaction that a power loss interrupted. */
int ss_storage_recover(void);
/*! A transaction is open. */
bool ss_storage_in_transaction(void);
/*! Stored bytes left in the journal of the open transaction (a change whose
 *  undo record does not fit fails with -ENOSPC). */
size_t ss_storage_journal_room(void);

/*
 * Blobs: internal data of the card that is not part of the file system (the
 * Java Card heap and load files), named by a 32-bit id and stored next to
 * the files of the MF without an FCP. A write replaces the whole blob and is
 * not a transaction: callers that need atomicity keep two copies.
 */

/*! Size of a blob in bytes, -ENOENT if there is none. */
long ss_storage_blob_size(uint32_t id);
/*! Read len bytes from offset. \returns 0, -ENOENT, -EIO, -EINVAL. */
int ss_storage_blob_read(uint32_t id, size_t offset, uint8_t *out, size_t len);
/*! Replace a blob (created if missing). \returns 0, -EIO, -EINVAL. */
int ss_storage_blob_write(uint32_t id, const uint8_t *data, size_t len);
/*! Append to an existing blob. \returns 0, -ENOENT, -EIO, -EINVAL. */
int ss_storage_blob_append(uint32_t id, const uint8_t *data, size_t len);
/*! Delete a blob. \returns 0, -ENOENT, -EINVAL. */
int ss_storage_blob_delete(uint32_t id);
