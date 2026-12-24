/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Port of file access for the storage layer (src/softsim/storage.c). The
 * semantics follow the C library functions of the same name; paths are
 * shorter than SS_STORAGE_PATH_MAX. src/softsim/fs.c is a POSIX
 * implementation; every function is weak, so an integrator can replace any
 * of them (see docs/integration.md).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/*! An open file of the port */
typedef void *ss_FILE;

/*! Open a file; mode as fopen() ("r", "r+", "w"). NULL on failure. */
ss_FILE ss_fopen(char *path, char *mode) __attribute__((weak));
/*! Close a file; 0 on success. */
int ss_fclose(ss_FILE f) __attribute__((weak));
/*! Read up to nmemb items of size bytes; returns the number of items. */
size_t ss_fread(void *ptr, size_t size, size_t nmemb, ss_FILE f) __attribute__((weak));
/*! Write count items of size bytes; returns the number of items. */
size_t ss_fwrite(const void *ptr, size_t size, size_t count, ss_FILE f) __attribute__((weak));
/*! Set the position (whence SEEK_SET, SEEK_CUR, SEEK_END); 0 on success. */
int ss_fseek(ss_FILE f, long offset, int whence) __attribute__((weak));
/*! Size of a file in bytes, -1 on failure. */
int ss_file_size(const char *path) __attribute__((weak));
/*! Delete a file (not a directory); 0 on success, negative on failure. */
int ss_delete_file(const char *path) __attribute__((weak));
/*! Delete a directory with all its content; 0 on success. */
int ss_delete_dir(const char *path) __attribute__((weak));
/*! Check access to a path, as access(); 0 if allowed. */
int ss_access(const char *path, int amode) __attribute__((weak));
/*! Create a directory; 0 on success. */
int ss_create_dir(const char *path, uint32_t mode) __attribute__((weak));
/*! Cut a file to len bytes; 0 on success. Optional: without it, the storage
 *  layer cannot shrink a file in place (RESIZE FILE then rewrites it). */
int ss_truncate(const char *path, size_t len) __attribute__((weak));
/*! Call fn for the name of every entry of a directory but "." and ".."
 *  until it returns non-zero; 0 on success. Optional: without it, the
 *  storage layer cannot count the files of a DF (the SELECT response of the
 *  GSM interface then gives 0). */
int ss_list_dir(const char *path, int (*fn)(const char *name, void *arg), void *arg) __attribute__((weak));
