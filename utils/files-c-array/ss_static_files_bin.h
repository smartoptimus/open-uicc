/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The profile tree as C arrays for a ROM image, made by
 * utils/tree.py c-array --mode bin (ss_static_files_bin.c). Names are the
 * paths below the tree root ("/3f00/2fe2", "/3f00/2fe2.def"); the data is
 * the bytes (for CONFIG_COMPACT_STORAGE), size in bytes.
 */

#pragma once

#include <stdint.h>

typedef struct {
	const char *name;
	const uint8_t *data;
	const uint32_t size;
} ss_file_t;

typedef struct {
	const char *name;
} ss_dir_t;

extern const ss_file_t *ss_files;
extern const ss_dir_t *ss_dirs;
extern const uint32_t ss_files_len;
extern const uint32_t ss_dirs_len;
