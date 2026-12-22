/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * List of changed files for REFRESH, coded as the value of the File List
 * data object (ETSI TS 102 223 8.18): one byte with the number of files,
 * then the full path of each file, 2 bytes per FID, starting with '3F00'. An
 * ADF is given as '7FFF'.
 *
 * In memory a path is followed by '3F00', which is the start of the next path
 * or, after the last one, a terminator that is not counted in the length.
 */

#pragma once

#include <stdint.h>
#include <open-uicc/softsim/log.h>

struct ss_list;

/* Both can be set at build time. SS_FS_CHG_PATH_MAXLEN bytes hold one packed
 * path with its terminator: 10 bytes for MF/DF/DF/EF. The list holds
 * SS_FS_CHG_MAX_FILES such paths; it exists twice per session (alone and in
 * the REFRESH state), so a small heap may need smaller values. */
#ifndef SS_FS_CHG_PATH_MAXLEN
#define SS_FS_CHG_PATH_MAXLEN 20
#endif
#ifndef SS_FS_CHG_MAX_FILES
#define SS_FS_CHG_MAX_FILES 100
#endif
#define SS_FS_CHG_BUF_SIZE (SS_FS_CHG_PATH_MAXLEN * SS_FS_CHG_MAX_FILES)
#if (SS_FS_CHG_PATH_MAXLEN % 2) || (SS_FS_CHG_PATH_MAXLEN < 10)
#error SS_FS_CHG_PATH_MAXLEN must be even and at least 10 (MF/DF/DF/EF plus terminator)
#endif

/*! Add the file at the tip of path, unless it is already listed or is a
 *  secret internal file (a001..a004 in the MF), which is never reported.
 *  \returns 0; 1 when less than two more paths fit; -ENOMEM when this one
 *           does not fit; -EINVAL for a path that cannot be packed or a
 *           corrupt list. */
int ss_fs_chg_add(uint8_t filelist[SS_FS_CHG_BUF_SIZE], const struct ss_list *path);

/*! Number of bytes of the File List value (count byte and paths), -EINVAL
 *  for a corrupt list. */
int ss_fs_chg_len(const uint8_t filelist[SS_FS_CHG_BUF_SIZE]);

/*! Log the paths of a list. */
void ss_fs_chg_dump(const uint8_t filelist[SS_FS_CHG_BUF_SIZE], uint8_t indent, enum log_subsys subsys,
		    enum log_level level);
