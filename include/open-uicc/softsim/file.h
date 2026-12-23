/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * A file of the card file system as one hop of a path. A path is a list
 * (include/open-uicc/softsim/list.h) of struct ss_file from the MF to the
 * file at its tip; struct ss_file.list.previous leads towards the MF.
 */

#pragma once

#include <stdint.h>
#include <open-uicc/softsim/list.h>

struct ss_buf;
struct ss_fcp_file_descr;

/*! One file on a path. A file that is on a path exists in storage and has
 *  its file descriptor (fcp_file_descr) loaded.
 *
 *  Selection (ss_fs_select()) also loads the FCI and the DF name of the file
 *  and of the files above it. The access rule is loaded separately by
 *  ss_access_populate(), when a command selects the file for the terminal.
 *  Files put on a path for internal use may leave aid, fci and access NULL. */
struct ss_file {
	/*! node of the path (first member) */
	struct ss_list list;

	/*! file identifier: 16 bits, or 32 bits for internal files */
	uint32_t fid;

	/*! DF name (AID) of an ADF, else NULL */
	struct ss_buf *aid;

	/*! FCI as returned by SELECT: the FCP template ('62') of TS 102 221
	 *  11.1.1.3. Always well formed (ss_fcp_normalize()): it is checked when
	 *  the file is loaded, and code that changes or replaces it keeps it so. */
	struct ss_buf *fci;

	/*! decoded file descriptor (tag '82') */
	struct ss_fcp_file_descr *fcp_file_descr;

	/*! access rule that applies to the file: the EF.ARR record (with its 'FF'
	 *  padding) that its FCP references, owned by the file. NULL: no rule
	 *  loaded, every access is refused. Set only by ss_access_populate(),
	 *  which checks the rule first. */
	struct ss_buf *access;

	/*! the security environment (SE ID, TS 102 221 9.3) the rule was
	 *  taken for when the FCP references EF.ARR records by SE ID; 0xFF:
	 *  a rule that does not depend on it */
	uint8_t access_se;
};

/*! The file at the tip of a path, NULL for an empty path. */
struct ss_file *ss_get_file_from_path(const struct ss_list *path);

/*! The file before the tip of a path (its parent), NULL if the path has fewer
 *  than two files. */
struct ss_file *ss_get_parent_file_from_path(const struct ss_list *path);
