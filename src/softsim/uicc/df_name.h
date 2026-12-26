/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * DF names (AIDs of ADFs, ETSI TS 102 221 V17.4.0 8.4.1) and their FIDs.
 * The parent DF keeps an internal table, EF A1DF1D01: records of 18 bytes,
 * the DF name (16 bytes, padded with 'FF') and the FID (2 bytes).
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

struct ss_list;

/*! Register the DF name (FCP tag '84') of the DF at the tip of path in the
 *  table of its parent; the table is created when missing. A DF without a
 *  name is not registered. \returns 0, -EINVAL. */
int ss_df_name_update(struct ss_list *path);

/*! FID of the first DF whose name starts with df_name (selection by a
 *  partial DF name), from the table of the current DF of path.
 *  \returns the FID, -EINVAL if none. */
int ss_df_name_resolve(struct ss_list *path, const uint8_t *df_name, size_t df_name_len);

/*! As ss_df_name_resolve(), without logging a name that is not there. */
int ss_df_name_lookup(struct ss_list *path, const uint8_t *df_name, size_t df_name_len);
