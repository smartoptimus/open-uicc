/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Short file identifiers (ETSI TS 102 221 V17.4.0 8.3 and 11.1.1.4.8).
 * Each DF keeps an internal table, EF 5F100001: 31 records of 2 bytes, record
 * N holds the FID of the EF with SFI N in that DF.
 */

#pragma once

#include <stdint.h>

struct ss_list;

/*! Create the SFI table in the DF at the tip of path. \returns 0, -EINVAL. */
int ss_sfi_create(const struct ss_list *path);

/*! Register the SFI of the EF at the tip of path in the table of its DF:
 *  FCP tag '88' with one byte gives the SFI in bits b8..b4, an empty '88'
 *  means none, a missing '88' means the 5 low bits of the FID.
 *  \returns 0 (also when the EF has no SFI), -EINVAL. */
int ss_sfi_update(const struct ss_list *path);

/*! FID of the EF with the SFI in the current DF of path (the DF of an EF at
 *  the tip). \returns the FID, -EINVAL if unknown. */
int ss_sfi_resolve(const struct ss_list *path, uint8_t sfi);
