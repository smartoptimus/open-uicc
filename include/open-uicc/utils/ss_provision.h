/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Personalization of the profile tree with the values of a personalization
 * string (ss_profile.h); utils/ss_provision.c says which files change.
 */

#pragma once

#include <open-uicc/utils/ss_profile.h>

/*! Write the values of a decoded string into the profile tree at the
 *  storage path. \returns 0, -1 if a needed value is missing or a file
 *  cannot be written (files written before stay written). */
int ss_profile_write(const struct ss_profile *profile);

/*! Decode a personalization string (NUL terminated, e.g. from an AT
 *  command) and write it. \returns 0, the error value of
 *  ss_profile_from_string(), or -1 from ss_profile_write(). */
int ss_profile_provisioning(const char *profile);
