/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stddef.h>
#include <open-uicc/softsim/utils.h>

/*! Set len bytes to zero in a way the compiler does not remove, for secrets
 *  that go out of use. */
void ss_memzero(void *ptr, size_t len);
