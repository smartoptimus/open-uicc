/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Test helper: make the secret files (a001, a003, a004, a008) unreadable
 * before a test starts, as a production profile does.
 *
 * The rule of EF.ARR (MF) record 7, which the FCPs of these files reference,
 * is replaced with READ:NEVER, UPDATE:ADM, ACTIVATE/DEACTIVATE:ADM. A test
 * built with SS_TEST_SECRET_READ_NEVER calls secret_lock() first and must
 * then give the same output as without it: the card reads its own keys
 * without an access check.
 */

#pragma once

#ifdef SS_TEST_SECRET_READ_NEVER

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/fs.h"

#define SECRET_ARR_FID 0x2F06
#define SECRET_ARR_RECORD 7
#define SECRET_ARR_RECORD_LEN 40

/* AM_DO '80' read -> SC_DO '97' never; AM_DO '80' update -> CRT ADM;
 * AM_DO '80' activate/deactivate (as in record 6) -> CRT ADM */
#define SECRET_ARR_RULE_READ_NEVER \
	"8001019700"               \
	"800102a40683010a950108"   \
	"800100a40683010a950108"

static inline void secret_lock(void)
{
	uint8_t rule[SECRET_ARR_RECORD_LEN];
	uint8_t parsed[SECRET_ARR_RECORD_LEN];
	struct ss_list path;
	size_t len;

	/* ss_binary_from_hexstr() fills the rest of its buffer with zeros; the
	 * record is padded with 'FF' */
	len = ss_binary_from_hexstr(parsed, sizeof(parsed), SECRET_ARR_RULE_READ_NEVER);
	assert(len == 27);
	memset(rule, 0xff, sizeof(rule));
	memcpy(rule, parsed, len);

	ss_fs_init(&path);
	assert(ss_fs_select(&path, SECRET_ARR_FID) == 0);
	assert(ss_fs_write_file_record(&path, SECRET_ARR_RECORD, rule, sizeof(rule)) == 0);
	ss_path_reset(&path);
}

#else

static inline void secret_lock(void)
{
}

#endif
