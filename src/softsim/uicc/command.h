/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The table of commands handled by the file system side of the card and
 * how to find one for an APDU.
 */

#pragma once

#include <stdint.h>

struct ss_apdu;

/* Command cases (ISO/IEC 7816-3 12.1): what follows the header. Knowing it
 * per command lets the dispatcher split a script of remote commands
 * (compact format, ETSI TS 102 226) and check the lengths of a T=0 TPDU. */
enum ss_command_case {
	SS_COMMAND_CASE_UNDEF = 0,
	/* header only */
	SS_COMMAND_CASE_1,
	/* header, Le */
	SS_COMMAND_CASE_2,
	/* header, Lc, data */
	SS_COMMAND_CASE_3,
	/* header, Lc, data, Le */
	SS_COMMAND_CASE_4,
};

struct ss_command {
	const char *name;
	/* the command matches when (stripped CLA & cla_mask) == cla */
	uint8_t cla;
	uint8_t cla_mask;
	uint8_t ins;
	/* 0: '9000'; > 0: the status word; < 0: '6F00'. A status word set in
	 * apdu->sw takes precedence. */
	int (*handler)(struct ss_apdu *apdu);
	enum ss_command_case case_;
	/* optional: the case from the header, for a command that has more
	 * than one (it overrides case_) */
	enum ss_command_case (*case_of)(const struct ss_apdu *apdu);
};

/* The command for the CLA and INS of the APDU; NULL with apdu->sw set to
 * '6E00' (no command of this class) or '6D00' (unknown instruction) */
const struct ss_command *ss_command_match(struct ss_apdu *apdu);
