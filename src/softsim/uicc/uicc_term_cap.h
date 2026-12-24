/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * TERMINAL CAPABILITY (ETSI TS 102 221 V17 11.1.19).
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

struct ss_apdu;

/* What the terminal indicated since the last reset (all zero: nothing) */
struct ss_term_cap {
	/* '80' terminal power supply (11.1.19.2.1) */
	bool power_supply_present;
	uint8_t used_voltage_class;
	/* mA */
	uint8_t max_power;
	/* in units of 0.1 MHz */
	uint8_t used_frequency;
	/* '81' extended logical channels terminal support (11.1.19.2.2) */
	bool extended_lchan;
	/* '82' additional interfaces (11.1.19.2.3); b1: UICC-CLF */
	uint8_t additional_interfaces;
	/* '83' eUICC related capabilities (11.1.19.2.4), first byte */
	bool euicc_present;
	uint8_t euicc_caps;
	/* the value of the template as received, for the applications */
	bool present;
	uint8_t tmpl_len;
	uint8_t tmpl[64];
};

int ss_uicc_term_cap_cmd(struct ss_apdu *apdu);
