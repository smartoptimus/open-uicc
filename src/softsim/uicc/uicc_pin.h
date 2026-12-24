/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * PIN commands of ETSI TS 102 221 V17.4.0 (11.1.9 to 11.1.13) and the PIN
 * status template (9.5.2). PINs, PUKs and counters are in the internal file
 * 3F00/A003, layout in docs/configuration.md.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

struct ss_apdu;
struct ss_buf;
struct ss_lchan;

/*! Key references (TS 102 221 table 9.3) of the PINs in the profile */
enum pin {
	SS_PIN_1 = 0x01,
	SS_PIN_2 = 0x81,
	SS_PIN_ADM1 = 0x0A,
};

int ss_uicc_pin_cmd_verify_pin(struct ss_apdu *apdu);
int ss_uicc_pin_cmd_change_pin(struct ss_apdu *apdu);
int ss_uicc_pin_cmd_disable_pin(struct ss_apdu *apdu);
int ss_uicc_pin_cmd_enable_pin(struct ss_apdu *apdu);
int ss_uicc_pin_cmd_unblock_pin(struct ss_apdu *apdu);

/*! True if the PIN with the key reference holds on the channel: verified
 *  there, or disabled. Unknown key references never hold. */
bool ss_uicc_pin_verified(enum pin pin_no, const struct ss_lchan *lchan);
/* The state of the PIN of key_ref for the CHV statuses of GSM (TS 51.011
 * 9.2.1): enabled, the tries left of the PIN and of its PUK; -1 if the
 * profile has no such PIN */
int ss_uicc_pin_status(uint8_t key_ref, bool *enabled, uint8_t *tries, uint8_t *puk_tries);

/*! Set the PS_DO ('90') of a PIN status template (the value of 'C6') from
 *  the PINs it lists: bit b8 of the first byte stands for the first key
 *  reference ('83') in the template, b7 for the second, and so on; a set bit
 *  means enabled. \returns 0, -EINVAL. */
int ss_uicc_pin_update_pst_do(struct ss_buf *pin_stat_templ);

/*! The security environment of a channel (TS 102 221 9.3.1, table 9.0d and
 *  9.1): SE01 when the application PIN is enabled (the global PIN of the
 *  active application, or, without one, every application PIN on the card),
 *  or when it is disabled and the Universal PIN is enabled but not used for
 *  it (this card has no replacement by the Universal PIN); SE00 else. */
uint8_t ss_uicc_pin_se(const struct ss_lchan *lchan);

/*! A PIN status template with PIN1, PIN2 and ADM1, PS_DO set. */
struct ss_buf *ss_uicc_pin_gen_pst_do(void);

/* ---- The PINs as CVMs of the GlobalPlatform Card API (uicc_pin.c) */

struct ss_pin_state;

/* The state of a CVM (GP Card Specification 2.3.1 8.2.2.2) */
struct ss_pin_cvm {
	bool active; /* a value and a try limit: not NOT_READY */
	bool submitted; /* INVALID_SUBMISSION or VALIDATED */
	bool verified; /* VALIDATED */
	bool blocked; /* BLOCKED */
	uint8_t tries; /* the try counter: tries left */
};

/* Changes of a CVM */
enum ss_pin_cvm_op {
	SS_PIN_CVM_UPDATE = 1, /* a new value */
	SS_PIN_CVM_TRY_LIMIT, /* a new try limit */
	SS_PIN_CVM_RESET, /* back to ACTIVE, not from BLOCKED */
	SS_PIN_CVM_BLOCK, /* to BLOCKED */
	SS_PIN_CVM_UNBLOCK, /* back to ACTIVE, also from BLOCKED */
};

/* A record of the PIN file and its CVM state bits, for undo */
#define SS_PIN_CVM_SAVE_LEN 23

/* Key references that are CVMs: the PINs that may be disabled */
bool ss_uicc_pin_cvm_id(uint8_t key_ref);
/* 0, -ENOENT if there is no such PIN, -EIO */
int ss_uicc_pin_cvm_state(const struct ss_pin_state *ps, uint8_t key_ref, struct ss_pin_cvm *st);
/* Compare value (8 bytes, the PIN coding: ASCII digits padded with 'FF';
 * valid false for a value that could not be converted, a wrong one);
 * 0 for a match, 1 for none (also blocked or not active), < 0 */
int ss_uicc_pin_cvm_verify(struct ss_pin_state *ps, uint8_t key_ref, const uint8_t *value, bool valid);
/* Change a CVM: value (8 bytes) for SS_PIN_CVM_UPDATE, limit for
 * SS_PIN_CVM_TRY_LIMIT; 1 when done, 0 when not allowed, < 0 */
int ss_uicc_pin_cvm_change(struct ss_pin_state *ps, uint8_t key_ref, enum ss_pin_cvm_op op, const uint8_t *value,
			   uint8_t limit);
/* Keep and put back a CVM (SS_PIN_CVM_SAVE_LEN bytes) */
int ss_uicc_pin_cvm_save(const struct ss_pin_state *ps, uint8_t key_ref, uint8_t *out);
int ss_uicc_pin_cvm_restore(struct ss_pin_state *ps, uint8_t key_ref, const uint8_t *in);
