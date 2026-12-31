/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Status words (SW1 SW2) that the card returns. Values from ETSI TS 102 221
 * V17.4.0 section 10.2.1; the application errors '98XX' are those of
 * INCREASE and AUTHENTICATE (3GPP TS 31.102).
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

enum sim_status_word {
	/* 10.2.1.1 Normal processing */
	SS_SW_OK = 0x9000,
	SS_SW_OK_PROACTIVE = 0x9100, /* 91XX: XX bytes of a proactive command pending */
	SS_SW_OK_DATA_TRANSFER = 0x9200, /* 92XX: XX bytes of a data transfer response */

	/* 10.2.1.2 Postponed processing */
	SS_SW_TOOLKIT_BUSY = 0x9300,

	/* 10.2.1.3 Warnings */
	SS_SW_WARN_UNCHANGED = 0x6200,
	SS_SW_WARN_DATA_CORRUPTED = 0x6281,
	SS_SW_WARN_END_REACHED = 0x6282,
	SS_SW_WARN_FILE_DEACTIVATED = 0x6283,
	SS_SW_WARN_FILE_TERMINATED = 0x6285,
	SS_SW_WARN_MORE_DATA = 0x62F1,
	SS_SW_WARN_MORE_DATA_PROACTIVE = 0x62F3,
	SS_SW_WARN_DATA_EXPECTED = 0x63F1,
	SS_SW_WARN_VERIFY_FAILED = 0x63C0, /* 63CX: X retries left */

	/* 10.2.1.4 Execution errors */
	SS_SW_ERR_EXEC_UNCHANGED = 0x6400,
	SS_SW_ERR_MEMORY = 0x6581,

	/* 10.2.1.5 Checking errors */
	SS_SW_ERR_LENGTH = 0x6700,
	SS_SW_ERR_P1P2 = 0x6B00,
	SS_SW_ERR_INS = 0x6D00,
	SS_SW_ERR_CLA = 0x6E00,
	SS_SW_ERR_UNKNOWN = 0x6F00,

	/* 10.2.1.5 Functions in CLA not supported */
	SS_SW_ERR_CLA_FUNCTION = 0x6800,
	SS_SW_ERR_LCHAN_NOT_SUPPORTED = 0x6881,
	SS_SW_ERR_SM_NOT_SUPPORTED = 0x6882,

	/* 10.2.1.5 Command not allowed */
	SS_SW_ERR_NOT_ALLOWED = 0x6900,
	SS_SW_ERR_FILE_STRUCTURE = 0x6981,
	SS_SW_ERR_SECURITY_STATUS = 0x6982,
	SS_SW_ERR_AUTH_BLOCKED = 0x6983,
	SS_SW_ERR_DATA_INVALIDATED = 0x6984,
	SS_SW_ERR_CONDITIONS = 0x6985,
	SS_SW_ERR_NO_EF = 0x6986,
	SS_SW_ERR_SECURE_CHANNEL = 0x6989,

	/* 10.2.1.5 Wrong parameters */
	SS_SW_ERR_DATA = 0x6A80,
	SS_SW_ERR_FUNCTION_NOT_SUPPORTED = 0x6A81,
	SS_SW_ERR_FILE_NOT_FOUND = 0x6A82,
	SS_SW_ERR_RECORD_NOT_FOUND = 0x6A83,
	SS_SW_ERR_NO_SPACE = 0x6A84,
	SS_SW_ERR_P1P2_INCORRECT = 0x6A86,
	SS_SW_ERR_LC_P1P2 = 0x6A87,
	SS_SW_ERR_REF_NOT_FOUND = 0x6A88,
	SS_SW_ERR_FILE_EXISTS = 0x6A89,

	/* 10.2.1.6 Application errors */
	/* 3GPP2 C.S0023 4.9.3: BCMCS */
	SS_SW_ERR_BAK_ID = 0x9402,
	SS_SW_ERR_FLOW_ID = 0x9404,
	/* TS 51.011 9.4.5 (GSM 11.11), 3GPP2 C.S0023 4.4: authentication failed */
	SS_SW_ERR_AUTH_2G = 0x9804,
	/* 3GPP2 C.S0023 4.4 and C.S0065 4.1.1: out of sequence (not one of TS
	 * 51.011 9.4.5) */
	SS_SW_ERR_OUT_OF_SEQUENCE = 0x9834,
	SS_SW_ERR_MAX_VALUE = 0x9850,
	SS_SW_ERR_AUTH_FAILED = 0x9862,
	SS_SW_ERR_SESSION_EXPIRED = 0x9863,
	/* SUSPEND UICC refused by an application (TS 102 241 10.2.2.2) */
	SS_SW_SUSPEND_REFUSED = 0x9864,
	/* TS 31.102 7.3.1: security context not supported */
	SS_SW_ERR_AUTH_CONTEXT = 0x9864,
};

/*! True for a status word of normal processing or a warning: 9000, 91XX,
 *  61XX, 62XX and 63XX. */
bool ss_sw_is_successful(uint16_t sw);
