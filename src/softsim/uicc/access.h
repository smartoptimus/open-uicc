/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Access conditions of files: access rules in EF.ARR, referenced from FCP
 * tag '8B' (ETSI TS 102 221 V17.4.0 9.2.4 to 9.2.7, ISO/IEC 7816-4).
 */

#pragma once

#include <stdbool.h>
#include <open-uicc/softsim/file.h>
#include "uicc_lchan.h"

/*! What a command does, for the access mode byte (ISO/IEC 7816-4 tables 16
 *  to 18). The value matches the bit of the AM byte; EF and DF meanings
 *  share bits. SS_ACCESS_INTENTION_OTHER never matches an AM byte. */
enum ss_access_intention {
	SS_ACCESS_INTENTION_OTHER = 0,
	/* EF */
	SS_ACCESS_INTENTION_EF_READ = 0x01, /*!< READ BINARY, READ RECORD, SEARCH */
	SS_ACCESS_INTENTION_EF_UPDATE_ERASE = 0x02, /*!< UPDATE BINARY, UPDATE RECORD, ERASE */
	SS_ACCESS_INTENTION_EF_WRITE = 0x04, /*!< WRITE BINARY, WRITE RECORD, APPEND RECORD */
	/* DF */
	SS_ACCESS_INTENTION_DF_DELETE_FILE = 0x01, /*!< DELETE FILE of a child */
	SS_ACCESS_INTENTION_DF_CREATE_EF = 0x02, /*!< CREATE FILE of an EF */
	SS_ACCESS_INTENTION_DF_CREATE_DF = 0x04, /*!< CREATE FILE of a DF */
	/* EF and DF */
	SS_ACCESS_INTENTION_EFDF_DEACTIVATE_FILE = 0x08,
	SS_ACCESS_INTENTION_EFDF_ACTIVATE_FILE = 0x10,
	SS_ACCESS_INTENTION_EFDF_TERMINATE_CARD_OR_DF = 0x20, /*!< TERMINATE EF, DF, CARD USAGE */
	SS_ACCESS_INTENTION_EFDF_DELETE_FILE_SELF = 0x40, /*!< DELETE FILE of the file itself */
};

/*! Load the access rule of the file selected on a channel into its .access
 *  (once). A missing, unsupported or malformed rule leaves .access NULL,
 *  which refuses every access. */
void ss_access_populate(struct ss_lchan *lchan);

/*! Decide whether the command may act on the file selected on its channel.
 *  Before the MF reaches the operational state (or while there is no MF),
 *  every command is allowed (personalization). */
bool ss_access_check_command(struct ss_apdu *apdu, enum ss_access_intention intention);

/*! The access condition of the GSM interface (TS 51.011 9.3 table 10) for
 *  an operation on the file selected on a channel: '0' ALW, '1' CHV1, '2'
 *  CHV2, '4'..'E' ADM, 'F' NEV, from the first security condition of the
 *  access mode that covers it (the first of an OR template). A command
 *  without a bit in the AM byte (INCREASE) is given by its INS with
 *  SS_ACCESS_INTENTION_OTHER, ins 0 otherwise. */
uint8_t ss_access_gsm_condition(struct ss_lchan *lchan, enum ss_access_intention intention, uint8_t ins);
