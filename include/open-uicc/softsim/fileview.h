/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*! \file fileview.h
 *  File access of card applications (the FileView and AdminFileView of
 *  ETSI TS 102 241 7).
 *
 *  An application gets a view of the UICC file system or of the file
 *  system of an ADF when its INSTALL gave it an access domain for that
 *  file system (TS 102 226 8.2.1.3.2.2.2: UICC access application specific
 *  parameters '81', UICC administrative access parameters '82' in 'EA', or
 *  the access domain of the SIM toolkit parameters 'CA'). The access domain
 *  decides, independently of the PIN states at the terminal interface
 *  (TS 102 226 6.2, 8.2.1.3.2.5):
 *
 *  - '00' full access: everything but NEVER;
 *  - '02' UICC access mechanism: the security conditions are met for the
 *    key references of the access domain data (application PINs 1..8,
 *    ADM1..ADM10, local PINs) and, with its ALWAYS bit, for ALWAYS;
 *  - 'FF' no access: there is no view.
 *
 *  A view has its own current file and record, starting at the MF or at
 *  the ADF, and never leaves its file system. Each operation returns the
 *  status word TS 102 221 gives for the command ('9000' on success). */

struct ss_fileview;

/*! A view of the UICC file system (fs_aid NULL) or of the ADF with fs_aid,
 *  for the installed application app_aid; admin for the AdminFileView
 *  (CREATE, DELETE, RESIZE FILE besides). NULL when the application has no
 *  access domain for it, or 'FF'. */
struct ss_fileview *ss_fv_open(const uint8_t *app_aid, size_t app_aid_len, const uint8_t *fs_aid, size_t fs_aid_len,
			       bool admin);
void ss_fv_close(struct ss_fileview *fv);

/*! SELECT by file identifier from the current DF, or by path (FIDs, 2
 *  bytes each) from the root of the view; the FCP goes to fcp unless NULL
 *  (at most *fcp_len bytes, set to the length) */
uint16_t ss_fv_select(struct ss_fileview *fv, uint16_t fid, uint8_t *fcp, size_t *fcp_len);
uint16_t ss_fv_select_path(struct ss_fileview *fv, const uint8_t *path, size_t path_len, uint8_t *fcp, size_t *fcp_len);
/*! The EF with the short file identifier sfi (1 to 30) in the current DF */
uint16_t ss_fv_select_sfi(struct ss_fileview *fv, uint8_t sfi);
/*! The current file of the view: its path of FIDs from the MF, or from an
 *  ADF ('7FFF' first, at most 8 bytes) with the AID of the ADF (at most 16
 *  bytes); false if there is none */
bool ss_fv_path(struct ss_fileview *fv, uint8_t *path, size_t *path_len, uint8_t *aid, size_t *aid_len);
/*! STATUS: the FCP of the current DF */
uint16_t ss_fv_status(struct ss_fileview *fv, uint8_t *fcp, size_t *fcp_len);

/*! A command of the GSM interface (class 'A0', 3GPP TS 51.011 9) on the
 *  view, for the SIM API of 3GPP TS 43.019: cmd is the header with P3 and
 *  the data; a '9FXX' answer is followed by GET RESPONSE, whose status word
 *  is returned. The response data go to out (at most *out_len bytes, set
 *  to the length). */
uint16_t ss_fv_gsm(struct ss_fileview *fv, const uint8_t *cmd, size_t cmd_len, uint8_t *out, size_t *out_len);
/*! The current EF of the view: its structure ('00' transparent, '01' linear
 *  fixed, '03' cyclic, as TS 51.011 9.2.1), its record length and number
 *  of records, or its size; false without a current EF */
bool ss_fv_ef(struct ss_fileview *fv, uint8_t *structure, uint16_t *rec_len, uint16_t *records, uint32_t *size);

uint16_t ss_fv_read_binary(struct ss_fileview *fv, uint16_t offset, uint8_t *data, size_t len);
uint16_t ss_fv_update_binary(struct ss_fileview *fv, uint16_t offset, const uint8_t *data, size_t len);
/*! mode: '02' next, '03' previous, '04' absolute (record 0: current) */
uint16_t ss_fv_read_record(struct ss_fileview *fv, uint8_t record, uint8_t mode, uint8_t *data, size_t len);
/*! READ RECORD of the whole record, whatever its length: at most *len
 *  bytes, *len set to the record length */
uint16_t ss_fv_read_record_full(struct ss_fileview *fv, uint8_t record, uint8_t mode, uint8_t *data, size_t *len);
uint16_t ss_fv_update_record(struct ss_fileview *fv, uint8_t record, uint8_t mode, const uint8_t *data, size_t len);
/*! SEARCH RECORD, simple search forward from record 1 (TS 102 221
 *  11.1.7): the numbers of the records found go to found, their count to
 *  *count */
uint16_t ss_fv_search_record(struct ss_fileview *fv, const uint8_t *pattern, size_t len, uint8_t *found, size_t *count);
/*! SEARCH RECORD with its P1 (a record number) and P2 (the mode, TS 102
 *  221 table 11.12: '04' or '05' simple search forward or backward from
 *  P1, '06' enhanced search with the search indication first in data) */
uint16_t ss_fv_search(struct ss_fileview *fv, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, uint8_t *found,
		      size_t *count);
/*! INCREASE: the new value goes to result (record length plus value) */
uint16_t ss_fv_increase(struct ss_fileview *fv, const uint8_t *value, size_t len, uint8_t *result, size_t *result_len);
/*! RETRIEVE DATA of the current BER-TLV EF (TS 102 221 11.3.1): the first
 *  block of the data object with tag (context-specific, 1 to 3 bytes: 0x80,
 *  0x9F1F, 0x9F8101), or the next block (tag ignored); at most *len bytes to data,
 *  *len set to the bytes returned. '62F1' (more data) asks for a next
 *  block. */
uint16_t ss_fv_retrieve_data(struct ss_fileview *fv, uint32_t tag, bool first, uint8_t *data, size_t *len);
/*! SET DATA of the current BER-TLV EF (TS 102 221 11.3.2): the first block
 *  starts with the tag and length of the data object, followed by the
 *  start of its value (no value: the object is deleted); next blocks carry
 *  more of the value */
uint16_t ss_fv_set_data(struct ss_fileview *fv, bool first, const uint8_t *data, size_t len);
uint16_t ss_fv_activate(struct ss_fileview *fv);
uint16_t ss_fv_deactivate(struct ss_fileview *fv);

/*! AdminFileView: CREATE FILE in the current DF with an FCP template
 *  ('62' ...), DELETE FILE of a child, RESIZE FILE */
uint16_t ss_fv_create_file(struct ss_fileview *fv, const uint8_t *fcp, size_t fcp_len);
uint16_t ss_fv_delete_file(struct ss_fileview *fv, uint16_t fid);
uint16_t ss_fv_resize_file(struct ss_fileview *fv, const uint8_t *data, size_t len);
