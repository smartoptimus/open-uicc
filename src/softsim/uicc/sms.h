/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SMS transfer layer PDUs (TPDU) of 3GPP TS 23.040 section 9.2: decoding of
 * the PDUs that the network sends (SMS-DELIVER, SMS-STATUS-REPORT,
 * SMS-SUBMIT-REPORT) and encoding of those that the UICC sends
 * (SMS-DELIVER-REPORT, SMS-SUBMIT, SMS-COMMAND). Only the header is
 * handled; the user data follows the returned header length.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Octets of TP-User-Data in one SM (TS 23.040 9.2.3.24) */
#define SMS_MAX_SIZE 140
/* Longest header in front of the user data that this code encodes */
#define SMS_HDR_MAX_SIZE 24

/* TP-MTI (9.2.3.1). The two bits alone are ambiguous; the direction is
 * kept in bit 4 (set: from the MS to the SC). */
enum ss_sms_tp_mti {
	SMS_MTI_DELIVER = 0x00,
	SMS_MTI_SUBMIT_REPORT = 0x01,
	SMS_MTI_STATUS_REPORT = 0x02,
	SMS_MTI_DELIVER_REPORT = 0x10,
	SMS_MTI_SUBMIT = 0x11,
	SMS_MTI_COMMAND = 0x12,
	SMS_MTI_INVALID = 0xFF,
};

/* TP-VPF (9.2.3.3) */
enum ss_sms_tp_vpf {
	SMS_VPF_NONE = 0x00,
	SMS_VPF_ENHANCED = 0x01,
	SMS_VPF_RELATIVE = 0x02,
	SMS_VPF_ABSOLUTE = 0x03,
};

/* TP-CT (9.2.3.19) */
enum ss_sms_tp_ct {
	SMS_CT_ENQUIRY = 0x00,
	SMS_CT_CANCEL_STATUS = 0x01,
	SMS_CT_DELETE_MSG = 0x02,
	SMS_CT_ENABLE_STATUS = 0x03,
};

/* Information elements of the user data header that this code uses
 * (9.2.3.24) */
enum ss_sms_udh_ie {
	TS_23_040_IEI_CONCAT_SMS = 0x00, /* 8-bit reference */
	TS_23_040_IEI_CONCAT_SMS_REF = 0x08, /* 16-bit reference */
};

/* Address fields (9.1.2.5). digits holds the semi-octets as text:
 * '0'..'9', '*', '#', 'a', 'b', 'c'. */
struct ss_sms_addr {
	bool extension;
	uint8_t type_of_number;
	uint8_t numbering_plan;
	char digits[21];
};

struct ss_sms_deliver {
	bool tp_mms;
	bool tp_rp;
	bool tp_udhi;
	bool tp_sri;
	struct ss_sms_addr tp_oa;
	uint8_t tp_pid;
	uint8_t tp_dcs;
	uint8_t tp_scts[7];
	uint8_t tp_udl;
};

struct ss_sms_deliver_report {
	bool tp_udhi;
	uint8_t tp_fcs;
	uint8_t tp_pid;
	bool tp_pid_present;
	uint8_t tp_dcs;
	bool tp_dcs_present;
	uint8_t tp_udl;
	bool tp_udl_present;
};

struct ss_sms_submit {
	bool tp_rd;
	uint8_t tp_vpf;
	bool tp_rp;
	bool tp_udhi;
	bool tp_srr;
	uint8_t tp_mr;
	struct ss_sms_addr tp_da;
	uint8_t tp_pid;
	uint8_t tp_dcs;
	/* relative format: tp_vp[0] only */
	uint8_t tp_vp[7];
	uint8_t tp_udl;
};

struct ss_sms_submit_report {
	uint8_t tp_fcs;
};

struct ss_sms_status_report {
	uint8_t tp_mr;
	bool tp_mms;
	struct ss_sms_addr tp_ra;
	uint8_t tp_scts[7];
	uint8_t tp_dt[7];
	uint8_t tp_st;
};

struct ss_sms_command {
	bool tp_rd;
	bool tp_udhi;
	bool tp_srr;
	uint8_t tp_mr;
	uint8_t tp_pid;
	uint8_t tp_ct;
	uint8_t tp_mn;
	struct ss_sms_addr tp_da;
	uint8_t tp_cdl;
};

struct ss_sm_hdr {
	enum ss_sms_tp_mti tp_mti;
	union {
		struct ss_sms_deliver sms_deliver;
		struct ss_sms_deliver_report sms_deliver_report;
		struct ss_sms_status_report sms_status_report;
		struct ss_sms_submit_report sms_submit_report;
		struct ss_sms_submit sms_submit;
		struct ss_sms_command sms_command;
	} u;
};

/* Number of user data octets that TP-UDL announces under the data coding
 * scheme tp_dcs (TS 23.038 section 4): septets are packed 8 into 7 octets. */
size_t ss_sms_ud_octets(uint8_t tp_dcs, uint8_t tp_udl);

/* Both return the header length in octets or a negative errno. */
int ss_sms_hdr_decode(struct ss_sm_hdr *sm_hdr, const uint8_t *sms_tpdu, size_t sms_tpdu_len);
int ss_sms_hdr_encode(uint8_t *sms_tpdu, size_t sms_tpdu_len, const struct ss_sm_hdr *sm_hdr);
