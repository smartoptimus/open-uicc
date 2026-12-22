/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SMS TPDUs (3GPP TS 23.040 9.2.2) as the card reads and writes them:
 *
 * - decoded: SMS-DELIVER with all its fields, SMS-STATUS-REPORT,
 *   SMS-SUBMIT-REPORT;
 * - encoded: SMS-DELIVER-REPORT (RP-ERROR with TP-FCS, TP-PI), SMS-COMMAND,
 *   SMS-SUBMIT;
 * - the send queue: a message that fits one SM, and one that is split into
 *   concatenated SMs with an 8-bit reference (9.2.3.24.1), each as SEND
 *   SHORT MESSAGE (TS 31.111 6.6.9);
 * - concatenation IEs that 9.2.3.24.1 says to ignore (0 parts, part 0, part
 *   past the count): the SM is handled alone; reference 0 is a reference
 *   like any other.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/sms.h"
#include "src/softsim/uicc/uicc_sms_rx.h"
#include "src/softsim/uicc/uicc_sms_tx.h"

extern uint32_t ss_log_mask;

/* hex, spaces allowed */
static size_t unhex(uint8_t *out, size_t size, const char *hex)
{
	char compact[512];
	size_t n = 0;

	for (; *hex && n < sizeof(compact) - 1; hex++)
		if (*hex != ' ')
			compact[n++] = *hex;
	compact[n] = 0;
	return ss_binary_from_hexstr(out, size, compact);
}

static void addr(const char *what, const struct ss_sms_addr *a)
{
	printf(" %s: ext=%u ton=%u npi=%u digits=%s\n", what, a->extension, a->type_of_number, a->numbering_plan,
	       a->digits);
}

static int decode(struct ss_sm_hdr *h, const char *hex)
{
	uint8_t tpdu[200];
	size_t len = unhex(tpdu, sizeof(tpdu), hex);

	memset(h, 0, sizeof(*h));
	return ss_sms_hdr_decode(h, tpdu, len);
}

static void decoding(void)
{
	struct ss_sm_hdr h;
	int rc;

	printf("== decoding\n");
	/* SMS-DELIVER: MMS, RP, UDHI, SRI set; OA +4912345 (international,
	 * ISDN); PID '7F'; DCS 'F6'; SCTS; UDL 5 */
	rc = decode(&h, "e4 07 91 942143f5 7f f6 62102131445500 05 0270000102");
	assert(rc == 1 + 6 + 2 + 7 + 1 && h.tp_mti == SMS_MTI_DELIVER);
	printf("SMS-DELIVER: header %d octets, mms=%u rp=%u udhi=%u sri=%u pid=%02x dcs=%02x udl=%u\n", rc,
	       h.u.sms_deliver.tp_mms, h.u.sms_deliver.tp_rp, h.u.sms_deliver.tp_udhi, h.u.sms_deliver.tp_sri,
	       h.u.sms_deliver.tp_pid, h.u.sms_deliver.tp_dcs, h.u.sms_deliver.tp_udl);
	addr("TP-OA", &h.u.sms_deliver.tp_oa);
	printf(" TP-SCTS: %s\n", ss_hexdump(h.u.sms_deliver.tp_scts, 7));
	/* TP-MMS is "more messages" when clear (9.2.3.2): 0x04 set means none */
	rc = decode(&h, "04 0281 21 00 00 00000000000000 00");
	assert(rc > 0);
	printf("SMS-DELIVER, unknown number type: mms=%u\n", h.u.sms_deliver.tp_mms);
	addr("TP-OA", &h.u.sms_deliver.tp_oa);

	/* SMS-STATUS-REPORT: MR 5A, RA 3 digits, SCTS, DT, ST '00' */
	rc = decode(&h, "02 5a 03 81 21f3 62102131445500 62102131445600 00");
	assert(rc > 0 && h.tp_mti == SMS_MTI_STATUS_REPORT);
	printf("SMS-STATUS-REPORT: mr=%02x st=%02x dt=%s\n", h.u.sms_status_report.tp_mr, h.u.sms_status_report.tp_st,
	       ss_hexdump(h.u.sms_status_report.tp_dt, 7));
	addr("TP-RA", &h.u.sms_status_report.tp_ra);

	/* SMS-SUBMIT-REPORT for RP-ERROR: TP-FCS 'D0' (SIM storage full) */
	rc = decode(&h, "01 d0");
	assert(rc == 2 && h.tp_mti == SMS_MTI_SUBMIT_REPORT);
	printf("SMS-SUBMIT-REPORT: fcs=%02x\n", h.u.sms_submit_report.tp_fcs);
}

static void encode(const char *what, const struct ss_sm_hdr *h)
{
	uint8_t out[48];
	int rc = ss_sms_hdr_encode(out, sizeof(out), h);

	printf("%s: %s\n", what, rc > 0 ? ss_hexdump(out, (size_t)rc) : "error");
}

static void encoding(void)
{
	struct ss_sm_hdr h;

	printf("== encoding\n");
	/* SMS-DELIVER-REPORT for RP-ERROR: FCS 'D5' (error in MS), with PID,
	 * DCS and UDL */
	memset(&h, 0, sizeof(h));
	h.tp_mti = SMS_MTI_DELIVER_REPORT;
	h.u.sms_deliver_report.tp_fcs = 0xD5;
	h.u.sms_deliver_report.tp_pid = 0x7F;
	h.u.sms_deliver_report.tp_pid_present = true;
	h.u.sms_deliver_report.tp_dcs = 0xF6;
	h.u.sms_deliver_report.tp_dcs_present = true;
	h.u.sms_deliver_report.tp_udl = 3;
	h.u.sms_deliver_report.tp_udl_present = true;
	encode("SMS-DELIVER-REPORT", &h);

	/* SMS-COMMAND: delete message 7 of the SM with MR 33 to +123 */
	memset(&h, 0, sizeof(h));
	h.tp_mti = SMS_MTI_COMMAND;
	h.u.sms_command.tp_mr = 0x33;
	h.u.sms_command.tp_ct = SMS_CT_DELETE_MSG;
	h.u.sms_command.tp_mn = 7;
	h.u.sms_command.tp_da.extension = true;
	h.u.sms_command.tp_da.type_of_number = 1;
	h.u.sms_command.tp_da.numbering_plan = 1;
	strcpy(h.u.sms_command.tp_da.digits, "123");
	encode("SMS-COMMAND", &h);

	/* SMS-SUBMIT: status report requested, relative VP of 1 day ('A7'),
	 * DA 4 digits, 8-bit data, UDHI */
	memset(&h, 0, sizeof(h));
	h.tp_mti = SMS_MTI_SUBMIT;
	h.u.sms_submit.tp_srr = true;
	h.u.sms_submit.tp_udhi = true;
	h.u.sms_submit.tp_vpf = SMS_VPF_RELATIVE;
	h.u.sms_submit.tp_vp[0] = 0xA7;
	h.u.sms_submit.tp_mr = 0x01;
	h.u.sms_submit.tp_da.extension = true;
	h.u.sms_submit.tp_da.numbering_plan = 1;
	strcpy(h.u.sms_submit.tp_da.digits, "4711");
	h.u.sms_submit.tp_pid = 0x7F;
	h.u.sms_submit.tp_dcs = 0xF6;
	h.u.sms_submit.tp_udl = 0x10;
	encode("SMS-SUBMIT", &h);
}

/* Fetch what the queue announces, print it, answer with the result given
 * (TS 102 223 8.12) */
static int send_all(struct ss_context *ctx, const char *result_hex)
{
	uint8_t cmd[300], rsp[300];
	size_t len, rsp_len;
	int n = 0;

	for (;;) {
		uint16_t sw;

		ss_poll(ctx);
		len = unhex(cmd, sizeof(cmd), "80f2000c00");
		rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		sw = (uint16_t)(rsp[rsp_len - 2] << 8 | rsp[rsp_len - 1]);
		if (getenv("SMS_DEBUG"))
			printf("STATUS: %04x\n", sw);
		if ((sw >> 8) != 0x91)
			return n;
		len = unhex(cmd, sizeof(cmd), "8012000000");
		cmd[4] = (uint8_t)sw;
		rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		assert(rsp_len > 2 && rsp[0] == 0xD0);
		printf("SEND SHORT MESSAGE %d: %s\n", ++n, ss_hexdump(rsp, rsp_len - 2));
		len = unhex(cmd, sizeof(cmd), "801400000c8103011300820282818301");
		len += unhex(cmd + len, sizeof(cmd) - len, result_hex);
		ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		assert(n < 10);
	}
}

static int result = 99;

static void on_result(struct ss_context *ctx, int rc)
{
	(void)ctx;
	result = rc;
}

static void queue(void)
{
	struct ss_context *ctx = ss_new_ctx();
	uint8_t cmd[64], rsp[300], ud[200];
	struct ss_sm_hdr h;
	size_t len;
	int i;

	printf("== send queue\n");
	ss_reset(ctx);
	ss_log_mask = getenv("SMS_DEBUG") ? UINT32_MAX : 0;
	len = unhex(cmd, sizeof(cmd), "8010000014ffffffffffffffffffffffffffffffffffffffff");
	ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	for (i = 0; i < (int)sizeof(ud); i++)
		ud[i] = (uint8_t)i;

	memset(&h, 0, sizeof(h));
	h.tp_mti = SMS_MTI_SUBMIT;
	h.u.sms_submit.tp_da.extension = true;
	h.u.sms_submit.tp_da.numbering_plan = 1;
	strcpy(h.u.sms_submit.tp_da.digits, "4711");
	h.u.sms_submit.tp_pid = 0x7F;
	h.u.sms_submit.tp_dcs = 0xF6;
	/* 20 bytes: one SM */
	assert(ss_uicc_sms_tx(ctx, &h, NULL, 0, ud, 20, on_result) == 0);
	assert(send_all(ctx, "00") == 1);
	printf("result: %d\n", result);

	/* 200 bytes: concatenated SMs of up to 134 bytes after the IE */
	result = 99;
	memset(&h.u.sms_submit.tp_udl, 0, sizeof(h.u.sms_submit.tp_udl));
	assert(ss_uicc_sms_tx(ctx, &h, NULL, 0, ud, 200, on_result) == 0);
	assert(send_all(ctx, "00") == 2);
	printf("result: %d\n", result);

	/* '01' performed with partial comprehension: sent; '35' (SMS RP-ERROR)
	 * is not */
	result = 99;
	assert(ss_uicc_sms_tx(ctx, &h, NULL, 0, ud, 10, on_result) == 0);
	assert(send_all(ctx, "01") == 1);
	printf("result after '01': %d\n", result);
	result = 99;
	assert(ss_uicc_sms_tx(ctx, &h, NULL, 0, ud, 10, on_result) == 0);
	assert(send_all(ctx, "35") == 1);
	printf("result after '35': %d\n", result);
	ss_free_ctx(ctx);
}

/* An SMS-DELIVER (UDHI) with the UDH IEs and the user data given */
static int rx(struct ss_context *ctx, const char *udh_hex, const char *ud_hex)
{
	struct ss_buf *tpdu = ss_buf_alloc(200);
	uint8_t udh[64], ud[160], rsp[256];
	size_t udh_len = unhex(udh, sizeof(udh), udh_hex);
	size_t ud_len = unhex(ud, sizeof(ud), ud_hex), n;
	size_t rsp_len = sizeof(rsp);
	int rc;

	n = unhex(tpdu->data, 200,
		  "4403912143"
		  "7ff6"
		  "62102131445500");
	tpdu->data[n++] = (uint8_t)(1 + udh_len + ud_len);
	tpdu->data[n++] = (uint8_t)udh_len;
	memcpy(tpdu->data + n, udh, udh_len);
	n += udh_len;
	memcpy(tpdu->data + n, ud, ud_len);
	tpdu->len = n + ud_len;
	rc = ss_uicc_sms_rx(ctx, tpdu, &rsp_len, rsp);
	ss_buf_free(tpdu);
	return rc;
}

static void concatenation(void)
{
	/* a command packet for TAR B00011 with no security and no PoR: the
	 * header is checked before anything runs */
	static const char *packet = "00150d00000000b00011000000000100"
				    "00a4000c023f00";
	struct ss_context *ctx = ss_new_ctx();
	struct ss_uicc_sms_rx_state *st = &ctx->proactive.sms_rx_state;
	int rc;

	printf("== concatenation IEs\n");
	ss_reset(ctx);
	ss_log_mask = 0;
	/* to be ignored: the SM is handled alone (the packet reaches the
	 * security check, '6200' with the MSL of the profile), nothing kept */
	rc = rx(ctx, "00030500017000", packet);
	printf("0 parts: %04x, collected %u\n", rc, st->msg_parts);
	rc = rx(ctx, "00030502007000", packet);
	printf("part 0 of 2: %04x, collected %u\n", rc, st->msg_parts);
	rc = rx(ctx, "00030502037000", packet);
	printf("part 3 of 2: %04x, collected %u\n", rc, st->msg_parts);
	/* reference 0: part 1 is kept, part 2 completes it */
	rc = rx(ctx, "00030002017000", "00150d00000000b00011");
	printf("ref 0, part 1: %04x, parts %u received %u ref %u\n", rc, st->msg_parts, st->msg_parts_received,
	       st->msg_id);
	rc = rx(ctx, "0003000202", "000000000100 00a4000c023f00");
	printf("ref 0, part 2: %04x, collected %u\n", rc, st->msg_parts);
	/* part 1 of another reference replaces an unfinished message */
	rx(ctx, "00030002017000", "00150d00000000b00011");
	rc = rx(ctx, "00030102017000", "00150d");
	printf("ref 1 after an unfinished ref 0: %04x, ref %u received %u\n", rc, st->msg_id, st->msg_parts_received);
	ss_free_ctx(ctx);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	decoding();
	encoding();
	queue();
	concatenation();
	return 0;
}
