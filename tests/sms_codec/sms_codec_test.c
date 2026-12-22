/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * TPDU details of 3GPP TS 23.040 that the transcripts do not reach:
 * address semi-octets ('*', '#', 'a'..'c', filler), the length of a
 * relative TP-VP, TP-UDL in septets, and collecting a concatenated SM with
 * a 16-bit reference (9.2.3.24.8).
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/sms.h"
#include "src/softsim/uicc/uicc_sms_rx.h"

extern uint32_t ss_log_mask;

static void decode(const char *name, const char *hex)
{
	uint8_t tpdu[200];
	size_t len = ss_binary_from_hexstr(tpdu, sizeof(tpdu), hex);
	struct ss_sm_hdr hdr;
	int rc = ss_sms_hdr_decode(&hdr, tpdu, len);

	printf("%s: rc=%d", name, rc);
	if (rc >= 0)
		printf(" oa=%s udl=%u", hdr.u.sms_deliver.tp_oa.digits, hdr.u.sms_deliver.tp_udl);
	printf("\n");
}

static void encode_submit(const char *name, const char *digits, uint8_t vpf)
{
	struct ss_sm_hdr hdr = { .tp_mti = SMS_MTI_SUBMIT };
	uint8_t out[40];
	int rc;

	hdr.u.sms_submit.tp_da.extension = true;
	hdr.u.sms_submit.tp_da.numbering_plan = 1;
	strcpy(hdr.u.sms_submit.tp_da.digits, digits);
	hdr.u.sms_submit.tp_vpf = vpf;
	memset(hdr.u.sms_submit.tp_vp, 0xA7, sizeof(hdr.u.sms_submit.tp_vp));
	rc = ss_sms_hdr_encode(out, sizeof(out), &hdr);
	printf("%s: rc=%d %s\n", name, rc, rc > 0 ? ss_hexdump(out, (size_t)rc) : "");
}

static int rx(struct ss_context *ctx, const char *hex)
{
	struct ss_buf *tpdu = ss_buf_alloc(200);
	uint8_t rsp[256];
	size_t rsp_len = sizeof(rsp);
	int rc;

	tpdu->len = ss_binary_from_hexstr(tpdu->data, tpdu->len, hex);
	rc = ss_uicc_sms_rx(ctx, tpdu, &rsp_len, rsp);
	ss_buf_free(tpdu);
	return rc;
}

int main(void)
{
	struct ss_context *ctx;
	struct ss_uicc_sms_rx_state *state;

	ss_log_mask = 0;

	printf("== addresses\n");
	/* 3 digits, the filler of the last octet is ignored */
	decode("odd count", "0403912143"
			    "f6"
			    "f6"
			    "00000000000000"
			    "00");
	decode("star hash abc", "040691a1bcde"
				"00"
				"f6"
				"00000000000000"
				"05");
	decode("filler inside", "04049121f4"
				"00"
				"f6"
				"00000000000000"
				"00");
	decode("alphanumeric", "0404d04142"
			       "00"
			       "f6"
			       "00000000000000"
			       "00");
	decode("truncated", "0406912143"
			    "00");
	encode_submit("odd count", "123", SMS_VPF_NONE);
	encode_submit("star hash abc", "1*#abc", SMS_VPF_NONE);
	encode_submit("invalid digit", "12x", SMS_VPF_NONE);

	printf("== TP-VP\n");
	encode_submit("relative", "1", SMS_VPF_RELATIVE);
	encode_submit("absolute", "1", SMS_VPF_ABSOLUTE);

	printf("== TP-UDL\n");
	printf("7-bit 160 septets: %zu octets\n", ss_sms_ud_octets(0x00, 160));
	printf("8-bit class 2: %zu octets\n", ss_sms_ud_octets(0xF6, 140));
	printf("UCS2: %zu octets\n", ss_sms_ud_octets(0x08, 140));
	printf("7-bit class 2: %zu octets\n", ss_sms_ud_octets(0xF2, 8));

	printf("== concatenation, 16-bit reference\n");
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
	state = &ctx->proactive.sms_rx_state;
	/* part 2 of 2, reference 0x1234 */
	assert(rx(ctx, "44"
		       "0391214300f6"
		       "00000000000000"
		       "0a"
		       "06"
		       "080412340202"
		       "aabbcc") == 0);
	printf("after part 2: parts=%u received=%u ref=%04x 16-bit=%u\n", state->msg_parts, state->msg_parts_received,
	       state->msg_id, state->msg_id_16bit);
	/* the same part again is ignored */
	assert(rx(ctx, "44"
		       "0391214300f6"
		       "00000000000000"
		       "0a"
		       "06"
		       "080412340202"
		       "aabbcc") == 0);
	printf("again: received=%u\n", state->msg_parts_received);
	/* an 8-bit reference 0x34 is another message */
	assert(rx(ctx, "44"
		       "0391214300f6"
		       "00000000000000"
		       "08"
		       "05"
		       "0003340202"
		       "aabb") == 0);
	printf("8-bit 34: parts=%u received=%u ref=%04x 16-bit=%u\n", state->msg_parts, state->msg_parts_received,
	       state->msg_id, state->msg_id_16bit);
	/* part 1 without a command packet identifier ends the message */
	printf("part 1 without CPI: %04x\n", rx(ctx, "44"
						     "0391214300f6"
						     "00000000000000"
						     "08"
						     "05"
						     "0003340201"
						     "aabb"));
	printf("after: parts=%u\n", state->msg_parts);
	/* TP-UDL shorter than the data: the rest is no user data, so the UDH
	 * no longer fits */
	printf("UDH past TP-UDL: %04x\n", rx(ctx, "44"
						  "0391214300f6"
						  "00000000000000"
						  "03"
						  "05"
						  "0003340201"));

	ss_free_ctx(ctx);
	return 0;
}
