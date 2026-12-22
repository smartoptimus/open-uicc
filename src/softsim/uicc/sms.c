/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * TPDU headers of 3GPP TS 23.040 section 9.2, see sms.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "sms.h"

/* Bits of the first octet (9.2.3) */
#define FO_MMS 0x04 /* TP-MMS, TP-RD */
#define FO_SRI 0x20 /* TP-SRI, TP-SRR, TP-SRQ */
#define FO_UDHI 0x40
#define FO_RP 0x80
#define FO_VPF_SHIFT 3

/* TP-PI (9.2.3.27) */
#define PI_PID 0x01
#define PI_DCS 0x02
#define PI_UDL 0x04

/* Type of number "alphanumeric" (9.1.2.5) */
#define TON_ALPHANUMERIC 5

/* Text of the semi-octet values 0..14 (9.1.2.3); 15 is the filler */
static const char semi_octet_text[] = "0123456789*#abc";

/* A position in a TPDU that is read or written */
struct cursor {
	uint8_t *wr;
	const uint8_t *rd;
	size_t len;
	size_t pos;
};

static bool take(struct cursor *c, void *out, size_t n)
{
	if (c->len - c->pos < n)
		return false;
	memcpy(out, c->rd + c->pos, n);
	c->pos += n;
	return true;
}

static bool take_byte(struct cursor *c, uint8_t *out)
{
	return take(c, out, 1);
}

static bool put(struct cursor *c, const void *in, size_t n)
{
	if (c->len - c->pos < n)
		return false;
	memcpy(c->wr + c->pos, in, n);
	c->pos += n;
	return true;
}

static bool put_byte(struct cursor *c, uint8_t value)
{
	return put(c, &value, 1);
}

static bool take_addr(struct cursor *c, struct ss_sms_addr *addr)
{
	uint8_t n_digits, toa, octet = 0;
	unsigned int i, nibble;

	memset(addr, 0, sizeof(*addr));
	if (!take_byte(c, &n_digits) || !take_byte(c, &toa))
		return false;
	addr->extension = toa & 0x80;
	addr->type_of_number = (toa >> 4) & 0x07;
	addr->numbering_plan = toa & 0x0F;
	if (n_digits >= sizeof(addr->digits) || addr->type_of_number == TON_ALPHANUMERIC)
		return false;

	for (i = 0; i < n_digits; i++) {
		if (i % 2 == 0 && !take_byte(c, &octet))
			return false;
		nibble = i % 2 ? octet >> 4 : octet & 0x0F;
		if (nibble >= sizeof(semi_octet_text) - 1)
			return false;
		addr->digits[i] = semi_octet_text[nibble];
	}
	/* with an odd count the high half of the last octet is filler */
	return true;
}

static bool put_addr(struct cursor *c, const struct ss_sms_addr *addr)
{
	size_t n_digits = ss_strnlen(addr->digits, sizeof(addr->digits));
	uint8_t octet = 0xFF;
	const char *found;
	size_t i;

	if (n_digits >= sizeof(addr->digits))
		return false;
	if (!put_byte(c, (uint8_t)n_digits) ||
	    !put_byte(c, (uint8_t)((addr->extension ? 0x80 : 0) | (addr->type_of_number & 0x07) << 4 |
				   (addr->numbering_plan & 0x0F))))
		return false;

	for (i = 0; i < n_digits; i++) {
		found = addr->digits[i] ? strchr(semi_octet_text, addr->digits[i]) : NULL;
		if (!found)
			return false;
		if (i % 2 == 0) {
			octet = 0xF0 | (uint8_t)(found - semi_octet_text);
		} else {
			octet = (uint8_t)((octet & 0x0F) | (found - semi_octet_text) << 4);
			if (!put_byte(c, octet))
				return false;
		}
	}
	return n_digits % 2 == 0 || put_byte(c, octet);
}

size_t ss_sms_ud_octets(uint8_t tp_dcs, uint8_t tp_udl)
{
	bool septets;

	/* TS 23.038 section 4: the general groups 00xx and 01xx name the
	 * alphabet in bits 3..2, 1100 and 1101 use the default alphabet, 1111
	 * uses it when bit 2 is 0 */
	if ((tp_dcs & 0x80) == 0)
		septets = (tp_dcs & 0x0C) == 0 && (tp_dcs & 0x20) == 0;
	else if ((tp_dcs & 0xF0) == 0xC0 || (tp_dcs & 0xF0) == 0xD0)
		septets = true;
	else if ((tp_dcs & 0xF0) == 0xF0)
		septets = (tp_dcs & 0x04) == 0;
	else
		septets = false;

	return septets ? ((size_t)tp_udl * 7 + 7) / 8 : tp_udl;
}

/* SMS-DELIVER (9.2.2.1) */
static bool take_deliver(struct cursor *c, uint8_t fo, struct ss_sms_deliver *sm)
{
	sm->tp_mms = fo & FO_MMS;
	sm->tp_sri = fo & FO_SRI;
	sm->tp_udhi = fo & FO_UDHI;
	sm->tp_rp = fo & FO_RP;
	return take_addr(c, &sm->tp_oa) && take_byte(c, &sm->tp_pid) && take_byte(c, &sm->tp_dcs) &&
	       take(c, sm->tp_scts, sizeof(sm->tp_scts)) && take_byte(c, &sm->tp_udl);
}

/* SMS-STATUS-REPORT (9.2.2.3); the optional parameters after TP-ST are not
 * decoded */
static bool take_status_report(struct cursor *c, uint8_t fo, struct ss_sms_status_report *sm)
{
	sm->tp_mms = fo & FO_MMS;
	return take_byte(c, &sm->tp_mr) && take_addr(c, &sm->tp_ra) && take(c, sm->tp_scts, sizeof(sm->tp_scts)) &&
	       take(c, sm->tp_dt, sizeof(sm->tp_dt)) && take_byte(c, &sm->tp_st);
}

/* SMS-SUBMIT-REPORT (9.2.2.2a): the octet after the first one */
static bool take_submit_report(struct cursor *c, struct ss_sms_submit_report *sm)
{
	return take_byte(c, &sm->tp_fcs);
}

int ss_sms_hdr_decode(struct ss_sm_hdr *sm_hdr, const uint8_t *sms_tpdu, size_t sms_tpdu_len)
{
	struct cursor c = { .rd = sms_tpdu, .len = sms_tpdu_len };
	uint8_t fo;
	bool ok;

	memset(sm_hdr, 0, sizeof(*sm_hdr));
	sm_hdr->tp_mti = SMS_MTI_INVALID;
	if (!take_byte(&c, &fo))
		return -EINVAL;

	switch (fo & 0x03) {
	case SMS_MTI_DELIVER:
		ok = take_deliver(&c, fo, &sm_hdr->u.sms_deliver);
		break;
	case SMS_MTI_STATUS_REPORT:
		ok = take_status_report(&c, fo, &sm_hdr->u.sms_status_report);
		break;
	case SMS_MTI_SUBMIT_REPORT:
		ok = take_submit_report(&c, &sm_hdr->u.sms_submit_report);
		break;
	default:
		SS_LOGP(SSMS, LERROR, "TP-MTI %u is reserved\n", fo & 0x03);
		return -EINVAL;
	}
	if (!ok) {
		SS_LOGP(SSMS, LERROR, "TPDU (TP-MTI %u) truncated or with an invalid address\n", fo & 0x03);
		return -EINVAL;
	}
	sm_hdr->tp_mti = fo & 0x03;
	return (int)c.pos;
}

/* SMS-DELIVER-REPORT (9.2.2.1a) */
static bool put_deliver_report(struct cursor *c, const struct ss_sms_deliver_report *sm)
{
	uint8_t pi = (sm->tp_pid_present ? PI_PID : 0) | (sm->tp_dcs_present ? PI_DCS : 0) |
		     (sm->tp_udl_present ? PI_UDL : 0);

	return put_byte(c, (uint8_t)((SMS_MTI_DELIVER_REPORT & 0x03) | (sm->tp_udhi ? FO_UDHI : 0))) &&
	       put_byte(c, sm->tp_fcs) && put_byte(c, pi) && (!sm->tp_pid_present || put_byte(c, sm->tp_pid)) &&
	       (!sm->tp_dcs_present || put_byte(c, sm->tp_dcs)) && (!sm->tp_udl_present || put_byte(c, sm->tp_udl));
}

/* SMS-SUBMIT (9.2.2.2) */
static bool put_submit(struct cursor *c, const struct ss_sms_submit *sm)
{
	uint8_t fo = (SMS_MTI_SUBMIT & 0x03) | (sm->tp_rd ? FO_MMS : 0) | (sm->tp_vpf & 0x03) << FO_VPF_SHIFT |
		     (sm->tp_srr ? FO_SRI : 0) | (sm->tp_udhi ? FO_UDHI : 0) | (sm->tp_rp ? FO_RP : 0);
	size_t vp_len;

	switch (sm->tp_vpf & 0x03) {
	case SMS_VPF_NONE:
		vp_len = 0;
		break;
	case SMS_VPF_RELATIVE:
		vp_len = 1;
		break;
	default:
		vp_len = sizeof(sm->tp_vp);
		break;
	}
	return put_byte(c, fo) && put_byte(c, sm->tp_mr) && put_addr(c, &sm->tp_da) && put_byte(c, sm->tp_pid) &&
	       put_byte(c, sm->tp_dcs) && put(c, sm->tp_vp, vp_len) && put_byte(c, sm->tp_udl);
}

/* SMS-COMMAND (9.2.2.4) */
static bool put_command(struct cursor *c, const struct ss_sms_command *sm)
{
	uint8_t fo = (SMS_MTI_COMMAND & 0x03) | (sm->tp_srr ? FO_SRI : 0) | (sm->tp_udhi ? FO_UDHI : 0);

	return put_byte(c, fo) && put_byte(c, sm->tp_mr) && put_byte(c, sm->tp_pid) && put_byte(c, sm->tp_ct) &&
	       put_byte(c, sm->tp_mn) && put_addr(c, &sm->tp_da) && put_byte(c, sm->tp_cdl);
}

int ss_sms_hdr_encode(uint8_t *sms_tpdu, size_t sms_tpdu_len, const struct ss_sm_hdr *sm_hdr)
{
	struct cursor c = { .wr = sms_tpdu, .len = sms_tpdu_len };
	bool ok;

	switch (sm_hdr->tp_mti) {
	case SMS_MTI_DELIVER_REPORT:
		ok = put_deliver_report(&c, &sm_hdr->u.sms_deliver_report);
		break;
	case SMS_MTI_SUBMIT:
		ok = put_submit(&c, &sm_hdr->u.sms_submit);
		break;
	case SMS_MTI_COMMAND:
		ok = put_command(&c, &sm_hdr->u.sms_command);
		break;
	default:
		SS_LOGP(SSMS, LERROR, "a UICC does not send TP-MTI %02x\n", sm_hdr->tp_mti);
		return -EINVAL;
	}
	if (!ok) {
		SS_LOGP(SSMS, LERROR, "TPDU does not fit in %zu bytes or has an invalid address\n", sms_tpdu_len);
		return -ENOMEM;
	}
	return (int)c.pos;
}
