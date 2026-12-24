/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * TERMINAL CAPABILITY, see uicc_term_cap.h. The data is the terminal
 * capability template 'A9' with its TLV objects; unknown and private
 * objects are ignored, as the specification asks. The card stores what it
 * learns in the context (ss_context.term_cap) until the next reset; the
 * MF announces the command in its FCP ('87' supported system commands,
 * b1).
 */

#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include "apdu.h"
#include "context.h"
#include "sw.h"
#include "uicc_term_cap.h"

#define TAG_TEMPLATE 0xA9
#define TAG_POWER_SUPPLY 0x80
#define TAG_EXTENDED_LCHAN 0x81
#define TAG_INTERFACES 0x82
#define TAG_EUICC 0x83

/* One TLV with a one-octet tag and a length below 128 or coded '81' xx */
static bool next_tlv(const uint8_t *buf, size_t len, size_t *pos, uint8_t *tag, const uint8_t **value,
		     size_t *value_len)
{
	size_t p = *pos, l;

	if (p + 2 > len)
		return false;
	*tag = buf[p++];
	l = buf[p++];
	if (l == 0x81 && p < len)
		l = buf[p++];
	else if (l > 0x7F)
		return false;
	if (l > len - p)
		return false;
	*value = buf + p;
	*value_len = l;
	*pos = p + l;
	return true;
}

int ss_uicc_term_cap_cmd(struct ss_apdu *apdu)
{
	struct ss_term_cap cap;
	const uint8_t *tmpl, *v;
	size_t tmpl_len, v_len, pos = 0;
	uint8_t tag;

	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (!next_tlv(apdu->cmd, apdu->lc, &pos, &tag, &tmpl, &tmpl_len) || tag != TAG_TEMPLATE) {
		SS_LOGP(SPROACT, LERROR, "TERMINAL CAPABILITY without template 'A9'\n");
		return SS_SW_ERR_DATA;
	}

	memset(&cap, 0, sizeof(cap));
	pos = 0;
	while (next_tlv(tmpl, tmpl_len, &pos, &tag, &v, &v_len)) {
		switch (tag) {
		case TAG_POWER_SUPPLY:
			if (v_len < 3)
				return SS_SW_ERR_DATA;
			cap.power_supply_present = true;
			cap.used_voltage_class = v[0];
			cap.max_power = v[1];
			cap.used_frequency = v[2];
			break;
		case TAG_EXTENDED_LCHAN:
			/* any length counts as the zero-length object */
			cap.extended_lchan = true;
			break;
		case TAG_INTERFACES:
			if (v_len >= 1)
				cap.additional_interfaces = v[0];
			break;
		case TAG_EUICC:
			cap.euicc_present = true;
			cap.euicc_caps = v_len ? v[0] : 0;
			break;
		default:
			break;
		}
	}
	if (pos != tmpl_len) {
		SS_LOGP(SPROACT, LERROR, "TERMINAL CAPABILITY template malformed\n");
		return SS_SW_ERR_DATA;
	}

	cap.present = true;
	cap.tmpl_len = tmpl_len < sizeof(cap.tmpl) ? (uint8_t)tmpl_len : (uint8_t)sizeof(cap.tmpl);
	memcpy(cap.tmpl, tmpl, cap.tmpl_len);
	apdu->ctx->term_cap = cap;
	SS_LOGP(SPROACT, LINFO, "terminal: %u mA, extended channels %u, interfaces %02x, eUICC %02x\n", cap.max_power,
		cap.extended_lchan, cap.additional_interfaces, cap.euicc_caps);
	return 0;
}
