/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Personalization strings, see ss_profile.h.
 */

#include <stdbool.h>
#include <string.h>
#include <open-uicc/utils/ss_profile.h>

static int hex_value(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* n bytes from 2n hex characters; false if one is not hex */
static bool from_hex(uint8_t *out, const char *hex, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		int hi = hex_value(hex[2 * i]), lo = hex_value(hex[2 * i + 1]);

		if (hi < 0 || lo < 0)
			return false;
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return true;
}

/* A PIN, PUK or ADM value: 8 to 16 hex characters of the 8 bytes (the rest
 * 'FF'), or 32 hex characters whose bytes are themselves the 16 hex
 * characters. At least 4 digits (TS 31.101 9.6), so 8 characters. */
static bool pin_value(uint8_t out[SS_PROFILE_PIN_LEN], const char *v, size_t len)
{
	uint8_t spelled[2 * SS_PROFILE_PIN_LEN];

	if (len < 8 || len % 2)
		return false;
	if (len <= 2 * SS_PROFILE_PIN_LEN) {
		memset(out, 0xFF, SS_PROFILE_PIN_LEN);
		return from_hex(out, v, len / 2);
	}
	if (len != 4 * SS_PROFILE_PIN_LEN || !from_hex(spelled, v, sizeof(spelled)))
		return false;
	/* the bytes spell hex characters */
	return from_hex(out, (const char *)spelled, SS_PROFILE_PIN_LEN);
}

/* A value of fixed size: n bytes from exactly 2n characters */
static uint8_t fixed(uint8_t *out, const char *v, size_t len, size_t n, uint8_t tag)
{
	if (len != 2 * n)
		return SS_PROFILE_BAD_LENGTH(tag);
	return from_hex(out, v, n) ? SS_PROFILE_OK : SS_PROFILE_MALFORMED;
}

static uint8_t decode(uint16_t len, const char *s, struct ss_profile *p)
{
	size_t pos = 0;
	uint8_t rc = SS_PROFILE_OK, hdr[2], crc[4];

	if (len < 4)
		return SS_PROFILE_MALFORMED;
	while (pos + 4 <= len) {
		const char *v = s + pos + 4;
		size_t vlen;
		uint8_t tag;

		if (!from_hex(hdr, s + pos, 2))
			return SS_PROFILE_MALFORMED;
		tag = hdr[0];
		vlen = hdr[1];
		if (pos + 4 + vlen > len)
			return SS_PROFILE_MALFORMED;

		switch (tag) {
		case IMSI_TAG:
			rc = fixed(p->imsi, v, vlen, sizeof(p->imsi), tag);
			p->present |= SS_PROFILE_HAS_IMSI;
			break;
		case ICCID_TAG:
			rc = fixed(p->iccid, v, vlen, sizeof(p->iccid), tag);
			p->present |= SS_PROFILE_HAS_ICCID;
			break;
		case OPC_TAG:
			rc = fixed(p->opc, v, vlen, sizeof(p->opc), tag);
			p->present |= SS_PROFILE_HAS_OPC;
			break;
		case KI_TAG:
			rc = fixed(p->k, v, vlen, sizeof(p->k), tag);
			p->present |= SS_PROFILE_HAS_K;
			break;
		case KIC_TAG:
			rc = fixed(p->kic, v, vlen, sizeof(p->kic), tag);
			p->present |= SS_PROFILE_HAS_KIC;
			break;
		case KID_TAG:
			rc = fixed(p->kid, v, vlen, sizeof(p->kid), tag);
			p->present |= SS_PROFILE_HAS_KID;
			break;
		case SMSP_TAG:
			rc = fixed(p->smsp, v, vlen, sizeof(p->smsp), tag);
			p->present |= SS_PROFILE_HAS_SMSP;
			break;
		case SMSC_TAG:
			rc = fixed(p->smsc, v, vlen, sizeof(p->smsc), tag);
			p->present |= SS_PROFILE_HAS_SMSC;
			break;
		case PIN_1_TAG:
			rc = pin_value(p->pin1, v, vlen) ? SS_PROFILE_OK : SS_PROFILE_BAD_PIN;
			p->present |= SS_PROFILE_HAS_PIN1;
			break;
		case PIN_2_TAG:
			rc = pin_value(p->pin2, v, vlen) ? SS_PROFILE_OK : SS_PROFILE_BAD_PIN;
			p->present |= SS_PROFILE_HAS_PIN2;
			break;
		case PIN_ADM_TAG:
			rc = pin_value(p->adm, v, vlen) ? SS_PROFILE_OK : SS_PROFILE_BAD_PIN;
			p->present |= SS_PROFILE_HAS_ADM;
			break;
		case PUK_TAG:
			rc = pin_value(p->puk, v, vlen) ? SS_PROFILE_OK : SS_PROFILE_BAD_PIN;
			p->present |= SS_PROFILE_HAS_PUK;
			break;
		case CRC32_TAG:
			if (vlen != 8)
				return SS_PROFILE_BAD_CRC_LENGTH;
			/* the CRC of nothing is 0: a lone record proves nothing */
			if (pos == 0 || !from_hex(crc, v, 4))
				return SS_PROFILE_MALFORMED;
			if (ss_profile_crc32(s, pos) !=
			    ((uint32_t)crc[0] << 24 | (uint32_t)crc[1] << 16 | (uint32_t)crc[2] << 8 | crc[3]))
				return SS_PROFILE_BAD_CRC;
			/* nothing after it is covered: the end */
			return SS_PROFILE_OK;
		case END_TAG:
			return SS_PROFILE_OK;
		default:
			/* not known here: skipped */
			break;
		}
		if (rc != SS_PROFILE_OK)
			return rc;
		pos += 4 + vlen;
	}
	/* left over: only white space (the end of a line) */
	for (; pos < len; pos++) {
		if (s[pos] != ' ' && s[pos] != '\r' && s[pos] != '\n' && s[pos] != '\t')
			return SS_PROFILE_MALFORMED;
	}
	return SS_PROFILE_OK;
}

uint8_t ss_profile_from_string(uint16_t len, const char *input_string, struct ss_profile *profile)
{
	uint8_t rc;

	memset(profile, 0, sizeof(*profile));
	if (!input_string)
		return SS_PROFILE_MALFORMED;
	rc = decode(len, input_string, profile);
	if (rc != SS_PROFILE_OK)
		ss_profile_wipe(profile);
	return rc;
}

void ss_profile_wipe(struct ss_profile *profile)
{
	volatile uint8_t *b = (volatile uint8_t *)profile;
	size_t i;

	for (i = 0; i < sizeof(*profile); i++)
		b[i] = 0;
}

uint32_t ss_profile_crc32(const char *data, size_t len)
{
	uint32_t crc = 0xFFFFFFFF;
	size_t i;
	int bit;

	for (i = 0; i < len; i++) {
		char c = data[i];

		if (c >= 'A' && c <= 'Z')
			c = (char)(c - 'A' + 'a');
		crc ^= (uint8_t)c;
		for (bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
	}
	return ~crc;
}
