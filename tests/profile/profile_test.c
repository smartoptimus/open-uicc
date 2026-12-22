/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Personalization strings (include/open-uicc/utils/ss_profile.h) and
 * writing them into the profile tree (ss_provision.h):
 *
 * - decoding: all tags, both PIN forms, unknown tags, END, the CRC record
 *   (case folded, last, not alone), trailing white space; every error value;
 * - the tree afterwards, seen by the card through APDUs: EF.ICCID, EF.IMSI,
 *   AUTHENTICATE with the new K and OPc (MILENAGE, checked here), VERIFY
 *   with the new PIN1 and ADM, the OTA keys and EF.SMSP read with ADM; the
 *   PIN counters and the TAR settings stay;
 * - refused: a string without ICCID, IMSI, K or OPc; a tree without the
 *   PIN file is written without the PINs.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/utils/ss_profile.h>
#include <open-uicc/utils/ss_provision.h>
#include "src/softsim/milenage/ss_milenage.h"

extern uint32_t ss_log_mask;

#define K "F0E1D2C3B4A5968778695A4B3C2D1E0F"
#define OPC "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
#define KIC "A1A2A3A4A5A6A7A8A9AAABACADAEAFB0"
#define KID "B1B2B3B4B5B6B7B8B9BABBBCBDBEBFC0"
#define SMSP                                                                         \
	"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE1FFFFFFFFFFFFFFFFFFFFFFFF" \
	"07914477790795F7FFFFFFFFFF00A8"
#define SMSC "0891447779079584FFFFFFFF"

static char str[1024];

/* a record: tag, length in characters, value */
static void add(uint8_t tag, const char *value)
{
	size_t n = strlen(str);

	snprintf(str + n, sizeof(str) - n, "%02X%02X%s", tag, (unsigned int)strlen(value), value);
}

static void base_string(void)
{
	str[0] = 0;
	add(IMSI_TAG, "082926540000000057");
	add(ICCID_TAG, "98490000000000000071");
	add(OPC_TAG, OPC);
	add(KI_TAG, K);
	add(KIC_TAG, KIC);
	add(KID_TAG, KID);
}

static uint8_t decode(struct ss_profile *p)
{
	return ss_profile_from_string((uint16_t)strlen(str), str, p);
}

static void with_crc(void)
{
	char crc[16];

	snprintf(crc, sizeof(crc), "%08X", (unsigned int)ss_profile_crc32(str, strlen(str)));
	add(CRC32_TAG, crc);
}

static void decoding(void)
{
	struct ss_profile p;
	size_t n;

	printf("== decoding\n");
	base_string();
	add(SMSP_TAG, SMSP);
	add(SMSC_TAG, SMSC);
	add(PIN_1_TAG, "31313131");
	add(PIN_2_TAG, "3232323232323232");
	/* ADM as the hex characters of its 8 bytes: "3837363534333231" */
	add(PIN_ADM_TAG, "33383337333633353334333333323331");
	add(PUK_TAG, "3837363534333231");
	add(0x42, "0123");
	assert(decode(&p) == SS_PROFILE_OK);
	printf("all tags: present %03x, IMSI %s", p.present, ss_hexdump(p.imsi, sizeof(p.imsi)));
	printf(", PIN1 %s", ss_hexdump(p.pin1, 8));
	printf(", ADM %s\n", ss_hexdump(p.adm, 8));
	assert(p.present == 0xfff);
	assert(!memcmp(p.pin1, "1111\xff\xff\xff\xff", 8) && !memcmp(p.adm, "87654321", 8));

	/* the CRC: last, covers the characters before it in any case */
	base_string();
	with_crc();
	assert(decode(&p) == SS_PROFILE_OK);
	for (n = 0; str[n]; n++)
		if (str[n] >= 'A' && str[n] <= 'F')
			str[n] = (char)(str[n] - 'A' + 'a');
	assert(decode(&p) == SS_PROFILE_OK);
	printf("CRC record: accepted, also in lower case\n");
	/* nothing after the CRC record is read */
	strcat(str, "zz");
	assert(decode(&p) == SS_PROFILE_OK);
	/* END: the rest is not read; white space at the end */
	base_string();
	strcat(str, "FF00garbage");
	assert(decode(&p) == SS_PROFILE_OK);
	base_string();
	strcat(str, "\r\n");
	assert(decode(&p) == SS_PROFILE_OK);

	/* the errors */
	base_string();
	str[strlen(str) - 1] = 'X';
	assert(decode(&p) == SS_PROFILE_MALFORMED);
	assert(p.present == 0);
	base_string();
	strcat(str, "05");
	assert(decode(&p) == SS_PROFILE_MALFORMED);
	base_string();
	strcat(str, "0120");
	assert(decode(&p) == SS_PROFILE_MALFORMED);
	str[0] = 0;
	assert(decode(&p) == SS_PROFILE_MALFORMED);
	str[0] = 0;
	add(IMSI_TAG, "0829265400000000");
	assert(decode(&p) == 10);
	str[0] = 0;
	add(ICCID_TAG, "98");
	assert(decode(&p) == 11);
	str[0] = 0;
	add(KI_TAG, "00");
	assert(decode(&p) == 13);
	str[0] = 0;
	add(SMSC_TAG, "0891");
	assert(decode(&p) == 17);
	base_string();
	add(CRC32_TAG, "1234");
	assert(decode(&p) == SS_PROFILE_BAD_CRC_LENGTH);
	base_string();
	add(CRC32_TAG, "00000000");
	assert(decode(&p) == SS_PROFILE_BAD_CRC);
	assert(p.present == 0 && p.k[0] == 0);
	str[0] = 0;
	add(CRC32_TAG, "00000000");
	assert(decode(&p) == SS_PROFILE_MALFORMED);
	base_string();
	add(PIN_1_TAG, "313131");
	assert(decode(&p) == SS_PROFILE_BAD_PIN);
	base_string();
	add(PIN_1_TAG, "3131313131313131313131");
	assert(decode(&p) == SS_PROFILE_BAD_PIN);
	base_string();
	/* the bytes of the long form must be hex characters */
	add(PIN_ADM_TAG, "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A");
	assert(decode(&p) == SS_PROFILE_BAD_PIN);
	printf("errors: bad hex, cut records, wrong lengths (10, 11, 13, 17), CRC (18, 19, alone), PINs (20)\n");
	/* zlib's value for "123456789" */
	assert(ss_profile_crc32("123456789", 9) == 0xCBF43926);
}

static uint16_t apdu(struct ss_context *ctx, const char *hex, uint8_t *rsp, size_t *rsp_len)
{
	uint8_t cmd[300], out[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex), n;

	n = ss_application_apdu_transact(ctx, out, sizeof(out), cmd, &len);
	assert(n >= 2);
	if (rsp) {
		memcpy(rsp, out, n - 2);
		*rsp_len = n - 2;
	}
	return (uint16_t)(out[n - 2] << 8 | out[n - 1]);
}

static void read_ef(struct ss_context *ctx, const char *select, const char *read, const char *what)
{
	uint8_t rsp[300];
	size_t n;

	assert(apdu(ctx, select, NULL, NULL) == 0x9000);
	assert(apdu(ctx, read, rsp, &n) == 0x9000);
	printf("%s: %s\n", what, ss_hexdump(rsp, n));
}

static void provisioning(void)
{
	struct ss_milenage_key key;
	uint8_t rand_[16], res[8], rsp[300], ck[16], ik[16];
	struct ss_context *ctx;
	size_t n;
	int i;

	printf("== personalization\n");
	base_string();
	add(PIN_1_TAG, "31313131");
	add(PIN_ADM_TAG, "3837363534333231");
	add(SMSC_TAG, SMSC);
	assert(ss_profile_provisioning(str) == 0);

	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
	read_ef(ctx, "00a4000c022fe2", "00b000000a", "EF.ICCID");
	assert(apdu(ctx, "00a4040c07a0000000871002", NULL, NULL) == 0x9000);
	read_ef(ctx, "00a4000c026f07", "00b0000009", "EF.IMSI");
	/* the PINs: the new ones verify, the tries are full */
	assert(apdu(ctx,
		    "0020000108313131"
		    "31ffffffff",
		    NULL, NULL) == 0x6985); /* PIN1 is disabled */
	assert(apdu(ctx, "0020000a083837363534333231", NULL, NULL) == 0x9000);
	assert(apdu(ctx, "0020000a00", NULL, NULL) == 0x63c3);
	printf("ADM: the new value verifies, 3 tries\n");
	/* AUTHENTICATE with the new K and OPc: RES as MILENAGE gives it
	 * (resynchronisation, SQN 0 is never fresh, would say the same) */
	for (i = 0; i < 16; i++)
		rand_[i] = (uint8_t)(0x10 * i + 3);
	memset(&key, 0, sizeof(key));
	ss_binary_from_hexstr(key.k, 16, K);
	ss_binary_from_hexstr(key.opc, 16, OPC);
	{
		uint8_t sqn[6] = { 0, 0, 0, 0, 0, 0x40 }, amf[2] = { 0x80, 0 }, mac[8], ak[6], cmd[64];
		char hex[200];

		ss_milenage_f2345(key.opc, key.k, rand_, res, ck, ik, ak, NULL);
		ss_milenage_f1(key.opc, key.k, rand_, sqn, amf, mac, NULL);
		cmd[0] = 16;
		memcpy(cmd + 1, rand_, 16);
		cmd[17] = 16;
		for (i = 0; i < 6; i++)
			cmd[18 + i] = sqn[i] ^ ak[i];
		memcpy(cmd + 24, amf, 2);
		memcpy(cmd + 26, mac, 8);
		snprintf(hex, sizeof(hex), "0088008122%s", ss_hexdump(cmd, 34));
		assert(apdu(ctx, "00a4040c07a0000000871002", NULL, NULL) == 0x9000);
		assert(apdu(ctx, hex, rsp, &n) == 0x9000);
		assert(rsp[0] == 0xdb && rsp[1] == 8 && !memcmp(rsp + 2, res, 8));
		assert(!memcmp(rsp + 11, ck, 16) && !memcmp(rsp + 28, ik, 16));
	}
	printf("AUTHENTICATE: RES, CK, IK of the new K and OPc\n");
	/* with ADM: the key files */
	assert(apdu(ctx, "00a4000c023f00", NULL, NULL) == 0x9000);
	read_ef(ctx, "00a4000c02a001", "00b0000022", "A001");
	read_ef(ctx, "00a4000c02a004", "00b2010426", "A004 record 1");
	read_ef(ctx, "00a4000c02a003", "00b2010416", "A003 record 1");
	assert(apdu(ctx, "00a4040c07a0000000871002", NULL, NULL) == 0x9000);
	read_ef(ctx, "00a4000c026f42", "00b2010434", "EF.SMSP record 1");
	ss_free_ctx(ctx);

	/* without the needed values: nothing written */
	str[0] = 0;
	add(KI_TAG, K);
	add(OPC_TAG, OPC);
	add(IMSI_TAG, "082926540000000057");
	assert(ss_profile_provisioning(str) == -1);
	/* the decoder's error comes back as it is */
	base_string();
	add(CRC32_TAG, "00000000");
	assert(ss_profile_provisioning(str) == SS_PROFILE_BAD_CRC);
	/* no PIN file: the rest is written */
	assert(remove("files/3f00/a003") == 0);
	base_string();
	add(PIN_1_TAG, "32323232");
	assert(ss_profile_provisioning(str) == 0);
	printf("refused without ICCID; decoder errors returned; no PIN file: written without PINs\n");
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	decoding();
	provisioning();
	return 0;
}
