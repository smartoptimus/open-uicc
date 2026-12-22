/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ISIM application (3GPP TS 31.103): selection by AID, EF.DIR, the files of
 * ADF.ISIM, AUTHENTICATE in the IMS AKA security context (7.1) and the ISIM
 * next to the USIM on another logical channel.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "milenage/ss_milenage.h"
#include "tests/secret_lock.h"

extern uint32_t ss_log_mask;

#define USIM_AID "a0000000871002ffffffff8907090000"
#define ISIM_AID "a0000000871004ffffffff8907090000"
#define DOMAIN "696d732e6d6e633030312e6d63633030312e336770706e6574776f726b2e6f7267"
#define IMPI                             \
	"303031303130303030303030303031" \
	"40" DOMAIN
#define IMPU "7369703a" IMPI

static uint16_t send(struct ss_context *ctx, const char *hex, uint8_t *resp, size_t *resp_len)
{
	uint8_t cmd[300];
	size_t cmd_len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);

	*resp_len = ss_application_apdu_transact(ctx, resp, 300, cmd, &cmd_len);
	assert(*resp_len >= 2);
	return (resp[*resp_len - 2] << 8) | resp[*resp_len - 1];
}

/* exp_prefix: expected beginning of the response data, NULL to skip */
static void expect(struct ss_context *ctx, const char *name, const char *hex, const char *exp_prefix, uint16_t exp_sw)
{
	uint8_t resp[300], exp[300];
	size_t resp_len;
	uint16_t sw = send(ctx, hex, resp, &resp_len);

	printf("%s: %s\n", name, ss_hexdump(resp, resp_len));
	assert(sw == exp_sw);
	if (exp_prefix) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_prefix);
		assert(resp_len - 2 >= exp_len && memcmp(resp, exp, exp_len) == 0);
	}
}

/* AUTHENTICATE (3G / IMS AKA context) with SQN = SEQ || IND for the key
 * material of files/3f00/a001 (K = 00..0f, OPc = 10..1f). The expected
 * success response without Kc is put in exp_hex. */
static void auth_apdu(char *apdu, const char *cla, uint64_t seq, uint8_t ind, char *exp_hex)
{
	uint8_t k[16], opc[16], rand_[16], ak[6], mac[8], sqn[6], res[8], ck[16], ik[16];
	const uint8_t amf[2] = { 0x80, 0x00 };
	uint64_t sqn64 = (seq << 5) | ind;
	char *p = apdu;
	int i;

	for (i = 0; i < 16; i++) {
		k[i] = i;
		opc[i] = 0x10 + i;
		rand_[i] = 0xa0 + i;
	}
	for (i = 0; i < 6; i++)
		sqn[i] = sqn64 >> (8 * (5 - i));
	assert(ss_milenage_f2345(opc, k, rand_, res, ck, ik, ak, NULL) == 0);
	assert(ss_milenage_f1(opc, k, rand_, sqn, amf, mac, NULL) == 0);

	p += sprintf(p, "%s8800812210", cla);
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", rand_[i]);
	p += sprintf(p, "10");
	for (i = 0; i < 6; i++)
		p += sprintf(p, "%02x", sqn[i] ^ ak[i]);
	p += sprintf(p, "%02x%02x", amf[0], amf[1]);
	for (i = 0; i < 8; i++)
		p += sprintf(p, "%02x", mac[i]);
	sprintf(p, "00");

	p = exp_hex;
	p += sprintf(p, "db08");
	for (i = 0; i < 8; i++)
		p += sprintf(p, "%02x", res[i]);
	p += sprintf(p, "10");
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", ck[i]);
	p += sprintf(p, "10");
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", ik[i]);
}

/* Run AUTHENTICATE and check the response length: 44 bytes (RES, CK, IK)
 * in the ISIM, 53 bytes (and Kc) in the USIM. */
static void expect_auth(struct ss_context *ctx, const char *name, const char *cla, uint64_t seq, uint8_t ind,
			size_t exp_len)
{
	char apdu[128], exp_hex[128];
	uint8_t resp[300], exp[64];
	size_t resp_len, len;
	uint16_t sw;

	auth_apdu(apdu, cla, seq, ind, exp_hex);
	sw = send(ctx, apdu, resp, &resp_len);
	printf("%s: %s\n", name, ss_hexdump(resp, resp_len));
	assert(sw == 0x9000 && resp_len - 2 == exp_len);
	len = ss_binary_from_hexstr(exp, sizeof(exp), exp_hex);
	assert(len == 44 && memcmp(resp, exp, len) == 0);
}

/* Run AUTHENTICATE with a vector that is no longer fresh: synchronisation
 * failure ('DC' and AUTS). */
static void expect_resync(struct ss_context *ctx, const char *name, const char *cla, uint64_t seq, uint8_t ind)
{
	char apdu[128], exp_hex[128];
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;

	auth_apdu(apdu, cla, seq, ind, exp_hex);
	sw = send(ctx, apdu, resp, &resp_len);
	printf("%s: %s\n", name, ss_hexdump(resp, resp_len));
	assert(sw == 0x9000 && resp_len - 2 == 16 && resp[0] == 0xdc && resp[1] == 14);
}

int main(void)
{
	struct ss_context *ctx;

	/* unbuffered, so the output up to a failing assert() is kept */
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	secret_lock();
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	/* EF.DIR lists both applications */
	expect(ctx, "SELECT EF.DIR", "00a40004022f00", NULL, 0x9000);
	expect(ctx, "READ RECORD EF.DIR 1 (USIM)", "00b2010426", "61194f10" USIM_AID "5005", 0x9000);
	expect(ctx, "READ RECORD EF.DIR 2 (ISIM)", "00b2020426", "61194f10" ISIM_AID "5005", 0x9000);

	/* Selection by AID, also right truncated */
	expect(ctx, "SELECT ADF.ISIM", "00a4040410" ISIM_AID "00", "62308202782183027ff18410" ISIM_AID, 0x9000);
	expect(ctx, "SELECT ADF.USIM", "00a4040410" USIM_AID "00", NULL, 0x9000);
	expect(ctx, "SELECT ADF.ISIM by truncated AID", "00a4040407a000000087100400",
	       "6230820278218302"
	       "7ff1",
	       0x9000);
	expect(ctx, "SELECT current application", "00a40004027fff",
	       "6230820278218302"
	       "7ff1",
	       0x9000);

	/* ADF.ISIM files (TS 31.103 4.2), by SFI where they have one */
	expect(ctx, "READ BINARY EF.IMPI (SFI 02)", "00b0820040", "8031" IMPI "ff", 0x9000);
	expect(ctx, "READ BINARY EF.DOMAIN (SFI 05)", "00b0850040", "8021" DOMAIN "ff", 0x9000);
	expect(ctx, "READ RECORD EF.IMPU 1 (SFI 04)", "00b2012440", "8035" IMPU "ff", 0x9000);
	expect(ctx, "READ BINARY EF.AD (SFI 03)", "00b0830004", "00000002", 0x9000);
	expect(ctx, "READ BINARY EF.IST (SFI 07)", "00b0870001", "01", 0x9000);
	expect(ctx, "SELECT EF.P-CSCF", "00a40004026f09", NULL, 0x9000);
	expect(ctx, "READ RECORD EF.P-CSCF 1", "00b2010440",
	       "802800"
	       "7063736366"
	       "2e" DOMAIN,
	       0x9000);
	expect(ctx, "UPDATE BINARY EF.IST without ADM1", "00d68700010f", "", 0x6982);

	/* AUTHENTICATE: IMS AKA without Kc; no GSM context in the ISIM */
	expect(ctx, "SELECT ADF.ISIM", "00a4040410" ISIM_AID "00", NULL, 0x9000);
	expect_auth(ctx, "AUTHENTICATE IMS AKA in the ISIM", "00", 10, 1, 44);
	expect(ctx, "AUTHENTICATE GSM context in the ISIM", "008800801110a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00", "",
	       0x6b00);

	/* USIM and ISIM share K and the SQN array: a vector accepted by one is
	 * a replay for the other */
	expect(ctx, "MANAGE CHANNEL open", "0070000001", "01", 0x9000);
	expect(ctx, "SELECT ADF.USIM on channel 1", "01a4040410" USIM_AID "00", NULL, 0x9000);
	expect_auth(ctx, "AUTHENTICATE 3G in the USIM on channel 1", "01", 11, 2, 53);
	expect_resync(ctx, "AUTHENTICATE same vector in the ISIM", "00", 11, 2);

	/* PIN1 protects the ISIM files and AUTHENTICATE */
	expect(ctx, "ENABLE PIN1", "002800010831323334ffffffff", "", 0x9000);
	ss_reset(ctx);
	expect(ctx, "SELECT ADF.ISIM", "00a4040410" ISIM_AID "00", NULL, 0x9000);
	expect(ctx, "READ BINARY EF.IMPI, PIN1 not verified", "00b0820040", "", 0x6982);
	expect(ctx, "AUTHENTICATE IMS AKA, PIN1 not verified",
	       "008800812210a0a1a2a3a4a5a6a7a8a9aaabacadaeaf10000000000000000000000000000000000000", "", 0x6982);
	expect(ctx, "VERIFY PIN1", "002000010831323334ffffffff", "", 0x9000);
	expect(ctx, "READ BINARY EF.IMPI, PIN1 verified", "00b0820040", "8031" IMPI, 0x9000);
	expect_auth(ctx, "AUTHENTICATE IMS AKA, PIN1 verified", "00", 12, 3, 44);

	ss_free_ctx(ctx);
	return 0;
}
