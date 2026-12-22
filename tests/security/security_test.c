/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Regression tests for access control around AUTHENTICATE, ADM key
 * references, SQN freshness and the personalization-mode bypass.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/access.h"
#include "src/softsim/uicc/apdu.h"
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/uicc_lchan.h"
#include "milenage/ss_milenage.h"
#include "tests/secret_lock.h"

extern uint32_t ss_log_mask;

#define SELECT_USIM "00a4040410a0000000871002ffffffff8907090000"
#define SELECT_MF "00a40004023f00"
#define VERIFY_PIN1 "002000010831323334ffffffff"
#define VERIFY_ADM1 "0020000a0831323334ffffffff"
#define ENABLE_PIN1 "002800010831323334ffffffff"
#define AUTH_GSM "008800801110a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00"

/* Delta as provisioned in files/3f00/a120 */
#define SEQ_DELTA 0x10000000ULL

static uint16_t transact(struct ss_context *ctx, const char *hex, uint8_t *first_rsp_byte)
{
	uint8_t cmd[300];
	uint8_t resp[300];
	size_t cmd_len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len = ss_application_apdu_transact(ctx, resp, sizeof(resp), cmd, &cmd_len);

	assert(resp_len >= 2);
	if (first_rsp_byte)
		*first_rsp_byte = resp_len > 2 ? resp[0] : 0;
	return (uint16_t)((resp[resp_len - 2] << 8) | resp[resp_len - 1]);
}

static void expect(struct ss_context *ctx, const char *name, const char *hex, uint16_t exp_sw)
{
	uint16_t sw = transact(ctx, hex, NULL);
	printf("%s: %04x\n", name, sw);
	assert(sw == exp_sw);
}

/* Build an AUTHENTICATE (3G context) APDU for SQN = SEQ || IND with the key
 * material of files/3f00/a001 (K = 00..0f, OPc = 10..1f). */
static void auth_3g_apdu(char *out, size_t out_len, uint64_t seq, uint8_t ind)
{
	uint8_t k[16], opc[16], rand_[16], ak[6], mac[8], autn[16], sqn[6];
	const uint8_t amf[2] = { 0x80, 0x00 };
	uint64_t sqn64 = (seq << 5) | ind;
	char *p = out;
	int i;

	for (i = 0; i < 16; i++) {
		k[i] = i;
		opc[i] = 0x10 + i;
		rand_[i] = 0xa0 + i;
	}
	for (i = 0; i < 6; i++)
		sqn[i] = sqn64 >> (8 * (5 - i));
	assert(ss_milenage_f2345(opc, k, rand_, NULL, NULL, NULL, ak, NULL) == 0);
	assert(ss_milenage_f1(opc, k, rand_, sqn, amf, mac, NULL) == 0);
	for (i = 0; i < 6; i++)
		autn[i] = sqn[i] ^ ak[i];
	memcpy(&autn[6], amf, 2);
	memcpy(&autn[8], mac, 8);

	assert(out_len >= 2 * (6 + 16 + 1 + 16 + 1) + 1);
	p += sprintf(p, "008800812210");
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", rand_[i]);
	p += sprintf(p, "10");
	for (i = 0; i < 16; i++)
		p += sprintf(p, "%02x", autn[i]);
	sprintf(p, "00");
}

/* Returns the response tag: 0xdb (success) or 0xdc (synchronisation failure) */
static uint8_t auth_3g(struct ss_context *ctx, const char *name, uint64_t seq, uint8_t ind)
{
	char apdu[128];
	uint8_t tag;
	uint16_t sw;

	auth_3g_apdu(apdu, sizeof(apdu), seq, ind);
	sw = transact(ctx, apdu, &tag);
	printf("%s: %04x tag %02x\n", name, sw, tag);
	assert(sw == 0x9000);
	return tag;
}

static void test_authenticate_preconditions(struct ss_context *ctx)
{
	ss_reset(ctx);
	expect(ctx, "AUTHENTICATE at MF, no application selected", AUTH_GSM, 0x6985);

	expect(ctx, "SELECT ADF.USIM", SELECT_USIM, 0x9000);
	expect(ctx, "AUTHENTICATE in ADF.USIM, PIN1 disabled", AUTH_GSM, 0x9000);

	expect(ctx, "SELECT MF", SELECT_MF, 0x9000);
	expect(ctx, "AUTHENTICATE with current directory outside ADF.USIM", AUTH_GSM, 0x6985);

	expect(ctx, "ENABLE PIN1", ENABLE_PIN1, 0x9000);
	ss_reset(ctx);
	expect(ctx, "SELECT ADF.USIM", SELECT_USIM, 0x9000);
	expect(ctx, "AUTHENTICATE in ADF.USIM, PIN1 enabled, not verified", AUTH_GSM, 0x6982);
	expect(ctx, "VERIFY PIN1", VERIFY_PIN1, 0x9000);
	expect(ctx, "AUTHENTICATE in ADF.USIM, PIN1 verified", AUTH_GSM, 0x9000);
	expect(ctx, "DISABLE PIN1", "002600010831323334ffffffff", 0x9000);
}

static void test_adm_cannot_be_disabled(struct ss_context *ctx)
{
	ss_reset(ctx);
	expect(ctx, "DISABLE ADM1", "0026000a0831323334ffffffff", 0x6a86);
	expect(ctx, "ENABLE ADM1", "0028000a0831323334ffffffff", 0x6a86);
	/* An ADM file that stays readable when the secret files are locked
	 * (EF.ARR record 6, see tests/secret_lock.h) */
	expect(ctx, "SELECT OTA counter file", "00a4000402a005", 0x9000);
	expect(ctx, "READ RECORD OTA counter file without ADM1", "00b201040b", 0x6982);

	/* A PIN file written by an older version may carry ADM1 as disabled.
	 * Record 3 is ADM1: enabled=00, max tries 3, tries 0, no unblock, ref 0A. */
	expect(ctx, "VERIFY ADM1", VERIFY_ADM1, 0x9000);
	expect(ctx, "SELECT PIN file", "00a4000402a003", 0x9000);
	expect(ctx, "UPDATE RECORD PIN file, ADM1 stored as disabled",
	       "00dc030416"
	       "00030000000a31323334ffffffffffffffffffffffff",
	       0x9000);
	ss_reset(ctx);
	expect(ctx, "SELECT OTA counter file", "00a4000402a005", 0x9000);
	expect(ctx, "READ RECORD OTA counter file, stored-disabled ADM1 not verified", "00b201040b", 0x6982);
	expect(ctx, "VERIFY ADM1 stored as disabled", VERIFY_ADM1, 0x9000);
	expect(ctx, "READ RECORD OTA counter file, ADM1 verified", "00b201040b", 0x9000);
}

static void test_sqn_freshness(struct ss_context *ctx)
{
	ss_reset(ctx);
	expect(ctx, "SELECT ADF.USIM", SELECT_USIM, 0x9000);

	assert(auth_3g(ctx, "SEQ 10 IND 1, fresh", 10, 1) == 0xdb);
	/* TS 33.102 C.2.2: below SEQ_MS but above SEQ_MS(2) is accepted */
	assert(auth_3g(ctx, "SEQ 5 IND 2, out of order", 5, 2) == 0xdb);
	assert(auth_3g(ctx, "SEQ 5 IND 2, replayed", 5, 2) == 0xdc);
	assert(auth_3g(ctx, "SEQ 3 IND 2, older than SEQ_MS(2)", 3, 2) == 0xdc);
	/* TS 33.102 C.2.1: SEQ - SEQ_MS <= delta */
	assert(auth_3g(ctx, "SEQ SEQ_MS+delta+1 IND 3, jump too far", 10 + SEQ_DELTA + 1, 3) == 0xdc);
	assert(auth_3g(ctx, "SEQ SEQ_MS+delta IND 3, largest jump", 10 + SEQ_DELTA, 3) == 0xdb);
}

static void test_empty_path_fails_closed(struct ss_context *ctx)
{
	struct ss_lchan lchan;
	struct ss_apdu apdu;
	char empty_dir[] = "/tmp/ss_security_test_XXXXXX";

	ss_reset(ctx);
	memset(&lchan, 0, sizeof(lchan));
	ss_list_init(&lchan.fs_path);
	ss_list_init(&lchan.adf_path);
	memset(&apdu, 0, sizeof(apdu));
	apdu.ctx = ctx;
	apdu.lchan = &lchan;

	printf("access with empty path, MF present: %d\n", ss_access_check_command(&apdu, SS_ACCESS_INTENTION_EF_READ));
	assert(!ss_access_check_command(&apdu, SS_ACCESS_INTENTION_EF_READ));

	/* Without any MF on storage the card is in personalization state. */
	assert(mkdtemp(empty_dir) != NULL);
	assert(ss_storage_set_path(empty_dir) == 0);
	printf("access with empty path, no MF: %d\n", ss_access_check_command(&apdu, SS_ACCESS_INTENTION_EF_READ));
	assert(ss_access_check_command(&apdu, SS_ACCESS_INTENTION_EF_READ));
	assert(ss_storage_set_path("./files") == 0);
	rmdir(empty_dir);
}

int main(void)
{
	struct ss_context *ctx;

	ss_log_mask = 0;
	secret_lock();
	ctx = ss_new_ctx();

	test_authenticate_preconditions(ctx);
	test_adm_cannot_be_disabled(ctx);
	test_sqn_freshness(ctx);
	test_empty_path_fails_closed(ctx);

	ss_free_ctx(ctx);
	return 0;
}
