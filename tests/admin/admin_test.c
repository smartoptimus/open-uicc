/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Administrative commands of ETSI TS 102 222: CREATE FILE (also with the
 * security attributes in the compact and the expanded format), DELETE FILE,
 * RESIZE FILE, TERMINATE EF, TERMINATE DF, TERMINATE CARD USAGE.
 *
 * The shipped profile allows no administration in the MF (EF.ARR record 15
 * is empty), so the test first writes rules with ADM: record 15 (MF, DFs)
 * and record 8 (new EFs) allow every AM byte operation and RESIZE FILE
 * (AM_DO '84' 'D4') with ADM.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>

extern uint32_t ss_log_mask;
static struct ss_context *ctx;

#define VERIFY_ADM "0020000a0831323334ffffffff"
#define RULE_ADM_ALL "80017fa40683010a9501088401d4a40683010a950108ffffffffffffffffffffffffffffffffffff"

#define CREATE_EF "00e000001662148202412183026f998a01058b032f060880020004"
#define CREATE_LINEAR "00e000001962178205422100030283026f988a01058b032f060880020006"
#define CREATE_CYCLIC "00e000001962178205462100030283026f978a01058b032f060880020006"
#define CREATE_RESERVED_FID "00e000001662148202412183023fff8a01058b032f060880020004"
#define CREATE_NO_8B "00e0000011620f8202412183026f968a010580020004"
#define CREATE_DF "00e000001d621b8202782183027f998a01058b032f060fc60990012083010183010a"

#define CREATE_8C_ALW "00e000001662148202412183026f908a01058c0303000080020004"
#define CREATE_8C_ADM "00e000001862168202412183026f8f8a01058c051b9090900080020004"
#define CREATE_AB_ADM2 "00e000002362218202412183026f8e8a0105ab108001019000800102a40683010b95010880020004"
#define CREATE_AB_OR \
	"00e000002e622c8202412183026f8d8a0105ab1b8001019000800102a40683010b950108800102a40683010a95010880020004"
#define CREATE_8B_8C "00e000001b62198202412183026f8c8a01058b032f06088c0303000080020004"
#define CREATE_8C_SHORT "00e000001562138202412183026f8b8a01058c02030080020004"

#define RESIZE_EF_6 "80d400000a620883026f9980020006"
#define RESIZE_EF_2 "80d400000a620883026f9980020002"
#define RESIZE_LINEAR_9 "80d400000a620883026f9880020009"
#define RESIZE_LINEAR_3 "80d400000a620883026f9880020003"
#define RESIZE_LINEAR_4 "80d400000a620883026f9880020004"
#define RESIZE_CYCLIC "80d400000a620883026f9780020009"
#define RESIZE_MISSING "80d400000a620883026f5580020004"
#define RESIZE_BAD_P1 "80d402000a620883026f9980020004"

/* filling ('C1') and repeat ('C2') patterns, BER-TLV EF */
#define CREATE_C1 "00e000001c621a8202412183026f958a01058b032f060880020006a504c1021122"
#define CREATE_C2_RECORDS "00e000001f621d8205422100040283026f948a01058b032f060880020008a504c202abcd"
#define CREATE_C1_AND_C2 "00e000001e621c8202412183026f938a01058b032f060880020006a506c10111c20122"
#define CREATE_BTLV "00e000001662148202392183026f928a01058b032f060880020010"
#define RESIZE_C2_9 "80d400000f620d83026f9580020009a503c20199"
#define RESIZE_RECORDS_C1_3 "80d400000f620d83026f948002000ca503c10155"
#define RESIZE_BTLV_4_MODE1 "80d401000c620a83026f92a50486020004"
#define RESIZE_BTLV_4_MODE0 "80d400000c620a83026f92a50486020004"
#define RESIZE_BTLV_32 "80d400000c620a83026f92a50486020020"
#define RESIZE_86_ON_TRANSPARENT "80d400000c620a83026f95a50486020020"
#define RESIZE_MODE1_ON_TRANSPARENT "80d401000a620883026f9580020004"

static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	uint16_t sw;

	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x%s%s\n", name, sw, rsp_len ? " " : "", rsp_len ? ss_hexdump(rsp, rsp_len) : "");
	return sw;
}

static void new_ctx(void)
{
	if (ctx)
		ss_free_ctx(ctx);
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	new_ctx();

	printf("== rules for administration\n");
	assert(send("VERIFY ADM", VERIFY_ADM) == 0x9000);
	assert(send("SELECT EF.ARR", "00a40004022f06") == 0x9000);
	assert(send("UPDATE RECORD 15", "00dc0f0428" RULE_ADM_ALL) == 0x9000);
	assert(send("UPDATE RECORD 8", "00dc080428" RULE_ADM_ALL) == 0x9000);

	printf("== CREATE FILE\n");
	new_ctx();
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("CREATE EF without ADM", CREATE_EF) == 0x6982);
	assert(send("VERIFY ADM", VERIFY_ADM) == 0x9000);
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("CREATE transparent EF 6F99", CREATE_EF) == 0x9000);
	assert(send("CREATE it again", CREATE_EF) == 0x6a89);
	assert(send("CREATE reserved FID 3FFF", CREATE_RESERVED_FID) == 0x6a80);
	assert(send("CREATE without '8B'", CREATE_NO_8B) == 0x6a80);
	assert(send("CREATE linear fixed EF 6F98", CREATE_LINEAR) == 0x9000);
	assert(send("CREATE cyclic EF 6F97", CREATE_CYCLIC) == 0x9000);

	printf("== RESIZE FILE, transparent\n");
	assert(send("SELECT 6F99", "00a40004026f99") == 0x9000);
	assert(send("UPDATE BINARY", "00d600000401020304") == 0x9000);
	assert(send("RESIZE to 6", RESIZE_EF_6) == 0x9000);
	assert(send("READ BINARY 6", "00b0000006") == 0x9000 && rsp_len == 6);
	assert(memcmp(rsp, "\x01\x02\x03\x04\xff\xff", 6) == 0);
	assert(send("RESIZE to 2", RESIZE_EF_2) == 0x9000);
	assert(send("READ BINARY 2", "00b0000002") == 0x9000 && rsp[0] == 1 && rsp[1] == 2);
	send("READ BINARY 3", "00b0000003");
	assert(rsp_len <= 2); /* the file has 2 bytes now */
	assert(send("SELECT 6F99 (FCP)", "00a40004026f99") == 0x9000);
	assert(send("RESIZE with P1 02", RESIZE_BAD_P1) == 0x6b00);
	assert(send("RESIZE missing file", RESIZE_MISSING) == 0x6a82);

	printf("== RESIZE FILE, records\n");
	assert(send("SELECT 6F98", "00a40004026f98") == 0x9000);
	assert(send("UPDATE RECORD 1", "00dc010403aaaaaa") == 0x9000);
	assert(send("UPDATE RECORD 2", "00dc020403bbbbbb") == 0x9000);
	assert(send("RESIZE to 3 records", RESIZE_LINEAR_9) == 0x9000);
	assert(send("READ RECORD 3", "00b2030403") == 0x9000 && rsp[0] == 0xff);
	assert(send("READ RECORD 2", "00b2020403") == 0x9000 && rsp[0] == 0xbb);
	assert(send("RESIZE to 1 record", RESIZE_LINEAR_3) == 0x9000);
	assert(send("READ RECORD 1", "00b2010403") == 0x9000 && rsp[0] == 0xaa);
	assert(send("READ RECORD 2", "00b2020403") == 0x6a83);
	assert(send("RESIZE to 4 bytes", RESIZE_LINEAR_4) == 0x6a80);
	assert(send("RESIZE cyclic", RESIZE_CYCLIC) == 0x6981);

	printf("== patterns\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("CREATE with C1 and C2", CREATE_C1_AND_C2) == 0x6a80);
	assert(send("CREATE transparent EF 6F95, C1 1122", CREATE_C1) == 0x9000);
	assert(send("READ BINARY 6", "00b0000006") == 0x9000);
	/* C1: the pattern, then its last byte */
	assert(memcmp(rsp, "\x11\x22\x22\x22\x22\x22", 6) == 0);
	assert(send("RESIZE to 9 with C2 99", RESIZE_C2_9) == 0x9000);
	assert(send("READ BINARY 9", "00b0000009") == 0x9000);
	assert(memcmp(rsp, "\x11\x22\x22\x22\x22\x22\x99\x99\x99", 9) == 0);
	assert(send("RESIZE with '86' on a transparent EF", RESIZE_86_ON_TRANSPARENT) == 0x6a80);
	assert(send("RESIZE mode 1 on a transparent EF", RESIZE_MODE1_ON_TRANSPARENT) == 0x6b00);
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("CREATE linear fixed EF 6F94, C2 ABCD", CREATE_C2_RECORDS) == 0x9000);
	/* C2: repeated, in each record */
	assert(send("READ RECORD 2", "00b2020404") == 0x9000 && memcmp(rsp, "\xab\xcd\xab\xcd", 4) == 0);
	assert(send("RESIZE to 3 records with C1 55", RESIZE_RECORDS_C1_3) == 0x9000);
	assert(send("READ RECORD 2", "00b2020404") == 0x9000 && memcmp(rsp, "\xab\xcd\xab\xcd", 4) == 0);
	assert(send("READ RECORD 3", "00b2030404") == 0x9000 && memcmp(rsp, "\x55\x55\x55\x55", 4) == 0);

	printf("== RESIZE FILE, BER-TLV EF\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("CREATE BER-TLV EF 6F92 (16 bytes)", CREATE_BTLV) == 0x9000);
	assert(send("SET DATA 80", "80db0080058003010203") == 0x9000);
	assert(send("RESIZE to 4, mode 1", RESIZE_BTLV_4_MODE1) == 0x6985);
	assert(send("RETRIEVE DATA 80", "80cb0080018000") == 0x9000);
	assert(send("RESIZE to 4, mode 0", RESIZE_BTLV_4_MODE0) == 0x9000);
	assert(send("RETRIEVE DATA 80 (deleted)", "80cb0080018000") == 0x6a88);
	assert(send("SET DATA 80 (too big)", "80db0080058003010203") != 0x9000);
	assert(send("RESIZE to 32", RESIZE_BTLV_32) == 0x9000);
	assert(send("SET DATA 80", "80db0080058003010203") == 0x9000);
	assert(send("RETRIEVE DATA 80", "80cb0080018000") == 0x9000);

	printf("== TERMINATE EF\n");
	assert(send("SELECT 6F99", "00a40004026f99") == 0x9000);
	assert(send("TERMINATE EF", "00e80000") == 0x9000);
	assert(send("SELECT 6F99", "00a40004026f99") == 0x6285);
	assert(send("READ BINARY", "00b0000002") == 0x6900);
	assert(send("ACTIVATE FILE", "0044000000") == 0x6900);
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("TERMINATE EF on a DF", "00e80000") == 0x6986);
	assert(send("DELETE FILE 6F99", "00e40000026f99") == 0x9000);
	assert(send("SELECT 6F99", "00a40004026f99") == 0x6a82);
	assert(send("DELETE FILE 6F99 again", "00e40000026f99") == 0x6a82);
	assert(send("DELETE FILE MF", "00e40000023f00") == 0x6985);

	printf("== security attributes in the FCP (TS 102 221 9.2.5, 9.2.6)\n");
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("CREATE 6F90, compact: READ and UPDATE always", CREATE_8C_ALW) == 0x9000);
	assert(send("CREATE 6F8F, compact: READ always, UPDATE, DEACTIVATE, ACTIVATE ADM", CREATE_8C_ADM) == 0x9000);
	assert(send("CREATE 6F8E, expanded: READ always, UPDATE ADM2 (none on this card)", CREATE_AB_ADM2) == 0x9000);
	assert(send("CREATE 6F8D, expanded: UPDATE ADM2 or ADM1", CREATE_AB_OR) == 0x9000);
	assert(send("CREATE with '8B' and '8C'", CREATE_8B_8C) == 0x6a80);
	assert(send("CREATE 6F8B, compact without its second SC byte", CREATE_8C_SHORT) == 0x9000);
	/* ADM verified */
	assert(send("SELECT 6F8E", "00a40004026f8e") == 0x9000);
	assert(send("UPDATE BINARY 6F8E: ADM2 not verified", "00d600000101") == 0x6982);
	assert(send("READ BINARY 6F8E", "00b0000004") == 0x9000);
	assert(send("SELECT 6F8D", "00a40004026f8d") == 0x9000);
	assert(send("UPDATE BINARY 6F8D: ADM1, the second set", "00d600000101") == 0x9000);
	assert(send("SELECT 6F8B", "00a40004026f8b") == 0x9000);
	assert(send("READ BINARY 6F8B: malformed, refused", "00b0000004") == 0x6982);
	new_ctx();
	assert(send("SELECT 6F90 (FCP with '8C')", "00a40004026f90") == 0x9000);
	assert(rsp_len >= 13 && memcmp(rsp + 13, "\x8c\x03\x03\x00\x00", 5) == 0);
	assert(send("UPDATE BINARY 6F90", "00d6000002aabb") == 0x9000);
	assert(send("READ BINARY 6F90", "00b0000002") == 0x9000 && rsp[0] == 0xaa && rsp[1] == 0xbb);
	assert(send("DEACTIVATE 6F90: no SC byte, never", "00040000") == 0x6982);
	assert(send("SELECT 6F8F", "00a40004026f8f") == 0x9000);
	assert(send("READ BINARY 6F8F", "00b0000004") == 0x9000);
	assert(send("UPDATE BINARY 6F8F without ADM", "00d600000101") == 0x6982);
	assert(send("VERIFY ADM", VERIFY_ADM) == 0x9000);
	assert(send("SELECT 6F8F", "00a40004026f8f") == 0x9000);
	assert(send("UPDATE BINARY 6F8F with ADM", "00d600000101") == 0x9000);
	assert(send("DEACTIVATE 6F8F with ADM", "00040000") == 0x9000);
	assert(send("ACTIVATE 6F8F with ADM", "00440000") == 0x9000);
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	/* DELETE FILE needs b7 of the EF's own AM byte, which none has */
	assert(send("DELETE FILE 6F90: never", "00e40000026f90") == 0x6982);
	assert(send("DELETE FILE 6F8D: never", "00e40000026f8d") == 0x6982);

	printf("== TERMINATE DF\n");
	assert(send("CREATE DF 7F99", CREATE_DF) == 0x9000);
	assert(send("TERMINATE DF", "00e60000") == 0x9000);
	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	assert(send("SELECT 7F99", "00a40004027f99") == 0x6285);
	assert(send("DELETE FILE 7F99", "00e40000027f99") == 0x9000);

	printf("== TERMINATE CARD USAGE\n");
	assert(send("SELECT 6F98", "00a40004026f98") == 0x9000);
	{
		uint8_t atr[40];
		size_t n = ss_atr(ctx, atr, sizeof(atr));

		/* operational: pre-issuing data '67...' at the end (the ATR is not
		 * printed: byte 3 of the card capabilities depends on the build) */
		assert(atr[1] == 0x9f && atr[n - 9] == 0x67);
	}
	assert(send("TERMINATE CARD USAGE", "80fe0000") == 0x9000);
	{
		uint8_t atr[40];
		size_t n = ss_atr(ctx, atr, sizeof(atr));

		/* terminated: status indicator '81' with the LCSI '0C' */
		assert(atr[1] == 0x99 && atr[n - 3] == 0x81 && atr[n - 2] == 0x0c);
	}
	assert(send("SELECT MF", "00a40004023f00") == 0x6900);
	assert(send("VERIFY ADM", VERIFY_ADM) == 0x6900);
	assert(send("STATUS", "80f2000000") == 0x9000);
	new_ctx();
	assert(send("SELECT MF after reset", "00a40004023f00") == 0x6900);

	ss_free_ctx(ctx);
	return 0;
}
