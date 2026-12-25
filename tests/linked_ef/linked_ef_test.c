/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * File body sharing (storage.c, uicc_admin.c): the EFs of DF_GSM that the
 * test profile makes link EFs of the USIM's data EFs.
 *
 * - a write on one side is read on the other: EF.LOCI by the SIM (class
 *   'A0', CHV1) and by the USIM, EF.IMSI by the USIM (ADM) and the SIM, the
 *   USIM's EF.PSLOCI as the SIM's EF.LOCIGPRS;
 * - each side keeps its own FCP: FID and access conditions (EF.IMSI of the
 *   SIM: READ CHV1, UPDATE ADM, in the response of TS 51.011 9.2.1);
 * - the number of EFs of DF_GSM counts the link EFs (STATUS);
 * - CREATE FILE with file mirroring ('91' in 'A5'; DF_GSM made writable for
 *   the test) refused ('6A80') for an EF of another structure, a DF, a link
 *   EF, no EF, EF.ARR, a path with the MF, a DF with mirroring; a link EF
 *   by the AID of the USIM and a path in it with size 0 (the FCP then has
 *   the data EF's size, '91' as given), written and read
 *   through; RESIZE FILE of a link EF ('6985'); DELETE FILE of a link EF
 *   leaves the data EF;
 * - a data EF with a link EF: RESIZE FILE refused ('6985'), DELETE FILE
 *   deletes it logically (not found, not counted, its FID still taken:
 *   '6A89'; the link EF still reads and writes its content), deleting the
 *   last link EF frees it; a DF holding such a data EF is not deleted
 *   ('6985') until the link EF goes;
 * - a write through a link EF in a transaction that is aborted is undone.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/softsim/list.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300];
	char compact[700];
	size_t len = 0;
	uint16_t sw;

	for (; *hex && len + 1 < sizeof(compact); hex++) {
		if (*hex != ' ')
			compact[len++] = *hex;
	}
	compact[len] = 0;
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), compact);
	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x %s\n", name, sw, ss_hexdump(rsp, rsp_len));
	return sw;
}

static bool memmem_(const uint8_t *hay, size_t n, const char *needle, size_t m)
{
	for (size_t i = 0; i + m <= n; i++)
		if (!memcmp(hay + i, needle, m))
			return true;
	return false;
}

static void want(const char *hex)
{
	uint8_t w[64];
	size_t n = ss_binary_from_hexstr(w, sizeof(w), hex);

	assert(rsp_len == n && memcmp(rsp, w, n) == 0);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);

	/* the SIM writes EF.LOCI, the USIM reads it */
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	assert(send("GET RESPONSE", "a0c0000016") == 0x9000);
	/* 15 EFs, 7 of them linked */
	assert(rsp[14] == 0 && rsp[15] == 15);
	assert(send("SELECT EF.LOCI (SIM)", "a0a40000026f7e") == 0x9f0f);
	assert(send("UPDATE BINARY", "a0d600000b 1122334400f1100001ff00") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("SELECT EF.LOCI (USIM)", "00a4000c026f7e") == 0x9000);
	assert(send("READ BINARY", "00b000000b") == 0x9000);
	want("1122334400f1100001ff00");

	/* the USIM's EF.IMSI (ADM) seen by the SIM */
	assert(send("VERIFY ADM", "002000 0a08 31323334ffffffff") == 0x9000);
	assert(send("SELECT EF.IMSI (USIM)", "00a4000c026f07") == 0x9000);
	assert(send("UPDATE BINARY", "00d6000009 082999990000000010") == 0x9000);
	/* a new session for the SIM (TS 31.101 4.1) */
	ss_reset(ctx);
	printf("card reset\n");
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	assert(send("SELECT EF.IMSI (SIM)", "a0a40000026f07") == 0x9f0f);
	assert(send("GET RESPONSE", "a0c000000f") == 0x9000);
	/* its own FID and access conditions: READ CHV1, UPDATE ADM */
	assert(rsp[4] == 0x6f && rsp[5] == 0x07 && rsp[8] == 0x14 && rsp[3] == 9);
	assert(send("READ BINARY", "a0b0000009") == 0x9000);
	want("082999990000000010");

	/* EF.PSLOCI of the USIM is EF.LOCIGPRS of the SIM */
	assert(send("SELECT EF.LOCIGPRS (SIM)", "a0a40000026f53") == 0x9f0f);
	assert(send("UPDATE BINARY", "a0d600000e 0102030405060700f110000101 00") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("SELECT EF.PSLOCI", "00a4000c026f73") == 0x9000);
	assert(send("READ BINARY", "00b000000e") == 0x9000);
	want("0102030405060700f11000010100");

	/* CREATE FILE of link EFs in DF_GSM: the test gives its rule (record 15
	 * of EF.ARR of the MF, no rights in the profile) CREATE EF and DF,
	 * DELETE FILE and the others with ADM, RESIZE FILE too; the files made
	 * here take it as well */
	{
		static const uint8_t rule[40] = { 0x80, 0x01, 0x7f, 0xa4, 0x06, 0x83, 0x01, 0x0a, 0x95, 0x01,
						  0x08, 0x84, 0x01, 0xd4, 0xa4, 0x06, 0x83, 0x01, 0x0a, 0x95,
						  0x01, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
						  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
		struct ss_list path;

		ss_fs_init(&path);
		assert(ss_fs_select(&path, 0x2f06) == 0);
		assert(ss_storage_write_file(&path, rule, 14 * 40, sizeof(rule)) == 0);
		ss_path_reset(&path);
	}
	assert(send("VERIFY ADM", "002000 0a08 31323334ffffffff") == 0x9000);
	assert(send("SELECT MF", "00a4000c023f00") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("a link of a record EF to a transparent EF",
		    "00e0000024 622282024221000483020123a50891069b047ff06f078a01058b032f060f800200008800") == 0x6a80);
	assert(send("a link to a DF",
		    "00e0000022 62208202412183020123a50891069b047ff05fc08a01058b032f060f800200008800") == 0x6a80);
	assert(send("a link to a link EF",
		    "00e0000022 62208202412183020123a50891069b047f206f078a01058b032f060f800200008800") == 0x6a80);
	assert(send("a link to no EF",
		    "00e0000022 62208202412183020123a50891069b047ff06f998a01058b032f060f800200008800") == 0x6a80);
	assert(send("a link to EF.ARR",
		    "00e0000032 62308202412183020123a51891169a10a0000000871002ffffffff89070900009b026f068a01058b032f060f800200008800") ==
	       0x6a80);
	assert(send("a link with the MF in its path",
		    "00e0000024 62228202412183020123a50a91089b063f007ff06f078a01058b032f060f800200008800") == 0x6a80);
	assert(send("a DF with file mirroring",
		    "00e0000020 621e820278218302012fa51491129a10a0000000871002ffffffff89070900008a01058b032f060f") ==
	       0x6a80);
	/* by AID and path in the ADF, size 0: the card takes the data EF's */
	assert(send("a link to the USIM's EF.IMSI by its AID",
		    "00e0000032 62308202412183020123a51891169a10a0000000871002ffffffff89070900009b026f078a01058b032f060f800200008800") ==
	       0x9000);
	assert(send("SELECT with the FCP", "00a40004020123") == 0x9000);
	/* the size of the data EF ('80'), the file mirroring object as given;
	 * the card's own objects are not shown */
	assert(memmem_(rsp, rsp_len, "\x80\x02\x00\x09", 4) && memmem_(rsp, rsp_len, "\x91\x16\x9a\x10", 4) &&
	       !memmem_(rsp, rsp_len, "\x93\x04", 2));
	assert(send("READ BINARY", "00b0000009") == 0x9000);
	want("082999990000000010");
	assert(send("UPDATE BINARY", "00d6000009 080910100000000010") == 0x9000);
	assert(send("RESIZE FILE of the link EF", "80d400000a 62088302012380020010") == 0x6985);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("DELETE FILE of the link EF", "00e40000020123") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("READ BINARY EF.IMSI (USIM), still there", "00b0870009") == 0x9000);
	want("080910100000000010");

	/* a data EF of DF_GSM with a link EF, deleted logically */
	assert(send("SELECT MF", "00a4000c023f00") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("a data EF", "00e0000018 621682024121830201248a01058b032f060f800200048800") == 0x9000);
	assert(send("UPDATE BINARY", "00d6000004 a1a2a3a4") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("its link EF, by a path from the MF",
		    "00e0000022 62208202412183020125a50891069b047f2001248a01058b032f060f800200008800") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("RESIZE FILE of the data EF", "80d400000a 62088302012480020010") == 0x6985);
	assert(send("DELETE FILE of the data EF", "00e40000020124") == 0x9000);
	assert(send("SELECT the data EF: gone", "00a4000c020124") == 0x6a82);
	/* the number of EFs of DF_GSM in a GSM session, then back */
	ss_reset(ctx);
	printf("card reset\n");
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	assert(send("GET RESPONSE", "a0c0000016") == 0x9000);
	assert(rsp[15] == 16);
	ss_reset(ctx);
	printf("card reset\n");
	assert(send("VERIFY ADM", "002000 0a08 31323334ffffffff") == 0x9000);
	assert(send("SELECT MF", "00a4000c023f00") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("a new file with its FID", "00e0000018 621682024121830201248a01058b032f060f800200048800") ==
	       0x6a89);
	assert(send("SELECT the link EF", "00a4000c020125") == 0x9000);
	assert(send("READ BINARY: the content stays", "00b0000004") == 0x9000);
	want("a1a2a3a4");
	assert(send("UPDATE BINARY", "00d6000004 b1b2b3b4") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("DELETE FILE of the last link EF", "00e40000020125") == 0x9000);
	assert(send("the FID is free again", "00e0000018 621682024121830201248a01058b032f060f800200048800") == 0x9000);
	assert(send("READ BINARY: a new file", "00b0000004") == 0x9000);
	want("ffffffff");

	/* a DF with a data EF that a link EF elsewhere uses */
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("a DF", "00e0000012 621082027821830251118a01058b032f060f") == 0x9000);
	assert(send("its data EF", "00e0000018 621682024121830201268a01058b032f060f800200048800") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("a link EF in DF_GSM",
		    "00e0000024 62228202412183020127a50a91089b067f20511101268a01058b032f060f800200008800") == 0x9000);
	assert(send("SELECT DF_GSM", "00a4000c027f20") == 0x9000);
	assert(send("DELETE FILE of the DF", "00e40000025111") == 0x6985);
	assert(send("DELETE FILE of the link EF", "00e40000020127") == 0x9000);
	assert(send("DELETE FILE of the DF", "00e40000025111") == 0x9000);

	/* a write through a link, undone */
	ss_reset(ctx);
	printf("card reset\n");
	assert(ss_storage_begin() == 0);
	assert(send("SELECT DF_GSM", "a0a40000027f20") == 0x9f16);
	assert(send("SELECT EF.LOCI (SIM)", "a0a40000026f7e") == 0x9f0f);
	assert(send("UPDATE BINARY in a transaction", "a0d600000b ffffffffffffff0000ff01") == 0x9000);
	assert(ss_storage_abort() == 0);
	assert(send("READ BINARY after the abort", "a0b000000b") == 0x9000);
	want("1122334400f1100001ff00");

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
