/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * File access of applications (TS 102 241 7, access domains of TS 102 226
 * 8.2.1.3.2.5), with applications installed by the ISD:
 *
 * - A: the UICC file system with the UICC access mechanism (ADM1 and
 *   ALWAYS), with RETRIEVE DATA and SET DATA of a BER-TLV EF, ADF.USIM with full access (ADM updates without ADM verified
 *   at the terminal), an AdminFileView of the UICC file system;
 * - B: the UICC file system with "no access";
 * - C: the SIM toolkit parameters with an access domain (ADM1 only, no
 *   ALWAYS);
 * - D: ADF.USIM with application PIN 1 only;
 * - access parameters refused (an unknown access domain parameter).
 *
 * Views stay in their file system, the access rules of the files apply
 * with the rights of the access domain and not the PIN states of the
 * terminal interface, NEVER (or no access mode) refuses even full access,
 * and DELETE removes the access domains.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/applet.h>
#include <open-uicc/softsim/fileview.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

static struct ss_context *ctx;
static uint8_t rsp[600];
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

static uint16_t no_process(void *priv, struct ss_applet_cmd *cmd)
{
	(void)priv;
	(void)cmd;
	return 0x6D00;
}

static const struct ss_applet_ops ops = {
	.process = no_process,
};

static struct ss_applet_module module = {
	.name = "fv",
	.elf_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30 },
	.elf_aid_len = 6,
	.module_aid = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30, 0x01 },
	.module_aid_len = 7,
	.ops = &ops,
};

static const uint8_t app_a[] = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30, 0x01, 0x0a };
static const uint8_t app_b[] = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30, 0x01, 0x0b };
static const uint8_t app_c[] = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30, 0x01, 0x0c };
static const uint8_t app_d[] = { 0xa0, 0x00, 0x00, 0x09, 0x99, 0x30, 0x01, 0x0d };
static const uint8_t usim[] = { 0xa0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };

static void show(const char *what, uint16_t sw, const uint8_t *d, size_t len)
{
	printf("  %s: %04x %s\n", what, sw, len ? ss_hexdump(d, len) : "");
}

int main(void)
{
	struct ss_fileview *fv;
	uint8_t buf[64], fcp[128];
	size_t n;
	uint16_t sw;
	static const uint8_t rma_path[] = { 0x7f, 0x10, 0x6f, 0x53 };
	static const uint8_t new_imsi[] = { 0x08, 0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x99 };

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	assert(ss_applet_register_module(&module) == 0);
	ctx = ss_new_ctx();
	ss_reset(ctx);

	printf("== INSTALL\n");
	ctx->remote_admin = true;
	assert(send("SELECT ISD", "00a4040008a000000151000000") == 0x9000);
	/* EA: 81 (UICC FS: ADP 02, ADM1 + ALWAYS; ADF.USIM: full), 82 (UICC
	 * FS: ADP 02, ADM1 + ALWAYS) */
	assert(send("INSTALL A", "80e60c003d06a00000099930 07a0000009993001 08a00000099930010a 0100"
				 "21c900ea1d8112 00040200010400 07a0000000871002010000 8207 00040200010400"
				 " 00 00") == 0x9000);
	assert(send("INSTALL B (no access)", "80e60c002606a00000099930 07a0000009993001 08a00000099930010b 0100"
					     "0ac900ea0681040001ff00 00 00") == 0x9000);
	/* EF/CA: access domain ADP 02 with ADM1 only, then toolkit
	 * parameters without resources */
	assert(send("INSTALL C (SIM parameters)", "80e60c002e06a00000099930 07a0000009993001 08a00000099930010c 0100"
						  "12c900ef0eca0c 0402000100 01000000000000 00 00") == 0x9000);
	/* ADF.USIM with application PIN 1 only */
	assert(send("INSTALL D", "80e60c003006a00000099930 07a0000009993001 08a00000099930010d 0100"
				 "14c900ea10810e07a0000000871002040201000000 00 00") == 0x9000);
	assert(send("INSTALL with access domain parameter 03",
		    "80e60c002606a00000099930 07a0000009993001 08a00000099930010e 0100"
		    "0ac900ea06810400010300 00 00") == 0x6a80);
	ctx->remote_admin = false;
	assert(send("SELECT MF", "00a4000c023f00") == 0x9000);

	printf("== A: UICC file system, ADM1 and ALWAYS\n");
	fv = ss_fv_open(app_a, sizeof(app_a), NULL, 0, false);
	assert(fv);
	n = sizeof(fcp);
	sw = ss_fv_select(fv, 0x2fe2, fcp, &n);
	show("SELECT EF.ICCID", sw, fcp, n);
	sw = ss_fv_read_binary(fv, 0, buf, 10);
	show("READ BINARY (ALWAYS)", sw, buf, sw == 0x9000 ? 10 : 0);
	show("UPDATE BINARY (no access mode)", ss_fv_update_binary(fv, 0, buf, 1), NULL, 0);
	show("SELECT ADF.USIM by FID (outside)", ss_fv_select(fv, 0x7ff0, NULL, NULL), NULL, 0);
	sw = ss_fv_select_path(fv, rma_path, sizeof(rma_path), NULL, NULL);
	show("SELECT 7F10/6F53 by path", sw, NULL, 0);
	sw = ss_fv_read_record(fv, 1, 0x04, buf, 20);
	show("READ RECORD 1 of EF.RMA (ADM1)", sw, buf, sw == 0x9000 ? 20 : 0);
	n = sizeof(fcp);
	sw = ss_fv_status(fv, fcp, &n);
	show("STATUS", sw, fcp, n);
	show("CREATE FILE (not an AdminFileView)", ss_fv_create_file(fv, (const uint8_t *)"\x62\x00", 2), NULL, 0);
	ss_fv_close(fv);

	printf("== A: a BER-TLV EF in the MF (ADM1 for READ and UPDATE)\n");
	{
		/* shareable BER-TLV EF 6F98 of 64 bytes, EF.ARR record 6,
		 * provisioned here: the profile has none */
		static const uint8_t btlv_fcp[] = { 0x62, 0x16, 0x82, 0x02, 0x79, 0x21, 0x83, 0x02,
						    0x6f, 0x98, 0x8a, 0x01, 0x05, 0x8b, 0x03, 0x2f,
						    0x06, 0x06, 0x80, 0x02, 0x00, 0x40, 0x88, 0x00 };
		/* tag '80' of 3 bytes, then tag '9F8101' of 48 bytes in a
		 * first and a next block */
		static const uint8_t obj1[] = { 0x80, 0x03, 'a', 'b', 'c' };
		uint8_t big[4 + 100], more[50];
		struct ss_list path;

		ss_fs_init(&path);
		assert(ss_fs_select(&path, 0x3f00) == 0);
		assert(ss_fs_create(&path, btlv_fcp, sizeof(btlv_fcp)) == 0);
		ss_path_reset(&path);
		fv = ss_fv_open(app_a, sizeof(app_a), NULL, 0, false);
		assert(fv);
		show("SELECT 6F98", ss_fv_select(fv, 0x6f98, NULL, NULL), NULL, 0);
		show("SET DATA tag 80", ss_fv_set_data(fv, true, obj1, sizeof(obj1)), NULL, 0);
		n = sizeof(buf);
		sw = ss_fv_retrieve_data(fv, 0x80, true, buf, &n);
		show("RETRIEVE DATA tag 80", sw, buf, n);
		n = sizeof(buf);
		sw = ss_fv_retrieve_data(fv, 0x81, true, buf, &n);
		show("RETRIEVE DATA tag 81 (none)", sw, buf, n);
		/* more than the file holds */
		big[0] = 0x9f;
		big[1] = 0x81;
		big[2] = 0x01;
		big[3] = 0x68;
		memset(big + 4, 0x11, 50);
		show("SET DATA tag 9F8101, 104 bytes in a 64-byte file", ss_fv_set_data(fv, true, big, 4 + 50), NULL,
		     0);
		big[3] = 0x30;
		show("SET DATA tag 9F8101, 48 bytes: first block", ss_fv_set_data(fv, true, big, 4 + 20), NULL, 0);
		memset(more, 0x22, 28);
		show("SET DATA: next block", ss_fv_set_data(fv, false, more, 28), NULL, 0);
		n = sizeof(buf);
		sw = ss_fv_retrieve_data(fv, 0x9f8101, true, buf, &n);
		show("RETRIEVE DATA tag 9F8101: one block", sw, buf, n);
		n = sizeof(buf);
		sw = ss_fv_retrieve_data(fv, 0, false, buf, &n);
		show("RETRIEVE DATA: next block (none left)", sw, buf, n);
		ss_fv_close(fv);
		printf("  the terminal without ADM\n");
		send("  SELECT 6F98", "00a4000c026f98");
		send("  RETRIEVE DATA tag 80", "80cb008001 80 00");
	}

	printf("== A: ADF.USIM, full access, PIN 1 not verified at the terminal\n");
	fv = ss_fv_open(app_a, sizeof(app_a), usim, sizeof(usim), false);
	assert(fv);
	sw = ss_fv_select(fv, 0x6f07, NULL, NULL);
	show("SELECT EF.IMSI", sw, NULL, 0);
	sw = ss_fv_read_binary(fv, 0, buf, 9);
	show("READ BINARY (PIN 1)", sw, buf, sw == 0x9000 ? 9 : 0);
	show("UPDATE BINARY (ADM)", ss_fv_update_binary(fv, 0, new_imsi, sizeof(new_imsi)), NULL, 0);
	sw = ss_fv_read_binary(fv, 0, buf, 9);
	show("READ BINARY", sw, buf, sw == 0x9000 ? 9 : 0);
	show("SELECT MF (outside)", ss_fv_select(fv, 0x3f00, NULL, NULL), NULL, 0);
	show("SELECT EF.ICCID (outside)", ss_fv_select(fv, 0x2fe2, NULL, NULL), NULL, 0);
	ss_fv_close(fv);
	assert(send("the terminal: SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	send("  SELECT EF.IMSI", "00a4000c026f07");
	send("  READ BINARY", "00b0000009");

	printf("== A: AdminFileView of the UICC file system\n");
	fv = ss_fv_open(app_a, sizeof(app_a), NULL, 0, true);
	assert(fv);
	show("SELECT DF.TELECOM", ss_fv_select(fv, 0x7f10, NULL, NULL), NULL, 0);
	show("CREATE FILE (DF.TELECOM allows none)",
	     ss_fv_create_file(fv,
			       (const uint8_t *)"\x62\x16\x82\x02\x41\x21\x83\x02\x6f\x99\x8a\x01\x05\x8b\x03\x2f\x06"
						"\x06\x80\x02\x00\x10\x88\x00",
			       24),
	     NULL, 0);
	show("DELETE FILE (DF.TELECOM allows none)", ss_fv_delete_file(fv, 0x6f53), NULL, 0);
	ss_fv_close(fv);
	assert(!ss_fv_open(app_a, sizeof(app_a), usim, sizeof(usim), true));
	printf("  no AdminFileView of ADF.USIM\n");

	printf("== B: no access\n");
	assert(!ss_fv_open(app_b, sizeof(app_b), NULL, 0, false));
	printf("  no FileView\n");

	printf("== C: SIM parameters, ADM1 without ALWAYS\n");
	fv = ss_fv_open(app_c, sizeof(app_c), NULL, 0, false);
	assert(fv);
	show("SELECT EF.ICCID", ss_fv_select(fv, 0x2fe2, NULL, NULL), NULL, 0);
	show("READ BINARY (ALWAYS not granted)", ss_fv_read_binary(fv, 0, buf, 10), NULL, 0);
	sw = ss_fv_select_path(fv, rma_path, sizeof(rma_path), NULL, NULL);
	show("SELECT EF.RMA", sw, NULL, 0);
	sw = ss_fv_read_record(fv, 1, 0x04, buf, 20);
	show("READ RECORD 1 (ADM1)", sw, buf, sw == 0x9000 ? 20 : 0);
	ss_fv_close(fv);

	printf("== D: ADF.USIM with PIN 1\n");
	fv = ss_fv_open(app_d, sizeof(app_d), usim, sizeof(usim), false);
	assert(fv);
	show("SELECT EF.IMSI", ss_fv_select(fv, 0x6f07, NULL, NULL), NULL, 0);
	sw = ss_fv_read_binary(fv, 0, buf, 9);
	show("READ BINARY (PIN 1)", sw, buf, sw == 0x9000 ? 9 : 0);
	show("UPDATE BINARY (ADM not granted)", ss_fv_update_binary(fv, 0, new_imsi, sizeof(new_imsi)), NULL, 0);
	ss_fv_close(fv);
	assert(!ss_fv_open(app_d, sizeof(app_d), NULL, 0, false));
	printf("  no FileView of the UICC file system\n");

	printf("== DELETE A\n");
	ctx->remote_admin = true;
	assert(send("SELECT ISD", "00a4040008a000000151000000") == 0x9000);
	assert(send("DELETE", "80e400000a4f08a00000099930010a00") == 0x9000);
	ctx->remote_admin = false;
	assert(!ss_fv_open(app_a, sizeof(app_a), NULL, 0, false));
	printf("  no FileView any more\n");

	ss_free_ctx(ctx);
	ss_applet_unregister_module(&module);
	printf("done\n");
	return 0;
}
