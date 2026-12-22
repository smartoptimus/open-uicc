/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * PIN retry counter under power loss (ETSI TS 102 221 9.5): the attempt is
 * written to the PIN file before the PIN is compared.
 *
 * ss_fs_write_file_record() is wrapped (linker option --wrap) to simulate a
 * power cut: from a chosen write on, nothing more reaches the storage.
 *
 * - Cut before the first write: the PIN is not compared at all, a correct
 *   and a wrong PIN get the same answer and the PIN is not verified.
 * - Cut after the first write: the attempt stays counted, also for the
 *   correct PIN; no attempt can be made without being counted.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/softsim/list.h>

int __real_ss_fs_write_file_record(const struct ss_list *path, size_t record_no, const uint8_t *data, size_t len);

/* writes still possible before the power cut, -1 for no cut */
static int writes_left = -1;

int __wrap_ss_fs_write_file_record(const struct ss_list *path, size_t record_no, const uint8_t *data, size_t len)
{
	if (writes_left == 0)
		return -1;
	if (writes_left > 0)
		writes_left--;
	return __real_ss_fs_write_file_record(path, record_no, data, len);
}

extern uint32_t ss_log_mask;
static struct ss_context *ctx;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[64], resp[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len = ss_application_apdu_transact(ctx, resp, sizeof(resp), cmd, &len);
	uint16_t sw;

	assert(resp_len >= 2);
	sw = (resp[resp_len - 2] << 8) | resp[resp_len - 1];
	printf("%s: %04x\n", name, sw);
	return sw;
}

#define VERIFY_ADM_OK "0020000a0831323334ffffffff"
#define VERIFY_ADM_BAD "0020000a0831323335ffffffff"
#define QUERY_ADM "0020000a"

/* ADM is verified if the PIN file (ADM only) can be read */
static bool adm_verified(void)
{
	send("SELECT MF", "00a40004023f00");
	send("SELECT A003", "00a4000402a003");
	return send("READ RECORD (ADM only)", "00b2010400") == 0x9000;
}

int main(void)
{
	uint16_t sw_ok, sw_bad;

	setvbuf(stdout, NULL, _IONBF, 0);
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	assert(send("remaining tries", QUERY_ADM) == 0x63c3);

	printf("== power cut before the first write\n");
	writes_left = 0;
	sw_ok = send("VERIFY correct ADM", VERIFY_ADM_OK);
	sw_bad = send("VERIFY wrong ADM", VERIFY_ADM_BAD);
	writes_left = -1;
	assert(sw_ok == sw_bad && sw_ok != 0x9000);
	assert(!adm_verified());
	assert(send("remaining tries", QUERY_ADM) == 0x63c3);

	printf("== power cut after the first write\n");
	writes_left = 1;
	assert(send("VERIFY wrong ADM", VERIFY_ADM_BAD) == 0x63c2);
	writes_left = 1;
	send("VERIFY correct ADM", VERIFY_ADM_OK);
	writes_left = -1;
	/* both attempts stay counted */
	assert(send("remaining tries", QUERY_ADM) == 0x63c1);

	printf("== no power cut\n");
	assert(send("VERIFY correct ADM", VERIFY_ADM_OK) == 0x9000);
	assert(send("remaining tries", QUERY_ADM) == 0x63c3);
	assert(adm_verified());

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
