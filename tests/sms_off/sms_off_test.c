/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * A card built with CONFIG_DISABLE_SMS: files, PINs and CAT work as before;
 * an SMS-PP DOWNLOAD gets '6F00', which the terminal reports to the network
 * as an error (TS 31.111 7.1.1.1), and the log says why. The CMake file
 * checks the log and that the OTA crypto is not linked.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>

static uint16_t send(struct ss_context *ctx, const char *what, const char *hex)
{
	uint8_t cmd[128], rsp[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	uint16_t sw;

	assert(n >= 2);
	sw = (uint16_t)(rsp[n - 2] << 8 | rsp[n - 1]);
	printf("%s: %04x\n", what, sw);
	return sw;
}

int main(void)
{
	struct ss_context *ctx = ss_new_ctx();

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_reset(ctx);
	assert(send(ctx, "SELECT MF", "00a40004023f0000") == 0x9000);
	assert(send(ctx, "VERIFY PIN1, tries left", "0020000100") == 0x63c3);
	assert(send(ctx, "TERMINAL PROFILE", "8010000014ffffffffffffffffffffffffffffffffffffffff") == 0x9000);
	/* SMS-PP DOWNLOAD with a command packet for TAR B00011 */
	assert(send(ctx, "SMS-PP DOWNLOAD",
		    "80c2000032d13082028381860510426587f98b234403912143"
		    "7ff66210213144550014027000000f0d00010000b0001100000000010000") == 0x6f00);
	/* still a card */
	assert(send(ctx, "STATUS", "80f2000000") == 0x9000);
	ss_free_ctx(ctx);
	return 0;
}
