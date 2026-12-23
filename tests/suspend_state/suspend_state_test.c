/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * State stored by SUSPEND UICC and restored by RESUME (ETSI TS 102 221
 * 11.1.22): logical channels with their current files, the PIN
 * verification status, the selected application.
 *
 * - The host keeps its RAM: SUSPEND, reset, RESUME.
 * - The host loses its RAM: SUSPEND, a new context, RESUME from EF A009.
 * - Without EF A009 the state lives in RAM only.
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
static uint8_t token[8];

static uint16_t send(const char *name, const char *hex, const char *exp_prefix)
{
	uint8_t cmd[64], resp[300], exp[64];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len = ss_application_apdu_transact(ctx, resp, sizeof(resp), cmd, &len);
	uint16_t sw;

	assert(resp_len >= 2);
	resp_len -= 2;
	sw = (resp[resp_len] << 8) | resp[resp_len + 1];
	if (name)
		printf("%s: %04x\n", name, sw);
	if (exp_prefix) {
		size_t exp_len = ss_binary_from_hexstr(exp, sizeof(exp), exp_prefix);
		assert(resp_len >= exp_len && memcmp(resp, exp, exp_len) == 0);
	}
	if (cmd[1] == 0x76 && cmd[2] == 0x00 && sw == 0x9000) {
		assert(resp_len == 10);
		memcpy(token, resp + 2, 8);
	}
	return sw;
}

static uint16_t resume(void)
{
	char hex[64];
	unsigned int i;

	strcpy(hex, "8076010008");
	for (i = 0; i < 8; i++)
		sprintf(hex + 10 + 2 * i, "%02x", token[i]);
	return send("RESUME", hex, NULL);
}

static void new_ctx(void)
{
	if (ctx)
		ss_free_ctx(ctx);
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
}

/* Set up state worth keeping: ADM verified, channel 1 in ADF.USIM on
 * EF.IMSI, channel 0 on EF.ICCID */
static void set_up(void)
{
	assert(send("VERIFY ADM", "0020000a0831323334ffffffff", NULL) == 0x9000);
	assert(send("MANAGE CHANNEL open", "0070000001", "01") == 0x9000);
	assert(send("SELECT ADF.USIM on channel 1", "01a4040c07a0000000871002", NULL) == 0x9000);
	assert(send("SELECT EF.IMSI on channel 1", "01a4000c026f07", NULL) == 0x9000);
	assert(send("SELECT EF.ICCID on channel 0", "00a4000c022fe2", NULL) == 0x9000);
}

/* The state of set_up() is there */
static void check_state(void)
{
	assert(send("READ BINARY EF.IMSI on channel 1", "01b0000009", "08") == 0x9000);
	assert(send("READ BINARY EF.ICCID on channel 0", "00b000000a", NULL) == 0x9000);
	/* ADM is verified: the PIN file can be read */
	assert(send("SELECT A003", "00a4000c02a003", NULL) == 0x9000);
	assert(send("READ RECORD (ADM only)", "00b2010400", NULL) == 0x9000);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;

	printf("== RAM kept\n");
	new_ctx();
	set_up();
	assert(send("SUSPEND", "8076000004000100ff", NULL) == 0x9000);
	ss_reset(ctx);
	assert(ss_is_suspended(ctx));
	/* before RESUME: the card was reset */
	assert(send("STATUS on channel 1 before RESUME", "81f2000000", NULL) == 0x6881);
	/* a new context finds the state in EF A009; a wrong token deletes it */
	new_ctx();
	assert(send("RESUME with a wrong token", "8076010008ffffffffffffffff", NULL) == 0x6982);
	assert(resume() == 0x6985);

	printf("== RAM lost, state in EF A009\n");
	new_ctx();
	set_up();
	assert(send("SUSPEND", "8076000004000100ff", NULL) == 0x9000);
	new_ctx();
	assert(ss_is_suspended(ctx) == 0);
	assert(resume() == 0x9000);
	check_state();
	assert(resume() == 0x6985);

	printf("== RAM kept, RESUME restores\n");
	new_ctx();
	set_up();
	assert(send("SUSPEND", "8076000004000100ff", NULL) == 0x9000);
	ss_reset(ctx);
	assert(resume() == 0x9000);
	check_state();

#ifndef CONFIG_DISABLE_GP
	/* selected application (no output: the same with CONFIG_DISABLE_GP) */
	new_ctx();
	assert(send(NULL, "00a4040c08a000000151000000", NULL) == 0x9000);
	assert(send(NULL, "8076000004000100ff", NULL) == 0x9000);
	ss_reset(ctx);
	{
		char hex[64];
		unsigned int i;

		strcpy(hex, "8076010008");
		for (i = 0; i < 8; i++)
			sprintf(hex + 10 + 2 * i, "%02x", token[i]);
		assert(send(NULL, hex, NULL) == 0x9000);
	}
	assert(send(NULL, "80ca006600", "663e") == 0x9000);
#endif

	printf("== suspended on channel 1\n");
	new_ctx();
	assert(send("MANAGE CHANNEL open", "0070000001", "01") == 0x9000);
	assert(send("SUSPEND on channel 1", "8176000004000100ff", NULL) == 0x6881);

	printf("== profile without EF A009: RAM only\n");
	remove("files/3f00/a009");
	remove("files/3f00/a009.def");
	new_ctx();
	set_up();
	assert(send("SUSPEND", "8076000004000100ff", NULL) == 0x9000);
	ss_reset(ctx);
	assert(resume() == 0x9000);
	check_state();
	assert(send("SUSPEND", "8076000004000100ff", NULL) == 0x9000);
	new_ctx();
	assert(resume() == 0x6985);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
