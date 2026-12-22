/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * TERMINAL CAPABILITY (ETSI TS 102 221 11.1.19): the MF announces it, the
 * card takes the template 'A9' with power supply, extended logical
 * channels, additional interfaces and eUICC objects, ignores unknown ones,
 * refuses malformed data, and forgets everything at reset.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/context.h"

extern uint32_t ss_log_mask;
static struct ss_context *ctx;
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
	printf("%s: %04x\n", name, sw);
	return sw;
}

static void show(void)
{
	const struct ss_term_cap *c = &ctx->term_cap;

	printf("  power %u: class %02x %u mA %u.%u MHz; extended channels %u; interfaces %02x; eUICC %u %02x\n",
	       c->power_supply_present, c->used_voltage_class, c->max_power, c->used_frequency / 10,
	       c->used_frequency % 10, c->extended_lchan, c->additional_interfaces, c->euicc_present, c->euicc_caps);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	assert(send("SELECT MF", "00a40004023f00") == 0x9000);
	printf("  supported system commands: %s\n", strstr(ss_hexdump(rsp, rsp_len), "870101") ? "87 01 01" : "?");
	assert(strstr(ss_hexdump(rsp, rsp_len), "870101"));

	assert(send("all objects", "80aa000010a90e8003023c40810082010183020200") == 0x9000);
	show();
	assert(ctx->term_cap.max_power == 0x3c && ctx->term_cap.extended_lchan && ctx->term_cap.euicc_caps == 0x02);
	assert(send("power only, private object 'C0' ignored", "80aa00000ca90a800301103cc003010203") == 0x9000);
	show();
	assert(!ctx->term_cap.extended_lchan && ctx->term_cap.max_power == 0x10);
	assert(send("extended channels with data (read as empty)", "80aa000005a903810101") == 0x9000);
	show();

	assert(send("no template", "80aa000003800101") == 0x6a80);
	assert(send("power supply too short", "80aa000006a904800201ff") == 0x6a80);
	assert(send("object past the template", "80aa000004a90281ff") == 0x6a80);
	assert(send("P1 01", "80aa010005a903810100") == 0x6b00);

	ss_reset(ctx);
	printf("after reset:\n");
	show();
	assert(!ctx->term_cap.extended_lchan);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
