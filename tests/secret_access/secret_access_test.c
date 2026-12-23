/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Access to the secret files a001 (K, OPc), a003 (PIN, PUK, ADM values),
 * a004 (OTA keys), a008 (SCP03 keys) and a00b (Tuak keys). Their FCPs reference EF.ARR (MF)
 * record 7, so their access rule changes without touching other files:
 *
 * - test profile: READ and UPDATE with ADM;
 * - record 7 changed on the card to READ:NEVER: no read, also not with ADM,
 *   UPDATE with ADM still works; the files on record 6 do not change;
 * - EF.ARR can be updated with ADM, so an ADM holder can restore reading.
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

#define SW_OK 0x9000
#define SW_SECURITY 0x6982

#define VERIFY_ADM "0020000a0831323334ffffffff"
#define RULE_READ_NEVER "8001019700800102a40683010a950108800100a40683010a950108"
#define RULE_READ_ADM "800101a40683010a950108800102a40683010a950108800100a40683010a950108"

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300], resp[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len = ss_application_apdu_transact(ctx, resp, sizeof(resp), cmd, &len);
	uint16_t sw;

	assert(resp_len >= 2);
	sw = (resp[resp_len - 2] << 8) | resp[resp_len - 1];
	if (name)
		printf("%s: %04x\n", name, sw);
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

static void select_fid(const char *fid)
{
	char hex[32];

	snprintf(hex, sizeof(hex), "00a4000402%s", fid);
	assert(send(NULL, hex) == SW_OK);
}

/* Read the first bytes of a file (transparent) or its first record */
static uint16_t read_file(const char *fid, int record)
{
	char name[64];

	select_fid(fid);
	snprintf(name, sizeof(name), "  read %s", fid);
	return send(name, record ? "00b2010400" : "00b0000000");
}

static void read_all(uint16_t exp_secret)
{
	assert(read_file("a001", 0) == exp_secret);
	assert(read_file("a003", 1) == exp_secret);
	assert(read_file("a004", 1) == exp_secret);
	assert(read_file("a008", 1) == exp_secret);
	assert(read_file("a00b", 0) == exp_secret);
	assert(read_file("a00f", 1) == exp_secret);
	/* record 6 of EF.ARR, not a secret file */
	assert(read_file("a005", 1) == SW_OK);
}

static void set_rule(const char *rule)
{
	char hex[128];
	size_t n;

	/* UPDATE RECORD 7, absolute mode, 40 bytes: the rule, padded with 'FF' */
	n = (size_t)snprintf(hex, sizeof(hex), "00dc070428%s", rule);
	while (n < 10 + 2 * 40)
		n += (size_t)snprintf(hex + n, sizeof(hex) - n, "ff");
	select_fid("2f06");
	assert(send("UPDATE RECORD EF.ARR 7", hex) == SW_OK);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;

	printf("== test profile, without ADM\n");
	new_ctx();
	assert(read_file("a001", 0) == SW_SECURITY);

	printf("== test profile, ADM verified\n");
	assert(send("VERIFY ADM", VERIFY_ADM) == SW_OK);
	read_all(SW_OK);

	printf("== EF.ARR record 7 changed on the card to READ:NEVER\n");
	set_rule(RULE_READ_NEVER);
	new_ctx();
	assert(send("VERIFY ADM", VERIFY_ADM) == SW_OK);
	read_all(SW_SECURITY);
	select_fid("a001");
	assert(send("UPDATE BINARY a001 (K) with ADM", "00d6000010000102030405060708090a0b0c0d0e0f") == SW_OK);
	select_fid("a004");
	assert(send("UPDATE RECORD a004 with ADM",
		    "00dc01044ab00011160303021000112233445566778899aabbccddeeffffffffffffff"
		    "ffffffffffffffffffff02100123456789abcdef0123456701234567ffffffffffffffffffffffffffffffff") ==
	       SW_OK);
	/* the PIN file is still used by the card */
	assert(send("VERIFY ADM wrong", "0020000a0839393939ffffffff") == 0x63c2);
	assert(send("VERIFY ADM", VERIFY_ADM) == SW_OK);

	printf("== an ADM holder can restore READ:ADM\n");
	set_rule(RULE_READ_ADM);
	new_ctx();
	assert(send("VERIFY ADM", VERIFY_ADM) == SW_OK);
	read_all(SW_OK);

	ss_free_ctx(ctx);
	return 0;
}
