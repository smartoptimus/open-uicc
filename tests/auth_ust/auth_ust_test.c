/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE responses and service 27 ("GSM access") of EF.UST (3GPP TS
 * 31.102 7.1.2): with it, the GSM context works and the 3G context adds Kc;
 * without it, the GSM context is refused and the 3G context has no Kc.
 * Also synchronisation failure (AUTS) and a wrong MAC ('9862').
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "milenage/ss_milenage.h"

extern uint32_t ss_log_mask;
static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len;

/* the test profile: K, OPc */
static const uint8_t k[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
			       0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
static const uint8_t opc[16] = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
				 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
static const uint8_t rand_[16] = { 0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d,
				   0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35 };

#define AUTH_GSM           \
	"0088008011102355" \
	"3cbe9637a89d218ae64dae47bf35"

static uint16_t send_bin(const char *name, const uint8_t *cmd, size_t len)
{
	uint8_t c[300];
	uint16_t sw;

	memcpy(c, cmd, len);
	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), c, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x, %zu bytes%s%s\n", name, sw, rsp_len, rsp_len ? " tag " : "",
	       rsp_len ? ss_hexdump(rsp, 1) : "");
	return sw;
}

static uint16_t send(const char *name, const char *hex)
{
	uint8_t c[300];
	size_t len = ss_binary_from_hexstr(c, sizeof(c), hex);

	return send_bin(name, c, len);
}

/* AUTHENTICATE in the 3G context for SQN = SEQ || IND (5 bits) */
static uint16_t auth_3g(const char *name, uint64_t seq, uint8_t ind, bool bad_mac)
{
	uint8_t cmd[5 + 34] = { 0x00, 0x88, 0x00, 0x81, 34, 16 };
	uint8_t sqn[6], ak[6], mac[8], res[8], ck[16], ik[16];
	const uint8_t amf[2] = { 0x80, 0x00 };
	uint64_t v = seq << 5 | ind;
	size_t i;

	for (i = 0; i < 6; i++)
		sqn[i] = (uint8_t)(v >> (8 * (5 - i)));
	assert(ss_milenage_f1(opc, k, rand_, sqn, amf, mac, NULL) == 0);
	assert(ss_milenage_f2345(opc, k, rand_, res, ck, ik, ak, NULL) == 0);
	if (bad_mac)
		mac[0] ^= 1;
	memcpy(cmd + 6, rand_, 16);
	cmd[22] = 16;
	for (i = 0; i < 6; i++)
		cmd[23 + i] = sqn[i] ^ ak[i];
	memcpy(cmd + 29, amf, 2);
	memcpy(cmd + 31, mac, 8);
	return send_bin(name, cmd, sizeof(cmd));
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	assert(send("VERIFY ADM", "0020000a0831323334ffffffff") == 0x9000);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);

	printf("== service 27 available\n");
	assert(send("AUTHENTICATE GSM", AUTH_GSM) == 0x9000 && rsp_len == 1 + 4 + 1 + 8);
	assert(auth_3g("AUTHENTICATE 3G", 1, 0, false) == 0x9000 && rsp_len == 1 + 9 + 17 + 17 + 9);
	assert(rsp[0] == 0xdb);
	assert(auth_3g("AUTHENTICATE 3G, same SQN", 1, 0, false) == 0x9000 && rsp[0] == 0xdc && rsp_len == 16);
	assert(auth_3g("AUTHENTICATE 3G, wrong MAC", 2, 0, true) == 0x9862);

	printf("== service 27 not available\n");
	assert(send("SELECT EF.UST", "00a40004026f38") == 0x9000);
	assert(send("UPDATE BINARY byte 4 = 08", "00d600030108") == 0x9000);
	assert(send("AUTHENTICATE GSM", AUTH_GSM) == 0x9864);
	assert(auth_3g("AUTHENTICATE 3G", 2, 0, false) == 0x9000 && rsp_len == 1 + 9 + 17 + 17);

	ss_free_ctx(ctx);
	return 0;
}
