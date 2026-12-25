/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The dispatcher through ss_transact() (T=0 TPDUs, scripts):
 * - GET RESPONSE: all of the data, part of it with '61xx' for the rest
 *   (ISO/IEC 7816-4 5.3.4), '6Cxx' for too much, '6B00' for P1/P2, and the
 *   data lost when another channel is used first (TS 102 221 8.7);
 * - the length a command takes from a longer request (scripts of remote
 *   commands), and P3 beyond the request ('6700');
 * - a channel that is not open ('6881'), secure messaging ('6882'),
 *   unknown class ('6E00') and instruction ('6D00').
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>

extern uint32_t ss_log_mask;
static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len, used;

/* Send a TPDU; prints the SW, data length and the bytes taken */
static uint16_t tpdu(const char *name, const char *hex)
{
	uint8_t cmd[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	uint16_t sw;

	used = len;
	rsp_len = ss_transact(ctx, rsp, sizeof(rsp), cmd, &used);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x, %zu bytes of data, %zu of %zu bytes taken\n", name, sw, rsp_len, used, len);
	return sw;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	printf("== GET RESPONSE\n");
	assert(tpdu("SELECT MF", "00a40004023f00") == 0x612b);
	assert(tpdu("GET RESPONSE 10", "00c0000010") == 0x611b && rsp_len == 0x10);
	assert(rsp[0] == 0x62);
	assert(tpdu("GET RESPONSE 20 (too much)", "00c0000020") == 0x6c1b);
	assert(tpdu("GET RESPONSE 1b", "00c000001b") == 0x9000 && rsp_len == 0x1b);
	assert(tpdu("GET RESPONSE again (nothing left)", "00c0000010") == 0x6f00);
	assert(tpdu("SELECT MF", "00a40004023f00") == 0x612b);
	assert(tpdu("GET RESPONSE P1 01", "00c0010010") == 0x6b00);
	assert(tpdu("SELECT MF", "00a40004023f00") == 0x612b);
	/* P3 '00' is 256 bytes on T=0 (ISO/IEC 7816-3 10.3.2): '6CXX' with the
	 * length there is */
	assert(tpdu("GET RESPONSE 00 (256 bytes)", "00c0000000") == 0x6c2b);
	assert(tpdu("GET RESPONSE 2b", "00c000002b") == 0x9000 && rsp_len == 0x2b);

	printf("== response lost on another channel\n");
	assert(tpdu("MANAGE CHANNEL open", "0070000001") == 0x9000 && rsp[0] == 0x01);
	assert(tpdu("SELECT MF", "00a40004023f00") == 0x612b);
	assert(tpdu("STATUS on channel 1", "01f2000000") == 0x9000);
	assert(tpdu("GET RESPONSE on channel 0", "00c000002b") == 0x6f00);
	assert(tpdu("MANAGE CHANNEL close 1", "0070800100") == 0x9000);
	assert(tpdu("STATUS on channel 1 (closed)", "01f2000000") == 0x6881);

	printf("== lengths\n");
	/* two commands in one request, as in a script of remote commands */
	assert(tpdu("SELECT MF, then STATUS", "00a40004023f0000f2000000") == 0x612b && used == 7);
	assert(tpdu("READ BINARY (case 2) before more", "00b0000001"
							"00a4000c023f00") == 0x6986 ||
	       used == 5);
	assert(tpdu("SELECT with P3 beyond the request", "00a4000c043f00") == 0x6700);
	assert(tpdu("short TPDU", "00a400") == 0x6700);

	printf("== classes\n");
	assert(tpdu("secure messaging", "0ca40004023f00") == 0x6882);
	assert(tpdu("unknown class", "b0a40004023f00") == 0x6e00);
	assert(tpdu("unknown instruction", "0050000000") == 0x6d00);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
