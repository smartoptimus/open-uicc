/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Security parameter combinations of ETSI TS 102 225 5.1.1 beyond AES
 * ciphering with checksum, for the TAR b00011 of the profile:
 * - SPI1 with a checksum but no ciphering ('12'), and ciphering without
 *   checksum, which an MSL asking for a checksum refuses;
 * - SPI2 PoR modes: required ('01'), not required ('00'), on error only
 *   ('10'), also when a remote command fails;
 * - a redundancy check with an AES KID and a reserved PoR coding are
 *   refused (redundancy checks with CRC: tests/ota_des).
 * The response packets here are not ciphered, so their status is read
 * directly after the checksum has been checked.
 */

#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"

extern uint32_t ss_log_mask;
static struct ss_context *ctx;

static const uint8_t kic[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
				 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
static const uint8_t kid[16] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
				 0x01, 0x23, 0x45, 0x67, 0x01, 0x23, 0x45, 0x67 };

static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t transact(const uint8_t *cmd, size_t len)
{
	uint8_t buf[300];

	memcpy(buf, cmd, len);
	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), buf, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	return (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
}

static uint16_t transact_hex(const char *hex)
{
	uint8_t cmd[300];

	return transact(cmd, ss_binary_from_hexstr(cmd, sizeof(cmd), hex));
}

/* Send a command packet with remote APDU cmd; prints and returns the SW */
static uint16_t send(const char *name, uint8_t spi1, uint8_t spi2, uint64_t cntr, const char *cmd, bool bad_cc)
{
	static const uint8_t zero_iv[16];
	bool cipher = spi1 & 0x04, cc_on = (spi1 & 0x03) == 0x02;
	uint8_t data[64], hdr[16], sec[96], cc[16], ud[140], env[220];
	size_t data_len = ss_binary_from_hexstr(data, sizeof(data), cmd);
	size_t cc_len = cc_on ? 8 : 0, pad, sec_len, ud_len = 0, env_len;
	struct ss_aes_ctx aes;
	unsigned int i;
	uint16_t sw;

	pad = cipher ? (16 - (6 + cc_len + data_len) % 16) % 16 : 0;
	sec_len = 6 + cc_len + data_len + pad;
	hdr[0] = 0x00;
	hdr[2] = (uint8_t)(13 + cc_len);
	hdr[3] = spi1;
	hdr[4] = spi2;
	hdr[5] = 0x32;
	hdr[6] = 0x32;
	hdr[7] = 0xb0;
	hdr[8] = 0x00;
	hdr[9] = 0x11;
	for (i = 0; i < 5; i++)
		hdr[10 + i] = (uint8_t)(cntr >> (8 * (4 - i)));
	hdr[15] = (uint8_t)pad;
	hdr[1] = (uint8_t)(10 - 2 + sec_len);

	memset(sec, 0, sizeof(sec));
	memcpy(sec, hdr + 10, 6);
	memcpy(sec + 6 + cc_len, data, data_len);
	if (cc_on) {
		ss_aes_cmac(cc, kid, 16, hdr, 16, sec + 6 + cc_len, data_len + pad);
		if (bad_cc)
			cc[0] ^= 1;
		memcpy(sec + 6, cc, 8);
	}
	if (cipher) {
		ss_aes_setkey(&aes, kic, 16);
		ss_aes_cbc_encrypt(&aes, zero_iv, sec, sec_len);
		ss_aes_clear(&aes);
	}

	ud[ud_len++] = 0x02;
	ud[ud_len++] = 0x70;
	ud[ud_len++] = 0x00;
	memcpy(ud + ud_len, hdr, 10);
	ud_len += 10;
	memcpy(ud + ud_len, sec, sec_len);
	ud_len += sec_len;

	/* ENVELOPE (SMS-PP DOWNLOAD): device identities, address, then the
	 * SMS-DELIVER with UDHI, PID '7F', DCS 'F6' */
	env_len = ss_binary_from_hexstr(env, sizeof(env), "80c2000000d10082028381860510426587f98b00");
	env_len += ss_binary_from_hexstr(env + env_len, sizeof(env) - env_len, "60039121437ff662408011934280");
	env[env_len++] = (uint8_t)ud_len;
	memcpy(env + env_len, ud, ud_len);
	env_len += ud_len;
	/* SMS TPDU length, BER-TLV length, Lc */
	env[19] = (uint8_t)(env_len - 20);
	env[6] = (uint8_t)(env_len - 7);
	env[4] = (uint8_t)(env_len - 5);

	sw = transact(env, env_len);
	printf("%s (SPI %02x%02x, CNTR %u): %04x", name, spi1, spi2, (unsigned int)cntr, sw);
	if (rsp_len >= 16 && rsp[0] == 0x02 && rsp[1] == 0x71) {
		/* plain response packet: RSC, checksum, data */
		size_t len = 5u + (size_t)(rsp[3] << 8 | rsp[4]);

		assert(len == rsp_len);
		if (spi2 & 0x08) {
			ss_aes_cmac(cc, kid, 16, rsp, 16, rsp + 24, len - 24);
			assert(memcmp(cc, rsp + 16, 8) == 0);
		}
		printf(", PoR status %02x data %s", rsp[15],
		       ss_hexdump(rsp + 16 + ((spi2 & 0x08) ? 8 : 0), len - 16 - ((spi2 & 0x08) ? 8 : 0)));
	} else if (rsp_len) {
		printf(", response %s", ss_hexdump(rsp, rsp_len));
	}
	printf("\n");
	if ((sw >> 8) == 0x91) {
		char fetch[16];

		snprintf(fetch, sizeof(fetch), "80120000%02x", sw & 0xff);
		assert(transact_hex(fetch) == 0x9000);
		assert(transact_hex("801400000c810301130082028281830100") == 0x9000);
	}
	return sw;
}

/* Set the MSL of the TAR record (ASCII hex file, byte 3) */
static void set_msl(const char *msl)
{
	FILE *f = fopen("files/3f00/a004", "r+");

	assert(f);
	assert(fseek(f, 6, SEEK_SET) == 0);
	assert(fwrite(msl, 1, 2, f) == 2);
	fclose(f);
}

#define SELECT_MF "00a40004023f00"
/* READ BINARY on the MF: fails */
#define READ_MF "00b0000001"

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
	if (getenv("OTA_DEBUG"))
		ss_log_mask = 0xffffffff;
	assert(transact_hex("8010000014ffffffffffffffffffffffffffffffffffffffff") == 0x9000);

	printf("== MSL 12: checksum and counter, no ciphering\n");
	set_msl("12");
	assert(send("checksum, PoR required", 0x12, 0x09, 1, SELECT_MF, false) == 0x9000);
	assert(rsp[15] == 0x00);
	assert(send("checksum, no PoR", 0x12, 0x08, 2, SELECT_MF, false) == 0x9000 && rsp_len == 0);
	assert(send("PoR on error, no error", 0x12, 0x0a, 3, SELECT_MF, false) == 0x9000 && rsp_len == 0);
	/* an error in the response packet: the warning with it (RP-ERROR) */
	assert(send("PoR on error, replay", 0x12, 0x0a, 3, SELECT_MF, false) == 0x6200 && rsp[15] == 0x02);
	assert(send("PoR on error, command fails", 0x12, 0x0a, 4, READ_MF, false) == 0x9000);
	assert(rsp[15] == 0x00 && rsp[24] == 0x01 && rsp[25] != 0x90);
	/* discarded, no further action (TS 102 225 4.1) */
	assert(send("wrong checksum", 0x12, 0x09, 5, SELECT_MF, true) == 0x9000 && rsp_len == 0);
	assert(send("ciphering without checksum", 0x14, 0x09, 5, SELECT_MF, false) == 0x9000 && rsp_len == 0);
	assert(send("ciphering and checksum", 0x16, 0x09, 5, SELECT_MF, false) == 0x9000);

	printf("== refused codings\n");
	assert(send("redundancy check", 0x11, 0x09, 6, SELECT_MF, false) == 0x9000 && rsp_len == 0);
	assert(send("reserved PoR coding", 0x12, 0x0b, 6, SELECT_MF, false) == 0x9000 && rsp_len == 0);

	printf("== MSL 04: ciphering only\n");
	set_msl("04");
	assert(send("ciphering without checksum", 0x04, 0x01, 0, SELECT_MF, false) == 0x9000);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
