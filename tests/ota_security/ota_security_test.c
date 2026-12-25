/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Security checks of OTA command packets (ETSI TS 102 225, TS 102 226) for
 * the TAR b00011 of the profile, with packets built here: AES-CBC ciphering
 * with KIc, AES-CMAC checksum with KID, counter, sent as SMS-PP DOWNLOAD.
 *
 * - The minimum security level (TS 102 226 8.2.1.3.2.4.2) is checked field
 *   by field: with the MSL '16' of the profile, a message without counter
 *   check ('06', '0E') is refused, '16' and '1E' are accepted.
 * - Counter "higher" ('16'): a replayed message is refused; "one higher"
 *   ('1E'): a gap is refused.
 * - Counter "available, not checked" ('0E', with a relaxed MSL) leaves the
 *   counter of the card as it is: it cannot move it back to make an old
 *   message acceptable again.
 * - A wrong checksum is refused.
 * - Refusals of an authenticated sender come with a response packet (TS
 *   102 225 4.1, 5.2): '0A' insufficient security level, '02' counter low,
 *   '03' counter high, '04' counter blocked; secured like the command and
 *   checked here. Unauthenticated packets get none.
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
#include "tests/secret_lock.h"

extern uint32_t ss_log_mask;
static struct ss_context *ctx;

static const uint8_t kic[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
				 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
static const uint8_t kid[16] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
				 0x01, 0x23, 0x45, 0x67, 0x01, 0x23, 0x45, 0x67 };

static uint16_t transact(const uint8_t *cmd, size_t len, uint8_t *resp, size_t *resp_len)
{
	uint8_t buf[300];

	memcpy(buf, cmd, len);
	*resp_len = ss_application_apdu_transact(ctx, resp, 300, buf, &len);
	assert(*resp_len >= 2);
	*resp_len -= 2;
	return (resp[*resp_len] << 8) | resp[*resp_len + 1];
}

static uint16_t transact_hex(const char *hex)
{
	uint8_t cmd[300], resp[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex), resp_len;

	return transact(cmd, len, resp, &resp_len);
}

/* Send a command packet with the given SPI1 and counter; returns the status
 * word of the ENVELOPE. An accepted packet answers with a proactive SEND
 * SHORT MESSAGE (the PoR), which is fetched and acknowledged. */
static uint8_t por_resp[300];
static size_t por_resp_len;

static uint16_t send_packet_spi2(const char *name, uint8_t spi1, uint8_t spi2, uint64_t cntr, bool bad_cc)
{
	static const uint8_t data[] = { 0x00, 0xa4, 0x00, 0x04, 0x02, 0x3f, 0x00 }; /* SELECT MF */
	static const uint8_t zero_iv[16];
	uint8_t hdr[16], sec[64], cc[16], ud[128], tpdu[160], env[200], resp[300];
	size_t sec_len, pad, ud_len = 0, tpdu_len = 0, env_len = 0, resp_len;
	struct ss_aes_ctx aes;
	unsigned int i;
	uint16_t sw;

	pad = (16 - (14 + sizeof(data)) % 16) % 16;
	sec_len = 14 + sizeof(data) + pad;

	/* CPL, CHL, SPI, KIc, KID, TAR, CNTR, PCNTR */
	hdr[0] = 0x00;
	hdr[1] = 1 + 0x15 + sizeof(data) + pad;
	hdr[2] = 0x15;
	hdr[3] = spi1;
	hdr[4] = spi2;
	hdr[5] = 0x32; /* KIc: key 3, AES */
	hdr[6] = 0x32; /* KID: key 3, AES CMAC */
	hdr[7] = 0xb0;
	hdr[8] = 0x00;
	hdr[9] = 0x11;
	for (i = 0; i < 5; i++)
		hdr[10 + i] = (uint8_t)(cntr >> (8 * (4 - i)));
	hdr[15] = pad;

	/* CC over the header from CPL to PCNTR, the data and the padding */
	memset(sec, 0, sizeof(sec));
	memcpy(sec + 14, data, sizeof(data));
	ss_aes_cmac(cc, kid, 16, hdr, 16, sec + 14, sizeof(data) + pad);
	if (bad_cc)
		cc[0] ^= 0x01;

	/* ciphered: CNTR, PCNTR, CC, data, padding */
	memcpy(sec, hdr + 10, 6);
	memcpy(sec + 6, cc, 8);
	ss_aes_setkey(&aes, kic, 16);
	ss_aes_cbc_encrypt(&aes, zero_iv, sec, sec_len);
	ss_aes_clear(&aes);

	/* user data: header '02 70 00', then the command packet */
	ud[ud_len++] = 0x02;
	ud[ud_len++] = 0x70;
	ud[ud_len++] = 0x00;
	memcpy(ud + ud_len, hdr, 10);
	ud_len += 10;
	memcpy(ud + ud_len, sec, sec_len);
	ud_len += sec_len;

	/* SMS-DELIVER with a user data header, PID '7F', DCS 'F6' */
	tpdu_len = ss_binary_from_hexstr(tpdu, sizeof(tpdu), "60039121437ff662408011934280");
	tpdu[tpdu_len++] = ud_len;
	memcpy(tpdu + tpdu_len, ud, ud_len);
	tpdu_len += ud_len;

	/* ENVELOPE (SMS-PP DOWNLOAD) */
	env_len = ss_binary_from_hexstr(env, sizeof(env), "80c2000000d10082028381860510426587f9");
	env[env_len++] = 0x8b;
	env[env_len++] = tpdu_len;
	memcpy(env + env_len, tpdu, tpdu_len);
	env_len += tpdu_len;
	env[6] = env_len - 7;
	env[4] = env_len - 5;

	sw = transact(env, env_len, resp, &resp_len);
	memcpy(por_resp, resp, resp_len);
	por_resp_len = resp_len;
	printf("%s (SPI1 %02x, CNTR %llu): %04x %s\n", name, spi1, (unsigned long long)cntr, sw,
	       getenv("OTA_DEBUG") ? ss_hexdump(resp, resp_len) : "");
	if ((sw >> 8) == 0x91) {
		char fetch[16];

		snprintf(fetch, sizeof(fetch), "80120000%02x", sw & 0xff);
		assert(transact_hex(fetch) == 0x9000);
		assert(transact_hex("801400000c810301130082028281830100") == 0x9000);
	}
	return sw;
}

static uint16_t send_packet(const char *name, uint8_t spi1, uint64_t cntr, bool bad_cc)
{
	return send_packet_spi2(name, spi1, 0x19, cntr, bad_cc);
}

/* Decode the response packet of the last ENVELOPE (TS 102 225 5.2): check
 * its checksum and the copy of the CNTR, return the response status code,
 * -1 without a response packet. */
static int por_status(uint64_t cntr)
{
	static const uint8_t zero_iv[16];
	uint8_t pkt[300], cc[16];
	struct ss_aes_ctx aes;
	size_t o, len, rpl;
	unsigned int i;

	for (o = 0; o + 3 <= por_resp_len; o++) {
		if (por_resp[o] == 0x02 && por_resp[o + 1] == 0x71 && por_resp[o + 2] == 0x00)
			break;
	}
	if (o + 3 > por_resp_len)
		return -1;
	rpl = (por_resp[o + 3] << 8) | por_resp[o + 4];
	len = 5 + rpl;
	assert(o + len <= por_resp_len && len >= 9 + 16 && (len - 9) % 16 == 0);
	memcpy(pkt, por_resp + o, len);

	ss_aes_setkey(&aes, kic, 16);
	ss_aes_cbc_decrypt(&aes, zero_iv, pkt + 9, len - 9);
	ss_aes_clear(&aes);

	/* CNTR is a copy of the command's */
	for (i = 0; i < 5; i++)
		assert(pkt[9 + i] == (uint8_t)(cntr >> (8 * (4 - i))));
	/* CC over UDH to RSC, then the data and the padding */
	ss_aes_cmac(cc, kid, 16, pkt, 16, pkt + 24, len - 24);
	assert(memcmp(cc, pkt + 16, 8) == 0);
	return pkt[15];
}

/* a refused packet is discarded: no further action (TS 102 225 4.1) */
#define REFUSED 0x9000
#define ACCEPTED(sw) (((sw) >> 8) == 0x91)

static void expect_por(const char *name, uint8_t spi1, uint64_t cntr, int rsc)
{
	uint16_t sw = send_packet(name, spi1, cntr, false);
	int got = por_status(cntr);

	printf("  response status %02x\n", got);
	/* a response packet with an error goes with '6200' (RP-ERROR) */
	assert(sw == (rsc ? 0x6200 : 0x9000) && got == rsc);
}

/* Set the MSL of the TAR record (ASCII hex file, byte 3) */
static void set_msl(const char *msl)
{
	FILE *f = fopen("files/3f00/a004", "r+");
	size_t written;
	int rc;

	assert(f);
	rc = fseek(f, 6, SEEK_SET);
	assert(rc == 0);
	written = fwrite(msl, 1, 2, f);
	assert(written == 2);
	fclose(f);
}

/* Set the counter of the TAR (ASCII hex file a005: TAR, TAR mask, CNTR) */
static void set_cntr(const char *cntr)
{
	FILE *f = fopen("files/3f00/a005", "r+");
	size_t written;
	int rc;

	assert(f);
	rc = fseek(f, 12, SEEK_SET);
	assert(rc == 0);
	written = fwrite(cntr, 1, 10, f);
	assert(written == 10);
	fclose(f);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	secret_lock();
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
	if (getenv("OTA_DEBUG"))
		ss_log_mask = 0xffffffff;
	assert(transact_hex("8010000014ffffffffffffffffffffffffffffffffffffffff") == 0x9000);

	printf("== MSL 16\n");
	/* below the MSL, but authenticated by the checksum: '0A' */
	expect_por("no counter", 0x06, 1, 0x0a);
	expect_por("counter not checked", 0x0e, 1, 0x0a);
	/* below the MSL and without checksum: no response packet */
	assert(send_packet("no security", 0x00, 1, false) == REFUSED);
	expect_por("counter higher", 0x16, 5, 0x00);
	expect_por("replay", 0x16, 5, 0x02);
	expect_por("lower counter", 0x16, 4, 0x02);
	expect_por("counter one higher", 0x1e, 6, 0x00);
	expect_por("counter not one higher", 0x1e, 8, 0x03);
	expect_por("counter one higher, too low", 0x1e, 6, 0x02);
	/* a wrong checksum does not authenticate: no response packet */
	assert(send_packet("wrong checksum", 0x16, 9, true) == REFUSED);
	assert(por_status(9) == -1);
	/* the response packet of an error can also go by SMS-SUBMIT */
	assert(ACCEPTED(send_packet_spi2("replay, PoR by SMS-SUBMIT", 0x16, 0x39, 6, false)));

	printf("== MSL 06: counter not required\n");
	set_msl("06");
	expect_por("counter not checked", 0x0e, 1, 0x00);
	/* the counter of the card is still 6 */
	expect_por("replay of an older message", 0x16, 6, 0x02);
	expect_por("counter higher", 0x16, 7, 0x00);

	printf("== MSL with reserved bits\n");
	set_msl("36");
	expect_por("counter one higher", 0x1e, 8, 0x0a);

	printf("== counter at its maximum\n");
	set_msl("16");
	set_cntr("ffffffffff");
	expect_por("counter higher", 0x16, 0xffffffffffULL, 0x04);

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
