/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The OTA helpers of the card (ETSI TS 102 225 5.1):
 *
 * - padding counter: data plus padding is a multiple of the AES block for
 *   ciphering, no padding without it;
 * - cryptographic checksum ss_utils_ota_calc_cc(): AES CMAC (NIST SP
 *   800-38B) over a header of whole blocks and the rest, against RFC 4493 4
 *   and against ss_aes_cmac() over the joined data; a header that is not
 *   whole blocks is refused;
 * - the incremental CMAC of utils_aes.c, fed in whole blocks and the rest,
 *   and with "inert" padding (zeros, finished like a complete block);
 * - DES: padding to 8, the CBC MAC of TS 102 225 5.1.3.1 (last block filled
 *   with '00') with three keys and with one, against values from another
 *   implementation; CRC 16 and CRC 32 against the examples of TS 102 225
 *   annex B, also split over two buffers;
 * - COMPREHENSION-TLV (TS 101 220 7.1.1): a proactive command decoded and
 *   encoded again, with short and '81' lengths.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/crypto/ss_aes.h"
#include "src/softsim/uicc/ctlv.h"
#include "src/softsim/uicc/utils_aes.h"
#include "src/softsim/uicc/utils_ota.h"

extern uint32_t ss_log_mask;

/* RFC 4493: key and the 64 byte message */
static const uint8_t rfc_key[16] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
				     0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
static uint8_t rfc_msg[64];

static void pcnt(void)
{
	static const size_t lens[] = { 0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 255 };
	size_t i;

	printf("== padding counter\n");
	for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
		uint8_t p = ss_utils_ota_calc_pcnt(AES_CBC, lens[i]);

		printf("%3zu bytes: AES %2u, none %u\n", lens[i], p, ss_utils_ota_calc_pcnt(NONE, lens[i]));
		assert((lens[i] + p) % 16 == 0 && p < 16);
		assert(ss_utils_ota_calc_pcnt(NONE, lens[i]) == 0);
	}
}

static void checksum(void)
{
	/* RFC 4493 4: MACs for 0, 16, 40 and 64 bytes */
	static const struct {
		size_t len;
		const char *mac;
	} rfc[] = {
		{ 0, "bb1d6929e9593728" },
		{ 16, "070a16b46b4d4144" },
		{ 40, "dfa66747de9ae630" },
		{ 64, "51f0bebf7e3b9d92" },
	};
	uint8_t key[16], cc[8], full[16], data[80];
	size_t i, n, split;

	printf("== checksum\n");
	memcpy(key, rfc_key, 16);
	for (i = 0; i < sizeof(rfc) / sizeof(rfc[0]); i++) {
		/* the first piece (the header of a packet) is whole blocks */
		for (split = 0; split <= rfc[i].len; split += 16) {
			memcpy(data, rfc_msg, rfc[i].len);
			assert(ss_utils_ota_calc_cc(cc, sizeof(cc), key, 16, AES_CMAC, data, split, data + split,
						    rfc[i].len - split) == 0);
			assert(!strcmp(ss_hexdump(cc, 8), rfc[i].mac));
		}
		printf("RFC 4493, %2zu bytes, split at every block: %s\n", rfc[i].len, rfc[i].mac);
	}
	/* other lengths: as ss_aes_cmac() over the whole */
	for (n = 0; n <= 70; n++) {
		for (i = 0; i < n; i++)
			data[i] = (uint8_t)(i * 7 + 1);
		ss_aes_cmac(full, key, 16, data, n, NULL, 0);
		split = n / 32 * 16;
		assert(ss_utils_ota_calc_cc(cc, 8, key, 16, AES_CMAC, data, split, data + split, n - split) == 0);
		assert(!memcmp(cc, full, 8));
	}
	printf("0..70 bytes: as one CMAC\n");
	assert(ss_utils_ota_calc_cc(cc, 8, key, 16, AES_CMAC, data, 15, data + 15, 10) < 0);
	assert(ss_utils_ota_calc_cc(cc, 8, key, 16, AES_CBC, data, 16, data + 16, 10) < 0);
	printf("header of 15 bytes, or not CMAC: refused\n");
}

static void incremental(void)
{
	struct utils_aes_cc_ctx cc;
	uint8_t want[16], padded[80];
	size_t n, step, done;

	printf("== incremental CMAC\n");
	for (n = 0; n <= 64; n++) {
		ss_aes_cmac(want, rfc_key, 16, rfc_msg, n, NULL, 0);
		for (step = 16; step <= 64; step += 16) {
			ss_utils_aes_cc_setup(&cc, rfc_key, 16, false);
			for (done = 0; done + step < n; done += step)
				ss_utils_aes_cc_feed(&cc, rfc_msg + done, step, false);
			ss_utils_aes_cc_feed(&cc, rfc_msg + done, n - done, true);
			assert(!memcmp(cc.cbc, want, 16));
			ss_utils_aes_cc_cleanup(&cc);
		}
	}
	printf("0..64 bytes in pieces of 16, 32, 48, 64 and the rest: as one CMAC\n");

	/* inert padding: the data with zeros up to the block, as complete
	 * blocks */
	for (n = 1; n <= 64; n++) {
		size_t padded_len = (n + 15) / 16 * 16;

		memset(padded, 0, sizeof(padded));
		memcpy(padded, rfc_msg, n);
		ss_aes_cmac(want, rfc_key, 16, padded, padded_len, NULL, 0);
		ss_utils_aes_cc_setup(&cc, rfc_key, 16, true);
		ss_utils_aes_cc_feed(&cc, rfc_msg, n, true);
		assert(!memcmp(cc.cbc, want, 16));
		ss_utils_aes_cc_cleanup(&cc);
	}
	printf("inert padding, 1..64 bytes: as the zero padded blocks\n");
}

static void ctlv(void)
{
	/* DISPLAY TEXT (TS 102 223 6.6.1): command details, device
	 * identities, text string; then the same with 130 bytes of text */
	uint8_t enc[300], out[300];
	struct ss_list *list;
	size_t len, n;

	printf("== COMPREHENSION-TLV\n");
	len = ss_binary_from_hexstr(enc, sizeof(enc), "8103012180820281028d0b0448656c6c6f2c20554943");
	list = ss_ctlv_decode(enc, len);
	assert(list);
	assert(ss_ctlv_get_ie(list, 0x01) && ss_ctlv_get_ie(list, 0x0d)->value->len == 11);
	n = ss_ctlv_encode(out, sizeof(out), list);
	printf("short lengths: %zu bytes, %s\n", n, n == len && !memcmp(out, enc, len) ? "same" : "differ");
	assert(n == len && !memcmp(out, enc, len));
	ss_ctlv_free(list);

	n = ss_binary_from_hexstr(enc, sizeof(enc), "8103012180820281028d818204");
	memset(enc + n, 'x', 129);
	len = n + 129;
	list = ss_ctlv_decode(enc, len);
	assert(list && ss_ctlv_get_ie(list, 0x0d)->value->len == 130);
	n = ss_ctlv_encode(out, sizeof(out), list);
	printf("'81' length: %zu bytes, %s\n", n, n == len && !memcmp(out, enc, len) ? "same" : "differ");
	assert(n == len && !memcmp(out, enc, len));
	ss_ctlv_free(list);
}

static void des_and_crc(void)
{
	uint8_t key[24], data[21], mac[8], want[8], crc[4];

	printf("== DES and CRC\n");
	assert(ss_utils_ota_calc_pcnt(DES_CBC, 21) == 3 && ss_utils_ota_calc_pcnt(DES_ECB, 16) == 0);
	for (size_t i = 0; i < 16; i++)
		data[i] = (uint8_t)i;
	ss_binary_from_hexstr(data + 16, 5, "0102030405");
	ss_binary_from_hexstr(key, sizeof(key), "313233343536373841424344454647485152535455565758");
	ss_binary_from_hexstr(want, sizeof(want), "eb690942c12c41ba");
	assert(ss_utils_des_mac(mac, 8, key, 24, data, 16, data + 16, 5) == 0 && !memcmp(mac, want, 8));
	assert(ss_utils_des_mac(mac, 8, key, 24, data, 21, NULL, 0) == 0 && !memcmp(mac, want, 8));
	ss_binary_from_hexstr(key, sizeof(key), "b1b2b3b4b5b6b7b8");
	ss_binary_from_hexstr(want, sizeof(want), "b2f15fd31061901d");
	assert(ss_utils_des_mac(mac, 8, key, 8, data, 16, data + 16, 5) == 0 && !memcmp(mac, want, 8));
	assert(ss_utils_des_mac(mac, 9, key, 8, data, 16, NULL, 0) < 0);
	printf("CBC MAC, three keys and one key: ok\n");

	ss_utils_crc32(crc, data + 16, 5, NULL, 0);
	assert(crc[0] == 0x47 && crc[1] == 0x0B && crc[2] == 0x99 && crc[3] == 0xF4);
	ss_utils_crc32(crc, data + 16, 2, data + 18, 3);
	assert(crc[0] == 0x47 && crc[3] == 0xF4);
	ss_utils_crc16(crc, data + 16, 5, NULL, 0);
	assert(crc[0] == 0x22 && crc[1] == 0xEC);
	printf("CRC 32 '470B99F4', CRC 16 '22EC' of '0102030405' (annex B): ok\n");
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ss_binary_from_hexstr(rfc_msg, sizeof(rfc_msg),
			      "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
			      "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
	pcnt();
	checksum();
	incremental();
	des_and_crc();
	ctlv();
	return 0;
}
