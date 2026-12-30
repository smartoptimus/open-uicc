/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Card tests: a test is a function that talks to the card through tx() and
 * checks the answers; the card description (profiles/<name>.conf) says what the
 * card has and holds its secrets. Each test starts after a reset.
 *
 * Levels of a test: SAFE ones leave the card as it was, apart from the
 * counters that normal use moves (SQN, OTA counter); MODIFY ones change
 * the card and put it back; DESTRUCTIVE ones may not be undone (blocked
 * PINs, terminated files). The runner asks for --modify or --destructive
 * before it runs them.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "card.h"

enum test_level {
	SAFE = 0,
	MODIFY = 1,
	DESTRUCTIVE = 2,
};

/* What the card description gives; values are bytes unless noted */
struct card_conf {
	char name[64];
	uint8_t adm[8];
	uint8_t pin1[8];
	uint8_t puk1[8];
	/* the second PIN (CHV2) and its PUK */
	uint8_t pin2[8];
	uint8_t puk2[8];
	/* digits */
	char imsi[16];
	char iccid[21];
	/* features: usim, isim, csim, ruim, gsm, suci, suspend, gp, aram, ssd, eap, ota, lchan, tuak, 5gs */
	char features[256];
	/* AKA: "milenage" or "tuak" */
	char aka[16];
	uint8_t k[32];
	size_t k_len;
	uint8_t opc[32];
	/* TUAK */
	uint8_t res_len;
	uint8_t tuak_iterations;
	/* OTA */
	uint8_t ota_tar[3];
	uint8_t ota_kic[16];
	uint8_t ota_kid[16];
	uint8_t ota_key_index;
	/* OTA with Triple DES: keys of 16 or 24 bytes of key version
	 * ota_des_key_index, same TAR */
	uint8_t ota_des_kic[24];
	size_t ota_des_kic_len;
	uint8_t ota_des_kid[24];
	size_t ota_des_kid_len;
	uint8_t ota_des_key_index;
	/* TAR for the expanded format (TS 102 226 5.2), else ota_tar */
	uint8_t ota_exp_tar[3];
	bool have_ota_exp_tar;
	/* remote application management (TS 102 226 8): TAR of the ISD
	 * (000000 if not given), Triple DES keys of 16 or 24 bytes of key
	 * version ram_key_index */
	uint8_t ram_tar[3];
	uint8_t ram_kic[24];
	size_t ram_kic_len;
	uint8_t ram_kid[24];
	size_t ram_kid_len;
	uint8_t ram_key_index;
	/* SCP03 of the ISD */
	uint8_t isd_aid[16];
	size_t isd_aid_len;
	uint8_t scp03_kvn;
	uint8_t scp03_enc[16];
	uint8_t scp03_mac[16];
	/* its DEK, for keys sent to the card (Supplementary Security
	 * Domains); the test is skipped without it */
	uint8_t scp03_dek[16];
	bool have_scp03_dek;
	/* SCP02: KVN and the three DES keys of 16 bytes */
	bool have_scp02;
	uint8_t scp02_kvn;
	uint8_t scp02_enc[16];
	uint8_t scp02_mac[16];
	uint8_t scp02_dek[16];
	/* SUCI: home network private keys of profile A and B */
	uint8_t suci_priv_a[32];
	uint8_t suci_priv_b[32];
	bool have_suci_a, have_suci_b;
	/* logical channels besides the basic one */
	unsigned int lchans;
	/* EF.ARR reference (FID, record) for a file that the tests create */
	uint8_t create_arr[3];
	bool have_create_arr;
	/* TA1 of the ATR (Fi, Di), checked if given */
	uint8_t ta1;
	bool have_ta1;
	/* CSIM: the A-key and SSD_A | SSD_B of the CAVE algorithm */
	uint8_t cave_a_key[8];
	bool have_cave_a_key;
	uint8_t cave_ssd[16];
	bool have_cave_ssd;
	/* CSIM: the root key of the AKA of 3GPP2 and the RES length */
	uint8_t csim_aka_k[16];
	bool have_csim_aka_k;
	uint8_t csim_res_len;
	/* SIM: the A3/A8 of RUN GSM ALGORITHM ("milenage", "tuak", "comp128v1",
	 * "none"; the
	 * USIM's aka if not given), its keys (else k and opc) and the SRES
	 * derivation function of GSM-MILENAGE (1, or 2) */
	char gsm_aka[16];
	uint8_t gsm_k[16];
	uint8_t gsm_opc[16];
	bool have_gsm_keys;
	uint8_t gsm_sres;
};

struct test {
	const char *suite;
	const char *name;
	enum test_level level;
	/* feature the card must have, NULL for none */
	const char *needs;
	void (*run)(void);
};

/* the card and its description, for the tests */
extern struct card *the_card;
extern struct card_conf conf;

/* Send an APDU given in hex (spaces allowed); the response data is in
 * rsp[], rsp_len; returns the SW */
uint16_t tx(const char *hex_fmt, ...);
uint16_t tx_bin(const uint8_t *cmd, size_t len);
extern uint8_t rsp[258];
extern size_t rsp_len;

/* Checks: a failed CHECK marks the test failed and goes on, a failed
 * REQUIRE ends it */
void check_failed(const char *file, int line, const char *what);
__attribute__((noreturn)) void require_failed(const char *file, int line, const char *what);
#define CHECK(c)                                              \
	do {                                                  \
		if (!(c))                                     \
			check_failed(__FILE__, __LINE__, #c); \
	} while (0)
#define REQUIRE(c)                                              \
	do {                                                    \
		if (!(c))                                       \
			require_failed(__FILE__, __LINE__, #c); \
	} while (0)
#define CHECK_SW(sw, want) CHECK_SW_((sw), (want), __FILE__, __LINE__)
bool CHECK_SW_(uint16_t sw, uint16_t want, const char *file, int line);
/* end the test as skipped */
__attribute__((noreturn)) void skip(const char *why);
/* fn runs once after the test, however it ends (passed, failed or
 * skipped), after a reset of its own if it needs one: to put the card back
 * as it was */
void at_end(void (*fn)(void));
void note(const char *fmt, ...);

bool has_feature(const char *f);
size_t hex2bin(uint8_t *out, size_t size, const char *hex);
/* TLV with tag in a BER-TLV list (one level); value and length, or NULL */
const uint8_t *tlv_find(const uint8_t *buf, size_t len, uint8_t tag, size_t *vlen);

/* Common steps */
void select_mf(void);
void select_usim(void);
void verify_adm(void);
/* VERIFY PIN1 when it is enabled */
void verify_pin1(void);
/* PIN ref of the current DF enabled (1), disabled (0), not known (-1) */
int pin_state(uint8_t ref);

/* OTA (t_ota.c): an ENVELOPE (SMS-PP DOWNLOAD) with a secured command
 * packet for the TAR of the description: the remote APDUs cmds (hex),
 * counter cntr, SPI1 '16', SPI2 spi2 ('19': PoR in the SMS-DELIVER-REPORT,
 * '39': by SMS-SUBMIT); its length, 0 when it does not fit one SMS */
size_t ota_envelope(uint8_t *env, size_t env_size, const char *cmds, uint64_t cntr, uint8_t spi2, bool bad_cc);
/* the same with SPI1, SPI2, KIc and KID bytes as given */
size_t ota_envelope_hdr(uint8_t *env, size_t env_size, const char *cmds, uint64_t cntr, uint8_t spi1, uint8_t spi2,
			uint8_t kic, uint8_t kid, bool bad_cc);
/* a counter higher than any before (from the clock) */
uint64_t ota_fresh_cntr(void);
/* The ENVELOPE around a command packet: the header (16 bytes, of which 10
 * go in clear) and the secured part; 0 if it does not fit one SMS */
size_t ota_wrap(uint8_t *env, size_t env_size, const uint8_t *hdr, const uint8_t *sec, size_t sec_len);

/* The tests that may run (--modify, --destructive) */
extern enum test_level allowed;

/* Run an APDU script (script.c) as a test */
void script_run(const char *path);

/* All tests, from the suite files */
extern const struct test tests[];
extern const size_t n_tests;
