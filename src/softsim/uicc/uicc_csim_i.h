/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Internals of the CSIM shared by uicc_csim.c (CAVE, AKA) and
 * uicc_csim_otasp.c (OTASP and OTAPA).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "milenage/ss_cave.h"
#include "command.h"

struct ss_apdu;
struct ss_lchan;

/* EFs of the ADF (C.S0065 5.2) */
#define EF_IMSI_M 0x6F22
#define EF_IMSI_T 0x6F23
#define EF_AH 0x6F25
#define EF_AOP 0x6F26
#define EF_CDMAHOME 0x6F28
#define EF_ACCOLC 0x6F2C
#define EF_TERM 0x6F2D
#define EF_ACP 0x6F2F
#define EF_PRL 0x6F30
#define EF_RUIMID 0x6F31
#define EF_CSIM_ST 0x6F32
#define EF_SPC 0x6F33
#define EF_OTAPASPC 0x6F34
#define EF_NAMLOCK 0x6F35
#define EF_ESN_MEID_ME 0x6F38
#define EF_USGIND 0x6F42
#define EF_MDN 0x6F44
#define EF_MAXPRL 0x6F45
#define EF_SPCS 0x6F46
#define EF_MECRP 0x6F55
#define EF_CSSPR 0x6F58
#define EF_EPRL 0x6F5A
#define EF_3GCIK 0x6F6B
#define SERVICE_AKA 16

/* 3F00/A018: A-key, SSD_A, SSD_B, the AKA root key, the WLAN root key, UAK,
 * the RES length, flags, the eHRPD root key, the IMS and BCMCS root keys,
 * the user password of the key exchanges 5 and 8 (C.S0016 5.5, 5.9),
 * flags */
#define KEYS_FID 0xA018
#define KEYS_A_KEY 0
#define KEYS_SSD_A 8
#define KEYS_SSD_B 16
#define KEYS_K 24
#define KEYS_K_WLAN 40
#define KEYS_UAK 56
#define KEYS_RES_LEN 72
#define KEYS_FLAGS 73
#define KEYS_K_EHRPD 74
#define KEYS_K_IMS 90
#define KEYS_K_BCMCS 106
#define KEYS_MS_PW 122
#define KEYS_FLAGS2 138
#define KEYS_K_LCS 139
#define KEYS_LEN 155
#define FLAG_K 0x01
#define FLAG_K_WLAN 0x02
#define FLAG_UAK 0x04
#define FLAG_UAK_SUPPORTED 0x08
#define FLAG2_K_EHRPD 0x01
#define FLAG2_K_IMS 0x02
#define FLAG2_K_BCMCS 0x04
#define FLAG2_MS_PW 0x08
#define FLAG2_K_LCS 0x10

/* 3F00/A019: SEQ_MS of the 32 IND and the delta (8 bytes each) for the AKA
 * root key, then for the WLAN root key */
#define SEQ_FID 0xA019
#define SEQ_BLOCK ((32 + 1) * 8)

struct ss_csim_otasp;
struct ss_csim_3gpd;
struct ss_csim_lists;
struct ss_csim_ipauth;

struct ss_csim {
	/* BASE STATION CHALLENGE, UPDATE SSD, CONFIRM SSD */
	enum { SEQ_NONE, SEQ_CHALLENGE, SEQ_UPDATED } seq;
	uint8_t randbs[4];
	uint8_t ssd_a_new[8], ssd_b_new[8];
	uint32_t authbs;
	/* the new SSD waits for COMMIT (process control bit 3) */
	bool ssd_commit;
	/* RUN CAVE with "save registers", and the SSD_B for GENERATE KEY/VPM */
	struct ss_cave_saved saved;
	uint8_t saved_esn[4], saved_ssd_b[8];
	/* 3G ACCESS AKA until CONFIRM_KEYS */
	bool pending;
	uint8_t ck[16], ik[16], uak[16];
	/* the OTASP/OTAPA session (uicc_csim_otasp.c) */
	struct ss_csim_otasp *otasp;
	/* COMPUTE IP AUTHENTICATION (uicc_csim_3gpd.c) */
	struct ss_csim_ipauth *ipauth;
	/* the master secrets of LCS (uicc_csim_services.c) */
	struct ss_csim_lcs *lcs;
};

/* Content of an EF of the ADF (or the MF with mf), up to len bytes; the
 * number of bytes or -1 */
int ss_csim_ef_read(const struct ss_lchan *lchan, bool mf, uint16_t fid, uint8_t *out, size_t len);
/* The size of an EF of the ADF, or -1 if there is none */
int ss_csim_ef_size(const struct ss_lchan *lchan, uint16_t fid);
int ss_csim_ef_write(const struct ss_lchan *lchan, bool mf, uint16_t fid, size_t off, const uint8_t *data, size_t len);
/* Record (from 1) of a linear fixed EF of the ADF: its length or -1; the
 * number of records in *n when n is not NULL */
int ss_csim_record_read(const struct ss_lchan *lchan, uint16_t fid, uint8_t rec, uint8_t *out, size_t len, uint8_t *n);
int ss_csim_record_write(const struct ss_lchan *lchan, uint16_t fid, uint8_t rec, const uint8_t *data, size_t len);
int ss_csim_keys_read(const struct ss_lchan *lchan, uint8_t keys[KEYS_LEN]);
int ss_csim_esn(const struct ss_lchan *lchan, const uint8_t *esn_me, uint8_t esn[4]);
int ss_csim_imsi_s(const struct ss_lchan *lchan, uint32_t *s1, uint16_t *s2);
/* SEQ_MS of a root key back to zero, the delta kept */
int ss_csim_seq_reset(const struct ss_lchan *lchan, bool wlan);
/* Service n of EF.CSIM_ST (C.S0065 5.2.18) */
bool ss_csim_service(const struct ss_lchan *lchan, unsigned int n);
/* The conditions of every CSIM command (the CSIM selected, the current
 * file in it, PIN1) and the state; NULL with apdu->sw set */
struct ss_csim *ss_csim_start(struct ss_apdu *apdu);

/* OTASP and OTAPA (uicc_csim_otasp.c) */
int ss_csim_cmd_key_generation(struct ss_apdu *apdu);
int ss_csim_cmd_commit(struct ss_apdu *apdu);
int ss_csim_cmd_validate(struct ss_apdu *apdu);
int ss_csim_cmd_configuration(struct ss_apdu *apdu);
int ss_csim_cmd_download(struct ss_apdu *apdu);
int ss_csim_cmd_otapa(struct ss_apdu *apdu);
int ss_csim_cmd_secure_mode(struct ss_apdu *apdu);
int ss_csim_cmd_fresh(struct ss_apdu *apdu);
/* SECURE MODE: start with RAND_SM (case 4), stop (case 2); FRESH: put
 * (case 3), get (case 2) */
enum ss_command_case ss_csim_secure_mode_case(const struct ss_apdu *apdu);
enum ss_command_case ss_csim_fresh_case(const struct ss_apdu *apdu);
/* Whether an OTASP or OTAPA session is in progress (the commit trigger of
 * UPDATE SSD); the A-key of the key exchange waiting for COMMIT, if any */
bool ss_csim_otasp_session(const struct ss_csim *c);
const uint8_t *ss_csim_otasp_a_key(const struct ss_csim *c);
/* The SSD waiting for COMMIT, NULL if none; store one */
const uint8_t *ss_csim_otasp_ssd(const struct ss_csim *c);
void ss_csim_otasp_set_ssd(struct ss_csim *c, const uint8_t ssd[16]);
void ss_csim_otasp_free(struct ss_csim *c);
/* For the other blocks of OTASP: the secure mode active; locked
 * (SP_LOCK_STATE or NAM_LOCK_STATE); the parameter data of a block en- or
 * decrypted in the secure mode (0 or a status word) */
bool ss_csim_otasp_sm(const struct ss_csim_otasp *o);
bool ss_csim_otasp_locked(const struct ss_csim_otasp *o, const struct ss_lchan *lchan);
int ss_csim_otasp_crypt(struct ss_csim_otasp *o, uint8_t block, bool from_network, uint8_t *data, size_t len);

/* 3GPD blocks of OTASP (uicc_csim_3gpd.c): 3GPD CONFIGURATION REQUEST (the
 * response), 3GPD DOWNLOAD REQUEST of the decrypted data (into *pd), what
 * the downloads change at COMMIT (-1 if a write failed) */
int ss_csim_3gpd_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o);
int ss_csim_3gpd_download(struct ss_apdu *apdu, struct ss_csim_otasp *o, struct ss_csim_3gpd **pd, uint8_t block,
			  uint8_t *data, size_t len);
int ss_csim_3gpd_commit(const struct ss_lchan *lchan, struct ss_csim_3gpd *pd);
void ss_csim_3gpd_free(struct ss_csim_3gpd **pd);
/* The CRC of the preferred roaming and system tag lists (C.S0016 3.5.5.1,
 * 3.5.11.1) */
uint16_t ss_csim_crc16(const uint8_t *data, size_t len);
/* System Tag blocks of OTASP (uicc_csim_lists.c): SYSTEM TAG CONFIGURATION
 * REQUEST, SYSTEM TAG DOWNLOAD REQUEST of the decrypted data (into *l), the
 * COMMIT (-1 if a write failed) */
int ss_csim_tag_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o);
int ss_csim_tag_download(struct ss_apdu *apdu, struct ss_csim_lists **l, uint8_t block, uint8_t *data, size_t len);
int ss_csim_lists_commit(const struct ss_lchan *lchan, struct ss_csim_lists *l);
void ss_csim_lists_free(struct ss_csim_lists **l);
/* PUZL blocks of OTASP (uicc_csim_puzl.c): PUZL CONFIGURATION REQUEST, PUZL
 * DOWNLOAD REQUEST of the decrypted data, the COMMIT (-1 if the new list
 * does not fit or a write failed) */
struct ss_csim_puzl;
int ss_csim_puzl_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o);
int ss_csim_puzl_download(struct ss_apdu *apdu, struct ss_csim_puzl **p, uint8_t block, const uint8_t *data,
			  size_t len);
int ss_csim_puzl_commit(const struct ss_lchan *lchan, struct ss_csim_puzl *p);
void ss_csim_puzl_free(struct ss_csim_puzl **p);
/* BCMCS, APPLICATION AUTHENTICATION, the LCS commands
 * (uicc_csim_services.c) */
struct ss_csim_lcs;
int ss_csim_cmd_bcmcs(struct ss_apdu *apdu);
enum ss_command_case ss_csim_bcmcs_case(const struct ss_apdu *apdu);
int ss_csim_cmd_app_auth(struct ss_apdu *apdu);
int ss_csim_cmd_s_safe(struct ss_apdu *apdu);
int ss_csim_cmd_tls_master_secret(struct ss_apdu *apdu);
enum ss_command_case ss_csim_tls_master_secret_case(const struct ss_apdu *apdu);
int ss_csim_cmd_tls_verify_data(struct ss_apdu *apdu);
int ss_csim_cmd_tls_key_block(struct ss_apdu *apdu);
void ss_csim_lcs_free(struct ss_csim_lcs **l);

/* MMS and MMSS blocks of OTASP (uicc_csim_mms.c) */
struct ss_csim_mms;
int ss_csim_mms_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o);
int ss_csim_mms_download(struct ss_apdu *apdu, struct ss_csim_mms **m, uint8_t block, const uint8_t *data, size_t len);
int ss_csim_mmss_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o);
int ss_csim_mmss_download(struct ss_apdu *apdu, struct ss_csim_mms **m, uint8_t block, const uint8_t *data, size_t len);
int ss_csim_mms_commit(const struct ss_lchan *lchan, struct ss_csim_mms *m);
void ss_csim_mms_free(struct ss_csim_mms **m);

/* Bits, most significant first (the convention of C.S0016) */
struct ss_bits {
	uint8_t *b;
	size_t len, pos;
	bool err;
};

static inline uint32_t ss_bits_get(struct ss_bits *r, unsigned int n)
{
	uint32_t v = 0;

	while (n--) {
		if (r->pos >= 8 * r->len) {
			r->err = true;
			return 0;
		}
		v = v << 1 | ((r->b[r->pos / 8] >> (7 - r->pos % 8)) & 1u);
		r->pos++;
	}
	return v;
}

/* n bits passed over (more than 32 at a time) */
static inline void ss_bits_skip(struct ss_bits *r, size_t n)
{
	if (r->pos + n > 8 * r->len) {
		r->err = true;
		r->pos = 8 * r->len;
		return;
	}
	r->pos += n;
}

/* The reserved bits up to a whole number of octets from the bit start */
static inline void ss_bits_align(struct ss_bits *r, size_t start)
{
	ss_bits_skip(r, (8 - (r->pos - start) % 8) % 8);
}

static inline void ss_bits_put(struct ss_bits *w, uint32_t v, unsigned int n)
{
	while (n--) {
		if (w->pos >= 8 * w->len) {
			w->err = true;
			return;
		}
		if ((v >> n) & 1u)
			w->b[w->pos / 8] |= (uint8_t)(0x80u >> (w->pos % 8));
		w->pos++;
	}
}
/* COMPUTE IP AUTHENTICATION: the command, its cases, the state freed */
int ss_csim_cmd_compute_ip_auth(struct ss_apdu *apdu);
enum ss_command_case ss_csim_ip_auth_case(const struct ss_apdu *apdu);
void ss_csim_ipauth_free(struct ss_csim_ipauth **ia);
