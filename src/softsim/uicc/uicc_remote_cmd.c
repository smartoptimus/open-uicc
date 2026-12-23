/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secured packets of ETSI TS 102 225 / 3GPP TS 31.115 carrying remote APDUs
 * of ETSI TS 102 226 (remote file management, compact format), see
 * uicc_remote_cmd.h.
 *
 * Command packet (TS 102 225 5.1.1):
 *   CPL(2) CHL(1) SPI(2) KIc(1) KID(1) TAR(3) | CNTR(5) PCNTR(1) [CC] data [padding]
 * with the part after the TAR ciphered when SPI1 b3 is set. The checksum
 * covers CPL to PCNTR and the data with its padding.
 *
 * Response packet (TS 102 225 5.2, sent with the SMS user data header
 * '02 71 00'):
 *   UDHL IEIa IEIDLa RPL(2) RHL TAR(3) | CNTR(5) PCNTR RSC [CC] data [padding]
 * secured as SPI2 asks; the checksum covers UDHL to RSC and the data with
 * its padding, CNTR is a copy of the command's.
 *
 * Supported, in any combination: ciphering with AES-CBC (KIc '.2'), Triple
 * DES in outer-CBC mode with two or three keys (KIc '.5', '.9') and, from
 * earlier releases, DES-CBC and DES-ECB (KIc '.1', '.D'); a cryptographic
 * checksum with AES-CMAC (KID '.2') or the CBC MAC of Triple DES or DES
 * (KID '.5', '.9', '.1'); a redundancy check with CRC 16 or CRC 32 (KID
 * '.1', '.5' when SPI1 or SPI2 asks for an RC); an algorithm nibble '0'
 * takes the algorithm of the key. The four counter modes; PoR not required,
 * required, or on error only, by SMS-DELIVER-REPORT or SMS-SUBMIT. A
 * digital signature is refused, and so is a KID that would have to be read
 * as a checksum for the command and a redundancy check for the response.
 * Only a cryptographic checksum authenticates the sender.
 *
 * Keys and the minimum security level per TAR: file 3F00/A004, records of
 *   TAR(3) MSL(1) KIc ind(1) KID ind(1) KIc alg(1) KIc len(1) KIc(32)
 *   KID alg(1) KID len(1) KID(32)                                 (74 bytes)
 * or, with AES-128 keys only, the earlier
 *   TAR(3) MSL(1) KIc ind(1) KID ind(1) KIc(16) KID(16)         (38 bytes)
 * The algorithm bytes are the low nibble of KIc and KID ('02' AES, '05'
 * and '09' Triple DES, '01' DES, '0D' DES-ECB for KIc); a key has the
 * length its algorithm takes (AES 16, 24 or 32, DES 8, Triple DES 16 or
 * 24). The first record of the TAR gives the MSL. A key is taken from the
 * first record of the TAR whose indication equals the one of the packet
 * (any record when the packet says 0) and whose algorithm is the one of the
 * packet; an indication 'FF' never matches.
 * Counters per TAR: file 3F00/A005, records of TAR(3) TAR mask(3) CNTR(5).
 */

#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "apdu.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "sw.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"
#include "uicc_remote_cmd.h"
#include "utils.h"
#include "utils_ota.h"

#define KEY_FILE_FID 0xA004
#define CNTR_FILE_FID 0xA005

/* Response packet identifier in the user data header (TS 31.115 6.2) */
#define IEI_RPI 0x71

#define TAR_LEN 3
#define CNTR_LEN 5
#define CNTR_MAX 0xFFFFFFFFFFULL

/* Command packet offsets */
#define CMD_CHL 2
#define CMD_SPI1 3
#define CMD_SPI2 4
#define CMD_KIC 5
#define CMD_KID 6
#define CMD_TAR 7
#define CMD_CNTR 10
/* CPL to TAR, the part that is never ciphered */
#define CMD_CLEAR_LEN 10
/* CNTR and PCNTR */
#define CMD_SECURED_HDR_LEN 6
/* CHL without the checksum: SPI, KIc, KID, TAR, CNTR, PCNTR */
#define CHL_BASE 13

/* Response packet offsets */
#define RSP_RPL 3
#define RSP_RHL 5
#define RSP_TAR 6
#define RSP_CNTR 9
#define RSP_PCNTR 14
#define RSP_RSC 15
/* UDHL to RSC: a whole AES block, as the checksum needs */
#define RSP_HDR_LEN 16

/* Response status codes (TS 102 225 5.2.2, TS 31.115 7) */
#define RSC_POR_OK 0x00
#define RSC_CNTR_LOW 0x02
#define RSC_CNTR_HIGH 0x03
#define RSC_CNTR_BLOCKED 0x04
#define RSC_INSUFFICIENT_SECURITY 0x0A
#define RSC_WILL_SMS_SUBMIT 0x0B

/* SPI1 (TS 102 225 5.1.1) */
#define SPI1_INTEGRITY 0x03
#define SPI1_CIPHER 0x04
#define SPI1_CNTR_SHIFT 3
/* SPI2 */
#define SPI2_POR 0x03
#define SPI2_INTEGRITY 0x0C
#define SPI2_INTEGRITY_SHIFT 2
#define SPI2_CIPHER 0x10
#define SPI2_SUBMIT 0x20

/* Integrity: SPI1 b2b1, SPI2 b4b3 */
enum integrity {
	INT_NONE = 0,
	INT_RC = 1,
	INT_CC = 2,
	INT_DS = 3,
};

/* Algorithm nibble of KIc and KID (TS 102 225 5.1.2, 5.1.3): b2b1 the
 * algorithm, b4b3 the mode */
#define ALG_IMPLICIT 0x0
#define ALG_DES_CBC 0x1
#define ALG_AES 0x2
#define ALG_TDES2 0x5
#define ALG_TDES3 0x9
#define ALG_DES_ECB 0xD
/* KID of a redundancy check */
#define ALG_CRC16 0x1
#define ALG_CRC32 0x5

#define KEY_MAX 32

/* Counter modes, SPI1 b5b4 */
enum cntr_mode {
	CNTR_NONE = 0,
	CNTR_NOT_CHECKED = 1,
	CNTR_HIGHER = 2,
	CNTR_ONE_HIGHER = 3,
};

/* SPI2 b2b1 */
enum por_mode {
	POR_NONE = 0,
	POR_ALWAYS = 1,
	POR_ON_ERROR = 2,
};

/* Response data of the compact format: number of commands, the status word
 * and response data of the last command (TS 102 226 5.1.2). One command's
 * output is kept at a time, so the size does not depend on the script;
 * ss_transact() also puts the SW after the data, hence 2 more. */
#define SCRIPT_RSP_MAX (1 + 2 + sizeof(((struct ss_apdu *)0)->rsp) + 2)
/* Header, checksum, script response, one block of padding */
#define RSP_PACKET_MAX (RSP_HDR_LEN + OTA_INTEGRITY_LEN + SCRIPT_RSP_MAX + AES_BLOCKSIZE)

/* records of 3F00/A004 */
struct key_record_aes {
	uint8_t tar[TAR_LEN];
	uint8_t msl;
	uint8_t kic_indication;
	uint8_t kid_indication;
	uint8_t kic[OTA_KEY_LEN];
	uint8_t kid[OTA_KEY_LEN];
} __attribute__((packed));

struct key_record {
	uint8_t tar[TAR_LEN];
	uint8_t msl;
	uint8_t kic_indication;
	uint8_t kid_indication;
	uint8_t kic_alg;
	uint8_t kic_len;
	uint8_t kic[KEY_MAX];
	uint8_t kid_alg;
	uint8_t kid_len;
	uint8_t kid[KEY_MAX];
} __attribute__((packed));

struct cntr_record {
	uint8_t tar[TAR_LEN];
	uint8_t tar_mask[TAR_LEN];
	uint8_t cntr[CNTR_LEN];
} __attribute__((packed));

/* What the header of a command packet asks for */
struct packet {
	uint8_t spi1;
	bool in_cipher;
	enum integrity in_int;
	enum cntr_mode cntr_mode;
	enum por_mode por;
	bool out_cipher;
	enum integrity out_int;
	bool por_by_submit;
	uint8_t kic_indication;
	uint8_t kid_indication;
	/* the algorithm nibbles of KIc and KID */
	uint8_t kic_alg;
	uint8_t kid_alg;
	uint8_t tar[TAR_LEN];
	/* the CNTR as received, copied into the response */
	const uint8_t *cntr_raw;
	uint64_t cntr;
	uint8_t pcntr;
};

struct keys {
	uint8_t kic[KEY_MAX];
	uint8_t kid[KEY_MAX];
	uint8_t kic_len, kid_len;
	uint8_t kic_alg, kid_alg;
};

/* Length of an RC or CC field */
static size_t int_len(enum integrity t, uint8_t kid_alg)
{
	if (t == INT_CC)
		return OTA_INTEGRITY_LEN;
	if (t == INT_RC)
		return kid_alg == ALG_CRC16 ? 2 : 4;
	return 0;
}

static size_t in_cc_len(const struct packet *p)
{
	return int_len(p->in_int, p->kid_alg);
}

static size_t out_cc_len(const struct packet *p)
{
	return int_len(p->out_int, p->kid_alg);
}

/* the length a key of an algorithm has */
static bool key_len_ok(uint8_t alg, size_t len, bool kic)
{
	switch (alg) {
	case ALG_AES:
		return len == 16 || len == 24 || len == 32;
	case ALG_DES_CBC:
		return len == 8;
	case ALG_TDES2:
		return len == 16;
	case ALG_TDES3:
		return len == 24;
	case ALG_DES_ECB:
		return kic && len == 8;
	}
	return false;
}

static size_t cipher_block(const struct keys *k)
{
	return k->kic_alg == ALG_AES ? AES_BLOCKSIZE : 8;
}

/* Cipher in place, CBC with zero ICV (DES-ECB of earlier releases) */
static int cipher(const struct keys *k, uint8_t *buf, size_t len, bool decrypt)
{
	if (len % cipher_block(k) != 0)
		return -EINVAL;
	if (k->kic_alg == ALG_AES) {
		if (decrypt)
			ss_utils_aes_decrypt(buf, len, k->kic, k->kic_len);
		else
			ss_utils_aes_encrypt(buf, len, k->kic, k->kic_len);
		return 0;
	}
	return ss_utils_des_crypt(buf, len, k->kic, k->kic_len, k->kic_alg == ALG_DES_ECB ? DES_ECB : DES_CBC, decrypt);
}

/* The RC or CC of data1 || data2 into out (int_len() bytes) */
static int integrity(enum integrity t, const struct packet *p, const struct keys *k, uint8_t *out, uint8_t *data1,
		     size_t data1_len, uint8_t *data2, size_t data2_len)
{
	size_t len = int_len(t, p->kid_alg);

	if (t == INT_RC) {
		if (p->kid_alg == ALG_CRC16)
			ss_utils_crc16(out, data1, data1_len, data2, data2_len);
		else
			ss_utils_crc32(out, data1, data1_len, data2, data2_len);
		return 0;
	}
	if (k->kid_alg == ALG_AES)
		return ss_utils_ota_calc_cc(out, len, (uint8_t *)k->kid, k->kid_len, AES_CMAC, data1, data1_len, data2,
					    data2_len);
	return ss_utils_des_mac(out, len, k->kid, k->kid_len, data1, data1_len, data2, data2_len);
}

/* The part before the ciphered one: 0 or a status word */
static int parse_clear_header(struct packet *p, const uint8_t *pkt, size_t len)
{
	uint8_t spi1, spi2;

	if (len <= CMD_CLEAR_LEN || (size_t)(pkt[0] << 8 | pkt[1]) != len - 2 || pkt[CMD_CHL] < 4) {
		SS_LOGP(SREMOTECMD, LERROR, "command packet length or CPL/CHL wrong\n");
		return SS_SW_ERR_LENGTH;
	}
	spi1 = pkt[CMD_SPI1];
	spi2 = pkt[CMD_SPI2];
	SS_LOGP(SREMOTECMD, LDEBUG, "CHL %02x SPI %02x%02x KIc %02x KID %02x TAR %s\n", pkt[CMD_CHL], spi1, spi2,
		pkt[CMD_KIC], pkt[CMD_KID], ss_hexdump(pkt + CMD_TAR, TAR_LEN));

	memset(p, 0, sizeof(*p));
	p->spi1 = spi1;
	p->in_int = (enum integrity)(spi1 & SPI1_INTEGRITY);
	p->in_cipher = spi1 & SPI1_CIPHER;
	p->cntr_mode = (enum cntr_mode)((spi1 >> SPI1_CNTR_SHIFT) & 0x03);
	p->por = (enum por_mode)(spi2 & SPI2_POR);
	p->out_int = (enum integrity)((spi2 & SPI2_INTEGRITY) >> SPI2_INTEGRITY_SHIFT);
	p->out_cipher = spi2 & SPI2_CIPHER;
	p->por_by_submit = spi2 & SPI2_SUBMIT;
	p->kic_alg = pkt[CMD_KIC] & 0x0F;
	p->kid_alg = pkt[CMD_KID] & 0x0F;

	if (p->in_int == INT_DS || p->out_int == INT_DS || p->por == 0x03) {
		SS_LOGP(SREMOTECMD, LERROR, "SPI %02x%02x: digital signature or reserved PoR\n", spi1, spi2);
		return SS_SW_WARN_UNCHANGED;
	}
	/* one KID: coded for the command's integrity, or the response's */
	if (p->in_int != INT_NONE && p->out_int != INT_NONE && p->in_int != p->out_int) {
		SS_LOGP(SREMOTECMD, LERROR, "SPI %02x%02x: RC and CC with one KID\n", spi1, spi2);
		return SS_SW_WARN_UNCHANGED;
	}
	if ((p->in_int == INT_RC || p->out_int == INT_RC) && p->kid_alg != ALG_CRC16 && p->kid_alg != ALG_CRC32) {
		SS_LOGP(SREMOTECMD, LERROR, "KID %02x: no CRC 16 or CRC 32\n", pkt[CMD_KID]);
		return SS_SW_WARN_UNCHANGED;
	}
	if ((p->in_int == INT_CC || p->out_int == INT_CC) && p->kid_alg != ALG_IMPLICIT && p->kid_alg != ALG_AES &&
	    p->kid_alg != ALG_DES_CBC && p->kid_alg != ALG_TDES2 && p->kid_alg != ALG_TDES3) {
		SS_LOGP(SREMOTECMD, LERROR, "KID %02x: algorithm not supported\n", pkt[CMD_KID]);
		return SS_SW_WARN_UNCHANGED;
	}
	if ((p->in_cipher || p->out_cipher) && p->kic_alg != ALG_IMPLICIT && p->kic_alg != ALG_AES &&
	    p->kic_alg != ALG_DES_CBC && p->kic_alg != ALG_TDES2 && p->kic_alg != ALG_TDES3 &&
	    p->kic_alg != ALG_DES_ECB) {
		SS_LOGP(SREMOTECMD, LERROR, "KIc %02x: algorithm not supported\n", pkt[CMD_KIC]);
		return SS_SW_WARN_UNCHANGED;
	}
	if (pkt[CMD_CHL] != CHL_BASE + in_cc_len(p)) {
		SS_LOGP(SREMOTECMD, LERROR, "CHL %u does not fit SPI1 %02x\n", pkt[CMD_CHL], spi1);
		return SS_SW_WARN_UNCHANGED;
	}
	p->kic_indication = pkt[CMD_KIC] >> 4;
	p->kid_indication = pkt[CMD_KID] >> 4;
	memcpy(p->tar, pkt + CMD_TAR, TAR_LEN);
	return 0;
}

/* Minimum security level (TS 102 226 8.2.1.3.2.4.2), coded like SPI1:
 * field by field (b2b1 integrity, b3 ciphering, b5b4 counter) the packet
 * must offer at least as much. Reserved bits refuse every packet. */
static bool msl_met(uint8_t spi1, uint8_t msl)
{
	if (msl & 0xE0)
		return false;
	return (spi1 & 0x03) >= (msl & 0x03) && (spi1 & 0x04) >= (msl & 0x04) && (spi1 & 0x18) >= (msl & 0x18);
}

static bool indication_matches(uint8_t record, uint8_t packet)
{
	return record != 0xFF && (packet == 0 || record == packet);
}

/* A record of the key file in the layout with algorithms; false for
 * another length */
static bool key_record_read(const struct ss_buf *buf, struct key_record *rec)
{
	const struct key_record_aes *aes = (const struct key_record_aes *)buf->data;

	if (buf->len == sizeof(*rec)) {
		memcpy(rec, buf->data, sizeof(*rec));
		return true;
	}
	if (buf->len != sizeof(*aes))
		return false;
	memset(rec, 0, sizeof(*rec));
	memcpy(rec->tar, aes->tar, TAR_LEN);
	rec->msl = aes->msl;
	rec->kic_indication = aes->kic_indication;
	rec->kid_indication = aes->kid_indication;
	rec->kic_alg = rec->kid_alg = ALG_AES;
	rec->kic_len = rec->kid_len = OTA_KEY_LEN;
	memcpy(rec->kic, aes->kic, OTA_KEY_LEN);
	memcpy(rec->kid, aes->kid, OTA_KEY_LEN);
	return true;
}

/* A key of a record fits: indication, algorithm, length */
static bool key_fits(uint8_t rec_ind, uint8_t rec_alg, uint8_t rec_len, uint8_t pkt_ind, uint8_t pkt_alg, bool kic)
{
	return indication_matches(rec_ind, pkt_ind) && (pkt_alg == ALG_IMPLICIT || pkt_alg == rec_alg) &&
	       rec_len <= KEY_MAX && key_len_ok(rec_alg, rec_len, kic);
}

/* Look up the MSL and the keys the packet needs; false when the TAR or a
 * needed key is unknown. The keys are found also when the MSL is not met,
 * so that an authenticated sender can be told. */
static bool find_keys(const struct packet *p, struct keys *keys, bool *msl_ok)
{
	bool need_kic = p->in_cipher || p->out_cipher;
	bool need_kid = p->in_int == INT_CC || p->out_int == INT_CC;
	bool have_msl = false;
	struct ss_buf *buf;
	struct ss_file *file;
	struct ss_list path;
	struct key_record rec;
	size_t no, records = 0;

	ss_fs_init(&path);
	if (ss_fs_select(&path, KEY_FILE_FID) == 0 && (file = ss_get_file_from_path(&path)) && file->fcp_file_descr)
		records = file->fcp_file_descr->number_of_records;

	for (no = 1; no <= records && !(have_msl && !need_kic && !need_kid); no++) {
		buf = ss_fs_read_file_record(&path, no);
		if (!buf)
			break;
		if (!key_record_read(buf, &rec)) {
			SS_LOGP(SREMOTECMD, LERROR, "key file record %zu has %zu bytes\n", no, buf->len);
			no = records;
		} else if (memcmp(rec.tar, p->tar, TAR_LEN) == 0) {
			if (!have_msl) {
				*msl_ok = msl_met(p->spi1, rec.msl);
				have_msl = true;
				if (!*msl_ok)
					SS_LOGP(SREMOTECMD, LERROR, "SPI1 %02x below the MSL %02x of the TAR\n",
						p->spi1, rec.msl);
			}
			if (need_kic && key_fits(rec.kic_indication, rec.kic_alg, rec.kic_len, p->kic_indication,
						 p->kic_alg, true)) {
				memcpy(keys->kic, rec.kic, rec.kic_len);
				keys->kic_len = rec.kic_len;
				keys->kic_alg = rec.kic_alg;
				need_kic = false;
			}
			if (need_kid && key_fits(rec.kid_indication, rec.kid_alg, rec.kid_len, p->kid_indication,
						 p->kid_alg, false)) {
				memcpy(keys->kid, rec.kid, rec.kid_len);
				keys->kid_len = rec.kid_len;
				keys->kid_alg = rec.kid_alg;
				need_kid = false;
			}
		}
		ss_memzero(&rec, sizeof(rec));
		ss_memzero(buf->data, buf->len);
		ss_buf_free(buf);
	}
	ss_path_reset(&path);

	if (!have_msl || need_kic || need_kid) {
		SS_LOGP(SREMOTECMD, LERROR, "TAR %s or its keys unknown\n", ss_hexdump(p->tar, TAR_LEN));
		return false;
	}
	return true;
}

/* The counter record of the TAR (TAR mask applied); its record number or 0 */
static size_t find_cntr(const struct packet *p, struct ss_list *path, uint64_t *cntr)
{
	struct ss_file *file;
	struct ss_buf *buf;
	struct cntr_record *rec;
	size_t no, records = 0, found = 0;
	unsigned int i;
	bool match;

	if (ss_fs_select(path, CNTR_FILE_FID) == 0 && (file = ss_get_file_from_path(path)) && file->fcp_file_descr)
		records = file->fcp_file_descr->number_of_records;

	for (no = 1; no <= records && !found; no++) {
		buf = ss_fs_read_file_record(path, no);
		if (!buf || buf->len != sizeof(*rec)) {
			SS_LOGP(SREMOTECMD, LERROR, "counter file record %zu unreadable\n", no);
			ss_buf_free(buf);
			return 0;
		}
		rec = (struct cntr_record *)buf->data;
		match = true;
		for (i = 0; i < TAR_LEN; i++)
			match = match && (rec->tar[i] & rec->tar_mask[i]) == (p->tar[i] & rec->tar_mask[i]);
		if (match) {
			*cntr = ss_uint64_from_array(rec->cntr, CNTR_LEN);
			found = no;
		}
		ss_buf_free(buf);
	}
	if (!found)
		SS_LOGP(SREMOTECMD, LERROR, "no counter for TAR %s\n", ss_hexdump(p->tar, TAR_LEN));
	return found;
}

static int store_cntr(struct ss_list *path, size_t record_no, uint64_t cntr)
{
	struct ss_buf *buf = ss_fs_read_file_record(path, record_no);
	int rc = -EINVAL;

	if (buf && buf->len == sizeof(struct cntr_record)) {
		ss_array_from_uint64(((struct cntr_record *)buf->data)->cntr, CNTR_LEN, cntr);
		rc = ss_fs_write_file_record(path, record_no, buf->data, buf->len);
	}
	ss_buf_free(buf);
	return rc;
}

/* Counter check (TS 102 225 5.1.1): a response status code, 0 when the
 * packet may run; *cntr becomes the value to store */
static uint8_t check_cntr(const struct packet *p, uint64_t *cntr)
{
	switch (p->cntr_mode) {
	case CNTR_HIGHER:
		if (*cntr >= CNTR_MAX)
			return RSC_CNTR_BLOCKED;
		if (p->cntr <= *cntr)
			return RSC_CNTR_LOW;
		break;
	case CNTR_ONE_HIGHER:
		if (*cntr >= CNTR_MAX)
			return RSC_CNTR_BLOCKED;
		if (p->cntr != *cntr + 1)
			return p->cntr <= *cntr ? RSC_CNTR_LOW : RSC_CNTR_HIGH;
		break;
	default:
		/* not checked, and the card's counter is not moved: an old
		 * value must not make old packets acceptable again */
		return RSC_POR_OK;
	}
	*cntr = p->cntr;
	return RSC_POR_OK;
}

/* Open the TAR (TS 102 226 7.3, TS 101 220 Annex D) on a fresh context
 * and run the compact remote APDUs one after the other (TS 102 226 5.1),
 * stopping after one that fails. out receives the number of commands
 * executed, the status word and data of the last one. Returns the response
 * length, 0 when no context could be had. */
static size_t run_script(const uint8_t *tar, uint8_t *cmds, size_t cmds_len, uint8_t *out, size_t out_size,
			 uint8_t *main_ctx_filelist)
{
	struct ss_context *ctx = ss_new_reporting_ctx(main_ctx_filelist);
	size_t used, rsp_len = 0;
	uint16_t sw;

	if (!ctx)
		return 0;
	ss_reset(ctx);
	/* TARs B0 00 10..1F: UICC file system with the ADF of the USIM; other
	 * TARs keep the MF */
	if (tar[0] == 0xB0 && tar[1] == 0x00 && (tar[2] & 0xF0) == 0x10)
		ss_fs_select(&ctx->lchan.fs_path, 0x7FF0);
	/* the remote entity acts with the rights of ADM1 */
	ss_uicc_lchan_pin_set(&ctx->lchan, SS_PIN_ADM1);

	out[0] = 0;
	/* shorter than a command header: leftover, not a command */
	while (cmds_len >= 5) {
		used = cmds_len;
		/* the data goes behind count and SW, ss_transact() puts the
		 * SW at its end */
		rsp_len = ss_transact(ctx, out + 3, out_size - 3, cmds, &used);
		out[0]++;
		if (rsp_len < 2) {
			/* no R-APDU at all: report a technical problem */
			rsp_len = 2;
			out[1 + rsp_len] = SS_SW_ERR_UNKNOWN >> 8;
			out[2 + rsp_len] = SS_SW_ERR_UNKNOWN & 0xFF;
		}
		out[1] = out[1 + rsp_len];
		out[2] = out[2 + rsp_len];
		cmds += used;
		cmds_len -= used;
		sw = (uint16_t)(out[1] << 8 | out[2]);
		SS_LOGP(SREMOTECMD, LDEBUG, "remote command %u: %04x\n", out[0], sw);
		if (!ss_sw_is_successful(sw))
			break;
	}
	if (cmds_len)
		SS_LOGP(SREMOTECMD, LINFO, "%zu bytes after the last remote command not run\n", cmds_len);
	ss_free_ctx(ctx);
	/* count, SW and data (rsp_len counts data and SW) */
	return rsp_len + 1;
}

/* Build a response packet in buf around data_len bytes of data that the
 * caller put at buf + RSP_HDR_LEN + out_cc_len(p). Returns its length, 0
 * if it could not be secured (then nothing is left in buf). */
static size_t build_response(uint8_t *buf, size_t buf_size, size_t data_len, uint8_t rsc, const struct packet *p,
			     const struct keys *keys)
{
	size_t cc_len = out_cc_len(p), data_at = RSP_HDR_LEN + cc_len, len;
	uint8_t pcntr = 0, cc[OTA_INTEGRITY_LEN];

	if (p->out_cipher)
		pcntr = ss_utils_ota_calc_pcnt(keys->kic_alg == ALG_AES ? AES_CBC : DES_CBC,
					       CNTR_LEN + 2 + cc_len + data_len);
	len = data_at + data_len + pcntr;
	assert(len <= buf_size);
	if (pcntr) {
		buf[data_at + data_len] = 0x80;
		memset(buf + data_at + data_len + 1, 0, pcntr - 1u);
	}

	buf[0] = 0x02;
	buf[1] = IEI_RPI;
	buf[2] = 0x00;
	buf[RSP_RPL] = (uint8_t)((len - RSP_RPL - 2) >> 8);
	buf[RSP_RPL + 1] = (uint8_t)(len - RSP_RPL - 2);
	buf[RSP_RHL] = (uint8_t)(CHL_BASE - 3 + cc_len);
	memcpy(buf + RSP_TAR, p->tar, TAR_LEN);
	memcpy(buf + RSP_CNTR, p->cntr_raw, CNTR_LEN);
	buf[RSP_PCNTR] = pcntr;
	buf[RSP_RSC] = rsc;

	if (p->out_int != INT_NONE) {
		if (integrity(p->out_int, p, keys, cc, buf, RSP_HDR_LEN, buf + data_at, data_len + pcntr) < 0)
			goto fail;
		memcpy(buf + RSP_HDR_LEN, cc, cc_len);
	}
	/* CNTR to the end */
	if (p->out_cipher && cipher(keys, buf + RSP_CNTR, len - RSP_CNTR, false) < 0)
		goto fail;
	return len;

fail:
	memset(buf, 0, buf_size);
	return 0;
}

/* Answer with a response packet: in the response to the envelope, or by
 * SMS-SUBMIT (then the envelope's response says so with RSC '0B'). msg is
 * the packet, which is handed over or freed. Returns the status word of
 * the envelope. */
static int deliver_response(struct ss_buf *msg, const struct packet *p, const struct keys *keys, size_t *response_len,
			    uint8_t *response, struct ss_buf **sms_response)
{
	uint8_t notice[RSP_HDR_LEN + OTA_INTEGRITY_LEN + AES_BLOCKSIZE];
	size_t len;

	if (!p->por_by_submit && msg->len <= *response_len) {
		memcpy(response, msg->data, msg->len);
		*response_len = msg->len;
		ss_buf_free(msg);
		return 0;
	}
	*sms_response = msg;
	len = build_response(notice, sizeof(notice), 0, RSC_WILL_SMS_SUBMIT, p, keys);
	if (len > *response_len)
		len = 0;
	memcpy(response, notice, len);
	*response_len = len;
	return 0;
}

/* A response packet without data for a refused packet of an authenticated
 * sender (TS 102 225 4.1 item 3) */
static int answer_error(uint8_t rsc, const struct packet *p, const struct keys *keys, size_t *response_len,
			uint8_t *response, struct ss_buf **sms_response)
{
	struct ss_buf *msg;

	SS_LOGP(SREMOTECMD, LERROR, "command packet refused, response status %02x\n", rsc);
	if (p->por == POR_NONE) {
		*response_len = 0;
		return 0;
	}
	msg = ss_buf_alloc(RSP_HDR_LEN + OTA_INTEGRITY_LEN + AES_BLOCKSIZE);
	if (!msg)
		return SS_SW_ERR_MEMORY;
	msg->len = build_response(msg->data, msg->len, 0, rsc, p, keys);
	if (!msg->len) {
		ss_buf_free(msg);
		return SS_SW_WARN_UNCHANGED;
	}
	return deliver_response(msg, p, keys, response_len, response, sms_response);
}

/* Verify and open a packet; 0 when the script may run, a status word, or
 * a response status code with *rsc set */
static int open_packet(struct packet *p, struct keys *keys, uint8_t *pkt, size_t pkt_len, uint8_t **script,
		       size_t *script_len, uint8_t *rsc)
{
	uint8_t *sec = pkt + CMD_CLEAR_LEN, cc[OTA_INTEGRITY_LEN];
	size_t sec_len = pkt_len - CMD_CLEAR_LEN, cc_len;
	bool msl_ok = false;
	int rc;

	*rsc = RSC_POR_OK;
	rc = parse_clear_header(p, pkt, pkt_len);
	if (rc)
		return rc;
	cc_len = in_cc_len(p);
	if (!find_keys(p, keys, &msl_ok))
		return SS_SW_WARN_UNCHANGED;
	/* nothing authenticates a sender below the MSL without checksum */
	if (!msl_ok && p->in_int != INT_CC)
		return SS_SW_WARN_UNCHANGED;

	if (p->in_cipher && cipher(keys, sec, sec_len, true) < 0) {
		SS_LOGP(SREMOTECMD, LERROR, "ciphered part of %zu bytes is no whole blocks\n", sec_len);
		return SS_SW_WARN_UNCHANGED;
	}
	if (sec_len < CMD_SECURED_HDR_LEN)
		return SS_SW_ERR_LENGTH;
	p->cntr_raw = sec;
	p->cntr = ss_uint64_from_array(sec, CNTR_LEN);
	p->pcntr = sec[CNTR_LEN];
	if (CMD_SECURED_HDR_LEN + cc_len + p->pcntr > sec_len) {
		SS_LOGP(SREMOTECMD, LERROR, "PCNTR %u and checksum longer than the data\n", p->pcntr);
		return SS_SW_WARN_UNCHANGED;
	}
	*script = sec + CMD_SECURED_HDR_LEN + cc_len;
	*script_len = sec_len - CMD_SECURED_HDR_LEN - cc_len;

	if (p->in_int != INT_NONE) {
		/* CPL to PCNTR (16 bytes, now in clear), then data and padding */
		if (integrity(p->in_int, p, keys, cc, pkt, CMD_CLEAR_LEN + CMD_SECURED_HDR_LEN, *script, *script_len) <
			    0 ||
		    ss_ct_memcmp(cc, sec + CMD_SECURED_HDR_LEN, cc_len) != 0) {
			SS_LOGP(SREMOTECMD, LERROR, "%s wrong\n",
				p->in_int == INT_CC ? "cryptographic checksum" : "redundancy check");
			return SS_SW_WARN_UNCHANGED;
		}
	}
	*script_len -= p->pcntr;

	/* from here on the sender is authenticated, or the MSL asks for no
	 * checksum */
	if (!msl_ok)
		*rsc = RSC_INSUFFICIENT_SECURITY;
	return 0;
}

int ss_uicc_remote_cmd_receive(size_t cmd_packet_len, uint8_t *cmd_packet, size_t *response_len, uint8_t *response,
			       struct ss_buf **sms_response, uint8_t *main_ctx_filelist)
{
	struct packet p;
	struct keys keys;
	struct ss_list cntr_path;
	struct ss_buf *msg;
	uint8_t *script = NULL, rsc;
	size_t script_len = 0, cntr_record, data_len, data_at;
	uint64_t cntr = 0;
	int rc;

	memset(&keys, 0, sizeof(keys));
	ss_fs_init(&cntr_path);

	rc = open_packet(&p, &keys, cmd_packet, cmd_packet_len, &script, &script_len, &rsc);
	if (rc)
		goto out;
	if (rsc != RSC_POR_OK) {
		rc = answer_error(rsc, &p, &keys, response_len, response, sms_response);
		goto out;
	}

	cntr_record = find_cntr(&p, &cntr_path, &cntr);
	if (!cntr_record) {
		rc = SS_SW_WARN_UNCHANGED;
		goto out;
	}
	rsc = check_cntr(&p, &cntr);
	if (rsc != RSC_POR_OK) {
		rc = p.in_int == INT_CC ? answer_error(rsc, &p, &keys, response_len, response, sms_response) :
					  SS_SW_WARN_UNCHANGED;
		goto out;
	}
	if (store_cntr(&cntr_path, cntr_record, cntr) < 0) {
		rc = SS_SW_WARN_UNCHANGED;
		goto out;
	}

	msg = ss_buf_alloc(RSP_PACKET_MAX);
	if (!msg) {
		rc = SS_SW_ERR_MEMORY;
		goto out;
	}
	data_at = RSP_HDR_LEN + out_cc_len(&p);
	data_len = run_script(p.tar, script, script_len, msg->data + data_at, SCRIPT_RSP_MAX, main_ctx_filelist);
	if (!data_len) {
		ss_buf_free(msg);
		rc = SS_SW_ERR_MEMORY;
		goto out;
	}

	/* PoR not wanted, or only for errors and the last command succeeded:
	 * nothing to report */
	if (p.por == POR_NONE ||
	    (p.por == POR_ON_ERROR &&
	     (msg->data[data_at] == 0 ||
	      ss_sw_is_successful((uint16_t)(msg->data[data_at + 1] << 8 | msg->data[data_at + 2]))))) {
		ss_buf_free(msg);
		*response_len = 0;
		rc = 0;
		goto out;
	}
	msg->len = build_response(msg->data, msg->len, data_len, RSC_POR_OK, &p, &keys);
	if (!msg->len) {
		ss_buf_free(msg);
		rc = SS_SW_WARN_UNCHANGED;
		goto out;
	}
	rc = deliver_response(msg, &p, &keys, response_len, response, sms_response);

out:
	ss_path_reset(&cntr_path);
	ss_memzero(&keys, sizeof(keys));
	return rc;
}
