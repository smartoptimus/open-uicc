/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secured packets of ETSI TS 102 225 / 3GPP TS 31.115 carrying remote APDUs
 * of ETSI TS 102 226, see uicc_remote_cmd.h: remote file management, and
 * remote application management on the ISD (TAR 000000), in the compact and
 * the expanded format (definite or indefinite length coding, found by the
 * first byte, 5.3), with Immediate and Error Actions and Script Chaining.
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
 * In a USSD string (TS 31.115 6) the command packet starts with the CPI
 * '03', the response packet with the RPI '04' in place of the user data
 * header; both identifiers are covered by the checksum.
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
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "apdu.h"
#include "applet.h"
#include "cat_re.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "proactive.h"
#include "sms.h"
#include "sw.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"
#include "bip.h"
#include "scp81.h"
#include "uicc_remote_cmd.h"
#include "uicc_sms_rx.h"
#include "utils.h"
#include "utils_ota.h"

#define KEY_FILE_FID 0xA004
#define CNTR_FILE_FID 0xA005

/* Response packet identifier in the user data header (TS 31.115 4.1, 4.4) */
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

/* Response packet of an SM: UDHL to RSC, a whole AES block, as the
 * checksum needs; the other transports have a shorter header */
#define RSP_HDR_LEN 16

/* receive(): a response packet with an error status is in the response
 * (answered with a warning) */
#define RC_ERROR_RESPONSE 1

/* Response status codes (TS 102 225 5.2.2, TS 31.115 7) */
#define RSC_POR_OK 0x00
#define RSC_CNTR_LOW 0x02
#define RSC_CNTR_HIGH 0x03
#define RSC_CNTR_BLOCKED 0x04
#define RSC_INSUFFICIENT_SECURITY 0x0A
#define RSC_WILL_SMS_SUBMIT 0x0B
#define RSC_WILL_SEND_USSD 0x0C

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
#define RSP_PACKET_MAX (RSP_HDR_LEN + OTA_INTEGRITY_LEN + SCRIPT_RSP_MAX + 16 + AES_BLOCKSIZE)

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
	/* in a USSD string: CPI before CPL, RPI before RPL */
	bool ussd;
	/* on CAT_TP or TCP (TS 102 225 6, 7): CPI and the CPL as a BER
	 * length before CHL, RPI and RPL alike in the response */
	bool bip;
	/* the bytes before CHL as received, which the checksum covers (CPL,
	 * with CPI of USSD, CAT_TP and TCP) */
	uint8_t pre[4];
	uint8_t pre_len;
};

struct keys {
	uint8_t kic[KEY_MAX];
	uint8_t kid[KEY_MAX];
	uint8_t kic_len, kid_len;
	uint8_t kic_alg, kid_alg;
	/* key version of the keys (KID first, else KIc), 0 for none */
	uint8_t kvn;
};

/* How a command packet came: an SMS-PP DOWNLOAD (with a response packet),
 * an UPDATE RECORD of EF.SMS or a Cell Broadcast message (TS 31.130 6.2,
 * without a response packet) */
enum transport {
	T_SMS_PP,
	T_SMS_UPD,
	T_CB,
	T_USSD,
	/* CAT_TP or TCP of the card's own BIP channel */
	T_BIP,
};

/* The receive() running a script, for a PUSH command that has the script
 * wait (TS 102 226 9) */
struct push_env {
	enum transport t;
	const struct packet *p;
	const struct keys *keys;
	/* the originator of the SM, for the response packet by SMS-SUBMIT */
	const struct ss_sms_addr *originator;
};
static const struct push_env *cur_env;

/* A compact script waiting for the result of a PUSH command (TS 102 226
 * 9.1): its context, the commands after the PUSH, the commands run so far,
 * and what its response packet needs */
struct ss_ota_push {
	struct ss_context *ctx;
	uint8_t tar[TAR_LEN];
	uint8_t *cmds;
	size_t cmds_len;
	uint8_t count;
	struct packet p;
	struct keys keys;
	uint8_t cntr[CNTR_LEN];
	struct ss_sms_addr originator;
	uint8_t kvn;
	/* an expanded script: its state, a copy of it and where it goes on */
	struct exp_run *exp;
	uint8_t *script;
	size_t script_len, pos, end;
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
	if (k->kid_alg == ALG_AES && data1_len % AES_BLOCKSIZE) {
		/* a header of no whole blocks (CAT_TP, TCP): the message in
		 * one piece, cut after its last whole block */
		size_t total = data1_len + data2_len, head = total - total % AES_BLOCKSIZE;
		uint8_t *m = SS_ALLOC_N(total ? total : 1);
		int rc;

		if (!m)
			return -ENOMEM;
		memcpy(m, data1, data1_len);
		if (data2_len)
			memcpy(m + data1_len, data2, data2_len);
		if (head == total && head)
			head -= AES_BLOCKSIZE;
		rc = ss_utils_ota_calc_cc(out, len, (uint8_t *)k->kid, k->kid_len, AES_CMAC, m, head, m + head,
					  total - head);
		ss_memzero(m, total);
		SS_FREE(m);
		return rc;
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

	{
		bool ussd = p->ussd, bip = p->bip;
		uint8_t pre[sizeof(p->pre)], pre_len = p->pre_len;

		memcpy(pre, p->pre, sizeof(pre));
		memset(p, 0, sizeof(*p));
		p->ussd = ussd;
		p->bip = bip;
		memcpy(p->pre, pre, sizeof(pre));
		p->pre_len = pre_len;
	}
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

/* an MSL of a cryptographic checksum */
#define MSL_CC 0x02

static int tar_sd(const uint8_t *tar, uint8_t *msl);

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
static void find_keyset_keys(const struct packet *p, struct keys *keys, bool *need_kic, bool *need_kid);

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
	uint8_t app_msl;

	/* the key sets of the ISD first */
	find_keyset_keys(p, keys, &need_kic, &need_kid);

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
				if (!keys->kvn)
					keys->kvn = rec.kic_indication;
				need_kic = false;
			}
			if (need_kid && key_fits(rec.kid_indication, rec.kid_alg, rec.kid_len, p->kid_indication,
						 p->kid_alg, false)) {
				memcpy(keys->kid, rec.kid, rec.kid_len);
				keys->kid_len = rec.kid_len;
				keys->kid_alg = rec.kid_alg;
				keys->kvn = rec.kid_indication;
				need_kid = false;
			}
		}
		ss_memzero(&rec, sizeof(rec));
		ss_memzero(buf->data, buf->len);
		ss_buf_free(buf);
	}
	ss_path_reset(&path);

	/* the TAR of a toolkit application: its MSL (TS 102 226
	 * 8.2.1.3.2.2.1), the keys of the key sets */
	if (!have_msl && ss_cat_re_tar_msl(p->tar, &app_msl)) {
		*msl_ok = msl_met(p->spi1, app_msl);
		have_msl = true;
		if (!*msl_ok)
			SS_LOGP(SREMOTECMD, LERROR, "SPI1 %02x below the MSL %02x of the application\n", p->spi1,
				app_msl);
	}
	/* the TAR of a Supplementary Security Domain's AID: a cryptographic
	 * checksum at least (TS 102 226 8) */
	if (!have_msl && tar_sd(p->tar, &app_msl) >= 0) {
		*msl_ok = msl_met(p->spi1, MSL_CC);
		have_msl = true;
	}

	if (!have_msl || need_kic || need_kid) {
		SS_LOGP(SREMOTECMD, LERROR, "TAR %s or its keys unknown\n", ss_hexdump(p->tar, TAR_LEN));
		return false;
	}
	return true;
}

/* ------------------------------------------------------------------------
 * OTA key sets (ota_keyset.c): the key sets of the ISD for every TAR, looked
 * up before the keys in the TAR records of A004
 * ---------------------------------------------------------------------- */

/* KIc and KID from the key sets: the key set of the indication (any for
 * 0) whose key has the packet's algorithm */
static void find_keyset_keys(const struct packet *p, struct keys *keys, bool *need_kic, bool *need_kid)
{
	struct ss_ota_keyset ks;
	int n = ss_ota_keyset_records();
	size_t no;

	for (no = 1; n > 0 && no <= (size_t)n && (*need_kic || *need_kid); no++) {
		if (ss_ota_keyset_get(no, &ks) < 0 || ks.kvn == 0xFF)
			continue;
		if (*need_kic && key_fits(ks.kvn, ks.k[0].alg, ks.k[0].len, p->kic_indication, p->kic_alg, true)) {
			memcpy(keys->kic, ks.k[0].key, ks.k[0].len);
			keys->kic_len = ks.k[0].len;
			keys->kic_alg = ks.k[0].alg;
			keys->kvn = ks.kvn;
			*need_kic = false;
		}
		if (*need_kid && key_fits(ks.kvn, ks.k[1].alg, ks.k[1].len, p->kid_indication, p->kid_alg, false)) {
			memcpy(keys->kid, ks.k[1].key, ks.k[1].len);
			keys->kid_len = ks.k[1].len;
			keys->kid_alg = ks.k[1].alg;
			keys->kvn = ks.kvn;
			*need_kid = false;
		}
	}
	ss_memzero(&ks, sizeof(ks));
}

/* The key version of the packet whose commands run (for PUT KEY of a new
 * key set, TS 102 226 8.2.1.5.0) */
static uint8_t packet_kvn;

uint8_t ss_ota_packet_kvn(void)
{
	return packet_kvn;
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
/* ------------------------------------------------------------------------
 * Remote APDU scripts (TS 102 226 5)
 * ---------------------------------------------------------------------- */

/* Tags of TS 102 226 annex A (TS 101 220 7.2) */
#define TAG_CMD_SCRIPT_DEF 0xAA
#define TAG_CMD_SCRIPT_INDEF 0xAE
/* administration session triggering parameters of SCP81 (GP Amendment B
 * 3.7) */
#define TAG_ADMIN_TRIGGER 0x81
#define TAG_RSP_SCRIPT_DEF 0xAB
#define TAG_RSP_SCRIPT_INDEF 0xAF
#define TAG_C_APDU 0x22
#define TAG_R_APDU 0x23
#define TAG_IMMEDIATE_ACTION 0x81
#define TAG_ERROR_ACTION 0x82
#define TAG_SCRIPT_CHAINING 0x83
#define TAG_EXECUTED 0x80
#define TAG_IMMEDIATE_RSP 0x81
#define TAG_CHAINING_RSP 0x83
#define TAG_BAD_FORMAT 0x90

/* Bad format TLV error types (table 5.12) */
#define BAD_UNKNOWN_TAG 0x01
#define BAD_WRONG_LENGTH 0x02
#define BAD_NO_LENGTH 0x03

/* Immediate Action, referenced format (table 5.4) */
#define IA_SESSION_INDICATION 0x81
#define IA_EARLY_RESPONSE 0x82
#define IA_SUSPENSION_ERROR 0x01

/* Script Chaining values (table 5.9a) and results (table 5.16) */
#define CHAIN_FIRST 0x01
#define CHAIN_FIRST_KEEP 0x11
#define CHAIN_MORE 0x02
#define CHAIN_LAST 0x03
#define CHAIN_NO_PREVIOUS 0x01
#define CHAIN_NOT_SUPPORTED 0x02
#define CHAIN_UNABLE 0x03

/* Type of command of the proactive commands an action may issue (TS 102
 * 223 9.4) */
#define TOC_REFRESH 0x01
#define TOC_PLAY_TONE 0x20
#define TOC_DISPLAY_TEXT 0x21

/* EF.RMA (TS 102 222 7.2): DF.TELECOM/6F53 */
#define DF_TELECOM_FID 0x7F10
#define EF_RMA_FID 0x6F53

/* A command and the room for its response: data, SW */
#define TPDU_MAX (5 + 255)
#define RAPDU_MAX (256 + 2)

/* Response data of the expanded format: room for the templates around
 * one R-APDU as long as the compact format allows */
#define EXP_RSP_MAX (SCRIPT_RSP_MAX + 16)

/* The file system of a TAR (TS 102 226 7.2, 7.3): the RFM bindings of
 * file 3F00/A00E, records of TAR(3), AID length(1), AID(16), where no AID
 * is the UICC shared file system and an AID the ADF of that application
 * (TS 101 220 annex D gives the TARs 'B00000', 'B00120'..'B0012F' to the
 * UICC shared file system and 'B00001', 'B00020'..'B0011F',
 * 'B00140'..'B001FF' to ADFs, bound to an application by the card issuer).
 * Without the file, the earlier fixed binding: 'B00010'..'B0001F' to the
 * ADF of the USIM, other TARs to the UICC shared file system. */
#define RFM_FILE_FID 0xA00E
#define RFM_REC_LEN 20

/* 1 with *aid_len (0: UICC shared file system), 0 for a TAR the file does
 * not name (UICC shared file system), -1 without the file */
static int rfm_binding(const uint8_t *tar, uint8_t *aid, size_t *aid_len)
{
	struct ss_list path;
	struct ss_file *file;
	struct ss_buf *buf;
	size_t no, records;
	int rc = -1;

	*aid_len = 0;
	ss_fs_init(&path);
	if (ss_fs_select(&path, RFM_FILE_FID) == 0 && (file = ss_get_file_from_path(&path)) && file->fcp_file_descr &&
	    file->fcp_file_descr->record_len == RFM_REC_LEN) {
		rc = 0;
		records = file->fcp_file_descr->number_of_records;
		for (no = 1; no <= records && rc == 0; no++) {
			buf = ss_fs_read_file_record(&path, no);
			if (buf && buf->len == RFM_REC_LEN && memcmp(buf->data, tar, TAR_LEN) == 0 &&
			    (buf->data[3] == 0 || (buf->data[3] >= 5 && buf->data[3] <= 16))) {
				*aid_len = buf->data[3];
				memcpy(aid, buf->data + 4, *aid_len);
				rc = 1;
			}
			ss_buf_free(buf);
		}
	}
	ss_path_reset(&path);
	return rc;
}

static bool tar_is_usim_legacy(const uint8_t *tar)
{
	return tar[0] == 0xB0 && tar[1] == 0x00 && (tar[2] & 0xF0) == 0x10;
}

/* The Issuer Security Domain, receiving application of remote application
 * management: TAR '000000' (compact format) and 'B20100' (expanded format
 * or automatic detection), TS 101 220 annex D, TS 102 226 8 */
static bool tar_is_ram(const uint8_t *tar)
{
#ifdef CONFIG_DISABLE_GP
	(void)tar;
	return false;
#else
	return (tar[0] == 0x00 && tar[1] == 0x00 && tar[2] == 0x00) ||
	       (tar[0] == 0xB2 && tar[1] == 0x01 && tar[2] == 0x00);
#endif
}

/* The Supplementary Security Domain whose TAR it is (TS 102 226 10.2:
 * remote application management of it, the packet unwrapped by the ISD):
 * its registry record, -1 for none; its MSL to msl */
static int tar_sd(const uint8_t *tar, uint8_t *msl)
{
#ifdef CONFIG_DISABLE_GP
	(void)tar;
	*msl = 0;
	return -1;
#else
	return tar_is_ram(tar) ? -1 : ss_gp_sd_of_tar(tar, msl);
#endif
}

/* A TAR of remote application management: the ISD's or a Supplementary
 * Security Domain's */
static bool tar_is_admin(const uint8_t *tar)
{
	uint8_t msl;

	return tar_is_ram(tar) || tar_sd(tar, &msl) >= 0;
}

/* One TPDU on the context of the script: response data and SW to rsp
 * (RAPDU_MAX bytes); returns their length, at least the 2 of the SW */
static size_t tpdu(struct ss_context *ctx, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp)
{
	uint8_t req[TPDU_MAX], out[2 + RAPDU_MAX];
	size_t used = cmd_len, n;

	assert(cmd_len <= sizeof(req));
	memcpy(req, cmd, cmd_len);
	n = ss_transact(ctx, out, sizeof(out), req, &used);
	if (n < 2 || n > RAPDU_MAX) {
		/* no R-APDU: report a technical problem */
		rsp[0] = SS_SW_ERR_UNKNOWN >> 8;
		rsp[1] = SS_SW_ERR_UNKNOWN & 0xFF;
		return 2;
	}
	memcpy(rsp, out, n);
	return n;
}

/* The context the commands of a script run on: the file system as the TAR
 * says with the rights of ADM1, or the ISD selected for remote application
 * management, where the secured packet takes the place of a secure channel
 * session. It reports changed files to the main context. */
static struct ss_context *script_ctx_new(struct ss_context *main_ctx, const uint8_t *tar)
{
	struct ss_context *ctx = ss_new_reporting_ctx(main_ctx ? main_ctx->fs_chg_filelist : NULL);

	if (!ctx)
		return NULL;
	ss_reset(ctx);
	ctx->remote_parent = main_ctx;
	/* the MF, or the ADF of an ADF RFM application, is implicitly
	 * selected at the beginning of a command session (TS 102 226 7.2,
	 * 7.3) */
	ss_fs_select(&ctx->lchan.fs_path, 0x3F00);
	ss_uicc_lchan_pin_set(&ctx->lchan, SS_PIN_ADM1);
#ifndef CONFIG_DISABLE_GP
	{
		/* a Supplementary Security Domain: its command session, the
		 * ISD having unwrapped the packet */
		struct ss_applet_instance inst;
		uint8_t msl;
		int sd = tar_sd(tar, &msl);

		if (sd >= 0) {
			ss_free_ctx(ctx);
			if (ss_applet_registry_read((unsigned int)sd, &inst) != 1)
				return NULL;
			return ss_uicc_remote_cmd_sd_ctx(main_ctx, -1, inst.aid, inst.aid_len, true);
		}
	}
#endif
	if (!tar_is_ram(tar)) {
		uint8_t aid[16], cmd[5 + 16], rsp[RAPDU_MAX];
		size_t aid_len, n;
		int bound = rfm_binding(tar, aid, &aid_len);

		if (bound < 0 && tar_is_usim_legacy(tar)) {
			ss_fs_select(&ctx->lchan.fs_path, 0x7FF0);
		} else if (bound > 0 && aid_len) {
			/* the ADF, as SELECT by AID selects it */
			cmd[0] = 0x00;
			cmd[1] = 0xA4;
			cmd[2] = 0x04;
			cmd[3] = 0x0C;
			cmd[4] = (uint8_t)aid_len;
			memcpy(cmd + 5, aid, aid_len);
			n = tpdu(ctx, cmd, 5 + aid_len, rsp);
			if (rsp[n - 2] != 0x90 || rsp[n - 1] != 0x00) {
				SS_LOGP(SREMOTECMD, LERROR, "ADF of TAR %s not selectable\n", ss_hexdump(tar, TAR_LEN));
				ss_free_ctx(ctx);
				return NULL;
			}
		}
	}
#ifndef CONFIG_DISABLE_GP
	if (tar_is_ram(tar)) {
		static const uint8_t select_isd_hdr[] = { 0x00, 0xA4, 0x04, 0x00, sizeof(ss_gp_isd_aid) };
		uint8_t cmd[sizeof(select_isd_hdr) + sizeof(ss_gp_isd_aid)], rsp[RAPDU_MAX];
		size_t n;

		ctx->remote_admin = true;
		memcpy(cmd, select_isd_hdr, sizeof(select_isd_hdr));
		memcpy(cmd + sizeof(select_isd_hdr), ss_gp_isd_aid, sizeof(ss_gp_isd_aid));
		n = tpdu(ctx, cmd, sizeof(cmd), rsp);
		if (rsp[n - 2] != 0x61 && !(rsp[n - 2] == 0x90 && rsp[n - 1] == 0x00)) {
			SS_LOGP(SREMOTECMD, LERROR, "ISD not selectable for remote application management\n");
			ss_free_ctx(ctx);
			return NULL;
		}
	}
#endif
	return ctx;
}

/* Script chaining (TS 102 226 5.2.1.4, 7.0): the context at the end of a
 * script that asked for it waits in the main context for the next script
 * of the same TAR in this card session */
/* The context of an RFM chain that began with '11' is kept across a card
 * reset in EF A010 (TS 102 226 5.2.1.4, 7.1): the file context (current
 * file, active ADF, current record, tag pointer) and the PIN verification
 * status. Layout (lengths in bytes):
 *   magic "CHN" (3) | version (1) | TAR (3) | verified PINs (32) |
 *   current record (1) | depth (1) and FIDs (4 each) of the current file |
 *   depth and FIDs of the active ADF | tag pointer: operation (1), flags (1),
 *   tag, object offset, total, done, start of the last block (4 each) */
#define CHAIN_FID 0xA010
#define CHAIN_DEPTH 8
#define CHAIN_PATH_LEN (1 + 4 * CHAIN_DEPTH)
#define CHAIN_STATE_LEN (4 + TAR_LEN + 32 + 1 + 2 * CHAIN_PATH_LEN + 2 + 5 * 4)
#define CHAIN_TP_TAG_LIST 0x01
#define CHAIN_TP_COMPLETE 0x02
#define CHAIN_TP_LAST_ERROR 0x04
static const uint8_t chain_magic[4] = { 'C', 'H', 'N', 1 };

/* Select EF A010; returns its size, 0 if the profile has none */
static size_t chain_ef(struct ss_list *path)
{
	ss_fs_init(path);
	if (ss_fs_select(path, CHAIN_FID) < 0)
		return 0;
	return ss_storage_get_file_len(path);
}

static bool chain_ef_ready(void)
{
	struct ss_list path;
	size_t size = chain_ef(&path);

	ss_path_reset(&path);
	return size >= CHAIN_STATE_LEN;
}

static int chain_ef_write(const uint8_t *data, size_t len)
{
	struct ss_list path;
	size_t size = chain_ef(&path);
	int rc = -1;

	if (size >= len)
		rc = ss_storage_write_file(&path, data, 0, len) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

/* The stored state, NULL if there is none (for this TAR, if tar is set) */
static struct ss_buf *chain_ef_read(const uint8_t *tar)
{
	struct ss_list path;
	struct ss_buf *buf = NULL;
	size_t size = chain_ef(&path);

	if (size >= CHAIN_STATE_LEN)
		buf = ss_storage_read_file(&path, 0, CHAIN_STATE_LEN);
	ss_path_reset(&path);
	if (buf && (buf->len < CHAIN_STATE_LEN || memcmp(buf->data, chain_magic, sizeof(chain_magic)) != 0 ||
		    (tar && memcmp(buf->data + 4, tar, TAR_LEN) != 0))) {
		ss_memzero(buf->data, buf->len);
		ss_buf_free(buf);
		buf = NULL;
	}
	return buf;
}

/* Remove the stored state (of this TAR, if tar is set) */
static void chain_erase(const uint8_t *tar)
{
	static const uint8_t none[sizeof(chain_magic)] = { 0 };
	struct ss_buf *buf = chain_ef_read(tar);

	if (!buf)
		return;
	ss_memzero(buf->data, buf->len);
	ss_buf_free(buf);
	chain_ef_write(none, sizeof(none));
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

static uint32_t get32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int chain_put_path(uint8_t *out, const struct ss_list *path)
{
	uint32_t fids[CHAIN_DEPTH];
	int n = ss_uicc_lchan_path_fids(path, fids, CHAIN_DEPTH), i;

	if (n < 0)
		return -1;
	memset(out, 0, CHAIN_PATH_LEN);
	out[0] = (uint8_t)n;
	for (i = 0; i < n; i++)
		put32(out + 1 + 4 * i, fids[i]);
	return 0;
}

static void chain_get_path(const uint8_t *in, uint32_t *fids, size_t *n)
{
	size_t i;

	*n = in[0] > CHAIN_DEPTH ? CHAIN_DEPTH : in[0];
	for (i = 0; i < *n; i++)
		fids[i] = get32(in + 1 + 4 * i);
}

/* Write the context of the chain to EF A010 */
static int chain_store(const uint8_t *tar, const struct ss_context *ctx)
{
	const struct ss_lchan *lchan = &ctx->lchan;
	const struct ss_btlv_tag_pointer *tp = &lchan->btlv;
	uint8_t state[CHAIN_STATE_LEN];
	size_t pos = 0;
	int rc;

	memset(state, 0, sizeof(state));
	memcpy(state, chain_magic, sizeof(chain_magic));
	pos += sizeof(chain_magic);
	memcpy(state + pos, tar, TAR_LEN);
	pos += TAR_LEN;
	memcpy(state + pos, ctx->pin_state.verified, 32);
	pos += 32;
	state[pos++] = lchan->current_record;
	if (chain_put_path(state + pos, &lchan->fs_path) < 0 ||
	    chain_put_path(state + pos + CHAIN_PATH_LEN, &lchan->adf_path) < 0) {
		ss_memzero(state, sizeof(state));
		return -1;
	}
	pos += 2 * CHAIN_PATH_LEN;
	/* a tag pointer of another file than the current one is not kept */
	if (tp->op != SS_BTLV_OP_NONE && ss_fs_utils_path_equals(&lchan->fs_path, &tp->path)) {
		state[pos] = tp->op;
		state[pos + 1] = (tp->tag_list ? CHAIN_TP_TAG_LIST : 0) | (tp->complete ? CHAIN_TP_COMPLETE : 0) |
				 (tp->last_error ? CHAIN_TP_LAST_ERROR : 0);
		put32(state + pos + 2, tp->tag);
		put32(state + pos + 6, (uint32_t)tp->obj_off);
		put32(state + pos + 10, (uint32_t)tp->total);
		put32(state + pos + 14, (uint32_t)tp->done);
		put32(state + pos + 18, (uint32_t)tp->last_start);
	}
	rc = chain_ef_write(state, sizeof(state));
	ss_memzero(state, sizeof(state));
	return rc;
}

/* A new command session context from the state in EF A010, NULL if there is
 * none for the TAR or it cannot be restored */
static struct ss_context *chain_load(struct ss_context *main_ctx, const uint8_t *tar)
{
	uint32_t fs_fids[CHAIN_DEPTH], adf_fids[CHAIN_DEPTH];
	size_t fs_n, adf_n, pos = 4 + TAR_LEN;
	struct ss_btlv_tag_pointer *tp;
	struct ss_context *ctx = NULL;
	struct ss_buf *buf;
	const uint8_t *s;

	buf = chain_ef_read(tar);
	if (!buf)
		return NULL;
	s = buf->data;
	ctx = script_ctx_new(main_ctx, tar);
	if (!ctx)
		goto out;
	chain_get_path(s + pos + 33, fs_fids, &fs_n);
	chain_get_path(s + pos + 33 + CHAIN_PATH_LEN, adf_fids, &adf_n);
	if (ss_uicc_lchan_restore(ctx, 0, fs_fids, fs_n, adf_fids, adf_n, s[pos + 32]) < 0) {
		SS_LOGP(SREMOTECMD, LERROR, "chained context of TAR %02x%02x%02x cannot be restored\n", tar[0], tar[1],
			tar[2]);
		ss_free_ctx(ctx);
		ctx = NULL;
		goto out;
	}
	memcpy(ctx->pin_state.verified, s + pos, 32);
	pos += 33 + 2 * CHAIN_PATH_LEN;
	tp = &ctx->lchan.btlv;
	if (s[pos] != SS_BTLV_OP_NONE && ss_fs_utils_path_clone(&tp->path, &ctx->lchan.fs_path) == 0) {
		tp->op = s[pos];
		tp->tag_list = s[pos + 1] & CHAIN_TP_TAG_LIST;
		tp->complete = s[pos + 1] & CHAIN_TP_COMPLETE;
		tp->last_error = s[pos + 1] & CHAIN_TP_LAST_ERROR;
		tp->tag = get32(s + pos + 2);
		tp->obj_off = get32(s + pos + 6);
		tp->total = get32(s + pos + 10);
		tp->done = get32(s + pos + 14);
		tp->last_start = get32(s + pos + 18);
	}
	SS_LOGP(SREMOTECMD, LINFO, "chained context of TAR %02x%02x%02x restored after a reset\n", tar[0], tar[1],
		tar[2]);
out:
	ss_memzero(buf->data, buf->len);
	ss_buf_free(buf);
	return ctx;
}

static struct ss_context *chain_take(struct ss_context *main_ctx, const uint8_t *tar, bool *reset)
{
	struct ss_context *ctx;

	if (!main_ctx || !main_ctx->remote_chain || memcmp(main_ctx->remote_chain_tar, tar, TAR_LEN) != 0)
		return NULL;
	ctx = main_ctx->remote_chain;
	if (reset)
		*reset = main_ctx->remote_chain_reset;
	main_ctx->remote_chain = NULL;
	main_ctx->remote_chain_reset = false;
	return ctx;
}

/* End the chain of the TAR, also a chain kept across a reset */
static void chain_drop(struct ss_context *main_ctx, const uint8_t *tar)
{
	struct ss_context *ctx = chain_take(main_ctx, tar, NULL);

	if (ctx)
		ss_free_ctx(ctx);
	chain_erase(tar);
}

/* Keep the context for the next script; reset: also across a card reset */
static void chain_keep(struct ss_context *main_ctx, const uint8_t *tar, struct ss_context *ctx, bool reset)
{
	if (!main_ctx) {
		ss_free_ctx(ctx);
		return;
	}
	if (main_ctx->remote_chain)
		ss_free_ctx(main_ctx->remote_chain);
	main_ctx->remote_chain = ctx;
	main_ctx->remote_chain_reset = reset;
	memcpy(main_ctx->remote_chain_tar, tar, TAR_LEN);
	/* one chain at a time: a chain of another TAR ends */
	if (!reset || chain_store(tar, ctx) < 0)
		chain_erase(NULL);
}

/* The context established by INSTALL [for load] is kept over the scripts
 * of the compact format until the last LOAD (TS 102 226 8.2.1.4) */
static bool load_goes_on(struct ss_context *ctx, const uint8_t *tar)
{
#ifdef CONFIG_DISABLE_GP
	(void)ctx;
	(void)tar;
	return false;
#else
	return tar_is_admin(tar) && ss_gp_load_pending(ctx);
#endif
}

/* What a script left for the response */
struct script_result {
	/* response data length, 0 for no memory */
	size_t len;
	/* the script stopped at an error */
	bool error;
	/* the script waits for a PUSH command (main_ctx->ota_push) */
	bool push;
	/* the response has no data (an administration session trigger) */
	bool empty;
};

/* PUSH (TS 102 226 9.2): to the card's BIP agent, which answers later
 * (0) or refuses at once (a status word). Only a script of an SMS-PP
 * DOWNLOAD waits for it; one at a time. */
#define CLA_PUSH 0x80
#define INS_PUSH 0xEC
static uint16_t push_start(struct ss_context *main_ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t *rsp_len)
{
	*rsp_len = 0;
	if (len < 5 || (size_t)cmd[4] + 5 > len)
		return SS_SW_ERR_LENGTH;
	if (!main_ctx || !cur_env || cur_env->t != T_SMS_PP || !cur_env->originator || main_ctx->ota_push)
		return SS_SW_ERR_CONDITIONS;
	if (cmd[2] != 0x01 || cmd[3] < 0x01 || cmd[3] > 0x04)
		return SS_SW_ERR_P1P2_INCORRECT;
	return ss_bip_push(main_ctx, cur_env->p->tar, cmd[3], cmd + 5, cmd[4], rsp, rsp_len);
}

/* The commands of a compact script from cmds on: T=0 TPDUs one after the
 * other until the end, the first error or a PUSH that waits (*push).
 * out[0] counts the commands, out[1..2] has the SW of the last one and its
 * data follows; *rsp_len counts data and SW. */
static void compact_run(struct ss_context *main_ctx, struct ss_context *ctx, const uint8_t *tar, uint8_t **cmds,
			size_t *cmds_len, uint8_t *out, size_t out_size, size_t *rsp_len, bool *error, bool *push)
{
	size_t used;
	uint16_t sw;

	*push = false;
	/* shorter than a command header: leftover, not a command */
	while (*cmds_len >= 5) {
		out[0]++;
		/* SELECT would leave the ISD, which receives every command of
		 * remote application management (TS 102 226 8.1) */
		if (tar_is_admin(tar) && (*cmds)[1] == 0xA4) {
			*rsp_len = 2;
			out[1] = SS_SW_ERR_INS >> 8;
			out[2] = SS_SW_ERR_INS & 0xFF;
			*cmds_len = 0;
			*error = true;
			break;
		}
		if ((*cmds)[0] == CLA_PUSH && (*cmds)[1] == INS_PUSH) {
			size_t n;

			sw = push_start(main_ctx, *cmds, *cmds_len, out + 3, &n);
			used = *cmds_len >= 5 && (size_t)(*cmds)[4] + 5 <= *cmds_len ? (size_t)(*cmds)[4] + 5 :
										       *cmds_len;
			*cmds += used;
			*cmds_len -= used;
			if (!sw) {
				*push = true;
				return;
			}
			*rsp_len = 2 + n;
			out[1] = (uint8_t)(sw >> 8);
			out[2] = (uint8_t)sw;
			*error = true;
			break;
		}
		used = *cmds_len;
		/* the data goes behind count and SW, ss_transact() puts the
		 * SW at its end */
		*rsp_len = ss_transact(ctx, out + 3, out_size - 3, *cmds, &used);
		if (*rsp_len < 2) {
			/* no R-APDU at all: report a technical problem */
			*rsp_len = 2;
			out[1 + *rsp_len] = SS_SW_ERR_UNKNOWN >> 8;
			out[2 + *rsp_len] = SS_SW_ERR_UNKNOWN & 0xFF;
		}
		out[1] = out[1 + *rsp_len];
		out[2] = out[2 + *rsp_len];
		*cmds += used;
		*cmds_len -= used;
		sw = (uint16_t)(out[1] << 8 | out[2]);
		SS_LOGP(SREMOTECMD, LDEBUG, "remote command %u: %04x\n", out[0], sw);
		/* '9FXX' of the GSM interface: success, the response to fetch
		 * (TS 51.011 9.4.1, remote file management of the SIM) */
		if (!ss_sw_is_successful(sw) && (sw >> 8) != 0x9F) {
			*error = true;
			break;
		}
	}
	if (*cmds_len)
		SS_LOGP(SREMOTECMD, LINFO, "%zu bytes after the last remote command not run\n", *cmds_len);
}

/* The end of a compact script: its context goes, or waits for the next
 * script of a LOAD sequence */
static void compact_end(struct ss_context *main_ctx, struct ss_context *ctx, const uint8_t *tar)
{
	if (load_goes_on(ctx, tar))
		chain_keep(main_ctx, tar, ctx, false);
	else
		ss_free_ctx(ctx);
}

/* Keep a script that waits for a PUSH in main_ctx; false without memory */
static bool push_wait(struct ss_context *main_ctx, struct ss_context *ctx, const uint8_t *tar, const uint8_t *cmds,
		      size_t cmds_len, uint8_t count, const struct packet *p, const struct keys *keys,
		      const uint8_t *cntr, const struct ss_sms_addr *originator, uint8_t kvn)
{
	struct ss_ota_push *w = SS_ALLOC(*w);

	if (!w)
		return false;
	memset(w, 0, sizeof(*w));
	w->cmds = cmds_len ? SS_ALLOC_N(cmds_len) : NULL;
	if (cmds_len && !w->cmds) {
		SS_FREE(w);
		return false;
	}
	if (cmds_len)
		memcpy(w->cmds, cmds, cmds_len);
	w->cmds_len = cmds_len;
	w->ctx = ctx;
	memcpy(w->tar, tar, TAR_LEN);
	w->count = count;
	w->p = *p;
	w->keys = *keys;
	memcpy(w->cntr, cntr, CNTR_LEN);
	w->p.cntr_raw = w->cntr;
	w->originator = *originator;
	w->kvn = kvn;
	main_ctx->ota_push = w;
	return true;
}

static void exp_free(struct exp_run *r);

static void push_free(struct ss_ota_push *w)
{
	if (w->exp)
		exp_free(w->exp);
	if (w->script) {
		ss_memzero(w->script, w->script_len);
		SS_FREE(w->script);
	}
	if (w->ctx)
		ss_free_ctx(w->ctx);
	if (w->cmds) {
		ss_memzero(w->cmds, w->cmds_len);
		SS_FREE(w->cmds);
	}
	ss_memzero(w, sizeof(*w));
	SS_FREE(w);
}

void ss_uicc_remote_cmd_push_free(struct ss_context *main_ctx)
{
	if (main_ctx->ota_push) {
		push_free(main_ctx->ota_push);
		main_ctx->ota_push = NULL;
	}
}

/* Compact format (TS 102 226 5.1): T=0 TPDUs one after the other until the
 * end or the first error; the response is the number of commands, the SW
 * and data of the last one */
static struct script_result run_compact(struct ss_context *main_ctx, const uint8_t *tar, uint8_t *cmds, size_t cmds_len,
					uint8_t *out, size_t out_size)
{
	struct script_result res = { 0 };
	struct ss_context *ctx;
	size_t rsp_len = 0;
	bool push;

	/* a LOAD sequence of remote application management goes on from
	 * the script before (TS 102 226 8.2.1.4); otherwise not part of a
	 * chain, the script starts afresh */
	ctx = tar_is_admin(tar) ? chain_take(main_ctx, tar, NULL) : NULL;
	if (!ctx) {
		chain_drop(main_ctx, tar);
		ctx = script_ctx_new(main_ctx, tar);
	}
	if (!ctx)
		return res;

	out[0] = 0;
	out[1] = SS_SW_OK >> 8;
	out[2] = SS_SW_OK & 0xFF;
	rsp_len = 2;
	compact_run(main_ctx, ctx, tar, &cmds, &cmds_len, out, out_size, &rsp_len, &res.error, &push);
	if (push) {
		if (push_wait(main_ctx, ctx, tar, cmds, cmds_len, out[0], cur_env->p, cur_env->keys,
			      cur_env->p->cntr_raw, cur_env->originator, packet_kvn)) {
			res.push = true;
			res.len = 1;
			return res;
		}
		/* without memory the PUSH has no answer to wait for */
		ss_bip_cancel(main_ctx);
		out[1] = SS_SW_ERR_MEMORY >> 8;
		out[2] = SS_SW_ERR_MEMORY & 0xFF;
		rsp_len = 2;
		res.error = true;
	}
	compact_end(main_ctx, ctx, tar);
	/* count, SW and data (rsp_len counts data and SW) */
	res.len = rsp_len + 1;
	return res;
}

/* State of an expanded format script */
struct exp_run {
	struct ss_context *main_ctx, *ctx;
	const uint8_t *tar;
	bool indefinite;
	/* command TLVs executed so far */
	unsigned int count;
	/* R-APDU TLVs, Bad format TLV, or an action response */
	uint8_t body[EXP_RSP_MAX];
	size_t body_len;
	/* start of the last R-APDU TLV when only the last command's R-APDU
	 * is kept (case 1 and 3 commands of the definite coding), else
	 * SIZE_MAX */
	size_t tentative;
	/* the script began with a Script Chaining TLV, which asks to keep
	 * the context at the end */
	bool chained, keep;
	/* the chain began with '11' and is kept across a card reset */
	bool keep_reset;
	/* proactive session indication found */
	bool session_indication;
	/* a proactive session was ongoing when the script started */
	bool busy;
	/* the last Error Action TLV: v NULL for none or no action */
	const uint8_t *error_action;
	size_t error_action_len;
	/* a PUSH the script waits for (TS 102 226 9) */
	bool push;
	/* ctx is the caller's (an SCP81 command session of a security
	 * domain, GP Amendment B 3.6): kept, no chain, no SELECT */
	bool fixed;
	/* response sent early: the response as it was then */
	bool early;
	unsigned int early_count;
	uint8_t early_body[EXP_RSP_MAX];
	size_t early_body_len;
};

/* BER length (TS 101 220 7.1.2, 1 to 3 bytes) at s[*pos]; false when there
 * is none */
static bool ber_len(const uint8_t *s, size_t end, size_t *pos, size_t *len)
{
	uint8_t b;

	if (*pos >= end)
		return false;
	b = s[(*pos)++];
	if (b < 0x80) {
		*len = b;
		return true;
	}
	if (b == 0x81 && *pos + 1 <= end) {
		*len = s[*pos];
		*pos += 1;
		return true;
	}
	if (b == 0x82 && *pos + 2 <= end) {
		*len = (size_t)s[*pos] << 8 | s[*pos + 1];
		*pos += 2;
		return true;
	}
	return false;
}

/* Length field of a BER-TLV for len; returns its size */
static size_t ber_len_put(uint8_t *buf, size_t len)
{
	if (len < 0x80) {
		buf[0] = (uint8_t)len;
		return 1;
	}
	if (len <= 0xFF) {
		buf[0] = 0x81;
		buf[1] = (uint8_t)len;
		return 2;
	}
	buf[0] = 0x82;
	buf[1] = (uint8_t)(len >> 8);
	buf[2] = (uint8_t)len;
	return 3;
}

/* Room left in the response body; the templates around it are counted in
 * EXP_RSP_MAX */
static size_t body_room(const struct exp_run *r)
{
	return sizeof(r->body) - r->body_len;
}

static void body_drop_tentative(struct exp_run *r)
{
	if (r->tentative != SIZE_MAX) {
		r->body_len = r->tentative;
		r->tentative = SIZE_MAX;
	}
}

/* A TLV with a one byte value (Bad format, action responses) */
static void body_put_byte_tlv(struct exp_run *r, uint8_t tag, uint8_t value)
{
	if (body_room(r) < 3)
		r->body_len = sizeof(r->body) - 3;
	r->body[r->body_len++] = tag;
	r->body[r->body_len++] = 1;
	r->body[r->body_len++] = value;
}

/* A response as in tables 5.13 and 5.15: the number of executed command
 * TLVs and the one response TLV */
static void body_only(struct exp_run *r, uint8_t tag, uint8_t value)
{
	r->body_len = 0;
	r->tentative = SIZE_MAX;
	body_put_byte_tlv(r, tag, value);
}

/* Issue the proactive command of an action: tlvs are its COMPREHENSION-TLV
 * data objects. Only the commands of table 5.5 (immediate) or 5.9 (error)
 * are issued; others are not defined and so left out, and so are commands
 * while another proactive session is ongoing without the proactive session
 * indication. */
static void action_issue(struct exp_run *r, const uint8_t *tlvs, size_t len, bool immediate)
{
	size_t pos = 0, l, v;
	uint8_t toc = 0;
	bool found = false;

	if (!r->main_ctx || (r->busy && !r->session_indication)) {
		SS_LOGP(SREMOTECMD, LINFO, "proactive session ongoing, action left out\n");
		return;
	}
	/* the type of command from the command details */
	while (pos + 2 <= len && !found) {
		uint8_t tag = tlvs[pos++] & 0x7F;

		v = pos;
		if (!ber_len(tlvs, len, &v, &l) || l > len - v)
			break;
		if (tag == TS_101_220_IEI_CMD_DETAILS && l == 3) {
			toc = tlvs[v + 1];
			found = true;
		}
		pos = v + l;
	}
	if (!found || !(toc == TOC_DISPLAY_TEXT || toc == TOC_PLAY_TONE || (immediate && toc == TOC_REFRESH))) {
		SS_LOGP(SREMOTECMD, LINFO, "action with proactive command %02x left out\n", toc);
		return;
	}
	if (ss_proactive_put(r->main_ctx, NULL, tlvs, len) < 0)
		SS_LOGP(SREMOTECMD, LINFO, "proactive command of an action not issued\n");
}

/* An action referencing a record of EF.RMA: the record holds the length (a
 * BER length) and the COMPREHENSION-TLV data objects */
static void action_issue_record(struct exp_run *r, uint8_t record, bool immediate)
{
	struct ss_list path;
	struct ss_buf *buf = NULL;
	size_t pos = 0, len;

	ss_fs_init(&path);
	if (ss_fs_select(&path, DF_TELECOM_FID) == 0 && ss_fs_select(&path, EF_RMA_FID) == 0)
		buf = ss_fs_read_file_record(&path, record);
	if (!buf || !ber_len(buf->data, buf->len, &pos, &len) || len > buf->len - pos || len < 2)
		SS_LOGP(SREMOTECMD, LERROR, "EF.RMA record %u not usable\n", record);
	else
		action_issue(r, buf->data + pos, len, immediate);
	ss_buf_free(buf);
	ss_path_reset(&path);
}

static void action_run(struct exp_run *r, const uint8_t *v, size_t len, bool immediate)
{
	if (len == 1 && v[0] >= 0x01 && v[0] <= 0x7F)
		action_issue_record(r, v[0], immediate);
	else if (len > 1)
		action_issue(r, v, len, immediate);
}

/* Script Chaining TLV; false when the script ends with a chaining error */
static bool exp_chaining(struct exp_run *r, uint8_t value)
{
	/* the command session keeps its context across strings anyway */
	if (r->fixed)
		return true;
	switch (value) {
	case CHAIN_FIRST:
		chain_drop(r->main_ctx, r->tar);
		r->keep = true;
		return true;
	case CHAIN_MORE:
	case CHAIN_LAST:
		r->ctx = chain_take(r->main_ctx, r->tar, &r->keep_reset);
		/* after a reset: the context of a chain that began with '11' */
		if (!r->ctx && !tar_is_admin(r->tar)) {
			r->ctx = chain_load(r->main_ctx, r->tar);
			r->keep_reset = r->ctx != NULL;
		}
		if (!r->ctx) {
			body_only(r, TAG_CHAINING_RSP, CHAIN_NO_PREVIOUS);
			return false;
		}
		r->keep = value == CHAIN_MORE;
		return true;
	case CHAIN_FIRST_KEEP:
		/* keeping the context across a reset is for RFM only, and
		 * needs EF A010 */
		chain_drop(r->main_ctx, r->tar);
		if (tar_is_admin(r->tar)) {
			body_only(r, TAG_CHAINING_RSP, CHAIN_NOT_SUPPORTED);
			return false;
		}
		if (!chain_ef_ready()) {
			body_only(r, TAG_CHAINING_RSP, CHAIN_UNABLE);
			return false;
		}
		r->keep = true;
		r->keep_reset = true;
		return true;
	default:
		chain_drop(r->main_ctx, r->tar);
		body_only(r, TAG_CHAINING_RSP, CHAIN_UNABLE);
		return false;
	}
}

/* Run a C-APDU (TS 102 223 8.35: CLA INS P1 P2 [Lc data] [Le]); false when
 * the script ends here */
static bool exp_rapdu(struct exp_run *r, uint8_t *rsp, size_t n, bool has_le, size_t le);

static bool exp_capdu(struct exp_run *r, const uint8_t *v, size_t len, uint8_t *bad)
{
	uint8_t cmd[TPDU_MAX], rsp[RAPDU_MAX], gr[5], more[RAPDU_MAX];
	size_t lc = 0, le = 0, n, m, data_len;
	bool has_le = false;
	uint16_t sw;

	/* the R-APDU of the previous command without Le was not the last */
	body_drop_tentative(r);
	if (len < 4) {
		*bad = BAD_WRONG_LENGTH;
		return false;
	}
	if (len == 5) {
		has_le = true;
		le = v[4] ? v[4] : 256;
	} else if (len > 5) {
		lc = v[4];
		if (lc == 0 || (len != 5 + lc && len != 6 + lc)) {
			*bad = BAD_WRONG_LENGTH;
			return false;
		}
		if (len == 6 + lc) {
			has_le = true;
			le = v[5 + lc] ? v[5 + lc] : 256;
		}
	}
	/* R-APDU TLV of at least the SW must fit, else the command is not
	 * run */
	if (body_room(r) < 4) {
		r->count--;
		return false;
	}
	if (!r->ctx) {
		r->ctx = script_ctx_new(r->main_ctx, r->tar);
		if (!r->ctx) {
			r->count--;
			return false;
		}
	}

	memcpy(cmd, v, 4);
	cmd[4] = lc ? (uint8_t)lc : (has_le && lc == 0 ? v[4] : 0);
	memcpy(cmd + 5, v + 5, lc);
	if (v[0] == CLA_PUSH && v[1] == INS_PUSH) {
		/* PUSH: its result now, or the script waits for it */
		size_t k;

		sw = push_start(r->main_ctx, cmd, 5 + lc, rsp, &k);
		if (!sw) {
			r->push = true;
			return false;
		}
		rsp[k] = (uint8_t)(sw >> 8);
		rsp[k + 1] = (uint8_t)sw;
		return exp_rapdu(r, rsp, k + 2, false, 0);
	}
	if ((tar_is_admin(r->tar) || r->fixed) && v[1] == 0xA4) {
		/* SELECT would leave the ISD (TS 102 226 8.1), or the targeted
		 * security domain */
		rsp[0] = SS_SW_ERR_INS >> 8;
		rsp[1] = SS_SW_ERR_INS & 0xFF;
		n = 2;
	} else {
		n = tpdu(r->ctx, cmd, 5 + lc, rsp);
		/* case 2 with a wrong length: again with the length the card
		 * has */
		if (lc == 0 && has_le && rsp[n - 2] == 0x6C) {
			cmd[4] = rsp[n - 1];
			n = tpdu(r->ctx, cmd, 5, rsp);
		}
	}
	/* T=0: the response data of a case 4 command by GET RESPONSE; the
	 * expanded format has no GET RESPONSE of its own (5.2.1.1) */
	while (rsp[n - 2] == 0x61) {
		if (!has_le) {
			/* no response data wanted */
			rsp[0] = SS_SW_OK >> 8;
			rsp[1] = SS_SW_OK & 0xFF;
			n = 2;
			break;
		}
		gr[0] = v[0] & 0x80 ? 0x00 : (uint8_t)(v[0] & 0xF0);
		gr[1] = 0xC0;
		gr[2] = 0x00;
		gr[3] = 0x00;
		gr[4] = rsp[n - 1];
		m = tpdu(r->ctx, gr, sizeof(gr), more);
		data_len = n - 2;
		if (data_len + m > sizeof(rsp)) {
			m = sizeof(rsp) - data_len;
			more[m - 2] = 0x62;
			more[m - 1] = 0xF1;
		}
		memcpy(rsp + data_len, more, m);
		n = data_len + m;
	}
	return exp_rapdu(r, rsp, n, has_le, le);
}

/* The R-APDU TLV of a command (data and SW, n bytes in rsp, RAPDU_MAX
 * room); false when the script stops */
static bool exp_rapdu(struct exp_run *r, uint8_t *rsp, size_t n, bool has_le, size_t le)
{
	size_t data_len = n - 2, room, at;
	bool ok = true;
	uint16_t sw;

	if (has_le && le < data_len) {
		memmove(rsp + le, rsp + data_len, 2);
		data_len = le;
		n = le + 2;
	}
	sw = (uint16_t)(rsp[n - 2] << 8 | rsp[n - 1]);

	/* R-APDU TLV (TS 102 223 8.36): data and SW, truncated to the room
	 * with SW '62 F1', which ends the script */
	room = body_room(r);
	if (n + 4 > room) {
		data_len = room - 4 - 2;
		n = data_len + 2;
		rsp[n - 2] = 0x62;
		rsp[n - 1] = 0xF1;
		sw = 0x62F1;
		ok = false;
	}
	at = r->body_len;
	r->body[r->body_len++] = TAG_R_APDU;
	r->body_len += ber_len_put(r->body + r->body_len, n);
	memmove(r->body + r->body_len, rsp, data_len);
	r->body[r->body_len + data_len] = rsp[n - 2];
	r->body[r->body_len + data_len + 1] = rsp[n - 1];
	r->body_len += n;
	/* definite coding: the R-APDU of a command without Le only if it is
	 * the last one executed */
	r->tentative = !r->indefinite && !has_le ? at : SIZE_MAX;

	SS_LOGP(SREMOTECMD, LDEBUG, "remote command %u: %04x\n", r->count, sw);
	if (!ss_sw_is_successful(sw) && (sw >> 8) != 0x9F) {
		if (r->error_action)
			action_run(r, r->error_action, r->error_action_len, false);
		return false;
	}
	return ok;
}

/* The command TLVs of an expanded script from *pos to end; stops at the
 * end, an error (*bad, *go false) or a PUSH it waits for (r->push) */
static void exp_loop(struct exp_run *r, const uint8_t *s, size_t *posp, size_t end, uint8_t *badp, bool *gop)
{
	size_t pos = *posp, len, at;
	uint8_t tag, bad = 0;
	bool go = true;

	while (go && pos < end) {
		tag = s[pos];
		/* end of contents of the indefinite coding */
		if (r->indefinite && tag == 0x00 && pos + 1 < end && s[pos + 1] == 0x00)
			break;
		pos++;
		r->count++;
		if (!ber_len(s, end, &pos, &len)) {
			bad = BAD_NO_LENGTH;
			break;
		}
		if (len > end - pos) {
			bad = BAD_WRONG_LENGTH;
			break;
		}
		at = pos;
		pos += len;
		switch (tag) {
		case TAG_C_APDU:
		case TAG_C_APDU | 0x80:
			go = exp_capdu(r, s + at, len, &bad);
			break;
		case TAG_SCRIPT_CHAINING:
			/* only as the first command TLV */
			if (r->count != 1) {
				bad = BAD_UNKNOWN_TAG;
				go = false;
			} else if (len != 1) {
				bad = BAD_WRONG_LENGTH;
				go = false;
			} else {
				r->chained = true;
				go = exp_chaining(r, s[at]);
			}
			break;
		case TAG_IMMEDIATE_ACTION:
			if (len == 0) {
				bad = BAD_WRONG_LENGTH;
				go = false;
			} else if (len == 1 && s[at] == IA_SESSION_INDICATION) {
				/* first command TLV, or second after script
				 * chaining; the script is not suspended, so
				 * an ongoing session ends it */
				if (r->count == 1u + r->chained) {
					r->session_indication = true;
					if (r->busy) {
						body_only(r, TAG_IMMEDIATE_RSP, IA_SUSPENSION_ERROR);
						go = false;
					}
				}
			} else if (len == 1 && s[at] == IA_EARLY_RESPONSE) {
				if (!r->early) {
					r->early = true;
					r->early_count = r->count;
					memcpy(r->early_body, r->body, r->body_len);
					r->early_body_len = r->body_len;
				}
			} else {
				action_run(r, s + at, len, true);
			}
			break;
		case TAG_ERROR_ACTION:
			r->error_action = len ? s + at : NULL;
			r->error_action_len = len;
			break;
		default:
			bad = BAD_UNKNOWN_TAG;
			go = false;
			break;
		}
		if (bad)
			break;
	}
	*posp = pos;
	*badp = bad;
	*gop = go;
}

/* The end of an expanded script: the chain, the Response Scripting
 * template in out; its length */
static size_t exp_finish(struct exp_run *r, uint8_t bad, bool go, uint8_t *out, size_t out_size, bool *error)
{
	struct ss_context *main_ctx = r->main_ctx;
	const uint8_t *tar = r->tar;
	const uint8_t *body;
	size_t body_len, n;
	unsigned int count;

	if (bad) {
		if (!r->count)
			r->count = 1;
		body_drop_tentative(r);
		body_put_byte_tlv(r, TAG_BAD_FORMAT, bad);
		SS_LOGP(SREMOTECMD, LERROR, "bad format %02x in command TLV %u\n", bad, r->count);
	}
	*error = bad || go == false;

	/* the caller keeps its context */
	if (r->fixed) {
		r->ctx = NULL;
	} else if (r->ctx && r->chained && r->keep && !bad) {
		/* the context waits for the next script of a chain */
		chain_keep(main_ctx, tar, r->ctx, r->keep_reset);
	} else {
		if (r->ctx)
			ss_free_ctx(r->ctx);
		/* the last script, or a chain that ends with an error */
		if (r->chained)
			chain_erase(tar);
	}
	if (!r->chained && !r->fixed)
		chain_drop(main_ctx, tar);

	if (r->early) {
		count = r->early_count;
		body = r->early_body;
		body_len = r->early_body_len;
	} else {
		count = r->count;
		body = r->body;
		body_len = r->body_len;
	}

	/* the Response Scripting template */
	n = 0;
	if (r->indefinite) {
		assert(body_len + 4 <= out_size);
		out[n++] = TAG_RSP_SCRIPT_INDEF;
		out[n++] = 0x80;
		memcpy(out + n, body, body_len);
		n += body_len;
		out[n++] = 0x00;
		out[n++] = 0x00;
	} else {
		uint8_t cnt[4];
		size_t cnt_len = 0;

		/* the number as an integer of ISO/IEC 8825-1 */
		cnt[cnt_len++] = TAG_EXECUTED;
		if (count > 0x7F) {
			cnt[cnt_len++] = 2;
			cnt[cnt_len++] = (uint8_t)(count >> 8);
		} else {
			cnt[cnt_len++] = 1;
		}
		cnt[cnt_len++] = (uint8_t)count;
		assert(1 + 3 + cnt_len + body_len <= out_size);
		out[n++] = TAG_RSP_SCRIPT_DEF;
		n += ber_len_put(out + n, cnt_len + body_len);
		memcpy(out + n, cnt, cnt_len);
		n += cnt_len;
		memcpy(out + n, body, body_len);
		n += body_len;
	}
	return n;
}

static void exp_free(struct exp_run *r)
{
	if (r->ctx && !r->fixed)
		ss_free_ctx(r->ctx);
	ss_memzero(r, sizeof(*r));
	SS_FREE(r);
}

/* Keep an expanded script that waits for a PUSH in main_ctx: a copy of the
 * script, the place where it goes on; false without memory */
static bool exp_wait(struct exp_run *r, const uint8_t *s, size_t s_len, size_t pos, size_t end)
{
	struct ss_ota_push *w;

	if (!cur_env || !r->main_ctx)
		return false;
	w = SS_ALLOC(*w);
	if (!w)
		return false;
	memset(w, 0, sizeof(*w));
	w->script = SS_ALLOC_N(s_len);
	if (!w->script) {
		SS_FREE(w);
		return false;
	}
	memcpy(w->script, s, s_len);
	w->script_len = s_len;
	w->pos = pos;
	w->end = end;
	memcpy(w->tar, r->tar, TAR_LEN);
	r->tar = w->tar;
	if (r->error_action)
		r->error_action = w->script + (r->error_action - s);
	w->exp = r;
	w->p = *cur_env->p;
	memcpy(w->cntr, cur_env->p->cntr_raw, CNTR_LEN);
	w->p.cntr_raw = w->cntr;
	w->keys = *cur_env->keys;
	w->originator = *cur_env->originator;
	w->kvn = packet_kvn;
	r->main_ctx->ota_push = w;
	return true;
}

/* Expanded format (TS 102 226 5.2): a Command Scripting template of
 * command TLVs; the response is a Response Scripting template with the
 * same length coding */
static struct script_result run_expanded_ctx(struct ss_context *main_ctx, const uint8_t *tar, struct ss_context *fixed,
					     const uint8_t *s, size_t s_len, uint8_t *out, size_t out_size)
{
	struct script_result res = { 0 };
	struct exp_run *r = SS_ALLOC(struct exp_run);
	size_t pos = 1, end = s_len, len;
	uint8_t bad = 0;
	bool go = true;

	if (!r)
		return res;
	memset(r, 0, sizeof(*r));
	r->main_ctx = main_ctx;
	r->tar = tar;
	r->ctx = fixed;
	r->fixed = fixed != NULL;
	r->tentative = SIZE_MAX;
	r->indefinite = s[0] == TAG_CMD_SCRIPT_INDEF;
	r->busy = main_ctx && !ss_proactive_rts(main_ctx);

	if (r->indefinite) {
		if (s_len < 2 || s[1] != 0x80) {
			bad = BAD_NO_LENGTH;
			go = false;
		}
		pos = 2;
	} else if (!ber_len(s, s_len, &pos, &len)) {
		bad = BAD_NO_LENGTH;
		go = false;
	} else if (len > s_len - pos) {
		bad = BAD_WRONG_LENGTH;
		go = false;
	} else {
		end = pos + len;
	}
	if (go)
		exp_loop(r, s, &pos, end, &bad, &go);
	if (r->push) {
		if (exp_wait(r, s, s_len, pos, end)) {
			res.push = true;
			res.len = 1;
			return res;
		}
		/* without memory the PUSH has no answer to wait for */
		uint8_t rsp[2] = { SS_SW_ERR_MEMORY >> 8, SS_SW_ERR_MEMORY & 0xFF };

		ss_bip_cancel(main_ctx);
		r->push = false;
		go = exp_rapdu(r, rsp, sizeof(rsp), false, 0);
	}
	res.len = exp_finish(r, bad, go, out, out_size, &res.error);
	ss_memzero(r, sizeof(*r));
	SS_FREE(r);
	return res;
}

static struct script_result run_expanded(struct ss_context *main_ctx, const uint8_t *tar, const uint8_t *s,
					 size_t s_len, uint8_t *out, size_t out_size)
{
	return run_expanded_ctx(main_ctx, tar, NULL, s, s_len, out, out_size);
}

/* The administration session triggering parameters (tag '81', GP
 * Amendment B 3.7) to the TAR of the ISD or of a Supplementary Security
 * Domain: an SCP81 session of that security domain on the BIP channel; the
 * response packet has no data, with an error for a trigger that was not
 * taken */
static struct script_result run_trigger(struct ss_context *main_ctx, const uint8_t *tar, const uint8_t *s, size_t s_len)
{
	struct script_result res = { .empty = true };
	size_t pos = 1, len;
	uint16_t sw = SS_SW_ERR_DATA;
	uint8_t msl;

#ifndef CONFIG_DISABLE_GP
	if (!main_ctx)
		sw = SS_SW_ERR_CONDITIONS;
	else if (ber_len(s, s_len, &pos, &len) && len == s_len - pos)
		sw = ss_scp81_trigger(main_ctx, tar_sd(tar, &msl), s + pos, len, NULL);
#else
	(void)main_ctx;
	(void)tar;
	(void)msl;
	(void)s;
	(void)s_len;
	(void)pos;
	(void)len;
#endif
	if (sw)
		SS_LOGP(SREMOTECMD, LERROR, "administration session trigger not taken: %04x\n", sw);
	res.error = sw != 0;
	return res;
}

/* Automatic application data format detection (TS 102 226 5.3): b2b1 of
 * the first byte 00 is the CLA of the compact format, else the first byte
 * is the tag of the format: the Command Scripting template of the
 * expanded format, or for the ISD the administration session triggering
 * parameters of SCP81 (GP Amendment B 3.7) */
static struct script_result run_script(struct ss_context *main_ctx, const uint8_t *tar, uint8_t *script,
				       size_t script_len, uint8_t *out, size_t out_size)
{
	if (script_len && (script[0] == TAG_CMD_SCRIPT_DEF || script[0] == TAG_CMD_SCRIPT_INDEF))
		return run_expanded(main_ctx, tar, script, script_len, out, out_size);
	if (script_len && script[0] == TAG_ADMIN_TRIGGER && tar_is_admin(tar))
		return run_trigger(main_ctx, tar, script, script_len);
	return run_compact(main_ctx, tar, script, script_len, out, out_size);
}

/* The ISD's TAR of the expanded format */
static const uint8_t isd_tar_expanded[TAR_LEN] = { 0xB2, 0x01, 0x00 };

#ifndef CONFIG_DISABLE_GP
struct ss_context *ss_uicc_remote_cmd_sd_ctx(struct ss_context *main_ctx, int unwrap_rec, const uint8_t *aid,
					     size_t aid_len, bool sms)
{
	struct ss_context *ctx;
	uint8_t cmd[5 + 16], rsp[RAPDU_MAX];
	size_t n;
	int sc_rec, target;

	if (!aid_len || aid_len > 16)
		return NULL;
	target = ss_gp_scp81_target(unwrap_rec, aid, aid_len, sms, &sc_rec);
	if (target != SS_GP_TARGET_SELF && target != SS_GP_TARGET_TRUSTED && target != SS_GP_TARGET_ASSOCIATED_SC &&
	    target != SS_GP_TARGET_OWN_SC)
		return NULL;
	ctx = ss_new_reporting_ctx(main_ctx ? main_ctx->fs_chg_filelist : NULL);
	if (!ctx)
		return NULL;
	ss_reset(ctx);
	ctx->remote_parent = main_ctx;
	ss_fs_select(&ctx->lchan.fs_path, 0x3F00);
	ctx->remote_admin = target == SS_GP_TARGET_SELF || target == SS_GP_TARGET_TRUSTED;
	ctx->remote_sc = target == SS_GP_TARGET_ASSOCIATED_SC;
	ctx->remote_sc_rec = sc_rec;
	ctx->remote_unwrap = true;
	ctx->remote_unwrap_rec = unwrap_rec;
	cmd[0] = 0x00;
	cmd[1] = 0xA4;
	cmd[2] = 0x04;
	cmd[3] = 0x00;
	cmd[4] = (uint8_t)aid_len;
	memcpy(cmd + 5, aid, aid_len);
	n = tpdu(ctx, cmd, 5 + aid_len, rsp);
	if (rsp[n - 2] != 0x61 && !(rsp[n - 2] == 0x90 && rsp[n - 1] == 0x00)) {
		SS_LOGP(SREMOTECMD, LERROR, "security domain %s not selectable\n", ss_hexdump(aid, aid_len));
		ss_free_ctx(ctx);
		return NULL;
	}
	return ctx;
}
#endif

size_t ss_uicc_remote_cmd_run_http(struct ss_context *main_ctx, uint8_t kvn, struct ss_context *sd_ctx,
				   const uint8_t *script, size_t script_len, uint8_t *out, size_t out_size)
{
	struct script_result res;
	uint8_t *buf;

	if (!script_len || (script[0] != TAG_CMD_SCRIPT_DEF && script[0] != TAG_CMD_SCRIPT_INDEF))
		return 0;
	buf = SS_ALLOC_N(SCRIPT_RSP_MAX + 16);
	if (!buf)
		return 0;
	packet_kvn = kvn;
	res = run_expanded_ctx(main_ctx, isd_tar_expanded, sd_ctx, script, script_len, buf, SCRIPT_RSP_MAX + 16);
	packet_kvn = 0;
	ss_cat_re_remote_done(main_ctx);
	if (res.len > out_size)
		res.len = 0;
	if (res.len)
		memcpy(out, buf, res.len);
	ss_memzero(buf, SCRIPT_RSP_MAX + 16);
	SS_FREE(buf);
	return res.len;
}

/* The command packet identifier of a USSD string, the response packet
 * identifier (TS 31.115 6.1, 6.3) */
#define USSD_CPI 0x03
#define USSD_RPI 0x04
/* PFI: data formatted by TS 31.115 without CCF (annex A); a USSD string
 * of 160 bytes (6) */
#define USSD_PFI 0x01
#define USSD_RSP_MAX 160
/* The command and response packet identifiers on CAT_TP and TCP (TS 102
 * 225 6, 7) */
#define BIP_CPI 0x01
#define BIP_RPI 0x02

static size_t build_response(uint8_t *buf, size_t buf_size, size_t data_len, uint8_t rsc, const struct packet *p,
			     const struct keys *keys)
{
	/* where RPL and RHL are: UDHL, IEIa and IEIDLa, then RPL on two
	 * bytes (SMS); RPI and RPL on two (USSD); RPI and RPL as a BER length
	 * (CAT_TP, TCP). The data is at RSP_HDR_LEN + the checksum as the
	 * caller put it, moved d bytes down for a shorter header. */
	size_t cc_len = out_cc_len(p), rpl_at = p->ussd || p->bip ? 1 : 3, rpl_size = 2, rhl_at, hdr, d, data_at, len;
	size_t rpl;
	uint8_t pcntr = 0, cc[OTA_INTEGRITY_LEN];

	if (p->out_cipher)
		pcntr = ss_utils_ota_calc_pcnt(keys->kic_alg == ALG_AES ? AES_CBC : DES_CBC,
					       CNTR_LEN + 2 + cc_len + data_len);
	/* RHL, TAR, CNTR, PCNTR, RSC, checksum, data, padding */
	rpl = 1 + TAR_LEN + CNTR_LEN + 2 + cc_len + data_len + pcntr;
	if (p->bip)
		rpl_size = rpl < 0x80 ? 1 : rpl < 0x100 ? 2 : 3;
	rhl_at = rpl_at + rpl_size;
	hdr = rhl_at + 1 + TAR_LEN + CNTR_LEN + 2;
	d = RSP_HDR_LEN - hdr;
	data_at = hdr + cc_len;
	len = data_at + data_len + pcntr;
	assert(len <= buf_size && hdr <= RSP_HDR_LEN);
	if (data_len && d)
		memmove(buf + data_at, buf + data_at + d, data_len);
	/* padding octets of any value (TS 102 225 5.1.4): '00', as the
	 * response packets of TS 31.048 have them */
	if (pcntr)
		memset(buf + data_at + data_len, 0, pcntr);

	if (p->ussd) {
		buf[0] = USSD_RPI;
	} else if (p->bip) {
		buf[0] = BIP_RPI;
	} else {
		buf[0] = 0x02;
		buf[1] = IEI_RPI;
		buf[2] = 0x00;
	}
	if (rpl_size == 2 && !p->bip) {
		buf[rpl_at] = (uint8_t)(rpl >> 8);
		buf[rpl_at + 1] = (uint8_t)rpl;
	} else {
		ber_len_put(buf + rpl_at, rpl);
	}
	buf[rhl_at] = (uint8_t)(CHL_BASE - 3 + cc_len);
	memcpy(buf + rhl_at + 1, p->tar, TAR_LEN);
	memcpy(buf + rhl_at + 1 + TAR_LEN, p->cntr_raw, CNTR_LEN);
	buf[rhl_at + 1 + TAR_LEN + CNTR_LEN] = pcntr;
	buf[rhl_at + 2 + TAR_LEN + CNTR_LEN] = rsc;

	if (p->out_int != INT_NONE) {
		if (integrity(p->out_int, p, keys, cc, buf, hdr, buf + data_at, data_len + pcntr) < 0)
			goto fail;
		memcpy(buf + hdr, cc, cc_len);
	}
	/* CNTR to the end */
	if (p->out_cipher && cipher(keys, buf + rhl_at + 1 + TAR_LEN, len - (rhl_at + 1 + TAR_LEN), false) < 0)
		goto fail;
	return len;

fail:
	memset(buf, 0, buf_size);
	return 0;
}

/* Answer with a response packet: in the response to the envelope, or by
 * SMS-SUBMIT or SEND USSD (then the envelope's response says so with RSC
 * '0B' or '0C', the packet goes to *sms_response). msg is the packet,
 * which is handed over or freed. Returns the status word of the
 * envelope. */
static int deliver_response(struct ss_buf *msg, const struct packet *p, const struct keys *keys, size_t *response_len,
			    uint8_t *response, struct ss_buf **sms_response)
{
	uint8_t notice[RSP_HDR_LEN + OTA_INTEGRITY_LEN + AES_BLOCKSIZE];
	size_t len;

	/* on CAT_TP or TCP the response packet goes back the same way */
	if (p->bip) {
		if (msg->len > *response_len) {
			ss_buf_free(msg);
			*response_len = 0;
			return SS_SW_ERR_MEMORY;
		}
		memcpy(response, msg->data, msg->len);
		*response_len = msg->len;
		ss_buf_free(msg);
		return 0;
	}
	if (p->ussd) {
		/* the USSD string of the answer: PFI, the response packet of
		 * up to 159 bytes (TS 31.115 6.3, 6.4, annex A) */
		if (1 + msg->len <= *response_len && 1 + msg->len <= USSD_RSP_MAX) {
			response[0] = USSD_PFI;
			memcpy(response + 1, msg->data, msg->len);
			*response_len = 1 + msg->len;
			ss_buf_free(msg);
			return 0;
		}
		/* a longer one goes by SEND USSD (6.4), the answer is the
		 * notice with RSC '0C' */
		*sms_response = msg;
		len = build_response(notice, sizeof(notice), 0, RSC_WILL_SEND_USSD, p, keys);
		if (len + 1 > *response_len)
			len = 0;
		if (len) {
			response[0] = USSD_PFI;
			memcpy(response + 1, notice, len);
			len++;
		}
		*response_len = len;
		return 0;
	}
	if (!p->por_by_submit && msg->len <= *response_len) {
		memcpy(response, msg->data, msg->len);
		*response_len = msg->len;
		ss_buf_free(msg);
		return 0;
	}
	*sms_response = msg;
	/* PoR asked for by SMS-SUBMIT: it goes by SEND SHORT MESSAGE alone;
	 * one too large for the SMS-DELIVER-REPORT goes there too, announced
	 * there with the status '0B' (TS 31.115 4.1) */
	if (p->por_by_submit) {
		*response_len = 0;
		return 0;
	}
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
	int rc;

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
	rc = deliver_response(msg, p, keys, response_len, response, sms_response);
	/* a response packet with an error in the SMS-DELIVER-REPORT: the
	 * warning with the data, an RP-ERROR (TS 31.111 7.1.1.2) */
	if (rc == 0 && *response_len && !p->ussd && !p->por_by_submit)
		rc = RC_ERROR_RESPONSE;
	return rc;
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
		/* CPL to PCNTR (now in clear) as received, then data and
		 * padding */
		uint8_t hdr[sizeof(p->pre) + CMD_CLEAR_LEN + CMD_SECURED_HDR_LEN];
		size_t hl = p->pre_len + CMD_CLEAR_LEN - 2 + CMD_SECURED_HDR_LEN;

		memcpy(hdr, p->pre, p->pre_len);
		memcpy(hdr + p->pre_len, pkt + 2, CMD_CLEAR_LEN - 2 + CMD_SECURED_HDR_LEN);
		if (integrity(p->in_int, p, keys, cc, hdr, hl, *script, *script_len) < 0 ||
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

/* a response packet goes back */
static bool answered(enum transport t)
{
	return t == T_SMS_PP || t == T_USSD || t == T_BIP;
}

/* The ENVELOPE of a formatted event (TS 31.130 6.2): the one being
 * processed, with the SMS TPDU (TP-UDL on one octet, the command packet
 * header in the user data header) or the Cell Broadcast page holding the
 * command packet in clear. NULL when there is none. */
static uint8_t *formatted_env(struct ss_context *main_ctx, enum transport t, const uint8_t *pkt, size_t pkt_len,
			      size_t *env_len)
{
	bool cb = t == T_CB, ussd = t == T_USSD;
	uint8_t tag = cb ? 0x0C : ussd ? 0x0A : 0x0B;
	const uint8_t *env = main_ctx ? main_ctx->cat_re.env : NULL, *v;
	size_t len = main_ctx ? main_ctx->cat_re.env_len : 0, l, size, obj_len;
	uint8_t *obj, *out;
	struct ss_sm_hdr hdr;
	int hl;

	if (!env || !ss_tk_find_tlv(env, len, tag, &v, &l))
		return NULL;
	if (ussd) {
		/* DCS, PFI and the CCF of the last string, then the CPI and
		 * the packet in clear */
		if (l < 2)
			return NULL;
		hl = (v[1] & 0x04) ? 5 : 2;
		if ((size_t)hl > l)
			return NULL;
		obj_len = (size_t)hl + 1 + pkt_len;
		obj = SS_ALLOC_N(obj_len);
		size = len + obj_len + 4;
		out = obj ? SS_ALLOC_N(size) : NULL;
		if (!out) {
			SS_FREE(obj);
			return NULL;
		}
		memcpy(obj, v, (size_t)hl);
		obj[hl] = USSD_CPI;
		memcpy(obj + hl + 1, pkt, pkt_len);
		*env_len = ss_cat_re_env_replace(out, size, env, len, tag, obj, obj_len);
		ss_memzero(obj, obj_len);
		SS_FREE(obj);
		if (!*env_len) {
			SS_FREE(out);
			return NULL;
		}
		return out;
	}
	if (cb) {
		if (l < 6)
			return NULL;
		hl = 6;
	} else {
		hl = ss_sms_hdr_decode(&hdr, v, l);
		if (hl < 1)
			return NULL;
	}
	obj_len = (size_t)hl + (cb ? 0 : 3) + pkt_len;
	obj = SS_ALLOC_N(obj_len);
	size = len + obj_len + 4;
	out = obj ? SS_ALLOC_N(size) : NULL;
	if (!out) {
		SS_FREE(obj);
		return NULL;
	}
	memcpy(obj, v, (size_t)hl);
	if (cb) {
		memcpy(obj + hl, pkt, pkt_len);
	} else {
		/* TP-UDHI, TP-UDL, then UDHL, IEI '70', IEIDL 0 (TS 31.115
		 * 4.2) */
		obj[0] |= 0x40;
		obj[hl - 1] = (uint8_t)(3 + pkt_len > 0xFF ? 0xFF : 3 + pkt_len);
		obj[hl] = 0x02;
		obj[hl + 1] = 0x70;
		obj[hl + 2] = 0x00;
		memcpy(obj + hl + 3, pkt, pkt_len);
	}
	*env_len = ss_cat_re_env_replace(out, size, env, len, cb ? 0x0C : 0x0B, obj, obj_len);
	ss_memzero(obj, obj_len);
	SS_FREE(obj);
	if (!*env_len) {
		SS_FREE(out);
		return NULL;
	}
	return out;
}

/* The command packet for the TAR of a toolkit application: the
 * application posts the additional response data */
static struct script_result run_app(struct ss_context *main_ctx, enum transport t, const uint8_t *pkt, size_t pkt_len,
				    const uint8_t *tar, const uint8_t *data, size_t data_len, uint8_t *rsp,
				    size_t rsp_size)
{
	struct script_result res = { .len = 0, .error = false };
	size_t env_len = 0, len = rsp_size;
	uint8_t *env = formatted_env(main_ctx, t, pkt, pkt_len, &env_len);
	int event = t == T_CB	   ? SS_TK_EVENT_FORMATTED_SMS_CB :
		    t == T_SMS_UPD ? SS_TK_EVENT_FORMATTED_SMS_PP_UPD :
		    t == T_USSD	   ? SS_TK_EVENT_FORMATTED_USSD :
				     SS_TK_EVENT_FORMATTED_SMS_PP_ENV;

	if (main_ctx)
		ss_cat_re_formatted(main_ctx, event, tar, env, env_len, data, data_len, rsp, &len);
	else
		len = 0;
	res.len = len;
	if (env) {
		ss_memzero(env, env_len);
		SS_FREE(env);
	}
	return res;
}

static int receive(size_t cmd_packet_len, uint8_t *cmd_packet, size_t *response_len, uint8_t *response,
		   struct ss_buf **sms_response, struct ss_context *main_ctx, enum transport t, const uint8_t *pre,
		   uint8_t pre_len, const struct ss_sms_addr *originator)
{
	struct packet p;
	struct keys keys;
	struct ss_list cntr_path;
	struct ss_buf *msg;
	struct script_result res = { .len = 0, .error = false };
	uint8_t *script = NULL, rsc, app_msl;
	size_t script_len = 0, cntr_record, data_at;
	uint64_t cntr = 0;
	bool app = false;
	int rc;

	memset(&keys, 0, sizeof(keys));
	memset(&p, 0, sizeof(p));
	ss_fs_init(&cntr_path);

	p.ussd = t == T_USSD;
	p.bip = t == T_BIP;
	/* what the checksum covers before CHL: the CPL, after the CPI of a
	 * USSD string, or as the caller had it (CAT_TP, TCP) */
	if (pre) {
		memcpy(p.pre, pre, pre_len);
		p.pre_len = pre_len;
	} else if (cmd_packet_len >= 2) {
		if (p.ussd)
			p.pre[p.pre_len++] = USSD_CPI;
		p.pre[p.pre_len++] = cmd_packet[0];
		p.pre[p.pre_len++] = cmd_packet[1];
	}
	rc = open_packet(&p, &keys, cmd_packet, cmd_packet_len, &script, &script_len, &rsc);
	if (rc)
		goto out;
	/* remote application management needs a cryptographic checksum
	 * whatever the MSL says (TS 102 226 8) */
	if (rsc == RSC_POR_OK && tar_is_admin(p.tar) && p.in_int != INT_CC)
		rsc = RSC_INSUFFICIENT_SECURITY;
	if (rsc != RSC_POR_OK) {
		rc = !answered(t) ? 0 : answer_error(rsc, &p, &keys, response_len, response, sms_response);
		goto out;
	}

	/* a counter is kept for the counter modes that check it; without
	 * them the counter field is ignored (TS 102 225 5.1.4) */
	cntr = 0;
	cntr_record = 0;
	if (p.cntr_mode == CNTR_HIGHER || p.cntr_mode == CNTR_ONE_HIGHER) {
		cntr_record = find_cntr(&p, &cntr_path, &cntr);
		if (!cntr_record) {
			rc = SS_SW_WARN_UNCHANGED;
			goto out;
		}
	}
	/* the packet met the MSL of the TAR (a checksum proved the sender, or
	 * the MSL asks for none): a counter out of range is reported */
	rsc = check_cntr(&p, &cntr);
	if (rsc != RSC_POR_OK) {
		rc = answered(t) ? answer_error(rsc, &p, &keys, response_len, response, sms_response) :
				   SS_SW_WARN_UNCHANGED;
		goto out;
	}
	if (cntr_record && store_cntr(&cntr_path, cntr_record, cntr) < 0) {
		rc = SS_SW_WARN_UNCHANGED;
		goto out;
	}

	msg = ss_buf_alloc(RSP_PACKET_MAX);
	if (!msg) {
		rc = SS_SW_ERR_MEMORY;
		goto out;
	}
	data_at = RSP_HDR_LEN + out_cc_len(&p);
	if (t != T_BIP && !tar_is_admin(p.tar) && ss_cat_re_tar_msl(p.tar, &app_msl)) {
		/* a toolkit application (TS 31.130 6.2) */
		res = run_app(main_ctx, t, cmd_packet, cmd_packet_len, p.tar, script, script_len, msg->data + data_at,
			      SCRIPT_RSP_MAX);
		app = true;
	} else if (t == T_SMS_UPD) {
		/* by EF.SMS only for toolkit applications */
		SS_LOGP(SREMOTECMD, LERROR, "TAR %s by EF.SMS: no application\n", ss_hexdump(p.tar, TAR_LEN));
	} else {
		struct push_env env = { .t = t, .p = &p, .keys = &keys, .originator = originator };

		packet_kvn = keys.kvn;
		cur_env = &env;
		res = run_script(main_ctx, p.tar, script, script_len, msg->data + data_at, SCRIPT_RSP_MAX + 16);
		cur_env = NULL;
		packet_kvn = 0;
		/* EVENT_REMOTE_FILE_UPDATE for the files the command string
		 * updated */
		if (main_ctx)
			ss_cat_re_remote_done(main_ctx);
	}
	/* no response packet for a Cell Broadcast message (TS 31.115 5.3)
	 * or a message stored in EF.SMS */
	if (!answered(t)) {
		ss_buf_free(msg);
		*response_len = 0;
		rc = 0;
		goto out;
	}
	/* a script waiting for a PUSH: its response packet goes by
	 * SMS-SUBMIT when it is done; the SMS-DELIVER-REPORT announces it
	 * with '0B' if no SMS-SUBMIT was asked for */
	if (res.push) {
		size_t room = *response_len;

		ss_buf_free(msg);
		*response_len = 0;
		rc = 0;
		if (p.por != POR_NONE && !p.por_by_submit) {
			msg = ss_buf_alloc(RSP_HDR_LEN + OTA_INTEGRITY_LEN + AES_BLOCKSIZE);
			if (!msg) {
				rc = SS_SW_ERR_MEMORY;
				goto out;
			}
			msg->len = build_response(msg->data, msg->len, 0, RSC_WILL_SMS_SUBMIT, &p, &keys);
			if (msg->len && msg->len <= room) {
				memcpy(response, msg->data, msg->len);
				*response_len = msg->len;
			}
			ss_buf_free(msg);
		}
		goto out;
	}
	if (!res.len && !app && !res.empty) {
		ss_buf_free(msg);
		rc = SS_SW_ERR_MEMORY;
		goto out;
	}

	/* PoR not wanted, or only for errors and the last command succeeded:
	 * nothing to report */
	if (p.por == POR_NONE || (p.por == POR_ON_ERROR && !res.error)) {
		ss_buf_free(msg);
		*response_len = 0;
		rc = 0;
		goto out;
	}
	msg->len = build_response(msg->data, msg->len, res.len, RSC_POR_OK, &p, &keys);
	if (!msg->len) {
		ss_buf_free(msg);
		rc = SS_SW_WARN_UNCHANGED;
		goto out;
	}
	rc = deliver_response(msg, &p, &keys, response_len, response, sms_response);

out:
	/* nothing in the response unless it is a response packet */
	if (rc == RC_ERROR_RESPONSE)
		rc = SS_SW_WARN_UNCHANGED;
	else if (rc != 0)
		*response_len = 0;
	ss_path_reset(&cntr_path);
	ss_memzero(&keys, sizeof(keys));
	return rc;
}

int ss_uicc_remote_cmd_receive(size_t cmd_packet_len, uint8_t *cmd_packet, size_t *response_len, uint8_t *response,
			       struct ss_buf **sms_response, struct ss_context *main_ctx,
			       const struct ss_sms_addr *originator)
{
	int rc = receive(cmd_packet_len, cmd_packet, response_len, response, sms_response, main_ctx, T_SMS_PP, NULL, 0,
			 originator);

	/* a packet discarded without a response packet: no further action
	 * (TS 102 225 4.1, rules 2, 4 and 5; TS 31.048 5.2) */
	if ((rc == SS_SW_WARN_UNCHANGED || rc == SS_SW_ERR_LENGTH) && !*response_len)
		rc = 0;
	return rc;
}

int ss_uicc_remote_cmd_receive_ussd(size_t um_len, uint8_t *um, size_t *response_len, uint8_t *response,
				    struct ss_buf **ussd_response, struct ss_context *main_ctx)
{
	*ussd_response = NULL;
	if (um_len < 1 || um[0] != USSD_CPI) {
		*response_len = 0;
		return SS_SW_ERR_DATA;
	}
	return receive(um_len - 1, um + 1, response_len, response, ussd_response, main_ctx, T_USSD, NULL, 0, NULL);
}

void ss_uicc_remote_cmd_receive_cb(size_t cmd_packet_len, uint8_t *cmd_packet, struct ss_context *main_ctx)
{
	uint8_t response[1];
	size_t response_len = 0;

	receive(cmd_packet_len, cmd_packet, &response_len, response, NULL, main_ctx, T_CB, NULL, 0, NULL);
}

void ss_uicc_remote_cmd_receive_upd(size_t cmd_packet_len, uint8_t *cmd_packet, struct ss_context *main_ctx)
{
	uint8_t response[1];
	size_t response_len = 0;

	receive(cmd_packet_len, cmd_packet, &response_len, response, NULL, main_ctx, T_SMS_UPD, NULL, 0, NULL);
}

/* An expanded script goes on after its PUSH: the PUSH's R-APDU TLV, the
 * commands after it, the response packet by SMS-SUBMIT */
static void exp_push_done(struct ss_context *main_ctx, struct ss_ota_push *w, struct ss_buf *msg, uint16_t sw,
			  const uint8_t *data, size_t len)
{
	struct exp_run *r = w->exp;
	uint8_t rsp[RAPDU_MAX];
	uint8_t bad = 0;
	size_t n;
	bool go, error = false;

	r->push = false;
	if (len > sizeof(rsp) - 2)
		len = sizeof(rsp) - 2;
	if (len)
		memcpy(rsp, data, len);
	rsp[len] = (uint8_t)(sw >> 8);
	rsp[len + 1] = (uint8_t)sw;
	go = exp_rapdu(r, rsp, len + 2, false, 0);
	if (go) {
		struct push_env env = { .t = T_SMS_PP, .p = &w->p, .keys = &w->keys, .originator = &w->originator };

		packet_kvn = w->kvn;
		cur_env = &env;
		exp_loop(r, w->script, &w->pos, w->end, &bad, &go);
		cur_env = NULL;
		packet_kvn = 0;
		ss_cat_re_remote_done(main_ctx);
		if (r->push) {
			/* the next PUSH */
			main_ctx->ota_push = w;
			ss_buf_free(msg);
			return;
		}
	}
	n = exp_finish(r, bad, go, msg->data + RSP_HDR_LEN + out_cc_len(&w->p), SCRIPT_RSP_MAX + 16, &error);
	w->exp = NULL;
	ss_memzero(r, sizeof(*r));
	SS_FREE(r);
	if (w->p.por == POR_ALWAYS || (w->p.por == POR_ON_ERROR && error)) {
		msg->len = build_response(msg->data, msg->len, n, RSC_POR_OK, &w->p, &w->keys);
		if (msg->len)
			ss_uicc_sms_rx_send_response(main_ctx, &w->originator, msg);
	}
	ss_buf_free(msg);
	push_free(w);
}

void ss_uicc_remote_cmd_push_done(struct ss_context *main_ctx, uint16_t sw, const uint8_t *data, size_t len)
{
	struct ss_ota_push *w = main_ctx->ota_push;
	struct ss_buf *msg;
	uint8_t *out, *cmds;
	size_t rsp_len, cmds_len;
	bool error = false, push = false;

	if (!w)
		return;
	main_ctx->ota_push = NULL;
	msg = ss_buf_alloc(RSP_PACKET_MAX);
	if (!msg) {
		push_free(w);
		return;
	}
	if (w->exp) {
		exp_push_done(main_ctx, w, msg, sw, data, len);
		return;
	}
	/* the PUSH's status word and additional response data (9.2) */
	out = msg->data + RSP_HDR_LEN + out_cc_len(&w->p);
	out[0] = w->count;
	out[1] = (uint8_t)(sw >> 8);
	out[2] = (uint8_t)sw;
	if (len > SCRIPT_RSP_MAX - 3 - 2)
		len = SCRIPT_RSP_MAX - 3 - 2;
	if (len)
		memcpy(out + 3, data, len);
	rsp_len = len + 2;
	cmds = w->cmds;
	cmds_len = w->cmds_len;
	if (ss_sw_is_successful(sw)) {
		/* the commands after it */
		struct push_env env = { .t = T_SMS_PP, .p = &w->p, .keys = &w->keys, .originator = &w->originator };

		packet_kvn = w->kvn;
		cur_env = &env;
		compact_run(main_ctx, w->ctx, w->tar, &cmds, &cmds_len, out, SCRIPT_RSP_MAX, &rsp_len, &error, &push);
		cur_env = NULL;
		packet_kvn = 0;
		ss_cat_re_remote_done(main_ctx);
		if (push) {
			if (push_wait(main_ctx, w->ctx, w->tar, cmds, cmds_len, out[0], &w->p, &w->keys, w->cntr,
				      &w->originator, w->kvn)) {
				w->ctx = NULL;
				push_free(w);
				ss_buf_free(msg);
				return;
			}
			ss_bip_cancel(main_ctx);
			out[1] = SS_SW_ERR_MEMORY >> 8;
			out[2] = SS_SW_ERR_MEMORY & 0xFF;
			rsp_len = 2;
			error = true;
		}
	} else {
		error = true;
	}
	compact_end(main_ctx, w->ctx, w->tar);
	w->ctx = NULL;
	/* the response packet by SMS-SUBMIT, if the PoR is wanted */
	if (w->p.por == POR_ALWAYS || (w->p.por == POR_ON_ERROR && error)) {
		msg->len = build_response(msg->data, msg->len, rsp_len + 1, RSC_POR_OK, &w->p, &w->keys);
		if (msg->len)
			ss_uicc_sms_rx_send_response(main_ctx, &w->originator, msg);
	}
	ss_buf_free(msg);
	push_free(w);
}

size_t ss_uicc_remote_cmd_receive_bip(struct ss_context *main_ctx, const uint8_t *pkt, size_t len, uint8_t *rsp,
				      size_t rsp_max, const uint8_t *tar)
{
	size_t pos = 1, cpl = 0, rsp_len = rsp_max;
	uint8_t *buf;

	/* CPI '01', CPL as a BER length, then CHL to the end (TS 102 225 6) */
	if (len < 2 || pkt[0] != BIP_CPI || !ber_len(pkt, len, &pos, &cpl) || pos + cpl != len || cpl > 0xFFFF ||
	    cpl < CMD_CLEAR_LEN - 2) {
		SS_LOGP(SREMOTECMD, LERROR, "no command packet on the BIP channel\n");
		return 0;
	}
	/* the application of the CAT_TP port: its TAR only (CHL, SPI,
	 * KIc and KID before it) */
	if (tar && memcmp(pkt + pos + CMD_TAR - 2, tar, TAR_LEN)) {
		SS_LOGP(SREMOTECMD, LERROR, "TAR %s on the CAT_TP port of TAR %s, discarded\n",
			ss_hexdump(pkt + pos + CMD_TAR - 2, TAR_LEN), ss_hexdump(tar, TAR_LEN));
		return 0;
	}
	/* as an SM has it: CPL on two bytes */
	buf = SS_ALLOC_N(2 + cpl);
	if (!buf)
		return 0;
	buf[0] = (uint8_t)(cpl >> 8);
	buf[1] = (uint8_t)cpl;
	memcpy(buf + 2, pkt + pos, cpl);
	receive(2 + cpl, buf, &rsp_len, rsp, NULL, main_ctx, T_BIP, pkt, (uint8_t)pos, NULL);
	ss_memzero(buf, 2 + cpl);
	SS_FREE(buf);
	return rsp_len;
}
