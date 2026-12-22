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
 * Supported: no security, AES-CMAC checksum (KID '.2') and AES-CBC
 * ciphering (KIc '.2') in any combination; the four counter modes; PoR not
 * required, required, or on error only, by SMS-DELIVER-REPORT or
 * SMS-SUBMIT. Redundancy check and digital signature are refused.
 *
 * Keys and the minimum security level per TAR: file 3F00/A004, records of
 *   TAR(3) MSL(1) KIc indication(1) KID indication(1) KIc(16) KID(16)
 * The first record of the TAR gives the MSL. A key is taken from the first
 * record of the TAR whose indication equals the one of the packet (any
 * record when the packet says 0); an indication 'FF' never matches.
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
#define SPI1_INTEGRITY_CC 0x02
#define SPI1_CIPHER 0x04
#define SPI1_CNTR_SHIFT 3
/* SPI2 */
#define SPI2_POR 0x03
#define SPI2_INTEGRITY 0x0C
#define SPI2_INTEGRITY_CC 0x08
#define SPI2_CIPHER 0x10
#define SPI2_SUBMIT 0x20

/* Algorithm nibble of KIc and KID: AES (b2b1 '10'), CBC resp. CMAC mode
 * (b4b3 '00') */
#define KEY_ALG_AES 0x02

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

struct key_record {
	uint8_t tar[TAR_LEN];
	uint8_t msl;
	uint8_t kic_indication;
	uint8_t kid_indication;
	uint8_t kic[OTA_KEY_LEN];
	uint8_t kid[OTA_KEY_LEN];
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
	bool in_cc;
	enum cntr_mode cntr_mode;
	enum por_mode por;
	bool out_cipher;
	bool out_cc;
	bool por_by_submit;
	uint8_t kic_indication;
	uint8_t kid_indication;
	uint8_t tar[TAR_LEN];
	/* the CNTR as received, copied into the response */
	const uint8_t *cntr_raw;
	uint64_t cntr;
	uint8_t pcntr;
};

struct keys {
	uint8_t kic[OTA_KEY_LEN];
	uint8_t kid[OTA_KEY_LEN];
};

static size_t in_cc_len(const struct packet *p)
{
	return p->in_cc ? OTA_INTEGRITY_LEN : 0;
}

static size_t out_cc_len(const struct packet *p)
{
	return p->out_cc ? OTA_INTEGRITY_LEN : 0;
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
	if ((spi1 & SPI1_INTEGRITY) != 0 && (spi1 & SPI1_INTEGRITY) != SPI1_INTEGRITY_CC) {
		SS_LOGP(SREMOTECMD, LERROR, "SPI1 %02x: only a cryptographic checksum is supported\n", spi1);
		return SS_SW_WARN_UNCHANGED;
	}
	p->in_cc = (spi1 & SPI1_INTEGRITY) == SPI1_INTEGRITY_CC;
	p->in_cipher = spi1 & SPI1_CIPHER;
	p->cntr_mode = (enum cntr_mode)((spi1 >> SPI1_CNTR_SHIFT) & 0x03);

	if ((spi2 & SPI2_POR) == 0x03 ||
	    ((spi2 & SPI2_INTEGRITY) != 0 && (spi2 & SPI2_INTEGRITY) != SPI2_INTEGRITY_CC)) {
		SS_LOGP(SREMOTECMD, LERROR, "SPI2 %02x not supported\n", spi2);
		return SS_SW_WARN_UNCHANGED;
	}
	p->por = (enum por_mode)(spi2 & SPI2_POR);
	p->out_cc = (spi2 & SPI2_INTEGRITY) == SPI2_INTEGRITY_CC;
	p->out_cipher = spi2 & SPI2_CIPHER;
	p->por_by_submit = spi2 & SPI2_SUBMIT;

	if (pkt[CMD_CHL] != CHL_BASE + in_cc_len(p)) {
		SS_LOGP(SREMOTECMD, LERROR, "CHL %u does not fit SPI1 %02x\n", pkt[CMD_CHL], spi1);
		return SS_SW_WARN_UNCHANGED;
	}
	if ((p->in_cipher || p->out_cipher) && (pkt[CMD_KIC] & 0x0F) != KEY_ALG_AES) {
		SS_LOGP(SREMOTECMD, LERROR, "KIc %02x: only AES-CBC is supported\n", pkt[CMD_KIC]);
		return SS_SW_WARN_UNCHANGED;
	}
	if ((p->in_cc || p->out_cc || p->in_cipher || p->out_cipher) && (pkt[CMD_KID] & 0x0F) != KEY_ALG_AES) {
		SS_LOGP(SREMOTECMD, LERROR, "KID %02x: only AES-CMAC is supported\n", pkt[CMD_KID]);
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

/* Look up the MSL and the keys the packet needs; false when the TAR or a
 * needed key is unknown. The keys are found also when the MSL is not met,
 * so that an authenticated sender can be told. */
static bool find_keys(const struct packet *p, struct keys *keys, bool *msl_ok)
{
	bool need_kic = p->in_cipher || p->out_cipher;
	bool need_kid = p->in_cc || p->out_cc;
	bool have_msl = false;
	struct ss_buf *buf;
	struct ss_file *file;
	struct ss_list path;
	struct key_record *rec;
	size_t no, records = 0;

	ss_fs_init(&path);
	if (ss_fs_select(&path, KEY_FILE_FID) == 0 && (file = ss_get_file_from_path(&path)) && file->fcp_file_descr)
		records = file->fcp_file_descr->number_of_records;

	for (no = 1; no <= records && !(have_msl && !need_kic && !need_kid); no++) {
		buf = ss_fs_read_file_record(&path, no);
		if (!buf)
			break;
		rec = (struct key_record *)buf->data;
		if (buf->len == sizeof(*rec) && memcmp(rec->tar, p->tar, TAR_LEN) == 0) {
			if (!have_msl) {
				*msl_ok = msl_met(p->spi1, rec->msl);
				have_msl = true;
				if (!*msl_ok)
					SS_LOGP(SREMOTECMD, LERROR, "SPI1 %02x below the MSL %02x of the TAR\n",
						p->spi1, rec->msl);
			}
			if (need_kic && indication_matches(rec->kic_indication, p->kic_indication)) {
				memcpy(keys->kic, rec->kic, OTA_KEY_LEN);
				need_kic = false;
			}
			if (need_kid && indication_matches(rec->kid_indication, p->kid_indication)) {
				memcpy(keys->kid, rec->kid, OTA_KEY_LEN);
				need_kid = false;
			}
		} else if (buf->len != sizeof(*rec)) {
			SS_LOGP(SREMOTECMD, LERROR, "key file record %zu has %zu bytes\n", no, buf->len);
			no = records;
		}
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
		pcntr = ss_utils_ota_calc_pcnt(AES_CBC, CNTR_LEN + 2 + cc_len + data_len);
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

	if (p->out_cc) {
		if (ss_utils_ota_calc_cc(cc, cc_len, (uint8_t *)keys->kid, OTA_KEY_LEN, AES_CMAC, buf, RSP_HDR_LEN,
					 buf + data_at, data_len + pcntr) < 0)
			goto fail;
		memcpy(buf + RSP_HDR_LEN, cc, cc_len);
	}
	if (p->out_cipher) {
		/* CNTR to the end */
		if ((len - RSP_CNTR) % AES_BLOCKSIZE != 0)
			goto fail;
		ss_utils_aes_encrypt(buf + RSP_CNTR, len - RSP_CNTR, keys->kic, OTA_KEY_LEN);
	}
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
	if (!msl_ok && !p->in_cc)
		return SS_SW_WARN_UNCHANGED;

	if (p->in_cipher) {
		if (sec_len % AES_BLOCKSIZE != 0) {
			SS_LOGP(SREMOTECMD, LERROR, "ciphered part of %zu bytes is no whole blocks\n", sec_len);
			return SS_SW_WARN_UNCHANGED;
		}
		ss_utils_aes_decrypt(sec, sec_len, keys->kic, OTA_KEY_LEN);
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

	if (p->in_cc) {
		/* CPL to PCNTR (16 bytes, now in clear), then data and padding */
		if (ss_utils_ota_calc_cc(cc, cc_len, keys->kid, OTA_KEY_LEN, AES_CMAC, pkt,
					 CMD_CLEAR_LEN + CMD_SECURED_HDR_LEN, *script, *script_len) < 0 ||
		    ss_ct_memcmp(cc, sec + CMD_SECURED_HDR_LEN, cc_len) != 0) {
			SS_LOGP(SREMOTECMD, LERROR, "cryptographic checksum wrong\n");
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
		rc = p.in_cc ? answer_error(rsc, &p, &keys, response_len, response, sms_response) :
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
