/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Issuer Security Domain (GlobalPlatform Card Specification v2.3.1, chapters
 * 7, 9 and 11) with Secure Channel Protocol '03' (Amendment D) and '02'
 * (annex E, option '35'):
 *
 * - INITIALIZE UPDATE / EXTERNAL AUTHENTICATE open a secure channel session;
 *   the key set named by P1 decides the protocol: an AES key set SCP03 at
 *   security level '00', '01', '03', '11', '13' or '33', a DES key set SCP02
 *   at '00', '01', '03', '10', '11' or '13'. The session belongs to the
 *   logical channel. Once
 *   a level with C-MAC is set, every command must carry secure messaging; a
 *   missing or wrong C-MAC closes the session ('6982').
 * - SCP02 R-MAC (E.4.5): from EXTERNAL AUTHENTICATE in each response, or
 *   an R-MAC session of BEGIN R-MAC SESSION (in each response or only in
 *   the one of END R-MAC SESSION); errors are in the chain but carry none.
 * - GET DATA: card recognition data ('66'), key information template
 *   ('E0'), sequence counter ('C1').
 * - Card content management, only in a session with C-MAC: GET STATUS (TLV
 *   format), PUT KEY (AES key sets for SCP03 with KVN '30'..'3F', DES key
 *   sets for SCP02 with KVN '20'..'2F'; keys encrypted with the DEK of
 *   SCP03 or the DEK session key of SCP02), INSTALL
 *   [for load], [for install], [for make selectable], LOAD (passed to the
 *   load file handler, see applet.h), DELETE and SET STATUS.
 *
 * Persistent data lives in proprietary EFs under the MF that only ADM can
 * read or update: the card life cycle state (A006), the registry of
 * applications (A007, see applet.c) and the key sets (A008).
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include "fcp.h"
#include "applet.h"
#include "cat_re.h"
#include "fileview_int.h"
#include "context.h"
#include "uicc_lchan.h"
#include "apdu.h"
#include "fs.h"
#include "scp02.h"
#include "scp03.h"
#include "crypto/ss_aes.h"
#include "crypto/ss_des.h"
#include "crypto/ss_sha1.h"
#include "crypto/ss_sha256.h"
#include "crypto/ss_ecdsa.h"
#include "crypto/ss_hash.h"
#include "crypto/ss_rsa.h"
#include "sw.h"
#include "utils.h"
#include "ota_keyset.h"
#include "gp_casd.h"
#include "gp_ecc.h"
#include "gp_scp11.h"
#ifndef CONFIG_DISABLE_SMS
#include "uicc_remote_cmd.h"
#endif

/* Instructions (GP Card Specification v2.3.1 chapter 11, the command
 * message table of each command) */
#define INS_DELETE 0xE4
#define INS_EXTERNAL_AUTHENTICATE 0x82
#define INS_GET_DATA 0xCA
#define INS_GET_STATUS 0xF2
#define INS_INITIALIZE_UPDATE 0x50
#define INS_INSTALL 0xE6
#define INS_LOAD 0xE8
#define INS_PUT_KEY 0xD8
#define INS_SET_STATUS 0xF0
#define INS_STORE_DATA 0xE2
#define INS_BEGIN_RMAC 0x7A
#define INS_END_RMAC 0x78
#define INS_PSO 0x2A
#define INS_INTERNAL_AUTHENTICATE 0x88

#define SW_AUTH_FAILED 0x6300
#define SW_MORE_DATA 0x6310
#define SW_ALGORITHM_NOT_SUPPORTED 0x9484
#define SW_INVALID_KCV 0x9485

/* Key types AES and DES (table 11-16) and the key identifiers of a key set */
#define KEY_TYPE_AES 0x88
#define KEY_TYPE_DES 0x80
#define KID_ENC 0x01

/* Key version numbers of SCP03 key sets (Amendment D 7.2.2) and of SCP02
 * key sets (GlobalPlatform UICC Configuration) */
#define KVN_MIN 0x30
#define KVN_MAX 0x3F
#define KVN_SCP02_MIN 0x20
#define KVN_SCP02_MAX 0x2F

/* key_len of a DES key set for SCP02: this bit and the key length */
#define KEYSET_DES 0x80
#define KEYSET_PSK 0x40
/* KVNs of PSK TLS key sets */
#define KVN_PSK_MIN 0x40
#define KVN_PSK_MAX 0x4F
#define KEY_TYPE_PSK 0x85
/* Delegated Management: the token verification key and the receipt
 * generation key of the ISD (KVN '70' and '71', KID 1, as the GlobalPlatform
 * UICC Configuration has them), a key set of one key: key_len with these
 * bits and the length, the key in enc, its type in mac[0] */
#define KVN_TOKEN 0x70
#define KVN_RECEIPT 0x71
#define KEYSET_ONE 0xC0
/* the confirmation counter and the Issuer Identification Number of the
 * ISD (internal EF a029): counter (2), IIN length (1), IIN (16) */
#define DM_FID 0xA029
#define DM_LEN 19
#define TAG_CRT_DS 0xB6
#define TAG_TOKEN_ID 0x93
#define TAG_DELETE_TOKEN 0x9E
#define TAG_LOAD_FILE_DATA_BLOCK 0xC4
#define TAG_DAP_BLOCK 0xE2

/* Plain response data is kept short enough to fit the response buffer after
 * R-ENCRYPTION padding (up to 16 bytes) and the R-MAC (8 bytes). */
#define RSP_PLAIN_MAX 200

/* Privileges of the ISD (table 6-1): security domain, DAP verification,
 * delegated management, card lock, card terminate, card reset, CVM
 * management, mandated DAP; trusted path, authorized management, token
 * verification, global delete, global lock, global registry, final
 * application; receipt generation */
const uint8_t ss_gp_isd_privileges[3] = { 0x9E, 0xFE, 0x80 };

/* Card recognition data (GP Card Specification v2.3.1 H.2): GlobalPlatform
 * 2.3.1, card identification scheme, SCP03 with i = '70' */
static const uint8_t card_recognition_data[] = {
	0x73,
	0x49,
	/* OID of the card recognition data */
	0x06,
	0x07,
	0x2A,
	0x86,
	0x48,
	0x86,
	0xFC,
	0x6B,
	0x01,
	/* card management type and version */
	0x60,
	0x0C,
	0x06,
	0x0A,
	0x2A,
	0x86,
	0x48,
	0x86,
	0xFC,
	0x6B,
	0x02,
	0x02,
	0x03,
	0x01,
	/* card identification scheme */
	0x63,
	0x09,
	0x06,
	0x07,
	0x2A,
	0x86,
	0x48,
	0x86,
	0xFC,
	0x6B,
	0x03,
	/* secure channel protocol and its implementation options */
	0x64,
	0x0B,
	0x06,
	0x09,
	0x2A,
	0x86,
	0x48,
	0x86,
	0xFC,
	0x6B,
	0x04,
	0x03,
	SCP03_I_PARAM,
	0x64,
	0x0B,
	0x06,
	0x09,
	0x2A,
	0x86,
	0x48,
	0x86,
	0xFC,
	0x6B,
	0x04,
	0x02,
	SCP02_I,
	/* SCP11 (GP Amendment F 4.2): SCP11a, SCP11b, certificate chains */
	0x64,
	0x0B,
	0x06,
	0x09,
	0x2A,
	0x86,
	0x48,
	0x86,
	0xFC,
	0x6B,
	0x04,
	0x11,
	SS_GP_SCP11_I,
};

/*! Record of the key set EF (SS_GP_KEYS_FID). A record with key_len 0 or
 *  0xFF is free. */
struct keyset_rec {
	uint8_t kvn;
	uint8_t key_len;
	uint8_t seq[3];
	uint8_t enc[SCP03_KEY_MAX];
	uint8_t mac[SCP03_KEY_MAX];
	uint8_t dek[SCP03_KEY_MAX];
} __attribute__((packed));

/*! A security domain: the ISD (rec -1) or a Supplementary Security Domain,
 *  record rec of the registry */
struct sd_ref {
	int rec;
	uint8_t aid[SS_APPLET_AID_MAX];
	uint8_t aid_len;
	uint8_t privileges[3];
	uint8_t lifecycle;
};

/*! Record of the key sets of the Supplementary Security Domains
 *  (SS_GP_SD_KEYS_FID): the AID of the security domain and a key set; free
 *  with aid_len 0 or 'FF' */
struct sd_keyset_rec {
	uint8_t aid_len;
	uint8_t aid[SS_APPLET_AID_MAX];
	struct keyset_rec ks;
} __attribute__((packed));

/*! Record of the security domains of load files (SS_GP_ELF_SD_FID): the
 *  load file and its security domain (without a record the ISD); free with
 *  elf_len 0 or 'FF' */
struct elf_sd_rec {
	uint8_t elf_len;
	uint8_t elf[SS_APPLET_AID_MAX];
	uint8_t sd_len;
	uint8_t sd[SS_APPLET_AID_MAX];
} __attribute__((packed));

/* The administration session parameters of SCP81 of the security domains
 * (GP Amendment B 3.7.1): records of 200 bytes; record 1 the ISD's, the
 * TLV '85' (FF after it, all FF for none); the next ones those of
 * Supplementary Security Domains, the length of the AID (FF: free), the
 * AID (16 bytes), the TLV '85' */
#define FID_ADMIN_PARAMS 0xA022
#define ADMIN_PARAMS_LEN 200
#define ADMIN_AID_LEN 17
#define TAG_ADMIN_PARAMS 0x85

/* The longest data field of a chain of INSTALL commands (11.5.2.1) */
#define INSTALL_DATA_MAX 1024

/*! State of a security domain on one logical channel */
struct isd_session {
	/* the security domain whose keys and privileges the session has */
	struct sd_ref sd;
	/* the secure channel runs on the keys of sc_sd, its associated
	 * security domain (an SCP81 command session, GP Amendment B 3.3.3.2
	 * rule 1b), not on those of sd */
	bool sc_other;
	struct sd_ref sc_sd;
	/* the security domain that unwraps the SCP81 session the commands
	 * come in (the ISD outside one) */
	struct sd_ref unwrap_sd;
	struct ss_scp03_session scp;
	struct ss_scp02_session scp02;
	/* the SCP02 session runs on this OTA key set (EF A00F), 0 for none */
	uint8_t ota_kvn;
	/* key set record of the session */
	int key_rec;
	/* GET STATUS [next occurrence] */
	bool status_pending;
	uint8_t status_p1;
	unsigned int status_next;
	/* LOAD after INSTALL [for load]: the load file and its security
	 * domain */
	bool load_pending;
	uint8_t load_next_block;
	uint8_t load_elf[SS_APPLET_AID_MAX];
	uint8_t load_elf_len;
	struct sd_ref load_sd;
	/* the command came by remote application management (TS 102 226 8),
	 * not in a secure channel session */
	bool remote;
	/* PUT KEY by remote application management: the static DEK is a
	 * Triple DES key (else AES); Triple DES in CBC mode (the DEK of a PSK
	 * TLS key set in an SCP81 session), else ECB */
	bool dek_des, dek_cbc;
	/* STORE DATA goes to this application after INSTALL [for
	 * personalization], until its last block */
	bool perso;
	uint8_t perso_aid[SS_APPLET_AID_MAX];
	uint8_t perso_aid_len;
	/* the key set that STORE DATA loads into a security domain (11.11.4):
	 * the keys received so far (b1 KID 1 to b3 KID 3) */
	struct keyset_rec store_ks;
	uint8_t store_mask;
	/* the TLV '85' of the administration session parameters across
	 * STORE DATA commands (GP Amendment B 3.7.1): what came so far, its
	 * whole length, the block number of the next command */
	uint8_t admin_buf[ADMIN_PARAMS_LEN + 3];
	size_t admin_len, admin_total;
	uint8_t admin_block;
	/* the command comes from a Supplementary Security Domain with the
	 * Delegated Management privilege: it needs a token */
	bool dm;
	/* a delegated load: the Load File Data Block Hash of INSTALL [for
	 * load], the hash of the Load File Data Block so far (SHA-1 or
	 * SHA-256 by the length of the LFDBH), the walk through the Load
	 * File's TLVs, the token identifier for the receipt */
	bool load_dm;
	uint8_t lfdbh[SS_SHA256_LEN], lfdbh_len;
	struct ss_sha1_ctx lf_sha1;
	struct ss_sha256_ctx lf_sha256;
	uint8_t lf_hdr[5];
	size_t lf_hdr_len, lf_left;
	bool lf_in_c4, lf_seen_c4;
	uint8_t load_token_id[16], load_token_id_len;
	/* SCP11 (Amendment F): the OCE certificates of PERFORM SECURITY
	 * OPERATION; the session ('a' SCP11a, 'b' SCP11b, 0 none), its Current
	 * Security Level (with ANY_AUTHENTICATED or AUTHENTICATED) and S-DEK;
	 * STORE DATA of an SCP11 object over several blocks */
	struct ss_gp_scp11_pso pso;
	char scp11;
	uint8_t scp11_level;
	uint8_t scp11_dek[SCP03_KEY_MAX];
	uint8_t *s11_buf;
	size_t s11_len;
	uint8_t s11_block;
	/* STORE DATA in the DGI format with a DGI split over commands
	 * (11.11.2.3): its tag, its value so far, its whole length */
	uint8_t *dgi_buf;
	uint16_t dgi_tag;
	size_t dgi_have, dgi_need;
	/* Amendment A Scenario #2.B: the key attributes of DGI '00A6' until
	 * the Secure Channel Keys of its DGI '8010' (3.5.3) */
	bool kat;
	uint8_t kat_kvn, kat_type, kat_len, kat_seq[3];
	/* the parts of SK.CASD.CT that DGI '00B9' announced (b1 DGI '8121'
	 * to b5 '8125') and their lengths */
	uint8_t casd_parts, casd_part_len[5];
	/* a chain of INSTALL commands (P1 b8, 11.5.2.1): the data so far and
	 * the P1 and P2 of its commands */
	uint8_t *chain_buf;
	size_t chain_len;
	uint8_t chain_ins, chain_p1, chain_p2;
	/* the combined INSTALL [for load, install and make selectable]
	 * (11.5.2.2): begun ('01'), its load file loaded; the P1, P2 and data
	 * (up to the Load Token) of the first command for the token (C.4.7) */
	bool combined, combined_loaded;
	/* the combined process ends unauthorized: its load file goes after the
	 * command (whose changes may be rolled back) */
	bool combined_drop;
	uint8_t *comb_buf;
	size_t comb_len;
	uint8_t comb_p1, comb_p2;
};

/* ------------------------------------------------------------------------
 * Persistent data
 * ---------------------------------------------------------------------- */

/* Select a proprietary EF; returns its number of records or -1 */
static int ef_path(struct ss_list *path, uint32_t fid, size_t rec_len)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, fid) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || file->fcp_file_descr->record_len != rec_len)
		return -1;
	return file->fcp_file_descr->number_of_records;
}

/* Read a record of a proprietary EF into buf; returns 0 or -1 */
static int ef_read(uint32_t fid, unsigned int idx, void *buf, size_t len)
{
	struct ss_list path;
	struct ss_buf *rec;
	int n = ef_path(&path, fid, len);
	int rc = -1;

	if (n > 0 && idx < (unsigned int)n) {
		rec = ss_fs_read_file_record(&path, idx + 1);
		if (rec && rec->len == len) {
			memcpy(buf, rec->data, len);
			rc = 0;
		}
		if (rec) {
			ss_memzero(rec->data, rec->len);
			ss_buf_free(rec);
		}
	}
	ss_path_reset(&path);
	return rc;
}

static int ef_write(uint32_t fid, unsigned int idx, const void *buf, size_t len)
{
	struct ss_list path;
	int n = ef_path(&path, fid, len);
	int rc = -1;

	if (n > 0 && idx < (unsigned int)n)
		rc = ss_fs_write_file_record(&path, idx + 1, buf, len) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

static int ef_records(uint32_t fid, size_t len)
{
	struct ss_list path;
	int n = ef_path(&path, fid, len);

	ss_path_reset(&path);
	return n;
}

/* Implicit selection (6.4.1, 11.1.7): for each record of the registry a
 * record of IMPLICIT_MAX Implicit Selection parameters of the application,
 * 'FF' unused. The card has the contact interface only, logical channels 0
 * to SS_LCHAN_MAX - 1. */
#define IMPLICIT_MAX 8
#define IMPL_CONTACTLESS 0x80
#define IMPL_CONTACT 0x40
#define IMPL_RFU 0x20
#define IMPL_CHANNEL 0x1F

/* The parameters of the application in record rec; their number */
static size_t implicit_read(unsigned int rec, uint8_t out[IMPLICIT_MAX])
{
	uint8_t r[IMPLICIT_MAX];
	size_t n = 0, i;

	if (ef_read(SS_GP_IMPLICIT_FID, rec, r, sizeof(r)) < 0)
		return 0;
	for (i = 0; i < sizeof(r); i++) {
		if (r[i] != 0xFF)
			out[n++] = r[i];
	}
	return n;
}

/* Add the parameters vals (n) to the application in record rec, as 6.4.1
 * assigns them: a logical channel of the contact interface only when no
 * other application has it (the ISD, implicitly selectable by default, gives
 * it up); none of the interfaces ('00' to '1F') is explicit selection only,
 * the channel ignored. Parameters cannot be deleted; one the application has
 * stays once. With check only nothing is written. */
static uint16_t implicit_add(unsigned int rec, const uint8_t *vals, size_t n, bool check)
{
	uint8_t cur[IMPLICIT_MAX], other[IMPLICIT_MAX], r[IMPLICIT_MAX];
	size_t k, m, i;
	int count = ss_applet_registry_count(), recs = ef_records(SS_GP_IMPLICIT_FID, IMPLICIT_MAX), j;

	if (!n)
		return SS_SW_OK;
	/* without the file the card has no implicit selection */
	if (recs <= 0 || rec >= (unsigned int)recs)
		return SS_SW_ERR_DATA;
	k = implicit_read(rec, cur);
	for (i = 0; i < n; i++) {
		uint8_t v = vals[i];

		/* RFU, an interface the card does not have, a channel it does
		 * not have */
		if ((v & IMPL_RFU) || (v & IMPL_CONTACTLESS) ||
		    ((v & IMPL_CONTACT) && (v & IMPL_CHANNEL) >= SS_LCHAN_MAX))
			return SS_SW_ERR_DATA;
		if (!(v & IMPL_CONTACT))
			v = 0x00;
		if (memchr(cur, v, k))
			continue;
		for (j = 0; (v & IMPL_CONTACT) && j < count; j++) {
			struct ss_applet_instance o;

			if ((unsigned int)j == rec || ss_applet_registry_read((unsigned int)j, &o) != 1)
				continue;
			m = implicit_read((unsigned int)j, other);
			if (memchr(other, v, m))
				return SS_SW_ERR_CONDITIONS;
		}
		if (k >= IMPLICIT_MAX)
			return SS_SW_ERR_NO_SPACE;
		cur[k++] = v;
	}
	if (check)
		return SS_SW_OK;
	memset(r, 0xFF, sizeof(r));
	memcpy(r, cur, k);
	return ef_write(SS_GP_IMPLICIT_FID, rec, r, sizeof(r)) < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK;
}

/* An application installed and made selectable with the Card Reset
 * privilege and no Implicit Selection parameter: implicitly selectable on
 * the basic logical channel when no other application is (6.4.1) */
static void implicit_card_reset(unsigned int rec, const uint8_t privileges[3])
{
	static const uint8_t basic = IMPL_CONTACT;
	uint8_t cur[IMPLICIT_MAX];

	if ((privileges[0] & SS_GP_PRIV_CARD_RESET) && !implicit_read(rec, cur) &&
	    implicit_add(rec, &basic, 1, true) == SS_SW_OK)
		implicit_add(rec, &basic, 1, false);
}

/* The privileges only one application may have at a time (6.6.2): Card
 * Reset, Final Application. Whether one of those in priv is another
 * application's than that of registry record self. */
static bool unique_privilege_taken(const uint8_t priv[3], int self)
{
	struct ss_applet_instance o;
	int n = ss_applet_registry_count(), j;

	if (!(priv[0] & SS_GP_PRIV_CARD_RESET) && !(priv[1] & SS_GP_PRIV2_FINAL_APP))
		return false;
	for (j = 0; j < n; j++) {
		if (j == self || ss_applet_registry_read((unsigned int)j, &o) != 1)
			continue;
		if (((priv[0] & o.privileges[0]) & SS_GP_PRIV_CARD_RESET) ||
		    ((priv[1] & o.privileges[1]) & SS_GP_PRIV2_FINAL_APP))
			return true;
	}
	return false;
}

void ss_gp_isd_privileges_now(uint8_t out[3])
{
	struct ss_applet_instance o;
	int n = ss_applet_registry_count(), j;

	memcpy(out, ss_gp_isd_privileges, 3);
	for (j = 0; j < n; j++) {
		if (ss_applet_registry_read((unsigned int)j, &o) != 1)
			continue;
		out[0] &= (uint8_t) ~(o.privileges[0] & SS_GP_PRIV_CARD_RESET);
		out[1] &= (uint8_t) ~(o.privileges[1] & SS_GP_PRIV2_FINAL_APP);
	}
}

/* A deleted application: the ISD implicitly selectable again where it was */
static void implicit_clear(unsigned int rec)
{
	uint8_t r[IMPLICIT_MAX];

	if (ef_records(SS_GP_IMPLICIT_FID, IMPLICIT_MAX) > (int)rec) {
		memset(r, 0xFF, sizeof(r));
		ef_write(SS_GP_IMPLICIT_FID, rec, r, sizeof(r));
	}
}

/* The Implicit Selection parameters ('CF', 1 byte each, any number) among
 * the top level tags of an install, make selectable or registry update
 * parameters field; their number, -1 for a 'CF' of another length */
static int implicit_params(const uint8_t *params, size_t len, uint8_t *out, size_t max)
{
	size_t pos = 0, l, h;
	int n = 0;

	while (pos + 2 <= len) {
		l = params[pos + 1];
		h = 2;
		if (l == 0x81 && pos + 3 <= len) {
			l = params[pos + 2];
			h = 3;
		}
		if (pos + h + l > len)
			break;
		if (params[pos] == 0xCF) {
			if (l != 1 || (size_t)n >= max)
				return -1;
			out[n++] = params[pos + h];
		}
		pos += h + l;
	}
	return n;
}

/* BER length (1 to 3 bytes) at in[*pos]; false if none */
static bool ber_length(const uint8_t *in, size_t avail, size_t *pos, size_t *len)
{
	if (*pos >= avail)
		return false;
	if (in[*pos] < 0x80) {
		*len = in[(*pos)++];
		return true;
	}
	if (in[*pos] == 0x81 && *pos + 2 <= avail) {
		*len = in[*pos + 1];
		*pos += 2;
		return true;
	}
	if (in[*pos] == 0x82 && *pos + 3 <= avail) {
		*len = (size_t)in[*pos + 1] << 8 | in[*pos + 2];
		*pos += 3;
		return true;
	}
	return false;
}

/* The TLV of tag in tlv (one-byte tags, BER lengths): its value and length,
 * NULL if none */
static const uint8_t *tlv_find(const uint8_t *tlv, size_t len, uint8_t tag, size_t *l)
{
	size_t pos = 0, at, n;

	while (pos < len) {
		at = pos + 1;
		if (!ber_length(tlv, len, &at, &n) || at + n > len)
			return NULL;
		if (tlv[pos] == tag) {
			*l = n;
			return tlv + at;
		}
		pos = at + n;
	}
	return NULL;
}

static int sd_load(struct sd_ref *sd, int rec);

/* The record of the parameters of a security domain into rec: its index,
 * -1 for none; with make a free record for a Supplementary Security
 * Domain without one */
static int admin_rec(const uint8_t *aid, size_t aid_len, bool make, uint8_t *rec)
{
	int n, i, free_rec = -1;

	if (aid_len == sizeof(ss_gp_isd_aid) && !memcmp(aid, ss_gp_isd_aid, aid_len))
		return ef_read(FID_ADMIN_PARAMS, 0, rec, ADMIN_PARAMS_LEN) == 0 ? 0 : -1;
	n = ef_records(FID_ADMIN_PARAMS, ADMIN_PARAMS_LEN);
	for (i = 1; i < n; i++) {
		if (ef_read(FID_ADMIN_PARAMS, (unsigned int)i, rec, ADMIN_PARAMS_LEN) < 0)
			continue;
		if (rec[0] == aid_len && !memcmp(rec + 1, aid, aid_len))
			return i;
		if ((rec[0] == 0xFF || rec[0] == 0 || rec[0] > SS_APPLET_AID_MAX) && free_rec < 0)
			free_rec = i;
	}
	if (!make || free_rec < 0)
		return -1;
	memset(rec, 0xFF, ADMIN_PARAMS_LEN);
	return free_rec;
}

/* The value of the parameters' TLV of a security domain to v
 * (ADMIN_PARAMS_LEN bytes): its length, 0 for none */
static size_t admin_params_read(const uint8_t *aid, size_t aid_len, uint8_t *v)
{
	uint8_t rec[ADMIN_PARAMS_LEN];
	int idx = admin_rec(aid, aid_len, false, rec);
	size_t at = idx > 0 ? ADMIN_AID_LEN : 0, pos = at + 1, len = 0;

	if (idx >= 0 && rec[at] == TAG_ADMIN_PARAMS && ber_length(rec, sizeof(rec), &pos, &len) &&
	    pos + len <= sizeof(rec))
		memcpy(v, rec + pos, len);
	else
		len = 0;
	ss_memzero(rec, sizeof(rec));
	return len;
}

int ss_gp_admin_params(int sd_rec, uint8_t *v, size_t *len)
{
	uint8_t buf[ADMIN_PARAMS_LEN];
	struct sd_ref sd;
	size_t n;

	if (sd_load(&sd, sd_rec) < 0)
		return -1;
	n = admin_params_read(sd.aid, sd.aid_len, buf);
	if (!n || n > *len)
		return -1;
	memcpy(v, buf, n);
	*len = n;
	return 0;
}

/* STORE DATA of the TLV '85' (3.7.1) for a security domain, also its
 * application specific install parameters: the whole parameters, removed
 * with no value; else each of '84', '85', '86', '89' replaced, or removed
 * with no value, the others kept */
static uint16_t admin_params_store(const uint8_t *aid, size_t aid_len, const uint8_t *data, size_t lc)
{
	static const uint8_t tags[] = { 0x84, 0x85, 0x86, 0x89 };
	uint8_t old[ADMIN_PARAMS_LEN], rec[ADMIN_PARAMS_LEN], val[ADMIN_PARAMS_LEN];
	const uint8_t *v, *x;
	size_t pos = 1, len, old_len, n = 0, l, h, at, room;
	unsigned int i;
	int idx;

	if (!ber_length(data, lc, &pos, &len) || pos + len != lc)
		return SS_SW_ERR_DATA;
	v = data + pos;
	old_len = admin_params_read(aid, aid_len, old);
	for (i = 0; len && i < sizeof(tags); i++) {
		x = tlv_find(v, len, tags[i], &l);
		if (!x)
			x = tlv_find(old, old_len, tags[i], &l);
		if (!x || !l)
			continue;
		h = l < 0x80 ? 2 : l < 0x100 ? 3 : 4;
		if (n + h + l > sizeof(val))
			return SS_SW_ERR_NO_SPACE;
		val[n++] = tags[i];
		if (h == 3)
			val[n++] = 0x81;
		else if (h == 4)
			return SS_SW_ERR_NO_SPACE;
		val[n++] = (uint8_t)l;
		memmove(val + n, x, l);
		n += l;
	}
	idx = admin_rec(aid, aid_len, n != 0, rec);
	if (idx < 0)
		return n ? SS_SW_ERR_NO_SPACE : SS_SW_OK;
	at = idx > 0 ? ADMIN_AID_LEN : 0;
	room = sizeof(rec) - at;
	memset(rec, 0xFF, sizeof(rec));
	if (n) {
		h = n < 0x80 ? 2 : 3;
		if (h + n > room)
			return SS_SW_ERR_NO_SPACE;
		if (at) {
			rec[0] = (uint8_t)aid_len;
			memcpy(rec + 1, aid, aid_len);
		}
		rec[at] = TAG_ADMIN_PARAMS;
		if (h == 3)
			rec[at + 1] = 0x81;
		rec[at + h - 1] = (uint8_t)n;
		memcpy(rec + at + h, val, n);
	}
	if (ef_write(FID_ADMIN_PARAMS, (unsigned int)idx, rec, sizeof(rec)) < 0)
		return SS_SW_ERR_MEMORY;
	SS_LOGP(SADMIN, LINFO, "administration session parameters of %s stored\n", ss_hexdump(aid, aid_len));
	return SS_SW_OK;
}

/* One STORE DATA command with the TLV '85' or a part of it: "the
 * implementation should support receiving this TLV spanning across (at
 * least) two consecutive STORE DATA commands" (3.7.1). The first command
 * holds the tag and the length, the next ones (block numbers in P2 one
 * after the other) the rest of the value; the TLV is stored once it is
 * whole, at the latest with the last block (P1 b8). */
static uint16_t admin_params_block(struct isd_session *isd, const struct sd_ref *sd, const struct ss_applet_cmd *cmd,
				   const uint8_t *data, size_t lc)
{
	size_t pos = 1, len;
	uint16_t sw;

	if (!isd->admin_total) {
		if (!ber_length(data, lc, &pos, &len))
			return SS_SW_ERR_DATA;
		if (pos + len > sizeof(isd->admin_buf))
			return SS_SW_ERR_NO_SPACE;
		if (pos + len == lc)
			return admin_params_store(sd->aid, sd->aid_len, data, lc);
		if (pos + len < lc || (cmd->p1 & 0x80))
			return SS_SW_ERR_DATA;
		isd->admin_total = pos + len;
		isd->admin_len = 0;
	} else if (cmd->p2 != isd->admin_block || isd->admin_len + lc > isd->admin_total) {
		isd->admin_total = 0;
		return cmd->p2 != isd->admin_block ? SS_SW_ERR_P1P2_INCORRECT : SS_SW_ERR_DATA;
	}
	memcpy(isd->admin_buf + isd->admin_len, data, lc);
	isd->admin_len += lc;
	isd->admin_block = (uint8_t)(cmd->p2 + 1);
	if (isd->admin_len < isd->admin_total) {
		if (!(cmd->p1 & 0x80))
			return SS_SW_OK;
		isd->admin_total = 0;
		return SS_SW_ERR_DATA;
	}
	sw = admin_params_store(sd->aid, sd->aid_len, isd->admin_buf, isd->admin_total);
	isd->admin_total = 0;
	return sw;
}

/* GET DATA '0085' (3.7.1): the parameters of the security domain, or one
 * of them by a tag list */
static uint16_t admin_params_get(const struct sd_ref *sd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	uint8_t v[ADMIN_PARAMS_LEN];
	size_t len = admin_params_read(sd->aid, sd->aid_len, v), l;
	const uint8_t *x = v;
	uint8_t tag = TAG_ADMIN_PARAMS;

	if (lc) {
		if (lc != 3 || data[0] != 0x5C || data[1] != 1)
			return SS_SW_ERR_DATA;
		tag = data[2];
		if (tag != 0x84 && tag != 0x85 && tag != 0x86 && tag != 0x89)
			return SS_SW_ERR_DATA;
		x = tlv_find(v, len, tag, &l);
		len = x ? l : 0;
	}
	if (!len)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (len + 3 > cmd->rsp_max)
		return SS_SW_ERR_UNKNOWN;
	cmd->rsp[0] = tag;
	cmd->rsp_len = 1;
	if (len >= 0x80)
		cmd->rsp[cmd->rsp_len++] = 0x81;
	cmd->rsp[cmd->rsp_len++] = (uint8_t)len;
	memcpy(cmd->rsp + cmd->rsp_len, x, len);
	cmd->rsp_len += len;
	return SS_SW_OK;
}

/* Record of the card data EF: the card life cycle state, the functions of
 * the OPEN and of the ISD disabled by INSTALL [for registry update] (the
 * Restrict Parameter 'D9', table 11-53; b8 set: none), 1 byte RFU */
#define CARD_REC_LEN 4
#define CARD_RESTRICT_OPEN 1
#define CARD_RESTRICT_ISD 2

/* the functions of the Restrict Parameter (table 11-53) */
#define RESTRICT_DELETE 0x01
#define RESTRICT_LOAD 0x02
#define RESTRICT_INSTALL 0x04
#define RESTRICT_MAKE_SELECTABLE 0x08
#define RESTRICT_EXTRADITION 0x10
#define RESTRICT_PERSONALIZATION 0x20
#define RESTRICT_REGISTRY_UPDATE 0x40

/*! Card life cycle state (GP 5.1.1). Without the card data EF the card is
 *  SECURED. */
uint8_t ss_gp_card_lifecycle(void)
{
	uint8_t rec[CARD_REC_LEN];

	if (ef_read(SS_GP_CARD_FID, 0, rec, sizeof(rec)) < 0)
		return SS_GP_CARD_SECURED;
	return rec[0];
}

static int card_lifecycle_set(uint8_t state)
{
	uint8_t rec[CARD_REC_LEN];

	/* the restrictions stay */
	if (ef_read(SS_GP_CARD_FID, 0, rec, sizeof(rec)) < 0)
		memset(rec, 0xFF, sizeof(rec));
	rec[0] = state;
	return ef_write(SS_GP_CARD_FID, 0, rec, sizeof(rec));
}

static bool card_transition_allowed(uint8_t from, uint8_t to);

bool ss_gp_card_lifecycle_change(uint8_t state)
{
	if (!card_transition_allowed(ss_gp_card_lifecycle(), state) || card_lifecycle_set(state) < 0)
		return false;
	SS_LOGP(SADMIN, LINFO, "card life cycle state %02x\n", state);
	return true;
}

int ss_gp_card_data(uint16_t tag, uint8_t *out, size_t max)
{
	/* the public data of the ISD: card data (GP 2.3 H.2) */
	if (tag != 0x0066)
		return -ENOENT;
	if (max < sizeof(card_recognition_data))
		return -ENOSPC;
	memcpy(out, card_recognition_data, sizeof(card_recognition_data));
	return (int)sizeof(card_recognition_data);
}

static bool keyset_des(const struct keyset_rec *ks)
{
	return ks->key_len == (KEYSET_DES | SCP02_KEY_LEN);
}

/* A PSK TLS key set of SCP81 (Amendment B 3.2.1, 3.3.2): the PSK (KID 1)
 * in enc, its length in key_len with KEYSET_PSK; the DEK (KID 2) in dek,
 * its key type and length in mac[0], mac[1] */
static bool keyset_psk(const struct keyset_rec *ks)
{
	return (ks->key_len & ~(uint8_t)0x3F) == KEYSET_PSK && (ks->key_len & 0x3F) &&
	       (ks->key_len & 0x3F) <= SCP03_KEY_MAX;
}

/* A key set of one key: the token or the receipt key of Delegated
 * Management */
static bool keyset_one(const struct keyset_rec *ks)
{
	return (ks->key_len & KEYSET_ONE) == KEYSET_ONE;
}

static bool keyset_valid(const struct keyset_rec *ks)
{
	if (keyset_one(ks))
		return (ks->kvn == KVN_TOKEN || ks->kvn == KVN_RECEIPT) &&
		       ((ks->mac[0] == KEY_TYPE_AES && ss_scp03_key_len_valid(ks->key_len & 0x3F)) ||
			(ks->mac[0] == KEY_TYPE_DES && (ks->key_len & 0x3F) == SCP02_KEY_LEN));
	if (keyset_psk(ks))
		return ks->kvn >= KVN_PSK_MIN && ks->kvn <= KVN_PSK_MAX &&
		       ((ks->mac[0] == KEY_TYPE_AES && ss_scp03_key_len_valid(ks->mac[1])) ||
			(ks->mac[0] == KEY_TYPE_DES && ks->mac[1] == SCP02_KEY_LEN));
	if (keyset_des(ks))
		return ks->kvn >= KVN_SCP02_MIN && ks->kvn <= KVN_SCP02_MAX;
	return ss_scp03_key_len_valid(ks->key_len) && ks->kvn >= KVN_MIN && ks->kvn <= KVN_MAX;
}

/* The key set records of a security domain: those of EF A008 for the ISD;
 * for a Supplementary Security Domain the records of EF A020 that are its
 * own or free (a free record reads as an invalid key set) */
static int ks_count(const struct sd_ref *sd)
{
	if (sd->rec < 0)
		return ef_records(SS_GP_KEYS_FID, sizeof(struct keyset_rec));
	return ef_records(SS_GP_SD_KEYS_FID, sizeof(struct sd_keyset_rec));
}

static bool sd_rec_free(const struct sd_keyset_rec *r)
{
	return r->aid_len == 0 || r->aid_len == 0xFF || r->aid_len > SS_APPLET_AID_MAX;
}

/* record i: 0 with *ks, -1 when it is another security domain's */
static int ks_read(const struct sd_ref *sd, unsigned int i, struct keyset_rec *ks)
{
	struct sd_keyset_rec r;
	int rc = -1;

	if (sd->rec < 0)
		return ef_read(SS_GP_KEYS_FID, i, ks, sizeof(*ks));
	if (ef_read(SS_GP_SD_KEYS_FID, i, &r, sizeof(r)) < 0)
		return -1;
	if (sd_rec_free(&r)) {
		memset(ks, 0, sizeof(*ks));
		rc = 0;
	} else if (r.aid_len == sd->aid_len && !memcmp(r.aid, sd->aid, sd->aid_len)) {
		*ks = r.ks;
		rc = 0;
	}
	ss_memzero(&r, sizeof(r));
	return rc;
}

/* write record i (an invalid key set frees a record of EF A020) */
static int ks_write(const struct sd_ref *sd, unsigned int i, const struct keyset_rec *ks)
{
	struct sd_keyset_rec r;
	int rc;

	if (sd->rec < 0)
		return ef_write(SS_GP_KEYS_FID, i, ks, sizeof(*ks));
	memset(&r, 0xFF, sizeof(r));
	if (keyset_valid(ks)) {
		r.aid_len = sd->aid_len;
		memcpy(r.aid, sd->aid, sd->aid_len);
		r.ks = *ks;
	}
	rc = ef_write(SS_GP_SD_KEYS_FID, i, &r, sizeof(r));
	ss_memzero(&r, sizeof(r));
	return rc;
}

/* Find a key set of the security domain by KVN, 0 for the default (first)
 * one. Returns its record index or -1. */
static int keyset_find(const struct sd_ref *sd, uint8_t kvn, struct keyset_rec *ks)
{
	int n = ks_count(sd);
	int i;

	for (i = 0; i < n; i++) {
		if (ks_read(sd, i, ks) == 0 && keyset_valid(ks) &&
		    ((kvn == 0 && !keyset_psk(ks) && !keyset_one(ks)) || ks->kvn == kvn))
			return i;
	}
	ss_memzero(ks, sizeof(*ks));
	return -1;
}

/* the ISD as a security domain */
static void sd_isd(struct sd_ref *sd)
{
	memset(sd, 0, sizeof(*sd));
	sd->rec = -1;
	sd->aid_len = sizeof(ss_gp_isd_aid);
	memcpy(sd->aid, ss_gp_isd_aid, sizeof(ss_gp_isd_aid));
	ss_gp_isd_privileges_now(sd->privileges);
	sd->lifecycle = SS_GP_SD_PERSONALIZED;
}

/* the security domain of registry record rec (-1 the ISD); -1 if it is
 * not one */
static int sd_load(struct sd_ref *sd, int rec)
{
	struct ss_applet_instance inst;

	if (rec < 0) {
		sd_isd(sd);
		return 0;
	}
	if (ss_applet_registry_read((unsigned int)rec, &inst) != 1 || !(inst.privileges[0] & SS_GP_PRIV_SD))
		return -1;
	memset(sd, 0, sizeof(*sd));
	sd->rec = rec;
	sd->aid_len = inst.aid_len;
	memcpy(sd->aid, inst.aid, inst.aid_len);
	memcpy(sd->privileges, inst.privileges, 3);
	sd->lifecycle = inst.lifecycle;
	return 0;
}

/* the security domain with an AID; -1 if none */
static int sd_find(struct sd_ref *sd, const uint8_t *aid, size_t aid_len)
{
	struct ss_applet_instance inst;
	int rec;

	if (aid_len == sizeof(ss_gp_isd_aid) && !memcmp(aid, ss_gp_isd_aid, aid_len)) {
		sd_isd(sd);
		return 0;
	}
	rec = ss_applet_registry_find(aid, aid_len, &inst);
	return rec < 0 ? -1 : sd_load(sd, rec);
}

/* the record of the security domain an application is associated with,
 * -1 for the ISD */
static int sd_of(const struct ss_applet_instance *inst)
{
	return inst->sd == 0 || inst->sd == 0xFF ? -1 : inst->sd - 1;
}

/* whether the security domain of record rec (-1 the ISD) is sd or
 * associated with it, directly or through other security domains */
static bool sd_under(int rec, const struct sd_ref *sd)
{
	struct ss_applet_instance inst;
	unsigned int depth;

	if (sd->rec < 0)
		return true;
	for (depth = 0; rec >= 0 && depth < 16; depth++) {
		if (rec == sd->rec)
			return true;
		if (ss_applet_registry_read((unsigned int)rec, &inst) != 1)
			return false;
		rec = sd_of(&inst);
	}
	return false;
}

/* The functions disabled by a Restrict Parameter (table 11-53) stored as
 * b: none when b8 is set (the erased 'FF') */
static uint8_t restrict_bits(uint8_t b)
{
	return b & 0x80 ? 0 : b;
}

/* The card content management functions the OPEN and the security domain
 * sd may no longer do (11.5.2.3.7, table 11-53) */
static uint8_t restrictions(const struct sd_ref *sd)
{
	uint8_t rec[CARD_REC_LEN], r = 0;
	struct ss_applet_instance inst;

	if (ef_read(SS_GP_CARD_FID, 0, rec, sizeof(rec)) == 0) {
		r = restrict_bits(rec[CARD_RESTRICT_OPEN]);
		if (sd->rec < 0)
			r |= restrict_bits(rec[CARD_RESTRICT_ISD]);
	}
	if (sd->rec >= 0 && ss_applet_registry_read((unsigned int)sd->rec, &inst) == 1)
		r |= restrict_bits(inst.restricted);
	return r;
}

/* The functions of a card content management command */
static uint8_t restrict_of(uint8_t ins, uint8_t p1)
{
	uint8_t r = 0;

	if (ins == INS_DELETE)
		return RESTRICT_DELETE;
	if (ins == INS_LOAD)
		return RESTRICT_LOAD;
	if (ins != INS_INSTALL)
		return 0;
	if (p1 & 0x02)
		r |= RESTRICT_LOAD;
	if (p1 & 0x04)
		r |= RESTRICT_INSTALL;
	if (p1 & 0x08)
		r |= RESTRICT_MAKE_SELECTABLE;
	if (p1 & 0x10)
		r |= RESTRICT_EXTRADITION;
	if (p1 & 0x20)
		r |= RESTRICT_PERSONALIZATION;
	if (p1 & 0x40)
		r |= RESTRICT_REGISTRY_UPDATE;
	return r;
}

/* the security domain of a load file: its AID into aid (the ISD's without
 * a record) */
static void elf_sd_get(const uint8_t *elf, size_t elf_len, uint8_t *aid, uint8_t *aid_len)
{
	struct elf_sd_rec r;
	int n = ef_records(SS_GP_ELF_SD_FID, sizeof(r)), i;

	for (i = 0; i < n; i++) {
		if (ef_read(SS_GP_ELF_SD_FID, (unsigned int)i, &r, sizeof(r)) == 0 && r.elf_len == elf_len &&
		    !memcmp(r.elf, elf, elf_len) && r.sd_len >= 5 && r.sd_len <= SS_APPLET_AID_MAX) {
			memcpy(aid, r.sd, r.sd_len);
			*aid_len = r.sd_len;
			return;
		}
	}
	memcpy(aid, ss_gp_isd_aid, sizeof(ss_gp_isd_aid));
	*aid_len = sizeof(ss_gp_isd_aid);
}

/* set the security domain of a load file (sd NULL or the ISD: no record) */
static int elf_sd_set(const uint8_t *elf, size_t elf_len, const struct sd_ref *sd)
{
	struct elf_sd_rec r;
	int n = ef_records(SS_GP_ELF_SD_FID, sizeof(r)), i, free_rec = -1;

	for (i = 0; i < n; i++) {
		if (ef_read(SS_GP_ELF_SD_FID, (unsigned int)i, &r, sizeof(r)) < 0)
			continue;
		if (r.elf_len == elf_len && !memcmp(r.elf, elf, elf_len))
			break;
		if (free_rec < 0 && (r.elf_len == 0 || r.elf_len > SS_APPLET_AID_MAX))
			free_rec = i;
	}
	if (i >= n) {
		if (!sd || sd->rec < 0)
			return 0;
		if (free_rec < 0)
			return -1;
		i = free_rec;
	}
	memset(&r, 0xFF, sizeof(r));
	if (sd && sd->rec >= 0) {
		r.elf_len = (uint8_t)elf_len;
		memcpy(r.elf, elf, elf_len);
		r.sd_len = sd->aid_len;
		memcpy(r.sd, sd->aid, sd->aid_len);
	}
	return ef_write(SS_GP_ELF_SD_FID, (unsigned int)i, &r, sizeof(r));
}

/* the security domain of a load file as a record (-1 the ISD, -2 an AID
 * that is no longer a security domain) */
static int elf_sd_rec(const uint8_t *elf, size_t elf_len)
{
	uint8_t aid[SS_APPLET_AID_MAX], aid_len;
	struct sd_ref sd;

	elf_sd_get(elf, elf_len, aid, &aid_len);
	if (sd_find(&sd, aid, aid_len) < 0)
		return -2;
	return sd.rec;
}

static void keyset_to_keys(struct ss_scp03_keys *keys, const struct keyset_rec *ks)
{
	keys->kvn = ks->kvn;
	keys->key_len = ks->key_len;
	memcpy(keys->enc, ks->enc, SCP03_KEY_MAX);
	memcpy(keys->mac, ks->mac, SCP03_KEY_MAX);
	memcpy(keys->dek, ks->dek, SCP03_KEY_MAX);
}

static const struct sd_ref *key_sd(const struct isd_session *isd);
static uint8_t scp11_owner(const struct sd_ref *sd);
static uint16_t get_data_scp11(const struct sd_ref *sd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc);

/* The keys whose DEK the secure channel session uses: SCP03 those of its
 * key set; SCP11 its S-DEK (Amendment F 5.2), as long as the session
 * keys */
static int session_keyset(const struct isd_session *isd, struct ss_scp03_keys *keys)
{
	struct keyset_rec cur;

	if (isd->scp11) {
		memset(keys, 0, sizeof(*keys));
		keys->key_len = isd->scp.key_len;
		memcpy(keys->dek, isd->scp11_dek, sizeof(keys->dek));
		return 0;
	}
	if (isd->key_rec < 0 || ks_read(key_sd(isd), (unsigned int)isd->key_rec, &cur) < 0)
		return -1;
	keyset_to_keys(keys, &cur);
	ss_memzero(&cur, sizeof(cur));
	return 0;
}

/* ------------------------------------------------------------------------
 * Selection
 * ---------------------------------------------------------------------- */

/*! SELECT of the ISD: FCI (GP 11.9.3.1) with the AID, the security domain
 *  management data (card recognition data) and the maximum length of the
 *  command data field. */
/* a DGI split over STORE DATA commands is dropped */
static void dgi_reset(struct isd_session *isd)
{
	if (isd->dgi_buf) {
		ss_memzero(isd->dgi_buf, isd->dgi_need);
		SS_FREE(isd->dgi_buf);
	}
	isd->dgi_buf = NULL;
	isd->dgi_have = isd->dgi_need = 0;
}

/* a chain of INSTALL commands is dropped */
static void chain_reset(struct isd_session *isd)
{
	if (isd->chain_buf) {
		ss_memzero(isd->chain_buf, INSTALL_DATA_MAX);
		SS_FREE(isd->chain_buf);
	}
	isd->chain_buf = NULL;
	isd->chain_len = 0;
}

/* STORE DATA of an SCP11 object is dropped */
static void s11_reset(struct isd_session *isd)
{
	if (isd->s11_buf) {
		ss_memzero(isd->s11_buf, isd->s11_len);
		SS_FREE(isd->s11_buf);
	}
	isd->s11_buf = NULL;
	isd->s11_len = 0;
	isd->s11_block = 0;
}

static void combined_free(struct isd_session *isd)
{
	if (isd->comb_buf) {
		ss_memzero(isd->comb_buf, INSTALL_DATA_MAX);
		SS_FREE(isd->comb_buf);
	}
	isd->comb_buf = NULL;
	isd->comb_len = 0;
	isd->combined = isd->combined_loaded = isd->combined_drop = false;
}

static void combined_abort(struct isd_session *isd);

/* the Controlling Authority Security Domain (GP Amendment A 3.1) */
static bool sd_casd(const struct sd_ref *sd)
{
	return sd->aid_len == sizeof(ss_gp_casd_aid) && !memcmp(sd->aid, ss_gp_casd_aid, sizeof(ss_gp_casd_aid));
}

uint16_t ss_gp_isd_select(struct ss_applet_session *s, uint8_t *rsp, size_t *rsp_len)
{
	struct isd_session *isd;
	struct sd_ref sd;
	size_t a5_len = sizeof(card_recognition_data) + 4;
	size_t len = 0;

	/* the ISD, or a Supplementary Security Domain */
	if (sd_load(&sd, s->sd) < 0)
		return SS_SW_ERR_FILE_NOT_FOUND;
	if (*rsp_len < 2 + 2 + sd.aid_len + 2 + a5_len)
		return SS_SW_ERR_MEMORY;

	isd = SS_ALLOC(*isd);
	if (!isd)
		return SS_SW_ERR_MEMORY;
	memset(isd, 0, sizeof(*isd));
	isd->key_rec = -1;
	isd->sd = sd;
	/* an SCP81 command session whose commands the associated security
	 * domain verifies; the security domain that unwraps the session */
	if (s->ctx && s->ctx->remote_sc && sd_load(&isd->sc_sd, s->ctx->remote_sc_rec) == 0)
		isd->sc_other = true;
	if (!s->ctx || !s->ctx->remote_unwrap || sd_load(&isd->unwrap_sd, s->ctx->remote_unwrap_rec) < 0)
		sd_isd(&isd->unwrap_sd);
	s->priv = isd;

	rsp[len++] = 0x6F;
	rsp[len++] = 2 + sd.aid_len + 2 + a5_len;
	rsp[len++] = 0x84;
	rsp[len++] = sd.aid_len;
	memcpy(rsp + len, sd.aid, sd.aid_len);
	len += sd.aid_len;
	rsp[len++] = 0xA5;
	rsp[len++] = a5_len;
	memcpy(rsp + len, card_recognition_data, sizeof(card_recognition_data));
	len += sizeof(card_recognition_data);
	rsp[len++] = 0x9F;
	rsp[len++] = 0x65;
	rsp[len++] = 0x01;
	rsp[len++] = 0xFF;
	*rsp_len = len;
	return SS_SW_OK;
}

/*! Whether a secure channel session is open (initiated or authenticated)
 *  on a logical channel of the context */
bool ss_gp_secure_channel_open(struct ss_context *ctx)
{
	struct ss_lchan *lchan;
	unsigned int i;

	for (i = 0; i < SS_LCHAN_MAX; i++) {
		lchan = i == 0 ? &ctx->lchan : ctx->lchan_ext[i - 1];
		if (lchan && lchan->applet && lchan->applet->is_isd && lchan->applet->priv &&
		    (((struct isd_session *)lchan->applet->priv)->scp.state != SS_SCP03_NONE ||
		     ((struct isd_session *)lchan->applet->priv)->scp02.state != SS_SCP02_NONE))
			return true;
	}
	return false;
}

/*! Whether a LOAD sequence after INSTALL [for load] goes on in the ISD
 *  selected on the basic channel */
bool ss_gp_load_pending(struct ss_context *ctx)
{
	struct ss_applet_session *s = ctx->lchan.applet;

	return s && s->is_isd && s->priv && ((struct isd_session *)s->priv)->load_pending;
}

/*! End of the selection: the secure channel session ends with it. */
void ss_gp_isd_deselect(struct ss_applet_session *s)
{
	if (!s->priv)
		return;
	dgi_reset(s->priv);
	chain_reset(s->priv);
	s11_reset(s->priv);
	combined_abort(s->priv);
	ss_memzero(s->priv, sizeof(struct isd_session));
	SS_FREE(s->priv);
	s->priv = NULL;
}

/* ------------------------------------------------------------------------
 * Secure channel
 * ---------------------------------------------------------------------- */

/* the security domain whose key sets the secure channel uses */
static const struct sd_ref *key_sd(const struct isd_session *isd)
{
	return isd->sc_other ? &isd->sc_sd : &isd->sd;
}

/* the command came in an SCP81 session (its packet KVN is a PSK TLS key
 * set's) */
static bool scp81_session(void)
{
#ifdef CONFIG_DISABLE_SMS
	return false;
#else
	return ss_ota_packet_kvn() >= KVN_PSK_MIN && ss_ota_packet_kvn() <= KVN_PSK_MAX;
#endif
}

static void s11_reset(struct isd_session *isd);

static void session_abort(struct isd_session *isd)
{
	ss_scp03_session_clear(&isd->scp);
	ss_scp02_session_clear(&isd->scp02);
	isd->scp11 = 0;
	isd->scp11_level = 0;
	ss_memzero(isd->scp11_dek, sizeof(isd->scp11_dek));
	s11_reset(isd);
	isd->key_rec = -1;
	isd->ota_kvn = 0;
	isd->status_pending = false;
	isd->load_pending = false;
	isd->perso = false;
	dgi_reset(isd);
	chain_reset(isd);
	combined_abort(isd);
	isd->kat = false;
	isd->casd_parts = 0;
}

static uint16_t initialize_update_ota(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data);
static uint16_t ota_session_counted(struct isd_session *isd, uint8_t sl);

/* INITIALIZE UPDATE with a DES key set (annex E.5.1): session keys from
 * the sequence counter as it is; it counts up when EXTERNAL AUTHENTICATE
 * succeeds (E.1.2). Response: key diversification data (10), key
 * information (KVN, SCP '02'), sequence counter (2), card challenge (6),
 * card cryptogram (8). */
static uint16_t initialize_update_scp02(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data,
					struct keyset_rec *ks, int rec)
{
	struct ss_scp02_keys keys;
	uint8_t challenge[SCP02_CHALLENGE];
	uint8_t *rsp = cmd->rsp;

	if (ks->seq[1] == 0xFF && ks->seq[2] == 0xFF) {
		ss_memzero(ks, sizeof(*ks));
		return SS_SW_ERR_CONDITIONS;
	}
	if (ss_utils_random(challenge, sizeof(challenge)) < 0) {
		ss_memzero(ks, sizeof(*ks));
		return SS_SW_ERR_MEMORY;
	}
	memcpy(keys.enc, ks->enc, SCP02_KEY_LEN);
	memcpy(keys.mac, ks->mac, SCP02_KEY_LEN);
	memcpy(keys.dek, ks->dek, SCP02_KEY_LEN);
	ss_scp02_session_init(&isd->scp02, &keys, ks->seq + 1, data, challenge);
	isd->key_rec = rec;

	memset(rsp, 0x00, 10);
	rsp[10] = ks->kvn;
	rsp[11] = 0x02;
	memcpy(rsp + 12, ks->seq + 1, 2);
	memcpy(rsp + 14, challenge, SCP02_CHALLENGE);
	ss_scp02_card_cryptogram(rsp + 20, &isd->scp02);
	cmd->rsp_len = 28;

	ss_memzero(ks, sizeof(*ks));
	ss_memzero(&keys, sizeof(keys));
	return SS_SW_OK;
}

/* EXTERNAL AUTHENTICATE of SCP02 (E.5.2): security level '00', '01' or
 * '03', with R-MAC ('1x'); the sequence counter of the key set counts the
 * session */
static uint16_t external_authenticate_scp02(struct isd_session *isd, struct ss_applet_cmd *cmd)
{
	struct keyset_rec ks;
	uint8_t sl = cmd->p1;
	unsigned int seq;

	if (cmd->p2 != 0x00 ||
	    !((sl & ~SCP02_SL_RMAC) == 0x00 || (sl & ~SCP02_SL_RMAC) == 0x01 || (sl & ~SCP02_SL_RMAC) == 0x03)) {
		session_abort(isd);
		return SS_SW_ERR_P1P2_INCORRECT;
	}
	if (cmd->lc != 2 * SCP02_BLOCK) {
		session_abort(isd);
		return SS_SW_ERR_LENGTH;
	}
	if (ss_scp02_external_authenticate(&isd->scp02, cmd->cla, sl, cmd->data, cmd->lc) < 0) {
		SS_LOGP(SADMIN, LERROR, "EXTERNAL AUTHENTICATE failed\n");
		session_abort(isd);
		return SW_AUTH_FAILED;
	}
	if (isd->ota_kvn)
		return ota_session_counted(isd, sl);
	if (ks_read(key_sd(isd), isd->key_rec, &ks) < 0) {
		session_abort(isd);
		return SS_SW_ERR_MEMORY;
	}
	seq = ((unsigned int)ks.seq[1] << 8 | ks.seq[2]) + 1;
	ks.seq[1] = (uint8_t)(seq >> 8);
	ks.seq[2] = (uint8_t)seq;
	if (ks_write(key_sd(isd), isd->key_rec, &ks) < 0) {
		ss_memzero(&ks, sizeof(ks));
		session_abort(isd);
		return SS_SW_ERR_MEMORY;
	}
	ss_memzero(&ks, sizeof(ks));
	SS_LOGP(SADMIN, LINFO, "SCP02 session open, security level %02x\n", sl);
	return SS_SW_OK;
}

/* INITIALIZE UPDATE (Amendment D 7.1.1) */
static uint16_t initialize_update(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct keyset_rec ks;
	struct ss_scp03_keys keys;
	uint8_t challenge[SCP03_S8];
	uint32_t seq;
	uint8_t *rsp = cmd->rsp;
	int rec;

	session_abort(isd);
	if (cmd->p2 != 0x00)
		return SS_SW_ERR_P1P2_INCORRECT;
	if (lc != SCP03_S8)
		return SS_SW_ERR_LENGTH;

	rec = keyset_find(key_sd(isd), cmd->p1, &ks);
	/* the OTA key sets of the ISD: SCP02 with KIc, KID and KIK */
	if (rec < 0 && cmd->p1 && key_sd(isd)->rec < 0)
		return initialize_update_ota(isd, cmd, data);
	if (rec >= 0 && keyset_psk(&ks)) {
		ss_memzero(&ks, sizeof(ks));
		rec = -1;
	}
	if (rec < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (keyset_des(&ks))
		return initialize_update_scp02(isd, cmd, data, &ks, rec);

	/* The sequence counter of the key set counts the sessions; the card
	 * challenge is derived from its new value (6.2.2.1). It never wraps. */
	seq = (ks.seq[0] << 16) | (ks.seq[1] << 8) | ks.seq[2];
	if (seq >= 0xFFFFFF) {
		ss_memzero(&ks, sizeof(ks));
		return SS_SW_ERR_CONDITIONS;
	}
	seq++;
	ks.seq[0] = seq >> 16;
	ks.seq[1] = seq >> 8;
	ks.seq[2] = seq;
	if (ks_write(key_sd(isd), rec, &ks) < 0) {
		ss_memzero(&ks, sizeof(ks));
		return SS_SW_ERR_MEMORY;
	}

	/* the card challenge from the AID of the security domain whose keys
	 * the session has */
	keyset_to_keys(&keys, &ks);
	ss_scp03_card_challenge(challenge, &keys, ks.seq, key_sd(isd)->aid, key_sd(isd)->aid_len);
	ss_scp03_session_init(&isd->scp, &keys, data, challenge);
	isd->key_rec = rec;

	/* key diversification data (10), key information (KVN, SCP, i), card
	 * challenge, card cryptogram, sequence counter */
	memset(rsp, 0x00, 10);
	rsp[10] = ks.kvn;
	rsp[11] = 0x03;
	rsp[12] = SCP03_I_PARAM;
	memcpy(rsp + 13, challenge, SCP03_S8);
	ss_scp03_cryptogram(rsp + 21, &isd->scp, SCP03_DC_CARD_CRYPTOGRAM);
	memcpy(rsp + 29, ks.seq, 3);
	cmd->rsp_len = 32;

	ss_memzero(&ks, sizeof(ks));
	ss_memzero(&keys, sizeof(keys));
	return SS_SW_OK;
}

/* EXTERNAL AUTHENTICATE (Amendment D 7.1.2) */
static uint16_t external_authenticate(struct isd_session *isd, struct ss_applet_cmd *cmd)
{
	uint8_t sl = cmd->p1;

	if (isd->scp02.state == SS_SCP02_INITIATED)
		return external_authenticate_scp02(isd, cmd);
	if (isd->scp.state != SS_SCP03_INITIATED) {
		session_abort(isd);
		return SS_SW_ERR_CONDITIONS;
	}
	if (cmd->p2 != 0x00 || !(sl == 0x00 || sl == 0x01 || sl == 0x03 || sl == 0x11 || sl == 0x13 || sl == 0x33)) {
		session_abort(isd);
		return SS_SW_ERR_P1P2_INCORRECT;
	}
	if (cmd->lc != 2 * SCP03_S8) {
		session_abort(isd);
		return SS_SW_ERR_LENGTH;
	}
	if (ss_scp03_external_authenticate(&isd->scp, cmd->cla, sl, cmd->data, cmd->lc) < 0) {
		SS_LOGP(SADMIN, LERROR, "EXTERNAL AUTHENTICATE failed\n");
		session_abort(isd);
		return SW_AUTH_FAILED;
	}
	SS_LOGP(SADMIN, LINFO, "secure channel session open, security level %02x\n", sl);
	return SS_SW_OK;
}

/* ------------------------------------------------------------------------
 * GET DATA
 * ---------------------------------------------------------------------- */

/* ------------------------------------------------------------------------
 * Delegated Management: tokens and receipts (9.3.2, 9.5, 11.1.6, annex C)
 * ---------------------------------------------------------------------- */

/* The Issuer Identification Number of the ISD (EF a029); its length */
static int dm_iin(uint8_t *out, size_t max)
{
	uint8_t d[DM_LEN];

	if (ef_read(DM_FID, 0, d, sizeof(d)) < 0 || !d[2] || d[2] > 16 || d[2] > max)
		return -1;
	memcpy(out, d + 3, d[2]);
	return d[2];
}

/* The Card Image Number: the ICCID */
static int dm_cin(uint8_t *out, size_t max)
{
	struct ss_list path;
	struct ss_buf *b = NULL;
	int n = -1;

	ss_fs_init(&path);
	if (ss_fs_select(&path, 0x2FE2) == 0)
		b = ss_storage_read_file(&path, 0, 10);
	ss_path_reset(&path);
	if (b && b->len <= max) {
		memcpy(out, b->data, b->len);
		n = (int)b->len;
	}
	ss_buf_free(b);
	return n;
}

/* ISO/IEC 9797-1 MAC algorithm 3 with DES ("single DES plus final triple
 * DES", B.1.2.2), the data padded by B.1.3 ('80' then '00') */
static void dm_des_mac(const uint8_t key[16], const uint8_t *d, size_t len, uint8_t out[8])
{
	struct ss_des_key k1, k2;
	uint8_t h[8] = { 0 }, x[8];
	size_t i, j;

	ss_des_setkey(&k1, key);
	ss_des_setkey(&k2, key + 8);
	for (i = 0; i <= len; i += 8) {
		for (j = 0; j < 8; j++) {
			uint8_t b = i + j < len ? d[i + j] : i + j == len ? 0x80 : 0x00;

			x[j] = h[j] ^ b;
		}
		ss_des_block(&k1, false, x, h);
		if (i + 8 > len)
			break;
	}
	ss_des_block(&k2, true, h, x);
	ss_des_block(&k1, false, x, out);
	ss_memzero(&k1, sizeof(k1));
	ss_memzero(&k2, sizeof(k2));
}

/* Asymmetric token and receipt keys (C.1.1, table C-1): an RSA public key
 * ('A1' modulus, 'A0' exponent) or an ECC public key ('B0' with 'F0') as the
 * token key (KVN '70'), an RSA private key ('A2' modulus and 'A3' exponent,
 * or 'A4' to 'A8' of the Chinese remainder form) or an ECC private key
 * ('B1' with 'F0') as the receipt key (KVN '71'); the ECC keys on the curves
 * preloaded as table B-2 names them ('F0' '00' to '08'). EF A02C, linear
 * fixed, DM_ASYM_RECS records of DM_ASYM_REC bytes for each key, read as one
 * area: the kind (the key type that makes it, 'FF' none), then the
 * components, each its key type, a length of 2 bytes and the value, up to
 * 'FF'. */
#define DM_ASYM_FID 0xA02C
#define DM_ASYM_REC 128
#define DM_ASYM_RECS 8
#define DM_ASYM_SLOT (DM_ASYM_REC * DM_ASYM_RECS)
#define DM_SIG_MAX 256
#define DM_RSA_MIN 128
#define DM_RSA_MAX 256
/* RSA receipt keys up to 2048 bits: a response of more than 256 bytes
 * goes out by GET RESPONSE (11.1.5.2) */
#define DM_RSA_RECEIPT_MAX 256
#define KT_RSA_E 0xA0
#define KT_RSA_N 0xA1
#define KT_RSA_PRIV_N 0xA2
#define KT_RSA_D 0xA3
#define KT_RSA_P 0xA4
#define KT_RSA_Q 0xA5
#define KT_RSA_QINV 0xA6
#define KT_RSA_DP 0xA7
#define KT_RSA_DQ 0xA8
#define KT_EC_PUB 0xB0
#define KT_EC_PRIV 0xB1
#define KT_EC_REF 0xF0

/* The component of key type t in a slot; NULL if none */
static const uint8_t *asym_comp(const uint8_t *slot, uint8_t t, size_t *len)
{
	return ss_gp_comp(slot + 1, DM_ASYM_SLOT - 1, t, len);
}

/* The slot of KVN '70' or '71' into slot; its kind, 0 without a key */
static uint8_t asym_load(uint8_t kvn, uint8_t *slot)
{
	unsigned int base = (kvn == KVN_RECEIPT) * DM_ASYM_RECS, i;

	for (i = 0; i < DM_ASYM_RECS; i++) {
		if (ef_read(DM_ASYM_FID, base + i, slot + i * DM_ASYM_REC, DM_ASYM_REC) < 0)
			return 0;
	}
	return slot[0] == 0xFF ? 0 : slot[0];
}

static int asym_store(uint8_t kvn, const uint8_t *slot)
{
	unsigned int base = (kvn == KVN_RECEIPT) * DM_ASYM_RECS, i;

	for (i = 0; i < DM_ASYM_RECS; i++) {
		if (ef_write(DM_ASYM_FID, base + i, slot + i * DM_ASYM_REC, DM_ASYM_REC) < 0)
			return -1;
	}
	return 0;
}

static bool asym_present(uint8_t kvn)
{
	static uint8_t slot[DM_ASYM_SLOT];
	bool r = asym_load(kvn, slot) != 0;

	ss_memzero(slot, sizeof(slot));
	return r;
}

static int dm_rng(void *arg, uint8_t *buf, size_t len)
{
	(void)arg;
	return ss_utils_random(buf, len) == 0 ? 0 : -1;
}

/* The curve of the ECC key of a slot (gp_ecc.c): c may point into slot or
 * into set */
static bool slot_curve(const uint8_t *slot, struct ss_curve *c, uint8_t set[SS_GP_EC_SET])
{
	bool own;

	return ss_gp_ec_curve(slot + 1, DM_ASYM_SLOT - 1, c, set, &own);
}

/* An RSA token: RSASSA-PKCS1-v1_5 with SHA-1 for a modulus of 1024 bits
 * (B.3.1.1), RSASSA-PSS with SHA-256, MGF1 of SHA-256 and a salt of 32
 * bytes above (B.3.2.1); an ECDSA token in the plain format (B.4.3) */
static bool asym_verify(const uint8_t *slot, const uint8_t *msg, size_t n, const uint8_t *sig, size_t sig_len)
{
	static struct ss_mpi e, nn, s;
	uint8_t em[DM_RSA_MAX], want[DM_RSA_MAX], h[SS_HASH_MAX_LEN];
	const uint8_t *nv, *ev, *q;
	size_t nl, el, ql, modbits, k;
	bool ok = false;

	if (slot[0] == KT_EC_PUB) {
		static uint8_t set[SS_GP_EC_SET];
		struct ss_curve c;

		q = asym_comp(slot, KT_EC_PUB, &ql);
		if (!q || !slot_curve(slot, &c, set))
			return false;
		ss_hash(ss_gp_ec_hash(&c), h, msg, n);
		return ss_ecdsa_verify(&c, q, ql, h, ss_hash_len(ss_gp_ec_hash(&c)), sig, sig_len);
	}
	if (slot[0] != KT_RSA_N)
		return false;
	nv = asym_comp(slot, KT_RSA_N, &nl);
	ev = asym_comp(slot, KT_RSA_E, &el);
	if (!nv || !ev || nl > DM_RSA_MAX || sig_len != nl || ss_mpi_from_bytes(&nn, nv, nl) < 0 ||
	    ss_mpi_from_bytes(&e, ev, el) < 0 || ss_mpi_from_bytes(&s, sig, sig_len) < 0 || ss_mpi_cmp(&s, &nn) >= 0)
		return false;
	k = nl;
	modbits = ss_mpi_bits(&nn);
	if (ss_rsa_exp(em, sig, k, &e, &nn) < 0)
		return false;
	if (modbits <= 1024) {
		ss_hash(SS_HASH_SHA1, h, msg, n);
		ok = ss_rsa_pkcs1_sig_encode(want, k, SS_HASH_SHA1, h) == 0 && !memcmp(want, em, k);
	} else {
		size_t em_len = (modbits - 1 + 7) / 8;

		ss_hash(SS_HASH_SHA256, h, msg, n);
		ok = em_len <= k && (k == em_len || em[0] == 0) &&
		     ss_rsa_pss_verify(em + (k - em_len), modbits, SS_HASH_SHA256, h, SS_SHA256_LEN);
	}
	return ok;
}

/* The encoded message of an RSA receipt of k bytes with a modulus of
 * modbits: RSASSA-PKCS1-v1_5 with SHA-1 up to 1024 bits (Scheme 1,
 * B.3.1.1), RSASSA-PSS with SHA-256, MGF1 of SHA-256 and a random salt of
 * 32 bytes above (Scheme 2, B.3.2.1; table C-1) */
static int rsa_receipt_encode(uint8_t *em, size_t k, size_t modbits, const uint8_t *msg, size_t n)
{
	uint8_t h[SS_HASH_MAX_LEN];
	size_t em_len = (modbits - 1 + 7) / 8;
	int rc;

	if (modbits <= 1024) {
		ss_hash(SS_HASH_SHA1, h, msg, n);
		return ss_rsa_pkcs1_sig_encode(em, k, SS_HASH_SHA1, h);
	}
	ss_hash(SS_HASH_SHA256, h, msg, n);
	if (em_len > k)
		return -1;
	memset(em, 0, k - em_len);
	rc = ss_rsa_pss_encode(em + (k - em_len), modbits, SS_HASH_SHA256, h, SS_SHA256_LEN, dm_rng, NULL);
	ss_memzero(h, sizeof(h));
	return rc;
}

/* A receipt with an RSA private key (rsa_receipt_encode()) or an ECC
 * private key (ECDSA, B.4.3); its length, 0 on an error */
static size_t asym_sign(const uint8_t *slot, const uint8_t *msg, size_t n, uint8_t *out)
{
	static struct ss_rsa_crt crt;
	static struct ss_mpi d, nn;
	uint8_t em[DM_RSA_MAX], h[SS_HASH_MAX_LEN];
	const uint8_t *v[5], *nv, *dv;
	size_t l[5], nl = 0, dl, k = 0, r = 0;
	static const uint8_t crt_types[5] = { KT_RSA_P, KT_RSA_Q, KT_RSA_DP, KT_RSA_DQ, KT_RSA_QINV };
	unsigned int i;

	if (slot[0] == KT_EC_PRIV) {
		static uint8_t set[SS_GP_EC_SET];
		struct ss_curve c;
		int sl;

		dv = asym_comp(slot, KT_EC_PRIV, &dl);
		if (!dv || !slot_curve(slot, &c, set))
			return 0;
		ss_hash(ss_gp_ec_hash(&c), h, msg, n);
		sl = ss_ecdsa_sign(&c, dv, dl, h, ss_hash_len(ss_gp_ec_hash(&c)), out, dm_rng, NULL);
		return sl > 0 ? (size_t)sl : 0;
	}
	if (slot[0] == KT_RSA_PRIV_N) {
		nv = asym_comp(slot, KT_RSA_PRIV_N, &nl);
		dv = asym_comp(slot, KT_RSA_D, &dl);
		if (nv && dv && nl <= DM_RSA_MAX && ss_mpi_from_bytes(&nn, nv, nl) == 0 &&
		    ss_mpi_from_bytes(&d, dv, dl) == 0 && rsa_receipt_encode(em, nl, ss_mpi_bits(&nn), msg, n) == 0 &&
		    ss_rsa_exp(out, em, nl, &d, &nn) == 0)
			r = nl;
	} else if (slot[0] == KT_RSA_P) {
		struct ss_mpi *parts[5] = { &crt.p, &crt.q, &crt.dp, &crt.dq, &crt.qinv };

		for (i = 0; i < 5; i++) {
			v[i] = asym_comp(slot, crt_types[i], &l[i]);
			if (!v[i] || ss_mpi_from_bytes(parts[i], v[i], l[i]) < 0)
				goto out;
		}
		if (ss_mpi_mul(&nn, &crt.p, &crt.q) < 0)
			goto out;
		k = ss_mpi_bytes(&nn);
		if (k <= DM_RSA_MAX && rsa_receipt_encode(em, k, ss_mpi_bits(&nn), msg, n) == 0 &&
		    ss_rsa_crt(out, em, k, &crt) == 0)
			r = k;
	}
out:
	ss_memzero(&crt, sizeof(crt));
	ss_memzero(&d, sizeof(d));
	ss_memzero(em, sizeof(em));
	return r;
}

/* The signature of the token or receipt key over d: 8 bytes with a DES
 * key, 16 with an AES key (CMAC, B.2.2); 0 without the key */
static size_t dm_sign(uint8_t kvn, const uint8_t *d, size_t len, uint8_t out[16])
{
	struct keyset_rec ks;
	struct sd_ref isd;
	size_t n = 0;

	sd_isd(&isd);
	if (keyset_find(&isd, kvn, &ks) < 0 || !keyset_one(&ks)) {
		ss_memzero(&ks, sizeof(ks));
		return 0;
	}
	if (ks.mac[0] == KEY_TYPE_DES) {
		dm_des_mac(ks.enc, d, len, out);
		n = 8;
	} else {
		ss_scp03_cmac(out, ks.enc, ks.key_len & 0x3F, d, len, NULL, 0);
		n = 16;
	}
	ss_memzero(&ks, sizeof(ks));
	return n;
}

/* The part of the input of a token for one command (C.4): P1, P2, the
 * length of the data without the token (one byte, or three from '00 01 00'
 * on), the data; its length in out (at least 5 + len bytes) */
static size_t dm_token_part(uint8_t *out, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
	size_t n = 0;

	out[n++] = p1;
	out[n++] = p2;
	if (len > 255) {
		out[n++] = 0x00;
		out[n++] = (uint8_t)(len >> 8);
	}
	out[n++] = (uint8_t)len;
	memcpy(out + n, data, len);
	return n + len;
}

/* A token over in (n bytes) with the token key */
static bool dm_receipt_key(void);

static uint16_t dm_token_check(const uint8_t *in, size_t n, const uint8_t *token, size_t token_len)
{
	static uint8_t slot[DM_ASYM_SLOT];
	uint8_t want[16];
	size_t sig;
	bool ok;

	/* an asymmetric token key, else a symmetric one */
	if (asym_load(KVN_TOKEN, slot)) {
		ok = asym_verify(slot, in, n, token, token_len);
		ss_memzero(slot, sizeof(slot));
	} else {
		sig = dm_sign(KVN_TOKEN, in, n, want);
		ok = sig && sig == token_len && !ss_ct_memcmp(want, token, sig);
	}
	if (!ok) {
		SS_LOGP(SADMIN, LERROR, "Delegated Management: token wrong or no token key\n");
		return SS_SW_ERR_SECURITY_STATUS;
	}
	/* the operation fails without a receipt key (C.1.1.2), before it
	 * changes anything */
	if (!dm_receipt_key()) {
		SS_LOGP(SADMIN, LERROR, "Delegated Management: no receipt key\n");
		return SS_SW_ERR_REF_NOT_FOUND;
	}
	return SS_SW_OK;
}

/* Verify a token (C.4): over P1, P2, the length of the command data
 * without the token (one byte, three for more than 255), that data; '6982'
 * when it is wrong or the card has no token key */
static uint16_t dm_token_verify(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, const uint8_t *token,
				size_t token_len)
{
	uint8_t *in;
	uint16_t sw;

	if (len > INSTALL_DATA_MAX)
		return SS_SW_ERR_DATA;
	in = SS_ALLOC_N(5 + len);
	if (!in)
		return SS_SW_ERR_MEMORY;
	sw = dm_token_check(in, dm_token_part(in, p1, p2, data, len), token, token_len);
	SS_FREE(in);
	return sw;
}

/* The token identifier ('93' in 'B6') of load or install parameters */
static size_t dm_token_id(const uint8_t *params, size_t len, uint8_t *out, size_t max)
{
	const uint8_t *crt, *id;
	size_t l, il;

	crt = tlv_find(params, len, TAG_CRT_DS, &l);
	if (!crt)
		return 0;
	id = tlv_find(crt, l, TAG_TOKEN_ID, &il);
	if (!id || il > max)
		return 0;
	memcpy(out, id, il);
	return il;
}

/* the room for a response: that of the command less that of an R-MAC and
 * the padding of R-ENCRYPTION */
static size_t rsp_room(const struct ss_applet_cmd *cmd)
{
	return cmd->rsp_max > 32 ? cmd->rsp_max - 32 : 0;
}

/* Whether the ISD has a receipt key (KVN '71'): an asymmetric one or one
 * symmetric key */
static bool dm_receipt_key(void)
{
	static uint8_t slot[DM_ASYM_SLOT];
	uint8_t test[16];
	bool ok = asym_load(KVN_RECEIPT, slot) != 0 || dm_sign(KVN_RECEIPT, (const uint8_t *)"", 0, test) != 0;

	ss_memzero(slot, sizeof(slot));
	ss_memzero(test, sizeof(test));
	return ok;
}

/* The confirmation (11.1.6) in out: length of the receipt, the receipt over
 * the confirmation data and tail (C.5), the confirmation data (counter, SD
 * unique data: IIN || CIN of the ISD, the token identifier); its length,
 * 0 without a receipt key (no confirmation then) */
static size_t dm_confirmation(const uint8_t *token_id, size_t token_id_len, const uint8_t *tail, size_t tail_len,
			      uint8_t *out, size_t max)
{
	static uint8_t slot[DM_ASYM_SLOT];
	uint8_t cd[2 + 2 + 2 + 32 + 1 + 16], d[DM_LEN], in[sizeof(cd) + 64], rcpt[DM_SIG_MAX], test[16];
	size_t n = 0, r, h;
	int iin, cin;
	uint16_t counter;
	bool asym = asym_load(KVN_RECEIPT, slot) != 0;

	if ((!asym && !dm_sign(KVN_RECEIPT, (const uint8_t *)"", 0, test)) || ef_read(DM_FID, 0, d, sizeof(d)) < 0) {
		ss_memzero(slot, sizeof(slot));
		return 0;
	}
	/* the counter goes up by one for each receipt, and stays at its
	 * highest value */
	counter = (uint16_t)(d[0] << 8 | d[1]);
	if (counter != 0xFFFF)
		counter++;
	d[0] = (uint8_t)(counter >> 8);
	d[1] = (uint8_t)counter;
	if (ef_write(DM_FID, 0, d, sizeof(d)) < 0)
		return 0;
	cd[n++] = 2;
	cd[n++] = d[0];
	cd[n++] = d[1];
	iin = dm_iin(cd + n + 1, 16);
	if (iin < 0)
		iin = 0;
	cin = dm_cin(cd + n + 1 + iin, 16);
	if (cin < 0)
		cin = 0;
	cd[n] = (uint8_t)(iin + cin);
	n += 1 + (size_t)(iin + cin);
	if (token_id_len) {
		cd[n++] = (uint8_t)token_id_len;
		memcpy(cd + n, token_id, token_id_len);
		n += token_id_len;
	}
	if (n + tail_len > sizeof(in))
		return 0;
	memcpy(in, cd, n);
	memcpy(in + n, tail, tail_len);
	r = asym ? asym_sign(slot, in, n + tail_len, rcpt) : dm_sign(KVN_RECEIPT, in, n + tail_len, rcpt);
	ss_memzero(slot, sizeof(slot));
	/* the length of the receipt in BER (table 11-13: '00' to '7F', '81 80'
	 * to '81 FF'; '82 01 00' for one of 2048 bits) */
	h = r < 0x80 ? 1 : r <= 0xFF ? 2 : 3;
	if (!r || r > DM_SIG_MAX || h + r + n > max)
		return 0;
	if (h == 3) {
		out[0] = 0x82;
		out[1] = (uint8_t)(r >> 8);
	} else if (h == 2) {
		out[0] = 0x81;
	}
	out[h - 1] = (uint8_t)r;
	memcpy(out + h, rcpt, r);
	memcpy(out + h + r, cd, n);
	return h + r + n;
}

/* The response of a delegated command: the length of the confirmation (in
 * BER) and the confirmation, or '00'. Under Delegated Management the
 * command fails without a confirmation: no receipt key (C.1.1.2, '6A88'),
 * or no room for it ('6A84'); the caller's transaction undoes it. */
static uint16_t dm_response(struct ss_applet_cmd *cmd, bool dm, const uint8_t *token_id, size_t token_id_len,
			    const uint8_t *tail, size_t tail_len)
{
	size_t room = rsp_room(cmd), n = 0, h;

	cmd->rsp_len = 0;
	if (!dm) {
		cmd->rsp[0] = 0;
		cmd->rsp_len = 1;
		return SS_SW_OK;
	}
	if (!dm_receipt_key())
		return SS_SW_ERR_REF_NOT_FOUND;
	if (room > 3)
		n = dm_confirmation(token_id, token_id_len, tail, tail_len, cmd->rsp + 3, room - 3);
	if (!n)
		return SS_SW_ERR_NO_SPACE;
	h = n < 0x80 ? 1 : n <= 0xFF ? 2 : 3;
	memmove(cmd->rsp + h, cmd->rsp + 3, n);
	if (h == 3) {
		cmd->rsp[0] = 0x82;
		cmd->rsp[1] = (uint8_t)(n >> 8);
	} else if (h == 2) {
		cmd->rsp[0] = 0x81;
	}
	cmd->rsp[h - 1] = (uint8_t)n;
	cmd->rsp_len = h + n;
	return SS_SW_OK;
}

/* "len AID" pieces of a receipt */
static size_t dm_lv(uint8_t *out, const uint8_t *v, size_t len)
{
	out[0] = (uint8_t)len;
	memcpy(out + 1, v, len);
	return 1 + len;
}

/* GET DATA 'BF30', Forwarded CASD Data (GP Amendment A 3.3.4; TS 102 226
 * 10.3): of the CASD its data '66' or its certificate store '7F21', in a
 * 'BF30' with a GlobalPlatform class byte, else as it is */
static uint16_t forwarded_casd_data(struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct sd_ref casd;
	uint16_t tag;
	size_t max = rsp_room(cmd), h;
	int n;

	if (lc == 3 && data[0] == 0x5C && data[1] == 0x01 && data[2] == 0x66)
		tag = 0x66;
	else if (lc == 4 && data[0] == 0x5C && data[1] == 0x02 && data[2] == 0x7F && data[3] == 0x21)
		tag = 0x7F21;
	else
		return SS_SW_ERR_DATA;
	if (sd_find(&casd, ss_gp_casd_aid, sizeof(ss_gp_casd_aid)) < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (max < 5)
		return SS_SW_ERR_MEMORY;
	n = ss_gp_casd_get(tag, cmd->rsp + 5, max - 5);
	if (n == -2)
		return SS_SW_ERR_MEMORY;
	if (n < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (!(cmd->cla & 0x80)) {
		memmove(cmd->rsp, cmd->rsp + 5, (size_t)n);
		cmd->rsp_len = (size_t)n;
		return SS_SW_OK;
	}
	h = n < 0x80 ? 3 : n < 0x100 ? 4 : 5;
	memmove(cmd->rsp + h, cmd->rsp + 5, (size_t)n);
	cmd->rsp[0] = 0xBF;
	cmd->rsp[1] = 0x30;
	if (h == 3) {
		cmd->rsp[2] = (uint8_t)n;
	} else if (h == 4) {
		cmd->rsp[2] = 0x81;
		cmd->rsp[3] = (uint8_t)n;
	} else {
		cmd->rsp[2] = 0x82;
		cmd->rsp[3] = (uint8_t)(n >> 8);
		cmd->rsp[4] = (uint8_t)n;
	}
	cmd->rsp_len = h + (size_t)n;
	return SS_SW_OK;
}

static uint16_t get_data(const struct sd_ref *sd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	uint8_t *rsp = cmd->rsp;
	struct keyset_rec ks;
	size_t len = 0;
	int n, i;

	if (cmd->p1 == 0x00 && cmd->p2 == TAG_ADMIN_PARAMS)
		return admin_params_get(sd, cmd, data, lc);
	if (cmd->p1 == 0xBF && cmd->p2 == 0x30)
		return forwarded_casd_data(cmd, data, lc);
	if (!sd_casd(sd)) {
		uint16_t sw = get_data_scp11(sd, cmd, data, lc);

		if (sw)
			return sw;
	}
	if (lc != 0)
		return SS_SW_ERR_LENGTH;
	/* the data of the CASD: '66', the certificate store '7F21', the
	 * objects of its DGI '0070' */
	if (sd_casd(sd) && ((cmd->p1 << 8) | cmd->p2) != 0x00E0 && ((cmd->p1 << 8) | cmd->p2) != 0x00C1) {
		n = ss_gp_casd_get((uint16_t)((cmd->p1 << 8) | cmd->p2), rsp, rsp_room(cmd));
		if (n == -2)
			return SS_SW_ERR_MEMORY;
		if (n < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		cmd->rsp_len = (size_t)n;
		return SS_SW_OK;
	}

	switch ((cmd->p1 << 8) | cmd->p2) {
	case 0x0066: /* card data with the card recognition data */
		rsp[len++] = 0x66;
		rsp[len++] = sizeof(card_recognition_data);
		memcpy(rsp + len, card_recognition_data, sizeof(card_recognition_data));
		len += sizeof(card_recognition_data);
		break;
	case 0x00E0: /* key information template (11.3.3.1) */
		rsp[len++] = 0xE0;
		rsp[len++] = 0;
		n = ks_count(sd);
		for (i = 0; i < n && len + 18 <= RSP_PLAIN_MAX; i++) {
			unsigned int kid;

			if (ks_read(sd, i, &ks) < 0 || !keyset_valid(&ks))
				continue;
			if (keyset_one(&ks)) {
				/* the token or the receipt key */
				rsp[len++] = 0xC0;
				rsp[len++] = 0x04;
				rsp[len++] = KID_ENC;
				rsp[len++] = ks.kvn;
				rsp[len++] = ks.mac[0];
				rsp[len++] = ks.key_len & 0x3F;
				continue;
			}
			if (keyset_psk(&ks)) {
				/* the PSK TLS key and its DEK */
				rsp[len++] = 0xC0;
				rsp[len++] = 0x04;
				rsp[len++] = 0x01;
				rsp[len++] = ks.kvn;
				rsp[len++] = KEY_TYPE_PSK;
				rsp[len++] = ks.key_len & 0x3F;
				rsp[len++] = 0xC0;
				rsp[len++] = 0x04;
				rsp[len++] = 0x02;
				rsp[len++] = ks.kvn;
				rsp[len++] = ks.mac[0];
				rsp[len++] = ks.mac[1];
				continue;
			}
			for (kid = 1; kid <= 3; kid++) {
				rsp[len++] = 0xC0;
				rsp[len++] = 0x04;
				rsp[len++] = kid;
				rsp[len++] = ks.kvn;
				rsp[len++] = keyset_des(&ks) ? KEY_TYPE_DES : KEY_TYPE_AES;
				rsp[len++] = keyset_des(&ks) ? SCP02_KEY_LEN : ks.key_len;
			}
		}
		ss_memzero(&ks, sizeof(ks));
		/* the keys of SCP11 (Amendment F 7.2.2) */
		len += ss_gp_scp11_key_info(scp11_owner(sd), rsp + len, RSP_PLAIN_MAX - len - 1);
		if (len - 2 < 0x80) {
			rsp[1] = (uint8_t)(len - 2);
		} else {
			memmove(rsp + 3, rsp + 2, len - 2);
			rsp[1] = 0x81;
			rsp[2] = (uint8_t)(len - 2);
			len++;
		}
		break;
	case 0x0042: /* Issuer Identification Number of the ISD (11.3.3) */
	case 0x0045: /* Card Image Number */
		if (sd->rec >= 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		n = ((cmd->p1 << 8) | cmd->p2) == 0x0042 ? dm_iin(rsp + 2, 16) : dm_cin(rsp + 2, 16);
		if (n <= 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		rsp[0] = cmd->p2;
		rsp[1] = (uint8_t)n;
		len = 2 + (size_t)n;
		break;
	case 0x00C1: /* sequence counter of the default key set */
		if (keyset_find(sd, 0, &ks) < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		rsp[len++] = 0xC1;
		rsp[len++] = 0x03;
		memcpy(rsp + len, ks.seq, 3);
		len += 3;
		ss_memzero(&ks, sizeof(ks));
		break;
	default:
		return SS_SW_ERR_REF_NOT_FOUND;
	}
	cmd->rsp_len = len;
	return SS_SW_OK;
}

/* ------------------------------------------------------------------------
 * GET STATUS (11.4)
 * ---------------------------------------------------------------------- */

/* One entry of a GET STATUS response in TLV format (table 11-36) */
struct status_entry {
	const uint8_t *aid;
	uint8_t aid_len;
	uint8_t lifecycle;
	const uint8_t *privileges; /* NULL: none */
	const uint8_t *elf_aid; /* applications: their load file */
	uint8_t elf_aid_len;
	const struct ss_applet_module *elf; /* load files: one of their modules */
	bool with_modules;
	uint8_t aid_buf[SS_APPLET_AID_MAX];
	/* the associated security domain (tag 'CC') and its record (-1 the
	 * ISD, -2 none) */
	uint8_t sd_aid[SS_APPLET_AID_MAX];
	uint8_t sd_aid_len;
	int sd_rec;
	/* an application: its registry record (-1 none) */
	int rec;
	uint8_t priv_buf[3];
};

/* Load file idx: the distinct load file AIDs of the modules, then those of
 * the load file handler without modules (libraries); *m one of its
 * modules, NULL for a library */
static bool elf_get(unsigned int idx, uint8_t *aid, size_t *aid_len, const struct ss_applet_module **m)
{
	const struct ss_applet_loader *l = ss_applet_loader_get();
	unsigned int i, j, k = 0;
	uint8_t a[SS_APPLET_AID_MAX];
	size_t al;

	for (i = 0; i < SS_APPLET_MODULES_ALL; i++) {
		const struct ss_applet_module *mi = ss_applet_module_get(i);
		bool first = true;

		if (!mi)
			continue;
		for (j = 0; j < i && first; j++) {
			const struct ss_applet_module *o = ss_applet_module_get(j);

			if (o && o->elf_aid_len == mi->elf_aid_len && !memcmp(o->elf_aid, mi->elf_aid, mi->elf_aid_len))
				first = false;
		}
		if (!first || k++ != idx)
			continue;
		memcpy(aid, mi->elf_aid, mi->elf_aid_len);
		*aid_len = mi->elf_aid_len;
		*m = mi;
		return true;
	}
	for (j = 0; l && l->elf_at && l->elf_at(j, a, &al); j++) {
		bool modules = false;

		if (al > SS_APPLET_AID_MAX)
			continue;
		for (i = 0; i < SS_APPLET_MODULES_ALL && !modules; i++) {
			const struct ss_applet_module *mi = ss_applet_module_get(i);

			modules = mi && mi->elf_aid_len == al && !memcmp(mi->elf_aid, a, al);
		}
		if (modules || k++ != idx)
			continue;
		memcpy(aid, a, al);
		*aid_len = al;
		*m = NULL;
		return true;
	}
	return false;
}

/* An entry in the format of older versions of the specification (P2 b2
 * '0', out of scope since 2.2): AID length, AID, life cycle state, the
 * first privilege byte, for P1 '10' the modules (number, then length and
 * AID of each) */
static size_t status_entry_encode_old(uint8_t *out, const struct status_entry *e, uint8_t p1)
{
	size_t len = 0, count_pos;
	unsigned int i;

	out[len++] = e->aid_len;
	memcpy(out + len, e->aid, e->aid_len);
	len += e->aid_len;
	out[len++] = e->lifecycle;
	out[len++] = e->privileges ? e->privileges[0] : 0x00;
	if (p1 == 0x10) {
		count_pos = len;
		out[len++] = 0;
		for (i = 0; e->elf && i < SS_APPLET_MODULES_ALL; i++) {
			const struct ss_applet_module *m = ss_applet_module_get(i);

			if (!m || m->elf_aid_len != e->aid_len || memcmp(m->elf_aid, e->aid, e->aid_len))
				continue;
			if (len + 1 + m->module_aid_len > RSP_PLAIN_MAX)
				break;
			out[len++] = m->module_aid_len;
			memcpy(out + len, m->module_aid, m->module_aid_len);
			len += m->module_aid_len;
			out[count_pos]++;
		}
	}
	return len;
}

static size_t put_tlv(uint8_t *out, uint16_t tag, const uint8_t *val, size_t len)
{
	size_t n = 0;

	if (tag > 0xFF)
		out[n++] = tag >> 8;
	out[n++] = tag;
	out[n++] = len;
	memcpy(out + n, val, len);
	return n + len;
}

/* Encode an entry into out (at least RSP_PLAIN_MAX bytes) */
static size_t status_entry_encode(uint8_t *out, const struct status_entry *e)
{
	uint8_t body[RSP_PLAIN_MAX];
	size_t len = 0;
	unsigned int i;

	len += put_tlv(body + len, 0x4F, e->aid, e->aid_len);
	len += put_tlv(body + len, 0x9F70, &e->lifecycle, 1);
	if (e->privileges)
		len += put_tlv(body + len, 0xC5, e->privileges, 3);
	/* the Implicit Selection parameters of an application (table 11-36) */
	if (e->rec >= 0) {
		uint8_t cf[IMPLICIT_MAX];
		size_t n = implicit_read((unsigned int)e->rec, cf);

		for (i = 0; i < n; i++)
			len += put_tlv(body + len, 0xCF, cf + i, 1);
	}
	if (e->elf_aid)
		len += put_tlv(body + len, 0xC4, e->elf_aid, e->elf_aid_len);
	if (e->sd_aid_len)
		len += put_tlv(body + len, 0xCC, e->sd_aid, e->sd_aid_len);
	if (e->elf && e->with_modules) {
		for (i = 0; i < SS_APPLET_MODULES_ALL; i++) {
			const struct ss_applet_module *m = ss_applet_module_get(i);

			if (!m || m->elf_aid_len != e->aid_len || memcmp(m->elf_aid, e->aid, e->aid_len))
				continue;
			if (len + 2 + m->module_aid_len > sizeof(body) - 2)
				break;
			len += put_tlv(body + len, 0x84, m->module_aid, m->module_aid_len);
		}
	}
	out[0] = 0xE3;
	out[1] = len;
	memcpy(out + 2, body, len);
	return len + 2;
}

/* Entry idx of the subset P1, false when there are no more. Load files are
 * the distinct load file AIDs of the registered modules. */
static bool status_entry_get(uint8_t p1, unsigned int idx, struct status_entry *e, struct ss_applet_instance *inst)
{
	unsigned int i, j, k = 0;
	int n;

	struct sd_ref sd;

	memset(e, 0, sizeof(*e));
	e->sd_rec = -2;
	e->rec = -1;
	switch (p1) {
	case 0x80:
		if (idx != 0)
			return false;
		e->aid = ss_gp_isd_aid;
		e->aid_len = sizeof(ss_gp_isd_aid);
		e->lifecycle = ss_gp_card_lifecycle();
		ss_gp_isd_privileges_now(e->priv_buf);
		e->privileges = e->priv_buf;
		return true;
	case 0x40:
		n = ss_applet_registry_count();
		for (i = 0; n > 0 && i < (unsigned int)n; i++) {
			const struct ss_applet_module *m;

			if (ss_applet_registry_read(i, inst) != 1 || k++ != idx)
				continue;
			e->aid = inst->aid;
			e->aid_len = inst->aid_len;
			e->rec = (int)i;
			e->lifecycle = inst->lifecycle;
			e->privileges = inst->privileges;
			m = ss_applet_module_find(NULL, 0, inst->module_aid, inst->module_aid_len);
			if (m) {
				e->elf_aid = m->elf_aid;
				e->elf_aid_len = m->elf_aid_len;
			}
			if (sd_load(&sd, sd_of(inst)) < 0)
				sd_isd(&sd);
			e->sd_rec = sd.rec;
			memcpy(e->sd_aid, sd.aid, sd.aid_len);
			e->sd_aid_len = sd.aid_len;
			return true;
		}
		return false;
	case 0x20:
	case 0x10: {
		const struct ss_applet_module *m;
		size_t al;

		if (!elf_get(idx, e->aid_buf, &al, &m))
			return false;
		e->aid = e->aid_buf;
		e->aid_len = (uint8_t)al;
		e->lifecycle = SS_GP_ELF_LOADED;
		e->elf = m;
		e->with_modules = p1 == 0x10;
		elf_sd_get(e->aid, e->aid_len, e->sd_aid, &e->sd_aid_len);
		e->sd_rec = elf_sd_rec(e->aid, e->aid_len);
		return true;
	}
	default:
		return false;
	}
}

static uint16_t get_status(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct status_entry e;
	struct ss_applet_instance inst;
	uint8_t entry[RSP_PLAIN_MAX + 2];
	const uint8_t *qual;
	size_t qual_len, len = 0, n;
	unsigned int idx;
	bool found = false;

	if (cmd->p1 != 0x80 && cmd->p1 != 0x40 && cmd->p1 != 0x20 && cmd->p1 != 0x10)
		return SS_SW_ERR_P1P2_INCORRECT;
	/* the TLV format, or the one of older versions; first or next
	 * occurrence */
	if ((cmd->p2 & 0xFC) != 0x00)
		return SS_SW_ERR_P1P2_INCORRECT;

	/* search criteria: AID ('4F'), optionally followed by a tag list
	 * ('5C', ignored: all tags are returned) */
	if (lc < 2 || data[0] != 0x4F || data[1] > SS_APPLET_AID_MAX || (size_t)data[1] + 2 > lc)
		return SS_SW_ERR_DATA;
	qual = data + 2;
	qual_len = data[1];

	if (cmd->p2 & 0x01) {
		if (!isd->status_pending || isd->status_p1 != cmd->p1)
			return SS_SW_ERR_REF_NOT_FOUND;
		idx = isd->status_next;
	} else {
		idx = 0;
	}
	isd->status_pending = false;

	for (; status_entry_get(cmd->p1, idx, &e, &inst); idx++) {
		if (qual_len && (e.aid_len < qual_len || memcmp(e.aid, qual, qual_len)))
			continue;
		/* a Supplementary Security Domain sees itself and what is
		 * associated with it, with Global Registry everything
		 * (9.6.5) */
		if (isd->sd.rec >= 0 && !(isd->sd.privileges[1] & SS_GP_PRIV2_GLOBAL_REGISTRY) &&
		    !(cmd->p1 == 0x40 && e.rec == isd->sd.rec) &&
		    (cmd->p1 == 0x80 || e.sd_rec < -1 || !sd_under(e.sd_rec, &isd->sd)))
			continue;
		n = (cmd->p2 & 0x02) ? status_entry_encode(entry, &e) : status_entry_encode_old(entry, &e, cmd->p1);
		if (len + n > RSP_PLAIN_MAX) {
			isd->status_pending = true;
			isd->status_p1 = cmd->p1;
			isd->status_next = idx;
			break;
		}
		memcpy(cmd->rsp + len, entry, n);
		len += n;
		found = true;
	}
	if (!found)
		return SS_SW_ERR_REF_NOT_FOUND;
	cmd->rsp_len = len;
	return isd->status_pending ? SW_MORE_DATA : SS_SW_OK;
}

/* ------------------------------------------------------------------------
 * PUT KEY (11.8, Amendment D 7.2)
 * ---------------------------------------------------------------------- */

/* Decrypt key data with the DEK of the session: SCP02 its DEK session key
 * (Triple DES ECB, blocks of 8), SCP03 the static DEK of its key set (AES
 * CBC, blocks of 16); by remote application management the static DEK in
 * session_keys, Triple DES ECB or AES CBC (TS 102 226 8.2.1.5). Returns the
 * block size, 0 on failure. */
static size_t dek_decrypt(const struct isd_session *isd, const struct ss_scp03_keys *session_keys, uint8_t *data,
			  size_t len, bool check_only)
{
	if (isd->remote && isd->dek_des) {
		size_t kl = session_keys->key_len == 24 ? 24 : SCP02_KEY_LEN;

		if (len % SCP02_BLOCK ||
		    (!check_only &&
		     ss_utils_des_crypt(data, len, session_keys->dek, kl, isd->dek_cbc ? DES_CBC : DES_ECB, true) < 0))
			return 0;
		return SCP02_BLOCK;
	}
	if (isd->scp02.state == SS_SCP02_AUTHENTICATED) {
		if (len % SCP02_BLOCK || (!check_only && ss_scp02_dek_decrypt(&isd->scp02, data, len) < 0))
			return 0;
		return SCP02_BLOCK;
	}
	if (len % SCP03_BLOCK)
		return 0;
	if (!check_only)
		ss_scp03_dek_decrypt(session_keys, data, len);
	return SCP03_BLOCK;
}

/* Parse and decrypt one key data field in the basic format (table 11-68):
 * an AES key (type '88') of 16, 24 or 32 bytes or a DES key ('80') of 16.
 * Returns the number of bytes used, or 0 with *sw set. */
static size_t key_data_parse(const struct isd_session *isd, const struct ss_scp03_keys *session_keys, const uint8_t *in,
			     size_t avail, uint8_t *key, uint8_t *key_len, uint8_t *key_type, uint16_t *sw)
{
	uint8_t block[SCP03_KEY_MAX + SCP03_BLOCK];
	uint8_t kcv[3];
	size_t pos = 0, kcb_len, clear_len;
	size_t bs = isd->scp02.state == SS_SCP02_AUTHENTICATED || (isd->remote && isd->dek_des) ? SCP02_BLOCK :
												  SCP03_BLOCK;
	const uint8_t *kcb;

	*sw = SS_SW_ERR_DATA;
	if (avail < 2)
		return 0;
	*key_type = in[pos++];
	if (*key_type != KEY_TYPE_AES && *key_type != KEY_TYPE_DES) {
		*sw = SW_ALGORITHM_NOT_SUPPORTED;
		return 0;
	}
	kcb_len = in[pos++];
	if (kcb_len >= 0x80 || pos + kcb_len + 1 > avail)
		return 0;
	kcb = in + pos;
	pos += kcb_len;

	/* A key whose length is not a multiple of the block size is padded and
	 * preceded by its length (table 11-70) */
	if (kcb_len % bs) {
		clear_len = kcb[0];
		kcb++;
		kcb_len--;
		if (kcb_len % bs || clear_len > kcb_len || kcb_len - clear_len >= bs)
			return 0;
	} else {
		clear_len = kcb_len;
	}
	if ((*key_type == KEY_TYPE_AES ? !ss_scp03_key_len_valid(clear_len) : clear_len != SCP02_KEY_LEN) ||
	    kcb_len > sizeof(block))
		return 0;
	memcpy(block, kcb, kcb_len);
	if (!dek_decrypt(isd, session_keys, block, kcb_len, false)) {
		ss_memzero(block, sizeof(block));
		return 0;
	}
	memcpy(key, block, clear_len);
	*key_len = clear_len;
	ss_memzero(block, sizeof(block));

	/* key check value: none or 3 bytes */
	if (in[pos] != 0 && in[pos] != 3)
		return 0;
	if (in[pos] == 3) {
		if (pos + 4 > avail)
			return 0;
		if (*key_type == KEY_TYPE_DES)
			ss_scp02_kcv(kcv, key, clear_len);
		else
			ss_scp03_kcv(kcv, key, clear_len);
		if (memcmp(kcv, in + pos + 1, 3)) {
			*sw = SW_INVALID_KCV;
			return 0;
		}
	}
	pos += 1 + in[pos];
	*sw = SS_SW_OK;
	return pos;
}

/* ------------------------------------------------------------------------
 * PUT KEY of an OTA key set by remote application management (TS 102 226
 * 8.2.1.5): key version '01'..'0F', key identifiers 1 KIc, 2 KID, 3 DEK
 * (KIK). The keys are ciphered with the DEK of the key set whose keys
 * change, or for a new key set with the DEK of the key version of the
 * command packet: an AES DEK in CBC mode, each key preceded by its length
 * and padded (8.2.1.5.1), a Triple DES DEK in ECB mode (8.2.1.5.2).
 * ---------------------------------------------------------------------- */

#define OTA_KVN_MAX 0x0F
#define KEY_TYPE_3DES_CBC 0x82

/* Algorithm nibble of a key type and length; 0 for none */
static uint8_t ota_alg(uint8_t type, size_t len)
{
	if (type == KEY_TYPE_AES && (len == 16 || len == 24 || len == 32))
		return 0x02;
	if (type == KEY_TYPE_DES || type == KEY_TYPE_3DES_CBC)
		return len == 16 ? 0x05 : len == 24 ? 0x09 : 0;
	return 0;
}

static void ota_kcv(uint8_t out[3], uint8_t alg, const uint8_t *key, size_t len)
{
	uint8_t block[8] = { 0 };

	if (alg == 0x02) {
		ss_scp03_kcv(out, key, len);
		return;
	}
	ss_utils_des_crypt(block, sizeof(block), key, len, DES_ECB, false);
	memcpy(out, block, 3);
	ss_memzero(block, sizeof(block));
}

#ifndef CONFIG_DISABLE_SMS
/* One key data field: type, length, key data value, KCV. Returns the
 * bytes used, 0 with *sw set. */
static size_t ota_key_parse(const uint8_t *in, size_t avail, uint8_t id, const struct ss_ota_keyset *dek, uint8_t *alg,
			    uint8_t *key, uint8_t *key_len, uint16_t *sw)
{
	uint8_t block[48], kcv[3];
	size_t pos = 0, l, clear, cipher_len;
	bool aes_dek = dek->k[2].alg == 0x02;
	const uint8_t *v;
	uint8_t type;

	*sw = SS_SW_ERR_DATA;
	if (avail < 3)
		return 0;
	type = in[pos++];
	l = in[pos++];
	if (l >= 0x80 || pos + l + 1 > avail)
		return 0;
	v = in + pos;
	pos += l;
	if (aes_dek) {
		/* key length, ciphered key (whole blocks), MAC length of an
		 * AES KID */
		if (l < 17)
			return 0;
		clear = v[0];
		cipher_len = (clear + 15) / 16 * 16;
		if (1 + cipher_len != l && !(1 + cipher_len + 1 == l && type == KEY_TYPE_AES && id == 2))
			return 0;
		/* this card makes 8-byte checksums only */
		if (1 + cipher_len + 1 == l && v[1 + cipher_len] != 8)
			return 0;
		if (cipher_len > sizeof(block))
			return 0;
		memcpy(block, v + 1, cipher_len);
		ss_utils_aes_decrypt(block, cipher_len, dek->k[2].key, dek->k[2].len);
	} else {
		clear = cipher_len = l;
		if (cipher_len % 8 || cipher_len > sizeof(block))
			return 0;
		memcpy(block, v, cipher_len);
		if (ss_utils_des_crypt(block, cipher_len, dek->k[2].key, dek->k[2].len, DES_ECB, true) < 0) {
			ss_memzero(block, sizeof(block));
			return 0;
		}
	}
	/* AES keys only under an AES DEK of the same or a greater length
	 * (8.2.1.5.1) */
	if (type == KEY_TYPE_AES && (!aes_dek || clear > dek->k[2].len)) {
		ss_memzero(block, sizeof(block));
		return 0;
	}
	*alg = ota_alg(type, clear);
	if (!*alg || clear > SS_OTA_KEY_MAX) {
		*sw = SW_ALGORITHM_NOT_SUPPORTED;
		ss_memzero(block, sizeof(block));
		return 0;
	}
	memcpy(key, block, clear);
	*key_len = (uint8_t)clear;
	ss_memzero(block, sizeof(block));
	/* KCV: none or 3 bytes */
	if (in[pos] != 0 && in[pos] != 3)
		return 0;
	if (in[pos] == 3) {
		if (pos + 4 > avail)
			return 0;
		ota_kcv(kcv, *alg, key, clear);
		if (memcmp(kcv, in + pos + 1, 3)) {
			*sw = SW_INVALID_KCV;
			return 0;
		}
	}
	pos += 1 + in[pos];
	*sw = SS_SW_OK;
	return pos;
}

static uint16_t ota_put_key(struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct ss_ota_keyset ks, dek, other;
	uint8_t new_kvn = data[0], first = cmd->p2 & 0x7F, id;
	size_t pos = 1, n;
	uint16_t sw = SS_SW_OK;
	unsigned int count = 0;

	if (first < 1 || first > 3 || cmd->p1 > OTA_KVN_MAX)
		return SS_SW_ERR_P1P2_INCORRECT;
	/* the new KVN must not name another key set */
	if (new_kvn != cmd->p1 && ss_ota_keyset_read(new_kvn, &other) == 0) {
		ss_memzero(&other, sizeof(other));
		return SS_SW_ERR_DATA;
	}
	if (cmd->p1) {
		if (ss_ota_keyset_read(cmd->p1, &ks) < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		if (ss_ota_keyset_read(cmd->p1, &dek) < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
	} else {
		memset(&ks, 0xFF, sizeof(ks));
		/* a new key set starts its SCP02 sequence counter at 0 */
		ks.seq[0] = ks.seq[1] = 0;
		if (ss_ota_keyset_read(ss_ota_packet_kvn(), &dek) < 0)
			return SS_SW_ERR_CONDITIONS;
	}
	if (dek.k[2].alg == 0xFF || !dek.k[2].len) {
		sw = SS_SW_ERR_CONDITIONS;
		goto out;
	}
	for (id = first; pos < lc; id++) {
		if (id > 3) {
			sw = SS_SW_ERR_DATA;
			goto out;
		}
		n = ota_key_parse(data + pos, lc - pos, id, &dek, &ks.k[id - 1].alg, ks.k[id - 1].key,
				  &ks.k[id - 1].len, &sw);
		if (!n)
			goto out;
		memset(ks.k[id - 1].key + ks.k[id - 1].len, 0xFF, SS_OTA_KEY_MAX - ks.k[id - 1].len);
		pos += n;
		count++;
		/* the response: the KCV of each key */
		ota_kcv(cmd->rsp + 1 + 3 * (count - 1), ks.k[id - 1].alg, ks.k[id - 1].key, ks.k[id - 1].len);
	}
	if (!count) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	ks.kvn = new_kvn;
	switch (ss_ota_keyset_write(cmd->p1, &ks)) {
	case 0:
		break;
	case -ENOSPC:
		sw = SS_SW_ERR_NO_SPACE;
		goto out;
	default:
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	cmd->rsp[0] = new_kvn;
	cmd->rsp_len = 1 + 3 * count;
	SS_LOGP(SADMIN, LINFO, "OTA key set %02x stored\n", new_kvn);
out:
	if (sw != SS_SW_OK)
		cmd->rsp_len = 0;
	ss_memzero(&ks, sizeof(ks));
	ss_memzero(&dek, sizeof(dek));
	return sw;
}

#endif

static size_t key_data_parse(const struct isd_session *isd, const struct ss_scp03_keys *session_keys, const uint8_t *in,
			     size_t avail, uint8_t *key, uint8_t *key_len, uint8_t *key_type, uint16_t *sw);

/* PUT KEY of an OTA key set in a secure channel session: the key data of
 * GlobalPlatform (11.8.2.3) under the DEK of the session, KCVs checked;
 * the response is the new KVN and a KCV of each key */
static uint16_t ota_put_key_session(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct ss_scp03_keys session_keys;
	struct keyset_rec cur;
	struct ss_ota_keyset ks, other;
	uint8_t new_kvn = data[0], first = cmd->p2 & 0x7F, id, type, len;
	size_t pos = 1, n;
	uint16_t sw = SS_SW_OK;
	unsigned int count = 0;

	if (first < 1 || first > 3 || cmd->p1 > OTA_KVN_MAX)
		return SS_SW_ERR_P1P2_INCORRECT;
	if (new_kvn != cmd->p1 && ss_ota_keyset_read(new_kvn, &other) == 0) {
		ss_memzero(&other, sizeof(other));
		return SS_SW_ERR_DATA;
	}
	if (cmd->p1) {
		if (ss_ota_keyset_read(cmd->p1, &ks) < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
	} else {
		memset(&ks, 0xFF, sizeof(ks));
		ks.seq[0] = ks.seq[1] = 0;
	}
	/* the DEK of the session: SCP02 its DEK session key, SCP03 the
	 * static DEK of its key set */
	memset(&session_keys, 0, sizeof(session_keys));
	if (isd->scp02.state != SS_SCP02_AUTHENTICATED) {
		if (session_keyset(isd, &session_keys) < 0) {
			sw = SS_SW_ERR_MEMORY;
			goto out;
		}
	}
	for (id = first; pos < lc; id++) {
		if (id > 3) {
			sw = SS_SW_ERR_DATA;
			goto out;
		}
		n = key_data_parse(isd, &session_keys, data + pos, lc - pos, ks.k[id - 1].key, &len, &type, &sw);
		if (!n)
			goto out;
		ks.k[id - 1].alg = ota_alg(type, len);
		ks.k[id - 1].len = len;
		if (!ks.k[id - 1].alg) {
			sw = SW_ALGORITHM_NOT_SUPPORTED;
			goto out;
		}
		memset(ks.k[id - 1].key + len, 0xFF, SS_OTA_KEY_MAX - len);
		pos += n;
		count++;
		ota_kcv(cmd->rsp + 1 + 3 * (count - 1), ks.k[id - 1].alg, ks.k[id - 1].key, len);
	}
	if (!count) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	ks.kvn = new_kvn;
	switch (ss_ota_keyset_write(cmd->p1, &ks)) {
	case 0:
		break;
	case -ENOSPC:
		sw = SS_SW_ERR_NO_SPACE;
		goto out;
	default:
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	cmd->rsp[0] = new_kvn;
	cmd->rsp_len = 1 + 3 * count;
	SS_LOGP(SADMIN, LINFO, "OTA key set %02x stored in a secure channel session\n", new_kvn);
out:
	if (sw != SS_SW_OK)
		cmd->rsp_len = 0;
	ss_memzero(&ks, sizeof(ks));
	ss_memzero(&session_keys, sizeof(session_keys));
	return sw;
}

/* INITIALIZE UPDATE on an OTA key set (EF A00F) whose KIc, KID and KIK are
 * two-key Triple DES keys: SCP02 with them as ENC, MAC and DEK and the
 * sequence counter of the key set, as cards share the key version of OTA
 * and SCP02 */
static uint16_t initialize_update_ota(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data)
{
	struct ss_ota_keyset oks;
	struct keyset_rec ks;
	unsigned int i;
	uint16_t sw;

	if (cmd->p1 > OTA_KVN_MAX || ss_ota_keyset_read(cmd->p1, &oks) < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	for (i = 0; i < 3; i++) {
		if (oks.k[i].alg != 0x05 || oks.k[i].len != SCP02_KEY_LEN) {
			ss_memzero(&oks, sizeof(oks));
			return SS_SW_ERR_REF_NOT_FOUND;
		}
	}
	memset(&ks, 0, sizeof(ks));
	ks.kvn = oks.kvn;
	ks.key_len = KEYSET_DES | SCP02_KEY_LEN;
	ks.seq[1] = oks.seq[0];
	ks.seq[2] = oks.seq[1];
	memcpy(ks.enc, oks.k[0].key, SCP02_KEY_LEN);
	memcpy(ks.mac, oks.k[1].key, SCP02_KEY_LEN);
	memcpy(ks.dek, oks.k[2].key, SCP02_KEY_LEN);
	ss_memzero(&oks, sizeof(oks));
	sw = initialize_update_scp02(isd, cmd, data, &ks, -1);
	if (sw == SS_SW_OK)
		isd->ota_kvn = cmd->p1;
	return sw;
}

/* EXTERNAL AUTHENTICATE done on an OTA key set: its counter counts */
static uint16_t ota_session_counted(struct isd_session *isd, uint8_t sl)
{
	struct ss_ota_keyset oks;
	unsigned int seq;

	if (ss_ota_keyset_read(isd->ota_kvn, &oks) < 0) {
		session_abort(isd);
		return SS_SW_ERR_MEMORY;
	}
	seq = ((unsigned int)oks.seq[0] << 8 | oks.seq[1]) + 1;
	oks.seq[0] = (uint8_t)(seq >> 8);
	oks.seq[1] = (uint8_t)seq;
	if (ss_ota_keyset_write(isd->ota_kvn, &oks) < 0) {
		ss_memzero(&oks, sizeof(oks));
		session_abort(isd);
		return SS_SW_ERR_MEMORY;
	}
	ss_memzero(&oks, sizeof(oks));
	SS_LOGP(SADMIN, LINFO, "SCP02 session open on OTA key set %02x, security level %02x\n", isd->ota_kvn, sl);
	return SS_SW_OK;
}

/* The DEK of PSK TLS keys loaded by remote application management (into
 * session_keys, isd->dek_des, isd->dek_cbc): in an SCP81 session the DEK of
 * its PSK TLS key set, Triple DES or AES, CBC with a zero ICV (GP Amendment
 * B 3.3.3.1, 3.8.3; of the security domain that unwraps the session, also
 * for a trusted command session of another one, 3.3.3.2),
 * for all keys; by the OTA transports (TS 102 226 8.2.1.5) the DEK of
 * the key set whose keys change (kvn, the PSK TLS key set's), or for a new
 * key set (kvn 0) the DEK of the OTA key set of the command packet; Triple
 * DES ECB, AES CBC. 0 or a status word. */
static uint16_t remote_psk_dek(struct isd_session *isd, uint8_t kvn, struct ss_scp03_keys *keys)
{
	memset(keys, 0, sizeof(*keys));
	isd->dek_des = false;
	isd->dek_cbc = false;
#ifdef CONFIG_DISABLE_SMS
	(void)kvn;
	return SS_SW_ERR_CONDITIONS;
#else
	struct keyset_rec ks;
	struct sd_ref isd_ref;
	const struct sd_ref *owner = &isd->sd;
	uint8_t packet_kvn = ss_ota_packet_kvn();

	if (packet_kvn >= KVN_PSK_MIN && packet_kvn <= KVN_PSK_MAX) {
		kvn = packet_kvn;
		isd->dek_cbc = true;
		isd_ref = isd->unwrap_sd;
		owner = &isd_ref;
	} else if (!kvn) {
		struct ss_ota_keyset o;

		if (ss_ota_keyset_read(packet_kvn, &o) < 0 || o.k[2].alg == 0xFF || !o.k[2].len ||
		    o.k[2].len > sizeof(keys->dek)) {
			ss_memzero(&o, sizeof(o));
			return SS_SW_ERR_CONDITIONS;
		}
		isd->dek_des = o.k[2].alg != 0x02;
		keys->key_len = o.k[2].len;
		memcpy(keys->dek, o.k[2].key, o.k[2].len);
		ss_memzero(&o, sizeof(o));
		return 0;
	}
	if (keyset_find(owner, kvn, &ks) < 0 || !keyset_psk(&ks)) {
		ss_memzero(&ks, sizeof(ks));
		return SS_SW_ERR_CONDITIONS;
	}
	isd->dek_des = ks.mac[0] == KEY_TYPE_DES;
	keys->key_len = ks.mac[1];
	memcpy(keys->dek, ks.dek, ks.mac[1]);
	ss_memzero(&ks, sizeof(ks));
	return 0;
#endif
}

/* PUT KEY of a PSK TLS key set (Amendment B 3.8.1): KVN, the PSK key data
 * ('85', the length of the key data, the length of the PSK, the PSK
 * padded and enciphered with the DEK, the key check value: the first 3
 * bytes of its SHA-1 digest), then the DEK (KID 2) in the basic format; P1
 * 0 for a new key set, else the KVN it replaces (without a DEK in the
 * command its DEK stays). The DEK that enciphers them: the session's in an
 * SCP02 or SCP03 session, else remote_psk_dek(). */
static uint16_t put_key_psk(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct keyset_rec ks, cur;
	struct ss_scp03_keys session_keys;
	uint8_t block[SCP03_KEY_MAX + SCP03_BLOCK], digest[SS_SHA1_LEN], kcv[3], dek_type = 0, dek_len = 0;
	size_t pos = 2, kd_len, psk_len, enc_len, end, bs, n;
	uint16_t sw = SS_SW_ERR_DATA;
	int rec, other, nrec;

	if ((cmd->p2 & 0x7F) != KID_ENC || (cmd->p1 & 0x80))
		return SS_SW_ERR_P1P2_INCORRECT;
	if (data[0] < KVN_PSK_MIN || data[0] > KVN_PSK_MAX)
		return SS_SW_ERR_DATA;
	memset(&session_keys, 0, sizeof(session_keys));
	memset(&ks, 0, sizeof(ks));
	if (isd->remote) {
		sw = remote_psk_dek(isd, cmd->p1, &session_keys);
		if (sw)
			return sw;
		sw = SS_SW_ERR_DATA;
	} else if (isd->scp02.state != SS_SCP02_AUTHENTICATED) {
		if (session_keyset(isd, &session_keys) < 0)
			return SS_SW_ERR_MEMORY;
	}
	/* the key data: its length, the length of the PSK, the enciphered
	 * PSK, then the key check value */
	if (!ber_length(data, lc, &pos, &kd_len) || pos + kd_len > lc)
		goto out;
	end = pos + kd_len;
	n = pos;
	if (!ber_length(data, end, &n, &psk_len) || !psk_len || psk_len > SCP03_KEY_MAX)
		goto out;
	enc_len = end - n;
	bs = dek_decrypt(isd, &session_keys, block, enc_len, true);
	if (!bs || enc_len > sizeof(block) || enc_len < psk_len || enc_len - psk_len >= bs)
		goto out;
	memcpy(block, data + n, enc_len);
	if (!dek_decrypt(isd, &session_keys, block, enc_len, false))
		goto out;
	pos = end;
	if (pos + 4 > lc || data[pos] != 3)
		goto out;
	ss_sha1(digest, block, psk_len);
	memcpy(kcv, digest, 3);
	if (memcmp(kcv, data + pos + 1, 3)) {
		sw = SW_INVALID_KCV;
		goto out;
	}
	pos += 4;
	ks.kvn = data[0];
	ks.key_len = (uint8_t)(KEYSET_PSK | psk_len);
	memcpy(ks.enc, block, psk_len);
	/* the DEK of the key set, KID 2 */
	if (pos < lc) {
		n = key_data_parse(isd, &session_keys, data + pos, lc - pos, ks.dek, &dek_len, &dek_type, &sw);
		if (!n)
			goto out;
		pos += n;
	}
	ks.mac[0] = dek_type;
	ks.mac[1] = dek_len;
	if (pos != lc) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	other = keyset_find(&isd->sd, ks.kvn, &cur);
	if (cmd->p1 == 0x00) {
		if (other >= 0) {
			sw = SS_SW_ERR_DATA;
			goto out;
		}
		nrec = ks_count(&isd->sd);
		for (rec = 0; rec < nrec; rec++) {
			if (ks_read(&isd->sd, (unsigned int)rec, &cur) == 0 && !keyset_valid(&cur))
				break;
		}
		if (rec >= nrec) {
			sw = SS_SW_ERR_NO_SPACE;
			goto out;
		}
	} else {
		rec = keyset_find(&isd->sd, cmd->p1, &cur);
		if (rec < 0 || !keyset_psk(&cur) || (other >= 0 && other != rec)) {
			sw = rec < 0 ? SS_SW_ERR_REF_NOT_FOUND : SS_SW_ERR_DATA;
			goto out;
		}
		/* a PSK alone keeps the DEK of the key set it replaces */
		if (!dek_len) {
			memcpy(ks.mac, cur.mac, 2);
			memcpy(ks.dek, cur.dek, sizeof(ks.dek));
		}
	}
	if (!keyset_valid(&ks)) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	if (ks_write(&isd->sd, (unsigned int)rec, &ks) < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	/* the KVN and the key check values */
	cmd->rsp[0] = ks.kvn;
	memcpy(cmd->rsp + 1, kcv, 3);
	cmd->rsp_len = 4;
	if (dek_len) {
		if (dek_type == KEY_TYPE_DES)
			ss_scp02_kcv(cmd->rsp + 4, ks.dek, dek_len);
		else
			ss_scp03_kcv(cmd->rsp + 4, ks.dek, dek_len);
		cmd->rsp_len = 7;
	}
	SS_LOGP(SADMIN, LINFO, "PSK TLS key set %02x stored\n", ks.kvn);
	sw = SS_SW_OK;
out:
	ss_memzero(block, sizeof(block));
	ss_memzero(digest, sizeof(digest));
	ss_memzero(&ks, sizeof(ks));
	ss_memzero(&cur, sizeof(cur));
	ss_memzero(&session_keys, sizeof(session_keys));
	return sw;
}

/* PUT KEY of the token or the receipt key of the ISD (KVN '70', '71'):
 * one key with KID 1, AES or DES, ciphered with the DEK of the session;
 * the response the KVN and the key check value */
static uint16_t put_key_one(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct keyset_rec ks, cur;
	struct ss_scp03_keys session_keys;
	uint8_t key_len, key_type;
	uint16_t sw = SS_SW_OK;
	size_t n;
	int rec, nrec;

	if (isd->sd.rec >= 0)
		return SS_SW_ERR_DATA;
	if ((cmd->p1 != 0x00 && cmd->p1 != data[0]) || (cmd->p2 & 0x7F) != KID_ENC)
		return SS_SW_ERR_P1P2_INCORRECT;
	rec = keyset_find(&isd->sd, data[0], &cur);
	if (cmd->p1 == 0x00 && rec >= 0) {
		ss_memzero(&cur, sizeof(cur));
		return SS_SW_ERR_DATA;
	}
	if (cmd->p1 != 0x00 && rec < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (rec < 0) {
		nrec = ks_count(&isd->sd);
		for (rec = 0; rec < nrec; rec++) {
			if (ks_read(&isd->sd, (unsigned int)rec, &cur) == 0 && !keyset_valid(&cur))
				break;
		}
		if (rec >= nrec) {
			ss_memzero(&cur, sizeof(cur));
			return SS_SW_ERR_NO_SPACE;
		}
	}
	ss_memzero(&cur, sizeof(cur));
	/* the DEK of the session (in an SCP81 session that of its PSK TLS key
	 * set); by remote application management without one no key */
	memset(&session_keys, 0, sizeof(session_keys));
	isd->dek_des = false;
	isd->dek_cbc = false;
	if (isd->remote && scp81_session()) {
		sw = remote_psk_dek(isd, 0, &session_keys);
		if (sw)
			return sw;
		sw = SS_SW_OK;
	} else if (isd->remote) {
		return SS_SW_ERR_CONDITIONS;
	} else if (isd->scp02.state != SS_SCP02_AUTHENTICATED) {
		if (session_keyset(isd, &session_keys) < 0)
			return SS_SW_ERR_MEMORY;
	}
	memset(&ks, 0, sizeof(ks));
	ks.kvn = data[0];
	n = key_data_parse(isd, &session_keys, data + 1, lc - 1, ks.enc, &key_len, &key_type, &sw);
	if (!n)
		goto out;
	if (1 + n != lc) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	ks.key_len = (uint8_t)(KEYSET_ONE | key_len);
	ks.mac[0] = key_type;
	if (!keyset_valid(&ks)) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	if (ks_write(&isd->sd, (unsigned int)rec, &ks) < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	cmd->rsp[0] = ks.kvn;
	if (key_type == KEY_TYPE_DES)
		ss_scp02_kcv(cmd->rsp + 1, ks.enc, key_len);
	else
		ss_scp03_kcv(cmd->rsp + 1, ks.enc, key_len);
	cmd->rsp_len = 4;
	SS_LOGP(SADMIN, LINFO, "key %02x stored\n", ks.kvn);
out:
	ss_memzero(&ks, sizeof(ks));
	ss_memzero(&session_keys, sizeof(session_keys));
	return sw;
}

static bool lv_take_ber(const uint8_t *d, size_t lc, size_t *pos, const uint8_t **val, size_t *len);

/* The DEK of the session for PUT KEY of the ISD's own keys: in an SCP81
 * session that of its PSK TLS key set, in an SCP03 session that of its key
 * set (SCP02 deciphers with its own session); not by remote application
 * management outside an SCP81 session */
static uint16_t put_key_session_dek(struct isd_session *isd, struct ss_scp03_keys *session_keys)
{
	struct keyset_rec cur;
	uint16_t sw;

	memset(session_keys, 0, sizeof(*session_keys));
	isd->dek_des = false;
	isd->dek_cbc = false;
	if (isd->remote && scp81_session()) {
		sw = remote_psk_dek(isd, 0, session_keys);
		return sw ? sw : SS_SW_OK;
	}
	if (isd->remote)
		return SS_SW_ERR_CONDITIONS;
	if (isd->scp02.state != SS_SCP02_AUTHENTICATED) {
		if (session_keyset(isd, session_keys) < 0)
			return SS_SW_ERR_MEMORY;
	}
	return SS_SW_OK;
}

/* The key types of an asymmetric token or receipt key; private ones are
 * ciphered */
static bool asym_type(uint8_t t, bool *private)
{
	*private = t == KT_RSA_D || (t >= KT_RSA_P && t <= KT_RSA_DQ) || t == KT_EC_PRIV;
	return *private || t == KT_RSA_E || t == KT_RSA_N || t == KT_RSA_PRIV_N || t == KT_EC_PUB || t == KT_EC_REF ||
	       (t >= SS_GP_KT_EC_P && t <= SS_GP_KT_EC_K);
}

/* The kind of key the components of slot make for kvn, 0 for none: the token
 * key an RSA or ECC public key, the receipt key an RSA (plain or Chinese
 * remainder) or ECC private key; the lengths checked */
static uint8_t asym_kind(uint8_t kvn, const uint8_t *slot)
{
	static const uint8_t crt[5] = { KT_RSA_P, KT_RSA_Q, KT_RSA_QINV, KT_RSA_DP, KT_RSA_DQ };
	static uint8_t set[SS_GP_EC_SET];
	struct ss_curve curve;
	const uint8_t *v, *ref;
	size_t l, rl, i;
	const struct ss_curve *c = NULL;
	bool own;
	uint8_t t;

	/* the curve of an ECC key: preloaded, loaded (table 11-73) or its own
	 * parameters (table 11-74), which must make a curve to use */
	ref = asym_comp(slot, KT_EC_REF, &rl);
	for (t = SS_GP_KT_EC_P; t <= SS_GP_KT_EC_K && !ref; t++)
		if (asym_comp(slot, t, &l))
			ref = slot;
	if (ref && ss_gp_ec_curve(slot + 1, DM_ASYM_SLOT - 1, &curve, set, &own) &&
	    (!own || ss_gp_ec_params_valid(&curve)))
		c = &curve;
	if (kvn == KVN_TOKEN) {
		if ((v = asym_comp(slot, KT_RSA_N, &l)) && asym_comp(slot, KT_RSA_E, &rl) && l >= DM_RSA_MIN &&
		    l <= DM_RSA_MAX && (v[0] & 0x80) && !ref && !asym_comp(slot, KT_EC_PUB, &rl))
			return KT_RSA_N;
		if ((v = asym_comp(slot, KT_EC_PUB, &l)) && c && ss_ecdsa_public_valid(c, v, l) &&
		    !asym_comp(slot, KT_RSA_N, &rl))
			return KT_EC_PUB;
		return 0;
	}
	if ((v = asym_comp(slot, KT_RSA_PRIV_N, &l)) && asym_comp(slot, KT_RSA_D, &rl) && l >= DM_RSA_MIN &&
	    l <= DM_RSA_RECEIPT_MAX && (v[0] & 0x80) && !ref)
		return KT_RSA_PRIV_N;
	for (i = 0; i < 5 && asym_comp(slot, crt[i], &rl) && rl <= DM_RSA_RECEIPT_MAX / 2; i++)
		;
	if (i == 5 && !ref)
		return KT_RSA_P;
	if ((v = asym_comp(slot, KT_EC_PRIV, &l)) && c && l == ss_ecdsa_order_len(c) && ss_ecdsa_private_valid(c, v, l))
		return KT_EC_PRIV;
	return 0;
}

/* The components of the key data field of an asymmetric key after its KVN
 * (11.8.2.3.3, tables 11-70 and 11-71): into slot from byte 1 (type, length
 * of 2 bytes, value; 'FF' after them), the private ones deciphered with the
 * DEK of the session (with their length before them when padded); no key
 * check value ('00') */
static uint16_t asym_components(struct isd_session *isd, const uint8_t *data, size_t lc, uint8_t *slot, size_t max)
{
	uint8_t blk[DM_RSA_MAX + 2 * SCP03_BLOCK];
	struct ss_scp03_keys session_keys;
	size_t pos = 1, out = 1, vl, cl, ol, bs;
	const uint8_t *v;
	bool private;
	uint16_t sw;
	uint8_t t;

	sw = put_key_session_dek(isd, &session_keys);
	if (sw != SS_SW_OK)
		return sw;
	sw = SS_SW_ERR_DATA;
	bs = isd->scp02.state == SS_SCP02_AUTHENTICATED || (isd->remote && isd->dek_des) ? SCP02_BLOCK : SCP03_BLOCK;
	memset(slot, 0xFF, max);
	while (pos < lc && data[pos] >= 0x80) {
		t = data[pos++];
		if (!asym_type(t, &private) || asym_comp(slot, t, &vl) || !lv_take_ber(data, lc, &pos, &v, &vl) || !vl)
			goto out;
		cl = vl;
		if (private) {
			/* the length of the value before the ciphered value
			 * when that is padded */
			size_t q = 0;

			if (vl % bs) {
				if (v[0] <= 0x80) {
					cl = v[0];
					q = 1;
				} else if (v[0] == 0x81 && vl >= 2) {
					cl = v[1];
					q = 2;
				} else if (v[0] == 0x82 && vl >= 3) {
					cl = (size_t)v[1] << 8 | v[2];
					q = 3;
				} else {
					goto out;
				}
				ol = vl - q;
			} else {
				ol = vl;
			}
			if (ol % bs || ol > sizeof(blk) || cl > ol || ol - cl >= bs)
				goto out;
			memcpy(blk, v + q, ol);
			if (!dek_decrypt(isd, &session_keys, blk, ol, false))
				goto out;
			v = blk;
			vl = cl;
		}
		if (out + 3 + vl > max - 1)
			goto out;
		slot[out++] = t;
		slot[out++] = (uint8_t)(vl >> 8);
		slot[out++] = (uint8_t)vl;
		memcpy(slot + out, v, vl);
		out += vl;
		ss_memzero(blk, sizeof(blk));
	}
	/* no key check value */
	if (pos + 1 != lc || data[pos] != 0x00)
		goto out;
	slot[out] = 0xFF;
	sw = SS_SW_OK;
out:
	ss_memzero(blk, sizeof(blk));
	ss_memzero(&session_keys, sizeof(session_keys));
	if (sw != SS_SW_OK)
		ss_memzero(slot, max);
	return sw;
}

/* PUT KEY of an asymmetric token or receipt key of the ISD (KVN '70',
 * '71'; 11.8.2.3, C.1.1): the components of one key data field of KID 1 in
 * the basic format, the private ones ciphered with the DEK of the session
 * (with their length when padded, tables 11-70 and 11-71), no key check
 * value ('00'); a key replaced only by one of the same kind and length
 * (11.8.2.3.3). It takes the place of a symmetric key of that KVN. The
 * response is the KVN. */
static uint16_t put_key_asym(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	static uint8_t slot[DM_ASYM_SLOT], old[DM_ASYM_SLOT];
	struct keyset_rec cur;
	uint8_t kvn = data[0], kind, old_kind, p1 = cmd->p1 & 0x7F;
	size_t ol, nl;
	uint16_t sw = SS_SW_ERR_DATA;
	int rec;

	if (isd->sd.rec >= 0)
		return SS_SW_ERR_DATA;
	if ((p1 != 0x00 && p1 != kvn) || (cmd->p2 & 0x7F) != KID_ENC)
		return SS_SW_ERR_P1P2_INCORRECT;
	old_kind = asym_load(kvn, old);
	rec = keyset_find(&isd->sd, kvn, &cur);
	ss_memzero(&cur, sizeof(cur));
	if ((p1 == 0x00 && (old_kind || rec >= 0)) || (p1 != 0x00 && !old_kind && rec < 0)) {
		sw = p1 == 0x00 ? SS_SW_ERR_DATA : SS_SW_ERR_REF_NOT_FOUND;
		goto out;
	}
	sw = asym_components(isd, data, lc, slot, sizeof(slot));
	if (sw != SS_SW_OK)
		goto out;
	sw = SS_SW_ERR_DATA;
	kind = asym_kind(kvn, slot);
	if (!kind)
		goto out;
	/* a replaced key: the same kind and length */
	if (p1 != 0x00) {
		const uint8_t *a = asym_comp(slot, kind, &nl), *b = asym_comp(old, kind, &ol);

		if (old_kind != kind || !a || !b || nl != ol)
			goto out;
	}
	slot[0] = kind;
	if (asym_store(kvn, slot) < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}
	/* the symmetric key of that KVN goes */
	if (rec >= 0) {
		memset(&cur, 0, sizeof(cur));
		if (ks_write(&isd->sd, (unsigned int)rec, &cur) < 0) {
			sw = SS_SW_ERR_MEMORY;
			goto out;
		}
	}
	cmd->rsp[0] = kvn;
	cmd->rsp_len = 1;
	SS_LOGP(SADMIN, LINFO, "asymmetric key %02x stored\n", kvn);
	sw = SS_SW_OK;
out:
	ss_memzero(slot, sizeof(slot));
	ss_memzero(old, sizeof(old));
	return sw;
}

/* Whether the key data field of a PUT KEY loads ECC curve parameters: it
 * starts with 'F0' or 'B2' to 'B7', its KVN not that of a key of
 * Delegated Management (whose own parameters come with the key) */
static bool curve_data(const uint8_t *data, size_t lc)
{
	return lc >= 2 && data[0] != KVN_TOKEN && data[0] != KVN_RECEIPT &&
	       (data[1] == SS_GP_KT_EC_REF || (data[1] >= SS_GP_KT_EC_P && data[1] <= SS_GP_KT_EC_K));
}

/* PUT KEY of ECC curve parameters under a key parameter reference of the
 * ISD (11.8.2.3.5, table 11-72; B.4.2): 'F0' with a global or local
 * reference, 'B2' to 'B6' and maybe 'B7', none ciphered, no key check value;
 * P1 '00' for a new reference, the KVN to replace one. The KVN of the key
 * data field names no key; it is the response. */
static uint16_t put_key_curve(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	static uint8_t list[SS_GP_EC_SET];
	uint8_t kvn = data[0], t, p1 = cmd->p1 & 0x7F;
	size_t pos = 1, out = 0, vl;
	const uint8_t *v;
	uint16_t sw;

	if (isd->sd.rec >= 0)
		return SS_SW_ERR_DATA;
	if (p1 != 0x00 && p1 != kvn)
		return SS_SW_ERR_P1P2_INCORRECT;
	memset(list, 0xFF, sizeof(list));
	while (pos < lc && data[pos] >= 0x80) {
		t = data[pos++];
		if ((t != SS_GP_KT_EC_REF && (t < SS_GP_KT_EC_P || t > SS_GP_KT_EC_K)) ||
		    ss_gp_comp(list, sizeof(list), t, &vl) || !lv_take_ber(data, lc, &pos, &v, &vl) || !vl ||
		    out + 3 + vl >= sizeof(list))
			return SS_SW_ERR_DATA;
		list[out++] = t;
		list[out++] = (uint8_t)(vl >> 8);
		list[out++] = (uint8_t)vl;
		memcpy(list + out, v, vl);
		out += vl;
	}
	/* no key check value */
	if (pos + 1 != lc || data[pos] != 0x00)
		return SS_SW_ERR_DATA;
	sw = ss_gp_ec_store(list, sizeof(list), p1 != 0x00);
	if (sw == SS_SW_OK) {
		cmd->rsp[0] = kvn;
		cmd->rsp_len = 1;
	}
	return sw;
}

static bool chain_take(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t **data, size_t *lc,
		       uint16_t *sw);
/* ------------------------------------------------------------------------
 * SCP11 (GP Amendment F)
 * ---------------------------------------------------------------------- */

/* the Security Level AUTHENTICATED (GP table 10-1) */
#define SC_LEVEL_AUTHENTICATED 0x80

/* the owner of the SCP11 objects of a security domain */
static uint8_t scp11_owner(const struct sd_ref *sd)
{
	return sd->rec >= 0 ? (uint8_t)sd->rec : SS_GP_SCP11_ISD;
}

/* Whether a PUT KEY is of an SCP11 key: its KID (5.1) and an asymmetric
 * component first */
static bool scp11_key_data(const struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	return ss_gp_scp11_kid(cmd->p2 & 0x7F) && lc >= 2 && data[0] != KVN_TOKEN && data[0] != KVN_RECEIPT &&
	       (data[1] == SS_GP_KT_EC_PUB || data[1] == SS_GP_KT_EC_PRIV || data[1] == SS_GP_KT_EC_REF);
}

/* PUT KEY of PK.CA-KLOC.ECDSA (KID '10', '20' to '2F') or SK.SD.ECKA
 * (KID '11', '13') of the security domain (Amendment F 5.1): the key and
 * its key parameter reference, SK.SD.ECKA ciphered with the DEK of the
 * session, no key check value. P1 '00' for a new key, else the KVN of the
 * key to replace. The response is the KVN. */
static uint16_t put_key_scp11(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	static uint8_t slot[DM_ASYM_SLOT];
	uint8_t kvn = data[0];
	uint16_t sw;

	sw = asym_components(isd, data, lc, slot, sizeof(slot));
	if (sw == SS_SW_OK)
		sw = ss_gp_scp11_put_key(scp11_owner(&isd->sd), cmd->p1 & 0x7F, kvn, cmd->p2 & 0x7F, slot + 1,
					 sizeof(slot) - 1);
	ss_memzero(slot, sizeof(slot));
	if (sw == SS_SW_OK) {
		cmd->rsp[0] = kvn;
		cmd->rsp_len = 1;
	}
	return sw;
}

/* STORE DATA of an SCP11 object (7.8 to 7.10): BER-TLV blocks starting
 * with 'A6', one after the other by their block number, the last one (P1
 * b8) stores it */
#define S11_DATA_MAX 1100

static uint16_t store_scp11(struct isd_session *isd, const struct sd_ref *sd, struct ss_applet_cmd *cmd,
			    const uint8_t *data, size_t lc)
{
	bool authenticated = !isd->scp11 || (isd->scp11_level & SC_LEVEL_AUTHENTICATED);
	uint16_t sw;

	if (!isd->s11_buf) {
		isd->s11_buf = SS_ALLOC_N(S11_DATA_MAX);
		if (!isd->s11_buf)
			return SS_SW_ERR_MEMORY;
		isd->s11_len = 0;
		isd->s11_block = cmd->p2;
	}
	if (cmd->p2 != isd->s11_block || lc > S11_DATA_MAX - isd->s11_len) {
		s11_reset(isd);
		return cmd->p2 != isd->s11_block ? SS_SW_ERR_P1P2_INCORRECT : SS_SW_ERR_NO_SPACE;
	}
	memcpy(isd->s11_buf + isd->s11_len, data, lc);
	isd->s11_len += lc;
	isd->s11_block++;
	if (!(cmd->p1 & 0x80))
		return SS_SW_OK;
	sw = ss_gp_scp11_store_data(scp11_owner(sd), authenticated, isd->s11_buf, isd->s11_len);
	s11_reset(isd);
	return sw ? sw : SS_SW_ERR_DATA;
}

/* GET DATA of SCP11 (7.2 to 7.4): 'BF21', '0083' (deprecated), 'FF33',
 * 'FF34'; 0 for another tag */
static uint16_t get_data_scp11(const struct sd_ref *sd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	uint16_t tag = (uint16_t)(cmd->p1 << 8 | cmd->p2);
	int n;

	if (tag != 0xBF21 && tag != 0xFF33 && tag != 0xFF34 && tag != 0x0083)
		return 0;
	n = ss_gp_scp11_get_data(scp11_owner(sd), tag, data, lc, cmd->rsp, rsp_room(cmd));
	if (n == -1)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (n == -2)
		return SS_SW_ERR_MEMORY;
	if (n < 0)
		return SS_SW_ERR_DATA;
	cmd->rsp_len = (size_t)n;
	return SS_SW_OK;
}

/* PERFORM SECURITY OPERATION (7.5): the blocks of one certificate (P1 b8),
 * then the certificate; it does not end a session */
static uint16_t pso_scp11(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	uint16_t sw;

	if (chain_take(isd, cmd, &data, &lc, &sw)) {
		if (sw != SS_SW_OK)
			isd->pso.oce = isd->pso.chain = false;
		return sw;
	}
	sw = ss_gp_scp11_pso(scp11_owner(&isd->sd), &isd->pso, cmd->p1 & 0x7F, cmd->p2, data, lc);
	chain_reset(isd);
	return sw;
}

/* MUTUAL AUTHENTICATE (SCP11a, 7.6) or INTERNAL AUTHENTICATE (SCP11b,
 * 7.7): a new session with SCP03 secure messaging (Amendment D) on the
 * session keys, the receipt its first MAC chaining value (5.3.2); any
 * session before it ends */
static uint16_t authenticate_scp11(struct isd_session *isd, struct ss_applet_cmd *cmd, int app)
{
	static struct ss_gp_scp11_session s;
	struct ss_gp_scp11_ids ids;
	uint8_t sin[16], sdin[16], owner[SS_GP_SCP11_ID_MAX];
	int n;
	uint16_t sw;

	session_abort(isd);
	memset(&ids, 0, sizeof(ids));
	/* the SIN and SDIN: the ISD's IIN and CIN (GP 7.4.1.1) */
	if (isd->sd.rec < 0) {
		n = dm_iin(sin, sizeof(sin));
		if (n > 0) {
			ids.sin = sin;
			ids.sin_len = (size_t)n;
		}
		n = dm_cin(sdin, sizeof(sdin));
		if (n > 0) {
			ids.sdin = sdin;
			ids.sdin_len = (size_t)n;
		}
	}
	/* the owner: the Application Provider Identifier of INSTALL [for
	 * install] of the application (app, -1 for none) or else of the
	 * security domain; the ISD's is its IIN */
	n = app >= 0 ? ss_gp_scp11_owner_id((uint8_t)app, owner, sizeof(owner)) : -1;
	if (n <= 0)
		n = ss_gp_scp11_owner_id(scp11_owner(&isd->sd), owner, sizeof(owner));
	if (n > 0) {
		ids.owner = owner;
		ids.owner_len = (size_t)n;
	} else if (isd->sd.rec < 0) {
		ids.owner = ids.sin;
		ids.owner_len = ids.sin_len;
	}
	sw = ss_gp_scp11_authenticate(scp11_owner(&isd->sd), &isd->pso, cmd->ins, cmd->p1, cmd->p2, cmd->data, cmd->lc,
				      &ids, &s, cmd->rsp, rsp_room(cmd), &cmd->rsp_len);
	/* the OCE key of PERFORM SECURITY OPERATION is for one session */
	isd->pso.oce = isd->pso.chain = false;
	if (sw == SS_SW_OK) {
		isd->scp.state = SS_SCP03_AUTHENTICATED;
		isd->scp.security_level = s.level & 0x33;
		isd->scp.key_len = s.key_len;
		memcpy(isd->scp.s_enc, s.s_enc, sizeof(isd->scp.s_enc));
		memcpy(isd->scp.s_mac, s.s_mac, sizeof(isd->scp.s_mac));
		memcpy(isd->scp.s_rmac, s.s_rmac, sizeof(isd->scp.s_rmac));
		memcpy(isd->scp.mcv, s.receipt, sizeof(isd->scp.mcv));
		isd->scp.enc_counter = 0;
		isd->scp11 = s.variant;
		isd->scp11_level = s.level;
		memcpy(isd->scp11_dek, s.s_dek, sizeof(isd->scp11_dek));
		SS_LOGP(SADMIN, LINFO, "SCP11%c session open, security level %02x\n", s.variant, s.level);
	}
	ss_memzero(&s, sizeof(s));
	ss_memzero(sin, sizeof(sin));
	return sw;
}

static uint16_t put_key(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	struct keyset_rec ks, cur, other;
	struct ss_scp03_keys session_keys;
	uint8_t *keys[3];
	uint8_t key_len[3], key_type[3];
	uint8_t new_kvn;
	size_t pos = 1, n;
	uint16_t sw = SS_SW_OK;
	unsigned int i;
	int rec, other_rec, nrec;

	/* a chain of PUT KEY commands: the components of a long asymmetric
	 * key of Delegated Management (11.8.2.3.3) */
	if (isd->chain_buf || (cmd->p1 & 0x80)) {
		if (!isd->chain_buf && (lc < 2 || (data[0] != KVN_TOKEN && data[0] != KVN_RECEIPT)) &&
		    !curve_data(data, lc) && !scp11_key_data(cmd, data, lc))
			return SS_SW_ERR_P1P2_INCORRECT;
		if (chain_take(isd, cmd, &data, &lc, &sw))
			return sw;
		sw = scp11_key_data(cmd, data, lc) ? put_key_scp11(isd, cmd, data, lc) :
		     curve_data(data, lc)	   ? put_key_curve(isd, cmd, data, lc) :
						     put_key_asym(isd, cmd, data, lc);
		chain_reset(isd);
		return sw;
	}
	if (lc < 1)
		return SS_SW_ERR_LENGTH;
	/* the keys of SCP11 */
	if (scp11_key_data(cmd, data, lc))
		return put_key_scp11(isd, cmd, data, lc);
	/* ECC curve parameters under a key parameter reference */
	if (curve_data(data, lc))
		return put_key_curve(isd, cmd, data, lc);
	/* OTA key sets: by remote application management under the static
	 * DEK, in a secure channel session under its DEK */
	if (data[0] >= 0x01 && data[0] <= OTA_KVN_MAX) {
		/* the OTA key sets are the ISD's */
		if (isd->sd.rec >= 0)
			return SS_SW_ERR_DATA;
#ifndef CONFIG_DISABLE_SMS
		if (isd->remote)
			return ota_put_key(cmd, data, lc);
#endif
		return ota_put_key_session(isd, cmd, data, lc);
	}
	/* a PSK TLS key and its DEK (Amendment B 3.8.1) */
	if (lc >= 2 && data[1] == KEY_TYPE_PSK)
		return put_key_psk(isd, cmd, data, lc);
	/* the token or the receipt key of Delegated Management: AES or DES,
	 * RSA or ECC */
	if (data[0] == KVN_TOKEN || data[0] == KVN_RECEIPT) {
		bool private;
		uint16_t sw1;

		if (lc >= 2 && asym_type(data[1], &private))
			return put_key_asym(isd, cmd, data, lc);
		/* not in place of an asymmetric key (11.8.2.3.3) */
		if (asym_present(data[0]) && !(cmd->p1 & 0x7F))
			sw1 = SS_SW_ERR_DATA;
		else
			sw1 = put_key_one(isd, cmd, data, lc);
		return sw1;
	}
	/* one command with the three keys of a key set, starting at KID 1 */
	if ((cmd->p1 & 0x80) || cmd->p2 != (0x80 | KID_ENC))
		return SS_SW_ERR_P1P2_INCORRECT;
	/* by remote application management a new key set would be ciphered
	 * with the DEK of the key version of KIc and KID (TS 102 226
	 * 8.2.1.5.0); the OTA key sets have no DEK here. In an SCP81 session
	 * the DEK of its PSK TLS key set (GP Amendment B 3.3.3.1). */
	if (isd->remote && cmd->p1 == 0x00 && !scp81_session())
		return SS_SW_ERR_CONDITIONS;
	new_kvn = data[0];
	if (!(new_kvn >= KVN_MIN && new_kvn <= KVN_MAX) && !(new_kvn >= KVN_SCP02_MIN && new_kvn <= KVN_SCP02_MAX))
		return SS_SW_ERR_DATA;

	/* the new KVN must not name another key set */
	other_rec = keyset_find(&isd->sd, new_kvn, &other);
	ss_memzero(&other, sizeof(other));
	if (cmd->p1 == 0x00) {
		/* new key set in a free record */
		if (other_rec >= 0)
			return SS_SW_ERR_DATA;
		nrec = ks_count(&isd->sd);
		for (rec = 0; rec < nrec; rec++) {
			if (ks_read(&isd->sd, rec, &cur) == 0 && !keyset_valid(&cur))
				break;
		}
		if (rec >= nrec) {
			ss_memzero(&cur, sizeof(cur));
			return SS_SW_ERR_NO_SPACE;
		}
	} else {
		rec = keyset_find(&isd->sd, cmd->p1, &cur);
		if (rec < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		if (other_rec >= 0 && other_rec != rec) {
			ss_memzero(&cur, sizeof(cur));
			return SS_SW_ERR_DATA;
		}
	}
	ss_memzero(&cur, sizeof(cur));

	/* the keys are encrypted with the DEK of the session's key set, by
	 * remote application management with the static DEK of the key set
	 * whose keys change */
	memset(&session_keys, 0, sizeof(session_keys));
	isd->dek_des = false;
	isd->dek_cbc = false;
	if (isd->remote && scp81_session()) {
		sw = remote_psk_dek(isd, 0, &session_keys);
		if (sw)
			return sw;
		sw = SS_SW_OK;
	} else if (isd->remote) {
		if (keyset_find(&isd->sd, cmd->p1, &cur) < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		keyset_to_keys(&session_keys, &cur);
		isd->dek_des = keyset_des(&cur);
		ss_memzero(&cur, sizeof(cur));
	} else if (isd->scp02.state != SS_SCP02_AUTHENTICATED) {
		if (session_keyset(isd, &session_keys) < 0)
			return SS_SW_ERR_MEMORY;
	}

	memset(&ks, 0, sizeof(ks));
	ks.kvn = new_kvn;
	keys[0] = ks.enc;
	keys[1] = ks.mac;
	keys[2] = ks.dek;
	for (i = 0; i < 3; i++) {
		n = key_data_parse(isd, &session_keys, data + pos, lc - pos, keys[i], &key_len[i], &key_type[i], &sw);
		if (!n)
			goto out;
		pos += n;
	}
	if (pos != lc || key_len[1] != key_len[0] || key_len[2] != key_len[0] || key_type[1] != key_type[0] ||
	    key_type[2] != key_type[0]) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}
	/* AES keys for SCP03 with KVN '3x', DES keys for SCP02 with KVN '2x' */
	ks.key_len = key_type[0] == KEY_TYPE_DES ? (uint8_t)(KEYSET_DES | key_len[0]) : key_len[0];
	if (!keyset_valid(&ks)) {
		sw = SS_SW_ERR_DATA;
		goto out;
	}

	if (ks_write(&isd->sd, rec, &ks) < 0) {
		sw = SS_SW_ERR_MEMORY;
		goto out;
	}

	/* response: the new KVN and the key check values */
	cmd->rsp[0] = new_kvn;
	for (i = 0; i < 3; i++) {
		if (key_type[0] == KEY_TYPE_DES)
			ss_scp02_kcv(cmd->rsp + 1 + 3 * i, keys[i], key_len[0]);
		else
			ss_scp03_kcv(cmd->rsp + 1 + 3 * i, keys[i], key_len[0]);
	}
	cmd->rsp_len = 10;
	SS_LOGP(SADMIN, LINFO, "key set %02x stored\n", new_kvn);
out:
	ss_memzero(&ks, sizeof(ks));
	ss_memzero(&session_keys, sizeof(session_keys));
	return sw;
}

/* ------------------------------------------------------------------------
 * INSTALL, LOAD, DELETE (11.5, 11.6, 11.2)
 * ---------------------------------------------------------------------- */

/* One length-value field of an INSTALL data field with a one-byte length */
static bool lv_take(const uint8_t *d, size_t lc, size_t *pos, const uint8_t **val, size_t *len)
{
	if (*pos >= lc || d[*pos] > lc - *pos - 1)
		return false;
	*len = d[*pos];
	*val = d + *pos + 1;
	*pos += 1 + *len;
	return true;
}

/* One length-value field with a length of 1 to 3 bytes: '00' to '80', '81
 * 80' to '81 FF', '82 01 00' to '82 FF FF' (11.5.2.3.5) */
static bool lv_take_ber(const uint8_t *d, size_t lc, size_t *pos, const uint8_t **val, size_t *len)
{
	size_t p = *pos;

	if (p >= lc)
		return false;
	if (d[p] <= 0x80) {
		*len = d[p];
		p += 1;
	} else if (d[p] == 0x81 && p + 2 <= lc && d[p + 1] >= 0x80) {
		*len = d[p + 1];
		p += 2;
	} else if (d[p] == 0x82 && p + 3 <= lc && d[p + 1]) {
		*len = (size_t)d[p + 1] << 8 | d[p + 2];
		p += 3;
	} else {
		return false;
	}
	if (*len > lc - p)
		return false;
	*val = d + p;
	*pos = p + *len;
	return true;
}

/* Split an INSTALL data field into its length-value fields: those whose
 * bit is set in ber (b0 the first) with a length of 1 to 3 bytes (the
 * parameters and token fields, tables 11-42 to 11-46), the others of one
 * byte; pos (if not NULL) the offset of each length */
static bool lv_split(const uint8_t *data, size_t lc, const uint8_t **val, size_t *len, unsigned int count,
		     unsigned int ber, size_t *pos)
{
	size_t p = 0;
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (pos)
			pos[i] = p;
		if (!((ber >> i) & 1 ? lv_take_ber(data, lc, &p, &val[i], &len[i]) :
				       lv_take(data, lc, &p, &val[i], &len[i])))
			return false;
	}
	return p == lc;
}

/* Contents of the application specific parameters ('C9') in the install
 * parameters field (table 11-49) */
static void install_params(const uint8_t *params, size_t len, const uint8_t **c9, size_t *c9_len)
{
	size_t pos = 0, l, h;

	*c9 = NULL;
	*c9_len = 0;
	while (pos + 2 <= len) {
		l = params[pos + 1];
		h = 2;
		if (l == 0x81 && pos + 3 <= len) {
			l = params[pos + 2];
			h = 3;
		}
		if (pos + h + l > len)
			return;
		if (params[pos] == 0xC9) {
			*c9 = params + pos + h;
			*c9_len = l;
			return;
		}
		pos += h + l;
	}
}

/* The Application Provider Identifier ('5F20' in the CRT 'B6') of install
 * parameters (11.5.2.3.7), which tells the owner of the instance
 * (Amendment F 4.7); its length, 0 for none */
static size_t install_apid(const uint8_t *params, size_t len, const uint8_t **apid)
{
	size_t pos = 0, l, h, p, bl;
	const uint8_t *b;

	*apid = NULL;
	while (pos + 2 <= len) {
		l = params[pos + 1];
		h = 2;
		if (l == 0x81 && pos + 3 <= len) {
			l = params[pos + 2];
			h = 3;
		}
		if (pos + h + l > len)
			return 0;
		if (params[pos] != 0xB6) {
			pos += h + l;
			continue;
		}
		b = params + pos + h;
		bl = l;
		for (p = 0; p + 2 <= bl;) {
			size_t th = b[p] == 0x5F ? 2 : 1, vl;

			if (p + th + 1 > bl || b[p + th] > 0x7F)
				return 0;
			vl = b[p + th];
			if (p + th + 1 + vl > bl)
				return 0;
			if (th == 2 && b[p + 1] == 0x20) {
				*apid = b + p + 3;
				return vl;
			}
			p += th + 1 + vl;
		}
		return 0;
	}
	return 0;
}

static bool aid_len_valid(size_t len)
{
	return len >= 5 && len <= SS_APPLET_AID_MAX;
}

/* The memory limits in the system specific parameters ('EF') of load or
 * install parameters: non volatile code ('C6'), volatile data ('C7'), non
 * volatile data ('C8'), each 2 bytes, or 4 for a value above 32767 (11.5.2.3.7,
 * table 11-49) */
static bool space_limits_valid(const uint8_t *params, size_t len)
{
	size_t pos = 0, ef_len, i;
	const uint8_t *ef;

	while (pos + 2 <= len) {
		size_t l = params[pos + 1], h = 2;

		if (l == 0x81 && pos + 3 <= len) {
			l = params[pos + 2];
			h = 3;
		} else if (l > 0x7F) {
			return false;
		}
		if (pos + h + l > len)
			return false;
		if (params[pos] != 0xEF) {
			pos += h + l;
			continue;
		}
		ef = params + pos + h;
		ef_len = l;
		for (i = 0; i + 2 <= ef_len;) {
			uint8_t tag = ef[i], vl = ef[i + 1];

			if (vl > 0x7F || i + 2 + vl > ef_len)
				return false;
			if (tag == 0xC6 || tag == 0xC7 || tag == 0xC8) {
				if (vl != 2 && vl != 4)
					return false;
				if (vl == 4 && ((uint32_t)ef[i + 2] << 24 | (uint32_t)ef[i + 3] << 16 |
						(uint32_t)ef[i + 4] << 8 | ef[i + 5]) <= 0x7FFF)
					return false;
			}
			i += 2u + vl;
		}
		if (i != ef_len)
			return false;
		pos += h + l;
	}
	return true;
}

/* INSTALL [for install] (and make selectable); comb: the last command of
 * the combined INSTALL [for load, install and make selectable] of that
 * session (C.4.7, C.5.6), NULL for another */
static uint16_t install_for_install(struct ss_context *ctx, const struct sd_ref *sd, struct ss_applet_cmd *cmd,
				    const uint8_t *data, size_t lc, bool selectable, bool dm,
				    const struct isd_session *comb)
{
	const uint8_t *val[6];
	size_t len[6], pos[6];
	const struct ss_applet_module *m;
	struct ss_applet_instance inst;
	const uint8_t *c9, *apid;
	size_t c9_len, apid_len;
	uint8_t cf[IMPLICIT_MAX], priv[3] = { 0 };
	uint16_t sw;
	int n, i, cf_n;

	/* load file AID, module AID, application AID, privileges, install
	 * parameters, install token */
	if (!lv_split(data, lc, val, len, 6, 0x30, pos))
		return SS_SW_ERR_DATA;
	/* the combined process: the load file just loaded, its AID may be
	 * left out */
	if (comb && !len[0]) {
		val[0] = comb->load_elf;
		len[0] = comb->load_elf_len;
	}
	if (comb && (len[0] != comb->load_elf_len || memcmp(val[0], comb->load_elf, len[0])))
		return SS_SW_ERR_DATA;
	if (!aid_len_valid(len[0]) || !aid_len_valid(len[1]) || !aid_len_valid(len[2]) ||
	    (len[3] != 1 && len[3] != 3) || len[4] < 2 || !space_limits_valid(val[4], len[4]))
		return SS_SW_ERR_DATA;
	/* an AID that is in use */
	if ((len[2] == sizeof(ss_gp_isd_aid) && !memcmp(val[2], ss_gp_isd_aid, len[2])) ||
	    ss_applet_registry_find(val[2], len[2], &inst) >= 0)
		return SS_SW_ERR_DATA;

	m = ss_applet_module_find(val[0], len[0], val[1], len[1]);
	if (!m)
		return SS_SW_ERR_REF_NOT_FOUND;
	/* a Supplementary Security Domain is an instance of the security
	 * domain module with the Security Domain privilege, and only it has
	 * that privilege */
	if (!(val[3][0] & SS_GP_PRIV_SD) != !ss_gp_sd_module_is(m))
		return SS_SW_ERR_DATA;
	/* Delegated Management excludes Authorized Management, Token
	 * Verification and Receipt Generation (6.6.1) */
	if ((val[3][0] & SS_GP_PRIV_DM) && len[3] == 3 &&
	    ((val[3][1] & SS_GP_PRIV2_AM) || (val[3][1] & 0x20) || (val[3][2] & 0x80)))
		return SS_SW_ERR_DATA;
	/* Card Reset and Final Application: one application at a time; the
	 * ISD gives them up (6.6.2) */
	memcpy(priv, val[3], len[3]);
	if (unique_privilege_taken(priv, -1))
		return SS_SW_ERR_CONDITIONS;
	/* a token: of an SSD with Delegated Management, else if there is one;
	 * of the combined process over its first command too (C.4.7) */
	if ((dm || len[5]) && comb) {
		uint8_t *in = SS_ALLOC_N(comb->comb_len + pos[5] + 10);
		size_t n;

		if (!in)
			return SS_SW_ERR_MEMORY;
		n = dm_token_part(in, comb->comb_p1, comb->comb_p2, comb->comb_buf, comb->comb_len);
		n += dm_token_part(in + n, cmd->p1, cmd->p2, data, pos[5]);
		sw = dm_token_check(in, n, val[5], len[5]);
		ss_memzero(in, n);
		SS_FREE(in);
		if (sw != SS_SW_OK)
			return sw;
	} else if (dm || len[5]) {
		sw = dm_token_verify(cmd->p1, cmd->p2, data, pos[5], val[5], len[5]);
		if (sw != SS_SW_OK)
			return sw;
	}

	n = ss_applet_registry_count();
	for (i = 0; i < n; i++) {
		if (ss_applet_registry_read(i, &inst) == 0)
			break;
	}
	if (i >= n)
		return SS_SW_ERR_NO_SPACE;
	/* Implicit Selection parameters: in the combined INSTALL [for install
	 * and make selectable] only (11.5.2.3.7) */
	cf_n = implicit_params(val[4], len[4], cf, sizeof(cf));
	if (cf_n < 0 || (cf_n && !selectable))
		return SS_SW_ERR_DATA;
	implicit_clear((unsigned int)i);
	sw = implicit_add((unsigned int)i, cf, (size_t)cf_n, true);
	if (sw != SS_SW_OK)
		return sw;

	/* toolkit parameters (TS 102 226 8.2.1.3.2.2) */
	sw = ss_cat_re_install_check(val[4], len[4]);
	if (sw == SS_SW_OK)
		sw = ss_fv_install_check(val[4], len[4]);
	if (sw != SS_SW_OK)
		return sw;
	install_params(val[4], len[4], &c9, &c9_len);
	apid_len = install_apid(val[4], len[4], &apid);

	/* the instance and its toolkit and file access parameters are
	 * registered first: the application may use them while it installs
	 * itself (the toolkit registry, TS 102 241 6.3) */
	memset(&inst, 0, sizeof(inst));
	inst.aid_len = len[2];
	memcpy(inst.aid, val[2], len[2]);
	inst.module_aid_len = len[1];
	memcpy(inst.module_aid, val[1], len[1]);
	inst.lifecycle = selectable ? SS_GP_APP_SELECTABLE : SS_GP_APP_INSTALLED;
	memcpy(inst.privileges, val[3], len[3]);
	/* associated with the security domain that installs it (GP 6.4.1) */
	inst.sd = (uint8_t)(sd->rec + 1);
	sw = ss_applet_registry_write(i, &inst) < 0 ? SS_SW_ERR_MEMORY : ss_cat_re_install(i, val[4], len[4]);
	if (sw == SS_SW_OK)
		sw = ss_fv_install(i, val[4], len[4]);
	if (sw == SS_SW_OK && apid_len)
		sw = ss_gp_scp11_set_owner_id((uint8_t)i, apid, apid_len);
	if (sw == SS_SW_OK && m->ops->install_full)
		sw = m->ops->install_full(val[1], len[1], val[2], len[2], val[3], len[3], val[4], len[4]);
	else if (sw == SS_SW_OK && m->ops->install)
		sw = m->ops->install(val[2], len[2], c9, c9_len);
	if (sw == SS_SW_OK)
		sw = implicit_add((unsigned int)i, cf, (size_t)cf_n, false);
	if (sw != SS_SW_OK) {
		ss_cat_re_uninstall(ctx, i);
		ss_fv_uninstall(i);
		implicit_clear((unsigned int)i);
		if (apid_len)
			ss_gp_scp11_forget((uint8_t)i);
		ss_applet_registry_write(i, NULL);
		return sw ? sw : SS_SW_ERR_UNKNOWN;
	}
	if (selectable && !cf_n)
		implicit_card_reset((unsigned int)i, priv);
	SS_LOGP(SADMIN, LINFO, "application %s installed\n", ss_hexdump(inst.aid, inst.aid_len));
	/* a toolkit application registers to its events */
	ss_cat_re_installed(ctx, i);
	{
		/* the Install Receipt (C.5.2); of the combined process with the
		 * security domain of the load file (C.5.6) */
		uint8_t tail[3 * (1 + SS_APPLET_AID_MAX)], tid[16];
		size_t t = dm_lv(tail, val[0], len[0]);

		t += dm_lv(tail + t, val[2], len[2]);
		if (comb)
			t += dm_lv(tail + t, comb->load_sd.aid, comb->load_sd.aid_len);
		return dm_response(cmd, dm, tid, dm_token_id(val[4], len[4], tid, sizeof(tid)), tail, t);
	}
	return SS_SW_OK;
}

/* an application whose card content management the security domain
 * does: the ISD all, a Supplementary Security Domain those associated with
 * it directly or through other ones */
static bool app_managed(const struct sd_ref *sd, const struct ss_applet_instance *inst)
{
	return sd->rec < 0 || sd_under(sd_of(inst), sd);
}

static uint16_t install_for_make_selectable(struct ss_context *ctx, const struct sd_ref *sd, struct ss_applet_cmd *cmd,
					    const uint8_t *data, size_t lc, bool dm)
{
	const uint8_t *val[6];
	uint8_t tail[2 * (1 + SS_APPLET_AID_MAX)], tid[16], cf[IMPLICIT_MAX];
	size_t len[6], pos6[6];
	const struct ss_applet_module *m;
	struct ss_applet_instance inst;
	size_t t, pos;
	uint16_t sw;
	int i, cf_n;

	/* the privileges: 1 or 3 bytes (table 11-44), none as off-card
	 * entities of earlier versions send */
	if (!lv_split(data, lc, val, len, 6, 0x30, pos6) || len[0] || len[1] || !aid_len_valid(len[2]) ||
	    (len[3] != 0 && len[3] != 1 && len[3] != 3))
		return SS_SW_ERR_DATA;
	/* the Make Selectable Parameters (table 11-50): system specific ('EF',
	 * ignored), Implicit Selection ('CF'), the token's 'B6' */
	for (pos = 0; pos < len[4]; pos += 2u + val[4][pos + 1]) {
		if (pos + 2 > len[4] || val[4][pos + 1] > 0x7F || pos + 2 + val[4][pos + 1] > len[4] ||
		    (val[4][pos] != 0xEF && val[4][pos] != 0xCF && val[4][pos] != 0xB6))
			return SS_SW_ERR_DATA;
	}
	cf_n = implicit_params(val[4], len[4], cf, sizeof(cf));
	if (cf_n < 0)
		return SS_SW_ERR_DATA;
	if (dm || len[5]) {
		sw = dm_token_verify(cmd->p1, cmd->p2, data, pos6[5], val[5], len[5]);
		if (sw != SS_SW_OK)
			return sw;
	}
	i = ss_applet_registry_find(val[2], len[2], &inst);
	if (i < 0 || !app_managed(sd, &inst))
		return SS_SW_ERR_REF_NOT_FOUND;
	if (inst.lifecycle != SS_GP_APP_INSTALLED)
		return SS_SW_ERR_CONDITIONS;
	sw = implicit_add((unsigned int)i, cf, (size_t)cf_n, true);
	if (sw != SS_SW_OK)
		return sw;
	/* of the privileges only Card Reset counts (11.5.2.3.3): the
	 * registry updated as 6.6 says, the others ignored */
	if (len[3] && (val[3][0] & SS_GP_PRIV_CARD_RESET)) {
		const uint8_t cr[3] = { SS_GP_PRIV_CARD_RESET, 0, 0 };

		if (unique_privilege_taken(cr, i))
			return SS_SW_ERR_CONDITIONS;
		inst.privileges[0] |= SS_GP_PRIV_CARD_RESET;
	}
	inst.lifecycle = SS_GP_APP_SELECTABLE;
	if (ss_applet_registry_write(i, &inst) < 0)
		return SS_SW_ERR_MEMORY;
	sw = implicit_add((unsigned int)i, cf, (size_t)cf_n, false);
	if (sw != SS_SW_OK)
		return sw;
	if (!cf_n)
		implicit_card_reset((unsigned int)i, inst.privileges);
	ss_cat_re_state_changed(ctx, i);
	/* the Make Selectable Receipt (C.5.2): the load file of the
	 * application */
	m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
	t = dm_lv(tail, m ? m->elf_aid : NULL, m ? m->elf_aid_len : 0);
	t += dm_lv(tail + t, val[2], len[2]);
	return dm_response(cmd, dm, tid, dm_token_id(val[4], len[4], tid, sizeof(tid)), tail, t);
}

/* INSTALL [for load] (11.5.2.3.1); combined: the first command of the
 * combined INSTALL [for load, install and make selectable], whose token is
 * that of the last one (C.4.7): no Load Token, the fields kept */
static uint16_t install_for_load(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc,
				 bool combined)
{
	const struct ss_applet_loader *l = ss_applet_loader_get();
	const uint8_t *val[5];
	size_t len[5], pos[5];
	uint16_t sw;

	isd->load_pending = false;
	if (!l || !l->load_begin || !l->load_block)
		return SS_SW_ERR_FUNCTION_NOT_SUPPORTED;
	/* load file AID, security domain AID, load file data block hash, load
	 * parameters, load token */
	if (!lv_split(data, lc, val, len, 5, 0x18, pos) || !aid_len_valid(len[0]) ||
	    !space_limits_valid(val[3], len[3]))
		return SS_SW_ERR_DATA;
	/* a delegated load: the Load Token (C.4.1) over the fields before it,
	 * the hash of the Load File Data Block checked at the last LOAD (C.2) */
	isd->load_dm = isd->dm;
	if (combined) {
		if (len[4])
			return SS_SW_ERR_DATA;
		isd->comb_buf = SS_ALLOC_N(INSTALL_DATA_MAX);
		if (!isd->comb_buf)
			return SS_SW_ERR_MEMORY;
		memcpy(isd->comb_buf, data, pos[4]);
		isd->comb_len = pos[4];
		isd->comb_p1 = cmd->p1;
		isd->comb_p2 = cmd->p2;
	} else if (isd->dm || len[4]) {
		uint16_t tsw = dm_token_verify(cmd->p1, cmd->p2, data, pos[4], val[4], len[4]);

		if (tsw != SS_SW_OK)
			return tsw;
	}
	if (isd->load_dm && len[2] != SS_SHA1_LEN && len[2] != SS_SHA256_LEN)
		return SS_SW_ERR_DATA;
	isd->lfdbh_len = len[2] == SS_SHA1_LEN || len[2] == SS_SHA256_LEN ? len[2] : 0;
	memcpy(isd->lfdbh, val[2], isd->lfdbh_len);
	ss_sha1_init(&isd->lf_sha1);
	ss_sha256_init(&isd->lf_sha256);
	isd->lf_hdr_len = isd->lf_left = 0;
	isd->lf_in_c4 = isd->lf_seen_c4 = false;
	isd->load_token_id_len = (uint8_t)dm_token_id(val[3], len[3], isd->load_token_id, sizeof(isd->load_token_id));
	/* the security domain of the load file: the one that loads it, or
	 * one associated with it (9.3.5) */
	if (!len[1]) {
		isd->load_sd = isd->sd;
	} else if (!aid_len_valid(len[1]) || sd_find(&isd->load_sd, val[1], len[1]) < 0) {
		return SS_SW_ERR_REF_NOT_FOUND;
	} else if (!sd_under(isd->load_sd.rec, &isd->sd)) {
		return SS_SW_ERR_CONDITIONS;
	}
	if (isd->load_sd.rec >= 0 && ef_records(SS_GP_ELF_SD_FID, sizeof(struct elf_sd_rec)) <= 0)
		return SS_SW_ERR_NO_SPACE;
	sw = l->load_begin(val[0], len[0], val[3], len[3]);
	if (sw != SS_SW_OK)
		return sw ? sw : SS_SW_ERR_UNKNOWN;
	memcpy(isd->load_elf, val[0], len[0]);
	isd->load_elf_len = len[0];
	isd->combined = combined;
	isd->load_pending = true;
	isd->load_next_block = 0;
	cmd->rsp[0] = 0x00;
	cmd->rsp_len = 1;
	return SS_SW_OK;
}

/* INSTALL [for personalization] (11.5.2.3.3): the STORE DATA commands that
 * follow go to the application */
static uint16_t install_for_personalization(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data,
					    size_t lc)
{
	const struct ss_applet_module *m;
	struct ss_applet_instance inst;
	const uint8_t *val[6];
	size_t len[6], pos[6];

	if (!lv_split(data, lc, val, len, 6, 0, NULL) || len[0] || len[1] || !aid_len_valid(len[2]) || len[3] ||
	    len[4] || len[5])
		return SS_SW_ERR_DATA;
	if (ss_applet_registry_find(val[2], len[2], &inst) < 0 || !app_managed(&isd->sd, &inst))
		return SS_SW_ERR_REF_NOT_FOUND;
	m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
	/* an application with STORE DATA, or a Supplementary Security Domain
	 * whose keys this one loads */
	if (!m || (!m->ops->process_data && !ss_gp_sd_module_is(m)) || (inst.lifecycle & SS_GP_APP_LOCKED))
		return SS_SW_ERR_CONDITIONS;
	isd->store_mask = 0;
	isd->perso = true;
	isd->perso_aid_len = len[2];
	memcpy(isd->perso_aid, val[2], len[2]);
	cmd->rsp[0] = 0x00;
	cmd->rsp_len = 1;
	return SS_SW_OK;
}

/* One key that a CRT of DGI '00B9' describes (table 11-92) */
struct store_crt {
	uint8_t type;
	uint8_t len;
	uint8_t kid;
	uint8_t kvn;
	uint8_t kcv[3];
};

/* The CRTs ('B9') of a DGI '00B9' with symmetric keys: key usage ('95'),
 * key access ('96', optional), type ('80'), length ('81'), KID ('82'),
 * KVN ('83') and key check value ('84'); the number of keys or -1. A PSK
 * TLS key set (KVN '40' to '4F', GP Amendment B 3.8.2): the PSK (type '85')
 * with KID 1, its DEK (AES or DES) with KID 2. */
static int store_crts(const uint8_t *v, size_t len, struct store_crt *crt, unsigned int max)
{
	size_t pos = 0, i;
	unsigned int n = 0;

	while (pos < len) {
		const uint8_t *t;
		size_t tl;
		unsigned int have = 0;

		if (pos + 2 > len || v[pos] != 0xB9 || v[pos + 1] > 0x7F || pos + 2 + v[pos + 1] > len || n >= max)
			return -1;
		t = v + pos + 2;
		tl = v[pos + 1];
		memset(&crt[n], 0, sizeof(crt[n]));
		for (i = 0; i + 2 <= tl;) {
			uint8_t tag = t[i], l = t[i + 1];
			const uint8_t *x = t + i + 2;

			if (i + 2 + l > tl)
				return -1;
			switch (tag) {
			case 0x95:
				if (l != 1 && l != 2)
					return -1;
				have |= 0x01;
				break;
			case 0x96:
				if (l != 1)
					return -1;
				break;
			case 0x80:
				if (l != 1)
					return -1;
				crt[n].type = x[0];
				have |= 0x02;
				break;
			case 0x81:
				if ((l != 1 && l != 2) || (l == 2 && x[0]))
					return -1;
				crt[n].len = x[l - 1];
				have |= 0x04;
				break;
			case 0x82:
				if (l != 1)
					return -1;
				crt[n].kid = x[0];
				have |= 0x08;
				break;
			case 0x83:
				if (l != 1)
					return -1;
				crt[n].kvn = x[0];
				have |= 0x10;
				break;
			case 0x84:
				if (l != 3)
					return -1;
				memcpy(crt[n].kcv, x, 3);
				have |= 0x20;
				break;
			default:
				return -1;
			}
			i += 2u + l;
		}
		if (i != tl || have != 0x3F || crt[n].kid < KID_ENC || crt[n].kid > 3)
			return -1;
		if (crt[n].kvn >= KVN_PSK_MIN && crt[n].kvn <= KVN_PSK_MAX) {
			if (crt[n].kid == KID_ENC ?
				    crt[n].type != KEY_TYPE_PSK || !crt[n].len || crt[n].len > SCP03_KEY_MAX :
				    crt[n].kid != 2 || crt[n].type == KEY_TYPE_PSK)
				return -1;
		}
		if (crt[n].type != KEY_TYPE_PSK &&
		    !(crt[n].type == KEY_TYPE_AES ? ss_scp03_key_len_valid(crt[n].len) :
						    crt[n].type == KEY_TYPE_DES && crt[n].len == SCP02_KEY_LEN))
			return -1;
		n++;
		pos += 2u + tl;
	}
	return (int)n;
}

/* Store the key set of STORE DATA once its three keys are in: it replaces
 * the key set of its KVN, or takes a free record */
static uint16_t store_keyset(struct isd_session *isd, const struct sd_ref *target)
{
	struct keyset_rec cur;
	int rec, n;

	if (!keyset_valid(&isd->store_ks))
		return SS_SW_ERR_DATA;
	rec = keyset_find(target, isd->store_ks.kvn, &cur);
	if (rec < 0) {
		n = ks_count(target);
		for (rec = 0; rec < n; rec++) {
			if (ks_read(target, (unsigned int)rec, &cur) == 0 && !keyset_valid(&cur))
				break;
		}
		if (rec >= n) {
			ss_memzero(&cur, sizeof(cur));
			return SS_SW_ERR_NO_SPACE;
		}
	}
	ss_memzero(&cur, sizeof(cur));
	if (ks_write(target, (unsigned int)rec, &isd->store_ks) < 0)
		return SS_SW_ERR_MEMORY;
	SS_LOGP(SADMIN, LINFO, "key set %02x of %s stored\n", isd->store_ks.kvn,
		ss_hexdump(target->aid, target->aid_len));
	return SS_SW_OK;
}

/* STORE DATA that loads keys into a security domain (11.11.4.1): DGI '00B9'
 * with the CRTs of symmetric keys, then for each of them a DGI '8113' with
 * the key encrypted with the DEK of the session and padded to its block
 * size; the key check value must match ('6982'). The three keys of a key
 * set (KID 1 to 3, one KVN) can come in several commands. A PSK TLS key
 * set (GP Amendment B 3.8.2): the PSK (KCV the first 3 bytes of its SHA-1
 * digest) and the DEK, in one command or two; at the last block a part
 * that did not come is kept from the key set of the KVN. By remote
 * application management under remote_psk_dek(): PSK TLS keys, in an
 * SCP81 session all keys. */
static uint16_t store_keys(struct isd_session *isd, const struct sd_ref *target, struct ss_applet_cmd *cmd,
			   uint8_t *data, size_t lc)
{
	struct store_crt crt[3];
	struct ss_scp03_keys session_keys;
	struct keyset_rec cur;
	uint8_t kcv[3];
	uint8_t *keys[3];
	size_t pos = 0, len, h, bs;
	unsigned int next = 0;
	int ncrt = 0;
	uint16_t sw = SS_SW_ERR_DATA;
	bool psk = false, exists;

	/* the DGI format (11.11.2.1) */
	if ((cmd->p1 & 0x18) != 0x08)
		return SS_SW_ERR_P1P2_INCORRECT;
	memset(&session_keys, 0, sizeof(session_keys));
	if (isd->remote) {
		/* the DEK by key, below */
	} else if (isd->scp02.state != SS_SCP02_AUTHENTICATED) {
		if (session_keyset(isd, &session_keys) < 0)
			return SS_SW_ERR_CONDITIONS;
	}
	keys[0] = isd->store_ks.enc;
	keys[1] = isd->store_ks.mac;
	keys[2] = isd->store_ks.dek;

	while (pos < lc) {
		struct store_crt *c;
		uint16_t dgi;
		uint8_t *v;

		if (pos + 3 > lc)
			goto out;
		dgi = (uint16_t)(data[pos] << 8 | data[pos + 1]);
		len = data[pos + 2];
		h = 3;
		if (len == 0xFF) {
			if (pos + 5 > lc)
				goto out;
			len = (size_t)data[pos + 3] << 8 | data[pos + 4];
			h = 5;
		}
		if (pos + h + len > lc)
			goto out;
		v = data + pos + h;
		pos += h + len;
		if (dgi == 0x00B9) {
			if (next < (unsigned int)ncrt)
				goto out;
			ncrt = store_crts(v, len, crt, 3);
			next = 0;
			if (ncrt <= 0)
				goto out;
			continue;
		}
		if (dgi != 0x8113 || next >= (unsigned int)ncrt)
			goto out;
		c = &crt[next++];
		psk = c->kvn >= KVN_PSK_MIN && c->kvn <= KVN_PSK_MAX;
		/* the same KVN and type for the three keys */
		if (isd->store_mask &&
		    (isd->store_ks.kvn != c->kvn ||
		     (!psk && isd->store_ks.key_len != (c->type == KEY_TYPE_DES ? (KEYSET_DES | c->len) : c->len))))
			goto out;
		if (isd->remote) {
			if (!psk && !scp81_session()) {
				sw = SS_SW_ERR_CONDITIONS;
				goto out;
			}
			exists = keyset_find(target, c->kvn, &cur) >= 0 && keyset_psk(&cur);
			ss_memzero(&cur, sizeof(cur));
			sw = remote_psk_dek(isd, exists ? c->kvn : 0, &session_keys);
			if (sw)
				goto out;
			sw = SS_SW_ERR_DATA;
		}
		bs = dek_decrypt(isd, &session_keys, v, len, true);
		if (!bs || len < c->len || len >= (size_t)c->len + bs ||
		    !dek_decrypt(isd, &session_keys, v, len, false))
			goto out;
		if (c->type == KEY_TYPE_PSK) {
			uint8_t digest[SS_SHA1_LEN];

			ss_sha1(digest, v, c->len);
			memcpy(kcv, digest, 3);
			ss_memzero(digest, sizeof(digest));
		} else if (c->type == KEY_TYPE_DES) {
			ss_scp02_kcv(kcv, v, c->len);
		} else {
			ss_scp03_kcv(kcv, v, c->len);
		}
		if (memcmp(kcv, c->kcv, 3)) {
			sw = SS_SW_ERR_SECURITY_STATUS;
			goto out;
		}
		if (!isd->store_mask)
			memset(&isd->store_ks, 0, sizeof(isd->store_ks));
		if (psk) {
			isd->store_ks.kvn = c->kvn;
			if (c->type == KEY_TYPE_PSK) {
				isd->store_ks.key_len = (uint8_t)(KEYSET_PSK | c->len);
				memcpy(isd->store_ks.enc, v, c->len);
			} else {
				isd->store_ks.mac[0] = c->type;
				isd->store_ks.mac[1] = c->len;
				memcpy(isd->store_ks.dek, v, c->len);
			}
			isd->store_mask |= (uint8_t)(1u << (c->kid - 1));
			ss_memzero(v, len);
			continue;
		}
		isd->store_ks.kvn = c->kvn;
		isd->store_ks.key_len = c->type == KEY_TYPE_DES ? (uint8_t)(KEYSET_DES | c->len) : c->len;
		memcpy(keys[c->kid - 1], v, c->len);
		isd->store_mask |= (uint8_t)(1u << (c->kid - 1));
	}
	if (next < (unsigned int)ncrt)
		goto out;
	sw = SS_SW_OK;
	psk = isd->store_mask && isd->store_ks.kvn >= KVN_PSK_MIN && isd->store_ks.kvn <= KVN_PSK_MAX;
	if (psk && isd->store_mask != 0x03 && (cmd->p1 & 0x80)) {
		/* the last block: the part that did not come from the key set
		 * of the KVN */
		if (keyset_find(target, isd->store_ks.kvn, &cur) >= 0 && keyset_psk(&cur)) {
			if (!(isd->store_mask & 0x01)) {
				isd->store_ks.key_len = cur.key_len;
				memcpy(isd->store_ks.enc, cur.enc, sizeof(cur.enc));
			} else {
				memcpy(isd->store_ks.mac, cur.mac, 2);
				memcpy(isd->store_ks.dek, cur.dek, sizeof(cur.dek));
			}
			isd->store_mask = 0x03;
		} else {
			sw = SS_SW_ERR_DATA;
		}
		ss_memzero(&cur, sizeof(cur));
	}
	if (psk && isd->store_mask == 0x03) {
		sw = store_keyset(isd, target);
		isd->store_mask = 0;
		ss_memzero(&isd->store_ks, sizeof(isd->store_ks));
	} else if (!psk && isd->store_mask == 0x07) {
		sw = store_keyset(isd, target);
		isd->store_mask = 0;
		ss_memzero(&isd->store_ks, sizeof(isd->store_ks));
	}
out:
	if (sw != SS_SW_OK) {
		isd->store_mask = 0;
		ss_memzero(&isd->store_ks, sizeof(isd->store_ks));
	}
	ss_memzero(&session_keys, sizeof(session_keys));
	ss_memzero(crt, sizeof(crt));
	return sw;
}

/* STORE DATA (11.11): to the application of INSTALL [for personalization],
 * passed on without the secure messaging of the security domain; keys of a
 * Supplementary Security Domain, of the one of INSTALL [for
 * personalization] or the selected one itself */
/* ------------------------------------------------------------------------
 * Confidential setup of security domains (GP Amendment A v1.2; TS 102 226
 * 10.3): the CASD's own data, and Scenario #2.B at an Application Provider
 * Security Domain
 * ---------------------------------------------------------------------- */

#define DGI_VALUE_MAX 1024
#define KVN_CASD 0x74
#define KID_CASD_CT 0x03
#define KEY_USAGE_CASD_CT 0x48
#define SCENARIO_PUSH_NO_CERT 0x04
#define KUQ_THREE_KEYS 0x10

/* a DGI's value: SS_SW_OK, or an error */
typedef uint16_t (*dgi_fn)(struct isd_session *isd, const struct sd_ref *target, uint16_t dgi, uint8_t *v, size_t len);

/* 0 (the functions of gp_casd.c) for SS_SW_OK */
static uint16_t sw_of(uint16_t rc)
{
	return rc ? rc : SS_SW_OK;
}

/* The DGIs of a STORE DATA command to fn, each once complete: the value of
 * the last one may go on in the next commands (GP 11.11.2.3). Not at the
 * last block. */
static uint16_t dgi_walk(struct isd_session *isd, const struct sd_ref *target, const struct ss_applet_cmd *cmd,
			 uint8_t *data, size_t lc, dgi_fn fn)
{
	size_t pos = 0, len, n;
	uint16_t dgi, sw = SS_SW_OK;

	if ((cmd->p1 & 0x18) != 0x08) {
		sw = SS_SW_ERR_P1P2_INCORRECT;
		goto out;
	}
	if (isd->dgi_buf) {
		n = isd->dgi_need - isd->dgi_have < lc ? isd->dgi_need - isd->dgi_have : lc;
		memcpy(isd->dgi_buf + isd->dgi_have, data, n);
		isd->dgi_have += n;
		pos = n;
		if (isd->dgi_have == isd->dgi_need) {
			sw = fn(isd, target, isd->dgi_tag, isd->dgi_buf, isd->dgi_need);
			dgi_reset(isd);
			if (sw != SS_SW_OK)
				goto out;
		}
	}
	while (pos < lc) {
		if (pos + 3 > lc) {
			sw = SS_SW_ERR_DATA;
			goto out;
		}
		dgi = (uint16_t)(data[pos] << 8 | data[pos + 1]);
		len = data[pos + 2];
		pos += 3;
		if (len == 0xFF) {
			if (pos + 2 > lc) {
				sw = SS_SW_ERR_DATA;
				goto out;
			}
			len = (size_t)data[pos] << 8 | data[pos + 1];
			pos += 2;
		}
		if (pos + len <= lc) {
			sw = fn(isd, target, dgi, data + pos, len);
			if (sw != SS_SW_OK)
				goto out;
			pos += len;
			continue;
		}
		/* the rest of the value comes in the next commands */
		if (len > DGI_VALUE_MAX) {
			sw = SS_SW_ERR_NO_SPACE;
			goto out;
		}
		isd->dgi_buf = SS_ALLOC_N(len);
		if (!isd->dgi_buf) {
			sw = SS_SW_ERR_MEMORY;
			goto out;
		}
		isd->dgi_tag = dgi;
		isd->dgi_need = len;
		isd->dgi_have = lc - pos;
		memcpy(isd->dgi_buf, data + pos, lc - pos);
		pos = lc;
	}
	if ((cmd->p1 & 0x80) && isd->dgi_buf)
		sw = SS_SW_ERR_DATA;
out:
	if (sw != SS_SW_OK)
		dgi_reset(isd);
	return sw;
}

/* the static keys behind the DEK of the session in a secure channel
 * session (dek_decrypt()); -1 without one */
static int session_dek_keys(const struct isd_session *isd, struct ss_scp03_keys *keys)
{
	struct keyset_rec cur;

	memset(keys, 0, sizeof(*keys));
	if (isd->remote)
		return -1;
	if (isd->scp02.state == SS_SCP02_AUTHENTICATED)
		return 0;
	if (isd->scp.state != SS_SCP03_AUTHENTICATED)
		return -1;
	return session_keyset(isd, keys);
}

/* DGI '00B9' of SK.CASD.CT in the CRT format (GP 11.11.4.2.1.3, Amendment
 * A 3.3.2): five CRTs, KVN '74', KID '03', key usage '48', each part once,
 * p and q of one length; its parts then come in DGIs '8121' to '8125' */
static uint16_t casd_key_crts(struct isd_session *isd, const uint8_t *v, size_t len)
{
	/* the DGI of each key type 'A4' to 'A8' */
	static const uint8_t dgi_of[5] = { 4, 3, 0, 2, 1 };
	uint8_t lens[5] = { 0 }, seen = 0;
	size_t pos = 0;

	while (pos < len) {
		const uint8_t *t = v + pos + 2;
		uint8_t type = 0, kvn = 0, kid = 0, usage = 0, have = 0;
		size_t tl, i, kl = 0;

		if (pos + 2 > len || v[pos] != 0xB9 || v[pos + 1] > 0x7F || pos + 2 + v[pos + 1] > len)
			return SS_SW_ERR_DATA;
		tl = v[pos + 1];
		for (i = 0; i + 2 <= tl; i += 2u + t[i + 1]) {
			uint8_t l = t[i + 1];
			const uint8_t *x = t + i + 2;

			if (i + 2 + l > tl)
				return SS_SW_ERR_DATA;
			switch (t[i]) {
			case 0x95:
				if (l != 1 && l != 2)
					return SS_SW_ERR_DATA;
				usage = x[0];
				have |= 0x01;
				break;
			case 0x96:
				if (l != 1)
					return SS_SW_ERR_DATA;
				break;
			case 0x80:
				if (l != 1)
					return SS_SW_ERR_DATA;
				type = x[0];
				have |= 0x02;
				break;
			case 0x81:
				if (l != 1 && l != 2)
					return SS_SW_ERR_DATA;
				kl = l == 1 ? x[0] : ((size_t)x[0] << 8 | x[1]);
				have |= 0x04;
				break;
			case 0x82:
				if (l != 1)
					return SS_SW_ERR_DATA;
				kid = x[0];
				have |= 0x08;
				break;
			case 0x83:
				if (l != 1)
					return SS_SW_ERR_DATA;
				kvn = x[0];
				have |= 0x10;
				break;
			default:
				return SS_SW_ERR_DATA;
			}
		}
		/* only the decryption key of the Push Model */
		if (i != tl || have != 0x1F || kvn != KVN_CASD || kid != KID_CASD_CT || usage != KEY_USAGE_CASD_CT ||
		    type < SS_GP_CASD_KEY_P || type > SS_GP_CASD_KEY_DQ || (seen & (1u << (type - SS_GP_CASD_KEY_P))) ||
		    !kl || kl > SS_GP_CASD_HALF_MAX)
			return SS_SW_ERR_DATA;
		seen |= (uint8_t)(1u << (type - SS_GP_CASD_KEY_P));
		lens[type - SS_GP_CASD_KEY_P] = (uint8_t)kl;
		pos += 2 + tl;
	}
	/* p, q, q^-1 mod p, dp, dq: p and q of one length, the others not
	 * longer */
	if (seen != 0x1F || lens[1] != lens[0] || lens[2] > lens[0] || lens[3] > lens[0] || lens[4] > lens[0])
		return SS_SW_ERR_DATA;
	for (unsigned int i = 0; i < 5; i++)
		isd->casd_part_len[dgi_of[i]] = lens[i];
	isd->casd_parts = 0x1F;
	return sw_of(ss_gp_casd_key_begin(lens[0]));
}

/* DGI '8121' (q^-1 mod p) to '8125' (p): a part of SK.CASD.CT, encrypted
 * with the DEK of the session and padded to its block size */
static uint16_t casd_key_part(struct isd_session *isd, uint16_t dgi, uint8_t *v, size_t len)
{
	static const uint8_t type_of[5] = { SS_GP_CASD_KEY_QINV, SS_GP_CASD_KEY_DQ, SS_GP_CASD_KEY_DP, SS_GP_CASD_KEY_Q,
					    SS_GP_CASD_KEY_P };
	unsigned int idx = dgi - 0x8121u;
	struct ss_scp03_keys keys;
	size_t l, bs;
	uint16_t sw;

	if (!(isd->casd_parts & (1u << idx)))
		return SS_SW_ERR_CONDITIONS;
	if (session_dek_keys(isd, &keys) < 0)
		return SS_SW_ERR_CONDITIONS;
	l = isd->casd_part_len[idx];
	bs = dek_decrypt(isd, &keys, v, len, true);
	if (!bs || len < l || len >= l + bs || !dek_decrypt(isd, &keys, v, len, false)) {
		ss_memzero(&keys, sizeof(keys));
		return SS_SW_ERR_DATA;
	}
	ss_memzero(&keys, sizeof(keys));
	sw = sw_of(ss_gp_casd_key_part(type_of[idx], v, l));
	ss_memzero(v, len);
	if (sw == SS_SW_OK)
		isd->casd_parts &= (uint8_t) ~(1u << idx);
	return sw;
}

/* the DGIs of the CASD: its private key, its certificate store, its data */
static uint16_t casd_dgi(struct isd_session *isd, const struct sd_ref *target, uint16_t dgi, uint8_t *v, size_t len)
{
	(void)target;
	switch (dgi) {
	case 0x7F21:
		return sw_of(ss_gp_casd_store_certs(v, len));
	case 0x0070:
		return sw_of(ss_gp_casd_store_data(v, len));
	case 0x00B9:
		return casd_key_crts(isd, v, len);
	case 0x8121:
	case 0x8122:
	case 0x8123:
	case 0x8124:
	case 0x8125:
		return casd_key_part(isd, dgi, v, len);
	default:
		return SS_SW_ERR_DATA;
	}
}

/* the keys of the CASD's own secure channel: DGI '8113', or a DGI '00B9'
 * of symmetric keys (store_keys()) */
static bool casd_symmetric(const uint8_t *data, size_t lc)
{
	size_t l;
	const uint8_t *t;

	if (lc < 3)
		return false;
	if (data[0] == 0x81 && data[1] == 0x13)
		return true;
	if (data[0] != 0x00 || data[1] != 0xB9 || data[2] == 0xFF || lc < 5u + data[2] || data[3] != 0xB9)
		return false;
	t = tlv_find(data + 5, data[4] <= data[2] - 2u ? data[4] : 0, 0x80, &l);
	return t && l == 1 && (t[0] < SS_GP_CASD_KEY_P || t[0] > SS_GP_CASD_KEY_DQ);
}

/* DGI '00A6' (table 3-17): the key attributes of the Push Model without
 * Application Provider Certificate. Three keys ('95' '10') of one type and
 * length, KID 1, the KVN of a secure channel protocol of the card: SCP02
 * (KVN '20' to '2F', Triple DES of 16 bytes, a sequence counter of 2
 * bytes) or SCP03 ('30' to '3F', AES, 3 bytes). */
static uint16_t apsd_kat(struct isd_session *isd, const uint8_t *v, size_t len)
{
	uint8_t scenario = 0, kuq = 0, type = 0, klen = 0, kid = 0x01, kvn = 0, have = 0;
	const uint8_t *seq = NULL;
	size_t seq_len = 0, pos = 2, n, at;
	bool scp02;

	isd->kat = false;
	if (len < 2 || v[0] != 0xA6 || v[1] != len - 2)
		return SS_SW_ERR_DATA;
	while (pos < len) {
		at = pos + 1;
		if (!ber_length(v, len, &at, &n) || at + n > len)
			return SS_SW_ERR_DATA;
		switch (v[pos]) {
		case 0x90:
			/* byte 2 only for Scenario #3 and #5 */
			if (n != 1)
				return SS_SW_ERR_DATA;
			scenario = v[at];
			have |= 0x01;
			break;
		case 0x95:
			if (n != 1)
				return SS_SW_ERR_DATA;
			kuq = v[at];
			have |= 0x02;
			break;
		case 0x80:
			if (n != 1)
				return SS_SW_ERR_DATA;
			type = v[at];
			have |= 0x04;
			break;
		case 0x81:
			if (n != 1)
				return SS_SW_ERR_DATA;
			klen = v[at];
			have |= 0x08;
			break;
		case 0x82:
			if (n != 1)
				return SS_SW_ERR_DATA;
			kid = v[at];
			break;
		case 0x83:
			if (n != 1)
				return SS_SW_ERR_DATA;
			kvn = v[at];
			have |= 0x10;
			break;
		case 0x91:
			seq = v + at;
			seq_len = n;
			break;
		case 0x96:
			if (n != 1 || v[at] > 0x02)
				return SS_SW_ERR_DATA;
			break;
		case 0x45:
			break;
		default:
			/* a HostID ('84') only in Scenario #3 */
			return SS_SW_ERR_DATA;
		}
		pos = at + n;
	}
	scp02 = kvn >= KVN_SCP02_MIN && kvn <= KVN_SCP02_MAX;
	if (have != 0x1F || scenario != SCENARIO_PUSH_NO_CERT || kuq != KUQ_THREE_KEYS || kid != KID_ENC ||
	    (!scp02 && (kvn < KVN_MIN || kvn > KVN_MAX)) ||
	    (scp02 ? type != KEY_TYPE_DES || klen != SCP02_KEY_LEN :
		     type != KEY_TYPE_AES || !ss_scp03_key_len_valid(klen)) ||
	    (seq && seq_len != (scp02 ? 2u : 3u)))
		return SS_SW_ERR_DATA;
	isd->kat_kvn = kvn;
	isd->kat_type = type;
	isd->kat_len = klen;
	memset(isd->kat_seq, 0, sizeof(isd->kat_seq));
	if (seq)
		memcpy(isd->kat_seq + 3 - seq_len, seq, seq_len);
	isd->kat = true;
	return SS_SW_OK;
}

/* DGI '8010' (tables 3-22, 3-23): ENC, MAC and DEK under PK.CASD.CT; the
 * CASD decrypts them, they become the key set of the attributes of DGI
 * '00A6' and replace the temporary key set of the session */
static uint16_t apsd_keys(struct isd_session *isd, const struct sd_ref *target, const uint8_t *v, size_t len)
{
	uint8_t plain[3 * SCP03_KEY_MAX + 1];
	struct keyset_rec cur;
	struct sd_ref casd;
	size_t k;
	uint16_t sw;
	int n;

	if (!isd->kat)
		return SS_SW_ERR_CONDITIONS;
	isd->kat = false;
	k = ss_gp_casd_key_len();
	if (sd_find(&casd, ss_gp_casd_aid, sizeof(ss_gp_casd_aid)) < 0 || !k)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (len != k)
		return SS_SW_ERR_DATA;
	n = ss_gp_casd_decrypt(v, len, plain, sizeof(plain));
	if (n != 3 * isd->kat_len) {
		ss_memzero(plain, sizeof(plain));
		return SS_SW_ERR_DATA;
	}
	memset(&isd->store_ks, 0, sizeof(isd->store_ks));
	isd->store_ks.kvn = isd->kat_kvn;
	isd->store_ks.key_len = isd->kat_type == KEY_TYPE_DES ? (uint8_t)(KEYSET_DES | isd->kat_len) : isd->kat_len;
	memcpy(isd->store_ks.seq, isd->kat_seq, 3);
	memcpy(isd->store_ks.enc, plain, isd->kat_len);
	memcpy(isd->store_ks.mac, plain + isd->kat_len, isd->kat_len);
	memcpy(isd->store_ks.dek, plain + 2 * isd->kat_len, isd->kat_len);
	ss_memzero(plain, sizeof(plain));
	sw = store_keyset(isd, target);
	ss_memzero(&isd->store_ks, sizeof(isd->store_ks));
	if (sw != SS_SW_OK)
		return sw;
	/* the temporary key set of the session is replaced */
	if (!isd->remote && !isd->sc_other && isd->key_rec >= 0 &&
	    ks_read(target, (unsigned int)isd->key_rec, &cur) == 0 && keyset_valid(&cur) && cur.kvn != isd->kat_kvn) {
		memset(&cur, 0, sizeof(cur));
		if (ks_write(target, (unsigned int)isd->key_rec, &cur) < 0)
			sw = SS_SW_ERR_MEMORY;
		isd->key_rec = -1;
	}
	ss_memzero(&cur, sizeof(cur));
	return sw;
}

static uint16_t apsd_dgi(struct isd_session *isd, const struct sd_ref *target, uint16_t dgi, uint8_t *v, size_t len)
{
	switch (dgi) {
	case 0x00A6:
		return apsd_kat(isd, v, len);
	case 0x8010:
		return apsd_keys(isd, target, v, len);
	default:
		return SS_SW_ERR_DATA;
	}
}

/* STORE DATA of Amendment A to a security domain: the CASD's own data, or
 * Scenario #2.B to an Application Provider Security Domain in its own
 * secure channel session (3.5.3: the session authenticates the command).
 * -1 for other data. */
static int confidential_store(struct isd_session *isd, const struct sd_ref *target, struct ss_applet_cmd *cmd,
			      uint8_t *data, size_t lc, uint16_t *sw)
{
	bool apsd = lc >= 2 && ((data[0] == 0x00 && data[1] == 0xA6) || (data[0] == 0x80 && data[1] == 0x10));

	if (sd_casd(target)) {
		if (!isd->dgi_buf && !isd->casd_parts && casd_symmetric(data, lc))
			return -1;
		*sw = dgi_walk(isd, target, cmd, data, lc, casd_dgi);
		/* all parts of the key by the last block */
		if (*sw == SS_SW_OK && (cmd->p1 & 0x80) && isd->casd_parts)
			*sw = SS_SW_ERR_DATA;
		if (*sw != SS_SW_OK || (cmd->p1 & 0x80))
			isd->casd_parts = 0;
		return 0;
	}
	if (target->rec < 0 || (!apsd && !isd->kat && !isd->dgi_buf))
		return -1;
	if (isd->perso || isd->sc_other ||
	    (isd->remote && (isd->unwrap_sd.rec != target->rec || isd->unwrap_sd.rec < 0))) {
		*sw = SS_SW_ERR_CONDITIONS;
	} else {
		*sw = dgi_walk(isd, target, cmd, data, lc, apsd_dgi);
		if (*sw == SS_SW_OK && (cmd->p1 & 0x80) && isd->kat)
			*sw = SS_SW_ERR_DATA;
	}
	if (*sw != SS_SW_OK || (cmd->p1 & 0x80))
		isd->kat = false;
	return 0;
}

static uint16_t store_data(struct isd_session *isd, struct ss_applet_cmd *cmd, uint8_t *data, size_t lc)
{
	const struct ss_applet_module *m;
	struct ss_applet_instance inst;
	struct ss_applet_cmd fwd;
	struct sd_ref target;
	uint16_t sw;

	if (!isd->perso) {
		/* the security domain's administration session parameters in
		 * a BER-TLV (GP Amendment B 3.7.1), also across STORE DATA
		 * commands */
		if ((cmd->p1 & 0x18) != 0x08 && (isd->admin_total || (lc && data[0] == TAG_ADMIN_PARAMS)))
			return admin_params_block(isd, &isd->sd, cmd, data, lc);
		isd->admin_total = 0;
		/* the objects of SCP11 in the BER-TLV format (Amendment F
		 * 7.8 to 7.10) */
		if ((cmd->p1 & 0x18) == 0x10 && (isd->s11_buf || (lc && data[0] == 0xA6)))
			return store_scp11(isd, &isd->sd, cmd, data, lc);
		if (confidential_store(isd, &isd->sd, cmd, data, lc, &sw) == 0)
			return sw;
		/* keys of the security domain itself (11.11.4.1) */
		return store_keys(isd, &isd->sd, cmd, data, lc);
	}
	if (ss_applet_registry_find(isd->perso_aid, isd->perso_aid_len, &inst) < 0 ||
	    !(m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len)) ||
	    (!m->ops->process_data && !ss_gp_sd_module_is(m))) {
		isd->perso = false;
		return SS_SW_ERR_CONDITIONS;
	}
	if (ss_gp_sd_module_is(m)) {
		if (sd_find(&target, isd->perso_aid, isd->perso_aid_len) < 0) {
			isd->perso = false;
			return SS_SW_ERR_CONDITIONS;
		}
		/* its administration session parameters, the data of the
		 * CASD, or keys */
		if ((cmd->p1 & 0x18) != 0x08 && (isd->admin_total || (lc && data[0] == TAG_ADMIN_PARAMS)))
			sw = admin_params_block(isd, &target, cmd, data, lc);
		else if ((cmd->p1 & 0x18) == 0x10 && (isd->s11_buf || (lc && data[0] == 0xA6)))
			sw = store_scp11(isd, &target, cmd, data, lc);
		else if (confidential_store(isd, &target, cmd, data, lc, &sw) != 0)
			sw = store_keys(isd, &target, cmd, data, lc);
		if ((cmd->p1 & 0x80) || sw != SS_SW_OK)
			isd->perso = false;
		return sw;
	}
	fwd = *cmd;
	fwd.cla = ss_apdu_cla_strip(cmd->cla) & ~0x0C;
	fwd.data = data;
	fwd.lc = lc;
	fwd.rsp_len = 0;
	/* room for the R-MAC and the padding of R-ENCRYPTION */
	fwd.rsp_max = cmd->rsp_max > 24 + 2 ? cmd->rsp_max - 24 - 2 : 0;
	if (fwd.le > fwd.rsp_max)
		fwd.le = fwd.rsp_max;
	sw = m->ops->process_data(isd->perso_aid, isd->perso_aid_len, &fwd);
	cmd->rsp_len = fwd.rsp_len <= fwd.rsp_max ? fwd.rsp_len : 0;
	/* the last block ends the personalization */
	if (cmd->p1 & 0x80)
		isd->perso = false;
	return sw ? sw : SS_SW_ERR_UNKNOWN;
}

/* INSTALL [for extradition] (11.5.2.3.4): an application or a load file to
 * another security domain. Data: security domain AID, '00', application or
 * load file AID, '00', install parameters (none), token (none, no
 * Delegated Management). */
static uint16_t install_for_extradition(const struct sd_ref *sd, struct ss_applet_cmd *cmd, const uint8_t *data,
					size_t lc, bool dm)
{
	const uint8_t *val[6];
	size_t len[6], pos[6];
	struct ss_applet_instance inst;
	struct sd_ref to, from;
	uint8_t a[SS_APPLET_AID_MAX], tail[3 * (1 + SS_APPLET_AID_MAX)];
	size_t t;
	size_t al = 0;
	const struct ss_applet_module *m;
	unsigned int i;
	bool found = false;
	int idx, rec;

	if (!lv_split(data, lc, val, len, 6, 0x30, pos) || !aid_len_valid(len[0]) || len[1] || !aid_len_valid(len[2]) ||
	    len[3])
		return SS_SW_ERR_DATA;
	/* the Extradition Token (C.4.4) */
	if (dm || len[5]) {
		uint16_t sw = dm_token_verify(cmd->p1, cmd->p2, data, pos[5], val[5], len[5]);

		if (sw != SS_SW_OK)
			return sw;
	}
	if (sd_find(&to, val[0], len[0]) < 0)
		return SS_SW_ERR_REF_NOT_FOUND;
	{
		/* the security domain the application or load file leaves */
		struct ss_applet_instance cur;
		int r = ss_applet_registry_find(val[2], len[2], &cur) >= 0 ? sd_of(&cur) : elf_sd_rec(val[2], len[2]);

		if (sd_load(&from, r) < 0)
			sd_isd(&from);
	}

	idx = ss_applet_registry_find(val[2], len[2], &inst);
	if (idx >= 0) {
		if (!app_managed(sd, &inst))
			return SS_SW_ERR_REF_NOT_FOUND;
		/* a security domain not to itself or one associated with it */
		if ((inst.privileges[0] & SS_GP_PRIV_SD) && to.rec >= 0) {
			struct sd_ref self;

			if (sd_load(&self, idx) < 0 || sd_under(to.rec, &self))
				return SS_SW_ERR_CONDITIONS;
		}
		inst.sd = (uint8_t)(to.rec + 1);
		if (ss_applet_registry_write((unsigned int)idx, &inst) < 0)
			return SS_SW_ERR_MEMORY;
	} else {
		for (i = 0; !found && elf_get(i, a, &al, &m); i++)
			found = al == len[2] && !memcmp(a, val[2], al);
		if (!found)
			return SS_SW_ERR_REF_NOT_FOUND;
		rec = elf_sd_rec(val[2], len[2]);
		if (rec < -1 || !sd_under(rec, sd))
			return SS_SW_ERR_REF_NOT_FOUND;
		if (elf_sd_set(val[2], len[2], &to) < 0)
			return SS_SW_ERR_NO_SPACE;
	}
	SS_LOGP(SADMIN, LINFO, "%s extradited to %s\n", ss_hexdump(val[2], len[2]), ss_hexdump(to.aid, to.aid_len));
	/* the Extradition Receipt (C.5.3) */
	t = dm_lv(tail, from.aid, from.aid_len);
	t += dm_lv(tail + t, val[2], len[2]);
	t += dm_lv(tail + t, to.aid, to.aid_len);
	return dm_response(cmd, dm, NULL, 0, tail, t);
}

/* The Registry Update Parameters (table 11-52) */
struct ru_params {
	const uint8_t *services; /* 'CB': Global Service Parameters */
	size_t services_len;
	bool implicit; /* 'CF': implicit selection */
	uint8_t implicit_val;
	bool restrict_set; /* 'D9': Restrict Parameter */
	uint8_t restrict_val;
};

static bool ru_params_parse(const uint8_t *p, size_t len, struct ru_params *r)
{
	size_t pos = 0, l, h;
	uint8_t seen = 0;

	memset(r, 0, sizeof(*r));
	while (pos < len) {
		uint8_t tag = p[pos], bit;

		if (pos + 2 > len)
			return false;
		l = p[pos + 1];
		h = 2;
		if (l == 0x81 && pos + 3 <= len && p[pos + 2] >= 0x80) {
			l = p[pos + 2];
			h = 3;
		} else if (l > 0x7F) {
			return false;
		}
		if (l > len - pos - h)
			return false;
		switch (tag) {
		case 0xEF: /* system specific: may be ignored (11.5.2.3.7) */
			bit = 0x01;
			break;
		case 0xB6: /* the token identification (dm_token_id()) */
			bit = 0x02;
			break;
		case 0xCF:
			if (l != 1)
				return false;
			r->implicit = true;
			r->implicit_val = p[pos + h];
			bit = 0x04;
			break;
		case 0xCB:
			if (l < 2 || l % 2)
				return false;
			r->services = p + pos + h;
			r->services_len = l;
			bit = 0x08;
			break;
		case 0xD9:
			/* b8 RFU */
			if (l != 1 || (p[pos + h] & 0x80))
				return false;
			r->restrict_set = true;
			r->restrict_val = p[pos + h];
			bit = 0x10;
			break;
		default:
			return false;
		}
		if (seen & bit)
			return false;
		seen |= bit;
		pos += h + l;
	}
	return true;
}

/* INSTALL [for registry update] (9.4.2, 11.5.2.3.5): the privileges, the
 * Global Service Parameters or the Restrict Parameter of an application
 * associated with the security domain sd (directly or through others), and
 * with a security domain AID its extradition to it; without an application
 * AID the Restrict Parameter for the OPEN (Global Lock privilege), with the
 * ISD's for the ISD. Data: security domain AID, '00', application AID,
 * privileges, registry update parameters, token (C.4.5, with Delegated
 * Management only); the response the Registry Update Receipt (C.5.4). All
 * or nothing: the caller runs it in a storage transaction. */
static uint16_t install_for_registry_update(const struct sd_ref *sd, struct ss_applet_cmd *cmd, const uint8_t *data,
					    size_t lc, bool dm)
{
	const uint8_t *to_aid, *empty, *app, *priv, *par, *tok;
	size_t pos = 0, to_len, empty_len, app_len, priv_len, par_len, par_field, tok_field, tok_len, t;
	uint8_t newpriv[3] = { 0 }, tail[3 * (1 + SS_APPLET_AID_MAX) + 4 + 3 + 255], tid[16];
	struct ss_applet_instance inst;
	struct ru_params rp;
	struct sd_ref to, from;
	bool isd_entry, extradite;
	int idx = -1;
	uint16_t sw;

	if (!lv_take(data, lc, &pos, &to_aid, &to_len) || (to_len && !aid_len_valid(to_len)) ||
	    !lv_take(data, lc, &pos, &empty, &empty_len) || empty_len || !lv_take(data, lc, &pos, &app, &app_len) ||
	    (app_len && !aid_len_valid(app_len)) || !lv_take(data, lc, &pos, &priv, &priv_len) ||
	    (priv_len != 0 && priv_len != 1 && priv_len != 3))
		return SS_SW_ERR_DATA;
	par_field = pos;
	if (!lv_take_ber(data, lc, &pos, &par, &par_len))
		return SS_SW_ERR_DATA;
	tok_field = pos;
	if (!lv_take_ber(data, lc, &pos, &tok, &tok_len) || pos != lc || !ru_params_parse(par, par_len, &rp))
		return SS_SW_ERR_DATA;
	extradite = to_len != 0;
	isd_entry = app_len == sizeof(ss_gp_isd_aid) && !memcmp(app, ss_gp_isd_aid, app_len);
	/* the Registry Update Token: with Delegated Management, never else */
	if (tok_len && !dm)
		return SS_SW_ERR_DATA;
	if (dm) {
		sw = dm_token_verify(cmd->p1, cmd->p2, data, tok_field, tok, tok_len);
		if (sw != SS_SW_OK)
			return sw;
	}
	if (ss_gp_card_lifecycle() == SS_GP_CARD_LOCKED)
		return SS_SW_ERR_CONDITIONS;
	if (extradite && (restrictions(sd) & RESTRICT_EXTRADITION))
		return SS_SW_ERR_CONDITIONS;

	if (!app_len || isd_entry) {
		/* the functions of the OPEN, or of the ISD by itself: the
		 * Restrict Parameter only */
		uint8_t rec[CARD_REC_LEN];

		if (!rp.restrict_set || priv_len || rp.services || rp.implicit || extradite)
			return SS_SW_ERR_DATA;
		if (!app_len && !(sd->privileges[1] & SS_GP_PRIV2_GLOBAL_LOCK))
			return SS_SW_ERR_CONDITIONS;
		if (isd_entry && sd->rec >= 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		if (ef_read(SS_GP_CARD_FID, 0, rec, sizeof(rec)) < 0)
			return SS_SW_ERR_MEMORY;
		/* those of the OPEN for good (11.5.2.3.7) */
		if (!app_len)
			rec[CARD_RESTRICT_OPEN] = (uint8_t)(restrict_bits(rec[CARD_RESTRICT_OPEN]) | rp.restrict_val);
		else
			rec[CARD_RESTRICT_ISD] = rp.restrict_val;
		if (ef_write(SS_GP_CARD_FID, 0, rec, sizeof(rec)) < 0)
			return SS_SW_ERR_MEMORY;
		sd_isd(&from);
	} else {
		const struct ss_applet_loader *l = ss_applet_loader_get();

		idx = ss_applet_registry_find(app, app_len, &inst);
		if (idx < 0 || !app_managed(sd, &inst))
			return SS_SW_ERR_REF_NOT_FOUND;
		if (sd_load(&from, sd_of(&inst)) < 0)
			sd_isd(&from);
		if (priv_len) {
			memcpy(newpriv, priv, priv_len);
			/* the Security Domain privilege goes with the module */
			if ((newpriv[0] & SS_GP_PRIV_SD) != (inst.privileges[0] & SS_GP_PRIV_SD))
				return SS_SW_ERR_DATA;
			/* Delegated Management excludes Authorized Management,
			 * Token Verification and Receipt Generation (6.6.1) */
			if ((newpriv[0] & SS_GP_PRIV_DM) &&
			    ((newpriv[1] & SS_GP_PRIV2_AM) || (newpriv[1] & 0x20) || (newpriv[2] & 0x80)))
				return SS_SW_ERR_DATA;
			/* Card Reset and Final Application: one at a time */
			if (unique_privilege_taken(newpriv, idx))
				return SS_SW_ERR_CONDITIONS;
			memcpy(inst.privileges, newpriv, 3);
		}
		if (rp.restrict_set) {
			/* only of a security domain */
			if (!(inst.privileges[0] & SS_GP_PRIV_SD))
				return SS_SW_ERR_DATA;
			inst.restricted = rp.restrict_val;
		}
		if (extradite) {
			if (sd_find(&to, to_aid, to_len) < 0)
				return SS_SW_ERR_REF_NOT_FOUND;
			/* a security domain not to itself or one associated
			 * with it */
			if ((inst.privileges[0] & SS_GP_PRIV_SD) && to.rec >= 0) {
				struct sd_ref self;

				if (sd_load(&self, idx) < 0 || sd_under(to.rec, &self))
					return SS_SW_ERR_CONDITIONS;
			}
			inst.sd = (uint8_t)(to.rec + 1);
		}
		if (rp.services && (!l || !l->update_services))
			return SS_SW_ERR_DATA;
		/* an Implicit Selection parameter added to those of the
		 * application (11.5.2.3.7) */
		if (rp.implicit) {
			sw = implicit_add((unsigned int)idx, &rp.implicit_val, 1, true);
			if (sw != SS_SW_OK)
				return sw;
		}
		if (ss_applet_registry_write((unsigned int)idx, &inst) < 0)
			return SS_SW_ERR_MEMORY;
		if (rp.implicit) {
			sw = implicit_add((unsigned int)idx, &rp.implicit_val, 1, false);
			if (sw != SS_SW_OK)
				return sw;
		}
		if (rp.services) {
			sw = l->update_services(app, app_len, rp.services, rp.services_len);
			if (sw != SS_SW_OK)
				return sw;
		}
	}
	SS_LOGP(SADMIN, LINFO, "registry update of %s\n", app_len ? ss_hexdump(app, app_len) : "the OPEN");
	/* the Registry Update Receipt (C.5.4): the security domains for an
	 * extradition; the privileges and parameters as the command has them */
	t = dm_lv(tail, from.aid, extradite ? from.aid_len : 0);
	t += dm_lv(tail + t, app, app_len);
	t += dm_lv(tail + t, extradite ? to.aid : NULL, extradite ? to.aid_len : 0);
	t += dm_lv(tail + t, priv, priv_len);
	if (tok_field - par_field > sizeof(tail) - t)
		return SS_SW_ERR_DATA;
	memcpy(tail + t, data + par_field, tok_field - par_field);
	t += tok_field - par_field;
	return dm_response(cmd, dm, tid, dm_token_id(par, par_len, tid, sizeof(tid)), tail, t);
}

/* The combined process is given up: a load file it loaded under Delegated
 * Management goes, its token was not seen */
static void combined_abort(struct isd_session *isd)
{
	const struct ss_applet_loader *l = ss_applet_loader_get();

	if (isd->combined && isd->combined_loaded && isd->load_dm && l && l->delete_elf &&
	    l->delete_elf(isd->load_elf, isd->load_elf_len) == SS_SW_OK)
		elf_sd_set(isd->load_elf, isd->load_elf_len, NULL);
	if (isd->combined)
		isd->load_pending = false;
	combined_free(isd);
}

/* The last command of the combined INSTALL [for load, install and make
 * selectable] (P2 '03'): after its load, the application installed and
 * made selectable; the load file goes again when that fails */
static uint16_t install_combined_end(struct ss_context *ctx, struct isd_session *isd, struct ss_applet_cmd *cmd,
				     const uint8_t *data, size_t lc)
{
	uint16_t sw;

	if (!isd->combined || !isd->combined_loaded) {
		isd->combined_drop = isd->combined;
		return SS_SW_ERR_CONDITIONS;
	}
	sw = install_for_install(ctx, &isd->sd, cmd, data, lc, true, isd->dm, isd);
	if (sw == SS_SW_OK)
		combined_free(isd);
	else
		isd->combined_drop = true;
	return sw;
}

static uint16_t install_one(struct ss_context *ctx, struct isd_session *isd, struct ss_applet_cmd *cmd, uint8_t p1,
			    const uint8_t *data, size_t lc)
{
	/* the combined INSTALL [for load, install and make selectable]
	 * (11.5.2.2): '01' its first command (INSTALL [for load]), '03' its
	 * last (INSTALL [for install]); another INSTALL ends it */
	if (p1 == 0x0E && cmd->p2 == 0x03)
		return install_combined_end(ctx, isd, cmd, data, lc);
	if (isd->combined) {
		isd->combined_drop = true;
		return SS_SW_ERR_CONDITIONS;
	}
	if (p1 == 0x0E && cmd->p2 == 0x01) {
		uint16_t sw = install_for_load(isd, cmd, data, lc, true);

		if (sw != SS_SW_OK)
			combined_free(isd);
		return sw;
	}
	if (cmd->p2 != 0x00)
		return SS_SW_ERR_P1P2_INCORRECT;
	switch (p1) {
	case 0x02:
		return install_for_load(isd, cmd, data, lc, false);
	case 0x04:
		return install_for_install(ctx, &isd->sd, cmd, data, lc, false, isd->dm, NULL);
	case 0x0C:
		return install_for_install(ctx, &isd->sd, cmd, data, lc, true, isd->dm, NULL);
	case 0x08:
		return install_for_make_selectable(ctx, &isd->sd, cmd, data, lc, isd->dm);
	case 0x10:
		return install_for_extradition(&isd->sd, cmd, data, lc, isd->dm);
	case 0x20:
		return install_for_personalization(isd, cmd, data, lc);
	case 0x40:
		return install_for_registry_update(&isd->sd, cmd, data, lc, isd->dm);
	default:
		return SS_SW_ERR_P1P2_INCORRECT;
	}
}

/* A chain of commands (P1 b8 set on all but the last: INSTALL 11.5.2.1,
 * PUT KEY 11.8.2.1): the data of each command with b8 set waits ('00' for
 * INSTALL, none for PUT KEY) for the last one, with the same instruction,
 * P1 b7 to b1 and P2, which gets them as one data field. True when the
 * command is done (*sw), false to process *data, *lc. */
static bool chain_take(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t **data, size_t *lc,
		       uint16_t *sw)
{
	uint8_t p1 = cmd->p1 & 0x7F;

	if (isd->chain_buf && (cmd->ins != isd->chain_ins || p1 != isd->chain_p1 || cmd->p2 != isd->chain_p2)) {
		chain_reset(isd);
		*sw = SS_SW_ERR_P1P2_INCORRECT;
		return true;
	}
	if (!isd->chain_buf && !(cmd->p1 & 0x80))
		return false;
	if (!isd->chain_buf) {
		isd->chain_buf = SS_ALLOC_N(INSTALL_DATA_MAX);
		if (!isd->chain_buf) {
			*sw = SS_SW_ERR_MEMORY;
			return true;
		}
		isd->chain_ins = cmd->ins;
		isd->chain_p1 = p1;
		isd->chain_p2 = cmd->p2;
	}
	if (*lc > INSTALL_DATA_MAX - isd->chain_len) {
		chain_reset(isd);
		*sw = SS_SW_ERR_NO_SPACE;
		return true;
	}
	memcpy(isd->chain_buf + isd->chain_len, *data, *lc);
	isd->chain_len += *lc;
	if (cmd->p1 & 0x80) {
		if (cmd->ins == INS_INSTALL) {
			cmd->rsp[0] = 0x00;
			cmd->rsp_len = 1;
		}
		*sw = SS_SW_OK;
		return true;
	}
	*data = isd->chain_buf;
	*lc = isd->chain_len;
	return false;
}

/* INSTALL (11.5); a chain of INSTALL commands (P1 b8, 11.5.2.1): the data
 * of each command with b8 set waits ('00') for the last one, which has the
 * same role and makes it one data field */
static uint16_t install(struct ss_context *ctx, struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data,
			size_t lc)
{
	uint8_t p1 = cmd->p1 & 0x7F;
	uint16_t sw;

	if (chain_take(isd, cmd, &data, &lc, &sw))
		return sw;
	sw = install_one(ctx, isd, cmd, p1, data, lc);
	chain_reset(isd);
	return sw;
}

/* The Load File in LOAD blocks (11.6.2.3): DAP blocks ('E2') and the Load
 * File Data Block ('C4'), whose value goes into the hash; false for
 * another tag or a length that cannot be */
static bool lf_feed(struct isd_session *isd, const uint8_t *d, size_t len)
{
	size_t take, need, vlen, k;

	while (len) {
		if (isd->lf_left) {
			take = len < isd->lf_left ? len : isd->lf_left;
			if (isd->lf_in_c4) {
				ss_sha1_update(&isd->lf_sha1, d, take);
				ss_sha256_update(&isd->lf_sha256, d, take);
			}
			isd->lf_left -= take;
			d += take;
			len -= take;
			continue;
		}
		isd->lf_hdr[isd->lf_hdr_len++] = *d++;
		len--;
		if (isd->lf_hdr_len < 2)
			continue;
		if (isd->lf_hdr[0] != TAG_LOAD_FILE_DATA_BLOCK && isd->lf_hdr[0] != TAG_DAP_BLOCK)
			return false;
		need = isd->lf_hdr[1] < 0x80 ? 2 : 2 + (size_t)(isd->lf_hdr[1] & 0x7F);
		if (need > sizeof(isd->lf_hdr) || isd->lf_hdr[1] == 0x80)
			return false;
		if (isd->lf_hdr_len < need)
			continue;
		if (isd->lf_hdr[1] < 0x80) {
			vlen = isd->lf_hdr[1];
		} else {
			vlen = 0;
			for (k = 2; k < need; k++)
				vlen = vlen << 8 | isd->lf_hdr[k];
		}
		isd->lf_in_c4 = isd->lf_hdr[0] == TAG_LOAD_FILE_DATA_BLOCK;
		if (isd->lf_in_c4) {
			if (isd->lf_seen_c4)
				return false;
			isd->lf_seen_c4 = true;
		}
		isd->lf_left = vlen;
		isd->lf_hdr_len = 0;
	}
	return true;
}

static uint16_t load(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	const struct ss_applet_loader *l = ss_applet_loader_get();
	bool last = cmd->p1 == 0x80;
	uint16_t sw;

	if (!isd->load_pending || !l)
		return SS_SW_ERR_CONDITIONS;
	if ((cmd->p1 != 0x00 && cmd->p1 != 0x80) || cmd->p2 != isd->load_next_block) {
		isd->load_pending = false;
		return SS_SW_ERR_P1P2_INCORRECT;
	}
	/* a delegated load: the Load File Data Block as its hash says, before
	 * the last block goes to the loader */
	if (isd->load_dm) {
		if (!lf_feed(isd, data, lc)) {
			isd->load_pending = false;
			return SS_SW_ERR_DATA;
		}
		if (last) {
			uint8_t h[SS_SHA256_LEN];

			if (isd->lfdbh_len == SS_SHA1_LEN)
				ss_sha1_final(&isd->lf_sha1, h);
			else
				ss_sha256_final(&isd->lf_sha256, h);
			if (!isd->lf_seen_c4 || isd->lf_left || isd->lf_hdr_len ||
			    memcmp(h, isd->lfdbh, isd->lfdbh_len)) {
				SS_LOGP(SADMIN, LERROR, "Delegated Management: Load File Data Block Hash wrong\n");
				isd->load_pending = false;
				return SS_SW_ERR_DATA;
			}
		}
	}
	sw = l->load_block(cmd->p2, last, data, lc);
	if (sw != SS_SW_OK || last)
		isd->load_pending = false;
	if (sw != SS_SW_OK)
		return sw ? sw : SS_SW_ERR_UNKNOWN;
	/* the load file is associated with its security domain (a stale
	 * record of an earlier load file of that AID goes) */
	if (last && elf_sd_set(isd->load_elf, isd->load_elf_len, &isd->load_sd) < 0)
		return SS_SW_ERR_NO_SPACE;
	isd->load_next_block++;
	/* '00' for a block before the last one (11.6.3.1) */
	cmd->rsp[0] = 0x00;
	cmd->rsp_len = 1;
	/* the load of the combined process: its receipt comes with the last
	 * INSTALL (C.5.6) */
	if (last && isd->combined) {
		isd->combined_loaded = true;
		return SS_SW_OK;
	}
	if (last) {
		/* the Load Receipt (C.5.1) */
		uint8_t tail[2 * (1 + SS_APPLET_AID_MAX)];
		size_t t = dm_lv(tail, isd->load_elf, isd->load_elf_len);

		t += dm_lv(tail + t, isd->load_sd.aid, isd->load_sd.aid_len);
		return dm_response(cmd, isd->load_dm, isd->load_token_id, isd->load_token_id_len, tail, t);
	}
	return SS_SW_OK;
}

/* Delete an installed application */
static uint16_t delete_instance(struct ss_applet_session *s, int idx, const struct ss_applet_instance *inst)
{
	const struct ss_applet_module *m;

	if (ss_applet_is_selected(s->ctx, inst->aid, inst->aid_len))
		return SS_SW_ERR_CONDITIONS;
	m = ss_applet_module_find(NULL, 0, inst->module_aid, inst->module_aid_len);
	if (m && m->ops->delete_check && m->ops->delete_check(inst->aid, inst->aid_len) != SS_SW_OK)
		return SS_SW_ERR_CONDITIONS;
	if (m && m->ops->uninstall)
		m->ops->uninstall(inst->aid, inst->aid_len);
	ss_cat_re_uninstall(s->ctx, idx);
	ss_fv_uninstall(idx);
	implicit_clear((unsigned int)idx);
	ss_gp_scp11_forget((uint8_t)idx);
	if (ss_applet_registry_write(idx, NULL) < 0)
		return SS_SW_ERR_MEMORY;
	SS_LOGP(SADMIN, LINFO, "application %s deleted\n", ss_hexdump(inst->aid, inst->aid_len));
	return SS_SW_OK;
}

static bool instance_of_elf(const struct ss_applet_instance *inst, const uint8_t *elf_aid, size_t elf_aid_len)
{
	const struct ss_applet_module *m = ss_applet_module_find(NULL, 0, inst->module_aid, inst->module_aid_len);

	return m && m->elf_aid_len == elf_aid_len && !memcmp(m->elf_aid, elf_aid, elf_aid_len);
}

/* DELETE [key] (11.2.2.3.2, table 11-24): the key set of KVN 'D2' of the
 * security domain (the key identifier 'D0', when there, its first key),
 * for the ISD's token and receipt keys also an asymmetric one; not the key
 * set of the session ('6985') */
static uint16_t delete_key(struct isd_session *isd, const uint8_t *data, size_t lc)
{
	static uint8_t slot[DM_ASYM_SLOT];
	struct keyset_rec ks;
	size_t pos = 0;
	int kid = -1, kvn = -1, rec;

	while (pos + 3 <= lc && data[pos + 1] == 1 && (data[pos] == 0xD0 || data[pos] == 0xD2)) {
		if (data[pos] == 0xD0)
			kid = data[pos + 2];
		else
			kvn = data[pos + 2];
		pos += 3;
	}
	/* the keys of SCP11 with what is linked to them (Amendment F 7.8 to
	 * 7.10) */
	if (kid >= 0 && ss_gp_scp11_kid((uint8_t)kid) && pos == lc) {
		int n = ss_gp_scp11_delete_key(scp11_owner(&isd->sd), kvn, kid);

		return n < 0 ? SS_SW_ERR_MEMORY : n ? SS_SW_OK : SS_SW_ERR_REF_NOT_FOUND;
	}
	if (kid < 0 && kvn >= 0 && pos == lc) {
		int n = ss_gp_scp11_delete_key(scp11_owner(&isd->sd), kvn, -1);

		if (n < 0)
			return SS_SW_ERR_MEMORY;
		if (n && keyset_find(&isd->sd, (uint8_t)kvn, &ks) < 0)
			return SS_SW_OK;
		ss_memzero(&ks, sizeof(ks));
	}
	if (pos != lc || kvn < 0 || (kid >= 0 && kid != KID_ENC))
		return SS_SW_ERR_DATA;
	if (isd->sd.rec < 0 && (kvn == KVN_TOKEN || kvn == KVN_RECEIPT) && asym_load((uint8_t)kvn, slot)) {
		memset(slot, 0xFF, sizeof(slot));
		rec = asym_store((uint8_t)kvn, slot);
		ss_memzero(slot, sizeof(slot));
		return rec < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK;
	}
	rec = keyset_find(&isd->sd, (uint8_t)kvn, &ks);
	ss_memzero(&ks, sizeof(ks));
	if (rec < 0 || !kvn)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (rec == isd->key_rec && !isd->sc_other)
		return SS_SW_ERR_CONDITIONS;
	return ks_write(&isd->sd, (unsigned int)rec, &ks) < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK;
}

static uint16_t delete_object(struct ss_applet_session *s, const struct sd_ref *sd, struct ss_applet_cmd *cmd,
			      const uint8_t *data, size_t lc, bool dm);

/* DELETE (11.2): of a key, or of card content; a chain of DELETE commands
 * (P1 b8) for a long Delete Token */
static uint16_t delete_cmd(struct ss_applet_session *s, struct isd_session *isd, struct ss_applet_cmd *cmd,
			   const uint8_t *data, size_t lc)
{
	uint16_t sw;

	if (chain_take(isd, cmd, &data, &lc, &sw)) {
		if (sw == SS_SW_OK && (cmd->p1 & 0x80)) {
			cmd->rsp[0] = 0x00;
			cmd->rsp_len = 1;
		}
		return sw;
	}
	if (lc && (data[0] == 0xD0 || data[0] == 0xD2)) {
		sw = cmd->p1 & 0x7F || cmd->p2 != 0x00 ? SS_SW_ERR_P1P2_INCORRECT : delete_key(isd, data, lc);
		if (sw == SS_SW_OK) {
			cmd->rsp[0] = 0x00;
			cmd->rsp_len = 1;
		}
	} else {
		struct ss_applet_cmd one = *cmd;

		one.p1 = cmd->p1 & 0x7F;
		sw = delete_object(s, &isd->sd, &one, data, lc, isd->dm);
		cmd->rsp_len = one.rsp_len;
	}
	chain_reset(isd);
	return sw;
}

static uint16_t delete_object(struct ss_applet_session *s, const struct sd_ref *sd, struct ss_applet_cmd *cmd,
			      const uint8_t *data, size_t lc, bool dm)
{
	struct ss_applet_instance inst;
	const struct ss_applet_module *elf = NULL, *m;
	const struct ss_applet_loader *l;
	const uint8_t *aid;
	uint8_t del_token_id[16];
	size_t aid_len, del_token_id_len;
	uint16_t sw;
	unsigned int i;
	int idx, n;

	if (cmd->p1 != 0x00 || (cmd->p2 != 0x00 && cmd->p2 != 0x80))
		return SS_SW_ERR_P1P2_INCORRECT;
	/* '4F' AID, then possibly the Control Reference Template for Digital
	 * Signature ('B6') and the Delete Token ('9E', table 11-23) */
	if (lc < 2 || data[0] != 0x4F || !aid_len_valid(data[1]) || (size_t)data[1] + 2 > lc)
		return SS_SW_ERR_DATA;
	aid = data + 2;
	aid_len = data[1];
	{
		size_t pos = 2 + aid_len, l, crt_at = 0, crt_len = 0, token_at = 0, token_len = 0, signed_len = lc;

		if (pos < lc && data[pos] == TAG_CRT_DS) {
			pos++;
			if (!ber_length(data, lc, &pos, &crt_len) || pos + crt_len > lc)
				return SS_SW_ERR_DATA;
			crt_at = pos;
			pos += crt_len;
		}
		if (pos < lc && data[pos] == TAG_DELETE_TOKEN) {
			signed_len = pos;
			pos++;
			if (!ber_length(data, lc, &pos, &token_len) || pos + token_len > lc)
				return SS_SW_ERR_DATA;
			token_at = pos;
			pos += token_len;
		}
		if (pos != lc)
			return SS_SW_ERR_DATA;
		/* the Delete Token (C.4.6) */
		if (dm || token_at) {
			sw = dm_token_verify(cmd->p1, cmd->p2, data, signed_len, token_at ? data + token_at : NULL,
					     token_len);
			if (sw != SS_SW_OK)
				return sw;
		}
		del_token_id_len = 0;
		if (crt_at) {
			const uint8_t *id = tlv_find(data + crt_at, crt_len, TAG_TOKEN_ID, &l);

			if (id && l <= sizeof(del_token_id)) {
				memcpy(del_token_id, id, l);
				del_token_id_len = l;
			}
		}
	}

	if (aid_len == sizeof(ss_gp_isd_aid) && !memcmp(aid, ss_gp_isd_aid, aid_len))
		return SS_SW_ERR_CONDITIONS;

	idx = ss_applet_registry_find(aid, aid_len, &inst);
	if (idx >= 0) {
		/* a security domain does not delete itself (it is selected) */
		if (!app_managed(sd, &inst))
			return SS_SW_ERR_REF_NOT_FOUND;
		sw = delete_instance(s, idx, &inst);
		goto done;
	}
	/* a load file of another security domain */
	if (sd->rec >= 0) {
		int r = elf_sd_rec(aid, aid_len);

		if (r < -1 || !sd_under(r, sd))
			return SS_SW_ERR_REF_NOT_FOUND;
	}

	/* a load file */
	for (i = 0; i < SS_APPLET_MODULES_ALL && !elf; i++) {
		const struct ss_applet_module *m = ss_applet_module_get(i);

		if (m && m->elf_aid_len == aid_len && !memcmp(m->elf_aid, aid, aid_len))
			elf = m;
	}
	l = ss_applet_loader_get();
	if (!elf) {
		/* a load file without modules (a library) of the load file
		 * handler */
		uint8_t a[SS_APPLET_AID_MAX];
		size_t al;

		for (i = 0; l && l->elf_at && l->elf_at(i, a, &al); i++) {
			if (al == aid_len && !memcmp(a, aid, aid_len)) {
				sw = l->delete_elf(aid, aid_len);
				if (!sw)
					sw = SS_SW_ERR_UNKNOWN;
				if (sw == SS_SW_OK && elf_sd_set(aid, aid_len, NULL) < 0)
					sw = SS_SW_ERR_MEMORY;
				goto done;
			}
		}
		return SS_SW_ERR_REF_NOT_FOUND;
	}
	/* load files built into the firmware stay */
	if (!elf->loaded || !l || !l->delete_elf)
		return SS_SW_ERR_CONDITIONS;

	/* its applications: refused, or deleted with it ('80' related objects) */
	n = ss_applet_registry_count();
	for (idx = 0; idx < n; idx++) {
		if (ss_applet_registry_read(idx, &inst) != 1 || !instance_of_elf(&inst, aid, aid_len))
			continue;
		if (cmd->p2 != 0x80 || ss_applet_is_selected(s->ctx, inst.aid, inst.aid_len) || !app_managed(sd, &inst))
			return SS_SW_ERR_CONDITIONS;
		m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
		if (m && m->ops->delete_check && m->ops->delete_check(inst.aid, inst.aid_len) != SS_SW_OK)
			return SS_SW_ERR_CONDITIONS;
	}
	for (idx = 0; idx < n; idx++) {
		if (ss_applet_registry_read(idx, &inst) == 1 && instance_of_elf(&inst, aid, aid_len)) {
			sw = delete_instance(s, idx, &inst);
			if (sw != SS_SW_OK)
				return sw;
		}
	}
	sw = l->delete_elf(aid, aid_len);
	if (!sw)
		sw = SS_SW_ERR_UNKNOWN;
	if (sw == SS_SW_OK && elf_sd_set(aid, aid_len, NULL) < 0)
		sw = SS_SW_ERR_MEMORY;
done:
	if (sw == SS_SW_OK) {
		/* the Delete Receipt (C.5.5) */
		uint8_t tail[1 + SS_APPLET_AID_MAX];

		sw = dm_response(cmd, dm, del_token_id, del_token_id_len, tail, dm_lv(tail, aid, aid_len));
	}
	return sw;
}

/* ------------------------------------------------------------------------
 * SET STATUS (11.10)
 * ---------------------------------------------------------------------- */

/* Card life cycle transitions (GP 5.1.1, figure 5-1) */
static bool card_transition_allowed(uint8_t from, uint8_t to)
{
	if (from == SS_GP_CARD_TERMINATED)
		return false;
	if (to == SS_GP_CARD_TERMINATED)
		return true;
	switch (from) {
	case SS_GP_CARD_OP_READY:
		return to == SS_GP_CARD_INITIALIZED || to == SS_GP_CARD_SECURED;
	case SS_GP_CARD_INITIALIZED:
		return to == SS_GP_CARD_SECURED;
	case SS_GP_CARD_SECURED:
		return to == SS_GP_CARD_LOCKED;
	case SS_GP_CARD_LOCKED:
		return to == SS_GP_CARD_SECURED;
	default:
		return false;
	}
}

static uint16_t set_status(struct ss_context *ctx, const struct sd_ref *sd, struct ss_applet_cmd *cmd,
			   const uint8_t *data, size_t lc)
{
	struct ss_applet_instance inst;
	uint8_t lc_state;
	bool self;
	int idx;

	switch (cmd->p1) {
	case 0x80: /* the ISD: card life cycle state */
		if (lc != 0 && !(lc == sizeof(ss_gp_isd_aid) && !memcmp(data, ss_gp_isd_aid, lc)))
			return SS_SW_ERR_DATA;
		if (!card_transition_allowed(ss_gp_card_lifecycle(), cmd->p2))
			return SS_SW_ERR_DATA;
		/* a Supplementary Security Domain with the Card Lock or Card
		 * Terminate privilege (table 6-1) */
		if (sd->rec >= 0 && !(cmd->p2 == SS_GP_CARD_TERMINATED ? sd->privileges[0] & 0x08 :
				      (cmd->p2 == SS_GP_CARD_LOCKED || ss_gp_card_lifecycle() == SS_GP_CARD_LOCKED) ?
									 sd->privileges[0] & 0x10 :
									 0))
			return SS_SW_ERR_CONDITIONS;
		if (card_lifecycle_set(cmd->p2) < 0)
			return SS_SW_ERR_MEMORY;
		SS_LOGP(SADMIN, LINFO, "card life cycle state %02x\n", cmd->p2);
		return SS_SW_OK;
	case 0x40: /* an application */
		if (!aid_len_valid(lc))
			return SS_SW_ERR_DATA;
		idx = ss_applet_registry_find(data, lc, &inst);
		self = idx >= 0 && idx == sd->rec;
		if (idx < 0 || (!self && !app_managed(sd, &inst)))
			return SS_SW_ERR_REF_NOT_FOUND;
		lc_state = inst.lifecycle;
		/* a Supplementary Security Domain from SELECTABLE to
		 * PERSONALIZED, by itself or a security domain it is
		 * associated with (5.3.2) */
		if ((inst.privileges[0] & SS_GP_PRIV_SD) && cmd->p2 == SS_GP_SD_PERSONALIZED &&
		    lc_state == SS_GP_APP_SELECTABLE) {
			lc_state = SS_GP_SD_PERSONALIZED;
		} else {
			/* the security domain locks an application (b8 set)
			 * and back (b8 clear), the other bits ignored; to its
			 * current state is refused (11.10.2.2); a security
			 * domain does not lock itself */
			if ((cmd->p2 & 0x80) == (lc_state & SS_GP_APP_LOCKED))
				return SS_SW_ERR_DATA;
			if (self)
				return SS_SW_ERR_CONDITIONS;
			if (cmd->p2 & 0x80)
				lc_state |= SS_GP_APP_LOCKED;
			else
				lc_state &= ~SS_GP_APP_LOCKED;
		}
		inst.lifecycle = lc_state;
		if (ss_applet_registry_write(idx, &inst) < 0)
			return SS_SW_ERR_MEMORY;
		ss_cat_re_state_changed(ctx, idx);
		return SS_SW_OK;
	default:
		return SS_SW_ERR_P1P2_INCORRECT;
	}
}

/* ------------------------------------------------------------------------
 * Secure channel sessions of the ISD for its applications (the
 * SecureChannel of the GlobalPlatform Card API): one for each logical
 * channel, bound to the application that opened it; the compulsory
 * security level stays after an abort until resetSecurity()
 * ---------------------------------------------------------------------- */

#define SC_CHANNELS 20
#define SC_AUTHENTICATED 0x80

struct app_sc {
	uint8_t aid[SS_APPLET_AID_MAX];
	uint8_t aid_len;
	/* compulsory session security level, 0 for none */
	uint8_t compulsory;
	struct isd_session isd;
	/* a GET DATA response of SCP11 longer than 256 bytes: the rest for
	 * GET RESPONSE (Amendment F 4.7) */
	uint8_t *gr_buf;
	size_t gr_len, gr_off;
};

static void sc_gr_reset(struct app_sc *sc)
{
	if (sc->gr_buf)
		SS_FREE(sc->gr_buf);
	sc->gr_buf = NULL;
	sc->gr_len = sc->gr_off = 0;
}

static void sc_free(struct app_sc *sc)
{
	sc_gr_reset(sc);
	dgi_reset(&sc->isd);
	chain_reset(&sc->isd);
	s11_reset(&sc->isd);
	ss_memzero(sc, sizeof(*sc));
	SS_FREE(sc);
}

static struct app_sc *app_sc[SC_CHANNELS];

/* the session of channel for the application aid; NULL (and *sw) when
 * another application has it */
/* the security domain of an application, whose keys its sessions use
 * (GP 6.4.1); the ISD for an application it does not know */
static void sd_of_app(struct sd_ref *sd, const uint8_t *aid, size_t aid_len)
{
	struct ss_applet_instance inst;

	if (ss_applet_registry_find(aid, aid_len, &inst) < 0 || sd_load(sd, sd_of(&inst)) < 0)
		sd_isd(sd);
}

static struct app_sc *sc_get(uint8_t channel, const uint8_t *aid, size_t aid_len, bool make, uint16_t *sw)
{
	struct app_sc *sc;

	*sw = SS_SW_ERR_CONDITIONS;
	if (channel >= SC_CHANNELS || aid_len > SS_APPLET_AID_MAX)
		return NULL;
	sc = app_sc[channel];
	if (sc && (sc->aid_len != aid_len || memcmp(sc->aid, aid, aid_len))) {
		/* the session of another application on this channel */
		if (sc->isd.scp.state != SS_SCP03_NONE || sc->isd.scp02.state != SS_SCP02_NONE || sc->compulsory)
			return NULL;
		memcpy(sc->aid, aid, aid_len);
		sc->aid_len = (uint8_t)aid_len;
		sd_of_app(&sc->isd.sd, aid, aid_len);
		sc->isd.pso.oce = sc->isd.pso.chain = false;
		chain_reset(&sc->isd);
		sc_gr_reset(sc);
	}
	if (!sc && make) {
		sc = SS_ALLOC(struct app_sc);
		if (!sc) {
			*sw = SS_SW_ERR_MEMORY;
			return NULL;
		}
		memset(sc, 0, sizeof(*sc));
		memcpy(sc->aid, aid, aid_len);
		sc->aid_len = (uint8_t)aid_len;
		sc->isd.key_rec = -1;
		sd_of_app(&sc->isd.sd, aid, aid_len);
		app_sc[channel] = sc;
	}
	*sw = SS_SW_OK;
	return sc;
}

static bool sc_open(const struct app_sc *sc)
{
	return sc && (sc->isd.scp.state == SS_SCP03_AUTHENTICATED || sc->isd.scp02.state == SS_SCP02_AUTHENTICATED);
}

static uint8_t sc_level(const struct app_sc *sc)
{
	if (!sc_open(sc))
		return 0;
	/* SCP11: ANY_AUTHENTICATED or AUTHENTICATED, none for SCP11b
	 * (Amendment F 4.7) */
	if (sc->isd.scp11)
		return sc->isd.scp11_level;
	return SC_AUTHENTICATED | (sc->isd.scp.state == SS_SCP03_AUTHENTICATED ? sc->isd.scp.security_level :
										 sc->isd.scp02.security_level);
}

/* an error in the session: it ends, its compulsory level stays */
static void sc_abort(struct app_sc *sc)
{
	session_abort(&sc->isd);
}

static uint16_t begin_rmac(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc);
static uint16_t end_rmac(struct isd_session *isd, struct ss_applet_cmd *cmd, size_t lc);

/* BEGIN or END R-MAC SESSION of an SCP02 session through processSecurity(),
 * with the C-MAC of the session level */
static uint16_t sc_rmac_command(struct app_sc *sc, uint8_t channel, const uint8_t *apdu, size_t len, uint8_t *rsp,
				size_t rsp_max, size_t *rsp_len)
{
	struct ss_applet_cmd cmd;
	uint8_t data[256], out[SCP02_BLOCK + 2];
	size_t lc = len > 5 ? apdu[4] : 0;
	uint16_t sw;
	bool sm = ss_apdu_cla_sm(apdu[0]) != 0;

	if (sc->isd.scp02.state != SS_SCP02_AUTHENTICATED)
		return SS_SW_ERR_REF_NOT_FOUND;
	memcpy(data, apdu + 5, lc);
	if (sc->isd.scp02.security_level & SCP02_SL_CMAC) {
		if (!sm || ss_scp02_unwrap(&sc->isd.scp02, apdu[0], apdu[1], apdu[2], apdu[3], data, &lc) < 0) {
			sc_abort(sc);
			return SS_SW_ERR_SECURITY_STATUS;
		}
	}
	memset(&cmd, 0, sizeof(cmd));
	cmd.cla = apdu[0];
	cmd.ins = apdu[1];
	cmd.p1 = apdu[2];
	cmd.p2 = apdu[3];
	cmd.channel = channel;
	cmd.data = data;
	cmd.lc = lc;
	cmd.rsp = out;
	cmd.rsp_max = sizeof(out);
	if (cmd.ins == INS_BEGIN_RMAC) {
		sw = begin_rmac(&sc->isd, &cmd, data, lc);
		if (sc->isd.scp02.rcmd_len) {
			uint8_t mac[SCP02_BLOCK];

			ss_scp02_rmac_response(&sc->isd.scp02, NULL, 0, sw, mac);
		}
	} else {
		sw = end_rmac(&sc->isd, &cmd, lc);
	}
	if (cmd.rsp_len > rsp_max)
		return SS_SW_ERR_MEMORY;
	memcpy(rsp, out, cmd.rsp_len);
	*rsp_len = cmd.rsp_len;
	ss_memzero(data, sizeof(data));
	return sw;
}

/* SCP11 through processSecurity() (Amendment F 4.7): PERFORM SECURITY
 * OPERATION, MUTUAL and INTERNAL AUTHENTICATE, GET DATA of SCP11 ('6A88' for
 * other data) and GET RESPONSE for the rest of a response longer than 256
 * bytes ('61xx' with the next 256 bytes) */
static uint16_t sc_scp11_command(struct app_sc *sc, struct ss_applet_cmd *cmd, const uint8_t *aid, size_t aid_len)
{
	static uint8_t out[S11_DATA_MAX];
	uint8_t data[256];
	size_t lc = cmd->lc, n;
	uint16_t sw;
	struct ss_applet_instance inst;
	int idx;

	memcpy(data, cmd->data, lc);
	if (cmd->ins == 0xC0) {
		if (!sc->gr_buf || sc->gr_off >= sc->gr_len)
			return SS_SW_ERR_CONDITIONS;
		if (cmd->p1 || cmd->p2 || lc)
			return SS_SW_ERR_P1P2_INCORRECT;
		n = sc->gr_len - sc->gr_off;
		goto chunk;
	}
	sc_gr_reset(sc);
	if (cmd->ins == INS_GET_DATA)
		sc->isd.pso.oce = sc->isd.pso.chain = false;
	cmd->rsp = out;
	cmd->rsp_max = sizeof(out);
	cmd->rsp_len = 0;
	if (cmd->ins == INS_GET_DATA) {
		sw = get_data_scp11(&sc->isd.sd, cmd, data, lc);
		if (!sw)
			return SS_SW_ERR_REF_NOT_FOUND;
	} else if (cmd->ins == INS_PSO) {
		/* in a session with C-MAC, with its secure messaging */
		if (sc_open(sc) && sc->isd.scp.state == SS_SCP03_AUTHENTICATED &&
		    (sc->isd.scp.security_level & SCP03_SL_CMAC) &&
		    (!ss_apdu_cla_sm(cmd->cla) ||
		     ss_scp03_unwrap(&sc->isd.scp, cmd->cla, cmd->ins, cmd->p1, cmd->p2, data, &lc) < 0)) {
			sc_abort(sc);
			return SS_SW_ERR_SECURITY_STATUS;
		}
		sw = pso_scp11(&sc->isd, cmd, data, lc);
	} else {
		sw = authenticate_scp11(&sc->isd, cmd,
					(idx = ss_applet_registry_find(aid, aid_len, &inst)) >= 0 ? idx : -1);
		if (sw == SS_SW_OK)
			sc->compulsory = sc_level(sc);
	}
	ss_memzero(data, sizeof(data));
	if (sw != SS_SW_OK || cmd->rsp_len <= 256)
		return sw;
	/* the rest of a long response */
	sc->gr_buf = SS_ALLOC_N(cmd->rsp_len);
	if (!sc->gr_buf) {
		cmd->rsp_len = 0;
		return SS_SW_ERR_MEMORY;
	}
	memcpy(sc->gr_buf, out, cmd->rsp_len);
	sc->gr_len = cmd->rsp_len;
	sc->gr_off = 0;
	n = sc->gr_len;
chunk:
	cmd->rsp = sc->gr_buf + sc->gr_off;
	if (n <= 256) {
		cmd->rsp_len = n;
		sc->gr_off = sc->gr_len;
		return SS_SW_OK;
	}
	cmd->rsp_len = 256;
	sc->gr_off += 256;
	n -= 256;
	return (uint16_t)(0x6100 | (n >= 256 ? 0 : n));
}

uint16_t ss_gp_sc_process(uint8_t channel, const uint8_t *aid, size_t aid_len, const uint8_t *apdu, size_t len,
			  uint8_t *rsp, size_t rsp_max, size_t *rsp_len)
{
	struct ss_applet_cmd cmd;
	struct app_sc *sc;
	uint8_t out[64];
	uint16_t sw;
	size_t lc;
	bool scp11;

	*rsp_len = 0;
	if (len < 4)
		return SS_SW_ERR_LENGTH;
	if (!(apdu[0] & 0x80))
		return SS_SW_ERR_CLA;
	scp11 = apdu[1] == INS_PSO || apdu[1] == INS_INTERNAL_AUTHENTICATE || apdu[1] == INS_GET_DATA ||
		apdu[1] == 0xC0 || (apdu[1] == INS_EXTERNAL_AUTHENTICATE && apdu[3] != 0x00);
	if (apdu[1] != INS_INITIALIZE_UPDATE && apdu[1] != INS_EXTERNAL_AUTHENTICATE && apdu[1] != INS_BEGIN_RMAC &&
	    apdu[1] != INS_END_RMAC && !scp11)
		return SS_SW_ERR_INS;
	lc = len > 4 ? apdu[4] : 0;
	if (len != (lc ? 5 + lc : len) || (len > 5 && len != 5 + lc))
		return SS_SW_ERR_LENGTH;
	sc = sc_get(channel, aid, aid_len, true, &sw);
	if (!sc)
		return sw;
	if (apdu[1] == INS_BEGIN_RMAC || apdu[1] == INS_END_RMAC)
		return sc_rmac_command(sc, channel, apdu, len, rsp, rsp_max, rsp_len);
	memset(&cmd, 0, sizeof(cmd));
	cmd.cla = apdu[0];
	cmd.ins = apdu[1];
	cmd.p1 = apdu[2];
	cmd.p2 = apdu[3];
	cmd.channel = channel;
	cmd.data = apdu + 5;
	cmd.lc = lc;
	cmd.rsp = out;
	cmd.rsp_max = sizeof(out);
	if (scp11) {
		sw = sc_scp11_command(sc, &cmd, aid, aid_len);
		if (cmd.rsp_len > rsp_max)
			return SS_SW_ERR_MEMORY;
		memcpy(rsp, cmd.rsp, cmd.rsp_len);
		*rsp_len = cmd.rsp_len;
		return sw;
	}
	sc_gr_reset(sc);
	sc->isd.pso.oce = sc->isd.pso.chain = false;
	if (cmd.ins == INS_INITIALIZE_UPDATE)
		sw = initialize_update(&sc->isd, &cmd, cmd.data, lc);
	else
		sw = external_authenticate(&sc->isd, &cmd);
	if (sw == SS_SW_OK && cmd.ins == INS_EXTERNAL_AUTHENTICATE)
		sc->compulsory = sc_level(sc);
	if (cmd.rsp_len > rsp_max) {
		ss_memzero(out, sizeof(out));
		return SS_SW_ERR_MEMORY;
	}
	memcpy(rsp, out, cmd.rsp_len);
	*rsp_len = cmd.rsp_len;
	ss_memzero(out, sizeof(out));
	return sw;
}

int ss_gp_sc_unwrap(uint8_t channel, const uint8_t *aid, size_t aid_len, uint8_t *apdu, size_t len)
{
	struct app_sc *sc;
	uint16_t sw;
	uint8_t cla, level;
	size_t lc;
	bool sm;
	int rc;

	if (len < 4)
		return -SS_SW_ERR_LENGTH;
	sc = sc_get(channel, aid, aid_len, false, &sw);
	if (!sc && sw != SS_SW_OK)
		return -sw;
	level = sc_level(sc);
	if (!level && sc && sc->compulsory)
		return -SS_SW_ERR_CONDITIONS;
	cla = apdu[0];
	sm = ss_apdu_cla_sm(cla) != 0;
	if (!sm) {
		/* a command without the C-MAC of the session ends it, as for the
		 * ISD */
		if (level & SCP03_SL_CMAC) {
			sc_abort(sc);
			return -SS_SW_ERR_SECURITY_STATUS;
		}
		if (sc && sc->isd.scp02.state == SS_SCP02_AUTHENTICATED)
			ss_scp02_rmac_command(&sc->isd.scp02, cla, apdu[1], apdu[2], apdu[3], apdu + 5,
					      len > 5 ? apdu[4] : 0);
		return (int)len;
	}
	if (!(level & SCP03_SL_CMAC))
		return (int)len;
	lc = len > 5 ? apdu[4] : 0;
	if (len < 5 || len != 5 + lc) {
		sc_abort(sc);
		return -SS_SW_ERR_SECURITY_STATUS;
	}
	if (sc->isd.scp.state == SS_SCP03_AUTHENTICATED)
		rc = ss_scp03_unwrap(&sc->isd.scp, cla, apdu[1], apdu[2], apdu[3], apdu + 5, &lc);
	else
		rc = ss_scp02_unwrap(&sc->isd.scp02, cla, apdu[1], apdu[2], apdu[3], apdu + 5, &lc);
	if (rc < 0) {
		sc_abort(sc);
		return -SS_SW_ERR_SECURITY_STATUS;
	}
	if (sc->isd.scp02.state == SS_SCP02_AUTHENTICATED)
		ss_scp02_rmac_command(&sc->isd.scp02, cla, apdu[1], apdu[2], apdu[3], apdu + 5, lc);
	/* the class byte without the secure messaging indication */
	apdu[0] = (cla & 0x40) ? (uint8_t)(cla & ~0x20) : (uint8_t)(cla & ~0x0C);
	apdu[4] = (uint8_t)lc;
	return (int)(5 + lc);
}

int ss_gp_sc_wrap(uint8_t channel, const uint8_t *aid, size_t aid_len, uint8_t *rsp, size_t len, size_t max)
{
	struct app_sc *sc;
	uint16_t sw;
	uint8_t level;
	size_t n;

	if (len < 2)
		return -SS_SW_ERR_LENGTH;
	sc = sc_get(channel, aid, aid_len, false, &sw);
	if (!sc && sw != SS_SW_OK)
		return -sw;
	level = sc_level(sc);
	if (!level && sc && sc->compulsory)
		return -SS_SW_ERR_CONDITIONS;
	sw = (uint16_t)(rsp[len - 2] << 8 | rsp[len - 1]);
	len -= 2;
	/* the R-MAC of SCP02 after the data */
	if (sc && sc->isd.scp02.state == SS_SCP02_AUTHENTICATED && sc->isd.scp02.rcmd_len) {
		uint8_t mac[SCP02_BLOCK];
		bool each = sc->isd.scp02.rmac_each;

		if (ss_scp02_rmac_response(&sc->isd.scp02, rsp, len, sw, mac) == 0 && each && ss_sw_is_successful(sw)) {
			if (len + SCP02_BLOCK > max)
				return -SS_SW_ERR_MEMORY;
			memcpy(rsp + len, mac, SCP02_BLOCK);
			len += SCP02_BLOCK;
		}
		return (int)len;
	}
	if (!(level & (SCP03_SL_RMAC | SCP03_SL_RENC)) || sc->isd.scp.state != SS_SCP03_AUTHENTICATED)
		return (int)len;
	n = ss_scp03_wrap_response(&sc->isd.scp, rsp, len, max, sw);
	if (!n && len)
		return -SS_SW_ERR_SECURITY_STATUS;
	return (int)n;
}

/* the sensitive data of the session with its DEK */
int ss_gp_sc_crypt(uint8_t channel, const uint8_t *aid, size_t aid_len, bool encrypt, uint8_t *data, size_t len)
{
	struct ss_scp03_keys keys;
	struct app_sc *sc;
	uint16_t sw;
	int rc;

	sc = sc_get(channel, aid, aid_len, false, &sw);
	if (!sc && sw != SS_SW_OK)
		return -sw;
	if (!sc_open(sc))
		return -SS_SW_ERR_CONDITIONS;
	if (sc->isd.scp02.state == SS_SCP02_AUTHENTICATED) {
		if (encrypt)
			return -SS_SW_ERR_SECURITY_STATUS;
		if (len % 8)
			return -SS_SW_ERR_LENGTH;
		return ss_scp02_dek_decrypt(&sc->isd.scp02, data, len) < 0 ? -SS_SW_ERR_SECURITY_STATUS : (int)len;
	}
	if (len % SCP03_BLOCK)
		return -SS_SW_ERR_LENGTH;
	if (session_keyset(&sc->isd, &keys) < 0)
		return -SS_SW_ERR_CONDITIONS;
	rc = encrypt ? ss_scp03_dek_encrypt(&keys, data, len) : ss_scp03_dek_decrypt(&keys, data, len);
	ss_memzero(&keys, sizeof(keys));
	return rc < 0 ? -SS_SW_ERR_SECURITY_STATUS : (int)len;
}

uint8_t ss_gp_sc_level(uint8_t channel, const uint8_t *aid, size_t aid_len)
{
	uint16_t sw;

	return sc_level(sc_get(channel, aid, aid_len, false, &sw));
}

int ss_gp_sc_set_level(uint8_t channel, const uint8_t *aid, size_t aid_len, uint8_t level)
{
	struct app_sc *sc;
	uint16_t sw;
	uint8_t cur, want = level & (uint8_t) ~(SC_AUTHENTICATED | 0x40);

	sc = sc_get(channel, aid, aid_len, false, &sw);
	if (!sc && sw != SS_SW_OK)
		return -sw;
	cur = sc_level(sc);
	/* not in an SCP11 session: no SecureChannelx (Amendment F 4.7) */
	if (!cur || sc->isd.scp11)
		return -SS_SW_ERR_CONDITIONS;
	/* not below the compulsory level; R-MAC and R-ENCRYPTION with SCP03 */
	if ((want & sc->compulsory & 0x33) != (sc->compulsory & 0x33) ||
	    ((want & SCP03_SL_RENC) && sc->isd.scp.state != SS_SCP03_AUTHENTICATED) ||
	    ((want & SCP03_SL_RENC) && !(want & SCP03_SL_RMAC)) || ((want & 0x02) && !(want & 0x01)))
		return -SS_SW_ERR_CONDITIONS;
	if (sc->isd.scp.state == SS_SCP03_AUTHENTICATED) {
		sc->isd.scp.security_level = want;
		return 0;
	}
	/* SCP02: R-MAC in each response from now on, or no more */
	if ((want & SCP02_SL_RMAC) && !(sc->isd.scp02.security_level & SCP02_SL_RMAC))
		ss_scp02_rmac_begin(&sc->isd.scp02, true);
	else if (!(want & SCP02_SL_RMAC) && (sc->isd.scp02.security_level & SCP02_SL_RMAC))
		ss_scp02_rmac_end(&sc->isd.scp02);
	sc->isd.scp02.security_level = want;
	return 0;
}

void ss_gp_sc_end(uint8_t channel)
{
	if (channel >= SC_CHANNELS || !app_sc[channel])
		return;
	sc_free(app_sc[channel]);
	app_sc[channel] = NULL;
}

void ss_gp_sc_reset(uint8_t channel, const uint8_t *aid, size_t aid_len)
{
	struct app_sc *sc;
	uint16_t sw;

	sc = sc_get(channel, aid, aid_len, false, &sw);
	if (!sc)
		return;
	sc_free(sc);
	app_sc[channel] = NULL;
}

/* ------------------------------------------------------------------------
 * R-MAC sessions of SCP02 (E.5.3, E.5.4)
 * ---------------------------------------------------------------------- */

/* BEGIN R-MAC SESSION: P1 '10' an R-MAC in each response that follows, '00'
 * only in the one of END R-MAC SESSION; the data an LV of up to 24 bytes
 * that the card does not interpret. The command is the first in the
 * R-MAC. */
static uint16_t begin_rmac(struct isd_session *isd, struct ss_applet_cmd *cmd, const uint8_t *data, size_t lc)
{
	if (isd->scp02.state != SS_SCP02_AUTHENTICATED)
		return SS_SW_ERR_REF_NOT_FOUND;
	if ((cmd->p1 != 0x00 && cmd->p1 != 0x10) || cmd->p2 != 0x01)
		return SS_SW_ERR_P1P2_INCORRECT;
	if (lc < 1 || data[0] > 24 || 1u + data[0] != lc)
		return SS_SW_ERR_DATA;
	if (isd->scp02.rmac)
		return SS_SW_ERR_CONDITIONS;
	ss_scp02_rmac_begin(&isd->scp02, cmd->p1 == 0x10);
	ss_scp02_rmac_command(&isd->scp02, cmd->cla, cmd->ins, cmd->p1, cmd->p2, data, lc);
	return SS_SW_OK;
}

/* END R-MAC SESSION: the R-MAC so far; P2 '03' ends the session, '01'
 * keeps it */
static uint16_t end_rmac(struct isd_session *isd, struct ss_applet_cmd *cmd, size_t lc)
{
	if (isd->scp02.state != SS_SCP02_AUTHENTICATED || !isd->scp02.rmac)
		return SS_SW_ERR_REF_NOT_FOUND;
	if (cmd->p1 != 0x00 || (cmd->p2 != 0x01 && cmd->p2 != 0x03))
		return SS_SW_ERR_P1P2_INCORRECT;
	if (lc)
		return SS_SW_ERR_LENGTH;
	if (cmd->rsp_max < SCP02_BLOCK)
		return SS_SW_ERR_MEMORY;
	memcpy(cmd->rsp, isd->scp02.r_icv, SCP02_BLOCK);
	cmd->rsp_len = SCP02_BLOCK;
	if (cmd->p2 == 0x03)
		ss_scp02_rmac_end(&isd->scp02);
	return SS_SW_OK;
}

/* ------------------------------------------------------------------------
 * Command processing
 * ---------------------------------------------------------------------- */

/*! Process a command for the ISD. */
uint16_t ss_gp_isd_process(struct ss_applet_session *s, struct ss_applet_cmd *cmd)
{
	struct isd_session *isd = s->priv;
	uint8_t cla = ss_apdu_cla_strip(cmd->cla);
	bool sm = ss_apdu_cla_sm(cmd->cla) != 0;
	bool protected_cmd = false, tx = false, rmac_append;
	uint8_t data[256];
	size_t lc = cmd->lc;
	uint16_t sw;

	cmd->rsp_len = 0;
	if (!isd)
		return SS_SW_ERR_MEMORY;
	isd->remote = false;
	/* the state and privileges of a Supplementary Security Domain as
	 * they are now */
	if (isd->sd.rec >= 0 && sd_load(&isd->sd, isd->sd.rec) < 0)
		return SS_SW_ERR_CONDITIONS;

	/* GlobalPlatform commands are of the proprietary class; GET DATA is
	 * also accepted with the interindustry class. */
	if (!(cla & 0x80) && !(cla == 0x00 && cmd->ins == INS_GET_DATA))
		return SS_SW_ERR_CLA;

	/* SCP11: MUTUAL AUTHENTICATE has a P2 other than '00' (Amendment F
	 * 7.6.2); it and INTERNAL AUTHENTICATE end any session on the logical
	 * channel and may open a new one */
	if ((cmd->ins == INS_EXTERNAL_AUTHENTICATE && cmd->p2 != 0x00) || cmd->ins == INS_INTERNAL_AUTHENTICATE) {
		if (sm || (s->ctx && s->ctx->remote_admin) || ss_gp_card_lifecycle() == SS_GP_CARD_TERMINATED) {
			session_abort(isd);
			isd->pso.oce = isd->pso.chain = false;
			return sm ? SS_SW_ERR_SECURITY_STATUS : SS_SW_ERR_CONDITIONS;
		}
		return authenticate_scp11(isd, cmd, -1);
	}
	if (cmd->ins == INS_EXTERNAL_AUTHENTICATE)
		return external_authenticate(isd, cmd);
	/* PK.OCE.ECKA is for the MUTUAL AUTHENTICATE right after PERFORM
	 * SECURITY OPERATION (Amendment F 4.1) */
	if (cmd->ins != INS_PSO)
		isd->pso.oce = isd->pso.chain = false;

	/* Only EXTERNAL AUTHENTICATE may follow INITIALIZE UPDATE */
	if (isd->scp.state == SS_SCP03_INITIATED || isd->scp02.state == SS_SCP02_INITIATED)
		session_abort(isd);

	if (lc > sizeof(data))
		return SS_SW_ERR_LENGTH;
	memcpy(data, cmd->data, lc);

	if (isd->scp.state == SS_SCP03_AUTHENTICATED && cmd->ins != INS_INITIALIZE_UPDATE) {
		if (isd->scp.security_level & SCP03_SL_CMAC) {
			if (!sm || ss_scp03_unwrap(&isd->scp, cmd->cla, cmd->ins, cmd->p1, cmd->p2, data, &lc) < 0) {
				SS_LOGP(SADMIN, LERROR, "secure messaging error, session closed\n");
				session_abort(isd);
				ss_memzero(data, sizeof(data));
				return SS_SW_ERR_SECURITY_STATUS;
			}
			protected_cmd = true;
		} else if (sm) {
			session_abort(isd);
			return SS_SW_ERR_SECURITY_STATUS;
		}
	} else if (isd->scp02.state == SS_SCP02_AUTHENTICATED && cmd->ins != INS_INITIALIZE_UPDATE) {
		if (isd->scp02.security_level & SCP02_SL_CMAC) {
			if (!sm || ss_scp02_unwrap(&isd->scp02, cmd->cla, cmd->ins, cmd->p1, cmd->p2, data, &lc) < 0) {
				SS_LOGP(SADMIN, LERROR, "secure messaging error, session closed\n");
				session_abort(isd);
				ss_memzero(data, sizeof(data));
				return SS_SW_ERR_SECURITY_STATUS;
			}
			protected_cmd = true;
		} else if (sm) {
			session_abort(isd);
			return SS_SW_ERR_SECURITY_STATUS;
		}
	} else if (sm) {
		/* secure messaging without a session */
		return SS_SW_ERR_SECURITY_STATUS;
	} else if (s->ctx && s->ctx->remote_admin) {
		/* remote application management: the secured packet was checked
		 * by the OTA layer with the keys and MSL of the ISD's TAR */
		protected_cmd = true;
		isd->remote = true;
		/* a trusted SCP81 command session: no other secure channel in
		 * it (GP Amendment B 3.3.3.2) */
		if (cmd->ins == INS_INITIALIZE_UPDATE && scp81_session())
			return SS_SW_ERR_CONDITIONS;
	}
	/* the R-MAC session of SCP02: the command in the R-MAC, an R-MAC in
	 * the response when the session asked for it before this command
	 * (E.4.5, E.5.3); END R-MAC SESSION stays out */
	rmac_append = isd->scp02.state == SS_SCP02_AUTHENTICATED && isd->scp02.rmac_each && cmd->ins != INS_END_RMAC;
	if (isd->scp02.state == SS_SCP02_AUTHENTICATED && cmd->ins != INS_END_RMAC &&
	    (cmd->ins != INS_BEGIN_RMAC || isd->scp02.rmac))
		ss_scp02_rmac_command(&isd->scp02, cmd->cla, cmd->ins, cmd->p1, cmd->p2, data, lc);
	/* the R-MAC of SCP02 covers up to 255 bytes of response data (E.4.5):
	 * no longer responses in its session */
	if (isd->scp02.state == SS_SCP02_AUTHENTICATED && isd->scp02.rmac && cmd->rsp_max > 256)
		cmd->rsp_max = 256;

	/* A terminated card only answers GET DATA (GP 5.1.1.5) */
	if (ss_gp_card_lifecycle() == SS_GP_CARD_TERMINATED && cmd->ins != INS_GET_DATA) {
		sw = SS_SW_ERR_CONDITIONS;
		goto out;
	}

	switch (cmd->ins) {
	case INS_INITIALIZE_UPDATE:
		sw = initialize_update(isd, cmd, data, lc);
		break;
	case INS_GET_DATA:
		sw = get_data(&isd->sd, cmd, data, lc);
		break;
	case INS_BEGIN_RMAC:
		sw = begin_rmac(isd, cmd, data, lc);
		break;
	case INS_END_RMAC:
		sw = end_rmac(isd, cmd, lc);
		break;
	case INS_PSO:
		/* no SCP11 by remote application management */
		sw = isd->remote ? SS_SW_ERR_INS : pso_scp11(isd, cmd, data, lc);
		break;
	case INS_GET_STATUS:
	case INS_PUT_KEY:
	case INS_INSTALL:
	case INS_LOAD:
	case INS_DELETE:
	case INS_SET_STATUS:
	case INS_STORE_DATA:
		/* card content management: only in a session with C-MAC */
		if (!protected_cmd) {
			sw = SS_SW_ERR_SECURITY_STATUS;
			break;
		}
		/* with the Security Level AUTHENTICATED (GP table 11-2): not
		 * ANY_AUTHENTICATED of SCP11a, nor SCP11b (Amendment F 4.7) */
		if (isd->scp11 && !(isd->scp11_level & SC_LEVEL_AUTHENTICATED)) {
			sw = SS_SW_ERR_SECURITY_STATUS;
			break;
		}
		if (cmd->ins != INS_GET_STATUS)
			isd->status_pending = false;
		if (cmd->ins != INS_STORE_DATA)
			isd->perso = false;
		/* a chain of other commands ends */
		if (isd->chain_buf && cmd->ins != isd->chain_ins)
			chain_reset(isd);
		/* card content management by a Supplementary Security
		 * Domain: PERSONALIZED, with the Authorized Management
		 * privilege, or with Delegated Management and its tokens
		 * (9.3.2) */
		/* the privileges as the registry has them now: INSTALL [for
		 * registry update] may have changed them since the selection */
		if (isd->sd.rec >= 0) {
			struct sd_ref now;

			if (sd_load(&now, isd->sd.rec) == 0 && now.aid_len == isd->sd.aid_len &&
			    !memcmp(now.aid, isd->sd.aid, now.aid_len))
				memcpy(isd->sd.privileges, now.privileges, 3);
		}
		isd->dm = isd->sd.rec >= 0 && !(isd->sd.privileges[1] & SS_GP_PRIV2_AM) &&
			  (isd->sd.privileges[0] & SS_GP_PRIV_DM);
		/* the functions disabled by a Restrict Parameter (11.5.2.3.7) */
		if (restrictions(&isd->sd) & restrict_of(cmd->ins, cmd->p1)) {
			isd->load_pending = false;
			sw = SS_SW_ERR_CONDITIONS;
			break;
		}
		if (isd->sd.rec >= 0 && (cmd->ins == INS_INSTALL || cmd->ins == INS_LOAD || cmd->ins == INS_DELETE) &&
		    (isd->sd.lifecycle != SS_GP_SD_PERSONALIZED ||
		     (!(isd->sd.privileges[1] & SS_GP_PRIV2_AM) && !isd->dm &&
		      !(cmd->ins == INS_INSTALL && (cmd->p1 & 0x7F) == 0x20)))) {
			isd->load_pending = false;
			sw = SS_SW_ERR_CONDITIONS;
			break;
		}
		if (cmd->ins != INS_LOAD && cmd->ins != INS_INSTALL)
			isd->load_pending = false;
		/* a command that changes several records does all or nothing */
		tx = cmd->ins != INS_GET_STATUS && cmd->ins != INS_LOAD && ss_storage_begin() == 0;
		switch (cmd->ins) {
		case INS_GET_STATUS:
			sw = get_status(isd, cmd, data, lc);
			break;
		case INS_PUT_KEY:
			sw = put_key(isd, cmd, data, lc);
			break;
		case INS_INSTALL:
			sw = install(s->ctx, isd, cmd, data, lc);
			break;
		case INS_LOAD:
			sw = load(isd, cmd, data, lc);
			break;
		case INS_DELETE:
			sw = delete_cmd(s, isd, cmd, data, lc);
			break;
		case INS_STORE_DATA:
			sw = store_data(isd, cmd, data, lc);
			break;
		default:
			sw = set_status(s->ctx, &isd->sd, cmd, data, lc);
			break;
		}
		if (tx) {
			if (ss_sw_is_successful(sw) && ss_storage_commit() != 0)
				sw = SS_SW_ERR_MEMORY;
			if (!ss_sw_is_successful(sw))
				ss_storage_abort();
		}
		/* a combined process given up: its load file goes */
		if (isd->combined_drop)
			combined_abort(isd);
		break;
	default:
		sw = SS_SW_ERR_INS;
		break;
	}

out:
	ss_memzero(data, sizeof(data));
	if (!ss_sw_is_successful(sw))
		cmd->rsp_len = 0;
	/* the R-MAC of SCP02 */
	if (isd->scp02.state == SS_SCP02_AUTHENTICATED && isd->scp02.rcmd_len) {
		uint8_t mac[SCP02_BLOCK];

		/* computed also for an error, which has no data field to carry
		 * it (ISO/IEC 7816-4 5.1.3) */
		if (ss_scp02_rmac_response(&isd->scp02, cmd->rsp, cmd->rsp_len, sw, mac) == 0 && rmac_append &&
		    ss_sw_is_successful(sw)) {
			if (cmd->rsp_len + SCP02_BLOCK > cmd->rsp_max)
				return SS_SW_ERR_MEMORY;
			memcpy(cmd->rsp + cmd->rsp_len, mac, SCP02_BLOCK);
			cmd->rsp_len += SCP02_BLOCK;
		}
	}
	/* R-MAC and R-ENCRYPTION of the response to a protected command */
	if (protected_cmd && isd->scp.state == SS_SCP03_AUTHENTICATED) {
		size_t len = ss_scp03_wrap_response(&isd->scp, cmd->rsp, cmd->rsp_len, cmd->rsp_max, sw);

		if (cmd->rsp_len && !len)
			return SS_SW_ERR_MEMORY;
		cmd->rsp_len = len;
	}
	return sw;
}

/* ------------------------------------------------------------------------
 * The module of the Supplementary Security Domains (GP 7.2): an instance
 * with the Security Domain privilege takes the commands of the ISD with its
 * own key sets (EF A020) and manages the content associated with it
 * ---------------------------------------------------------------------- */

/* the application specific install parameters (C9): the TLV '85' of the
 * administration session parameters (GP Amendment B 3.7.1), if there */
static uint16_t sd_module_install(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t params_len)
{
	uint8_t t[3 + ADMIN_PARAMS_LEN];
	const uint8_t *v;
	size_t l, n = 0;

	v = params && params_len ? tlv_find(params, params_len, TAG_ADMIN_PARAMS, &l) : NULL;
	if (!v)
		return SS_SW_OK;
	if (l > ADMIN_PARAMS_LEN)
		return SS_SW_ERR_DATA;
	t[n++] = TAG_ADMIN_PARAMS;
	if (l >= 0x80)
		t[n++] = 0x81;
	t[n++] = (uint8_t)l;
	memcpy(t + n, v, l);
	return admin_params_store(aid, aid_len, t, n + l);
}

/* a security domain with content associated with it stays (11.2.2.1) */
static uint16_t sd_module_delete_check(const uint8_t *aid, size_t aid_len)
{
	struct ss_applet_instance inst;
	struct elf_sd_rec r;
	int rec, n, i;

	rec = ss_applet_registry_find(aid, aid_len, &inst);
	if (rec < 0)
		return SS_SW_OK;
	n = ss_applet_registry_count();
	for (i = 0; i < n; i++) {
		if (ss_applet_registry_read((unsigned int)i, &inst) == 1 && sd_of(&inst) == rec)
			return SS_SW_ERR_CONDITIONS;
	}
	n = ef_records(SS_GP_ELF_SD_FID, sizeof(r));
	for (i = 0; i < n; i++) {
		if (ef_read(SS_GP_ELF_SD_FID, (unsigned int)i, &r, sizeof(r)) == 0 && r.elf_len >= 5 &&
		    r.elf_len <= SS_APPLET_AID_MAX && r.sd_len == aid_len && !memcmp(r.sd, aid, aid_len))
			return SS_SW_ERR_CONDITIONS;
	}
	return SS_SW_OK;
}

/* its key sets go with it */
static void sd_module_uninstall(const uint8_t *aid, size_t aid_len)
{
	struct sd_keyset_rec r;
	int n = ef_records(SS_GP_SD_KEYS_FID, sizeof(r)), i;

	for (i = 0; i < n; i++) {
		if (ef_read(SS_GP_SD_KEYS_FID, (unsigned int)i, &r, sizeof(r)) < 0 || r.aid_len != aid_len ||
		    memcmp(r.aid, aid, aid_len))
			continue;
		memset(&r, 0xFF, sizeof(r));
		ef_write(SS_GP_SD_KEYS_FID, (unsigned int)i, &r, sizeof(r));
	}
	ss_memzero(&r, sizeof(r));
	/* and its administration session parameters */
	admin_params_store(aid, aid_len, (const uint8_t[]){ TAG_ADMIN_PARAMS, 0x00 }, 2);
}

static const struct ss_applet_ops sd_module_ops = {
	.install = sd_module_install,
	.uninstall = sd_module_uninstall,
	.delete_check = sd_module_delete_check,
};

const struct ss_applet_module ss_gp_sd_module = {
	.name = "security domain",
	.elf_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50 },
	.elf_aid_len = 7,
	.module_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50, 0x41 },
	.module_aid_len = 8,
	.ops = &sd_module_ops,
};

/* The Controlling Authority Security Domain (GP Amendment A 3.1): one
 * instance, of its own AID, installed before the card is SECURED; its key
 * sets and its data (EF A02A) go with it */
static uint16_t casd_module_install(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t params_len)
{
	uint8_t lc = ss_gp_card_lifecycle();

	if (aid_len != sizeof(ss_gp_casd_aid) || memcmp(aid, ss_gp_casd_aid, aid_len))
		return SS_SW_ERR_DATA;
	if (lc != SS_GP_CARD_OP_READY && lc != SS_GP_CARD_INITIALIZED)
		return SS_SW_ERR_CONDITIONS;
	ss_gp_casd_clear();
	return sd_module_install(aid, aid_len, params, params_len);
}

static void casd_module_uninstall(const uint8_t *aid, size_t aid_len)
{
	ss_gp_casd_clear();
	sd_module_uninstall(aid, aid_len);
}

static const struct ss_applet_ops casd_module_ops = {
	.install = casd_module_install,
	.uninstall = casd_module_uninstall,
	.delete_check = sd_module_delete_check,
};

const struct ss_applet_module ss_gp_casd_module = {
	.name = "controlling authority security domain",
	.elf_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50, 0x43, 0x41, 0x53, 0x44 },
	.elf_aid_len = 11,
	.module_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50, 0x43, 0x41, 0x53, 0x44, 0x00 },
	.module_aid_len = 12,
	.ops = &casd_module_ops,
};

bool ss_gp_sd_module_is(const struct ss_applet_module *m)
{
	return m && (m == &ss_gp_sd_module || m == &ss_gp_casd_module);
}

#ifndef CONFIG_DISABLE_SMS
/* The PSK of the PSK TLS key set kvn, KID 1, of a security domain (SCP81) */
int ss_gp_psk(int sd_rec, uint8_t kvn, uint8_t kid, uint8_t *psk, size_t *len)
{
	struct keyset_rec ks;
	struct sd_ref sd;
	int rc = -1;

	if (sd_load(&sd, sd_rec) < 0)
		return -1;
	if (kid == 0x01 && keyset_find(&sd, kvn, &ks) >= 0 && keyset_psk(&ks) && (size_t)(ks.key_len & 0x3F) <= *len) {
		*len = ks.key_len & 0x3F;
		memcpy(psk, ks.enc, *len);
		rc = 0;
	}
	ss_memzero(&ks, sizeof(ks));
	return rc;
}
#endif

/* Whether a key set of the security domain is complete: for SCP02 or
 * SCP03 (sc), for SCP81 only (psk) */
static void sd_key_sets(const struct sd_ref *sd, bool *sc, bool *psk)
{
	struct keyset_rec ks;
	int n = ks_count(sd), i;

	*sc = *psk = false;
	for (i = 0; i < n; i++) {
		if (ks_read(sd, (unsigned int)i, &ks) == 0 && keyset_valid(&ks)) {
			if (keyset_psk(&ks))
				*psk = true;
			else
				*sc = true;
		}
	}
	ss_memzero(&ks, sizeof(ks));
}

int ss_gp_scp81_target(int unwrap_rec, const uint8_t *aid, size_t aid_len, bool sms, int *sc_rec)
{
	struct ss_applet_instance inst;
	struct sd_ref sd, unwrap;
	bool sc, psk;
	int rec, assoc;

	*sc_rec = -1;
	if (sd_load(&unwrap, unwrap_rec) < 0)
		return SS_GP_TARGET_SECURITY_ERROR;
	/* the security domain that unwraps the session (3.3.3.2) */
	if (aid_len == unwrap.aid_len && !memcmp(aid, unwrap.aid, aid_len))
		return SS_GP_TARGET_SELF;
	if (aid_len == sizeof(ss_gp_isd_aid) && !memcmp(aid, ss_gp_isd_aid, aid_len)) {
		rec = -1;
		assoc = -1;
	} else {
		rec = ss_applet_registry_find(aid, aid_len, &inst);
		if (rec < 0)
			return SS_GP_TARGET_UNKNOWN;
		if (!(inst.privileges[0] & SS_GP_PRIV_SD))
			return SS_GP_TARGET_NOT_SD;
		assoc = sd_of(&inst);
	}
	if (sd_load(&sd, rec) < 0)
		return SS_GP_TARGET_NOT_SD;
	/* rule 2: its own secure channel; with key sets of SCP81 only it
	 * cannot verify the commands */
	sd_key_sets(&sd, &sc, &psk);
	if (sc)
		return SS_GP_TARGET_OWN_SC;
	if ((psk && !sms) || rec < 0)
		return SS_GP_TARGET_SECURITY_ERROR;
	/* rule 1a: associated with the security domain that unwraps the
	 * session */
	if (assoc == unwrap.rec)
		return SS_GP_TARGET_TRUSTED;
	/* rule 1b: the secure channel of its associated security domain */
	if (sd_load(&sd, assoc) < 0)
		return SS_GP_TARGET_SECURITY_ERROR;
	sd_key_sets(&sd, &sc, &psk);
	if (!sc)
		return SS_GP_TARGET_SECURITY_ERROR;
	*sc_rec = sd.rec;
	return SS_GP_TARGET_ASSOCIATED_SC;
}

int ss_gp_sd_of_tar(const uint8_t *tar, uint8_t *msl)
{
	struct ss_applet_instance inst;
	int rec, n, i;

	*msl = 0;
	/* TAR values of its install parameters (TS 102 226 8.2.1.3.2.7) */
	rec = ss_cat_re_tar_owner(tar, msl);
	if (rec >= 0)
		return ss_applet_registry_read((unsigned int)rec, &inst) == 1 && (inst.privileges[0] & SS_GP_PRIV_SD) ?
			       rec :
			       -1;
	/* else the TAR of its AID, bytes 13 to 15 (TS 101 220 annex D) */
	n = ss_applet_registry_count();
	for (i = 0; i < n; i++) {
		if (ss_applet_registry_read((unsigned int)i, &inst) == 1 && (inst.privileges[0] & SS_GP_PRIV_SD) &&
		    inst.aid_len == 16 && !memcmp(inst.aid + 12, tar, 3) && ss_cat_re_tar_owner(tar, NULL) < 0)
			return i;
	}
	return -1;
}
