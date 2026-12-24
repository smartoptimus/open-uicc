/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The CSIM (3GPP2 C.S0065-C v1.0): the cdma2000 application on the UICC,
 * with the commands of its section 9.4 on the CAVE algorithm (3GPP2
 * S.S0053, ss_cave.c):
 *
 * - BASE STATION CHALLENGE, MANAGE SSD (UPDATE SSD, CONFIRM SSD): the SSD
 *   update of C.S0023 4.2.1 and C.S0005 2.3.12.1.5, in this order; out of
 *   order '9834';
 * - AUTHENTICATE (RUN CAVE): AUTHR or AUTHU with the inputs of C.S0004
 *   2.1.1.1.2.1 and C.S0005 2.3.12.1.4, the registers saved for
 *   GENERATE KEY/VPM on request;
 * - GENERATE KEY/VPM: the CMEA key and a part of the VPM;
 * - STORE ESN_MEID_ME: EF.ESN_MEID_ME and the usage indicator;
 *
 * and on the SHA-1 based AKA functions of S.S0055 (ss_aka3gpp2.c):
 *
 * - AUTHENTICATE (3G ACCESS AKA, EAP AKA): RES, CK, IK or AUTS with the SQN
 *   check of TS 33.102 Annex C (C.S0005 2.3.12.5.2), with the root key or
 *   the WLAN root key;
 * - CONFIRM_KEYS: CK and IK of the last 3G ACCESS AKA into EF.3GCIK, its
 *   UAK (f11) kept for
 * - UMAC GENERATION: the UMAC of a MAC-I (S.S0078 2.1.2.3).
 *
 * The commands need the CSIM as the application of the channel, the
 * current file in it and PIN1 (C.S0023 2.6.2). The ESN of the algorithm is
 * the ESN_ME of the command or the UIMID of EF.RUIMID (EF.USGIND bit 1);
 * the IMSI that of EF.IMSI_M when programmed, else EF.IMSI_T (C.S0005
 * 2.3.12.1). The A-key and the SSD are in the secret EF 3F00/A018
 * (docs/configuration.md).
 */

#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "milenage/ss_aka3gpp2.h"
#include "milenage/ss_cave.h"
#include "milenage/ss_milenage.h"
#include "apdu.h"
#include "command.h"
#include "context.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_csim.h"
#include "uicc_csim_i.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"
#include "utils.h"

/* RID of 3GPP2 and the application code of the CSIM (TS 101 220 annex E) */
static const uint8_t aid_csim[7] = { 0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02 };

/* Process_Control (C.S0023 4.4.1, 4.4.4) */
#define PC_COMMIT 0x04
#define PC_SAVE 0x10

/* GENERATE KEY/VPM: no VPM */
#define VPM_NONE 0xFF

/* ------------------------------------------------------------------------
 * The application and its files
 * ---------------------------------------------------------------------- */

static bool is_csim(const struct ss_lchan *lchan)
{
	const struct ss_file *adf;
	struct ss_buf aid;

	if (!lchan || ss_list_empty(&lchan->adf_path))
		return false;
	adf = ss_get_file_from_path(&lchan->adf_path);
	return adf && adf->fci &&
	       ss_fcp_get_tag_min_len(adf->fci, TS_102_221_IEI_FCP_DF_NAME, sizeof(aid_csim), &aid) == 0 &&
	       memcmp(aid.data, aid_csim, sizeof(aid_csim)) == 0;
}

bool ss_csim_active(const struct ss_lchan *lchan)
{
	return is_csim(lchan);
}

/* Content of an EF of the ADF (or the MF with mf), up to len bytes; the
 * number of bytes or -1 */
int ss_csim_ef_read(const struct ss_lchan *lchan, bool mf, uint16_t fid, uint8_t *out, size_t len)
{
	struct ss_list path;
	struct ss_buf *data = NULL;
	size_t n;
	int rc = -1;

	if (mf)
		ss_fs_init(&path);
	else if (ss_fs_utils_path_select(&path, &lchan->adf_path) < 0)
		return -1;
	if (ss_fs_select(&path, fid) == 0) {
		n = ss_storage_get_file_len(&path);
		if (n > len)
			n = len;
		data = ss_storage_read_file(&path, 0, n);
	}
	if (data && data->len == n) {
		memcpy(out, data->data, n);
		rc = (int)n;
	}
	if (data) {
		ss_memzero(data->data, data->len);
		ss_buf_free(data);
	}
	ss_path_reset(&path);
	return rc;
}

int ss_csim_ef_write(const struct ss_lchan *lchan, bool mf, uint16_t fid, size_t off, const uint8_t *data, size_t len)
{
	struct ss_list path;
	int rc = -1;

	if (mf)
		ss_fs_init(&path);
	else if (ss_fs_utils_path_select(&path, &lchan->adf_path) < 0)
		return -1;
	if (ss_fs_select(&path, fid) == 0 && ss_storage_get_file_len(&path) >= off + len)
		rc = ss_storage_write_file(&path, data, off, len) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

int ss_csim_ef_size(const struct ss_lchan *lchan, uint16_t fid)
{
	struct ss_list path;
	int rc = -1;

	if (ss_fs_utils_path_select(&path, &lchan->adf_path) < 0)
		return -1;
	if (ss_fs_select(&path, fid) == 0)
		rc = (int)ss_storage_get_file_len(&path);
	ss_path_reset(&path);
	return rc;
}

/* The linear fixed EF fid of the ADF selected in path; its record length
 * and number of records */
static int select_records(const struct ss_lchan *lchan, struct ss_list *path, uint16_t fid, uint16_t *rec_len,
			  uint8_t *n)
{
	const struct ss_file *file;

	if (ss_fs_utils_path_select(path, &lchan->adf_path) < 0)
		return -1;
	if (ss_fs_select(path, fid) < 0 || !(file = ss_get_file_from_path(path)) || !file->fcp_file_descr ||
	    (file->fcp_file_descr->structure != SS_FCP_LINEAR_FIXED &&
	     file->fcp_file_descr->structure != SS_FCP_CYCLIC)) {
		ss_path_reset(path);
		return -1;
	}
	*rec_len = file->fcp_file_descr->record_len;
	*n = file->fcp_file_descr->number_of_records;
	return 0;
}

int ss_csim_record_read(const struct ss_lchan *lchan, uint16_t fid, uint8_t rec, uint8_t *out, size_t len, uint8_t *n)
{
	struct ss_list path;
	struct ss_buf *data = NULL;
	uint16_t rec_len;
	uint8_t count;
	int rc = -1;

	if (select_records(lchan, &path, fid, &rec_len, &count) < 0)
		return -1;
	if (n)
		*n = count;
	if (rec >= 1 && rec <= count && rec_len <= len)
		data = ss_fs_read_file_record(&path, rec);
	if (data && data->len == rec_len) {
		memcpy(out, data->data, rec_len);
		rc = rec_len;
	}
	ss_buf_free(data);
	ss_path_reset(&path);
	return rc;
}

int ss_csim_record_write(const struct ss_lchan *lchan, uint16_t fid, uint8_t rec, const uint8_t *data, size_t len)
{
	struct ss_list path;
	uint16_t rec_len;
	uint8_t count;
	int rc = -1;

	if (select_records(lchan, &path, fid, &rec_len, &count) < 0)
		return -1;
	if (rec >= 1 && rec <= count && len == rec_len)
		rc = ss_fs_write_file_record(&path, rec, data, len) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

/* The secrets of 3F00/A018 */
int ss_csim_keys_read(const struct ss_lchan *lchan, uint8_t keys[KEYS_LEN])
{
	return ss_csim_ef_read(lchan, true, KEYS_FID, keys, KEYS_LEN) == KEYS_LEN ? 0 : -1;
}

/* The ESN of the algorithms (most significant byte first): the ESN_ME of
 * the command (lowest-order byte first) or the UIMID (EF.USGIND bit 1) */
int ss_csim_esn(const struct ss_lchan *lchan, const uint8_t *esn_me, uint8_t esn[4])
{
	uint8_t usg = 0, uimid[8];
	int i;

	if (ss_csim_ef_read(lchan, false, EF_USGIND, &usg, 1) != 1)
		usg = 0;
	if (usg & 0x01) {
		if (ss_csim_ef_read(lchan, false, EF_RUIMID, uimid, sizeof(uimid)) < 5 || uimid[0] < 4)
			return -1;
		for (i = 0; i < 4; i++)
			esn[i] = uimid[4 - i];
		return 0;
	}
	for (i = 0; i < 4; i++)
		esn[i] = esn_me[3 - i];
	return 0;
}

/* IMSI_S1 (24 bits) and IMSI_S2 (10 bits) of IMSI_M if programmed, else
 * of IMSI_T (C.S0065 5.2.2, coded lowest-order byte first) */
int ss_csim_imsi_s(const struct ss_lchan *lchan, uint32_t *s1, uint16_t *s2)
{
	uint8_t imsi[10];

	if (ss_csim_ef_read(lchan, false, EF_IMSI_M, imsi, sizeof(imsi)) != 10 || !(imsi[7] & 0x80)) {
		if (ss_csim_ef_read(lchan, false, EF_IMSI_T, imsi, sizeof(imsi)) != 10)
			return -1;
	}
	*s2 = (uint16_t)((imsi[2] & 0x03) << 8 | imsi[1]);
	*s1 = (uint32_t)imsi[5] << 16 | (uint32_t)imsi[4] << 8 | imsi[3];
	return 0;
}

static void put24(uint8_t b[3], uint32_t v)
{
	b[0] = (uint8_t)(v >> 16);
	b[1] = (uint8_t)(v >> 8);
	b[2] = (uint8_t)v;
}

/* The state of the card's CSIM, made on first use */
static struct ss_csim *state(struct ss_apdu *apdu)
{
	if (!apdu->ctx->csim) {
		apdu->ctx->csim = SS_ALLOC(struct ss_csim);
		if (apdu->ctx->csim)
			memset(apdu->ctx->csim, 0, sizeof(struct ss_csim));
	}
	return apdu->ctx->csim;
}

void ss_csim_free(struct ss_context *ctx)
{
	if (!ctx || !ctx->csim)
		return;
	ss_csim_otasp_free(ctx->csim);
	ss_csim_ipauth_free(&ctx->csim->ipauth);
	ss_csim_lcs_free(&ctx->csim->lcs);
	ss_memzero(ctx->csim, sizeof(*ctx->csim));
	SS_FREE(ctx->csim);
	ctx->csim = NULL;
}

bool ss_csim_service(const struct ss_lchan *lchan, unsigned int n)
{
	uint8_t st[16];
	int len = ss_csim_ef_read(lchan, false, EF_CSIM_ST, st, sizeof(st));

	return n >= 1 && len > 0 && (n - 1) / 8 < (unsigned int)len && ((st[(n - 1) / 8] >> ((n - 1) % 8)) & 1);
}

/* The conditions of every CSIM command: the CSIM selected, the current
 * file in it, PIN1; the state */
struct ss_csim *ss_csim_start(struct ss_apdu *apdu)
{
	struct ss_csim *c;

	if (!is_csim(apdu->lchan) || !ss_fs_utils_path_starts_with(&apdu->lchan->fs_path, &apdu->lchan->adf_path)) {
		apdu->sw = SS_SW_ERR_CONDITIONS;
		return NULL;
	}
	if (!ss_uicc_pin_verified(SS_PIN_1, apdu->lchan)) {
		apdu->sw = SS_SW_ERR_SECURITY_STATUS;
		return NULL;
	}
	c = state(apdu);
	if (!c)
		apdu->sw = SS_SW_ERR_MEMORY;
	return c;
}

static bool check(struct ss_apdu *apdu, uint8_t p1, uint8_t p2, size_t lc)
{
	if (apdu->hdr.p1 != p1 || apdu->hdr.p2 != p2) {
		apdu->sw = SS_SW_ERR_P1P2;
		return false;
	}
	if (apdu->lc != lc) {
		apdu->sw = SS_SW_ERR_LENGTH;
		return false;
	}
	return true;
}

/* ------------------------------------------------------------------------
 * Commands
 * ---------------------------------------------------------------------- */

/* BASE STATION CHALLENGE (C.S0023 4.4.2): RANDBS; the sequence starts
 * again */
static int cmd_bs_challenge(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	uint8_t r[4];
	int i;

	if (!c || !check(apdu, 0x00, 0x00, 4))
		return 0;
	memset(c->ssd_a_new, 0, 8);
	memset(c->ssd_b_new, 0, 8);
	c->seq = SEQ_NONE;
	/* random, and not the same for the same RANDSeed */
	if (ss_utils_random(r, sizeof(r)) != 0)
		return SS_SW_ERR_MEMORY;
	for (i = 0; i < 4; i++)
		c->randbs[i] = r[i] ^ apdu->cmd[i];
	memcpy(apdu->rsp, c->randbs, 4);
	apdu->rsp_len = 4;
	c->seq = SEQ_CHALLENGE;
	return 0;
}

/* UPDATE SSD (C.S0023 4.4.1): SSD_NEW from RANDSSD and the A-key, the
 * expected AUTHBS. With the process control bit 3 (an SSD update of OTASP
 * or OTAPA, C.S0023 4.3.2.4) the A-key is that of the key exchange if
 * there is one, and the new SSD waits for COMMIT; outside a session '9834'. */
static int update_ssd(struct ss_apdu *apdu, struct ss_csim *c)
{
	uint8_t keys[KEYS_LEN], esn[4], data[3];
	const uint8_t *a_key;
	uint32_t s1;
	uint16_t s2;
	bool commit;
	int rc = 0;

	if (apdu->lc != 15) {
		c->seq = SEQ_NONE;
		return SS_SW_ERR_LENGTH;
	}
	commit = (apdu->cmd[7] & PC_COMMIT) != 0;
	/* after BASE STATION CHALLENGE only */
	if (c->seq != SEQ_CHALLENGE || (commit && !ss_csim_otasp_session(c))) {
		c->seq = SEQ_NONE;
		return SS_SW_ERR_OUT_OF_SEQUENCE;
	}
	if (ss_csim_keys_read(apdu->lchan, keys) < 0 || ss_csim_esn(apdu->lchan, apdu->cmd + 8, esn) < 0 ||
	    ss_csim_imsi_s(apdu->lchan, &s1, &s2) < 0) {
		c->seq = SEQ_NONE;
		rc = SS_SW_ERR_CONDITIONS;
		goto out;
	}
	a_key = commit && ss_csim_otasp_a_key(c) ? ss_csim_otasp_a_key(c) : keys + KEYS_A_KEY;
	ss_cave_ssd_generation(a_key, apdu->cmd, esn, c->ssd_a_new, c->ssd_b_new);
	/* AUTHBS: RANDBS, IMSI_S1, SSD_A_NEW (C.S0005 2.3.12.1.5) */
	put24(data, s1);
	c->authbs = ss_cave_auth_signature(c->randbs, esn, data, c->ssd_a_new, NULL);
	c->ssd_commit = commit;
	c->seq = SEQ_UPDATED;
out:
	ss_memzero(keys, sizeof(keys));
	return rc;
}

/* CONFIRM SSD (C.S0065 9.4.1.1): the network's AUTHBS; SSD = SSD_NEW, now or
 * at COMMIT */
static int confirm_ssd(struct ss_apdu *apdu, struct ss_csim *c)
{
	uint32_t authbs;
	uint8_t ssd[16];
	int rc = 0;

	if (apdu->lc != 3) {
		c->seq = SEQ_NONE;
		return SS_SW_ERR_LENGTH;
	}
	if (c->seq != SEQ_UPDATED) {
		c->seq = SEQ_NONE;
		return SS_SW_ERR_OUT_OF_SEQUENCE;
	}
	c->seq = SEQ_NONE;
	authbs = ((uint32_t)(apdu->cmd[0] & 0x03) << 16) | (uint32_t)apdu->cmd[1] << 8 | apdu->cmd[2];
	if (authbs != c->authbs) {
		rc = SS_SW_ERR_SECURITY_STATUS;
		goto out;
	}
	memcpy(ssd, c->ssd_a_new, 8);
	memcpy(ssd + 8, c->ssd_b_new, 8);
	if (c->ssd_commit)
		ss_csim_otasp_set_ssd(c, ssd);
	else if (ss_csim_ef_write(apdu->lchan, true, KEYS_FID, KEYS_SSD_A, ssd, sizeof(ssd)) < 0)
		rc = SS_SW_ERR_MEMORY;
	ss_memzero(ssd, sizeof(ssd));
out:
	ss_memzero(c->ssd_a_new, 8);
	ss_memzero(c->ssd_b_new, 8);
	return rc;
}

/* MANAGE SSD: P2 '00' UPDATE SSD, '01' CONFIRM SSD */
static int cmd_manage_ssd(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00 || apdu->hdr.p2 > 0x01)
		return SS_SW_ERR_P1P2;
	return apdu->hdr.p2 == 0x00 ? update_ssd(apdu, c) : confirm_ssd(apdu, c);
}

/* AUTHENTICATE, RUN CAVE (C.S0023 4.4.4): AUTHR or AUTHU; with the process
 * control bit 3 (the re-authentication of OTASP, C.S0023 4.3.2.5) with the
 * SSD waiting for COMMIT if there is one */
static int run_cave(struct ss_apdu *apdu, struct ss_csim *c)
{
	const uint8_t *d = apdu->cmd, *ssd;
	uint8_t keys[KEYS_LEN], esn[4], rand_c[4], data[3];
	uint32_t s1, digits, mask, sig;
	uint16_t s2;
	int rc = 0;

	if (apdu->lc != 17)
		return SS_SW_ERR_LENGTH;
	/* RANDTYPE: RAND or RANDU; DigLength at most 24 bits */
	if (d[0] > 1 || d[5] > 24)
		return SS_SW_ERR_DATA;
	if (ss_csim_keys_read(apdu->lchan, keys) < 0 || ss_csim_esn(apdu->lchan, d + 10, esn) < 0 ||
	    ss_csim_imsi_s(apdu->lchan, &s1, &s2) < 0) {
		rc = SS_SW_ERR_CONDITIONS;
		goto out;
	}
	ssd = (d[9] & PC_COMMIT) && ss_csim_otasp_ssd(c) ? ss_csim_otasp_ssd(c) : keys + KEYS_SSD_A;
	if (d[0] == 0) {
		/* RAND (C.S0004 2.1.1.1.2.1) */
		memcpy(rand_c, d + 1, 4);
	} else {
		/* RANDU and the 8 least significant bits of IMSI_S2
		 * (C.S0005 2.3.12.1.4) */
		memcpy(rand_c, d + 2, 3);
		rand_c[3] = (uint8_t)s2;
	}
	/* AUTH_DATA: IMSI_S1, its last DigLength bits replaced by the
	 * digits */
	digits = (uint32_t)d[6] << 16 | (uint32_t)d[7] << 8 | d[8];
	mask = d[5] ? (uint32_t)((1ul << d[5]) - 1) : 0;
	put24(data, (s1 & ~mask) | (digits & mask));
	sig = ss_cave_auth_signature(rand_c, esn, data, ssd, (d[9] & PC_SAVE) ? &c->saved : NULL);
	if (d[9] & PC_SAVE) {
		memcpy(c->saved_esn, esn, 4);
		memcpy(c->saved_ssd_b, ssd + 8, 8);
	}
	put24(apdu->rsp, sig);
	apdu->rsp_len = 3;
out:
	ss_memzero(keys, sizeof(keys));
	return rc;
}

/* SEQ_MS of the key (wlan: the WLAN root key) */
static int seq_load(const struct ss_lchan *lchan, bool wlan, struct ss_milenage_seq *seq)
{
	uint8_t raw[SEQ_BLOCK * 2];
	unsigned int i, j;

	if (ss_csim_ef_read(lchan, true, SEQ_FID, raw, sizeof(raw)) != (int)sizeof(raw))
		return -1;
	memset(seq, 0, sizeof(*seq));
	for (i = 0; i <= 32; i++) {
		uint64_t v = 0;

		for (j = 0; j < 8; j++)
			v = v << 8 | raw[(wlan ? SEQ_BLOCK : 0) + 8 * i + j];
		if (i < 32)
			seq->seq[i] = v;
		else
			seq->delta = v;
	}
	seq->dirty_ind = -1;
	ss_memzero(raw, sizeof(raw));
	return 0;
}

static int seq_store(const struct ss_lchan *lchan, bool wlan, const struct ss_milenage_seq *seq)
{
	uint8_t raw[8];
	uint64_t v;
	int j;

	if (seq->dirty_ind < 0)
		return 0;
	v = seq->seq[seq->dirty_ind];
	for (j = 7; j >= 0; j--) {
		raw[j] = (uint8_t)v;
		v >>= 8;
	}
	return ss_csim_ef_write(lchan, true, SEQ_FID, (wlan ? SEQ_BLOCK : 0) + 8 * (size_t)seq->dirty_ind, raw, 8);
}

int ss_csim_seq_reset(const struct ss_lchan *lchan, bool wlan)
{
	uint8_t zero[32 * 8] = { 0 };

	return ss_csim_ef_write(lchan, true, SEQ_FID, wlan ? SEQ_BLOCK : 0, zero, sizeof(zero));
}

/* Whether a service is available in EF.CSIM_ST */
static bool service(const struct ss_lchan *lchan, unsigned int n)
{
	uint8_t st[16];
	int len = ss_csim_ef_read(lchan, false, EF_CSIM_ST, st, sizeof(st));

	return len > 0 && (n - 1) / 8 < (unsigned int)len && ((st[(n - 1) / 8] >> ((n - 1) % 8)) & 1);
}

/* AUTHENTICATE, 3G ACCESS AKA and EAP AKA (C.S0023 4.4.4): the
 * synchronisation failure tag, then CK, IK, the RES length and RES, or
 * AUTS */
static int aka(struct ss_apdu *apdu, struct ss_csim *c, bool wlan)
{
	struct ss_milenage_key key = { 0 };
	struct ss_milenage_seq seq;
	struct ss_milenage_result r;
	uint8_t keys[KEYS_LEN];
	int rc = 0, v;

	/* RANDA, the length of AUTN, AUTN of 16 bytes */
	if (apdu->lc < 17 || apdu->lc != 17 + apdu->cmd[16])
		return SS_SW_ERR_LENGTH;
	if (apdu->cmd[16] != 16)
		return SS_SW_ERR_DATA;
	if (!service(apdu->lchan, SERVICE_AKA))
		return SS_SW_ERR_CONDITIONS;
	if (ss_csim_keys_read(apdu->lchan, keys) < 0 || !(keys[KEYS_FLAGS] & (wlan ? FLAG_K_WLAN : FLAG_K)) ||
	    seq_load(apdu->lchan, wlan, &seq) < 0) {
		rc = SS_SW_ERR_CONDITIONS;
		goto out;
	}
	key.alg = SS_AKA_3GPP2;
	memcpy(key.k, keys + (wlan ? KEYS_K_WLAN : KEYS_K), 16);
	key.xor_res_len = keys[KEYS_RES_LEN];
	v = ss_milenage_usim_check(&key, &seq, &r, apdu->cmd, apdu->cmd + 17);
	if (v == SS_MILENAGE_SYNC_FAILURE) {
		apdu->rsp[0] = 0x01;
		memcpy(apdu->rsp + 1, r.auts, 14);
		apdu->rsp_len = 15;
		goto out;
	}
	if (v == SS_MILENAGE_MAC_FAILURE) {
		rc = SS_SW_ERR_AUTH_FAILED;
		goto out;
	}
	if (v != SS_MILENAGE_OK || seq_store(apdu->lchan, wlan, &seq) < 0) {
		rc = SS_SW_ERR_CONDITIONS;
		goto out;
	}
	apdu->rsp[0] = 0x00;
	memcpy(apdu->rsp + 1, r.ck, 16);
	memcpy(apdu->rsp + 17, r.ik, 16);
	apdu->rsp[33] = r.res_len;
	memcpy(apdu->rsp + 34, r.res, r.res_len);
	apdu->rsp_len = 34 + (size_t)r.res_len;
	/* the keys of the root key wait for CONFIRM_KEYS */
	if (!wlan) {
		memcpy(c->ck, r.ck, 16);
		memcpy(c->ik, r.ik, 16);
		if (keys[KEYS_FLAGS] & FLAG_UAK_SUPPORTED)
			ss_aka3gpp2_f11(key.k, apdu->cmd, c->uak);
		c->pending = true;
	}
out:
	ss_memzero(&key, sizeof(key));
	ss_memzero(&r, sizeof(r));
	ss_memzero(keys, sizeof(keys));
	return rc;
}

/* CONFIRM_KEYS (C.S0023 4.12.2): CK and IK into EF.3GCIK, UAK kept */
static int cmd_confirm_keys(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	uint8_t cik[32], keys[KEYS_LEN] = { 0 }, flags;
	int rc = 0;

	if (!c || !check(apdu, 0x00, 0x00, 0))
		return 0;
	if (!c->pending)
		return SS_SW_ERR_OUT_OF_SEQUENCE;
	memcpy(cik, c->ck, 16);
	memcpy(cik + 16, c->ik, 16);
	if (ss_csim_ef_write(apdu->lchan, false, EF_3GCIK, 0, cik, sizeof(cik)) < 0) {
		rc = SS_SW_ERR_MEMORY;
		goto out;
	}
	if (ss_csim_keys_read(apdu->lchan, keys) == 0 && (keys[KEYS_FLAGS] & FLAG_UAK_SUPPORTED)) {
		flags = keys[KEYS_FLAGS] | FLAG_UAK;
		if (ss_csim_ef_write(apdu->lchan, true, KEYS_FID, KEYS_UAK, c->uak, 16) < 0 ||
		    ss_csim_ef_write(apdu->lchan, true, KEYS_FID, KEYS_FLAGS, &flags, 1) < 0)
			rc = SS_SW_ERR_MEMORY;
	}
out:
	ss_memzero(keys, sizeof(keys));
	c->pending = false;
	ss_memzero(c->ck, sizeof(c->ck));
	ss_memzero(c->ik, sizeof(c->ik));
	ss_memzero(c->uak, sizeof(c->uak));
	ss_memzero(cik, sizeof(cik));
	return rc;
}

/* UMAC GENERATION (C.S0023 4.12.1): the success tag and the UMAC of MAC-I */
static int cmd_umac(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	uint8_t keys[KEYS_LEN];

	if (!c || !check(apdu, 0x00, 0x00, 4))
		return 0;
	apdu->rsp[0] = 0x00;
	apdu->rsp_len = 1;
	if (ss_csim_keys_read(apdu->lchan, keys) == 0 && (keys[KEYS_FLAGS] & FLAG_UAK_SUPPORTED) &&
	    (keys[KEYS_FLAGS] & FLAG_UAK)) {
		ss_aka3gpp2_umac(keys + KEYS_UAK, apdu->cmd, 4, apdu->rsp + 1);
		apdu->rsp[0] = 0x01;
		apdu->rsp_len = 5;
	}
	ss_memzero(keys, sizeof(keys));
	return 0;
}

/* AUTHENTICATE: P1 '00', P2 '80' RUN CAVE, '81' 3G ACCESS AKA, '82' EAP
 * AKA */
static int cmd_authenticate(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);

	if (!c)
		return 0;
	if (apdu->hdr.p1 != 0x00)
		return SS_SW_ERR_P1P2;
	switch (apdu->hdr.p2) {
	case 0x80:
		return run_cave(apdu, c);
	case 0x81:
		return aka(apdu, c, false);
	case 0x82:
		return aka(apdu, c, true);
	default:
		return SS_SW_ERR_P1P2;
	}
}

/* GENERATE KEY/VPM (C.S0023 4.4.5): the CMEA key and VPM octets XX..YY */
static int cmd_generate_key(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	uint8_t cmea[8], vpm[SS_CAVE_VPM_LEN];
	uint8_t first, last;

	if (!c || !check(apdu, 0x00, 0x00, 2))
		return 0;
	first = apdu->cmd[0];
	last = apdu->cmd[1];
	if (!(first == VPM_NONE && last == VPM_NONE) && (first > last || last >= SS_CAVE_VPM_LEN))
		return SS_SW_ERR_DATA;
	if (!c->saved.valid)
		return SS_SW_ERR_OUT_OF_SEQUENCE;
	/* SSD_B of the SSD of the RUN CAVE */
	ss_cave_key_vpm(&c->saved, c->saved_ssd_b, c->saved_esn, cmea, vpm);
	memcpy(apdu->rsp, cmea, 8);
	apdu->rsp_len = 8;
	if (first != VPM_NONE) {
		memcpy(apdu->rsp + 8, vpm + first, (size_t)(last - first + 1));
		apdu->rsp_len += (size_t)(last - first + 1);
	}
	ss_memzero(cmea, sizeof(cmea));
	ss_memzero(vpm, sizeof(vpm));
	return 0;
}

/* STORE ESN_MEID_ME (C.S0023 4.6.1): EF.ESN_MEID_ME; the change flag and
 * the usage indicator */
static int cmd_store_esn(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	uint8_t old[8], new_[8] = { 0 }, usg = 0;
	size_t n;

	if (!c)
		return 0;
	if (apdu->hdr.p1 > 0x01 || apdu->hdr.p2 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->lc != 8)
		return SS_SW_ERR_LENGTH;
	/* the length (b4..b1): 4 for ESN_ME, 7 for MEID_ME */
	n = apdu->cmd[0] & 0x0F;
	if (n != (apdu->hdr.p1 ? 7u : 4u))
		return SS_SW_ERR_DATA;
	new_[0] = (uint8_t)n;
	memcpy(new_ + 1, apdu->cmd + 1, n);
	if (ss_csim_ef_read(apdu->lchan, false, EF_ESN_MEID_ME, old, sizeof(old)) != 8)
		memset(old, 0, sizeof(old));
	if (ss_csim_ef_read(apdu->lchan, false, EF_USGIND, &usg, 1) != 1)
		usg = 0;
	if (memcmp(old, new_, sizeof(new_)) &&
	    ss_csim_ef_write(apdu->lchan, false, EF_ESN_MEID_ME, 0, new_, sizeof(new_)) < 0)
		return SS_SW_ERR_MEMORY;
	apdu->rsp[0] = (uint8_t)((memcmp(old, new_, sizeof(new_)) ? 0x01 : 0x00) | ((usg & 0x01) << 4) |
				 (apdu->hdr.p1 ? (uint8_t)((usg & 0x02) << 4) : 0));
	apdu->rsp_len = 1;
	return 0;
}

/* ------------------------------------------------------------------------
 * The commands of the CSIM (C.S0065 table 1)
 * ---------------------------------------------------------------------- */

/* clang-format off */
static const struct ss_command commands[] = {
	{ .name = "MANAGE SSD", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x82, .handler = cmd_manage_ssd,
	  .case_ = SS_COMMAND_CASE_3 },
	{ .name = "BASE STATION CHALLENGE", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x8A, .handler = cmd_bs_challenge,
	  .case_ = SS_COMMAND_CASE_4 },
	{ .name = "GENERATE KEY/VPM", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x8E, .handler = cmd_generate_key,
	  .case_ = SS_COMMAND_CASE_4 },
	{ .name = "AUTHENTICATE (CSIM)", .cla = 0x00, .cla_mask = 0xF0, .ins = 0x88, .handler = cmd_authenticate,
	  .case_ = SS_COMMAND_CASE_4 },
	{ .name = "STORE ESN_MEID_ME", .cla = 0x80, .cla_mask = 0xF0, .ins = 0xDE, .handler = cmd_store_esn,
	  .case_ = SS_COMMAND_CASE_4 },
	{ .name = "UMAC GENERATION", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x5E, .handler = cmd_umac,
	  .case_ = SS_COMMAND_CASE_4 },
	{ .name = "CONFIRM_KEYS", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x5C, .handler = cmd_confirm_keys,
	  .case_ = SS_COMMAND_CASE_1 },
	{ .name = "GENERIC KEY GENERATION REQUEST", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x50,
	  .handler = ss_csim_cmd_key_generation, .case_ = SS_COMMAND_CASE_4 },
	{ .name = "COMMIT", .cla = 0x80, .cla_mask = 0xF0, .ins = 0xCC, .handler = ss_csim_cmd_commit,
	  .case_ = SS_COMMAND_CASE_2 },
	{ .name = "VALIDATE", .cla = 0x80, .cla_mask = 0xF0, .ins = 0xCE, .handler = ss_csim_cmd_validate,
	  .case_ = SS_COMMAND_CASE_4 },
	{ .name = "GENERIC CONFIGURATION REQUEST", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x54,
	  .handler = ss_csim_cmd_configuration, .case_ = SS_COMMAND_CASE_4 },
	{ .name = "GENERIC DOWNLOAD REQUEST", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x56,
	  .handler = ss_csim_cmd_download, .case_ = SS_COMMAND_CASE_4 },
	{ .name = "OTAPA REQUEST", .cla = 0x80, .cla_mask = 0xF0, .ins = 0xEE, .handler = ss_csim_cmd_otapa,
	  .case_ = SS_COMMAND_CASE_4 },
	{ .name = "SECURE MODE", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x4A, .handler = ss_csim_cmd_secure_mode,
	  .case_ = SS_COMMAND_CASE_4, .case_of = ss_csim_secure_mode_case },
	{ .name = "COMPUTE IP AUTHENTICATION", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x80,
	  .handler = ss_csim_cmd_compute_ip_auth, .case_ = SS_COMMAND_CASE_4, .case_of = ss_csim_ip_auth_case },
	{ .name = "FRESH", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x4C, .handler = ss_csim_cmd_fresh,
	  .case_ = SS_COMMAND_CASE_3, .case_of = ss_csim_fresh_case },
	{ .name = "BCMCS", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x58, .handler = ss_csim_cmd_bcmcs,
	  .case_ = SS_COMMAND_CASE_4, .case_of = ss_csim_bcmcs_case },
	{ .name = "APPLICATION AUTHENTICATION", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x5A,
	  .handler = ss_csim_cmd_app_auth, .case_ = SS_COMMAND_CASE_4 },
	{ .name = "S-SAFE VERIFICATION AND DECRYPTION", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x40,
	  .handler = ss_csim_cmd_s_safe, .case_ = SS_COMMAND_CASE_4 },
	{ .name = "TLS GENERATE MASTER SECRET", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x42,
	  .handler = ss_csim_cmd_tls_master_secret, .case_ = SS_COMMAND_CASE_4,
	  .case_of = ss_csim_tls_master_secret_case },
	{ .name = "TLS GENERATE VERIFY DATA", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x44,
	  .handler = ss_csim_cmd_tls_verify_data, .case_ = SS_COMMAND_CASE_4 },
	{ .name = "TLS VERIFICATION AND GENERATE KEY BLOCK", .cla = 0x80, .cla_mask = 0xF0, .ins = 0x46,
	  .handler = ss_csim_cmd_tls_key_block, .case_ = SS_COMMAND_CASE_4 },
};
/* clang-format on */

const struct ss_command *ss_csim_command_match(const struct ss_apdu *apdu)
{
	uint8_t cla = ss_apdu_cla_strip(apdu->hdr.cla);
	size_t i;

	if (!is_csim(apdu->lchan))
		return NULL;
	for (i = 0; i < SS_ARRAY_SIZE(commands); i++) {
		if ((cla & commands[i].cla_mask) == commands[i].cla && apdu->hdr.ins == commands[i].ins) {
			SS_LOGP(SCMD, LINFO, "%s\n", commands[i].name);
			return &commands[i];
		}
	}
	return NULL;
}
