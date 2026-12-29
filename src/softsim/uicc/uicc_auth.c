/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * AUTHENTICATE with MILENAGE (3GPP TS 35.206) or Tuak (TS 35.231), SQN
 * handling of 3GPP TS 33.102 Annex C (ss_milenage_usim.c).
 *
 * Contexts (P2 b3..b1): GSM ('80', USIM only, needs service 27 "GSM access"
 * in EF.UST) and 3G ('81', USIM and ISIM). In the 3G context the USIM adds
 * Kc when service 27 is available (TS 31.102 7.1.2.1).
 *
 * Keys: 3F00/A001 (K, OPc or OP, a flag, then optionally the algorithm:
 * 00 MILENAGE, 01 Tuak with its parameters and keys in 3F00/A00B); SQN:
 * 3F00/A100 + IND for each
 * IND, 3F00/A120 the delta (layouts in docs/configuration.md). The ISIM
 * has keys of its own when 3F00/A012 is there (the layout of A001), and
 * its own SQN when 3F00/A013 is there too (SEQ_MS of each IND, then the
 * delta). With 3F00/A014 MILENAGE uses the constants c1..c5 and r1..r5 of
 * the operator (TS 35.206 4.1). The SIM's RUN GSM ALGORITHM (TS 51.011
 * 9.2.16, uicc_2g.c) runs the GSM context with the keys of 3F00/A01F when
 * it is there (the layout of A001), else those of A001: GSM-MILENAGE (TS
 * 55.205) with MILENAGE. Secrets are wiped after use.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "../milenage/ss_milenage.h"
#include "apdu.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_auth.h"
#include "uicc_auth_odd.h"
#include "uicc_eap.h"
#include "uicc_gba.h"
#include "uicc_vgcs.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"
#include "utils.h"

#define KEY_FILE_FID 0xA001
#define ISIM_KEY_FILE_FID 0xA012
#define ISIM_SEQ_FILE_FID 0xA013
#define SIM_KEY_FILE_FID 0xA01F
/* MILENAGE constants of the operator (TS 35.206 4.1): c1..c5, then r1..r5 */
#define CONSTS_FILE_FID 0xA014
#define CONSTS_FILE_LEN (5 * 16 + 5)
#define SEQ_FILE_FID_BASE 0xA100
#define UST_FID 0x6F38
#define IST_FID 0x6F07
#define SEQ_LEN 8

/* Authentication context, P2 b3..b1 (TS 31.102 table 7.1.2-1) */
#define CTX_GSM 0x00
#define CTX_3G 0x01
#define CTX_VGCS 0x02
#define CTX_GBA 0x04

/* Service 27 of the UST: byte 4, bit b3 */
#define UST_SERVICE_GSM_ACCESS 27
/* GBA: service 68 of the USIM, 2 of the ISIM; Local Key Establishment
 * 76 and 4 besides */
#define UST_SERVICE_GBA 68
#define IST_SERVICE_GBA 2
#define UST_SERVICE_LKE 76
#define UST_SERVICE_MBMS 69
#define TAG_DATA 0x53
#define IST_SERVICE_LKE 4
#define TAG_BER_TLV_DATA 0x73

#define TAG_SUCCESS 0xDB
#define TAG_SYNC_FAILURE 0xDC

/* RID and application code of the 3GPP USIM and ISIM (TS 101 220) */
static const uint8_t aid_usim[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };
static const uint8_t aid_isim[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04 };

enum app {
	APP_USIM,
	APP_ISIM,
	APP_SIM,
};

/* Which application is active on the channel, with the current directory
 * inside it and PIN1 satisfied; 0 or a status word */
static int check_application(const struct ss_lchan *lchan, enum app *app)
{
	struct ss_file *adf = ss_get_file_from_path(&lchan->adf_path);
	struct ss_buf aid;

	if (!adf || ss_fcp_get_tag_min_len(adf->fci, TS_102_221_IEI_FCP_DF_NAME, sizeof(aid_usim), &aid) < 0) {
		SS_LOGP(SAUTH, LERROR, "no USIM or ISIM active\n");
		return SS_SW_ERR_CONDITIONS;
	}
	if (memcmp(aid.data, aid_usim, sizeof(aid_usim)) == 0) {
		*app = APP_USIM;
	} else if (memcmp(aid.data, aid_isim, sizeof(aid_isim)) == 0) {
		*app = APP_ISIM;
	} else {
		SS_LOGP(SAUTH, LERROR, "the active application is no USIM or ISIM\n");
		return SS_SW_ERR_CONDITIONS;
	}
	if (!ss_fs_utils_path_starts_with(&lchan->fs_path, &lchan->adf_path)) {
		SS_LOGP(SAUTH, LERROR, "%s is outside the application\n", ss_fs_utils_dump_path(&lchan->fs_path));
		return SS_SW_ERR_CONDITIONS;
	}
	if (!ss_uicc_pin_verified(SS_PIN_1, lchan)) {
		SS_LOGP(SAUTH, LERROR, "PIN1 not verified\n");
		return SS_SW_ERR_SECURITY_STATUS;
	}
	return 0;
}

/* Whether a service is available in the service table of the active
 * application (EF.UST of the USIM, EF.IST of the ISIM) */
static bool table_service(const struct ss_lchan *lchan, uint16_t fid, unsigned int service)
{
	struct ss_list path;
	struct ss_buf *byte = NULL;
	bool on = false;

	if (ss_fs_utils_path_select(&path, &lchan->adf_path) == 0 && ss_fs_select(&path, fid) == 0)
		byte = ss_storage_read_file(&path, (service - 1) / 8, 1);
	if (byte) {
		on = (byte->data[0] >> ((service - 1) % 8)) & 1;
		ss_buf_free(byte);
	}
	ss_path_reset(&path);
	return on;
}

static bool ust_service(const struct ss_lchan *lchan, unsigned int service)
{
	return table_service(lchan, UST_FID, service);
}

bool ss_uicc_auth_ust_service(const struct ss_lchan *lchan, unsigned int service)
{
	return ust_service(lchan, service);
}

/* Read a whole internal file of the MF into out (exactly len bytes, more
 * are ignored); 0 or -EINVAL */
static int read_mf_file(uint16_t fid, uint8_t *out, size_t len)
{
	struct ss_list path;
	struct ss_buf *data = NULL;
	int rc = -EINVAL;

	ss_fs_init(&path);
	if (ss_fs_select(&path, fid) == 0)
		data = ss_storage_read_file(&path, 0, len);
	if (data && data->len == len) {
		memcpy(out, data->data, len);
		rc = 0;
	} else {
		SS_LOGP(SAUTH, LERROR, "file %04x missing or shorter than %zu bytes\n", fid, len);
	}
	if (data) {
		ss_memzero(data->data, data->len);
		ss_buf_free(data);
	}
	ss_path_reset(&path);
	return rc;
}

/* Byte of 3F00/A001 after K, OPc and the OP flag that names the algorithm
 * (absent: MILENAGE), then options (bit 1: the SQN is not checked, a
 * laboratory option) and the RES length of the test algorithm (absent or
 * '00': 16 bytes) */
#define KEY_FILE_ALG_OFFSET 33
#define KEY_FILE_OPT_OFFSET 34
#define KEY_FILE_RESLEN_OFFSET 35
#define KEY_OPT_SQN_UNCHECKED 0x01
/* the SIM's A3: SRES derivation function #2 of TS 55.205 */
#define KEY_OPT_SRES2 0x02
#define TUAK_FILE_FID 0xA00B
/* 3F00/A00B: flags (01: TOP, else TOPc), K length, RES length, iterations,
 * TOP or TOPc (32), K (32, the first K length bytes used) */
#define TUAK_FILE_LEN 68

/* Whether the MF has the internal file fid */
static bool mf_file(uint16_t fid)
{
	struct ss_list path;
	bool there;

	ss_fs_init(&path);
	there = ss_fs_select(&path, fid) == 0;
	ss_path_reset(&path);
	return there;
}

/* The key file of the application: A012 for the ISIM, A01F for the SIM if
 * there, else A001 */
static uint16_t key_fid(enum app app)
{
	if (app == APP_ISIM && mf_file(ISIM_KEY_FILE_FID))
		return ISIM_KEY_FILE_FID;
	if (app == APP_SIM && mf_file(SIM_KEY_FILE_FID))
		return SIM_KEY_FILE_FID;
	return KEY_FILE_FID;
}

/* The SQN of the ISIM in A013, with its keys in A012 */
static bool isim_seq(enum app app)
{
	return key_fid(app) == ISIM_KEY_FILE_FID && mf_file(ISIM_SEQ_FILE_FID);
}

/* A byte of the key file after the keys, dflt when the file is shorter */
static uint8_t key_byte(uint16_t fid, size_t offset, uint8_t dflt)
{
	struct ss_list path;
	struct ss_buf *b = NULL;
	uint8_t v = dflt;

	ss_fs_init(&path);
	if (ss_fs_select(&path, fid) == 0 && ss_storage_get_file_len(&path) > offset)
		b = ss_storage_read_file(&path, offset, 1);
	if (b && b->len == 1)
		v = b->data[0];
	ss_buf_free(b);
	ss_path_reset(&path);
	return v;
}

/* The algorithm byte of the key file, MILENAGE when the file has none */
static uint8_t key_algorithm(uint16_t fid)
{
	return key_byte(fid, KEY_FILE_ALG_OFFSET, SS_AKA_MILENAGE);
}

static int load_tuak_key(struct ss_milenage_key *key)
{
	uint8_t raw[TUAK_FILE_LEN];
	int rc = read_mf_file(TUAK_FILE_FID, raw, sizeof(raw));

	if (rc == 0) {
		key->alg = SS_AKA_TUAK;
		key->opc_is_op = raw[0] == 0x01;
		key->tuak.key_len = raw[1];
		key->tuak.res_len = raw[2];
		key->tuak.iterations = raw[3];
		key->tuak.mac_len = 8;
		key->tuak.ck_len = 16;
		key->tuak.ik_len = 16;
		memcpy(key->opc, raw + 4, 32);
		memcpy(key->k, raw + 36, 32);
		if (!ss_aka_key_valid(key)) {
			SS_LOGP(SAUTH, LERROR, "Tuak parameters in A00B not usable for AKA\n");
			rc = -EINVAL;
		}
	}
	ss_memzero(raw, sizeof(raw));
	return rc;
}

static int load_consts(struct ss_milenage_key *key)
{
	uint8_t raw[CONSTS_FILE_LEN];
	unsigned int i;
	int rc = read_mf_file(CONSTS_FILE_FID, raw, sizeof(raw));

	if (rc == 0) {
		memcpy(key->consts.c, raw, sizeof(key->consts.c));
		memcpy(key->consts.r, raw + sizeof(key->consts.c), sizeof(key->consts.r));
		for (i = 0; i < 5; i++) {
			if (key->consts.r[i] > 127) {
				SS_LOGP(SAUTH, LERROR, "r%u of A014 is %u bits\n", i + 1, key->consts.r[i]);
				rc = -EINVAL;
			}
		}
		key->has_consts = rc == 0;
	}
	ss_memzero(raw, sizeof(raw));
	return rc;
}

static int load_key(struct ss_milenage_key *key, enum app app)
{
	uint8_t raw[16 + 16 + 1];
	uint16_t fid = key_fid(app);
	uint8_t alg = key_algorithm(fid);
	int rc;

	memset(key, 0, sizeof(*key));
	if (alg == SS_AKA_TUAK) {
		rc = load_tuak_key(key);
		goto options;
	}
	if (alg != SS_AKA_MILENAGE && alg != SS_AKA_XOR && alg != SS_AKA_COMP128V1) {
		SS_LOGP(SAUTH, LERROR, "unknown algorithm %02x in %04x\n", alg, fid);
		return -EINVAL;
	}
	rc = read_mf_file(fid, raw, sizeof(raw));
	if (rc == 0) {
		key->alg = alg;
		memcpy(key->k, raw, 16);
		memcpy(key->opc, raw + 16, 16);
		key->opc_is_op = raw[32] == 0x01;
		/* MILENAGE with the constants of the operator */
		if (alg == SS_AKA_MILENAGE && mf_file(CONSTS_FILE_FID))
			rc = load_consts(key);
		/* the test algorithm of TS 34.108: K only, RES of n bytes */
		if (alg == SS_AKA_XOR) {
			key->xor_res_len = key_byte(fid, KEY_FILE_RESLEN_OFFSET, 16);
			if (!key->xor_res_len)
				key->xor_res_len = 16;
			if (!ss_aka_key_valid(key)) {
				SS_LOGP(SAUTH, LERROR, "RES length %u of the test algorithm\n", key->xor_res_len);
				rc = -EINVAL;
			}
		}
	}
	ss_memzero(raw, sizeof(raw));
options:
	if (rc == 0) {
		uint8_t opt = key_byte(fid, KEY_FILE_OPT_OFFSET, 0);

		key->sqn_unchecked = (opt & KEY_OPT_SQN_UNCHECKED) != 0;
		key->gsm_sres2 = app == APP_SIM && (opt & KEY_OPT_SRES2) != 0;
	}
	return rc;
}

/* SEQ_MS of each IND, then delta, of the ISIM (A013) */
static int load_isim_seq(struct ss_milenage_seq *seq)
{
	size_t n = SS_ARRAY_SIZE(seq->seq), ind;
	uint8_t raw[(SS_ARRAY_SIZE(seq->seq) + 1) * SEQ_LEN];

	if (read_mf_file(ISIM_SEQ_FILE_FID, raw, sizeof(raw)) < 0)
		return -EINVAL;
	for (ind = 0; ind < n; ind++)
		seq->seq[ind] = ss_uint64_load_from_be(raw + ind * SEQ_LEN);
	seq->delta = ss_uint64_load_from_be(raw + n * SEQ_LEN);
	return 0;
}

static int load_seq(struct ss_milenage_seq *seq, enum app app)
{
	uint8_t raw[SEQ_LEN];
	size_t ind;

	seq->dirty_ind = -1;
	if (isim_seq(app))
		return load_isim_seq(seq);
	for (ind = 0; ind < SS_ARRAY_SIZE(seq->seq); ind++) {
		if (read_mf_file(SEQ_FILE_FID_BASE + ind, raw, sizeof(raw)) < 0)
			return -EINVAL;
		seq->seq[ind] = ss_uint64_load_from_be(raw);
	}
	/* the file after the SEQ_MS files holds delta */
	if (read_mf_file(SEQ_FILE_FID_BASE + ind, raw, sizeof(raw)) < 0)
		return -EINVAL;
	seq->delta = ss_uint64_load_from_be(raw);
	return 0;
}

/* Store the SEQ_MS that the check changed */
static int store_seq(const struct ss_milenage_seq *seq, enum app app)
{
	struct ss_list path;
	uint8_t raw[SEQ_LEN];
	int rc = -EINVAL;

	if (seq->dirty_ind < 0)
		return -EINVAL;
	ss_uint64_store_to_be(raw, seq->seq[seq->dirty_ind]);
	ss_fs_init(&path);
	if (isim_seq(app)) {
		if (ss_fs_select(&path, ISIM_SEQ_FILE_FID) == 0)
			rc = ss_storage_write_file(&path, raw, (size_t)seq->dirty_ind * SEQ_LEN, sizeof(raw));
	} else if (ss_fs_select(&path, SEQ_FILE_FID_BASE + (uint32_t)seq->dirty_ind) == 0) {
		rc = ss_storage_write_file(&path, raw, 0, sizeof(raw));
	}
	ss_path_reset(&path);
	if (rc < 0)
		SS_LOGP(SAUTH, LERROR, "SEQ_MS of IND %d not stored\n", seq->dirty_ind);
	return rc < 0 ? -EINVAL : 0;
}

/* Append a length and value to the response */
static void put_lv(struct ss_apdu *apdu, const uint8_t *value, size_t len)
{
	apdu->rsp[apdu->rsp_len++] = (uint8_t)len;
	memcpy(apdu->rsp + apdu->rsp_len, value, len);
	apdu->rsp_len += len;
}

/* GSM context: SRES and Kc (c2/c3 of TS 33.102 6.8.1.2) */
static int auth_gsm(struct ss_apdu *apdu, const struct ss_milenage_key *key, const uint8_t *rand)
{
	uint8_t sres[4], kc[8];
	int rc = ss_aka_gsm(key, rand, sres, kc);

	if (rc == 0) {
		apdu->rsp_len = 0;
		put_lv(apdu, sres, sizeof(sres));
		put_lv(apdu, kc, sizeof(kc));
	}
	ss_memzero(kc, sizeof(kc));
	return rc < 0 ? -1 : 0;
}

/* 3G context: RES, CK, IK (and Kc), or AUTS after a synchronisation
 * failure, or '9862' for a wrong MAC */
static int auth_3g(struct ss_apdu *apdu, const struct ss_milenage_key *key, const uint8_t *rand, const uint8_t *autn,
		   bool with_kc, enum app app)
{
	struct ss_milenage_seq seq;
	struct ss_milenage_result res;
	uint8_t kc[8];
	int rc;

	if (load_seq(&seq, app) < 0)
		return -EINVAL;
	memset(&res, 0, sizeof(res));
	rc = ss_milenage_usim_check(key, &seq, &res, rand, autn);
	switch (rc) {
	case SS_MILENAGE_OK:
		if (with_kc && ss_aka_gsm(key, rand, NULL, kc) < 0) {
			rc = -1;
			break;
		}
		/* the SQN must be stored before the keys leave the card (the
		 * test algorithm keeps none) */
		if (seq.dirty_ind >= 0 && store_seq(&seq, app) < 0) {
			rc = -EINVAL;
			break;
		}
		apdu->rsp[0] = TAG_SUCCESS;
		apdu->rsp_len = 1;
		put_lv(apdu, res.res, res.res_len);
		put_lv(apdu, res.ck, sizeof(res.ck));
		put_lv(apdu, res.ik, sizeof(res.ik));
		if (with_kc)
			put_lv(apdu, kc, sizeof(kc));
		SS_LOGP(SAUTH, LDEBUG, "authentication successful\n");
		rc = 0;
		break;
	case SS_MILENAGE_SYNC_FAILURE:
		apdu->rsp[0] = TAG_SYNC_FAILURE;
		apdu->rsp_len = 1;
		put_lv(apdu, res.auts, sizeof(res.auts));
		SS_LOGP(SAUTH, LINFO, "synchronisation failure, AUTS returned\n");
		rc = 0;
		break;
	case SS_MILENAGE_MAC_FAILURE:
		SS_LOGP(SAUTH, LERROR, "MAC wrong\n");
		apdu->sw = SS_SW_ERR_AUTH_FAILED;
		rc = -1;
		break;
	default:
		SS_LOGP(SAUTH, LERROR, "authentication failed\n");
		rc = -1;
		break;
	}
	ss_memzero(&res, sizeof(res));
	ss_memzero(kc, sizeof(kc));
	return rc;
}

/* ------------------------------------------------------------------------
 * For the EAP clients of the applications (uicc_eap.c)
 * ---------------------------------------------------------------------- */

int ss_uicc_auth_app(const struct ss_lchan *lchan, int *app)
{
	enum app a = APP_USIM;
	int rc = check_application(lchan, &a);

	*app = (int)a;
	return rc;
}

int ss_uicc_auth_aka(int app, const uint8_t rand[16], const uint8_t autn[16], struct ss_milenage_result *res)
{
	struct ss_milenage_key key;
	struct ss_milenage_seq seq;
	int rc;

	memset(res, 0, sizeof(*res));
	if (load_key(&key, (enum app)app) < 0 || load_seq(&seq, (enum app)app) < 0) {
		ss_memzero(&key, sizeof(key));
		return SS_MILENAGE_ERROR;
	}
	rc = ss_milenage_usim_check(&key, &seq, res, rand, autn);
	if (rc == SS_MILENAGE_OK && seq.dirty_ind >= 0 && store_seq(&seq, (enum app)app) < 0)
		rc = SS_MILENAGE_ERROR;
	ss_memzero(&key, sizeof(key));
	return rc;
}

int ss_uicc_auth_ik(int app, const uint8_t rand[16], uint8_t ik[16])
{
	struct ss_milenage_key key;
	int rc = load_key(&key, (enum app)app);

	if (rc == 0)
		rc = ss_aka_ik(&key, rand, ik);
	ss_memzero(&key, sizeof(key));
	return rc < 0 ? -1 : 0;
}

int ss_uicc_auth_gsm(int app, const uint8_t rand[16], uint8_t sres[4], uint8_t kc[8])
{
	struct ss_milenage_key key;
	int rc = load_key(&key, (enum app)app);

	if (rc == 0)
		rc = ss_aka_gsm(&key, rand, sres, kc);
	ss_memzero(&key, sizeof(key));
	return rc < 0 ? -1 : 0;
}

uint8_t ss_uicc_auth_odd_context(const struct ss_lchan *lchan, int app, uint8_t context, uint16_t *sw)
{
	*sw = SS_SW_ERR_AUTH_CONTEXT;
	switch (context) {
	case SS_AUTH_CTX_LKE:
		/* TS 31.102 7.1.1.11, TS 31.103 7.1.1.5 */
		if (app == APP_USIM ? ust_service(lchan, UST_SERVICE_GBA) && ust_service(lchan, UST_SERVICE_LKE) :
				      table_service(lchan, IST_FID, IST_SERVICE_GBA) &&
					      table_service(lchan, IST_FID, IST_SERVICE_LKE))
			return TAG_BER_TLV_DATA;
		return 0;
	case SS_AUTH_CTX_MBMS:
		/* TS 31.102 7.1.1.6: the USIM with service 69 */
		if (app == APP_USIM && ust_service(lchan, UST_SERVICE_MBMS))
			return TAG_DATA;
		return 0;
	default:
		return 0;
	}
}

int ss_uicc_auth_cmd_authenticate_even_fn(struct ss_apdu *apdu)
{
	/* the EAP client of the current DF (TS 102 310 6.1) */
	if (ss_uicc_eap_current(apdu->lchan, NULL))
		return ss_uicc_eap_cmd_authenticate(apdu, false);

	const uint8_t *rand, *autn = NULL;
	struct ss_milenage_key key;
	size_t rand_len, autn_len = 0;
	bool gsm_access = false;
	uint8_t context;
	enum app app;
	int rc;

	/* P1 '00', P2 b8 = 1 (specific reference data) */
	if (apdu->hdr.p1 != 0x00 || !(apdu->hdr.p2 & 0x80)) {
		apdu->sw = SS_SW_ERR_P1P2;
		return 0;
	}
	rc = check_application(apdu->lchan, &app);
	if (rc) {
		apdu->sw = rc;
		return 0;
	}
	if (app == APP_USIM)
		gsm_access = ust_service(apdu->lchan, UST_SERVICE_GSM_ACCESS);
	context = apdu->hdr.p2 & 0x07;
	/* TS 31.102 7.1.1: GSM without service 27 is not supported ('9864'),
	 * MBMS and local key establishment come with the ODD instruction;
	 * '03' and '07' are RFU */
	if (context == 0x03 || context == 0x07) {
		apdu->sw = SS_SW_ERR_P1P2;
		return 0;
	}
	/* GBA (TS 31.102 7.1.1.4, 7.1.1.5; TS 31.103 7.1.1.2, 7.1.1.3) */
	if (context == CTX_GBA) {
		if (!(app == APP_USIM ? ust_service(apdu->lchan, UST_SERVICE_GBA) :
					table_service(apdu->lchan, IST_FID, IST_SERVICE_GBA))) {
			apdu->sw = SS_SW_ERR_AUTH_CONTEXT;
			return 0;
		}
		return ss_uicc_gba_authenticate(apdu, (int)app);
	}
	/* VGCS/VBS (TS 31.102 7.1.1.3): the USIM only; the services are
	 * checked with the service flag of Vservice_Id */
	if (context == CTX_VGCS) {
		if (app != APP_USIM) {
			apdu->sw = SS_SW_ERR_AUTH_CONTEXT;
			return 0;
		}
		return ss_uicc_vgcs_authenticate(apdu);
	}
	if (!(context == CTX_3G || (context == CTX_GSM && gsm_access))) {
		apdu->sw = SS_SW_ERR_AUTH_CONTEXT;
		return 0;
	}

	/* data: L RAND [L AUTN] */
	if (apdu->lc < 1 || apdu->lc < 1u + apdu->cmd[0]) {
		apdu->sw = SS_SW_ERR_LENGTH;
		return 0;
	}
	rand_len = apdu->cmd[0];
	rand = apdu->cmd + 1;
	if (context == CTX_3G) {
		if (apdu->lc < 2u + rand_len || apdu->lc < 2u + rand_len + apdu->cmd[1 + rand_len]) {
			apdu->sw = SS_SW_ERR_LENGTH;
			return 0;
		}
		autn_len = apdu->cmd[1 + rand_len];
		autn = apdu->cmd + 2 + rand_len;
	}
	if (rand_len != 16 || (context == CTX_3G && autn_len != 16)) {
		SS_LOGP(SAUTH, LERROR, "RAND and AUTN must have 16 bytes\n");
		return -1;
	}

	if (load_key(&key, app) < 0) {
		ss_memzero(&key, sizeof(key));
		return -EINVAL;
	}
	if (context == CTX_GSM)
		rc = auth_gsm(apdu, &key, rand);
	else
		rc = auth_3g(apdu, &key, rand, autn, gsm_access, app);
	ss_memzero(&key, sizeof(key));
	return rc;
}
