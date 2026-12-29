/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SUCI calculation by the USIM and GET IDENTITY, see uicc_suci.h.
 *
 * The SUPI is the IMSI of EF.IMSI; EF.AD gives the length of the MNC. The
 * routing indicator comes from EF.Routing_Indicator (DF.5GS '4F0A'). The
 * protection schemes and home network public keys come from 3F00/A00A,
 * coded like EF.SUCI_Calc_Info (TS 31.102 4.4.11.8), which an ME may not
 * read when the USIM calculates the SUCI:
 *   'A0' list of (protection scheme identifier, key index), highest
 *        priority first; key index 0: no key
 *   'A1' list of ('80' key identifier, '81' public key)
 * The first entry with a scheme supported here and, for profiles A and B,
 * a usable key is taken; without one the null scheme is used.
 *
 * Response (TS 31.102 7.5.2.1): 'A1' L SUCI, the SUCI coded as in TS 24.501
 * 9.11.3.4 from the type octet on: '01' (SUCI, IMSI), MCC and MNC (3
 * octets), routing indicator (2), protection scheme (1), home network
 * public key identifier (1), scheme output.
 *
 * A SUCI calculator registered by an application for the USIM (3GPP TS
 * 31.130 9, ss_suci_calculator_set()) gives the SUCI in its place.
 *
 * SUCI 5G NSWO context (TS 31.102 7.5.1.2, 7.5.2.2; service 142 besides 124
 * and 125): the same SUCI in NAI format (TS 23.003 28.7.3, 28.7.12, 2.2B):
 * '01', then "type0.rid<RI>.schid<scheme>.userid<MSIN>" for the null scheme,
 * "type0.rid<RI>.schid<scheme>.hnkey<key id>.ecckey<..>.cip<..>.mac<..>"
 * for profiles A and B, ".hnkey<key id>.out<..>" for an HPLMN scheme, with
 * "@5gc-nswo.mnc<MNC>.mcc<MCC>.3gppnetwork.org"; the scheme output in
 * lower case hexadecimal digits. A calculator's SUCI of SUPI type IMSI is
 * converted alike (TS 31.130 9); other SUPI types come as they are. The
 * NID of an SNPN (service 146) is not supported.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_ec.h"
#include "crypto/ss_sha256.h"
#include "apdu.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"
#include "uicc_suci.h"

#define FID_IMSI 0x6F07
#define FID_AD 0x6FAD
#define FID_UST 0x6F38
#define FID_DF_5GS 0x5FC0
#define FID_ROUTING_INDICATOR 0x4F0A
#define FID_SUCI_INFO 0xA00A

/* USIM services (TS 31.102 4.2.8) */
#define SERVICE_SUCI 124
#define SERVICE_SUCI_BY_USIM 125
#define SERVICE_5G_NSWO 142

/* Identity contexts, P2 */
#define CONTEXT_SUCI 0x01
#define CONTEXT_SUCI_NSWO 0x02

#define TAG_SUCI 0xA1
#define TAG_SCHEMES 0xA0
#define TAG_KEYS 0xA1
#define TAG_KEY_ID 0x80
#define TAG_KEY 0x81

/* Lengths of the ECIES parts (TS 33.501 C.3.4) */
#define ENC_KEY_LEN 16
#define ICB_LEN 16
#define MAC_KEY_LEN 32
#define MAC_TAG_LEN 8

#define MAX_DIGITS 15

#ifdef SS_RANDOM_FROM_HOST
int ss_utils_random(uint8_t *buf, size_t len) __attribute__((weak));
#define HAVE_RANDOM() (ss_utils_random != NULL)
#else
#define HAVE_RANDOM() 1
#endif

/* RID and application code of the USIM (TS 101 220) */
static const uint8_t aid_usim[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };

/* A fresh private key: 32 random bytes, for P-256 below the group order */
static bool ephemeral_key(uint8_t scheme, uint8_t key[32])
{
	unsigned int tries;

	if (!HAVE_RANDOM())
		return false;
	for (tries = 0; tries < 8; tries++) {
		if (ss_utils_random(key, 32) < 0)
			return false;
		if (scheme == SS_SUCI_SCHEME_PROFILE_A || ss_p256_scalar_valid(key))
			return true;
	}
	return false;
}

int ss_suci_scheme_output(uint8_t scheme, const uint8_t *hn_key, size_t hn_key_len, const uint8_t *eph_priv,
			  const uint8_t *in, size_t in_len, uint8_t *out, size_t out_size)
{
	uint8_t priv[32], shared[32], k[ENC_KEY_LEN + ICB_LEN + MAC_KEY_LEN], mac[SS_SHA256_LEN];
	struct ss_aes_ctx aes;
	size_t pub_len;
	bool ok;

	if (scheme == SS_SUCI_SCHEME_NULL) {
		if (in_len > out_size)
			return -ENOMEM;
		memcpy(out, in, in_len);
		return (int)in_len;
	}
	if (scheme == SS_SUCI_SCHEME_PROFILE_A)
		pub_len = SS_X25519_LEN;
	else if (scheme == SS_SUCI_SCHEME_PROFILE_B)
		pub_len = SS_P256_COMPRESSED_LEN;
	else
		return -EINVAL;
	if (pub_len + in_len + MAC_TAG_LEN > out_size)
		return -ENOMEM;
	if (eph_priv)
		memcpy(priv, eph_priv, sizeof(priv));
	else if (!ephemeral_key(scheme, priv))
		return -EIO;

	/* 1. ephemeral key pair, 2. shared secret */
	if (scheme == SS_SUCI_SCHEME_PROFILE_A)
		ok = hn_key_len == SS_X25519_LEN && ss_x25519(out, priv, NULL) && ss_x25519(shared, priv, hn_key);
	else
		ok = ss_p256_public(out, priv) && ss_p256_ecdh(shared, priv, hn_key, hn_key_len);
	ss_ct_memzero(priv, sizeof(priv));
	if (!ok) {
		ss_ct_memzero(shared, sizeof(shared));
		return -EINVAL;
	}

	/* 3. keys from the KDF with the ephemeral public key as SharedInfo1,
	 * 4. AES-128-CTR, 5. HMAC-SHA-256 over the ciphertext */
	ss_x963_kdf_sha256(k, sizeof(k), shared, sizeof(shared), out, pub_len);
	memcpy(out + pub_len, in, in_len);
	ss_aes_setkey(&aes, k, ENC_KEY_LEN);
	ss_aes_ctr(&aes, k + ENC_KEY_LEN, out + pub_len, in_len);
	ss_aes_clear(&aes);
	ss_hmac_sha256(mac, k + ENC_KEY_LEN + ICB_LEN, MAC_KEY_LEN, out + pub_len, in_len);
	memcpy(out + pub_len + in_len, mac, MAC_TAG_LEN);

	ss_ct_memzero(shared, sizeof(shared));
	ss_ct_memzero(k, sizeof(k));
	ss_ct_memzero(mac, sizeof(mac));
	return (int)(pub_len + in_len + MAC_TAG_LEN);
}

/* A whole file below base (base, then the fids in turn); NULL if missing */
static struct ss_buf *read_file(const struct ss_list *base, const uint16_t *fids, size_t n_fids)
{
	struct ss_buf *data = NULL;
	struct ss_list path;
	size_t i;
	int rc = 0;

	if (base)
		rc = ss_fs_utils_path_select(&path, base);
	else
		ss_fs_init(&path);
	for (i = 0; rc == 0 && i < n_fids; i++)
		rc = ss_fs_select(&path, fids[i]);
	if (rc == 0)
		data = ss_storage_read_file(&path, 0, ss_storage_get_file_len(&path));
	ss_path_reset(&path);
	return data;
}

static bool service_on(const struct ss_buf *ust, unsigned int service)
{
	return ust && ust->len >= (service + 7) / 8 && (ust->data[(service - 1) / 8] >> ((service - 1) % 8)) & 1;
}

/* Digits of EF.IMSI (TS 31.102 4.2.2); their number or -1 */
static int imsi_digits(const struct ss_buf *imsi, uint8_t digits[MAX_DIGITS])
{
	size_t len, i, n = 0;
	uint8_t d;

	if (!imsi || imsi->len < 2 || imsi->data[0] < 1 || imsi->data[0] > imsi->len - 1)
		return -1;
	len = imsi->data[0];
	/* the low half of the first octet is the type and parity */
	for (i = 1; i < 2 * len + 1 && n < MAX_DIGITS; i++) {
		d = i % 2 ? imsi->data[1 + i / 2] >> 4 : imsi->data[1 + i / 2] & 0x0F;
		if (d == 0x0F)
			break;
		if (d > 9)
			return -1;
		digits[n++] = d;
	}
	return n >= 6 ? (int)n : -1;
}

/* BCD with the first digit in the low half, 'F' filler (TS 24.501
 * 9.11.3.4); the number of octets */
static size_t pack_bcd(uint8_t *out, const uint8_t *digits, size_t n)
{
	size_t i;

	for (i = 0; i < n; i += 2)
		out[i / 2] = (uint8_t)(digits[i] | (i + 1 < n ? digits[i + 1] : 0x0F) << 4);
	return (n + 1) / 2;
}

/* Next TLV with a one-octet tag and a short or '81' length in [*pos, len) */
static bool next_tlv(const uint8_t *buf, size_t len, size_t *pos, uint8_t *tag, const uint8_t **value,
		     size_t *value_len)
{
	size_t p = *pos, l;

	if (p + 2 > len)
		return false;
	*tag = buf[p++];
	l = buf[p++];
	if (l == 0x81) {
		if (p >= len)
			return false;
		l = buf[p++];
	} else if (l > 0x7F) {
		return false;
	}
	if (l > len - p)
		return false;
	*value = buf + p;
	*value_len = l;
	*pos = p + l;
	return true;
}

/* The template with the given tag at the top level of the file */
static bool find_template(const struct ss_buf *info, uint8_t want, const uint8_t **value, size_t *value_len)
{
	size_t pos = 0;
	uint8_t tag;

	while (next_tlv(info->data, info->len, &pos, &tag, value, value_len)) {
		if (tag == want)
			return true;
	}
	return false;
}

/* Key number index (1-based) of the key list: its identifier and value */
static bool key_at(const struct ss_buf *info, uint8_t index, uint8_t *key_id, const uint8_t **key, size_t *key_len)
{
	const uint8_t *list, *v;
	size_t list_len, pos = 0, v_len;
	unsigned int n = 0;
	bool have_id = false;
	uint8_t tag;

	if (index == 0 || !find_template(info, TAG_KEYS, &list, &list_len))
		return false;
	/* pairs of '80' identifier and '81' key */
	while (next_tlv(list, list_len, &pos, &tag, &v, &v_len)) {
		if (tag == TAG_KEY_ID && v_len == 1) {
			*key_id = v[0];
			have_id = true;
		} else if (tag == TAG_KEY && have_id) {
			have_id = false;
			if (++n == index) {
				*key = v;
				*key_len = v_len;
				return true;
			}
		}
	}
	return false;
}

/* Scheme, key identifier and key chosen from the SUCI information */
static void choose_scheme(const struct ss_buf *info, uint8_t *scheme, uint8_t *key_id, const uint8_t **key,
			  size_t *key_len)
{
	const uint8_t *list;
	size_t list_len, i;
	uint8_t s, index;

	*scheme = SS_SUCI_SCHEME_NULL;
	*key_id = 0;
	*key = NULL;
	*key_len = 0;
	if (!info || !find_template(info, TAG_SCHEMES, &list, &list_len))
		return;
	for (i = 0; i + 1 < list_len; i += 2) {
		s = list[i] & 0x0F;
		index = list[i + 1];
		if (s == SS_SUCI_SCHEME_NULL)
			return;
		if ((s == SS_SUCI_SCHEME_PROFILE_A || s == SS_SUCI_SCHEME_PROFILE_B) &&
		    key_at(info, index, key_id, key, key_len)) {
			*scheme = s;
			return;
		}
	}
}

/* NAI of the 5G NSWO context (TS 23.003 28.7.12) */
struct nai {
	char *p;
	size_t len, max;
	bool err;
};

static void nai_str(struct nai *n, const char *s)
{
	size_t l = strlen(s);

	if (n->len + l > n->max) {
		n->err = true;
		return;
	}
	memcpy(n->p + n->len, s, l);
	n->len += l;
}

static void nai_dec(struct nai *n, unsigned int v)
{
	char d[4];
	int i = 3;

	d[3] = 0;
	do {
		d[--i] = (char)('0' + v % 10);
		v /= 10;
	} while (v && i);
	nai_str(n, d + i);
}

static void nai_hex(struct nai *n, const uint8_t *v, size_t len)
{
	static const char hex[] = "0123456789abcdef";
	char h[3] = { 0 };
	size_t i;

	for (i = 0; i < len; i++) {
		h[0] = hex[v[i] >> 4];
		h[1] = hex[v[i] & 0x0F];
		nai_str(n, h);
	}
}

/* BCD digits, low nibble first, up to the first 'F'; at least min digits
 * (a leading '0' when fewer); false for a nibble above 9 */
static bool nai_bcd(struct nai *n, const uint8_t *v, size_t nibbles, size_t min)
{
	char d[2 * 8 + 1];
	size_t i, k = 0;

	for (i = 0; i < nibbles && k < sizeof(d) - 1; i++) {
		uint8_t x = (i & 1) ? v[i / 2] >> 4 : v[i / 2] & 0x0F;

		if (x == 0x0F)
			break;
		if (x > 9)
			return false;
		d[k++] = (char)('0' + x);
	}
	while (k < min) {
		memmove(d + 1, d, k);
		d[0] = '0';
		k++;
	}
	d[k] = 0;
	nai_str(n, d);
	return true;
}

/* The SUCI of TS 24.501 9.11.3.4 from its type octet on (SUPI type IMSI)
 * as the SUCI value of the 5G NSWO context: '01' and the NAI. The length,
 * -1 for a SUCI that cannot be converted. */
static int suci_nai(const uint8_t *suci, size_t len, uint8_t *out, size_t max)
{
	struct nai n = { .p = (char *)out + 1, .max = max - 1 };
	const uint8_t *so = suci + 8;
	size_t so_len = len - 8, pub_len;
	uint8_t mcc[2], mnc[2], scheme;

	if (len < 8 || max < 1 || suci[0] != 0x01)
		return -1;
	scheme = suci[6] & 0x0F;
	out[0] = 0x01;
	nai_str(&n, "type0.rid");
	/* the routing indicator, '0' when none (TS 23.003 2.2B) */
	if ((suci[4] & 0x0F) == 0x0F)
		nai_str(&n, "0");
	else if (!nai_bcd(&n, suci + 4, 4, 1))
		return -1;
	nai_str(&n, ".schid");
	nai_dec(&n, scheme);
	if (scheme == SS_SUCI_SCHEME_NULL) {
		nai_str(&n, ".userid");
		if (!nai_bcd(&n, so, 2 * so_len, 0))
			return -1;
	} else {
		nai_str(&n, ".hnkey");
		nai_dec(&n, suci[7]);
		pub_len = scheme == SS_SUCI_SCHEME_PROFILE_A ? SS_X25519_LEN :
			  scheme == SS_SUCI_SCHEME_PROFILE_B ? SS_P256_COMPRESSED_LEN :
							       0;
		if (pub_len) {
			if (so_len < pub_len + MAC_TAG_LEN)
				return -1;
			nai_str(&n, ".ecckey");
			nai_hex(&n, so, pub_len);
			nai_str(&n, ".cip");
			nai_hex(&n, so + pub_len, so_len - pub_len - MAC_TAG_LEN);
			nai_str(&n, ".mac");
			nai_hex(&n, so + so_len - MAC_TAG_LEN, MAC_TAG_LEN);
		} else {
			nai_str(&n, ".out");
			nai_hex(&n, so, so_len);
		}
	}
	/* MCC digit 2|1, MNC digit 3|MCC digit 3, MNC digit 2|1; the MNC with
	 * three digits (TS 23.003 28.2) */
	mcc[0] = suci[1];
	mcc[1] = 0xF0 | (suci[2] & 0x0F);
	mnc[0] = suci[3];
	mnc[1] = 0xF0 | (suci[2] >> 4);
	nai_str(&n, "@5gc-nswo.mnc");
	if (!nai_bcd(&n, mnc, 3, 3))
		return -1;
	nai_str(&n, ".mcc");
	if (!nai_bcd(&n, mcc, 3, 3))
		return -1;
	nai_str(&n, ".3gppnetwork.org");
	return n.err ? -1 : (int)(1 + n.len);
}

/* rsp: 'A1' L SUCI (the length in one octet) into 'A1' L SUCI NAI */
static int nswo_convert(struct ss_apdu *apdu)
{
	uint8_t nai[sizeof(apdu->rsp)];
	int n;

	if (apdu->rsp_len < 3 || apdu->rsp[0] != TAG_SUCI || apdu->rsp[1] != apdu->rsp_len - 2)
		return SS_SW_ERR_UNKNOWN;
	/* SUPI types other than IMSI: as the calculator gave them */
	if ((apdu->rsp[2] & 0x70) != 0x00)
		return 0;
	n = suci_nai(apdu->rsp + 2, apdu->rsp_len - 2, nai, sizeof(nai) - 3);
	if (n < 0)
		return SS_SW_ERR_UNKNOWN;
	apdu->rsp_len = 0;
	apdu->rsp[apdu->rsp_len++] = TAG_SUCI;
	if (n > 127)
		apdu->rsp[apdu->rsp_len++] = 0x81;
	apdu->rsp[apdu->rsp_len++] = (uint8_t)n;
	memcpy(apdu->rsp + apdu->rsp_len, nai, (size_t)n);
	apdu->rsp_len += (size_t)n;
	return 0;
}

static ss_suci_calculator_fn calculator;

void ss_suci_calculator_set(ss_suci_calculator_fn fn)
{
	calculator = fn;
}

#define FID_DIR 0x2F00
#define TAG_APP_TEMPLATE 0x61
#define TAG_AID 0x4F

size_t ss_suci_usim_aid(const uint8_t *aid, size_t aid_len, uint8_t *out)
{
	struct ss_list path;
	struct ss_file *file;
	size_t n = 0, no, records = 0;

	if (aid && (aid_len < sizeof(aid_usim) || aid_len > 16 || memcmp(aid, aid_usim, sizeof(aid_usim)) != 0))
		return 0;
	ss_fs_init(&path);
	if (ss_fs_select(&path, FID_DIR) == 0 && (file = ss_get_file_from_path(&path)) && file->fcp_file_descr)
		records = file->fcp_file_descr->number_of_records;
	/* application templates of EF.DIR: '61' L '4F' L AID ... */
	for (no = 1; no <= records && !n; no++) {
		struct ss_buf *r = ss_fs_read_file_record(&path, no);
		const uint8_t *a;
		size_t l;

		if (!r)
			break;
		if (r->len >= 4 && r->data[0] == TAG_APP_TEMPLATE && r->data[2] == TAG_AID) {
			a = r->data + 4;
			l = r->data[3];
			if (l <= 16 && 4 + l <= r->len && l >= sizeof(aid_usim) &&
			    !memcmp(a, aid_usim, sizeof(aid_usim)) &&
			    (!aid || (aid_len <= l && !memcmp(a, aid, aid_len)))) {
				memcpy(out, a, l);
				n = l;
			}
		}
		ss_buf_free(r);
	}
	ss_path_reset(&path);
	return n;
}

/* USIM active, current directory inside it, PIN1 verified: 0 or a SW */
static int check_usim(const struct ss_lchan *lchan)
{
	struct ss_file *adf = ss_get_file_from_path(&lchan->adf_path);
	struct ss_buf aid;

	if (!adf || ss_fcp_get_tag_min_len(adf->fci, TS_102_221_IEI_FCP_DF_NAME, sizeof(aid_usim), &aid) < 0 ||
	    memcmp(aid.data, aid_usim, sizeof(aid_usim)) != 0 ||
	    !ss_fs_utils_path_starts_with(&lchan->fs_path, &lchan->adf_path))
		return SS_SW_ERR_CONDITIONS;
	if (!ss_uicc_pin_verified(SS_PIN_1, lchan))
		return SS_SW_ERR_SECURITY_STATUS;
	return 0;
}

int ss_uicc_suci_cmd_get_identity(struct ss_apdu *apdu)
{
	static const uint16_t ust_fid[] = { FID_UST }, imsi_fid[] = { FID_IMSI }, ad_fid[] = { FID_AD },
			      ri_fid[] = { FID_DF_5GS, FID_ROUTING_INDICATOR }, info_fid[] = { FID_SUCI_INFO };
	const struct ss_list *adf = &apdu->lchan->adf_path;
	struct ss_buf *ust = NULL, *imsi = NULL, *ad = NULL, *ri = NULL, *info = NULL;
	uint8_t digits[MAX_DIGITS], plmn[3], msin[8], scheme, key_id, *suci;
	const uint8_t *key;
	size_t key_len, mnc_len, msin_len;
	int n, out_len, sw = 0;

	if (apdu->hdr.p1 != 0x00)
		return SS_SW_ERR_P1P2;
	if (apdu->hdr.p2 != CONTEXT_SUCI && apdu->hdr.p2 != CONTEXT_SUCI_NSWO)
		return SS_SW_ERR_P1P2_INCORRECT;
	sw = check_usim(apdu->lchan);
	if (sw)
		return sw;

	ust = read_file(adf, ust_fid, 1);
	/* the USIM calculates the SUCI only with services 124 and 125, for
	 * 5G NSWO with 142 too */
	if (!service_on(ust, SERVICE_SUCI) || !service_on(ust, SERVICE_SUCI_BY_USIM) ||
	    (apdu->hdr.p2 == CONTEXT_SUCI_NSWO && !service_on(ust, SERVICE_5G_NSWO))) {
		sw = SS_SW_ERR_CONDITIONS;
		goto out;
	}

	/* the SUCI calculator of an application for this USIM (TS 31.130 9) */
	if (calculator) {
		struct ss_file *f = ss_get_file_from_path(adf);
		struct ss_buf aid;

		if (f && ss_fcp_get_tag_min_len(f->fci, TS_102_221_IEI_FCP_DF_NAME, sizeof(aid_usim), &aid) == 0) {
			n = calculator(aid.data, aid.len, apdu->rsp, sizeof(apdu->rsp));
			if (n > 0) {
				apdu->rsp_len = (size_t)n;
				if (apdu->hdr.p2 == CONTEXT_SUCI_NSWO)
					sw = nswo_convert(apdu);
				goto out;
			}
			/* an exception in getSUCI() (implementation specific) */
			if (n != -ENOENT) {
				sw = SS_SW_ERR_UNKNOWN;
				goto out;
			}
		}
	}

	imsi = read_file(adf, imsi_fid, 1);
	ad = read_file(adf, ad_fid, 1);
	ri = read_file(adf, ri_fid, 2);
	info = read_file(NULL, info_fid, 1);
	n = imsi_digits(imsi, digits);
	if (n < 0 || !ri || ri->len < 2) {
		SS_LOGP(SAUTH, LERROR, "EF.IMSI or EF.Routing_Indicator missing or invalid\n");
		sw = SS_SW_ERR_UNKNOWN;
		goto out;
	}
	mnc_len = ad && ad->len >= 4 && (ad->data[3] & 0x0F) == 3 ? 3 : 2;

	/* MCC digit 2|1, MNC digit 3|MCC digit 3, MNC digit 2|1 */
	plmn[0] = (uint8_t)(digits[1] << 4 | digits[0]);
	plmn[1] = (uint8_t)((mnc_len == 3 ? digits[5] : 0x0F) << 4 | digits[2]);
	plmn[2] = (uint8_t)(digits[4] << 4 | digits[3]);
	msin_len = pack_bcd(msin, digits + 3 + mnc_len, (size_t)n - 3 - mnc_len);

	choose_scheme(info, &scheme, &key_id, &key, &key_len);

	/* 'A1' L, then the SUCI; the length fits one octet */
	suci = apdu->rsp + 2;
	suci[0] = 0x01;
	memcpy(suci + 1, plmn, sizeof(plmn));
	suci[4] = ri->data[0];
	suci[5] = ri->data[1];
	suci[6] = scheme;
	suci[7] = key_id;
	out_len = ss_suci_scheme_output(scheme, key, key_len, NULL, msin, msin_len, suci + 8, SS_SUCI_OUTPUT_MAX);
	if (out_len < 0) {
		SS_LOGP(SAUTH, LERROR, "SUCI not calculated (scheme %u): %d\n", scheme, out_len);
		sw = SS_SW_ERR_UNKNOWN;
		goto out;
	}
	apdu->rsp[0] = TAG_SUCI;
	apdu->rsp[1] = (uint8_t)(8 + out_len);
	apdu->rsp_len = 2 + 8 + (size_t)out_len;
	SS_LOGP(SAUTH, LDEBUG, "SUCI with scheme %u, key %u\n", scheme, key_id);
	if (apdu->hdr.p2 == CONTEXT_SUCI_NSWO)
		sw = nswo_convert(apdu);

out:
	ss_buf_free(ust);
	ss_buf_free(imsi);
	ss_buf_free(ad);
	ss_buf_free(ri);
	ss_buf_free(info);
	return sw;
}
