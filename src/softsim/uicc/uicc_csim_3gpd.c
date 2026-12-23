/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * 3G packet data on the CSIM: the 3GPD blocks of OTASP (C.S0016-D 3.3.1.14,
 * 3.3.1.15, 3.5.8, 4.5.7; C.S0023-D 4.5.12, 4.5.13) and COMPUTE IP
 * AUTHENTICATION (C.S0023-D 4.8.1) with MD5:
 *
 * - the capability, user profile and status blocks are those of the EFs of
 *   C.S0065 5.2.39 to 5.2.47, 5.2.53, 5.2.54 (a length byte before the user
 *   profiles); a download replaces the NAI entries it names and keeps the
 *   others;
 * - the shared secrets of CHAP, Mobile IP and HRPD and the MILENAGE OP of
 *   eHRPD have no EF: they are in the secret EF 3F00/A01A; their blocks
 *   need the secure mode ('6982' without it, C.S0023 4.5.12);
 * - CHAP, HRPD access authentication: MD5 of the identifier, the secret
 *   and the challenge; Mobile IP: the MN-HA authenticator, the MIP-RRQ
 *   hash and the MN-AAA authenticator in this order (RFC 3012), with
 *   chained blocks.
 */

#include <string.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "crypto/ss_md5.h"
#include "apdu.h"
#include "sw.h"
#include "uicc_csim_i.h"
#include "utils.h"

/* EFs (C.S0065 5.2) */
#define EF_ME3GPDOPC 0x6F48
#define EF_3GPDOPM 0x6F49
#define EF_SIPCAP 0x6F4A
#define EF_MIPCAP 0x6F4B
#define EF_SIPUPP 0x6F4C
#define EF_MIPUPP 0x6F4D
#define EF_SIPSP 0x6F4E
#define EF_MIPSP 0x6F4F
#define EF_SIPPAPSS 0x6F50
#define EF_HRPDCAP 0x6F56
#define EF_HRPDUPP 0x6F57
#define SERVICE_HRPD 8
#define SERVICE_SIP 14
#define SERVICE_MIP 15

/* 3F00/A01A: entries of a length byte ('FF': none) and up to 31 bytes */
#define PD_FID 0xA01A
#define PD_SIP_CHAP 0
#define PD_MIP_AAA 512
#define PD_MIP_HA 1024
#define PD_HRPD 1536
#define PD_OP 1568
#define PD_OP_FLAGS 1584
#define PD_LEN 1585
#define ENTRY 32

/* Result codes (C.S0016 table 3.5.1.2-1) */
#define RC_OK 0x00
#define RC_UNKNOWN 0x01
#define RC_SIZE 0x02
#define RC_INVALID 0x04
#define RC_BLOCK_ID 0x07
#define RC_OP_MODE 0x12
#define RC_SIP_NUM 0x13
#define RC_SIP_NAI 0x14
#define RC_MIP_NUM 0x15
#define RC_MIP_NAI 0x16
#define RC_PAP_SS 0x17
#define RC_CHAP_SS 0x18
#define RC_AAA_SS 0x19
#define RC_HA_SS 0x1A
#define RC_AAA_ALG 0x1B
#define RC_HA_ALG 0x1C
#define RC_SIP_ACT 0x1D
#define RC_MIP_ACT 0x1E
#define RC_PAP_IDX 0x1F
#define RC_CHAP_IDX 0x20
#define RC_MIP_IDX 0x21
#define RC_HRPD_NAI 0x24
#define RC_HRPD_SS 0x25

/* Configuration block identifiers (table 3.5.8-1) */
enum {
	CFG_OPC,
	CFG_OPM,
	CFG_SIPCAP,
	CFG_MIPCAP,
	CFG_SIPUPP,
	CFG_MIPUPP,
	CFG_SIPSP,
	CFG_MIPSP,
	CFG_PAP,
	CFG_CHAP,
	CFG_MIPSS,
	CFG_HRPDCAP,
	CFG_HRPDUPP,
	CFG_HRPDSS,
	CFG_AKA,
	CFG_MILENAGE,
};

/* Download block identifiers (table 4.5.7-1) */
enum {
	DL_OPM = 0x00,
	DL_SIPUPP = 0x01,
	DL_MIPUPP = 0x02,
	DL_SIPSP = 0x06,
	DL_MIPSP = 0x07,
	DL_PAP = 0x08,
	DL_CHAP = 0x09,
	DL_MIPSS = 0x0A,
	DL_HRPDUPP = 0x0B,
	DL_HRPDSS = 0x0C,
	DL_MILENAGE = 0x0D,
};

#define MAX_DL 16
#define BLOCK_MAX 253

/* downloads waiting for COMMIT, in the order received */
struct ss_csim_3gpd {
	struct {
		uint8_t block, len, data[BLOCK_MAX];
	} dl[MAX_DL];
	unsigned int n;
};

/* COMPUTE IP AUTHENTICATION: the Mobile IP sequence (C.S0023 4.8.1) */
struct ss_csim_ipauth {
	enum { MIP_IDLE, MIP_HA, MIP_HA_DONE, MIP_RRQ, MIP_RRQ_DONE } state;
	uint8_t ss[31], ss_len;
	struct ss_md5_ctx md5;
	uint8_t rrq_hash[SS_MD5_LEN];
};

/* ------------------------------------------------------------------------
 * Bits, most significant first
 * ---------------------------------------------------------------------- */

struct bits {
	uint8_t *b;
	size_t len, pos;
	bool err;
};

static uint32_t get(struct bits *r, unsigned int n)
{
	uint32_t v = 0;

	while (n--) {
		if (r->pos >= 8 * r->len) {
			r->err = true;
			return 0;
		}
		v = v << 1 | ((r->b[r->pos / 8] >> (7 - r->pos % 8)) & 1);
		r->pos++;
	}
	return v;
}

static void get_bytes(struct bits *r, uint8_t *out, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		out[i] = (uint8_t)get(r, 8);
}

static void put(struct bits *w, uint32_t v, unsigned int n)
{
	while (n--) {
		if (w->pos >= 8 * w->len) {
			w->err = true;
			return;
		}
		if ((v >> n) & 1)
			w->b[w->pos / 8] |= (uint8_t)(0x80u >> (w->pos % 8));
		w->pos++;
	}
}

static void put_bytes(struct bits *w, const uint8_t *v, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		put(w, v[i], 8);
}

/* The block ends at the next octet; nothing more in it */
static bool ends(const struct bits *r)
{
	return !r->err && (r->pos + 7) / 8 == r->len;
}

/* ------------------------------------------------------------------------
 * NAI tables of the user profiles and the shared secrets
 * ---------------------------------------------------------------------- */

struct entry {
	bool used;
	uint8_t nai_len, nai[255];
	uint8_t auth;
	/* Mobile IP */
	uint8_t t_bit, aaa_alg, ha_alg;
	bool aaa_spi_ind, ha_spi_ind;
	uint32_t home, pha, sha, aaa_spi, ha_spi;
	/* shared secrets: PAP, CHAP or MN-AAA; MN-HA */
	uint8_t ss_len, ss[31], ss2_len, ss2[31];
};

struct table {
	/* Mobile IP: the retry information */
	bool retry;
	uint8_t max_retry, first_timeout, rereg;
	struct entry e[16];
};

enum kind { K_SIPUPP, K_MIPUPP, K_SS, K_MIPSS };

/* The entries of a block into t (those of the same index replaced); the
 * indices in the order of the block into idx */
static bool parse_table(enum kind k, uint8_t *data, size_t len, struct table *t, uint8_t idx[16], unsigned int *count)
{
	struct bits r = { .b = data, .len = len };
	unsigned int n, i;

	if (k == K_MIPUPP) {
		t->retry = get(&r, 1) != 0;
		if (t->retry) {
			t->max_retry = (uint8_t)get(&r, 2);
			t->first_timeout = (uint8_t)get(&r, 3);
			t->rereg = (uint8_t)get(&r, 6);
		}
	}
	n = get(&r, 4);
	for (i = 0; i < n && !r.err; i++) {
		uint8_t x = (uint8_t)get(&r, 4);
		struct entry *e = &t->e[x];

		memset(e, 0, sizeof(*e));
		e->used = true;
		idx[i] = x;
		if (k == K_SIPUPP || k == K_MIPUPP) {
			e->nai_len = (uint8_t)get(&r, 8);
			get_bytes(&r, e->nai, e->nai_len);
		}
		if (k == K_SIPUPP) {
			e->auth = (uint8_t)get(&r, 4);
		} else if (k == K_MIPUPP) {
			e->t_bit = (uint8_t)get(&r, 1);
			e->home = get(&r, 32);
			e->pha = get(&r, 32);
			e->sha = get(&r, 32);
			e->aaa_alg = (uint8_t)get(&r, 4);
			e->aaa_spi_ind = get(&r, 1) != 0;
			if (e->aaa_spi_ind)
				e->aaa_spi = get(&r, 32);
			e->ha_alg = (uint8_t)get(&r, 4);
			e->ha_spi_ind = get(&r, 1) != 0;
			if (e->ha_spi_ind)
				e->ha_spi = get(&r, 32);
		} else {
			e->ss_len = (uint8_t)get(&r, 5);
			get_bytes(&r, e->ss, e->ss_len);
			if (k == K_MIPSS) {
				e->ss2_len = (uint8_t)get(&r, 5);
				get_bytes(&r, e->ss2, e->ss2_len);
			}
		}
	}
	*count = n;
	return ends(&r);
}

/* A block of all the entries in use, by index; its length or -1 */
static int encode_table(enum kind k, const struct table *t, uint8_t *out, size_t cap)
{
	struct bits w = { .b = out, .len = cap };
	unsigned int i, n = 0;

	memset(out, 0, cap);
	if (k == K_MIPUPP) {
		put(&w, t->retry, 1);
		if (t->retry) {
			put(&w, t->max_retry, 2);
			put(&w, t->first_timeout, 3);
			put(&w, t->rereg, 6);
		}
	}
	for (i = 0; i < 16; i++)
		n += t->e[i].used;
	put(&w, n, 4);
	for (i = 0; i < 16; i++) {
		const struct entry *e = &t->e[i];

		if (!e->used)
			continue;
		put(&w, i, 4);
		if (k == K_SIPUPP || k == K_MIPUPP) {
			put(&w, e->nai_len, 8);
			put_bytes(&w, e->nai, e->nai_len);
		}
		if (k == K_SIPUPP) {
			put(&w, e->auth, 4);
		} else if (k == K_MIPUPP) {
			put(&w, e->t_bit, 1);
			put(&w, e->home, 32);
			put(&w, e->pha, 32);
			put(&w, e->sha, 32);
			put(&w, e->aaa_alg, 4);
			put(&w, e->aaa_spi_ind, 1);
			if (e->aaa_spi_ind)
				put(&w, e->aaa_spi, 32);
			put(&w, e->ha_alg, 4);
			put(&w, e->ha_spi_ind, 1);
			if (e->ha_spi_ind)
				put(&w, e->ha_spi, 32);
		} else {
			put(&w, e->ss_len, 5);
			put_bytes(&w, e->ss, e->ss_len);
			if (k == K_MIPSS) {
				put(&w, e->ss2_len, 5);
				put_bytes(&w, e->ss2, e->ss2_len);
			}
		}
	}
	return w.err ? -1 : (int)((w.pos + 7) / 8);
}

/* The table of an EF with a length byte (empty if the EF has none) */
static int table_from_ef(const struct ss_lchan *lchan, uint16_t fid, enum kind k, struct table *t)
{
	uint8_t buf[1 + 255], idx[16];
	unsigned int n;
	int len;

	memset(t, 0, sizeof(*t));
	len = ss_csim_ef_read(lchan, false, fid, buf, sizeof(buf));
	if (len < 1)
		return -1;
	if (buf[0] == 0 || buf[0] == 0xFF || buf[0] > len - 1)
		return 0;
	return parse_table(k, buf + 1, buf[0], t, idx, &n) ? 0 : -1;
}

static int table_to_ef(const struct ss_lchan *lchan, uint16_t fid, enum kind k, const struct table *t)
{
	uint8_t buf[1 + 255];
	int len = encode_table(k, t, buf + 1, 255), size = ss_csim_ef_size(lchan, fid);

	if (len < 0 || size < 1 + len)
		return -1;
	buf[0] = (uint8_t)len;
	/* the rest of the EF cleared */
	if (size > 1 + len) {
		uint8_t zero[64] = { 0 };
		int off;

		for (off = 1 + len; off < size; off += (int)sizeof(zero))
			if (ss_csim_ef_write(lchan, false, fid, (size_t)off, zero,
					     (size_t)(size - off) < sizeof(zero) ? (size_t)(size - off) :
										   sizeof(zero)) < 0)
				return -1;
	}
	return ss_csim_ef_write(lchan, false, fid, 0, buf, 1 + (size_t)len);
}

/* The secrets of 3F00/A01A as a table: CHAP (MN-AAA and MN-HA for mip) */
static int table_from_secrets(const struct ss_lchan *lchan, bool mip, struct table *t)
{
	uint8_t *pd = SS_ALLOC_N(PD_LEN);
	unsigned int i;
	int rc = -1;

	memset(t, 0, sizeof(*t));
	if (!pd)
		return -1;
	if (ss_csim_ef_read(lchan, true, PD_FID, pd, PD_LEN) != PD_LEN)
		goto out;
	for (i = 0; i < 16; i++) {
		const uint8_t *a = pd + (mip ? PD_MIP_AAA : PD_SIP_CHAP) + ENTRY * i, *h = pd + PD_MIP_HA + ENTRY * i;

		if (a[0] > 31)
			continue;
		t->e[i].used = true;
		t->e[i].ss_len = a[0];
		memcpy(t->e[i].ss, a + 1, a[0]);
		if (mip && h[0] <= 31) {
			t->e[i].ss2_len = h[0];
			memcpy(t->e[i].ss2, h + 1, h[0]);
		}
	}
	rc = 0;
out:
	ss_memzero(pd, PD_LEN);
	SS_FREE(pd);
	return rc;
}

static int table_to_secrets(const struct ss_lchan *lchan, bool mip, const struct table *t)
{
	uint8_t e[ENTRY];
	unsigned int i;
	int rc = 0;

	for (i = 0; i < 16 && rc == 0; i++) {
		if (!t->e[i].used)
			continue;
		memset(e, 0, sizeof(e));
		e[0] = t->e[i].ss_len;
		memcpy(e + 1, t->e[i].ss, t->e[i].ss_len);
		rc = ss_csim_ef_write(lchan, true, PD_FID, (mip ? PD_MIP_AAA : PD_SIP_CHAP) + ENTRY * i, e, ENTRY);
		if (rc == 0 && mip) {
			memset(e, 0, sizeof(e));
			e[0] = t->e[i].ss2_len;
			memcpy(e + 1, t->e[i].ss2, t->e[i].ss2_len);
			rc = ss_csim_ef_write(lchan, true, PD_FID, PD_MIP_HA + ENTRY * i, e, ENTRY);
		}
	}
	ss_memzero(e, sizeof(e));
	return rc;
}

/* ------------------------------------------------------------------------
 * Capabilities
 * ---------------------------------------------------------------------- */

struct caps {
	/* Simple IP, Mobile IP, HRPD */
	uint8_t sip_num, sip_nai, sip_ss, sip_alg;
	uint8_t mip_num, mip_nai, mip_aaa_ss, mip_aaa_alg, mip_ha_ss, mip_ha_alg;
	uint8_t hrpd_nai, hrpd_ss;
};

static void caps_read(const struct ss_lchan *lchan, struct caps *c)
{
	uint8_t b[5] = { 0 };
	struct bits r = { .b = b, .len = sizeof(b) };

	memset(c, 0, sizeof(*c));
	if (ss_csim_ef_read(lchan, false, EF_SIPCAP, b, 4) == 4) {
		c->sip_num = (uint8_t)get(&r, 4);
		c->sip_nai = (uint8_t)get(&r, 8);
		c->sip_ss = (uint8_t)get(&r, 5);
		c->sip_alg = (uint8_t)get(&r, 8);
	}
	memset(b, 0, sizeof(b));
	r.pos = 0;
	if (ss_csim_ef_read(lchan, false, EF_MIPCAP, b, 5) == 5) {
		c->mip_num = (uint8_t)get(&r, 4);
		c->mip_nai = (uint8_t)get(&r, 8);
		c->mip_aaa_ss = (uint8_t)get(&r, 5);
		c->mip_aaa_alg = (uint8_t)get(&r, 8);
		c->mip_ha_ss = (uint8_t)get(&r, 5);
		c->mip_ha_alg = (uint8_t)get(&r, 8);
	}
	memset(b, 0, sizeof(b));
	r.pos = 0;
	if (ss_csim_ef_read(lchan, false, EF_HRPDCAP, b, 3) == 3) {
		c->hrpd_nai = (uint8_t)get(&r, 8);
		c->hrpd_ss = (uint8_t)get(&r, 5);
	}
}

/* ------------------------------------------------------------------------
 * 3GPD CONFIGURATION REQUEST
 * ---------------------------------------------------------------------- */

static bool secret_block(uint8_t block, bool download)
{
	if (download)
		return block == DL_PAP || block == DL_CHAP || block == DL_MIPSS || block == DL_HRPDSS ||
		       block == DL_MILENAGE;
	return block == CFG_PAP || block == CFG_CHAP || block == CFG_MIPSS || block == CFG_HRPDSS ||
	       block == CFG_MILENAGE;
}

/* The bytes of an EF with a length byte */
static int ef_block(const struct ss_lchan *lchan, uint16_t fid, uint8_t *out)
{
	uint8_t buf[1 + 255];
	int len = ss_csim_ef_read(lchan, false, fid, buf, sizeof(buf));

	if (len < 1 || buf[0] == 0xFF || buf[0] > len - 1)
		return -1;
	memcpy(out, buf + 1, buf[0]);
	return buf[0];
}

/* A configuration block; its length, or -1 for one the card does not have */
static int config_block(const struct ss_lchan *lchan, uint8_t block, uint8_t *out)
{
	struct table *t;
	uint8_t b[17] = { 0 };
	int len = -1;

	switch (block) {
	case CFG_OPC:
		/* EF.ME3GPDOPC b1 Simple IP, b2 Mobile IP, b3 the fallback; the
		 * block's bitmap from its first bit */
		if (ss_csim_ef_read(lchan, false, EF_ME3GPDOPC, b, 1) != 1)
			return -1;
		out[0] = (uint8_t)((b[0] & 1) << 7 | (b[0] & 2) << 5 | (b[0] & 4) << 3);
		return 1;
	case CFG_OPM:
		if (ss_csim_ef_read(lchan, false, EF_3GPDOPM, b, 1) != 1)
			return -1;
		out[0] = (uint8_t)((b[0] & 3) << 6);
		return 1;
	case CFG_SIPCAP:
		return ss_csim_ef_read(lchan, false, EF_SIPCAP, out, 4) == 4 ? 4 : -1;
	case CFG_MIPCAP:
		return ss_csim_ef_read(lchan, false, EF_MIPCAP, out, 5) == 5 ? 5 : -1;
	case CFG_HRPDCAP:
		return ss_csim_ef_read(lchan, false, EF_HRPDCAP, out, 3) == 3 ? 3 : -1;
	case CFG_SIPUPP:
		return ef_block(lchan, EF_SIPUPP, out);
	case CFG_MIPUPP:
		return ef_block(lchan, EF_MIPUPP, out);
	case CFG_PAP:
		return ef_block(lchan, EF_SIPPAPSS, out);
	case CFG_HRPDUPP:
		return ef_block(lchan, EF_HRPDUPP, out);
	case CFG_SIPSP:
		return ss_csim_ef_read(lchan, false, EF_SIPSP, out, 1) == 1 ? 1 : -1;
	case CFG_MIPSP:
		/* ACT_NAI_ENTRY_INDEX, NUM_ADD_ACT_NAI and the indices */
		if (ss_csim_ef_read(lchan, false, EF_MIPSP, out, 1) != 1)
			return -1;
		len = (int)(8 + 4 * (out[0] & 0x0F) + 7) / 8;
		return ss_csim_ef_read(lchan, false, EF_MIPSP, out, (size_t)len) == len ? len : -1;
	case CFG_CHAP:
	case CFG_MIPSS:
		t = SS_ALLOC(struct table);
		if (!t)
			return -1;
		if (table_from_secrets(lchan, block == CFG_MIPSS, t) == 0)
			len = encode_table(block == CFG_MIPSS ? K_MIPSS : K_SS, t, out, BLOCK_MAX);
		ss_memzero(t, sizeof(*t));
		SS_FREE(t);
		return len;
	case CFG_HRPDSS:
	case CFG_MILENAGE: {
		uint8_t *pd = SS_ALLOC_N(PD_LEN);
		struct bits w = { .b = out, .len = BLOCK_MAX };

		if (!pd)
			return -1;
		if (ss_csim_ef_read(lchan, true, PD_FID, pd, PD_LEN) == PD_LEN) {
			if (block == CFG_HRPDSS && pd[PD_HRPD] <= 31) {
				/* SS_LENGTH, SS, RESERVED */
				memset(out, 0, BLOCK_MAX);
				put(&w, pd[PD_HRPD], 5);
				put_bytes(&w, pd + PD_HRPD + 1, pd[PD_HRPD]);
				put(&w, 0, 3);
				len = (int)((w.pos + 7) / 8);
			} else if (block == CFG_MILENAGE && (pd[PD_OP_FLAGS] & 0x01)) {
				/* OP_PARAM_VALUE, OP_PARAM_TYPE */
				memcpy(out, pd + PD_OP, 16);
				out[16] = (pd[PD_OP_FLAGS] & 0x02) ? 0x80 : 0x00;
				len = 17;
			}
		}
		ss_memzero(pd, PD_LEN);
		SS_FREE(pd);
		return len;
	}
	case CFG_AKA:
		/* the CSIM runs no eHRPD AKA of its own */
		out[0] = 0x00;
		return 1;
	default:
		return -1;
	}
}

int ss_csim_3gpd_configuration(struct ss_apdu *apdu, struct ss_csim_otasp *o)
{
	const uint8_t block = apdu->cmd[0];
	uint8_t *rsp = apdu->rsp;
	int len = 0, sw;

	if (secret_block(block, false) && !ss_csim_otasp_sm(o))
		return SS_SW_ERR_SECURITY_STATUS;
	rsp[0] = block;
	rsp[1] = 0;
	if (ss_csim_otasp_locked(o, apdu->lchan)) {
		rsp[2] = 0x0A;
	} else if ((len = config_block(apdu->lchan, block, rsp + 3)) < 0) {
		rsp[2] = RC_BLOCK_ID;
		len = 0;
	} else {
		rsp[1] = (uint8_t)len;
		rsp[2] = RC_OK;
		sw = ss_csim_otasp_crypt(o, block, false, rsp + 3, (size_t)len);
		if (sw)
			return sw;
	}
	apdu->rsp_len = 3 + (size_t)len;
	return 0;
}

/* ------------------------------------------------------------------------
 * 3GPD DOWNLOAD REQUEST
 * ---------------------------------------------------------------------- */

static uint8_t check_download(const struct ss_lchan *lchan, uint8_t block, uint8_t *d, size_t len)
{
	struct table *t;
	struct caps c;
	uint8_t idx[16], rc = RC_OK, v;
	unsigned int n, i;
	enum kind k;

	caps_read(lchan, &c);
	switch (block) {
	case DL_OPM:
		if (len != 1)
			return RC_SIZE;
		/* the mode against EF.ME3GPDOPC (b1 Simple IP, b2 Mobile IP, b3
		 * Mobile IP with the fallback) */
		v = d[0] >> 6;
		if (v == 3)
			return RC_INVALID;
		{
			uint8_t opc = 0;

			if (ss_csim_ef_read(lchan, false, EF_ME3GPDOPC, &opc, 1) != 1)
				opc = 0;
			return (opc >> (v == 0 ? 0 : v == 1 ? 2 : 1)) & 1 ? RC_OK : RC_OP_MODE;
		}
	case DL_SIPSP:
		if (len != 1)
			return RC_SIZE;
		return (d[0] >> 4) < c.sip_num ? RC_OK : RC_SIP_ACT;
	case DL_MIPSP:
		if (!len || len != (8 + 4u * (d[0] & 0x0F) + 7) / 8)
			return RC_SIZE;
		if ((d[0] >> 4) >= c.mip_num)
			return RC_MIP_ACT;
		for (i = 0; i < (d[0] & 0x0Fu); i++)
			if (((d[1 + i / 2] >> (i % 2 ? 0 : 4)) & 0x0F) >= c.mip_num)
				return RC_MIP_ACT;
		return RC_OK;
	case DL_HRPDUPP: {
		/* NAI_LENGTH, NAI, AUTH_ALGORITHM, RESERVED */
		if (!len || len != 2u + d[0])
			return RC_SIZE;
		return d[0] > c.hrpd_nai ? RC_HRPD_NAI : RC_OK;
	}
	case DL_HRPDSS:
		/* SS_LENGTH, SS, RESERVED */
		if (!len || len != 1u + (d[0] >> 3))
			return RC_SIZE;
		return (d[0] >> 3) > c.hrpd_ss ? RC_HRPD_SS : RC_OK;
	case DL_MILENAGE:
		return len == 17 ? RC_OK : RC_SIZE;
	case DL_SIPUPP:
	case DL_MIPUPP:
	case DL_PAP:
	case DL_CHAP:
	case DL_MIPSS:
		break;
	default:
		return RC_BLOCK_ID;
	}
	k = block == DL_SIPUPP ? K_SIPUPP : block == DL_MIPUPP ? K_MIPUPP : block == DL_MIPSS ? K_MIPSS : K_SS;
	t = SS_ALLOC(struct table);
	if (!t)
		return RC_UNKNOWN;
	memset(t, 0, sizeof(*t));
	if (!parse_table(k, d, len, t, idx, &n)) {
		rc = RC_SIZE;
		goto out;
	}
	for (i = 0; i < n && rc == RC_OK; i++) {
		const struct entry *e = &t->e[idx[i]];

		switch (block) {
		case DL_SIPUPP:
			if (n > c.sip_num || idx[i] >= c.sip_num)
				rc = RC_SIP_NUM;
			else if (e->nai_len > c.sip_nai)
				rc = RC_SIP_NAI;
			else if (e->auth > 3)
				rc = RC_INVALID;
			break;
		case DL_MIPUPP:
			if (n > c.mip_num || idx[i] >= c.mip_num)
				rc = RC_MIP_NUM;
			else if (e->nai_len > c.mip_nai)
				rc = RC_MIP_NAI;
			/* algorithm 1, MD5: the first bit of the bitmap */
			else if (e->aaa_alg > 1 || (e->aaa_alg == 1 && !(c.mip_aaa_alg & 0x80)))
				rc = RC_AAA_ALG;
			else if (e->ha_alg > 1 || (e->ha_alg == 1 && !(c.mip_ha_alg & 0x80)))
				rc = RC_HA_ALG;
			break;
		case DL_PAP:
			if (idx[i] >= c.sip_num)
				rc = RC_PAP_IDX;
			else if (e->ss_len > c.sip_ss)
				rc = RC_PAP_SS;
			break;
		case DL_CHAP:
			if (idx[i] >= c.sip_num)
				rc = RC_CHAP_IDX;
			else if (e->ss_len > c.sip_ss)
				rc = RC_CHAP_SS;
			break;
		default:
			if (idx[i] >= c.mip_num)
				rc = RC_MIP_IDX;
			else if (e->ss_len > c.mip_aaa_ss)
				rc = RC_AAA_SS;
			else if (e->ss2_len > c.mip_ha_ss)
				rc = RC_HA_SS;
		}
	}
out:
	ss_memzero(t, sizeof(*t));
	SS_FREE(t);
	return rc;
}

int ss_csim_3gpd_download(struct ss_apdu *apdu, struct ss_csim_otasp *o, struct ss_csim_3gpd **pd, uint8_t block,
			  uint8_t *data, size_t len)
{
	uint8_t rc;

	if (secret_block(block, true) && !ss_csim_otasp_sm(o))
		return SS_SW_ERR_SECURITY_STATUS;
	rc = check_download(apdu->lchan, block, data, len);
	if (rc == RC_OK) {
		if (!*pd) {
			*pd = SS_ALLOC(struct ss_csim_3gpd);
			if (!*pd)
				return SS_SW_ERR_MEMORY;
			memset(*pd, 0, sizeof(**pd));
		}
		if ((*pd)->n >= MAX_DL) {
			rc = RC_UNKNOWN;
		} else {
			(*pd)->dl[(*pd)->n].block = block;
			(*pd)->dl[(*pd)->n].len = (uint8_t)len;
			memcpy((*pd)->dl[(*pd)->n].data, data, len);
			(*pd)->n++;
		}
	}
	apdu->rsp[0] = block;
	apdu->rsp[1] = rc;
	apdu->rsp_len = 2;
	return 0;
}

/* The downloads into the EFs and the secrets (COMMIT) */
int ss_csim_3gpd_commit(const struct ss_lchan *lchan, struct ss_csim_3gpd *pd)
{
	struct table *t;
	unsigned int i, n;
	uint8_t idx[16], v;
	int rc = 0;

	if (!pd || !pd->n)
		return 0;
	t = SS_ALLOC(struct table);
	if (!t)
		return -1;
	for (i = 0; i < pd->n && rc == 0; i++) {
		uint8_t *d = pd->dl[i].data;
		size_t len = pd->dl[i].len;

		switch (pd->dl[i].block) {
		case DL_OPM:
			v = d[0] >> 6;
			rc = ss_csim_ef_write(lchan, false, EF_3GPDOPM, 0, &v, 1);
			break;
		case DL_SIPSP:
			rc = ss_csim_ef_write(lchan, false, EF_SIPSP, 0, d, 1);
			break;
		case DL_MIPSP:
			rc = ss_csim_ef_size(lchan, EF_MIPSP) < (int)len ?
				     -1 :
				     ss_csim_ef_write(lchan, false, EF_MIPSP, 0, d, len);
			break;
		case DL_HRPDUPP: {
			uint8_t b[1 + BLOCK_MAX];

			b[0] = (uint8_t)len;
			memcpy(b + 1, d, len);
			rc = ss_csim_ef_size(lchan, EF_HRPDUPP) < (int)(1 + len) ?
				     -1 :
				     ss_csim_ef_write(lchan, false, EF_HRPDUPP, 0, b, 1 + len);
			break;
		}
		case DL_HRPDSS: {
			uint8_t e[ENTRY] = { 0 };

			e[0] = d[0] >> 3;
			{
				struct bits r = { .b = d, .len = len };

				get(&r, 5);
				get_bytes(&r, e + 1, e[0]);
			}
			rc = ss_csim_ef_write(lchan, true, PD_FID, PD_HRPD, e, ENTRY);
			ss_memzero(e, sizeof(e));
			break;
		}
		case DL_MILENAGE: {
			uint8_t f = (uint8_t)(0x01 | ((d[16] & 0x80) ? 0x02 : 0x00));

			rc = ss_csim_ef_write(lchan, true, PD_FID, PD_OP, d, 16);
			if (rc == 0)
				rc = ss_csim_ef_write(lchan, true, PD_FID, PD_OP_FLAGS, &f, 1);
			break;
		}
		case DL_SIPUPP:
		case DL_MIPUPP:
		case DL_PAP: {
			const uint16_t fid = pd->dl[i].block == DL_SIPUPP ? EF_SIPUPP :
					     pd->dl[i].block == DL_MIPUPP ? EF_MIPUPP :
									    EF_SIPPAPSS;
			const enum kind k = pd->dl[i].block == DL_SIPUPP ? K_SIPUPP :
					    pd->dl[i].block == DL_MIPUPP ? K_MIPUPP :
									   K_SS;
			struct table old;
			bool retry;

			rc = table_from_ef(lchan, fid, k, t);
			if (rc < 0)
				break;
			/* the retry information of the EF unless the block has one */
			old.retry = t->retry;
			old.max_retry = t->max_retry;
			old.first_timeout = t->first_timeout;
			old.rereg = t->rereg;
			parse_table(k, d, len, t, idx, &n);
			retry = k == K_MIPUPP && (d[0] & 0x80);
			if (k == K_MIPUPP && !retry) {
				t->retry = old.retry;
				t->max_retry = old.max_retry;
				t->first_timeout = old.first_timeout;
				t->rereg = old.rereg;
			}
			rc = table_to_ef(lchan, fid, k, t);
			break;
		}
		default:
			/* CHAP, Mobile IP shared secrets */
			rc = table_from_secrets(lchan, pd->dl[i].block == DL_MIPSS, t);
			if (rc < 0)
				break;
			parse_table(pd->dl[i].block == DL_MIPSS ? K_MIPSS : K_SS, d, len, t, idx, &n);
			rc = table_to_secrets(lchan, pd->dl[i].block == DL_MIPSS, t);
		}
	}
	ss_memzero(t, sizeof(*t));
	SS_FREE(t);
	return rc < 0 ? -1 : 0;
}

void ss_csim_3gpd_free(struct ss_csim_3gpd **pd)
{
	if (!*pd)
		return;
	ss_memzero(*pd, sizeof(**pd));
	SS_FREE(*pd);
	*pd = NULL;
}

/* ------------------------------------------------------------------------
 * COMPUTE IP AUTHENTICATION (C.S0023 4.8.1)
 * ---------------------------------------------------------------------- */

void ss_csim_ipauth_free(struct ss_csim_ipauth **ia)
{
	if (!*ia)
		return;
	ss_memzero(*ia, sizeof(**ia));
	SS_FREE(*ia);
	*ia = NULL;
}

/* A shared secret of 3F00/A01A: Simple IP CHAP, MN-AAA, MN-HA (an index) or
 * HRPD; its length or -1 if there is none */
static int secret(const struct ss_lchan *lchan, size_t base, uint8_t nai, uint8_t ss[31])
{
	uint8_t e[ENTRY], *pd = SS_ALLOC_N(PD_LEN);
	int rc = -1;

	if (!pd)
		return -1;
	if (ss_csim_ef_read(lchan, true, PD_FID, pd, PD_LEN) == PD_LEN) {
		memcpy(e, pd + base + ENTRY * nai, ENTRY);
		if (e[0] <= 31) {
			memcpy(ss, e + 1, e[0]);
			rc = e[0];
		}
	}
	ss_memzero(e, sizeof(e));
	ss_memzero(pd, PD_LEN);
	SS_FREE(pd);
	return rc;
}

static bool csim_service(const struct ss_lchan *lchan, unsigned int n)
{
	uint8_t st[16];
	int len = ss_csim_ef_read(lchan, false, EF_CSIM_ST, st, sizeof(st));

	return len > 0 && (n - 1) / 8 < (unsigned int)len && ((st[(n - 1) / 8] >> ((n - 1) % 8)) & 1);
}

/* MD5 of a, the secret, b */
static void md5_3(uint8_t out[SS_MD5_LEN], const uint8_t *a, size_t a_len, const uint8_t *ss, size_t ss_len,
		  const uint8_t *b, size_t b_len)
{
	struct ss_md5_ctx ctx;

	ss_md5_init(&ctx);
	ss_md5_update(&ctx, a, a_len);
	ss_md5_update(&ctx, ss, ss_len);
	ss_md5_update(&ctx, b, b_len);
	ss_md5_final(&ctx, out);
}

/* P1 '01' (MN-HA authenticator): the last block answers; P1 '02' (MIP-RRQ
 * hash): no answer */
enum ss_command_case ss_csim_ip_auth_case(const struct ss_apdu *apdu)
{
	if (apdu->hdr.p1 == 0x02 || (apdu->hdr.p1 == 0x01 && apdu->hdr.p2 < 0x02))
		return SS_COMMAND_CASE_3;
	return SS_COMMAND_CASE_4;
}

int ss_csim_cmd_compute_ip_auth(struct ss_apdu *apdu)
{
	struct ss_csim *c = ss_csim_start(apdu);
	struct ss_csim_ipauth *ia;
	const uint8_t *d = apdu->cmd;
	uint8_t ss[31];
	int n, sw = 0;
	bool first, last;

	if (!c)
		return 0;
	if (!c->ipauth) {
		c->ipauth = SS_ALLOC(struct ss_csim_ipauth);
		if (!c->ipauth)
			return SS_SW_ERR_MEMORY;
		memset(c->ipauth, 0, sizeof(*c->ipauth));
	}
	ia = c->ipauth;
	switch (apdu->hdr.p1) {
	case 0x00:
	case 0x04:
		/* CHAP of Simple IP, HRPD access authentication: CHAP_ID, the
		 * NAI entry for Simple IP, the challenge */
		if (apdu->hdr.p2 != 0x00)
			return SS_SW_ERR_P1P2;
		if (apdu->lc < (apdu->hdr.p1 ? 1u : 2u))
			return SS_SW_ERR_LENGTH;
		if (!csim_service(apdu->lchan, apdu->hdr.p1 ? SERVICE_HRPD : SERVICE_SIP))
			return SS_SW_ERR_CONDITIONS;
		n = apdu->hdr.p1 ? secret(apdu->lchan, PD_HRPD, 0, ss) :
				   secret(apdu->lchan, PD_SIP_CHAP, d[1] & 0x0F, ss);
		if (n < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		md5_3(apdu->rsp, d, 1, ss, (size_t)n, d + (apdu->hdr.p1 ? 1 : 2), apdu->lc - (apdu->hdr.p1 ? 1 : 2));
		apdu->rsp_len = SS_MD5_LEN;
		break;
	case 0x01:
	case 0x02:
		/* MN-HA authenticator, MIP-RRQ hash: P2 '00' first block, '01'
		 * next, '02' single, '03' last */
		if (apdu->hdr.p2 > 0x03)
			return SS_SW_ERR_P1P2;
		if (!csim_service(apdu->lchan, SERVICE_MIP))
			return SS_SW_ERR_CONDITIONS;
		first = apdu->hdr.p2 == 0x00 || apdu->hdr.p2 == 0x02;
		last = apdu->hdr.p2 >= 0x02;
		if (apdu->hdr.p1 == 0x01) {
			if (first) {
				if (!apdu->lc)
					return SS_SW_ERR_LENGTH;
				n = secret(apdu->lchan, PD_MIP_HA, d[0] & 0x0F, ia->ss);
				if (n < 0) {
					ia->state = MIP_IDLE;
					return SS_SW_ERR_REF_NOT_FOUND;
				}
				ia->ss_len = (uint8_t)n;
				ss_md5_init(&ia->md5);
				ss_md5_update(&ia->md5, ia->ss, ia->ss_len);
				ss_md5_update(&ia->md5, d + 1, apdu->lc - 1);
			} else if (ia->state != MIP_HA) {
				ia->state = MIP_IDLE;
				return SS_SW_ERR_OUT_OF_SEQUENCE;
			} else {
				ss_md5_update(&ia->md5, d, apdu->lc);
			}
			ia->state = MIP_HA;
			if (last) {
				ss_md5_update(&ia->md5, ia->ss, ia->ss_len);
				ss_md5_final(&ia->md5, apdu->rsp);
				apdu->rsp_len = SS_MD5_LEN;
				ia->state = MIP_HA_DONE;
			}
			break;
		}
		/* the MIP-RRQ hash after the MN-HA authenticator */
		if ((first && ia->state != MIP_HA_DONE && ia->state != MIP_RRQ_DONE) ||
		    (!first && ia->state != MIP_RRQ)) {
			ia->state = MIP_IDLE;
			return SS_SW_ERR_OUT_OF_SEQUENCE;
		}
		if (last && apdu->lc < 8)
			return SS_SW_ERR_LENGTH;
		if (first)
			ss_md5_init(&ia->md5);
		ss_md5_update(&ia->md5, d, apdu->lc);
		ia->state = MIP_RRQ;
		if (last) {
			ss_md5_final(&ia->md5, ia->rrq_hash);
			ia->state = MIP_RRQ_DONE;
		}
		break;
	case 0x03: {
		/* MN-AAA authenticator after the hash: MD5 of the highest-order
		 * byte of the challenge, MN-AAA SS, the hash, the least
		 * significant bytes of the challenge (237 at most) */
		size_t clen;

		if (apdu->hdr.p2 != 0x00)
			return SS_SW_ERR_P1P2;
		if (apdu->lc < 2 || apdu->lc > 239)
			return SS_SW_ERR_LENGTH;
		if (!csim_service(apdu->lchan, SERVICE_MIP))
			return SS_SW_ERR_CONDITIONS;
		if (ia->state != MIP_RRQ_DONE) {
			ia->state = MIP_IDLE;
			return SS_SW_ERR_OUT_OF_SEQUENCE;
		}
		n = secret(apdu->lchan, PD_MIP_AAA, d[0] & 0x0F, ss);
		if (n < 0)
			return SS_SW_ERR_REF_NOT_FOUND;
		clen = apdu->lc - 1;
		{
			struct ss_md5_ctx ctx;

			ss_md5_init(&ctx);
			ss_md5_update(&ctx, d + 1, 1);
			ss_md5_update(&ctx, ss, (size_t)n);
			ss_md5_update(&ctx, ia->rrq_hash, SS_MD5_LEN);
			/* 238 bytes: the highest-order one and the last 237 */
			ss_md5_update(&ctx, d + 1 + (clen == 238), clen - (clen == 238));
			ss_md5_final(&ctx, apdu->rsp);
		}
		apdu->rsp_len = SS_MD5_LEN;
		ia->state = MIP_IDLE;
		break;
	}
	default:
		sw = SS_SW_ERR_P1P2;
	}
	ss_memzero(ss, sizeof(ss));
	return sw;
}
