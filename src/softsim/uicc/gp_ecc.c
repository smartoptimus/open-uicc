/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ECC curve parameters of GlobalPlatform keys (see gp_ecc.h). The loaded
 * sets are in the internal EF A02D: linear fixed, records of 128 bytes, four
 * records (SS_GP_EC_SET bytes) for each set: the length of the key
 * parameter reference ('FF' for a free set), the reference (2 bytes, a
 * reference of 1 byte in the first), then the components of table 11-72
 * ('B2' to 'B7'), each its key type, a length of 2 bytes and the value, up
 * to 'FF'.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_ecdsa.h"
#include "crypto/ss_sha256.h"
#include "fcp.h"
#include "fs.h"
#include "gp_ecc.h"
#include "sw.h"
#include "utils.h"

#define REC_LEN 128
#define RECS_PER_SET (SS_GP_EC_SET / REC_LEN)
#define OFF_LIST 3

/* the curves of table B-2 by key parameter reference '00' to '08', their
 * NamedParameterSpec identifiers (ss_curves.c) */
static const uint16_t gp_curves[] = { 4099, 4100, 4101, 8199, 8200, 8203, 8204, 8205, 8206 };

const uint8_t *ss_gp_comp(const uint8_t *list, size_t max, uint8_t t, size_t *len)
{
	size_t pos = 0;

	*len = 0;
	while (pos + 3 <= max && list[pos] != 0xFF) {
		size_t l = (size_t)list[pos + 1] << 8 | list[pos + 2];

		if (pos + 3 + l > max)
			return NULL;
		if (list[pos] == t) {
			*len = l;
			return list + pos + 3;
		}
		pos += 3 + l;
	}
	return NULL;
}

enum ss_gp_ec_ref ss_gp_ec_ref_kind(const uint8_t *ref, size_t len)
{
	if (len == 1) {
		if (ref[0] <= 0x08)
			return SS_GP_EC_REF_PRELOADED;
		if (ref[0] <= 0x3F)
			return SS_GP_EC_REF_RFU;
		if (ref[0] <= 0x5F)
			return SS_GP_EC_REF_GLOBAL;
		if (ref[0] <= 0x7F)
			return SS_GP_EC_REF_LOCAL;
		return SS_GP_EC_REF_INVALID;
	}
	/* b8 of the first byte tells a reference of 2 bytes */
	if (len == 2 && (ref[0] & 0x80)) {
		if (ref[0] <= 0xBF)
			return SS_GP_EC_REF_RFU;
		return ref[0] <= 0xDF ? SS_GP_EC_REF_GLOBAL : SS_GP_EC_REF_LOCAL;
	}
	return SS_GP_EC_REF_INVALID;
}

/* The sets of EF A02D: their number, -1 without the file */
static int set_count(struct ss_list *path)
{
	struct ss_file *file;

	if (ss_fs_select(path, SS_GP_EC_FID) < 0 || !(file = ss_get_file_from_path(path)) ||
	    file->fcp_file_descr->record_len != REC_LEN)
		return -1;
	return (int)(file->fcp_file_descr->number_of_records / RECS_PER_SET);
}

/* read (write false) or write set i */
static int set_io(struct ss_list *path, bool write, int i, uint8_t set[SS_GP_EC_SET])
{
	unsigned int r;

	for (r = 0; r < RECS_PER_SET; r++) {
		unsigned int nr = (unsigned int)i * RECS_PER_SET + r + 1;
		struct ss_buf *b = ss_fs_read_file_record(path, nr);
		bool ok = b && b->len == REC_LEN;

		if (ok && write)
			ok = ss_fs_write_file_record(path, nr, set + r * REC_LEN, REC_LEN) >= 0;
		else if (ok)
			memcpy(set + r * REC_LEN, b->data, REC_LEN);
		if (b)
			ss_buf_free(b);
		if (!ok)
			return -1;
	}
	return 0;
}

static bool set_is(const uint8_t set[SS_GP_EC_SET], const uint8_t *ref, size_t len)
{
	return set[0] == len && !memcmp(set + 1, ref, len);
}

/* The set of a reference: its index, -1 if none (set has it), -2 without
 * the file */
static int set_find(const uint8_t *ref, size_t len, uint8_t set[SS_GP_EC_SET])
{
	struct ss_list path;
	int n, i, rc = -1;

	ss_fs_init(&path);
	n = set_count(&path);
	if (n < 0)
		rc = -2;
	for (i = 0; i < n; i++) {
		if (set_io(&path, false, i, set) == 0 && set_is(set, ref, len)) {
			rc = i;
			break;
		}
	}
	ss_path_reset(&path);
	return rc;
}

/* The curve of own parameters in a list of components */
static bool curve_of(const uint8_t *list, size_t max, struct ss_curve *c)
{
	size_t al, bl, kl;
	const uint8_t *k;

	memset(c, 0, sizeof(*c));
	c->p = ss_gp_comp(list, max, SS_GP_KT_EC_P, &c->p_len);
	c->a = ss_gp_comp(list, max, SS_GP_KT_EC_A, &al);
	c->b = ss_gp_comp(list, max, SS_GP_KT_EC_B, &bl);
	c->g = ss_gp_comp(list, max, SS_GP_KT_EC_G, &c->g_len);
	c->n = ss_gp_comp(list, max, SS_GP_KT_EC_N, &c->n_len);
	k = ss_gp_comp(list, max, SS_GP_KT_EC_K, &kl);
	/* the components of the length of p (11.8.2.3.5), G uncompressed;
	 * the cofactor in the fewest bytes, here one */
	if (!c->p || !c->a || !c->b || !c->g || !c->n || !c->p_len || !(c->p[0]) || al != c->p_len || bl != c->p_len ||
	    c->g_len != 1 + 2 * c->p_len || c->g[0] != 0x04 || !c->n_len || !c->n[0] || (k && (kl != 1 || !k[0])))
		return false;
	c->h = k ? k[0] : 1;
	c->bits = (uint16_t)(8 * c->p_len);
	return true;
}

bool ss_gp_ec_curve(const uint8_t *list, size_t max, struct ss_curve *c, uint8_t set[SS_GP_EC_SET], bool *own)
{
	size_t rl, l;
	const uint8_t *ref = ss_gp_comp(list, max, SS_GP_KT_EC_REF, &rl);
	const struct ss_curve *named;
	uint8_t t;

	*own = false;
	if (!ref) {
		*own = true;
		return curve_of(list, max, c);
	}
	/* a reference and own parameters do not go together */
	for (t = SS_GP_KT_EC_P; t <= SS_GP_KT_EC_K; t++)
		if (ss_gp_comp(list, max, t, &l))
			return false;
	switch (ss_gp_ec_ref_kind(ref, rl)) {
	case SS_GP_EC_REF_PRELOADED:
		named = ss_curve_named(gp_curves[ref[0]]);
		if (!named)
			return false;
		*c = *named;
		return true;
	case SS_GP_EC_REF_GLOBAL:
	case SS_GP_EC_REF_LOCAL:
		return set_find(ref, rl, set) >= 0 && curve_of(set + OFF_LIST, SS_GP_EC_SET - OFF_LIST, c);
	default:
		return false;
	}
}

/* The random bases of the primality tests: SHA-256 over a seed of the card's
 * random source and a counter, one call of the source for each check */
struct check_rng {
	uint8_t seed[32];
	uint32_t ctr;
};

static int check_rng(void *arg, uint8_t *buf, size_t len)
{
	struct check_rng *r = arg;
	uint8_t in[36], h[SS_SHA256_LEN];

	while (len) {
		size_t n = len < sizeof(h) ? len : sizeof(h);

		memcpy(in, r->seed, sizeof(r->seed));
		in[32] = (uint8_t)(r->ctr >> 24);
		in[33] = (uint8_t)(r->ctr >> 16);
		in[34] = (uint8_t)(r->ctr >> 8);
		in[35] = (uint8_t)r->ctr;
		r->ctr++;
		ss_sha256(h, in, sizeof(in));
		memcpy(buf, h, n);
		buf += n;
		len -= n;
	}
	return 0;
}

bool ss_gp_ec_params_valid(const struct ss_curve *c)
{
	struct check_rng r;
	bool ok;

	memset(&r, 0, sizeof(r));
	if (ss_utils_random(r.seed, sizeof(r.seed)) != 0)
		return false;
	ok = ss_ecdsa_curve_valid(c, 256, check_rng, &r);
	ss_memzero(&r, sizeof(r));
	return ok;
}

enum ss_hash_alg ss_gp_ec_hash(const struct ss_curve *c)
{
	size_t order_len = ss_ecdsa_order_len(c);

	return order_len >= 64 ? SS_HASH_SHA512 : order_len >= 48 ? SS_HASH_SHA384 : SS_HASH_SHA256;
}

uint16_t ss_gp_ec_store(const uint8_t *list, size_t max, bool replace)
{
	static uint8_t set[SS_GP_EC_SET];
	struct ss_curve c;
	struct ss_list path;
	size_t rl, l, out = OFF_LIST;
	const uint8_t *ref = ss_gp_comp(list, max, SS_GP_KT_EC_REF, &rl), *v;
	enum ss_gp_ec_ref kind = ref ? ss_gp_ec_ref_kind(ref, rl) : SS_GP_EC_REF_INVALID;
	int i, n, found = -1, free_set = -1;
	uint16_t sw = SS_SW_ERR_DATA;
	uint8_t t;

	if (kind != SS_GP_EC_REF_GLOBAL && kind != SS_GP_EC_REF_LOCAL)
		return SS_SW_ERR_DATA;
	/* the parameters alone */
	if (ss_gp_comp(list, max, SS_GP_KT_EC_PUB, &l) || ss_gp_comp(list, max, SS_GP_KT_EC_PRIV, &l))
		return SS_SW_ERR_DATA;
	memset(set, 0xFF, sizeof(set));
	set[0] = (uint8_t)rl;
	memcpy(set + 1, ref, rl);
	for (t = SS_GP_KT_EC_P; t <= SS_GP_KT_EC_K; t++) {
		v = ss_gp_comp(list, max, t, &l);
		if (!v)
			continue;
		if (out + 3 + l >= sizeof(set))
			return SS_SW_ERR_DATA;
		set[out++] = t;
		set[out++] = (uint8_t)(l >> 8);
		set[out++] = (uint8_t)l;
		memcpy(set + out, v, l);
		out += l;
	}
	if (!curve_of(set + OFF_LIST, sizeof(set) - OFF_LIST, &c) || !ss_gp_ec_params_valid(&c))
		return SS_SW_ERR_DATA;

	ss_fs_init(&path);
	n = set_count(&path);
	if (n < 0) {
		sw = SS_SW_ERR_NO_SPACE;
		goto out;
	}
	for (i = 0; i < n; i++) {
		static uint8_t cur[SS_GP_EC_SET];

		if (set_io(&path, false, i, cur) < 0)
			goto out;
		if (set_is(cur, ref, rl))
			found = i;
		else if (cur[0] == 0xFF && free_set < 0)
			free_set = i;
	}
	if (replace ? found < 0 : found >= 0) {
		sw = replace ? SS_SW_ERR_REF_NOT_FOUND : SS_SW_ERR_DATA;
		goto out;
	}
	if (!replace && free_set < 0) {
		sw = SS_SW_ERR_NO_SPACE;
		goto out;
	}
	sw = set_io(&path, true, replace ? found : free_set, set) == 0 ? SS_SW_OK : SS_SW_ERR_MEMORY;
	if (sw == SS_SW_OK)
		SS_LOGP(SADMIN, LINFO, "ECC curve parameters %s stored\n", ss_hexdump(ref, rl));
out:
	ss_path_reset(&path);
	return sw;
}
