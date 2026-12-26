/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Access Rule Application (GlobalPlatform Secure Element Access Control
 * v1.1): a module built into the firmware with the AIDs of 2.1, load file
 * 'A00000015141434C' and module 'A00000015141434C00'. Its instance with
 * the AID 'A00000015141434C00' (2.1; the AID Android selects) is the ARA-M,
 * the master that the Access Control
 * Enforcer of the device asks with GET DATA (chapter 4); every other
 * instance is an ARA-C, a client that the ARA-M takes rules from once it is
 * registered to it. Both take STORE DATA (chapter 5): from the Issuer
 * Security Domain after INSTALL [for personalization], over SCP02, SCP03 or
 * by remote application management, or, if the install parameters allow
 * it, directly on a logical channel.
 *
 * The rules, the ARA-Cs registered to the ARA-M and the options of each
 * instance are in EF 3F00/A015 (docs/configuration.md):
 *
 *   refresh tag (8) | L (2) | L bytes of entries
 *   entry: kind (1) | AID length (1) | AID | data length (2) | data
 *     kind 1: rules of an instance, REF-AR-DOs one after the other
 *     kind 2: an ARA-C registered to the ARA-M (no data)
 *     kind 3: options of an instance (1 byte, see ARA_OPT_*)
 *
 * Each change writes the file in one storage transaction, so that a power
 * loss leaves either the old or the new rules (5, "all update operations
 * must be atomic").
 *
 * The rules may also have the form of Android's UICC carrier privileges
 * (source.android.com/docs/core/connect/uicc): a REF-DO without AID-REF-DO,
 * a DeviceAppID of 32 bytes (SHA-256), PKG-REF-DO 'CA' and PERM-AR-DO 'DB'.
 *
 * The ARA-M also reads the access rules in the file system (ARF, chapter
 * 7; whether it does is the issuer's choice, 2.3): the PKCS#15 DF named in
 * EF.DIR or by its DF name, the ODF, the DODF entry with the OID of the
 * ACMF, the ACRF and the ACCFs. Their rules come after those of the ARAs,
 * with the attributes left out filled in as table G-2 says; the rules of
 * one REF-DO are combined as 3.4.1 says. A wrong coding of the ARF (7.3)
 * makes GET DATA [All] and [Specific] answer '6F00', so that the device
 * denies access to the SE. Install parameter '02' turns this off.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_sha256.h"
#include "applet.h"
#include "ara.h"
#include "df_name.h"
#include "fs_utils.h"
#include "fs.h"
#include "sw.h"
#include "utils.h"
#include "apdu.h"

#define ARA_FID 0xA015
#define ARA_HDR 10
#define TAG_LEN 8

#define KIND_RULES 1
#define KIND_CLIENT 2
#define KIND_OPTIONS 3

/* install parameter (contents of 'C9'), bit 1: STORE DATA that changes rules
 * is accepted directly on a logical channel, without the ISD */
#define ARA_OPT_DIRECT 0x01
/* bit 2 (ARA-M): the access rules in the file system are not read */
#define ARA_OPT_NO_ARF 0x02

/* largest REF-AR-DO or Command-Register-Client-AIDs-DO being received */
#define ARA_RECV_MAX 1024

/* Device-Config-DOs kept since the power-up (5.1.2.1) */
#define CONFIGS_MAX 5

#define INS_GET_DATA 0xCA
#define INS_STORE_DATA 0xE2

/* interface of the STORE DATA sessions: the security domain, or a logical
 * channel (IFACE_CHANNEL + number) */
#define IFACE_NONE 0xFF
#define IFACE_SD 0x00
#define IFACE_CHANNEL 0x10

const uint8_t ss_ara_m_aid[9] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x00 };

/* ------------------------------------------------------------------------
 * BER-TLV
 * ---------------------------------------------------------------------- */

struct tlv {
	uint32_t tag;
	/* length as coded; the value may be shorter in a partial command */
	size_t len;
	const uint8_t *val;
	/* size of tag and length fields */
	size_t hdr;
};

/* Tag and length at p (n bytes). With partial, the value may be cut short.
 * Returns the bytes of the whole TLV (or of the part present), 0 if the
 * coding is wrong. */
static size_t tlv_get(const uint8_t *p, size_t n, struct tlv *t, bool partial)
{
	size_t i = 0;

	memset(t, 0, sizeof(*t));
	if (n < 2)
		return 0;
	t->tag = p[i++];
	if ((t->tag & 0x1F) == 0x1F) {
		do {
			if (i >= n || i > 3)
				return 0;
			t->tag = (t->tag << 8) | p[i];
		} while (p[i++] & 0x80);
	}
	if (i >= n)
		return 0;
	if (p[i] < 0x80) {
		t->len = p[i++];
	} else if (p[i] == 0x81 && i + 1 < n) {
		t->len = p[i + 1];
		i += 2;
	} else if (p[i] == 0x82 && i + 2 < n) {
		t->len = ((size_t)p[i + 1] << 8) | p[i + 2];
		i += 3;
	} else {
		return 0;
	}
	t->hdr = i;
	t->val = p + i;
	if (t->len > n - i) {
		if (!partial)
			return 0;
		return n;
	}
	return i + t->len;
}

static size_t put_len(uint8_t *out, size_t len)
{
	if (len < 0x80) {
		out[0] = (uint8_t)len;
		return 1;
	}
	if (len < 0x100) {
		out[0] = 0x81;
		out[1] = (uint8_t)len;
		return 2;
	}
	out[0] = 0x82;
	out[1] = (uint8_t)(len >> 8);
	out[2] = (uint8_t)len;
	return 3;
}

static size_t len_size(size_t len)
{
	return len < 0x80 ? 1 : len < 0x100 ? 2 : 3;
}

static size_t put_tag(uint8_t *out, uint16_t tag)
{
	if (tag > 0xFF) {
		out[0] = (uint8_t)(tag >> 8);
		out[1] = (uint8_t)tag;
		return 2;
	}
	out[0] = (uint8_t)tag;
	return 1;
}

/* The tags of table 6-1: data objects of this specification */
static bool tag_reserved(uint32_t tag)
{
	if (tag == 0x4F || (tag >= 0xC0 && tag <= 0xCB) || (tag >= 0xD0 && tag <= 0xDB) ||
	    (tag >= 0xE0 && tag <= 0xEB) || (tag >= 0xF0 && tag <= 0xFB))
		return true;
	return (tag >= 0xDF1F && tag <= 0xDF7F) || (tag >= 0xFF1F && tag <= 0xFF7F);
}

/* ------------------------------------------------------------------------
 * Rules
 * ---------------------------------------------------------------------- */

/* largest REF-DO value: AID-REF-DO (18), DeviceAppID-REF-DO (34),
 * PKG-REF-DO (2 + 127) */
#define REF_MAX 184

/* Android UICC carrier privileges (source.android.com, "UICC carrier
 * privileges"): a REF-DO of a DeviceAppID-REF-DO alone or with a
 * PKG-REF-DO, the package name; an AR-DO with a PERM-AR-DO */
#define TAG_PKG_REF_DO 0xCA
#define PKG_MAX 127
#define TAG_PERM_AR_DO 0xDB
#define PERM_LEN 8

struct rule {
	/* value of the REF-DO: [AID-REF-DO] | DeviceAppID-REF-DO |
	 * [PKG-REF-DO] */
	uint8_t ref[REF_MAX];
	size_t ref_len;
	/* length of the AID-REF-DO in ref, 0 without one */
	size_t aid_ref_len;
	bool has_apdu;
	const uint8_t *apdu;
	size_t apdu_len;
	bool has_nfc;
	uint8_t nfc;
	bool has_perm;
	uint8_t perm[PERM_LEN];
};

enum parse_rc {
	PARSE_OK = 0,
	/* well formed; unknown data objects were left out */
	PARSE_DROPPED = 1,
	PARSE_ERR = -1,
};

/* Value of a REF-DO into r: AID-REF-DO and DeviceAppID-REF-DO (6-5); in the
 * Android form the DeviceAppID-REF-DO without an AID-REF-DO, then
 * optionally a PKG-REF-DO. A DeviceAppID is a SHA-1 hash or a unique
 * identifier (20 bytes, 6-4), or a SHA-256 hash (32 bytes, Android). */
static int parse_ref(const uint8_t *v, size_t n, struct rule *r)
{
	size_t pos = 0, used;
	struct tlv t;
	/* 0: AID-REF-DO or DeviceAppID-REF-DO next, 1: DeviceAppID-REF-DO,
	 * 2: PKG-REF-DO or the end, 3: the end */
	int state = 0, rc = PARSE_OK;

	r->ref_len = 0;
	r->aid_ref_len = 0;
	while (pos < n) {
		used = tlv_get(v + pos, n - pos, &t, false);
		if (!used)
			return PARSE_ERR;
		pos += used;
		if (!tag_reserved(t.tag)) {
			rc = PARSE_DROPPED;
			continue;
		}
		if (state == 0 &&
		    ((t.tag == 0x4F && (t.len == 0 || (t.len >= 5 && t.len <= 16))) || (t.tag == 0xC0 && t.len == 0))) {
			/* AID-REF-DO: an AID, empty, or the implicitly
			 * selected application */
			r->aid_ref_len = used;
			state = 1;
		} else if (state <= 1 && t.tag == 0xC1 && (t.len == 0 || t.len == 20 || t.len == 32)) {
			state = 2;
		} else if (state == 2 && t.tag == TAG_PKG_REF_DO && t.len >= 1 && t.len <= PKG_MAX) {
			state = 3;
		} else {
			return PARSE_ERR;
		}
		memcpy(r->ref + r->ref_len, v + pos - used, used);
		r->ref_len += used;
	}
	return state >= 2 ? rc : PARSE_ERR;
}

/* Value of an AR-DO into r: APDU-AR-DO, NFC-AR-DO (6-7), PERM-AR-DO
 * (Android), in this order, at least one; for Command-Delete they are
 * present and empty */
static int parse_ar(const uint8_t *v, size_t n, struct rule *r, bool empty)
{
	size_t pos = 0, used;
	struct tlv t;
	int rc = PARSE_OK, last = 0;

	r->has_apdu = r->has_nfc = r->has_perm = false;
	while (pos < n) {
		used = tlv_get(v + pos, n - pos, &t, false);
		if (!used)
			return PARSE_ERR;
		pos += used;
		if (!tag_reserved(t.tag)) {
			rc = PARSE_DROPPED;
			continue;
		}
		if (t.tag == 0xD0 && last < 1) {
			if (empty ? t.len != 0 : !((t.len == 1 && t.val[0] <= 0x01) || (t.len && t.len % 8 == 0)))
				return PARSE_ERR;
			r->has_apdu = true;
			r->apdu = t.val;
			r->apdu_len = t.len;
			last = 1;
		} else if (t.tag == 0xD1 && last < 2) {
			if (empty ? t.len != 0 : !(t.len == 1 && t.val[0] <= 0x01))
				return PARSE_ERR;
			r->has_nfc = true;
			r->nfc = empty ? 0 : t.val[0];
			last = 2;
		} else if (t.tag == TAG_PERM_AR_DO && last < 3) {
			if (t.len != (empty ? 0 : PERM_LEN))
				return PARSE_ERR;
			r->has_perm = true;
			if (!empty)
				memcpy(r->perm, t.val, PERM_LEN);
			last = 3;
		} else {
			return PARSE_ERR;
		}
	}
	return last ? rc : PARSE_ERR;
}

/* Value of a REF-AR-DO (6-6) into r */
static int parse_ref_ar(const uint8_t *v, size_t n, struct rule *r, bool empty)
{
	size_t pos = 0, used;
	struct tlv t;
	int state = 0, rc = PARSE_OK, sub;

	while (pos < n) {
		used = tlv_get(v + pos, n - pos, &t, false);
		if (!used)
			return PARSE_ERR;
		pos += used;
		if (!tag_reserved(t.tag)) {
			rc = PARSE_DROPPED;
			continue;
		}
		if (state == 0 && t.tag == 0xE1)
			sub = parse_ref(t.val, t.len, r);
		else if (state == 1 && t.tag == 0xE3)
			sub = parse_ar(t.val, t.len, r, empty);
		else
			return PARSE_ERR;
		if (sub == PARSE_ERR)
			return PARSE_ERR;
		if (sub == PARSE_DROPPED)
			rc = PARSE_DROPPED;
		state++;
	}
	return state == 2 ? rc : PARSE_ERR;
}

/* Length of the AR-DO value of r */
static size_t ar_len(const struct rule *r)
{
	size_t n = 0;

	if (r->has_apdu)
		n += 1 + len_size(r->apdu_len) + r->apdu_len;
	if (r->has_nfc)
		n += 3;
	if (r->has_perm)
		n += 2 + PERM_LEN;
	return n;
}

/* Write the AR-DO of r to out (NULL: only count); returns its length */
static size_t put_ar(uint8_t *out, const struct rule *r)
{
	size_t v = ar_len(r), n = 0;

	if (!out)
		return 1 + len_size(v) + v;
	out[n++] = 0xE3;
	n += put_len(out + n, v);
	if (r->has_apdu) {
		out[n++] = 0xD0;
		n += put_len(out + n, r->apdu_len);
		memcpy(out + n, r->apdu, r->apdu_len);
		n += r->apdu_len;
	}
	if (r->has_nfc) {
		out[n++] = 0xD1;
		out[n++] = 0x01;
		out[n++] = r->nfc;
	}
	if (r->has_perm) {
		out[n++] = TAG_PERM_AR_DO;
		out[n++] = PERM_LEN;
		memcpy(out + n, r->perm, PERM_LEN);
		n += PERM_LEN;
	}
	return n;
}

/* Write r as a REF-AR-DO to out (NULL: only count); returns its length */
static size_t put_rule(uint8_t *out, const struct rule *r)
{
	size_t ar = put_ar(NULL, r), ref = 1 + len_size(r->ref_len) + r->ref_len;
	size_t v = ref + ar, n = 0;

	if (!out)
		return 1 + len_size(v) + v;
	out[n++] = 0xE2;
	n += put_len(out + n, v);
	out[n++] = 0xE1;
	n += put_len(out + n, r->ref_len);
	memcpy(out + n, r->ref, r->ref_len);
	n += r->ref_len;
	n += put_ar(out + n, r);
	return n;
}

/* Next stored REF-AR-DO of a list (stored rules are in the canonical form
 * put_rule() writes); false at the end or on a wrong coding */
static bool rule_next(const uint8_t *list, size_t n, size_t *pos, struct rule *r)
{
	struct tlv t;
	size_t used;

	if (*pos >= n)
		return false;
	used = tlv_get(list + *pos, n - *pos, &t, false);
	if (!used || t.tag != 0xE2 || parse_ref_ar(t.val, t.len, r, false) != PARSE_OK)
		return false;
	*pos += used;
	return true;
}

static bool ref_equal(const struct rule *a, const struct rule *b)
{
	return a->ref_len == b->ref_len && !memcmp(a->ref, b->ref, a->ref_len);
}

/* ------------------------------------------------------------------------
 * EF A015
 * ---------------------------------------------------------------------- */

struct store {
	uint8_t *buf;
	size_t size;
	/* header and entries */
	size_t used;
};

struct entry {
	uint8_t kind;
	const uint8_t *aid;
	uint8_t aid_len;
	const uint8_t *data;
	size_t len;
};

static int store_path(struct ss_list *path)
{
	ss_fs_init(path);
	return ss_fs_select(path, ARA_FID) < 0 ? -1 : 0;
}

/* Next entry from *pos; false at the end */
static bool entry_next(const struct store *st, size_t *pos, struct entry *e)
{
	const uint8_t *p = st->buf + *pos;
	size_t left = st->used - *pos, len;

	if (*pos >= st->used || left < 4 || p[1] > SS_APPLET_AID_MAX || left < (size_t)4 + p[1])
		return false;
	len = ((size_t)p[2 + p[1]] << 8) | p[3 + p[1]];
	if (left < (size_t)4 + p[1] + len)
		return false;
	e->kind = p[0];
	e->aid_len = p[1];
	e->aid = p + 2;
	e->len = len;
	e->data = p + 4 + p[1];
	*pos += 4 + p[1] + len;
	return true;
}

static void store_free(struct store *st)
{
	if (st->buf)
		SS_FREE(st->buf);
	st->buf = NULL;
}

/* Read EF A015; returns a status word */
static uint16_t store_load(struct store *st)
{
	struct ss_list path;
	struct ss_buf *data;
	struct entry e;
	size_t len, pos;

	memset(st, 0, sizeof(*st));
	if (store_path(&path) < 0) {
		ss_path_reset(&path);
		return SS_SW_ERR_NO_SPACE;
	}
	len = ss_storage_get_file_len(&path);
	data = len >= ARA_HDR ? ss_storage_read_file(&path, 0, len) : NULL;
	ss_path_reset(&path);
	if (!data || data->len != len) {
		if (data)
			ss_buf_free(data);
		return SS_SW_ERR_MEMORY;
	}
	st->buf = SS_ALLOC_N(len);
	if (!st->buf) {
		ss_buf_free(data);
		return SS_SW_ERR_MEMORY;
	}
	memcpy(st->buf, data->data, len);
	ss_buf_free(data);
	st->size = len;
	st->used = ARA_HDR + (((size_t)st->buf[8] << 8) | st->buf[9]);
	if (st->used > len) {
		/* a file that was never written ('FF') holds no rules */
		st->used = ARA_HDR;
		return SS_SW_OK;
	}
	for (pos = ARA_HDR; entry_next(st, &pos, &e);)
		;
	if (pos != st->used) {
		SS_LOGP(SADMIN, LERROR, "ARA: EF A015 is corrupt\n");
		store_free(st);
		return SS_SW_ERR_MEMORY;
	}
	return SS_SW_OK;
}

/* A new refresh tag, different from the one before (4.1.2.1) */
static void new_tag(uint8_t *tag)
{
	uint8_t old[TAG_LEN];
	int i;

	memcpy(old, tag, TAG_LEN);
	if (ss_utils_random(tag, TAG_LEN) == 0 && memcmp(tag, old, TAG_LEN))
		return;
	/* no random source: count */
	memcpy(tag, old, TAG_LEN);
	for (i = TAG_LEN - 1; i >= 0 && ++tag[i] == 0; i--)
		;
}

/* Write the file of st, with a new refresh tag if tag is set */
static uint16_t store_save(struct store *st, bool tag)
{
	struct ss_list path;
	bool own = !ss_storage_in_transaction();
	size_t l = st->used - ARA_HDR;
	int rc;

	if (tag)
		new_tag(st->buf);
	st->buf[8] = (uint8_t)(l >> 8);
	st->buf[9] = (uint8_t)l;
	if (store_path(&path) < 0) {
		ss_path_reset(&path);
		return SS_SW_ERR_MEMORY;
	}
	if (own && ss_storage_begin() < 0) {
		ss_path_reset(&path);
		return SS_SW_ERR_MEMORY;
	}
	rc = ss_storage_write_file(&path, st->buf, 0, st->used);
	ss_path_reset(&path);
	if (own) {
		if (rc < 0)
			ss_storage_abort();
		else if (ss_storage_commit() < 0)
			rc = -1;
	}
	return rc < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK;
}

static bool aid_eq(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
	return a_len == b_len && !memcmp(a, b, a_len);
}

/* The entry of a kind and AID; false if there is none */
static bool entry_find(const struct store *st, uint8_t kind, const uint8_t *aid, size_t aid_len, struct entry *e)
{
	size_t pos = ARA_HDR;

	while (entry_next(st, &pos, e)) {
		if (e->kind == kind && aid_eq(e->aid, e->aid_len, aid, aid_len))
			return true;
	}
	return false;
}

/* Replace the entry of a kind and AID by data (NULL: remove it); returns a
 * status word */
static uint16_t entry_set(struct store *st, uint8_t kind, const uint8_t *aid, size_t aid_len, const uint8_t *data,
			  size_t len)
{
	uint8_t *out = SS_ALLOC_N(st->size);
	size_t pos = ARA_HDR, start, n = ARA_HDR;
	struct entry e;

	if (!out)
		return SS_SW_ERR_MEMORY;
	memcpy(out, st->buf, ARA_HDR);
	for (start = pos; entry_next(st, &pos, &e); start = pos) {
		if (e.kind == kind && aid_eq(e.aid, e.aid_len, aid, aid_len))
			continue;
		memcpy(out + n, st->buf + start, pos - start);
		n += pos - start;
	}
	if (data) {
		if (n + 4 + aid_len + len > st->size) {
			SS_FREE(out);
			return SS_SW_ERR_NO_SPACE;
		}
		out[n++] = kind;
		out[n++] = (uint8_t)aid_len;
		memcpy(out + n, aid, aid_len);
		n += aid_len;
		out[n++] = (uint8_t)(len >> 8);
		out[n++] = (uint8_t)len;
		memcpy(out + n, data, len);
		n += len;
	}
	SS_FREE(st->buf);
	st->buf = out;
	st->used = n;
	return SS_SW_OK;
}

/* Rules of an instance (empty list if it has none) */
static void rules_of(const struct store *st, const uint8_t *aid, size_t aid_len, const uint8_t **list, size_t *len)
{
	struct entry e;

	*list = NULL;
	*len = 0;
	if (entry_find(st, KIND_RULES, aid, aid_len, &e)) {
		*list = e.data;
		*len = e.len;
	}
}

static uint8_t options_of(const struct store *st, const uint8_t *aid, size_t aid_len)
{
	struct entry e;

	return entry_find(st, KIND_OPTIONS, aid, aid_len, &e) && e.len == 1 ? e.data[0] : 0;
}

static bool is_ara_m(const uint8_t *aid, size_t aid_len)
{
	return aid_eq(aid, aid_len, ss_ara_m_aid, sizeof(ss_ara_m_aid));
}

/* An installed instance of this module */
static bool ara_installed(const uint8_t *aid, size_t aid_len, struct ss_applet_instance *inst)
{
	if (ss_applet_registry_find(aid, aid_len, inst) < 0)
		return false;
	return aid_eq(inst->module_aid, inst->module_aid_len, ss_ara_module.module_aid, ss_ara_module.module_aid_len);
}

/* The ARA-C is registered to an ARA-M that is installed and not locked
 * (5.1.1.1, "ARA-M not available") */
static bool client_connected(const struct store *st, const uint8_t *aid, size_t aid_len)
{
	struct ss_applet_instance inst;
	struct entry e;

	if (!ara_installed(ss_ara_m_aid, sizeof(ss_ara_m_aid), &inst) || (inst.lifecycle & SS_GP_APP_LOCKED) ||
	    !ss_applet_instance_selectable(&inst))
		return false;
	return entry_find(st, KIND_CLIENT, aid, aid_len, &e);
}

/* ------------------------------------------------------------------------
 * Answers: Response-ALL-REF-AR-DO, Response-AR-DO and the others
 * ---------------------------------------------------------------------- */

enum retr_kind {
	RETR_NONE = 0,
	/* GET DATA [All], STORE DATA (Command-Get-All) */
	RETR_ALL,
	/* GET DATA [Specific] */
	RETR_SPECIFIC,
	/* STORE DATA (Command-Get): the rules of one ARA */
	RETR_GET,
	RETR_CLIENTS,
	RETR_CONFIG,
};

struct retr {
	enum retr_kind kind;
	uint8_t aid[SS_APPLET_AID_MAX];
	uint8_t aid_len;
	struct rule ref;
	size_t offset;
	size_t total;
	uint8_t tag[TAG_LEN];
	uint8_t crc[4];
	/* retrieval with Block-DO (6-13) */
	bool block;
	size_t blk_off, blk_len;
};

/* Power-up state of the module: STORE DATA sessions and the
 * configurations of the Access Control Enforcers */
static struct {
	uint8_t iface;
	/* a REF-AR-DO or Command-Register-Client-AIDs-DO being received */
	uint8_t *recv;
	uint8_t recv_tag;
	size_t recv_need, recv_got;
	uint8_t recv_aid[SS_APPLET_AID_MAX];
	uint8_t recv_aid_len;
	uint8_t recv_p2;
	bool recv_block;
	size_t recv_blk_off, recv_blk_len;
	/* STORE DATA (Command-Get...) and Command-Get-Next */
	struct retr retr;
	uint8_t configs[CONFIGS_MAX][3];
	uint8_t n_configs;
} ram = { .iface = IFACE_NONE };

static void recv_drop(void)
{
	if (ram.recv)
		SS_FREE(ram.recv);
	ram.recv = NULL;
	ram.recv_need = ram.recv_got = 0;
	ram.recv_block = false;
}

void ss_ara_power_up(void)
{
	recv_drop();
	memset(&ram, 0, sizeof(ram));
	ram.iface = IFACE_NONE;
}

/* ------------------------------------------------------------------------
 * Access rules in the file system (ARF, chapter 7)
 * ---------------------------------------------------------------------- */

/* PKCS#15 application (7.1.3), its ODF (PKCS #15 v1.1 5.4.1) */
static const uint8_t pkcs15_aid[12] = { 0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35 };
#define FID_EF_DIR 0x2F00
#define FID_ODF 0x5031
/* {iso(1) member-body(2) us(840) GlobalPlatform(114283) device(200)
 * seAccessControl(1) accessControlMainFile(1)} (7.1.4) */
static const uint8_t acmf_oid[10] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x81, 0x48, 0x01, 0x01 };

/* largest file of the ARF that is read, and largest set of rules made of
 * it */
#define ARF_FILE_MAX 4096
#define ARF_RULES_MAX 8192
/* largest path (PKCS #15: concatenated file IDs) */
#define ARF_PATH_MAX 8

struct arf_path {
	const uint8_t *fids;
	size_t len;
	bool part;
	size_t index, length;
};

/* The rules of the ARF in the form put_rule() writes */
struct arf {
	/* the DODF names an ACMF (the ARF is present) */
	bool present;
	uint8_t tag[TAG_LEN];
	uint8_t *rules;
	size_t len;
};

static void arf_free(struct arf *a)
{
	if (a->rules)
		SS_FREE(a->rules);
	memset(a, 0, sizeof(*a));
}

/* Next element of a DER list of n bytes from *pos; false at the end of the
 * list or at padding ('FF' or '00', 7.1.2); *bad on a wrong coding */
static bool der_next(const uint8_t *p, size_t n, size_t *pos, struct tlv *t, bool *bad)
{
	size_t used;

	if (*pos >= n || p[*pos] == 0xFF || p[*pos] == 0x00)
		return false;
	used = tlv_get(p + *pos, n - *pos, t, false);
	if (!used) {
		*bad = true;
		return false;
	}
	*pos += used;
	return true;
}

/* An integer of at most 2 bytes */
static bool der_uint16(const struct tlv *t, size_t *v)
{
	if (t->len < 1 || t->len > 3 || (t->len == 3 && t->val[0]) || (t->val[0] & 0x80 && t->len < 3))
		return false;
	*v = 0;
	for (size_t i = 0; i < t->len; i++)
		*v = (*v << 8) | t->val[i];
	return *v <= 0xFFFF;
}

/* Value of a Path (PKCS #15): path OCTET STRING, then index and length
 * [0] both or none */
static bool parse_path(const uint8_t *v, size_t n, struct arf_path *p)
{
	struct tlv t;
	size_t pos = 0;
	bool bad = false;

	memset(p, 0, sizeof(*p));
	if (!der_next(v, n, &pos, &t, &bad) || t.tag != 0x04 || !t.len || t.len % 2 || t.len > ARF_PATH_MAX)
		return false;
	p->fids = t.val;
	p->len = t.len;
	if (pos == n)
		return true;
	if (!der_next(v, n, &pos, &t, &bad) || t.tag != 0x02 || !der_uint16(&t, &p->index))
		return false;
	if (!der_next(v, n, &pos, &t, &bad) || t.tag != 0x80 || !der_uint16(&t, &p->length))
		return false;
	p->part = true;
	return pos == n;
}

/* Select the path of a PKCS#15 file: relative to the PKCS#15 DF (7.1.1),
 * or from the MF when it starts with '3F00' or df is NULL */
static int select_rel(struct ss_list *out, const struct ss_list *df, const uint8_t *fids, size_t len)
{
	size_t i = 0;

	if (!df || (len >= 2 && fids[0] == 0x3F && fids[1] == 0x00)) {
		ss_fs_init(out);
		i = len >= 2 && fids[0] == 0x3F && fids[1] == 0x00 ? 2 : 0;
	} else if (ss_fs_utils_path_clone(out, df) < 0) {
		return -1;
	}
	for (; i + 1 < len; i += 2) {
		if (ss_fs_select(out, (uint32_t)fids[i] << 8 | fids[i + 1]) < 0) {
			ss_path_reset(out);
			return -1;
		}
	}
	return 0;
}

/* Contents of a transparent EF of the ARF; NULL if it is not there */
static struct ss_buf *arf_file(const struct ss_list *df, const struct arf_path *p)
{
	struct ss_list path;
	struct ss_buf *data;
	size_t len, off = 0;

	if (select_rel(&path, df, p->fids, p->len) < 0)
		return NULL;
	len = ss_storage_get_file_len(&path);
	if (p->part) {
		if (p->index > len || p->length > len - p->index) {
			ss_path_reset(&path);
			return NULL;
		}
		off = p->index;
		len = p->length;
	}
	data = len && len <= ARF_FILE_MAX ? ss_storage_read_file(&path, off, len) : NULL;
	ss_path_reset(&path);
	if (data && data->len != len) {
		ss_buf_free(data);
		data = NULL;
	}
	return data;
}

/* Select the PKCS#15 DF (7.1.3, 7.3): the application of EF.DIR with the
 * PKCS#15 AID at its path '51' or by its DF name, or a DF of the MF with
 * that name. Returns 1 when found, 0 without one, -1 when EF.DIR names one
 * that is not there. */
static int pkcs15_df(struct ss_list *path)
{
	struct ss_buf *rec;
	struct tlv t, u;
	size_t i, pos;
	bool bad, named = false;
	int fid;

	ss_fs_init(path);
	if (ss_fs_select(path, FID_EF_DIR) == 0) {
		for (i = 1; (rec = ss_fs_read_file_record(path, i)) != NULL; i++) {
			const uint8_t *dir_path = NULL;
			size_t dir_len = 0;
			bool match = false;

			pos = 0;
			bad = false;
			if (der_next(rec->data, rec->len, &pos, &t, &bad) && t.tag == 0x61) {
				size_t q = 0;

				while (der_next(t.val, t.len, &q, &u, &bad)) {
					if (u.tag == 0x4F && u.len == sizeof(pkcs15_aid) &&
					    !memcmp(u.val, pkcs15_aid, sizeof(pkcs15_aid)))
						match = true;
					else if (u.tag == 0x51 && u.len && u.len % 2 == 0 && u.len <= ARF_PATH_MAX)
						dir_path = u.val, dir_len = u.len;
				}
			}
			if (match && dir_path) {
				uint8_t fids[ARF_PATH_MAX];

				memcpy(fids, dir_path, dir_len);
				ss_buf_free(rec);
				ss_path_reset(path);
				return select_rel(path, NULL, fids, dir_len) < 0 ? -1 : 1;
			}
			named |= match;
			ss_buf_free(rec);
		}
		ss_path_reset(path);
		ss_fs_init(path);
	}
	fid = ss_df_name_lookup(path, pkcs15_aid, sizeof(pkcs15_aid));
	if (fid >= 0 && ss_fs_select(path, (uint32_t)fid) == 0)
		return 1;
	return named ? -1 : 0;
}

/* The path of the ACMF from the DODFs that the ODF names: the oidDO entry
 * with the OID of 7.1.4. Returns 1 with p and the file it points into kept
 * in *dodf, 0 without one, -1 on a wrong coding or two of them. */
static int find_acmf(const struct ss_list *df, struct arf_path *p, struct ss_buf **dodf)
{
	static const uint8_t odf_fid[2] = { FID_ODF >> 8, FID_ODF & 0xFF };
	struct arf_path odf_path = { .fids = odf_fid, .len = 2 }, dp;
	struct ss_buf *odf, *d;
	struct tlv t, u, w;
	size_t pos = 0, q, r;
	bool bad = false;
	int found = 0;

	*dodf = NULL;
	odf = arf_file(df, &odf_path);
	if (!odf)
		return 0;
	while (found >= 0 && der_next(odf->data, odf->len, &pos, &t, &bad)) {
		/* dataObjects [7] PathOrObjects: a Path */
		if (t.tag != 0xA7)
			continue;
		q = 0;
		if (!der_next(t.val, t.len, &q, &u, &bad) || u.tag != 0x30 || !parse_path(u.val, u.len, &dp)) {
			found = -1;
			break;
		}
		d = arf_file(df, &dp);
		if (!d)
			continue;
		q = 0;
		while (found >= 0 && der_next(d->data, d->len, &q, &u, &bad)) {
			/* oidDO [1]: CommonObjectAttributes,
			 * CommonDataObjectAttributes, [0] subclass
			 * attributes, [1] the OidDO */
			bool is_acmf = false;
			struct arf_path ap;

			if (u.tag != 0xA1)
				continue;
			r = 0;
			while (der_next(u.val, u.len, &r, &w, &bad)) {
				const uint8_t *v = w.val;
				size_t n = w.len, s = 0;
				struct tlv x;

				if (w.tag != 0xA1)
					continue;
				/* the OidDO SEQUENCE, with or without its own
				 * tag */
				if (n && v[0] == 0x30) {
					if (!der_next(v, n, &s, &x, &bad))
						break;
					v = x.val;
					n = x.len;
					s = 0;
				}
				if (!der_next(v, n, &s, &x, &bad) || x.tag != 0x06 || x.len != sizeof(acmf_oid) ||
				    memcmp(x.val, acmf_oid, sizeof(acmf_oid)))
					break;
				if (!der_next(v, n, &s, &x, &bad) || x.tag != 0x30 || !parse_path(x.val, x.len, &ap)) {
					found = -1;
					break;
				}
				is_acmf = true;
			}
			if (found < 0 || !is_acmf)
				continue;
			if (found) {
				/* one ACMF per SE (7.1.5) */
				found = -1;
				break;
			}
			found = 1;
			*p = ap;
			*dodf = d;
		}
		if (*dodf != d)
			ss_buf_free(d);
	}
	ss_buf_free(odf);
	if (bad)
		found = -1;
	if (found < 0 && *dodf) {
		ss_buf_free(*dodf);
		*dodf = NULL;
	}
	return found;
}

/* Append a rule to the set of a */
static bool arf_put(struct arf *a, const struct rule *r)
{
	size_t n = put_rule(NULL, r);

	if (a->len + n > ARF_RULES_MAX)
		return false;
	put_rule(a->rules + a->len, r);
	a->len += n;
	return true;
}

/* The REF-DO of a rule: the AID-REF-DO of the target and a
 * DeviceAppID-REF-DO (empty: all device applications) */
static bool arf_ref(struct rule *r, const uint8_t *target, size_t target_len, const uint8_t *hash, size_t hash_len)
{
	memset(r, 0, sizeof(*r));
	memcpy(r->ref, target, target_len);
	r->aid_ref_len = target_len;
	r->ref[target_len] = 0xC1;
	r->ref[target_len + 1] = (uint8_t)hash_len;
	if (hash_len)
		memcpy(r->ref + target_len + 2, hash, hash_len);
	r->ref_len = target_len + 2 + hash_len;
	return true;
}

/* The rules of the conditions of an ACCF (7.1.7) for one target, with the
 * attributes it leaves out as table 7-4 and table G-2 interpret them; false
 * on a wrong coding */
static bool arf_conditions(struct arf *a, const uint8_t *target, size_t target_len, uint8_t *v, size_t n)
{
	static const uint8_t never = 0x00, always = 0x01;
	struct tlv t, u, w, x;
	size_t pos = 0, q, s, k;
	bool bad = false, any = false;
	struct rule r;

	while (der_next(v, n, &pos, &t, &bad)) {
		const uint8_t *hash = NULL;
		size_t hash_len = 0;
		bool apdu = false, nfc = false, nfc_on = true;
		const uint8_t *apdu_v = &always;
		size_t apdu_len = 1;

		if (t.tag != 0x30)
			return false;
		any = true;
		q = 0;
		while (der_next(t.val, t.len, &q, &u, &bad)) {
			if (u.tag == 0x04 && !hash && !apdu && (u.len == 20 || u.len == 32)) {
				hash = u.val;
				hash_len = u.len;
				continue;
			}
			if (u.tag != 0xA0)
				return false;
			/* AccessRules: [0] APDUAccessRule, [1] NFCAccessRule */
			s = 0;
			while (der_next(u.val, u.len, &s, &w, &bad)) {
				k = 0;
				if (!der_next(w.val, w.len, &k, &x, &bad) || k != w.len)
					return false;
				if (w.tag == 0xA0 && !apdu && x.tag == 0x80 && x.len == 1) {
					apdu_v = x.val[0] ? &always : &never;
					apdu_len = 1;
				} else if (w.tag == 0xA0 && !apdu && x.tag == 0x81 && x.len && x.len % 8 == 0) {
					/* APDU filters, their bytes in a row */
					apdu_v = x.val;
					apdu_len = x.len;
				} else if (w.tag == 0xA0 && !apdu && x.tag == 0xA1) {
					/* APDU filters: OCTET STRINGs of 8 bytes,
					 * moved together in the file read */
					uint8_t *dst = (uint8_t *)x.val;
					size_t m = 0, z = 0;
					struct tlv y;

					while (der_next(x.val, x.len, &z, &y, &bad)) {
						if (y.tag != 0x04 || y.len != 8)
							return false;
						memmove(dst + m, y.val, 8);
						m += 8;
					}
					if (!m || bad)
						return false;
					apdu_v = dst;
					apdu_len = m;
				} else if (w.tag == 0xA1 && !nfc && x.tag == 0x80 && x.len == 1) {
					nfc_on = x.val[0] != 0;
					nfc = true;
					continue;
				} else {
					return false;
				}
				apdu = true;
			}
			if (bad)
				return false;
		}
		if (bad)
			return false;
		/* table G-2: without an APDU rule beside an NFC rule APDU
		 * access is never allowed; without an NFC rule NFC follows
		 * the APDU rule */
		if (nfc && !apdu) {
			apdu_v = &never;
			apdu_len = 1;
		}
		if (!nfc)
			nfc_on = !(apdu_len == 1 && apdu_v[0] == 0x00);
		arf_ref(&r, target, target_len, hash, hash_len);
		r.has_apdu = true;
		r.apdu = apdu_v;
		r.apdu_len = apdu_len;
		r.has_nfc = true;
		r.nfc = nfc_on ? 0x01 : 0x00;
		if (!arf_put(a, &r))
			return false;
	}
	if (bad)
		return false;
	if (!any) {
		/* an empty ACCF denies all device applications (7.1.7) */
		arf_ref(&r, target, target_len, NULL, 0);
		r.has_apdu = r.has_nfc = true;
		r.apdu = &never;
		r.apdu_len = 1;
		r.nfc = 0x00;
		return arf_put(a, &r);
	}
	return true;
}

/* Read the ARF into a; returns false on a parsing error (7.3), which
 * should deny access to the whole SE */
static bool arf_load(struct arf *a)
{
	struct ss_list df;
	struct ss_buf *dodf = NULL, *acmf = NULL, *acrf = NULL, *accf;
	struct arf_path p;
	struct tlv t, u, w;
	size_t pos = 0, q;
	bool bad = false, ok = false;
	int rc;

	memset(a, 0, sizeof(*a));
	rc = pkcs15_df(&df);
	if (rc <= 0) {
		ss_path_reset(&df);
		return rc == 0;
	}
	rc = find_acmf(&df, &p, &dodf);
	if (rc <= 0) {
		ss_path_reset(&df);
		return rc == 0;
	}
	a->present = true;
	a->rules = SS_ALLOC_N(ARF_RULES_MAX);
	acmf = a->rules ? arf_file(&df, &p) : NULL;
	/* AccessControlMainFile: refreshTag, rulesFile */
	if (!acmf || !der_next(acmf->data, acmf->len, &pos, &t, &bad) || t.tag != 0x30)
		goto out;
	q = 0;
	if (!der_next(t.val, t.len, &q, &u, &bad) || u.tag != 0x04 || u.len != TAG_LEN)
		goto out;
	memcpy(a->tag, u.val, TAG_LEN);
	if (!der_next(t.val, t.len, &q, &u, &bad) || u.tag != 0x30 || !parse_path(u.val, u.len, &p))
		goto out;
	acrf = arf_file(&df, &p);
	if (!acrf)
		goto out;
	/* Rule: target, conditionsFile */
	for (pos = 0; der_next(acrf->data, acrf->len, &pos, &t, &bad);) {
		uint8_t target[2 + 16];
		size_t target_len;

		q = 0;
		if (t.tag != 0x30 || !der_next(t.val, t.len, &q, &u, &bad))
			goto out;
		if (u.tag == 0xA0) {
			/* aid [0] EXPLICIT: the AID-REF-DO of the AID */
			size_t s = 0;

			if (!der_next(u.val, u.len, &s, &w, &bad) || s != u.len || w.tag != 0x04 || w.len < 5 ||
			    w.len > 16)
				goto out;
			target[0] = 0x4F;
			target[1] = (uint8_t)w.len;
			memcpy(target + 2, w.val, w.len);
			target_len = 2 + w.len;
		} else if ((u.tag == 0x81 || u.tag == 0x82) && !u.len) {
			/* default: the implicitly selected application;
			 * others: an empty AID-REF-DO */
			target[0] = u.tag == 0x81 ? 0xC0 : 0x4F;
			target[1] = 0;
			target_len = 2;
		} else {
			goto out;
		}
		if (!der_next(t.val, t.len, &q, &u, &bad) || u.tag != 0x30 || q != t.len ||
		    !parse_path(u.val, u.len, &p))
			goto out;
		accf = arf_file(&df, &p);
		if (!accf)
			goto out;
		if (!arf_conditions(a, target, target_len, accf->data, accf->len)) {
			ss_buf_free(accf);
			goto out;
		}
		ss_buf_free(accf);
	}
	ok = !bad;
out:
	if (dodf)
		ss_buf_free(dodf);
	if (acmf)
		ss_buf_free(acmf);
	if (acrf)
		ss_buf_free(acrf);
	ss_path_reset(&df);
	if (!ok) {
		SS_LOGP(SADMIN, LERROR, "ARA: the access rule files are not valid\n");
		arf_free(a);
	}
	return ok;
}

/* Combine rule o into r, both for the same REF-DO (3.4.1): NEVER before
 * APDU filters before ALWAYS, the filters of both joined (an APDU passes
 * if one of them matches), NEVER before ALWAYS for NFC, a rule of one type
 * only taken over. The joined filters go to filters (*f bytes used). */
static void combine(struct rule *r, const struct rule *o, uint8_t *filters, size_t *f)
{
	bool r_never = r->has_apdu && r->apdu_len == 1 && r->apdu[0] == 0x00;
	bool o_never = o->has_apdu && o->apdu_len == 1 && o->apdu[0] == 0x00;

	if (o->has_apdu && !r_never) {
		if (!r->has_apdu || o_never || (r->apdu_len == 1 && o->apdu_len > 1)) {
			r->has_apdu = true;
			r->apdu = o->apdu;
			r->apdu_len = o->apdu_len;
		} else if (r->apdu_len > 1 && o->apdu_len > 1) {
			if (r->apdu != filters) {
				memmove(filters, r->apdu, r->apdu_len);
				*f = r->apdu_len;
			}
			memcpy(filters + *f, o->apdu, o->apdu_len);
			*f += o->apdu_len;
			r->apdu = filters;
			r->apdu_len = *f;
		}
	}
	if (o->has_nfc && (!r->has_nfc || !o->nfc)) {
		r->has_nfc = true;
		r->nfc = o->nfc;
	}
	if (o->has_perm && !r->has_perm) {
		r->has_perm = true;
		memcpy(r->perm, o->perm, PERM_LEN);
	}
}

/* The rules of list (n bytes) with those of the same REF-DO combined into
 * the first one, written to out (NULL: only count); filters has room for n
 * bytes. Returns the length. */
static size_t merge_rules(const uint8_t *list, size_t n, uint8_t *out, uint8_t *filters)
{
	size_t pos = 0, start = 0, len = 0, q, f;
	struct rule r, o;
	bool seen;

	for (; rule_next(list, n, &pos, &r); start = pos) {
		for (q = 0, seen = false; !seen && rule_next(list, start, &q, &o);)
			seen = ref_equal(&o, &r);
		if (seen)
			continue;
		for (q = pos, f = 0; rule_next(list, n, &q, &o);) {
			if (ref_equal(&o, &r))
				combine(&r, &o, filters, &f);
		}
		len += put_rule(out ? out + len : NULL, &r);
	}
	return len;
}

/* Append the rules of the consolidated set (ARA-M, then the registered
 * ARA-Cs) or of one ARA to out (NULL: only count); returns the length */
static size_t put_rules(const struct store *st, const uint8_t *aid, size_t aid_len, bool all, uint8_t *out)
{
	struct ss_applet_instance inst;
	const uint8_t *list;
	size_t len, n = 0, pos = ARA_HDR;
	struct entry e;

	rules_of(st, aid, aid_len, &list, &len);
	if (out && len)
		memcpy(out, list, len);
	n += len;
	if (!all)
		return n;
	while (entry_next(st, &pos, &e)) {
		if (e.kind != KIND_CLIENT || !ara_installed(e.aid, e.aid_len, &inst))
			continue;
		rules_of(st, e.aid, e.aid_len, &list, &len);
		if (out && len)
			memcpy(out + n, list, len);
		n += len;
	}
	return n;
}

/* The rules the ARA-M answers with: its own, those of the registered
 * ARA-Cs and, unless install parameter '02' leaves them out, those of the
 * ARF (2.3), with the rules of the same REF-DO combined (3.4); NULL with
 * *sw set on error */
static uint8_t *consolidated(const struct store *st, size_t *len, uint16_t *sw)
{
	size_t own = put_rules(st, ss_ara_m_aid, sizeof(ss_ara_m_aid), true, NULL), n;
	uint8_t *raw, *filters, *out = NULL;
	struct arf a;

	memset(&a, 0, sizeof(a));
	if (!(options_of(st, ss_ara_m_aid, sizeof(ss_ara_m_aid)) & ARA_OPT_NO_ARF) && !arf_load(&a)) {
		*sw = SS_SW_ERR_UNKNOWN;
		return NULL;
	}
	n = own + a.len;
	raw = SS_ALLOC_N(n + 1);
	filters = SS_ALLOC_N(n + 1);
	if (raw && filters) {
		put_rules(st, ss_ara_m_aid, sizeof(ss_ara_m_aid), true, raw);
		if (a.len)
			memcpy(raw + own, a.rules, a.len);
		*len = merge_rules(raw, n, NULL, filters);
		out = SS_ALLOC_N(*len + 1);
		if (out)
			merge_rules(raw, n, out, filters);
	}
	if (raw)
		SS_FREE(raw);
	if (filters)
		SS_FREE(filters);
	arf_free(&a);
	if (!out)
		*sw = SS_SW_ERR_MEMORY;
	return out;
}

/* The rule of the consolidated set with the REF-DO of ref; the set stays
 * in *copy */
static uint16_t find_specific(const struct store *st, const struct rule *ref, struct rule *found, uint8_t **copy)
{
	size_t len = 0, pos = 0;
	uint16_t sw = SS_SW_OK;
	struct rule r;

	*copy = consolidated(st, &len, &sw);
	if (!*copy)
		return sw;
	while (rule_next(*copy, len, &pos, &r)) {
		if (ref_equal(&r, ref)) {
			*found = r;
			return SS_SW_OK;
		}
	}
	return SS_SW_ERR_REF_NOT_FOUND;
}

/* The whole answer of a retrieval, allocated; NULL with *sw set on error */
static uint8_t *build(const struct retr *rt, size_t *len, uint16_t *sw)
{
	struct store st;
	uint8_t *out = NULL, *copy = NULL;
	size_t v = 0, n = 0, pos;
	struct entry e;
	struct rule r;
	unsigned int i;

	*sw = store_load(&st);
	if (*sw != SS_SW_OK)
		return NULL;
	switch (rt->kind) {
	case RETR_ALL:
		if (is_ara_m(rt->aid, rt->aid_len)) {
			copy = consolidated(&st, &v, sw);
			if (!copy)
				break;
			out = SS_ALLOC_N(3 + len_size(v) + v);
			if (!out)
				break;
			n = put_tag(out, 0xFF40);
			n += put_len(out + n, v);
			memcpy(out + n, copy, v);
			n += v;
			break;
		}
		/* fall through */
	case RETR_GET:
		v = put_rules(&st, rt->aid, rt->aid_len, rt->kind == RETR_ALL, NULL);
		out = SS_ALLOC_N(3 + len_size(v) + v);
		if (!out)
			break;
		n = put_tag(out, 0xFF40);
		n += put_len(out + n, v);
		n += put_rules(&st, rt->aid, rt->aid_len, rt->kind == RETR_ALL, out + n);
		break;
	case RETR_SPECIFIC:
		*sw = find_specific(&st, &rt->ref, &r, &copy);
		if (*sw != SS_SW_OK)
			break;
		v = put_ar(NULL, &r);
		out = SS_ALLOC_N(3 + len_size(v) + v);
		if (!out)
			break;
		n = put_tag(out, 0xFF50);
		n += put_len(out + n, v);
		n += put_ar(out + n, &r);
		break;
	case RETR_CLIENTS:
		for (pos = ARA_HDR; entry_next(&st, &pos, &e);) {
			if (e.kind == KIND_CLIENT)
				v += 2 + e.aid_len;
		}
		out = SS_ALLOC_N(3 + len_size(v) + v);
		if (!out)
			break;
		n = put_tag(out, 0xFF70);
		n += put_len(out + n, v);
		for (pos = ARA_HDR; entry_next(&st, &pos, &e);) {
			if (e.kind != KIND_CLIENT)
				continue;
			out[n++] = 0x4F;
			out[n++] = e.aid_len;
			memcpy(out + n, e.aid, e.aid_len);
			n += e.aid_len;
		}
		break;
	case RETR_CONFIG:
		v = ram.n_configs * 7u;
		out = SS_ALLOC_N(3 + len_size(v) + v);
		if (!out)
			break;
		n = put_tag(out, 0xFF7F);
		n += put_len(out + n, v);
		for (i = 0; i < ram.n_configs; i++) {
			out[n++] = 0xE4;
			out[n++] = 0x05;
			out[n++] = 0xE6;
			out[n++] = 0x03;
			memcpy(out + n, ram.configs[i], 3);
			n += 3;
		}
		break;
	default:
		*sw = SS_SW_ERR_CONDITIONS;
		break;
	}
	if (copy)
		SS_FREE(copy);
	store_free(&st);
	if (!out && *sw == SS_SW_OK)
		*sw = SS_SW_ERR_MEMORY;
	if (!out)
		return NULL;
	*len = n;
	return out;
}

/* The refresh tag the ARA-M shows: that of EF A015 and, with an ARF, the
 * first bytes of SHA-256 of it and the refresh tag of the ACMF, so that a
 * change of either changes it (4.1.2.1) */
static void current_tag(uint8_t *tag)
{
	uint8_t both[2 * TAG_LEN], hash[SS_SHA256_LEN];
	struct store st;
	struct arf a;

	memset(tag, 0, TAG_LEN);
	if (store_load(&st) != SS_SW_OK)
		return;
	memcpy(tag, st.buf, TAG_LEN);
	memset(&a, 0, sizeof(a));
	if (!(options_of(&st, ss_ara_m_aid, sizeof(ss_ara_m_aid)) & ARA_OPT_NO_ARF) && arf_load(&a) && a.present) {
		memcpy(both, tag, TAG_LEN);
		memcpy(both + TAG_LEN, a.tag, TAG_LEN);
		ss_sha256(hash, both, sizeof(both));
		memcpy(tag, hash, TAG_LEN);
	}
	arf_free(&a);
	store_free(&st);
}

/* Start a retrieval: the answer from its beginning, at most max bytes */
static uint16_t retr_start(struct retr *rt, struct ss_applet_cmd *cmd, size_t max)
{
	uint8_t *all;
	size_t len = 0, n;
	uint16_t sw;

	all = build(rt, &len, &sw);
	if (!all)
		return sw;
	n = len < max ? len : max;
	memcpy(cmd->rsp, all, n);
	cmd->rsp_len = n;
	rt->offset = n;
	rt->total = len;
	current_tag(rt->tag);
	ss_utils_crc32(rt->crc, all, len, NULL, 0);
	SS_FREE(all);
	if (n == len)
		rt->kind = rt->block ? rt->kind : RETR_NONE;
	return SS_SW_OK;
}

/* The next bytes of a retrieval, from offset, at most max bytes */
static uint16_t retr_next(struct retr *rt, struct ss_applet_cmd *cmd, size_t offset, size_t max)
{
	uint8_t tag[TAG_LEN], crc[4], *all;
	size_t len = 0, n;
	uint16_t sw;

	if (rt->kind == RETR_NONE)
		return SS_SW_ERR_CONDITIONS;
	/* the rules changed in between (4.1, "Concurrency of Rule Retrieval
	 * and Rule Storage") */
	current_tag(tag);
	all = build(rt, &len, &sw);
	if (!all) {
		rt->kind = RETR_NONE;
		return sw == SS_SW_ERR_REF_NOT_FOUND ? SS_SW_ERR_DATA_INVALIDATED : sw;
	}
	ss_utils_crc32(crc, all, len, NULL, 0);
	if ((rt->kind != RETR_SPECIFIC && rt->kind != RETR_CONFIG && rt->kind != RETR_CLIENTS &&
	     memcmp(tag, rt->tag, TAG_LEN)) ||
	    memcmp(crc, rt->crc, 4) || len != rt->total) {
		SS_FREE(all);
		rt->kind = RETR_NONE;
		return SS_SW_ERR_DATA_INVALIDATED;
	}
	n = len - offset < max ? len - offset : max;
	memcpy(cmd->rsp, all + offset, n);
	cmd->rsp_len = n;
	SS_FREE(all);
	rt->offset = offset + n;
	if (rt->offset == len && !rt->block)
		rt->kind = RETR_NONE;
	return SS_SW_OK;
}

/* Bytes the response may have */
static size_t rsp_room(const struct ss_applet_cmd *cmd)
{
	size_t max = cmd->rsp_max < 256 ? cmd->rsp_max : 256;

	return cmd->le && cmd->le < max ? cmd->le : max;
}

/* ------------------------------------------------------------------------
 * Changes of the rules
 * ---------------------------------------------------------------------- */

/* Command-Store-REF-AR-DO (5-2) */
static uint16_t store_rule(const uint8_t *aid, size_t aid_len, const uint8_t *v, size_t n)
{
	struct rule r, old;
	struct store st;
	const uint8_t *list;
	uint8_t *out = NULL;
	size_t len, pos, start, o = 0;
	struct entry e;
	bool replaced = false;
	int rc;
	uint16_t sw;

	/* the value of Command-Store-REF-AR-DO is one REF-AR-DO; other data
	 * objects next to it are unknown ones */
	{
		struct tlv t;
		size_t used = tlv_get(v, n, &t, false), p = used;

		if (!used || t.tag != 0xE2)
			return SS_SW_ERR_DATA;
		rc = parse_ref_ar(t.val, t.len, &r, false);
		while (rc != PARSE_ERR && p < n) {
			struct tlv u;
			size_t more = tlv_get(v + p, n - p, &u, false);

			if (!more || tag_reserved(u.tag))
				rc = PARSE_ERR;
			else
				rc = PARSE_DROPPED;
			p += more;
		}
	}
	if (rc == PARSE_ERR)
		return SS_SW_ERR_DATA;

	sw = store_load(&st);
	if (sw != SS_SW_OK)
		return sw;
	/* the same REF-DO in another ARA (5.1.1.1, conflict detection) */
	for (pos = ARA_HDR; entry_next(&st, &pos, &e);) {
		size_t q = 0;

		if (e.kind != KIND_RULES || aid_eq(e.aid, e.aid_len, aid, aid_len))
			continue;
		while (rule_next(e.data, e.len, &q, &old)) {
			if (ref_equal(&old, &r)) {
				store_free(&st);
				return SS_SW_ERR_FILE_EXISTS;
			}
		}
	}

	rules_of(&st, aid, aid_len, &list, &len);
	out = SS_ALLOC_N(len + put_rule(NULL, &r) + put_rule(NULL, &r) + 1);
	if (!out) {
		store_free(&st);
		return SS_SW_ERR_MEMORY;
	}
	for (pos = 0, start = 0; rule_next(list, len, &pos, &old); start = pos) {
		if (!ref_equal(&old, &r)) {
			memcpy(out + o, list + start, pos - start);
			o += pos - start;
			continue;
		}
		/* overwrite (table 5-3): an access rule of the other type stays */
		if (!r.has_apdu && old.has_apdu) {
			r.has_apdu = true;
			r.apdu = old.apdu;
			r.apdu_len = old.apdu_len;
		}
		if (!r.has_nfc && old.has_nfc) {
			r.has_nfc = true;
			r.nfc = old.nfc;
		}
		if (!r.has_perm && old.has_perm) {
			r.has_perm = true;
			memcpy(r.perm, old.perm, PERM_LEN);
		}
		o += put_rule(out + o, &r);
		replaced = true;
	}
	if (!replaced)
		o += put_rule(out + o, &r);
	sw = entry_set(&st, KIND_RULES, aid, aid_len, out, o);
	SS_FREE(out);
	if (sw == SS_SW_OK)
		sw = store_save(&st, true);
	store_free(&st);
	if (sw != SS_SW_OK)
		return sw;
	SS_LOGP(SADMIN, LINFO, "ARA %s: rule stored\n", ss_hexdump(aid, aid_len));
	/* unknown data objects left out (5.1.2.2) */
	return rc == PARSE_DROPPED ? 0x6382 : SS_SW_OK;
}

/* Command-Delete (5-4) */
static uint16_t delete_rules(const uint8_t *aid, size_t aid_len, const uint8_t *v, size_t n)
{
	struct rule sel, r;
	struct store st;
	struct tlv t;
	const uint8_t *list;
	uint8_t *out;
	size_t len, pos, start, o = 0, used = 0;
	enum { ALL, BY_AID, BY_REF, PARTS } mode = ALL;
	bool changed = false;
	uint16_t sw;

	memset(&sel, 0, sizeof(sel));
	if (n) {
		used = tlv_get(v, n, &t, false);
		if (!used || used != n)
			return SS_SW_ERR_DATA;
		if ((t.tag == 0x4F && (t.len == 0 || (t.len >= 5 && t.len <= 16))) || (t.tag == 0xC0 && !t.len)) {
			mode = BY_AID;
			memcpy(sel.ref, v, used);
			sel.aid_ref_len = used;
		} else if (t.tag == 0xE1) {
			mode = BY_REF;
			if (parse_ref(t.val, t.len, &sel) == PARSE_ERR)
				return SS_SW_ERR_DATA;
		} else if (t.tag == 0xE2) {
			mode = PARTS;
			if (parse_ref_ar(t.val, t.len, &sel, true) == PARSE_ERR)
				return SS_SW_ERR_DATA;
		} else {
			return SS_SW_ERR_DATA;
		}
	}

	sw = store_load(&st);
	if (sw != SS_SW_OK)
		return sw;
	rules_of(&st, aid, aid_len, &list, &len);
	out = SS_ALLOC_N(len + 1);
	if (!out) {
		store_free(&st);
		return SS_SW_ERR_MEMORY;
	}
	for (pos = 0, start = 0; rule_next(list, len, &pos, &r); start = pos) {
		bool match;

		switch (mode) {
		case ALL:
			match = true;
			break;
		case BY_AID:
			match = r.aid_ref_len && r.aid_ref_len == sel.aid_ref_len &&
				!memcmp(r.ref, sel.ref, sel.aid_ref_len);
			break;
		default:
			match = ref_equal(&r, &sel);
			break;
		}
		if (match && mode == PARTS) {
			/* table 5-5 */
			bool had = (sel.has_apdu && r.has_apdu) || (sel.has_nfc && r.has_nfc) ||
				   (sel.has_perm && r.has_perm);

			if (sel.has_apdu)
				r.has_apdu = false;
			if (sel.has_nfc)
				r.has_nfc = false;
			if (sel.has_perm)
				r.has_perm = false;
			if (!had) {
				match = false;
			} else if (r.has_apdu || r.has_nfc || r.has_perm) {
				o += put_rule(out + o, &r);
				changed = true;
				continue;
			}
		}
		if (match) {
			changed = true;
			continue;
		}
		memcpy(out + o, list + start, pos - start);
		o += pos - start;
	}
	if (!changed) {
		SS_FREE(out);
		store_free(&st);
		return SS_SW_ERR_REF_NOT_FOUND;
	}
	sw = entry_set(&st, KIND_RULES, aid, aid_len, o ? out : NULL, o);
	SS_FREE(out);
	if (sw == SS_SW_OK)
		sw = store_save(&st, true);
	store_free(&st);
	return sw;
}

/* Command-Update-Refresh-Tag-DO (5-6) */
static uint16_t update_tag(void)
{
	struct store st;
	uint16_t sw = store_load(&st);

	if (sw == SS_SW_OK)
		sw = store_save(&st, true);
	store_free(&st);
	return sw;
}

/* Command-Register-Client-AIDs-DO (5-7): ARA-Cs that are installed */
static uint16_t register_clients(const uint8_t *v, size_t n)
{
	struct ss_applet_instance inst;
	struct store st;
	struct entry e;
	struct tlv t;
	size_t pos, used;
	bool added = false;
	uint16_t sw;

	/* one or more AID-REF-DOs with an AID */
	for (pos = 0; pos < n; pos += used) {
		used = tlv_get(v + pos, n - pos, &t, false);
		if (!used || t.tag != 0x4F || t.len < 5 || t.len > 16)
			return SS_SW_ERR_DATA;
	}
	if (!n)
		return SS_SW_ERR_DATA;
	sw = store_load(&st);
	for (pos = 0; sw == SS_SW_OK && pos < n; pos += used) {
		used = tlv_get(v + pos, n - pos, &t, false);
		if (is_ara_m(t.val, t.len) || !ara_installed(t.val, t.len, &inst) ||
		    entry_find(&st, KIND_CLIENT, t.val, t.len, &e))
			continue;
		sw = entry_set(&st, KIND_CLIENT, t.val, t.len, (const uint8_t *)"", 0);
		added = sw == SS_SW_OK;
	}
	/* the consolidated rules changed */
	if (sw == SS_SW_OK && added)
		sw = store_save(&st, true);
	store_free(&st);
	return sw;
}

/* ------------------------------------------------------------------------
 * STORE DATA (5.1)
 * ---------------------------------------------------------------------- */

/* Run a complete Command-Store-REF-AR-DO or Command-Register-Client-AIDs-DO */
static uint16_t recv_run(uint8_t tag, const uint8_t *aid, size_t aid_len, const uint8_t *v, size_t n)
{
	return tag == 0xF0 ? store_rule(aid, aid_len, v, n) : register_clients(v, n);
}

/* Continue a REF-AR-DO received in blocks (Block-DO, 6.3) */
static uint16_t recv_block(const uint8_t *aid, size_t aid_len, size_t off, size_t blen, const uint8_t *d, size_t n)
{
	uint16_t sw;

	if (!ram.recv || !ram.recv_block || !aid_eq(ram.recv_aid, ram.recv_aid_len, aid, aid_len)) {
		recv_drop();
		return SS_SW_ERR_DATA;
	}
	/* the next block, or the last one again */
	if (n != blen || (off != ram.recv_blk_off + ram.recv_blk_len && off != ram.recv_blk_off) ||
	    off > ram.recv_need || blen > ram.recv_need - off)
		return SS_SW_ERR_DATA;
	memcpy(ram.recv + off, d, n);
	ram.recv_blk_off = off;
	ram.recv_blk_len = blen;
	ram.recv_got = off + blen;
	if (ram.recv_got < ram.recv_need)
		return SS_SW_OK;
	sw = recv_run(ram.recv_tag, aid, aid_len, ram.recv, ram.recv_need);
	recv_drop();
	return sw;
}

static uint16_t store_data(const uint8_t *aid, size_t aid_len, uint8_t iface, struct ss_applet_cmd *cmd, bool direct)
{
	struct store st;
	struct tlv blk, t;
	size_t pos = 0, used, m, off = 0, blen = 0, max;
	bool m_role = is_ara_m(aid, aid_len), block = false, last = cmd->p1 & 0x80, get = cmd->p1 & 0x01;
	uint8_t opts;
	uint16_t sw;

	cmd->rsp_len = 0;
	/* P1: BER-TLV data ('10' in b5 b4), not encrypted */
	if ((cmd->p1 & 0x18) != 0x10 || (cmd->p1 & 0x60))
		return SS_SW_ERR_P1P2_INCORRECT;

	/* changes on a logical channel only if the install parameters allow
	 * them */
	if (direct && !get) {
		sw = store_load(&st);
		if (sw != SS_SW_OK)
			return sw;
		opts = options_of(&st, aid, aid_len);
		store_free(&st);
		if (!(opts & ARA_OPT_DIRECT))
			return SS_SW_ERR_SECURITY_STATUS;
	}

	/* a session on another interface ends (5.1.1) */
	if (iface != ram.iface) {
		recv_drop();
		memset(&ram.retr, 0, sizeof(ram.retr));
		ram.iface = iface;
	}

	/* the following bytes of a REF-AR-DO (or of the AIDs) */
	if (ram.recv && !ram.recv_block) {
		if (aid_eq(ram.recv_aid, ram.recv_aid_len, aid, aid_len) && cmd->p2 == ram.recv_p2) {
			if (cmd->lc > ram.recv_need - ram.recv_got) {
				recv_drop();
				return SS_SW_ERR_DATA;
			}
			memcpy(ram.recv + ram.recv_got, cmd->data, cmd->lc);
			ram.recv_got += cmd->lc;
			if (ram.recv_got == ram.recv_need) {
				sw = recv_run(ram.recv_tag, aid, aid_len, ram.recv, ram.recv_need);
				recv_drop();
				return sw;
			}
			if (last) {
				/* the last block came before the whole value */
				recv_drop();
				return SS_SW_ERR_DATA;
			}
			ram.recv_p2++;
			return SS_SW_OK;
		}
		recv_drop();
		if (cmd->p2 != 0x00)
			return SS_SW_ERR_P1P2_INCORRECT;
	}

	if (!cmd->lc)
		return SS_SW_ERR_LENGTH;
	/* Block-DO */
	if (cmd->data[0] == 0xE7) {
		used = tlv_get(cmd->data, cmd->lc, &blk, true);
		if (!used || blk.len != 3 || blk.hdr + 3 > cmd->lc)
			return SS_SW_ERR_DATA;
		block = true;
		off = ((size_t)blk.val[0] << 8) | blk.val[1];
		blen = blk.val[2];
		pos = used;
		/* the next part of a REF-AR-DO */
		if (!get && off)
			return recv_block(aid, aid_len, off, blen, cmd->data + pos, cmd->lc - pos);
	} else if (ram.recv && ram.recv_block) {
		/* a rule storage session with Block-DO goes on with Block-DO */
		recv_drop();
		return SS_SW_ERR_CONDITIONS;
	}
	if (pos >= cmd->lc)
		return SS_SW_ERR_DATA;
	used = tlv_get(cmd->data + pos, cmd->lc - pos, &t, true);
	if (!used)
		return SS_SW_ERR_DATA;
	m = cmd->lc - pos - t.hdr;
	if (t.tag < 0xF0 || t.tag > 0xF8)
		return SS_SW_ERR_DATA;
	if (block && t.tag != 0xF0 && t.tag != 0xF3 && t.tag != 0xF4 && t.tag != 0xF5)
		return SS_SW_ERR_CONDITIONS;
	/* P1 b1: response data expected */
	if (get != (t.tag >= 0xF3 && t.tag != 0xF7))
		return SS_SW_ERR_P1P2_INCORRECT;
	if (t.tag != 0xF0 && t.tag != 0xF7 && m != t.len)
		return SS_SW_ERR_DATA;

	if (t.tag == 0xF0 && !m_role) {
		bool connected;

		sw = store_load(&st);
		if (sw != SS_SW_OK)
			return sw;
		connected = client_connected(&st, aid, aid_len);
		store_free(&st);
		if (!connected)
			return SS_SW_ERR_CONDITIONS;
	}
	if (!m_role && (t.tag == 0xF4 || t.tag == 0xF6 || t.tag == 0xF7 || t.tag == 0xF8))
		return 0x6981;

	switch (t.tag) {
	case 0xF0:
	case 0xF7:
		if (m > t.len || (t.tag == 0xF7 && block))
			return SS_SW_ERR_DATA;
		if (block && (off != 0 || m != blen))
			return SS_SW_ERR_DATA;
		if (m == t.len)
			return recv_run((uint8_t)t.tag, aid, aid_len, t.val, m);
		if (!block && last)
			return SS_SW_ERR_DATA;
		if (t.len > ARA_RECV_MAX)
			return SS_SW_ERR_NO_SPACE;
		ram.recv = SS_ALLOC_N(t.len);
		if (!ram.recv)
			return SS_SW_ERR_MEMORY;
		memcpy(ram.recv, t.val, m);
		ram.recv_tag = (uint8_t)t.tag;
		ram.recv_need = t.len;
		ram.recv_got = m;
		ram.recv_aid_len = (uint8_t)aid_len;
		memcpy(ram.recv_aid, aid, aid_len);
		ram.recv_p2 = (uint8_t)(cmd->p2 + 1);
		ram.recv_block = block;
		ram.recv_blk_off = 0;
		ram.recv_blk_len = m;
		return SS_SW_OK;
	case 0xF1:
		return delete_rules(aid, aid_len, t.val, t.len);
	case 0xF2:
		return t.len ? SS_SW_ERR_DATA : update_tag();
	case 0xF3:
	case 0xF4:
	case 0xF6:
	case 0xF8:
		memset(&ram.retr, 0, sizeof(ram.retr));
		ram.retr.aid_len = (uint8_t)aid_len;
		memcpy(ram.retr.aid, aid, aid_len);
		if (t.tag == 0xF3) {
			ram.retr.kind = RETR_GET;
			if (t.len) {
				struct tlv a;
				struct entry e;
				bool reg;

				/* the rules of a registered ARA-C, asked from the ARA-M */
				if (!m_role || tlv_get(t.val, t.len, &a, false) != t.len || a.tag != 0x4F ||
				    a.len < 5 || a.len > 16)
					return SS_SW_ERR_DATA;
				if (store_load(&st) != SS_SW_OK)
					return SS_SW_ERR_MEMORY;
				reg = entry_find(&st, KIND_CLIENT, a.val, a.len, &e);
				store_free(&st);
				if (!reg)
					return SS_SW_ERR_REF_NOT_FOUND;
				ram.retr.aid_len = (uint8_t)a.len;
				memcpy(ram.retr.aid, a.val, a.len);
			}
		} else if (t.len) {
			return SS_SW_ERR_DATA;
		} else {
			ram.retr.kind = t.tag == 0xF4 ? RETR_ALL : t.tag == 0xF6 ? RETR_CLIENTS : RETR_CONFIG;
		}
		if (block && off != 0) {
			ram.retr.kind = RETR_NONE;
			return SS_SW_ERR_DATA;
		}
		ram.retr.block = block;
		ram.retr.blk_off = 0;
		max = block ? blen : rsp_room(cmd);
		if (max > rsp_room(cmd))
			max = rsp_room(cmd);
		sw = retr_start(&ram.retr, cmd, max);
		ram.retr.blk_len = cmd->rsp_len;
		if (sw != SS_SW_OK)
			ram.retr.kind = RETR_NONE;
		return sw;
	case 0xF5:
		if (t.len)
			return SS_SW_ERR_DATA;
		if (ram.retr.kind == RETR_NONE || block != ram.retr.block)
			return SS_SW_ERR_CONDITIONS;
		if (!block)
			return retr_next(&ram.retr, cmd, ram.retr.offset, rsp_room(cmd));
		/* the next block, or the last one again */
		if (off != ram.retr.blk_off + ram.retr.blk_len && off != ram.retr.blk_off)
			return SS_SW_ERR_DATA;
		if (off > ram.retr.total)
			return SS_SW_ERR_DATA;
		max = blen < rsp_room(cmd) ? blen : rsp_room(cmd);
		sw = retr_next(&ram.retr, cmd, off, max);
		if (sw == SS_SW_OK) {
			ram.retr.blk_off = off;
			ram.retr.blk_len = cmd->rsp_len;
		}
		return sw;
	default:
		/* Command-Get-Next only after a retrieval; other tags */
		return SS_SW_ERR_DATA;
	}
}

/* ------------------------------------------------------------------------
 * GET DATA (4.1)
 * ---------------------------------------------------------------------- */

struct ara_session {
	uint8_t aid[SS_APPLET_AID_MAX];
	uint8_t aid_len;
	/* no command since the SELECT */
	bool fresh;
	/* this Access Control Enforcer is counted (5.1.2.1) */
	bool counted;
	struct retr retr;
};

/* An Access Control Enforcer accessed the ARA-M; version of its device
 * interface */
static void enforcer_seen(struct ara_session *s, const uint8_t *version)
{
	static const uint8_t v1_0[3] = { 0x01, 0x00, 0x00 };
	unsigned int i;

	if (s->counted)
		return;
	s->counted = true;
	if (!version)
		version = v1_0;
	for (i = 0; i < ram.n_configs; i++) {
		if (!memcmp(ram.configs[i], version, 3))
			return;
	}
	if (ram.n_configs < CONFIGS_MAX)
		memcpy(ram.configs[ram.n_configs++], version, 3);
}

static uint16_t get_data(struct ara_session *s, struct ss_applet_cmd *cmd, bool fresh)
{
	/* ARAM-Config-DO: version 1.1.0 of the device interface (6-11) */
	static const uint8_t config[] = { 0xDF, 0x21, 0x07, 0xE5, 0x05, 0xE6, 0x03, 0x01, 0x01, 0x00 };
	uint16_t p1p2 = (uint16_t)(cmd->p1 << 8 | cmd->p2);
	struct tlv t, v;
	uint16_t sw;

	if (!is_ara_m(s->aid, s->aid_len))
		return SS_SW_ERR_INS;
	switch (p1p2) {
	case 0xFF40:
		if (cmd->lc)
			return SS_SW_ERR_LENGTH;
		enforcer_seen(s, NULL);
		memset(&s->retr, 0, sizeof(s->retr));
		s->retr.kind = RETR_ALL;
		s->retr.aid_len = sizeof(ss_ara_m_aid);
		memcpy(s->retr.aid, ss_ara_m_aid, sizeof(ss_ara_m_aid));
		sw = retr_start(&s->retr, cmd, rsp_room(cmd));
		if (sw != SS_SW_OK) {
			s->retr.kind = RETR_NONE;
			return sw;
		}
		/* no rules: 'referenced data not found' (4.1.2.2) */
		if (s->retr.total == 3) {
			cmd->rsp_len = 0;
			s->retr.kind = RETR_NONE;
			return SS_SW_ERR_REF_NOT_FOUND;
		}
		return SS_SW_OK;
	case 0xFF50:
		enforcer_seen(s, NULL);
		memset(&s->retr, 0, sizeof(s->retr));
		if (!cmd->lc || tlv_get(cmd->data, cmd->lc, &t, false) != cmd->lc || t.tag != 0xE1 ||
		    parse_ref(t.val, t.len, &s->retr.ref) == PARSE_ERR)
			return SS_SW_ERR_DATA;
		s->retr.kind = RETR_SPECIFIC;
		sw = retr_start(&s->retr, cmd, rsp_room(cmd));
		if (sw != SS_SW_OK)
			s->retr.kind = RETR_NONE;
		return sw;
	case 0xFF60:
		if (cmd->lc)
			return SS_SW_ERR_LENGTH;
		return retr_next(&s->retr, cmd, s->retr.offset, rsp_room(cmd));
	case 0xDF20:
		if (cmd->lc)
			return SS_SW_ERR_LENGTH;
		enforcer_seen(s, NULL);
		cmd->rsp[0] = 0xDF;
		cmd->rsp[1] = 0x20;
		cmd->rsp[2] = TAG_LEN;
		current_tag(cmd->rsp + 3);
		cmd->rsp_len = 3 + TAG_LEN;
		return SS_SW_OK;
	case 0xDF21:
		/* right after the SELECT only (4.1.1.1) */
		if (!fresh)
			return SS_SW_ERR_CONDITIONS;
		if (!cmd->lc || tlv_get(cmd->data, cmd->lc, &t, false) != cmd->lc || t.tag != 0xE4 ||
		    tlv_get(t.val, t.len, &v, false) != t.len || v.tag != 0xE6 || v.len != 3)
			return SS_SW_ERR_DATA;
		enforcer_seen(s, v.val);
		memcpy(cmd->rsp, config, sizeof(config));
		cmd->rsp_len = sizeof(config);
		return SS_SW_OK;
	default:
		return SS_SW_ERR_P1P2_INCORRECT;
	}
}

/* ------------------------------------------------------------------------
 * The module
 * ---------------------------------------------------------------------- */

/* Remove what an instance left (rules, options, registration) */
static uint16_t forget(struct store *st, const uint8_t *aid, size_t aid_len, bool *tag)
{
	struct entry e;
	size_t pos;
	uint16_t sw = SS_SW_OK;

	if (entry_find(st, KIND_RULES, aid, aid_len, &e)) {
		sw = entry_set(st, KIND_RULES, aid, aid_len, NULL, 0);
		*tag = true;
	}
	if (sw == SS_SW_OK && entry_find(st, KIND_OPTIONS, aid, aid_len, &e))
		sw = entry_set(st, KIND_OPTIONS, aid, aid_len, NULL, 0);
	if (sw == SS_SW_OK && entry_find(st, KIND_CLIENT, aid, aid_len, &e)) {
		sw = entry_set(st, KIND_CLIENT, aid, aid_len, NULL, 0);
		*tag = true;
	}
	/* the ARA-M goes with the registrations to it */
	for (pos = ARA_HDR; sw == SS_SW_OK && is_ara_m(aid, aid_len) && entry_next(st, &pos, &e);) {
		if (e.kind != KIND_CLIENT)
			continue;
		{
			uint8_t client[SS_APPLET_AID_MAX];
			uint8_t len = e.aid_len;

			memcpy(client, e.aid, len);
			sw = entry_set(st, KIND_CLIENT, client, len, NULL, 0);
			*tag = true;
			pos = ARA_HDR;
		}
	}
	return sw;
}

static uint16_t ara_install(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t params_len)
{
	struct store st;
	bool tag = false;
	uint16_t sw;

	/* install parameters: none, or one byte of options */
	if (params_len > 1)
		return SS_SW_ERR_DATA;
	sw = store_load(&st);
	if (sw != SS_SW_OK)
		return sw;
	sw = forget(&st, aid, aid_len, &tag);
	if (sw == SS_SW_OK && params_len && params[0])
		sw = entry_set(&st, KIND_OPTIONS, aid, aid_len, params, 1);
	if (sw == SS_SW_OK)
		sw = store_save(&st, tag);
	store_free(&st);
	return sw;
}

static void ara_uninstall(const uint8_t *aid, size_t aid_len)
{
	struct store st;
	bool tag = false;

	if (ram.recv && aid_eq(ram.recv_aid, ram.recv_aid_len, aid, aid_len))
		recv_drop();
	if (store_load(&st) != SS_SW_OK)
		return;
	if (forget(&st, aid, aid_len, &tag) == SS_SW_OK)
		store_save(&st, tag);
	store_free(&st);
}

static uint16_t ara_select(void **priv, const uint8_t *aid, size_t aid_len, uint8_t *rsp, size_t *rsp_len)
{
	struct ara_session *s = SS_ALLOC(*s);

	(void)rsp;
	if (!s)
		return SS_SW_ERR_MEMORY;
	memset(s, 0, sizeof(*s));
	memcpy(s->aid, aid, aid_len);
	s->aid_len = (uint8_t)aid_len;
	s->fresh = true;
	*priv = s;
	*rsp_len = 0;
	return SS_SW_OK;
}

static void ara_deselect(void *priv)
{
	if (priv)
		SS_FREE(priv);
}

static uint16_t ara_process(void *priv, struct ss_applet_cmd *cmd)
{
	struct ara_session *s = priv;
	bool fresh;

	cmd->rsp_len = 0;
	if (!s)
		return SS_SW_ERR_MEMORY;
	fresh = s->fresh;
	s->fresh = false;
	if (!(ss_apdu_cla_strip(cmd->cla) & 0x80))
		return SS_SW_ERR_CLA;
	switch (cmd->ins) {
	case INS_GET_DATA:
		return get_data(s, cmd, fresh);
	case INS_STORE_DATA:
		return store_data(s->aid, s->aid_len, (uint8_t)(IFACE_CHANNEL + cmd->channel), cmd, true);
	default:
		return SS_SW_ERR_INS;
	}
}

static uint16_t ara_process_data(const uint8_t *aid, size_t aid_len, struct ss_applet_cmd *cmd)
{
	cmd->rsp_len = 0;
	if (cmd->ins != INS_STORE_DATA)
		return SS_SW_ERR_INS;
	return store_data(aid, aid_len, IFACE_SD, cmd, false);
}

static const struct ss_applet_ops ara_ops = {
	.install = ara_install,
	.select = ara_select,
	.deselect = ara_deselect,
	.process = ara_process,
	.uninstall = ara_uninstall,
	.process_data = ara_process_data,
};

const struct ss_applet_module ss_ara_module = {
	.name = "ARA",
	.elf_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C },
	.elf_aid_len = 8,
	.module_aid = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x00 },
	.module_aid_len = 9,
	.ops = &ara_ops,
};
