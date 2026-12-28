/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Evaluation of access rules (ETSI TS 102 221 V17.4.0 9.2.4, ISO/IEC 7816-4
 * "access rules"). A rule is a sequence of an access mode data object
 * (AM_DO) and its security condition data objects (SC_DOs), repeated:
 *
 *   AM_DO '80' AM byte          the command classes it covers (bit mask)
 *   AM_DO '81'..'8F' header     a command by CLA/INS/P1/P2 (b4..b1 of the
 *                               tag say which bytes follow)
 *   SC_DO '90'                  always
 *   SC_DO '97'                  never
 *   SC_DO 'A4' { '83' key reference, '95' usage qualifier }  a PIN
 *
 *   SC_DO 'A0' { SC_DOs }        OR: at least one holds
 *   SC_DO 'AF' { SC_DOs }        AND: all hold
 *   SC_DO 'A7' { SC_DOs }        NOT: none holds
 *
 * The SC_DOs that follow an AM_DO must all hold: a bare sequence is an AND
 * (ETSI TS 102 222 Annex B), an OR needs the 'A0' template. OR and AND
 * templates need at least two conditions (TS 102 222 5.2), templates nest up
 * to SC_NESTING_MAX levels. Several AM_DOs that cover the command are an OR
 * (TS 102 221 E.3.1): access is granted when the conditions of one of them
 * hold. SC byte '9E' and the secure messaging CRTs refuse access.
 *
 * The rule of a file comes from its FCP (TS 102 221 9.2.4): referenced in
 * EF.ARR ('8B', 9.2.7), in the expanded format ('AB', 9.2.6: the same data
 * objects as a record of EF.ARR), or in the compact format ('8C', 9.2.5),
 * which compact_rule() turns into data objects.
 */

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "access.h"
#include "apdu.h"
#include "context.h"
#include "btlv.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "uicc_pin.h"

#define FID_MF 0x3f00

/* FCP security attributes (TS 102 221 table 11.2) */
#define TAG_SEC_REFERENCED 0x8b
#define TAG_SEC_COMPACT 0x8c
#define TAG_SEC_EXPANDED 0xab

/* Data objects of an access rule */
#define AM_BYTE 0x80
#define AM_HEADER_FIRST 0x81
#define AM_HEADER_LAST 0x8f
#define AM_PROPRIETARY 0x9c
#define SC_ALWAYS 0x90
#define SC_NEVER 0x97
#define SC_BYTE 0x9e
#define SC_CRT 0xa4
#define SC_CRT_KEY_REF 0x83
#define SC_CRT_USAGE 0x95
#define SC_OR 0xa0
#define SC_NOT 0xa7
#define SC_AND 0xaf
/* nesting of OR, AND and NOT templates */
#define SC_NESTING_MAX 4

/* AM byte: b8 set means b7..b4 are proprietary */
#define AM_PROPRIETARY_BITS 0x80
#define AM_STANDARD_HIGH_BITS 0x78

/* A '8B' value of 3 bytes: EF.ARR FID and record number */
#define ARR_REF_LEN 3

/* SC byte of the compact format (ISO/IEC 7816-4, TS 102 221 E.2.2): '00'
 * always, 'FF' never; else b8 all conditions (clear: at least one), b7
 * secure messaging, b6 external authentication, b5 user authentication,
 * b4..b1 a security environment */
#define SCB_ALWAYS 0x00
#define SCB_NEVER 0xff
#define SCB_ALL 0x80
#define SCB_SM 0x40
#define SCB_EXT_AUTH 0x20
#define SCB_USER_AUTH 0x10
/* The key reference of user authentication in the compact format, which the
 * SC byte does not carry: "the key reference is implicitly known" (TS 102
 * 221 E.2.3, there for ADM). This card takes ADM1. */
#define SCB_USER_KEY 0x0a
/* The data objects of one AM bit of the compact format: AM_DO '80' (3
 * bytes) and an SC_DO (at most the 8 of a CRT) */
#define COMPACT_DO_MAX 11

/* Next data object of a rule. Returns 1 with obj set, 0 at the end (only 'FF'
 * padding left), -1 if the rule is malformed. */
static int next_obj(const struct ss_buf *rule, size_t *pos, struct ber_tlv_hdr *obj)
{
	size_t i;

	if (*pos >= rule->len)
		return 0;
	if (rule->data[*pos] != 0xff && ss_btlv_parse_hdr(obj, rule->data + *pos, rule->len - *pos) == 0) {
		*pos += obj->total_len;
		return 1;
	}
	for (i = *pos; i < rule->len; i++) {
		if (rule->data[i] != 0xff)
			return -1;
	}
	return 0;
}

static bool rule_well_formed(const struct ss_buf *rule)
{
	struct ber_tlv_hdr obj;
	size_t pos = 0;
	int rc;

	while ((rc = next_obj(rule, &pos, &obj)) == 1)
		;
	return rc == 0;
}

/* The SC_DO of an SC byte of the compact format into out: always, never,
 * or the CRT of user authentication with the implicit key reference;
 * external authentication and secure messaging cannot be met at this
 * interface. Its length */
static size_t compact_sc(uint8_t scb, uint8_t *out)
{
	bool user = scb & SCB_USER_AUTH, other = scb & (SCB_SM | SCB_EXT_AUTH);

	if (scb == SCB_ALWAYS) {
		out[0] = SC_ALWAYS;
		out[1] = 0x00;
		return 2;
	}
	/* user authentication alone, or among others of which one is enough */
	if (scb != SCB_NEVER && user && (!other || !(scb & SCB_ALL))) {
		out[0] = SC_CRT;
		out[1] = 6;
		out[2] = SC_CRT_KEY_REF;
		out[3] = 1;
		out[4] = SCB_USER_KEY;
		out[5] = SC_CRT_USAGE;
		out[6] = 1;
		out[7] = 0x08;
		return 8;
	}
	out[0] = SC_NEVER;
	out[1] = 0x00;
	return 2;
}

/* The rule of the compact format c (TS 102 221 9.2.5, E.2): an AM byte and
 * one SC byte for each of its bits b7..b1 set, in that order, repeated. For
 * each bit an AM_DO '80' with that bit (and b8 of the AM byte) and the
 * SC_DO of its SC byte. NULL if it is malformed. */
static struct ss_buf *compact_rule(const struct ss_buf *c)
{
	struct ss_buf *rule;
	size_t pos = 0, n = 0, bits = 0;
	uint8_t am, bit;

	/* the size first */
	while (pos < c->len) {
		am = c->data[pos++];
		for (bit = 0x40; bit; bit >>= 1) {
			if (!(am & bit))
				continue;
			if (pos >= c->len)
				return NULL;
			pos++;
			bits++;
		}
	}
	if (!bits)
		return NULL;
	rule = ss_buf_try_alloc(bits * COMPACT_DO_MAX);
	if (!rule)
		return NULL;
	pos = 0;
	while (pos < c->len) {
		am = c->data[pos++];
		for (bit = 0x40; bit; bit >>= 1) {
			if (!(am & bit))
				continue;
			rule->data[n++] = AM_BYTE;
			rule->data[n++] = 1;
			rule->data[n++] = (uint8_t)((am & AM_PROPRIETARY_BITS) | bit);
			n += compact_sc(c->data[pos++], rule->data + n);
		}
	}
	rule->len = n;
	return rule;
}

void ss_access_populate(struct ss_lchan *lchan)
{
	struct ss_file *file = ss_get_file_from_path(&lchan->fs_path);
	struct ss_buf ref, other;
	struct ss_buf *rule;
	uint16_t arr_fid;
	uint8_t record = 0, se = 0xFF;
	size_t i;

	assert(file);
	/* a rule chosen by SE ID is taken again when the SE changed */
	if (file->access && file->access_se != 0xFF) {
		se = ss_uicc_pin_se(lchan);
		if (se == file->access_se)
			return;
		ss_buf_free(file->access);
		file->access = NULL;
	}
	if (file->access)
		return;

	/* the rule in the FCP itself: in the expanded format, or compact */
	rule = NULL;
	if (ss_fcp_get_tag_min_len(file->fci, TAG_SEC_EXPANDED, 1, &other) == 0) {
		rule = ss_buf_try_alloc(other.len);
		if (rule)
			memcpy(rule->data, other.data, other.len);
	} else if (ss_fcp_get_tag_min_len(file->fci, TAG_SEC_COMPACT, 1, &other) == 0) {
		rule = compact_rule(&other);
		if (!rule)
			SS_LOGP(SACCESS, LERROR, "malformed compact security attributes, every access is refused\n");
	}
	if (rule) {
		if (!rule_well_formed(rule)) {
			SS_LOGP(SACCESS, LERROR, "malformed access rule %s, every access is refused\n",
				ss_hexdump(rule->data, rule->len));
			ss_buf_free(rule);
			return;
		}
		file->access = rule;
		file->access_se = 0xFF;
		return;
	}
	if (ss_fcp_get_tag_min_len(file->fci, TAG_SEC_EXPANDED, 0, &other) == 0 ||
	    ss_fcp_get_tag_min_len(file->fci, TAG_SEC_COMPACT, 0, &other) == 0)
		return;
	if (ss_fcp_get_tag_min_len(file->fci, TAG_SEC_REFERENCED, 0, &ref) < 0) {
		SS_LOGP(SACCESS, LDEBUG, "no access rule referenced, every access is refused\n");
		return;
	}
	if (ref.len == ARR_REF_LEN) {
		record = ref.data[2];
		se = 0xFF;
	} else if (ref.len >= 4 && ref.len % 2 == 0) {
		/* FID, then pairs of SE ID and record number (table 9.0c):
		 * the record of the channel's security environment */
		if (se == 0xFF)
			se = ss_uicc_pin_se(lchan);
		for (i = 2; i + 1 < ref.len; i += 2) {
			if (ref.data[i] == se) {
				record = ref.data[i + 1];
				break;
			}
		}
		if (!record) {
			SS_LOGP(SACCESS, LERROR, "no access rule for SE%02x, every access is refused\n", se);
			return;
		}
	} else {
		SS_LOGP(SACCESS, LERROR, "access rule reference of %zu bytes, every access is refused\n", ref.len);
		return;
	}

	arr_fid = (uint16_t)ss_uint32_from_array(ref.data, 2);
	SS_LOGP(SACCESS, LDEBUG, "access rule in %04x record %u\n", arr_fid, record);
	rule = ss_fs_read_relative_file_record(&lchan->fs_path, arr_fid, record);
	if (!rule)
		return;
	if (!rule_well_formed(rule)) {
		SS_LOGP(SACCESS, LERROR, "malformed access rule %s, every access is refused\n",
			ss_hexdump(rule->data, rule->len));
		ss_buf_free(rule);
		return;
	}
	file->access = rule;
	file->access_se = se;
}

static bool am_byte_covers(enum ss_access_intention intention, uint8_t am)
{
	if (intention == SS_ACCESS_INTENTION_OTHER)
		return false;
	/* with b8 set, b7..b4 do not have their standard meaning */
	if ((intention & AM_STANDARD_HIGH_BITS) && (am & AM_PROPRIETARY_BITS))
		return false;
	return (intention & am) != 0;
}

/* AM_DO with a command header (CLA without the channel, INS, P1, P2): 1
 * match, 0 no match, -1 malformed */
static int header_covers(const uint8_t cmd[4], const struct ber_tlv_hdr *obj)
{
	uint8_t present = obj->tag_encoded & 0x0f; /* b4 CLA, b3 INS, b2 P1, b1 P2 */
	size_t n = 0, i;

	for (i = 0; i < 4; i++)
		n += (present >> (3 - i)) & 1;
	if (obj->value_len != n)
		return -1;
	n = 0;
	for (i = 0; i < 4; i++) {
		uint8_t want;

		if (!((present >> (3 - i)) & 1))
			continue;
		want = obj->value[n++];
		if (i == 0)
			want = ss_apdu_cla_strip(want);
		if (want != cmd[i])
			return 0;
	}
	return 1;
}

static int am_header_covers(const struct ss_apdu *apdu, const struct ber_tlv_hdr *obj)
{
	const uint8_t cmd[4] = { ss_apdu_cla_strip(apdu->hdr.cla), apdu->hdr.ins, apdu->hdr.p1, apdu->hdr.p2 };

	return header_covers(cmd, obj);
}

/* Key reference of a CRT SC_DO ('83' with one byte and a one-byte '95'), 0 if
 * it is not understood */
static uint8_t crt_key_ref(const struct ber_tlv_hdr *crt)
{
	struct ss_buf v = { .data = (uint8_t *)crt->value, .len = crt->value_len };
	struct ber_tlv_hdr obj;
	size_t pos = 0;
	uint8_t key = 0;
	bool usage = false;
	int rc;

	while ((rc = next_obj(&v, &pos, &obj)) == 1) {
		if (obj.tag_encoded == SC_CRT_KEY_REF && obj.value_len == 1)
			key = obj.value[0];
		else if (obj.tag_encoded == SC_CRT_USAGE && obj.value_len == 1)
			usage = true;
		else
			return 0;
	}
	return (rc == 0 && usage) ? key : 0;
}

static bool is_am(uint32_t tag)
{
	return tag == AM_BYTE || (tag >= AM_HEADER_FIRST && tag <= AM_HEADER_LAST) || tag == AM_PROPRIETARY;
}

static bool is_sc(uint32_t tag)
{
	switch (tag) {
	case SC_ALWAYS:
	case SC_NEVER:
	case SC_BYTE:
	case SC_CRT:
	case SC_OR:
	case SC_NOT:
	case SC_AND:
	case 0xb4: /* CRT for cryptographic checksum */
	case 0xb6: /* CRT for digital signature */
	case 0xb8: /* CRT for confidentiality */
		return true;
	default:
		return false;
	}
}

static int sc_satisfied(const struct ss_apdu *apdu, const struct ber_tlv_hdr *obj, unsigned int depth);

/* Evaluate the SC_DOs inside a logic template: counts those that hold and
 * those present. Returns -1 if the content is malformed or not an SC_DO. */
static int template_counts(const struct ss_apdu *apdu, const struct ber_tlv_hdr *tmpl, unsigned int depth,
			   unsigned int *n_true, unsigned int *n_all)
{
	struct ss_buf v = { .data = (uint8_t *)tmpl->value, .len = tmpl->value_len };
	struct ber_tlv_hdr obj;
	size_t pos = 0;
	int rc;

	*n_true = 0;
	*n_all = 0;
	while ((rc = next_obj(&v, &pos, &obj)) == 1) {
		if (!is_sc(obj.tag_encoded))
			return -1;
		(*n_all)++;
		if (sc_satisfied(apdu, &obj, depth + 1))
			(*n_true)++;
	}
	return rc;
}

/* Whether the access domain of an application's file view grants a key
 * reference (TS 102 226 8.2.1.3.2.5.2): application PINs '01'..'08' in
 * byte 1, ADM1..ADM8 ('0A'..'11') in byte 2, ADM9, ADM10 ('12', '13') and
 * any local PIN ('81'..'88') in byte 3 */
static bool domain_grants(const struct ss_access_domain *ad, uint8_t key)
{
	if (ad->adp == SS_ADP_FULL)
		return true;
	if (ad->adp != SS_ADP_UICC)
		return false;
	if (key >= 0x01 && key <= 0x08)
		return (ad->add[0] >> (key - 0x01)) & 1;
	if (key >= 0x0A && key <= 0x11)
		return (ad->add[1] >> (key - 0x0A)) & 1;
	if (key == 0x12 || key == 0x13)
		return (ad->add[2] >> (key - 0x12)) & 1;
	if (key >= 0x81 && key <= 0x88)
		return (ad->add[2] >> 3) & 1;
	return false;
}

/* Evaluate one SC_DO: 1 satisfied, 0 not */
static int sc_satisfied(const struct ss_apdu *apdu, const struct ber_tlv_hdr *obj, unsigned int depth)
{
	const struct ss_access_domain *ad = apdu->ctx && apdu->ctx->access_domain.on ? &apdu->ctx->access_domain : NULL;
	unsigned int n_true, n_all;
	uint8_t key;

	switch (obj->tag_encoded) {
	case SC_ALWAYS:
		/* an application with the UICC access mechanism needs its
		 * ALWAYS bit */
		if (ad && ad->adp == SS_ADP_UICC)
			return (ad->add[2] >> 2) & 1;
		return ad ? ad->adp == SS_ADP_FULL : 1;
	case SC_CRT:
		key = crt_key_ref(obj);
		if (!key) {
			SS_LOGP(SACCESS, LERROR, "security condition not understood\n");
			return 0;
		}
		/* the PIN states at the terminal interface do not count for
		 * an application's view (TS 102 226 6.2) */
		if (ad)
			return domain_grants(ad, key);
		if (!ss_uicc_pin_verified(key, apdu->lchan)) {
			SS_LOGP(SACCESS, LDEBUG, "key reference %02x not verified\n", key);
			return 0;
		}
		return 1;
	case SC_OR:
	case SC_AND:
	case SC_NOT:
		if (depth >= SC_NESTING_MAX || template_counts(apdu, obj, depth, &n_true, &n_all) < 0) {
			SS_LOGP(SACCESS, LERROR, "malformed or too deep template %02x\n",
				(unsigned int)obj->tag_encoded);
			return 0;
		}
		if (obj->tag_encoded == SC_NOT)
			return n_all >= 1 && n_true == 0;
		/* OR and AND relations have at least two conditions */
		if (n_all < 2) {
			SS_LOGP(SACCESS, LERROR, "template %02x with fewer than two conditions\n",
				(unsigned int)obj->tag_encoded);
			return 0;
		}
		if (obj->tag_encoded == SC_OR)
			return n_true >= 1;
		return n_true == n_all;
	default:
		/* never, SC byte, secure messaging CRTs */
		SS_LOGP(SACCESS, LDEBUG, "security condition %02x refuses access\n", (unsigned int)obj->tag_encoded);
		return 0;
	}
}

/* Whether an AM_DO covers the command: 1, 0, -1 malformed */
static int am_covers(const struct ss_apdu *apdu, const struct ber_tlv_hdr *obj, enum ss_access_intention intention)
{
	uint32_t tag = obj->tag_encoded;
	int m;

	if (tag == AM_BYTE) {
		if (obj->value_len != 1) {
			SS_LOGP(SACCESS, LERROR, "AM byte with %zu bytes\n", obj->value_len);
			return -1;
		}
		return am_byte_covers(intention, obj->value[0]);
	}
	if (tag >= AM_HEADER_FIRST && tag <= AM_HEADER_LAST) {
		m = am_header_covers(apdu, obj);
		if (m < 0)
			SS_LOGP(SACCESS, LERROR, "AM_DO %02x with %zu bytes\n", (unsigned int)tag, obj->value_len);
		return m;
	}
	/* '9C' (proprietary state machine) never covers a command */
	return 0;
}

/* Evaluate the rule of a file for a command: the sets of an AM_DO and its
 * SC_DOs that cover it are an OR (TS 102 221 E.2.1, E.3.1), the SC_DOs of
 * one set an AND; a set without SC_DO grants nothing */
static bool rule_allows(const struct ss_apdu *apdu, const struct ss_buf *rule, enum ss_access_intention intention)
{
	struct ber_tlv_hdr obj;
	size_t pos = 0;
	bool covering = false, set_ok = false, any = false;
	unsigned int n_sc = 0;
	int rc, m;

	while ((rc = next_obj(rule, &pos, &obj)) == 1) {
		uint32_t tag = obj.tag_encoded;

		if (!is_am(tag) && !is_sc(tag)) {
			SS_LOGP(SACCESS, LERROR, "access rule with unknown data object %02x\n", (unsigned int)tag);
			return false;
		}
		if (is_am(tag)) {
			/* the set before ends here */
			if (covering && set_ok && n_sc)
				return true;
			if (covering && !n_sc)
				SS_LOGP(SACCESS, LERROR, "access mode without security condition\n");
			m = am_covers(apdu, &obj, intention);
			if (m < 0)
				return false;
			covering = m == 1;
			any |= covering;
			set_ok = true;
			n_sc = 0;
			continue;
		}
		/* the SC_DOs of an AM_DO that does not cover the command */
		if (!covering)
			continue;
		n_sc++;
		if (set_ok && !sc_satisfied(apdu, &obj, 0))
			set_ok = false;
	}
	if (rc == 0 && covering && set_ok && n_sc)
		return true;
	if (covering && !n_sc)
		SS_LOGP(SACCESS, LERROR, "access mode without security condition\n");
	if (!any)
		SS_LOGP(SACCESS, LDEBUG, "no access mode covers the command\n");
	return false;
}

/* True while the card is personalized: no MF yet, or an MF in the creation
 * or initialization state (LCSI below '04'). In this state no access
 * condition applies (TS 102 221 11.1.1.4.9). Fail closed on anything odd. */
static bool personalization(const struct ss_list *path, bool *fail)
{
	struct ss_file *tip = ss_get_file_from_path(path);
	struct ss_list probe;
	struct ss_file *mf;
	struct ss_buf lcsi;
	bool mf_exists;

	*fail = false;
	if (!tip) {
		/* an empty path is fine only if there is no MF at all */
		ss_fs_init(&probe);
		mf_exists = !ss_list_empty(&probe);
		ss_path_reset(&probe);
		if (mf_exists) {
			SS_LOGP(SACCESS, LERROR, "no file selected although an MF exists\n");
			*fail = true;
			return false;
		}
		return true;
	}

	mf = SS_LIST_GET(path->next, struct ss_file, list);
	if (mf->fid != FID_MF) {
		SS_LOGP(SACCESS, LERROR, "path does not start at the MF\n");
		*fail = true;
		return false;
	}
	if (ss_fcp_get_tag_min_len(mf->fci, TS_102_221_IEI_FCP_LIFE_CYCLE_ST, 1, &lcsi) < 0 || lcsi.data[0] == 0) {
		SS_LOGP(SACCESS, LERROR, "MF without life cycle status\n");
		*fail = true;
		return false;
	}
	return lcsi.data[0] < 0x04;
}

bool ss_access_check_command(struct ss_apdu *apdu, enum ss_access_intention intention)
{
	struct ss_file *file;
	bool fail;

	if (personalization(&apdu->lchan->fs_path, &fail)) {
		SS_LOGP(SACCESS, LINFO, "card in personalization, no access conditions\n");
		return true;
	}
	if (fail)
		return false;

	file = ss_get_file_from_path(&apdu->lchan->fs_path);
	SS_LOGP(SACCESS, LDEBUG, "access to %s for %02x\n", ss_fs_utils_dump_path(&apdu->lchan->fs_path), intention);
	/* the security environment may have changed since the SELECT */
	if (file->access && file->access_se != 0xFF)
		ss_access_populate(apdu->lchan);
	if (!file->access) {
		SS_LOGP(SACCESS, LERROR, "no access rule loaded, access refused\n");
		return false;
	}
	return rule_allows(apdu, file->access, intention);
}

/* The GSM code of a key reference: application PINs and the universal PIN
 * CHV1, second PINs CHV2, ADM1.. from '4' */
static uint8_t gsm_code(uint8_t key)
{
	if ((key >= 0x01 && key <= 0x08) || key == 0x11)
		return 0x1;
	if (key >= 0x81 && key <= 0x88)
		return 0x2;
	if (key >= 0x0A && key <= 0x14)
		return (uint8_t)(0x4 + key - 0x0A);
	return 0xF;
}

static uint8_t gsm_sc(const struct ber_tlv_hdr *obj)
{
	struct ss_buf v = { .data = (uint8_t *)obj->value, .len = obj->value_len };
	struct ber_tlv_hdr inner;
	size_t pos = 0;
	uint8_t key;

	switch (obj->tag_encoded) {
	case SC_ALWAYS:
		return 0x0;
	case SC_CRT:
		key = crt_key_ref(obj);
		return key ? gsm_code(key) : 0xF;
	case SC_OR:
		/* the first condition of the alternatives */
		if (next_obj(&v, &pos, &inner) == 1)
			return gsm_sc(&inner);
		return 0xF;
	default:
		return 0xF;
	}
}

uint8_t ss_access_gsm_condition(struct ss_lchan *lchan, enum ss_access_intention intention, uint8_t ins)
{
	const struct ss_file *file;
	struct ber_tlv_hdr obj;
	size_t pos = 0;
	bool matched = false;

	if (ss_list_empty(&lchan->fs_path))
		return 0xF;
	ss_access_populate(lchan);
	file = ss_get_file_from_path(&lchan->fs_path);
	if (!file || !file->access)
		return 0xF;
	while (next_obj(file->access, &pos, &obj) == 1) {
		if (matched && is_sc(obj.tag_encoded))
			return gsm_sc(&obj);
		if (obj.tag_encoded == AM_BYTE) {
			matched = obj.value_len == 1 && am_byte_covers(intention, obj.value[0]);
		} else if (ins && obj.tag_encoded >= AM_HEADER_FIRST && obj.tag_encoded <= AM_HEADER_LAST) {
			/* a command without an AM bit (INCREASE): its header */
			const uint8_t cmd[4] = { 0x00, ins, 0x00, 0x00 };

			matched = header_covers(cmd, &obj) == 1;
		} else {
			matched = false;
		}
	}
	return 0xF;
}
