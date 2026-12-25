/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * PIN commands (ETSI TS 102 221 V17.4.0 11.1.9 to 11.1.13).
 *
 * Every attempt with a secret counts before the comparison: the failed-try
 * counter is raised and stored first, and only reset after a match. A power
 * loss during the check therefore costs a try instead of giving a free one.
 * Comparisons take constant time. Secrets loaded from storage are wiped
 * after use.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "btlv.h"
#include "crypto/ss_aes.h"
#include "fcp.h"
#include "fs.h"
#include "sw.h"
#include "uicc_lchan.h"
#include "uicc_pin.h"
#include "utils.h"

#define PIN_FILE_FID 0xA003
#define SECRET_LEN 8

/* Record of 3F00/A003 */
struct pin_record {
	uint8_t enabled;
	uint8_t max_tries;
	uint8_t tries; /* failed tries */
	uint8_t max_unblock_tries;
	uint8_t unblock_tries;
	uint8_t key_ref;
	uint8_t pin[SECRET_LEN];
	uint8_t puk[SECRET_LEN];
} __attribute__((packed));

/* A loaded record and its place in the file */
struct pin_slot {
	struct pin_record rec;
	size_t rec_no;
};

_Static_assert(sizeof(struct pin_record) + 1 == SS_PIN_CVM_SAVE_LEN, "PIN record length");

/* PINs in the PIN status template generated here, in this order */
static const uint8_t template_pins[] = { SS_PIN_1, SS_PIN_2, SS_PIN_ADM1 };

/* PINs that may be disabled: PIN1 to PIN8 (application PINs), the universal
 * PIN and the second PINs (TS 102 221 table 9.3); ADM keys may not */
static bool disableable(uint8_t key_ref)
{
	return (key_ref >= 0x01 && key_ref <= 0x08) || key_ref == 0x11 || (key_ref >= 0x81 && key_ref <= 0x88);
}

static bool required(const struct pin_record *rec)
{
	return rec->enabled || !disableable(rec->key_ref);
}

static uint8_t tries_left(uint8_t max, uint8_t used)
{
	return used >= max ? 0 : (uint8_t)((max - used) & 0x0f);
}

/* Load the record of a key reference; 0, -ENOENT if none, -EIO */
static int load(struct pin_slot *slot, uint8_t key_ref)
{
	struct ss_list path;
	size_t n, count;
	int rc = -ENOENT;

	ss_fs_init(&path);
	if (ss_fs_select(&path, PIN_FILE_FID) < 0) {
		SS_LOGP(SPIN, LERROR, "PIN file missing\n");
		ss_path_reset(&path);
		return -EIO;
	}
	count = ss_get_file_from_path(&path)->fcp_file_descr->number_of_records;
	for (n = 1; n <= count; n++) {
		struct ss_buf *raw = ss_fs_read_file_record(&path, n);
		bool match;

		if (!raw || raw->len < sizeof(slot->rec)) {
			SS_LOGP(SPIN, LERROR, "PIN file record %zu unreadable\n", n);
			if (raw)
				ss_memzero(raw->data, raw->len);
			ss_buf_free(raw);
			rc = -EIO;
			break;
		}
		match = raw->data[offsetof(struct pin_record, key_ref)] == key_ref;
		if (match) {
			memcpy(&slot->rec, raw->data, sizeof(slot->rec));
			slot->rec_no = n;
		}
		ss_memzero(raw->data, raw->len);
		ss_buf_free(raw);
		if (match) {
			rc = 0;
			break;
		}
	}
	ss_path_reset(&path);
	if (rc == -ENOENT)
		SS_LOGP(SPIN, LERROR, "no PIN with key reference %02x\n", key_ref);
	return rc;
}

/* Store a loaded record back; 0 or -EIO */
static int store(const struct pin_slot *slot)
{
	struct ss_list path;
	int rc;

	ss_fs_init(&path);
	rc = ss_fs_select(&path, PIN_FILE_FID);
	if (rc == 0)
		rc = ss_fs_write_file_record(&path, slot->rec_no, (const uint8_t *)&slot->rec, sizeof(slot->rec));
	ss_path_reset(&path);
	if (rc < 0) {
		SS_LOGP(SPIN, LERROR, "PIN file record %zu not written\n", slot->rec_no);
		return -EIO;
	}
	return 0;
}

static void wipe(struct pin_slot *slot)
{
	ss_memzero(slot, sizeof(*slot));
}

/* Load the PIN of P2; the status word of a failure (unknown reference
 * '6B00', storage '6581'), else 0 */
static int load_for_command(struct pin_slot *slot, const struct ss_apdu *apdu)
{
	int rc = load(slot, apdu->hdr.p2);

	if (rc == -ENOENT)
		return SS_SW_ERR_P1P2;
	return rc < 0 ? SS_SW_ERR_MEMORY : 0;
}

/* Count a try with the PIN (puk false) or the PUK, then compare data with
 * the secret: data_len must be expected_len, the first 8 bytes are the
 * secret. Returns 0 for a match (the counter is not reset here), '63CX'
 * for a mismatch, '6983' if the counter cannot be stored. */
static int try_secret(struct pin_slot *slot, bool puk, const uint8_t *data, size_t data_len, size_t expected_len)
{
	uint8_t *used = puk ? &slot->rec.unblock_tries : &slot->rec.tries;
	uint8_t max = puk ? slot->rec.max_unblock_tries : slot->rec.max_tries;
	const uint8_t *secret = puk ? slot->rec.puk : slot->rec.pin;
	uint8_t given[SECRET_LEN];
	int differs;

	(*used)++;
	if (store(slot) < 0) {
		(*used)--;
		return SS_SW_ERR_AUTH_BLOCKED;
	}
	/* always compare 8 bytes, so the time does not depend on the length */
	memset(given, 0xff, sizeof(given));
	memcpy(given, data, data_len < sizeof(given) ? data_len : sizeof(given));
	differs = ss_ct_memcmp(given, secret, SECRET_LEN) | (data_len != expected_len);
	ss_memzero(given, sizeof(given));
	if (differs)
		return SS_SW_WARN_VERIFY_FAILED | tries_left(max, *used);
	return 0;
}

static bool blocked(const struct pin_record *rec)
{
	if (rec->tries < rec->max_tries)
		return false;
	SS_LOGP(SPIN, LERROR, "PIN %02x blocked\n", rec->key_ref);
	return true;
}

static void bit_set(uint8_t *bits, uint8_t ref)
{
	bits[ref / 8] |= (uint8_t)(1u << (ref % 8));
}

static void bit_clear(uint8_t *bits, uint8_t ref)
{
	bits[ref / 8] &= (uint8_t) ~(1u << (ref % 8));
}

static bool bit(const uint8_t *bits, uint8_t ref)
{
	return (bits[ref / 8] >> (ref % 8)) & 1;
}

/* Reset the try counter after a match and store the record */
static int accept(struct pin_slot *slot)
{
	slot->rec.tries = 0;
	return store(slot) < 0 ? SS_SW_ERR_AUTH_BLOCKED : 0;
}

/* VERIFY PIN (11.1.9): Lc 0 asks for the tries left */
int ss_uicc_pin_cmd_verify_pin(struct ss_apdu *apdu)
{
	struct pin_slot slot;
	int sw = load_for_command(&slot, apdu);

	if (sw)
		return sw;
	if (apdu->lc == 0)
		sw = SS_SW_WARN_VERIFY_FAILED | tries_left(slot.rec.max_tries, slot.rec.tries);
	else if (blocked(&slot.rec))
		sw = SS_SW_ERR_AUTH_BLOCKED;
	else if (!required(&slot.rec))
		sw = SS_SW_ERR_CONDITIONS; /* a disabled PIN is not verified */
	else
		sw = try_secret(&slot, false, apdu->cmd, apdu->lc, SECRET_LEN);
	if (sw == 0) {
		ss_uicc_lchan_pin_set(apdu->lchan, slot.rec.key_ref);
		bit_clear(apdu->lchan->pin_state->submitted, slot.rec.key_ref);
		sw = accept(&slot);
		SS_LOGP(SPIN, LINFO, "PIN %02x verified\n", slot.rec.key_ref);
	}
	wipe(&slot);
	return sw;
}

/* CHANGE PIN (11.1.10): old PIN, new PIN */
int ss_uicc_pin_cmd_change_pin(struct ss_apdu *apdu)
{
	struct pin_slot slot;
	int sw = load_for_command(&slot, apdu);

	if (sw)
		return sw;
	if (blocked(&slot.rec))
		sw = SS_SW_ERR_AUTH_BLOCKED;
	else if (!required(&slot.rec))
		sw = SS_SW_ERR_CONDITIONS;
	else
		sw = try_secret(&slot, false, apdu->cmd, apdu->lc, 2 * SECRET_LEN);
	if (sw == 0) {
		memcpy(slot.rec.pin, apdu->cmd + SECRET_LEN, SECRET_LEN);
		sw = accept(&slot);
		SS_LOGP(SPIN, LINFO, "PIN %02x changed\n", slot.rec.key_ref);
	}
	wipe(&slot);
	return sw;
}

/* DISABLE PIN (11.1.11) and ENABLE PIN (11.1.12) */
static int set_enabled(struct ss_apdu *apdu, bool enable)
{
	struct pin_slot slot;
	int sw;

	if (!disableable(apdu->hdr.p2)) {
		SS_LOGP(SPIN, LERROR, "key reference %02x cannot be disabled or enabled\n", apdu->hdr.p2);
		return SS_SW_ERR_P1P2_INCORRECT;
	}
	sw = load_for_command(&slot, apdu);
	if (sw)
		return sw;
	if (blocked(&slot.rec))
		sw = SS_SW_ERR_AUTH_BLOCKED;
	else
		sw = try_secret(&slot, false, apdu->cmd, apdu->lc, SECRET_LEN);
	if (sw == 0) {
		slot.rec.enabled = enable;
		sw = accept(&slot);
		SS_LOGP(SPIN, LINFO, "PIN %02x %s\n", slot.rec.key_ref, enable ? "enabled" : "disabled");
	}
	wipe(&slot);
	return sw;
}

int ss_uicc_pin_cmd_disable_pin(struct ss_apdu *apdu)
{
	return set_enabled(apdu, false);
}

int ss_uicc_pin_cmd_enable_pin(struct ss_apdu *apdu)
{
	return set_enabled(apdu, true);
}

/* UNBLOCK PIN (11.1.13): PUK, new PIN; Lc 0 asks for the PUK tries left */
int ss_uicc_pin_cmd_unblock_pin(struct ss_apdu *apdu)
{
	struct pin_slot slot;
	int sw = load_for_command(&slot, apdu);

	if (sw)
		return sw;
	if (apdu->lc == 0)
		sw = SS_SW_WARN_VERIFY_FAILED | tries_left(slot.rec.max_unblock_tries, slot.rec.unblock_tries);
	else if (slot.rec.unblock_tries >= slot.rec.max_unblock_tries)
		sw = SS_SW_ERR_AUTH_BLOCKED; /* also: no PUK at all */
	else
		sw = try_secret(&slot, true, apdu->cmd, apdu->lc, 2 * SECRET_LEN);
	if (sw == 0) {
		memcpy(slot.rec.pin, apdu->cmd + SECRET_LEN, SECRET_LEN);
		slot.rec.unblock_tries = 0;
		/* 11.1.13.1.1: the PIN is enabled and the access condition level
		 * satisfied */
		if (disableable(slot.rec.key_ref))
			slot.rec.enabled = true;
		ss_uicc_lchan_pin_set(apdu->lchan, slot.rec.key_ref);
		bit_clear(apdu->lchan->pin_state->submitted, slot.rec.key_ref);
		sw = accept(&slot);
		SS_LOGP(SPIN, LINFO, "PIN %02x unblocked\n", slot.rec.key_ref);
	}
	wipe(&slot);
	return sw;
}

/* Whether the PIN of key_ref is in the profile and enabled; -1 if absent */
static int enabled_state(uint8_t key_ref)
{
	struct pin_slot slot;
	int on;

	if (load(&slot, key_ref) < 0)
		return -1;
	on = slot.rec.enabled ? 1 : 0;
	wipe(&slot);
	return on;
}

int ss_uicc_pin_status(uint8_t key_ref, bool *enabled, uint8_t *tries, uint8_t *puk_tries)
{
	struct pin_slot slot;

	if (load(&slot, key_ref) < 0)
		return -1;
	*enabled = required(&slot.rec);
	*tries = tries_left(slot.rec.max_tries, slot.rec.tries);
	*puk_tries = tries_left(slot.rec.max_unblock_tries, slot.rec.unblock_tries);
	wipe(&slot);
	return 0;
}

#define KEY_UNIVERSAL_PIN 0x11
#define SE00 0x00
#define SE01 0x01

uint8_t ss_uicc_pin_se(const struct ss_lchan *lchan)
{
	bool appl_enabled = true, any = false;
	uint8_t ref;
	int on;

	if (lchan && !ss_list_empty(&lchan->adf_path)) {
		/* the global application PIN of the active application */
		appl_enabled = enabled_state(SS_PIN_1) == 1;
	} else {
		/* no active application: all application PINs; one disabled
		 * gives SE00 */
		for (ref = 0x01; ref <= 0x08; ref++) {
			on = enabled_state(ref);
			if (on < 0)
				continue;
			any = true;
			if (!on)
				appl_enabled = false;
		}
		if (!any)
			appl_enabled = false;
	}
	if (appl_enabled)
		return SE01;
	/* the Universal PIN enabled but not used ("do not use", DUUP) */
	return enabled_state(KEY_UNIVERSAL_PIN) == 1 ? SE01 : SE00;
}

bool ss_uicc_pin_verified(enum pin pin_no, const struct ss_lchan *lchan)
{
	struct pin_slot slot;
	bool holds;

	if (load(&slot, (uint8_t)pin_no) < 0)
		return false;
	holds = required(&slot.rec) ? ss_uicc_lchan_pin_bit(lchan, slot.rec.key_ref) : true;
	wipe(&slot);
	return holds;
}

int ss_uicc_pin_update_pst_do(struct ss_buf *pin_stat_templ)
{
	struct ber_tlv_hdr obj;
	uint8_t *ps_do = NULL;
	uint8_t bits = 0;
	unsigned int index = 0;
	size_t pos = 0;

	/* PS_DO first, then key references ('83'), maybe with usage
	 * qualifiers ('95') */
	while (pos < pin_stat_templ->len &&
	       ss_btlv_parse_hdr(&obj, pin_stat_templ->data + pos, pin_stat_templ->len - pos) == 0) {
		uint8_t *value = pin_stat_templ->data + pos + (obj.value - (pin_stat_templ->data + pos));

		if (obj.tag_encoded == 0x90 && obj.value_len >= 1 && !ps_do) {
			ps_do = value;
		} else if (obj.tag_encoded == 0x83 && obj.value_len == 1) {
			struct pin_slot slot;

			if (load(&slot, value[0]) < 0)
				return -EINVAL;
			if (required(&slot.rec) && index < 8)
				bits |= (uint8_t)(0x80 >> index);
			wipe(&slot);
			index++;
		}
		pos += obj.total_len;
	}
	if (!ps_do) {
		SS_LOGP(SPIN, LERROR, "PIN status template without PS_DO\n");
		return -EINVAL;
	}
	SS_LOGP(SPIN, LDEBUG, "enabled PINs: %02x\n", bits);
	ps_do[0] = bits;
	return 0;
}

struct ss_buf *ss_uicc_pin_gen_pst_do(void)
{
	struct ss_buf *t = ss_buf_alloc(3 + 3 * SS_ARRAY_SIZE(template_pins));
	size_t i;

	t->data[0] = 0x90; /* PS_DO */
	t->data[1] = 0x01;
	t->data[2] = 0x00;
	for (i = 0; i < SS_ARRAY_SIZE(template_pins); i++) {
		t->data[3 + 3 * i] = 0x83; /* key reference */
		t->data[4 + 3 * i] = 0x01;
		t->data[5 + 3 * i] = template_pins[i];
	}
	if (ss_uicc_pin_update_pst_do(t) < 0)
		SS_LOGP(SPIN, LERROR, "PIN status template generated without PS_DO\n");
	return t;
}

/* ------------------------------------------------------------------------
 * The PINs as CVMs of the GlobalPlatform Card API (GPSystem.getCVM(), GP
 * Card Specification 2.3.1 8.2): CVM identifier = key reference. The CVM
 * value is the PIN, the CVM try limit and counter are those of the PIN.
 * The state: BLOCKED with no try left, VALIDATED while the PIN is verified
 * (by VERIFY PIN too: one security status for the card), INVALID_SUBMISSION
 * after a failed comparison through the CVM, else ACTIVE. The card session
 * ends with a reset, which clears both bits (ss_uicc_lchan_reset()).
 * ---------------------------------------------------------------------- */

bool ss_uicc_pin_cvm_id(uint8_t key_ref)
{
	return disableable(key_ref);
}

/* ACTIVE once: a value (not the empty 'FF' one) and a try limit */
static bool cvm_active(const struct pin_record *rec)
{
	return rec->max_tries > 0 && rec->pin[0] != 0xFF;
}

static int cvm_load(uint8_t key_ref, struct pin_slot *slot)
{
	if (!ss_uicc_pin_cvm_id(key_ref))
		return -ENOENT;
	return load(slot, key_ref);
}

int ss_uicc_pin_cvm_state(const struct ss_pin_state *ps, uint8_t key_ref, struct ss_pin_cvm *st)
{
	struct pin_slot slot;
	int rc = cvm_load(key_ref, &slot);

	if (rc < 0)
		return rc;
	memset(st, 0, sizeof(*st));
	st->active = cvm_active(&slot.rec);
	st->blocked = st->active && slot.rec.tries >= slot.rec.max_tries;
	st->tries = tries_left(slot.rec.max_tries, slot.rec.tries);
	st->verified = st->active && !st->blocked && bit(ps->verified, key_ref);
	st->submitted = st->verified || (st->active && !st->blocked && bit(ps->submitted, key_ref));
	wipe(&slot);
	return 0;
}

/* back to ACTIVE: neither verified nor submitted */
static void cvm_to_active(struct ss_pin_state *ps, uint8_t key_ref)
{
	bit_clear(ps->verified, key_ref);
	bit_clear(ps->submitted, key_ref);
}

int ss_uicc_pin_cvm_verify(struct ss_pin_state *ps, uint8_t key_ref, const uint8_t *value, bool valid)
{
	struct pin_slot slot;
	int rc = cvm_load(key_ref, &slot);
	int sw;

	if (rc < 0)
		return rc;
	if (!cvm_active(&slot.rec) || slot.rec.tries >= slot.rec.max_tries) {
		wipe(&slot);
		return 1;
	}
	/* a value that could not be converted counts as a wrong one */
	sw = try_secret(&slot, false, value, valid ? SECRET_LEN : 0, SECRET_LEN);
	if (sw == 0 && accept(&slot) == 0) {
		bit_set(ps->verified, key_ref);
		bit_clear(ps->submitted, key_ref);
		SS_LOGP(SPIN, LINFO, "PIN %02x verified as a CVM\n", key_ref);
		rc = 0;
	} else if (sw == 0 || sw == SS_SW_ERR_AUTH_BLOCKED) {
		rc = -EIO;
	} else {
		bit_clear(ps->verified, key_ref);
		bit_set(ps->submitted, key_ref);
		rc = 1;
	}
	wipe(&slot);
	return rc;
}

int ss_uicc_pin_cvm_change(struct ss_pin_state *ps, uint8_t key_ref, enum ss_pin_cvm_op op, const uint8_t *value,
			   uint8_t limit)
{
	struct pin_slot slot;
	int rc = cvm_load(key_ref, &slot);
	bool active, done = true;

	if (rc < 0)
		return rc;
	active = cvm_active(&slot.rec);
	switch (op) {
	case SS_PIN_CVM_UPDATE:
		/* a new value resets the try counter */
		memcpy(slot.rec.pin, value, SECRET_LEN);
		slot.rec.tries = 0;
		break;
	case SS_PIN_CVM_TRY_LIMIT:
		/* the status word '63CX' has room for 15 tries */
		if (limit < 1 || limit > 15) {
			done = false;
			break;
		}
		slot.rec.max_tries = limit;
		slot.rec.tries = 0;
		break;
	case SS_PIN_CVM_RESET:
		/* not from BLOCKED; nothing stored */
		done = active && slot.rec.tries < slot.rec.max_tries;
		if (done)
			cvm_to_active(ps, key_ref);
		wipe(&slot);
		return done;
	case SS_PIN_CVM_BLOCK:
		done = active;
		slot.rec.tries = slot.rec.max_tries;
		break;
	case SS_PIN_CVM_UNBLOCK:
		done = active;
		slot.rec.tries = 0;
		break;
	default:
		done = false;
		break;
	}
	if (done) {
		rc = store(&slot);
		if (rc == 0 && (active || cvm_active(&slot.rec)))
			cvm_to_active(ps, key_ref);
		SS_LOGP(SPIN, LINFO, "PIN %02x changed as a CVM (%d)\n", key_ref, op);
	}
	wipe(&slot);
	return rc < 0 ? rc : done;
}

int ss_uicc_pin_cvm_save(const struct ss_pin_state *ps, uint8_t key_ref, uint8_t *out)
{
	struct pin_slot slot;
	int rc = cvm_load(key_ref, &slot);

	if (rc < 0)
		return rc;
	memcpy(out, &slot.rec, sizeof(slot.rec));
	out[sizeof(slot.rec)] = (uint8_t)(bit(ps->verified, key_ref) | bit(ps->submitted, key_ref) << 1);
	wipe(&slot);
	return 0;
}

int ss_uicc_pin_cvm_restore(struct ss_pin_state *ps, uint8_t key_ref, const uint8_t *in)
{
	struct pin_slot slot;
	int rc = cvm_load(key_ref, &slot);

	if (rc < 0)
		return rc;
	memcpy(&slot.rec, in, sizeof(slot.rec));
	slot.rec.key_ref = key_ref;
	rc = store(&slot);
	bit_clear(ps->verified, key_ref);
	bit_clear(ps->submitted, key_ref);
	if (in[sizeof(slot.rec)] & 1)
		bit_set(ps->verified, key_ref);
	if (in[sizeof(slot.rec)] & 2)
		bit_set(ps->submitted, key_ref);
	wipe(&slot);
	return rc;
}
