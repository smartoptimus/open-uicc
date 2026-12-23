/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Personalization: the values of a personalization string written into an
 * existing profile tree (docs/configuration.md, sections 1 and 2) through
 * the storage layer, so that both storage encodings and every port work.
 * Only the values change; counters, access rules, TAR settings and the rest
 * of each file stay as the tree has them.
 *
 *   ICCID   3F00/2FE2
 *   IMSI    3F00/7FF0/6F07
 *   K, OPc  3F00/A001 bytes 0..31; the OP/OPc flag is set to OPc and the
 *           algorithm to MILENAGE
 *   KIc,KID 3F00/A004 record 1, AES-128 (a record without a TAR gets B00011, MSL
 *           '16', key versions 1)
 *   PIN1, PIN2, ADM, PUK: the record of 3F00/A003 with that key reference;
 *           a changed value starts with no failed tries
 *   SMSP    3F00/7FF0/6F42 record 1; SMSC inside it (TS 31.102 4.2.27)
 *
 * ICCID, IMSI, K and OPc must be in the string: a card without them is no
 * card.
 */

#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/utils/ss_profile.h>
#include <open-uicc/utils/ss_provision.h>

#define MAX_DEPTH 4

/* PIN code file records (docs/configuration.md, 3f00/a003) */
#define A003_REC_LEN 22
#define A003_RECORDS 3
#define A003_FAILED 2
#define A003_PUK_FAILED 4
#define A003_KEY_REF 5
#define A003_PIN 6
#define A003_PUK 14

/* OTA keys, record 1 of 3f00/a004: AES-128 KIc and KID, in the layout of 74
 * bytes (with algorithm and length bytes) or the earlier one of 38 */
#define A004_REC_LEN 74
#define A004_KIC 8
#define A004_KID 42
#define A004_OLD_REC_LEN 38
#define A004_OLD_KIC 6
#define A004_OLD_KID 22

/* EF.SMSP: the TS-Service Centre Address after the alpha identifier
 * (record length - 28), the parameter indicators and TP-DA */
#define SMSC_OFFSET (SS_PROFILE_SMSP_LEN - 28 + 1 + 12)

static void wipe(void *p, size_t n)
{
	volatile uint8_t *b = p;

	while (n--)
		*b++ = 0;
}

struct ef_path {
	struct ss_file files[MAX_DEPTH];
	struct ss_list list;
};

static const struct ss_list *path_of(struct ef_path *p, const uint32_t *fids, size_t n)
{
	size_t i;

	memset(p, 0, sizeof(*p));
	ss_list_init(&p->list);
	for (i = 0; i < n && i < MAX_DEPTH; i++) {
		p->files[i].fid = fids[i];
		ss_list_put(&p->list, &p->files[i].list);
	}
	return &p->list;
}

#define PATH(p, ...) path_of(p, (const uint32_t[]){ __VA_ARGS__ }, sizeof((uint32_t[]){ __VA_ARGS__ }) / 4)

static int put(const struct ss_list *path, size_t offset, const uint8_t *data, size_t len, const char *what)
{
	if (ss_storage_get_file_len(path) < offset + len || ss_storage_write_file(path, data, offset, len) < 0) {
		SS_LOGP(SSTORAGE, LERROR, "personalization: %s not written\n", what);
		return -1;
	}
	return 0;
}

static int keys(const struct ss_profile *p)
{
	static const uint8_t milenage_opc[2] = { 0x00, 0x00 };
	struct ef_path ef;
	const struct ss_list *a001 = PATH(&ef, 0x3F00, 0xA001);
	size_t len = ss_storage_get_file_len(a001);

	if (put(a001, 0, p->k, sizeof(p->k), "K") || put(a001, 16, p->opc, sizeof(p->opc), "OPc"))
		return -1;
	/* flag and algorithm, as far as the file has them */
	if (len > 32 && put(a001, 32, milenage_opc, len > 33 ? 2 : 1, "algorithm"))
		return -1;
	return 0;
}

/* Record length of a record file, from its FCP ('82': descriptor, coding,
 * record length); 0 if unknown */
static size_t record_len(struct ef_path *ef)
{
	struct ss_file *tip = &ef->files[1];
	size_t rlen = 0, pos = 2;

	if (ss_storage_get_file_def(&ef->list) < 0 || !tip->fci)
		return 0;
	while (pos + 2 <= tip->fci->len) {
		uint8_t tag = tip->fci->data[pos], len = tip->fci->data[pos + 1];

		if (pos + 2 + len > tip->fci->len)
			break;
		if (tag == 0x82 && len >= 4)
			rlen = (size_t)(tip->fci->data[pos + 4] << 8 | tip->fci->data[pos + 5]);
		pos += 2u + len;
	}
	ss_buf_free(tip->fci);
	tip->fci = NULL;
	return rlen;
}

static int ota_keys(const struct ss_profile *p)
{
	static const uint8_t header[6] = { 0xB0, 0x00, 0x11, 0x16, 0x01, 0x01 };
	static const uint8_t aes128[2] = { 0x02, 0x10 };
	struct ef_path ef;
	const struct ss_list *a004 = PATH(&ef, 0x3F00, 0xA004);
	size_t rlen = record_len(&ef), kic_at = A004_KIC, kid_at = A004_KID;
	struct ss_buf *tar = ss_storage_read_file(a004, 0, 3);
	int rc = 0;

	if (!tar) {
		SS_LOGP(SSTORAGE, LERROR, "personalization: no OTA key file\n");
		return -1;
	}
	if (rlen == A004_OLD_REC_LEN) {
		kic_at = A004_OLD_KIC;
		kid_at = A004_OLD_KID;
	} else if (rlen != A004_REC_LEN) {
		SS_LOGP(SSTORAGE, LERROR, "personalization: OTA key records of %zu bytes\n", rlen);
		ss_buf_free(tar);
		return -1;
	}
	if (tar->data[0] == 0xFF && tar->data[1] == 0xFF && tar->data[2] == 0xFF)
		rc = put(a004, 0, header, sizeof(header), "OTA record");
	ss_buf_free(tar);
	if (!rc && (p->present & SS_PROFILE_HAS_KIC)) {
		if (rlen == A004_REC_LEN)
			rc = put(a004, kic_at - 2, aes128, 2, "KIc algorithm");
		if (!rc)
			rc = put(a004, kic_at, p->kic, sizeof(p->kic), "KIc");
	}
	if (!rc && (p->present & SS_PROFILE_HAS_KID)) {
		if (rlen == A004_REC_LEN)
			rc = put(a004, kid_at - 2, aes128, 2, "KID algorithm");
		if (!rc)
			rc = put(a004, kid_at, p->kid, sizeof(p->kid), "KID");
	}
	return rc;
}

/* The value (and the PUK) of the record with key reference ref */
static int pin_record(const struct ss_list *a003, uint8_t ref, const uint8_t *pin, const uint8_t *puk)
{
	uint8_t rec[A003_REC_LEN];
	struct ss_buf *b;
	size_t i;
	int rc;

	for (i = 0; i < A003_RECORDS; i++) {
		b = ss_storage_read_file(a003, i * A003_REC_LEN, A003_REC_LEN);
		if (!b)
			break;
		memcpy(rec, b->data, sizeof(rec));
		ss_buf_free(b);
		if (rec[A003_KEY_REF] != ref)
			continue;
		if (pin) {
			memcpy(rec + A003_PIN, pin, SS_PROFILE_PIN_LEN);
			rec[A003_FAILED] = 0;
		}
		if (puk) {
			memcpy(rec + A003_PUK, puk, SS_PROFILE_PIN_LEN);
			rec[A003_PUK_FAILED] = 0;
		}
		rc = put(a003, i * A003_REC_LEN, rec, sizeof(rec), "PIN record");
		wipe(rec, sizeof(rec));
		return rc;
	}
	SS_LOGP(SPIN, LERROR, "personalization: no PIN record for key reference %02x\n", ref);
	return -1;
}

static int pins(const struct ss_profile *p)
{
	const uint8_t *puk = (p->present & SS_PROFILE_HAS_PUK) ? p->puk : NULL;
	struct ef_path ef;
	const struct ss_list *a003 = PATH(&ef, 0x3F00, 0xA003);

	if (!(p->present & (SS_PROFILE_HAS_PIN1 | SS_PROFILE_HAS_PIN2 | SS_PROFILE_HAS_ADM | SS_PROFILE_HAS_PUK)))
		return 0;
	if (!ss_storage_get_file_len(a003)) {
		SS_LOGP(SPIN, LINFO, "personalization: no PIN file, PIN values not written\n");
		return 0;
	}
	if ((p->present & (SS_PROFILE_HAS_PIN1 | SS_PROFILE_HAS_PUK)) &&
	    pin_record(a003, 0x01, (p->present & SS_PROFILE_HAS_PIN1) ? p->pin1 : NULL, puk))
		return -1;
	if ((p->present & (SS_PROFILE_HAS_PIN2 | SS_PROFILE_HAS_PUK)) &&
	    pin_record(a003, 0x81, (p->present & SS_PROFILE_HAS_PIN2) ? p->pin2 : NULL, puk))
		return -1;
	if ((p->present & SS_PROFILE_HAS_ADM) && pin_record(a003, 0x0A, p->adm, NULL))
		return -1;
	return 0;
}

int ss_profile_write(const struct ss_profile *p)
{
	const uint32_t needed = SS_PROFILE_HAS_ICCID | SS_PROFILE_HAS_IMSI | SS_PROFILE_HAS_K | SS_PROFILE_HAS_OPC;
	struct ef_path ef;

	if ((p->present & needed) != needed) {
		SS_LOGP(SSTORAGE, LERROR, "personalization without ICCID, IMSI, K or OPc refused\n");
		return -1;
	}
	if (put(PATH(&ef, 0x3F00, 0x2FE2), 0, p->iccid, sizeof(p->iccid), "ICCID") ||
	    put(PATH(&ef, 0x3F00, 0x7FF0, 0x6F07), 0, p->imsi, sizeof(p->imsi), "IMSI") || keys(p) || pins(p))
		return -1;
	if ((p->present & (SS_PROFILE_HAS_KIC | SS_PROFILE_HAS_KID)) && ota_keys(p))
		return -1;
	if ((p->present & SS_PROFILE_HAS_SMSP) &&
	    put(PATH(&ef, 0x3F00, 0x7FF0, 0x6F42), 0, p->smsp, sizeof(p->smsp), "EF.SMSP"))
		return -1;
	if ((p->present & SS_PROFILE_HAS_SMSC) &&
	    put(PATH(&ef, 0x3F00, 0x7FF0, 0x6F42), SMSC_OFFSET, p->smsc, sizeof(p->smsc), "SMSC"))
		return -1;
	return 0;
}

int ss_profile_provisioning(const char *at_profile)
{
	struct ss_profile *profile;
	size_t len;
	int rc = -1;

	if (!at_profile)
		return -1;
	len = strlen(at_profile);
	if (len > UINT16_MAX)
		return -1;
	profile = SS_ALLOC(struct ss_profile);
	if (!profile)
		return -1;
	/* a string that does not decode: its error value (ss_profile.h) */
	rc = ss_profile_from_string((uint16_t)len, at_profile, profile);
	if (rc == SS_PROFILE_OK)
		rc = ss_profile_write(profile);
	ss_profile_wipe(profile);
	SS_FREE(profile);
	return rc;
}
