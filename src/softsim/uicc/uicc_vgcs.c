/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * VGCS/VBS security context of the USIM (3GPP TS 31.102 7.1.1.3, 7.1.2.2;
 * TS 43.020 annex F).
 *
 * Command data: L Vservice_Id (4), L VK_Id (1), L VSTK_RAND (5). Vservice_Id
 * is octets 2 to 5 of the Descriptive group or broadcast call reference of
 * TS 24.008 10.5.1.9: the 27-bit call reference (the Group_Id), the service
 * flag (1 VGCS, 0 VBS), the acknowledgement flag and the priority (TS
 * 31.102 annex K). The Group_Id must be in EF.VGCS (services 57 and 64) or
 * EF.VBS (58 and 65), else '6A88'; a context whose services are not
 * available is '9864'. VK_Id '01' or '02' selects the first or the second
 * V_Ki of the group ('6A80' for another), VSTK_RAND is 36 bits left-aligned
 * in 5 bytes. The response is 'DB' 10 VSTK.
 *
 * A8_V is operator specific (TS 43.020 F.4.4.1). The default is the test
 * algorithm of TS 34.108 8.1.3, for test USIMs; an operator registers its
 * own with ss_uicc_vgcs_a8v_set().
 *
 * The V_Ki live in the internal EF a026 (38-byte records): state ('01',
 * 'FF' free), service flag ('01' VGCS, '00' VBS), the Group ID coded as in
 * EF.VGCS and EF.VBS (4 bytes), the first and the second V_Ki (16 each).
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "fcp.h"
#include "fs.h"
#include "fs_utils.h"
#include "sw.h"
#include "uicc_auth.h"
#include "uicc_lchan.h"
#include "uicc_vgcs.h"
#include "utils.h"

#define VGCS_KEYS_FID 0xA026
#define VGCS_REC_LEN 38
#define VGCS_FID 0x6FB1
#define VBS_FID 0x6FB3

/* EF.UST (TS 31.102 4.2.8) */
#define UST_SERVICE_VGCS 57
#define UST_SERVICE_VBS 58
#define UST_SERVICE_VGCS_SECURITY 64
#define UST_SERVICE_VBS_SECURITY 65

#define TAG_SUCCESS 0xDB
#define GROUP_ID_LEN 4
#define VSTK_RAND_LEN 5

static ss_uicc_vgcs_a8v_fn a8v_fn;

void ss_uicc_vgcs_a8v_set(ss_uicc_vgcs_a8v_fn fn)
{
	a8v_fn = fn;
}

int ss_uicc_vgcs_a8v_test(const uint8_t v_ki[16], const uint8_t vstk_rand[5], uint8_t vstk[16])
{
	uint8_t expand[5];
	unsigned int i;

	/* EXPAND = FILLER[bits 0..3] || VSTK_RAND[bits 0..35] */
	expand[0] = 0xF0 | (vstk_rand[0] >> 4);
	for (i = 1; i < sizeof(expand); i++)
		expand[i] = (uint8_t)((vstk_rand[i - 1] << 4) | (vstk_rand[i] >> 4));
	/* EXP_RAND = EXPAND || EXPAND || EXPAND || FILLER[bits 0..7] */
	for (i = 0; i < 15; i++)
		vstk[i] = v_ki[i] ^ expand[i % sizeof(expand)];
	vstk[15] = v_ki[15] ^ 0xFF;
	return 0;
}

/* The value of a Group ID as stored in EF.VGCS and EF.VBS (BCD, digit 1 in
 * the low nibble of byte 1, unused nibbles 'F'); -1 for an empty or a
 * malformed one */
static int64_t group_id_value(const uint8_t id[GROUP_ID_LEN])
{
	int64_t v = 0;
	unsigned int i, digits = 0;
	bool end = false;

	for (i = 0; i < 2 * GROUP_ID_LEN; i++) {
		uint8_t d = (i & 1) ? id[i / 2] >> 4 : id[i / 2] & 0x0F;

		if (d == 0x0F) {
			end = true;
			continue;
		}
		if (end || d > 9)
			return -1;
		v = v * 10 + d;
		digits++;
	}
	return digits ? v : -1;
}

/* Whether the list of Group IDs of the USIM (EF.VGCS or EF.VBS) holds the
 * group */
static bool group_listed(const struct ss_lchan *lchan, uint16_t fid, uint32_t group)
{
	struct ss_list path;
	struct ss_buf *b = NULL;
	bool found = false;
	size_t i;

	if (ss_fs_utils_path_select(&path, &lchan->adf_path) < 0)
		return false;
	if (ss_fs_select(&path, fid) == 0)
		b = ss_storage_read_file(&path, 0, ss_storage_get_file_len(&path));
	for (i = 0; b && !found && i + GROUP_ID_LEN <= b->len; i += GROUP_ID_LEN) {
		if (group_id_value(b->data + i) == (int64_t)group)
			found = true;
	}
	if (b)
		ss_buf_free(b);
	ss_path_reset(&path);
	return found;
}

/* The V_Ki number vk_id (1 or 2) of the group: 0, -1 for none */
static int key_find(bool vgcs, uint32_t group, unsigned int vk_id, uint8_t v_ki[16])
{
	struct ss_list path;
	struct ss_file *file;
	struct ss_buf *b;
	int n, no, rc = -1;

	ss_fs_init(&path);
	if (ss_fs_select(&path, VGCS_KEYS_FID) < 0)
		return -1;
	file = ss_get_file_from_path(&path);
	if (!file || !file->fcp_file_descr || file->fcp_file_descr->record_len != VGCS_REC_LEN) {
		ss_path_reset(&path);
		return -1;
	}
	n = file->fcp_file_descr->number_of_records;
	for (no = 1; no <= n && rc < 0; no++) {
		b = ss_fs_read_file_record(&path, (unsigned int)no);
		if (b && b->len == VGCS_REC_LEN && b->data[0] == 0x01 && b->data[1] == (vgcs ? 0x01 : 0x00) &&
		    group_id_value(b->data + 2) == (int64_t)group) {
			memcpy(v_ki, b->data + 2 + GROUP_ID_LEN + 16 * (vk_id - 1), 16);
			rc = 0;
		}
		if (b) {
			ss_memzero(b->data, b->len);
			ss_buf_free(b);
		}
	}
	ss_path_reset(&path);
	return rc;
}

int ss_uicc_vgcs_authenticate(struct ss_apdu *apdu)
{
	const uint8_t *d = apdu->cmd, *vstk_rand;
	uint8_t v_ki[16], vstk[16];
	uint32_t vservice_id, group;
	unsigned int vk_id;
	bool vgcs;
	int rc;

	/* L Vservice_Id L VK_Id L VSTK_RAND */
	if (apdu->lc != 1 + 4 + 1 + 1 + 1 + VSTK_RAND_LEN) {
		apdu->sw = SS_SW_ERR_LENGTH;
		return 0;
	}
	if (d[0] != 4 || d[5] != 1 || d[7] != VSTK_RAND_LEN) {
		apdu->sw = SS_SW_ERR_DATA;
		return 0;
	}
	vservice_id = (uint32_t)d[1] << 24 | (uint32_t)d[2] << 16 | (uint32_t)d[3] << 8 | d[4];
	group = vservice_id >> 5;
	vgcs = (vservice_id >> 4) & 1;
	vk_id = d[6];
	vstk_rand = d + 8;

	if (!(vgcs ? ss_uicc_auth_ust_service(apdu->lchan, UST_SERVICE_VGCS) &&
			      ss_uicc_auth_ust_service(apdu->lchan, UST_SERVICE_VGCS_SECURITY) :
		     ss_uicc_auth_ust_service(apdu->lchan, UST_SERVICE_VBS) &&
			      ss_uicc_auth_ust_service(apdu->lchan, UST_SERVICE_VBS_SECURITY))) {
		apdu->sw = SS_SW_ERR_AUTH_CONTEXT;
		return 0;
	}
	/* VK_Id: the first or the second group key; the bits of VSTK_RAND
	 * after the 36th are zero */
	if ((vk_id != 1 && vk_id != 2) || (vstk_rand[4] & 0x0F)) {
		apdu->sw = SS_SW_ERR_DATA;
		return 0;
	}
	if (!group_listed(apdu->lchan, vgcs ? VGCS_FID : VBS_FID, group) || key_find(vgcs, group, vk_id, v_ki) < 0) {
		SS_LOGP(SAUTH, LERROR, "no %s key %u for the group %lu\n", vgcs ? "VGCS" : "VBS", vk_id,
			(unsigned long)group);
		apdu->sw = SS_SW_ERR_REF_NOT_FOUND;
		return 0;
	}
	rc = (a8v_fn ? a8v_fn : ss_uicc_vgcs_a8v_test)(v_ki, vstk_rand, vstk);
	ss_memzero(v_ki, sizeof(v_ki));
	if (rc < 0) {
		ss_memzero(vstk, sizeof(vstk));
		return -1;
	}
	apdu->rsp[0] = TAG_SUCCESS;
	apdu->rsp[1] = sizeof(vstk);
	memcpy(apdu->rsp + 2, vstk, sizeof(vstk));
	apdu->rsp_len = 2 + sizeof(vstk);
	ss_memzero(vstk, sizeof(vstk));
	return 0;
}
