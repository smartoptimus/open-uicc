/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The OTA key sets of the ISD in EF 3F00/A00F: the keys of secured packets
 * for every TAR (TS 102 225 5.1.2), changed by PUT KEY (TS 102 226
 * 8.2.1.5), and SCP02 key sets of the same key version (GlobalPlatform
 * annex E). Records of 105 bytes; a KVN 'FF' record is free.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* OTA key sets of the ISD (file 3F00/A00F, TS 102 225 5.1.2, TS 102 226
 * 8.2.1.5): key version 1 to 15, key identifiers 1 KIc, 2 KID, 3 DEK
 * (KIK). alg is the algorithm nibble ('02' AES, '05'/'09' Triple DES, '01'
 * DES), 'FF' for no key. */
#define SS_OTA_KEY_MAX 32
struct ss_ota_keyset {
	uint8_t kvn;
	struct {
		uint8_t alg;
		uint8_t len;
		uint8_t key[SS_OTA_KEY_MAX];
	} __attribute__((packed)) k[3];
	/* sequence counter of SCP02 sessions with the key set (its KIc, KID
	 * and KIK as ENC, MAC and DEK), GlobalPlatform E.1.2 */
	uint8_t seq[2];
} __attribute__((packed));

/* The key set of key version kvn: 0 or -ENOENT */
int ss_ota_keyset_read(uint8_t kvn, struct ss_ota_keyset *ks);
/* The key set of ks->kvn, replacing old_kvn (0: a new key set in a free
 * record); 0, -ENOSPC, -EIO */
int ss_ota_keyset_write(uint8_t old_kvn, const struct ss_ota_keyset *ks);
/* Number of records, -1 without the file */
int ss_ota_keyset_records(void);
/* Record no (from 1): 0 or -ENOENT */
int ss_ota_keyset_get(size_t no, struct ss_ota_keyset *ks);
