/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The OTA key sets of the ISD (EF 3F00/A00F), see ota_keyset.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/utils.h>
#include "fcp.h"
#include "fs.h"
#include "ota_keyset.h"
#include "utils.h"

#define KEYSET_FILE_FID 0xA00F

_Static_assert(sizeof(struct ss_ota_keyset) == 105, "key set record length");

static int keyset_path(struct ss_list *path)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, KEYSET_FILE_FID) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || !file->fcp_file_descr || file->fcp_file_descr->record_len != sizeof(struct ss_ota_keyset))
		return -1;
	return file->fcp_file_descr->number_of_records;
}

/* Record no (from 1) into ks; false when unreadable */
static bool keyset_rec(struct ss_list *path, size_t no, struct ss_ota_keyset *ks)
{
	struct ss_buf *buf = ss_fs_read_file_record(path, no);
	bool ok = buf && buf->len == sizeof(*ks);

	if (ok)
		memcpy(ks, buf->data, sizeof(*ks));
	if (buf) {
		ss_memzero(buf->data, buf->len);
		ss_buf_free(buf);
	}
	return ok;
}

int ss_ota_keyset_read(uint8_t kvn, struct ss_ota_keyset *ks)
{
	struct ss_list path;
	int n = keyset_path(&path), rc = -ENOENT;
	size_t no;

	for (no = 1; kvn && kvn != 0xFF && n > 0 && no <= (size_t)n && rc; no++) {
		if (keyset_rec(&path, no, ks) && ks->kvn == kvn)
			rc = 0;
	}
	if (rc)
		ss_memzero(ks, sizeof(*ks));
	ss_path_reset(&path);
	return rc;
}

int ss_ota_keyset_write(uint8_t old_kvn, const struct ss_ota_keyset *ks)
{
	struct ss_ota_keyset cur;
	struct ss_list path;
	int n = keyset_path(&path), rc = -ENOSPC;
	size_t no, target = 0;

	for (no = 1; n > 0 && no <= (size_t)n && !target; no++) {
		if (!keyset_rec(&path, no, &cur))
			continue;
		if ((old_kvn && cur.kvn == old_kvn) || (!old_kvn && cur.kvn == 0xFF))
			target = no;
	}
	ss_memzero(&cur, sizeof(cur));
	if (target)
		rc = ss_fs_write_file_record(&path, target, (const uint8_t *)ks, sizeof(*ks)) < 0 ? -EIO : 0;
	ss_path_reset(&path);
	return rc;
}

int ss_ota_keyset_records(void)
{
	struct ss_list path;
	int n = keyset_path(&path);

	ss_path_reset(&path);
	return n;
}

int ss_ota_keyset_get(size_t no, struct ss_ota_keyset *ks)
{
	struct ss_list path;
	int n = keyset_path(&path), rc = -ENOENT;

	if (n > 0 && no >= 1 && no <= (size_t)n && keyset_rec(&path, no, ks))
		rc = 0;
	ss_path_reset(&path);
	return rc;
}
