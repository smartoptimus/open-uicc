/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "fcp.h"
#include "fs_chg.h"

#define FID_MF 0x3F00
#define FID_ADF 0x7FFF

/* Internal files in the MF that hold secrets: never in a File List */
static const uint16_t secret_fids[] = { 0xA001, 0xA002, 0xA003, 0xA004, 0xA008, 0xA00B, 0xA00F, 0xA012,
					0xA014, 0xA017, 0xA018, 0xA01A, 0xA01B, 0xA01C, 0xA020 };

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

/* Pack path as FIDs (ADF as '7FFF') followed by '3F00'; returns the length or
 * -EINVAL */
static int pack_path(uint8_t out[SS_FS_CHG_PATH_MAXLEN], const struct ss_list *path)
{
	const struct ss_file *file;
	size_t n = 0;

	if (ss_list_empty(path))
		return -EINVAL;
	SS_LIST_FOR_EACH(path, file, const struct ss_file, list) {
		struct ss_buf name;
		uint16_t fid;

		if (file->fid > 0xffff || n + 4 > SS_FS_CHG_PATH_MAXLEN)
			return -EINVAL;
		fid = (uint16_t)file->fid;
		if (ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 0, &name) == 0)
			fid = FID_ADF;
		ss_array_from_uint32(out + n, 2, fid);
		n += 2;
	}
	ss_array_from_uint32(out + n, 2, FID_MF);
	return (int)(n + 2);
}

static bool is_secret(const uint8_t *packed, int len)
{
	size_t i;

	/* '3F00' and one FID, terminator not counted */
	if (len != 6 || get16(packed) != FID_MF)
		return false;
	for (i = 0; i < SS_ARRAY_SIZE(secret_fids); i++) {
		if (get16(packed + 2) == secret_fids[i])
			return true;
	}
	return false;
}

/* Walk the paths of a list. Calls visit (if set) with the start of each path
 * and its length without terminator. Returns the offset of the final
 * terminator, -EINVAL if the list is corrupt. */
static int walk(const uint8_t *list, void (*visit)(const uint8_t *p, size_t len, void *ctx), void *ctx)
{
	size_t pos = 1;
	unsigned int i;

	for (i = 0; i < list[0]; i++) {
		size_t start = pos;

		if (pos + 2 > SS_FS_CHG_BUF_SIZE || get16(list + pos) != FID_MF)
			return -EINVAL;
		/* to the next '3F00' */
		do {
			pos += 2;
			if (pos + 2 > SS_FS_CHG_BUF_SIZE)
				return -EINVAL;
		} while (get16(list + pos) != FID_MF);
		if (visit)
			visit(list + start, pos - start, ctx);
	}
	return (int)pos;
}

struct find_ctx {
	const uint8_t *packed;
	size_t len;
	bool found;
};

static void find_visit(const uint8_t *p, size_t len, void *ctx)
{
	struct find_ctx *f = ctx;

	if (len == f->len && memcmp(p, f->packed, len) == 0)
		f->found = true;
}

int ss_fs_chg_add(uint8_t filelist[SS_FS_CHG_BUF_SIZE], const struct ss_list *path)
{
	uint8_t packed[SS_FS_CHG_PATH_MAXLEN];
	struct find_ctx f;
	int len = pack_path(packed, path);
	int end;
	size_t room;

	if (len < 0)
		return -EINVAL;
	f.packed = packed;
	f.len = (size_t)len - 2;
	f.found = false;
	end = walk(filelist, find_visit, &f);
	if (end < 0)
		return -EINVAL;

	/* the new path overwrites the terminator and brings its own */
	room = SS_FS_CHG_BUF_SIZE - (size_t)end;
	if (room < (size_t)len)
		return -ENOMEM;
	if (!f.found && !is_secret(packed, len)) {
		memcpy(filelist + end, packed, (size_t)len);
		filelist[0]++;
	}
	return room < 2 * SS_FS_CHG_PATH_MAXLEN ? 1 : 0;
}

int ss_fs_chg_len(const uint8_t filelist[SS_FS_CHG_BUF_SIZE])
{
	return walk(filelist, NULL, NULL);
}

#ifdef CONFIG_USE_LOGS
struct dump_ctx {
	uint8_t indent;
	enum log_subsys subsys;
	enum log_level level;
};

static void dump_visit(const uint8_t *p, size_t len, void *ctx)
{
	const struct dump_ctx *d = ctx;
	char text[SS_FS_CHG_PATH_MAXLEN / 2 * 5 + 1];
	size_t i, used = 0;

	for (i = 0; i + 2 <= len && used + 6 <= sizeof(text); i += 2)
		used += (size_t)snprintf(text + used, sizeof(text) - used, "/%04x", get16(p + i));
	text[used] = '\0';
	SS_LOGP(d->subsys, d->level, "%*s%s\n", (int)d->indent, "", text);
}
#endif

void ss_fs_chg_dump(const uint8_t filelist[SS_FS_CHG_BUF_SIZE], uint8_t indent, enum log_subsys subsys,
		    enum log_level level)
{
#ifdef CONFIG_USE_LOGS
	struct dump_ctx d = { indent, subsys, level };

	if (walk(filelist, dump_visit, &d) < 0)
		SS_LOGP(subsys, level, "file list is corrupt\n");
#else
	(void)filelist;
	(void)indent;
	(void)subsys;
	(void)level;
#endif
}
