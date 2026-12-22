/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The storage root and the port under failure:
 *
 * - ss_storage_set_path(): the default, a new root, NULL, empty and too long
 *   paths refused (the root stays), the longest accepted;
 * - a file that cannot be created reports it to the caller;
 * - a write that fails part way: the file is closed before it is deleted
 *   (on a port whose handle is a cache node, delete frees what close would
 *   use), and nothing is left behind.
 *
 * The port functions are weak (include/open-uicc/softsim/fs.h); this test
 * supplies ss_fwrite, ss_fclose and ss_delete_file that count and fail.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <open-uicc/softsim/fs.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/storage.h>
#include "src/softsim/uicc/fs.h"
#include "src/softsim/uicc/fs_utils.h"

extern uint32_t ss_log_mask;

/* the port: the n-th write from now fails; the order of closes and deletes */
static int writes_left;
static int events, last_close, last_delete;

size_t ss_fwrite(const void *ptr, size_t size, size_t count, ss_FILE f)
{
	if (writes_left > 0 && --writes_left == 0)
		return 0;
	return fwrite(ptr, size, count, (FILE *)f);
}

int ss_fclose(ss_FILE f)
{
	last_close = ++events;
	return fclose((FILE *)f);
}

int ss_delete_file(const char *path)
{
	last_delete = ++events;
	return remove(path);
}

static void root(void)
{
	char longest[SS_STORAGE_PATH_MAX], too_long[SS_STORAGE_PATH_MAX + 1];

	printf("== storage root\n");
	assert(!strcmp(ss_storage_get_path(), SS_STORAGE_PATH_DEFAULT));
	assert(ss_storage_set_path("/srv/uicc/profile-1") == 0);
	assert(!strcmp(ss_storage_get_path(), "/srv/uicc/profile-1"));
	/* refused, the root stays */
	assert(ss_storage_set_path(NULL) < 0);
	assert(ss_storage_set_path("") < 0);
	memset(too_long, 'p', sizeof(too_long) - 1);
	too_long[sizeof(too_long) - 1] = 0;
	assert(ss_storage_set_path(too_long) < 0);
	assert(!strcmp(ss_storage_get_path(), "/srv/uicc/profile-1"));
	/* the longest that fits with its terminator */
	memset(longest, 'q', sizeof(longest) - 1);
	longest[sizeof(longest) - 1] = 0;
	assert(ss_storage_set_path(longest) == 0 && strlen(ss_storage_get_path()) == SS_STORAGE_PATH_MAX - 1);
	/* other characters are the port's business */
	assert(ss_storage_set_path("./a b/x-$1") == 0 && !strcmp(ss_storage_get_path(), "./a b/x-$1"));
	printf("default, set, NULL/empty/too long refused, %d characters accepted\n", SS_STORAGE_PATH_MAX - 1);
}

static void faults(void)
{
	struct ss_list path;
	struct stat st;
	int n;

	printf("== failures\n");
	/* a root that does not exist: the create fails, and says so */
	assert(ss_storage_set_path("./no-such-root/files") == 0);
	ss_list_init(&path);
	assert(ss_fs_utils_create_record_file(&path, 0x5F100001, 2, 0x1f) < 0);
	ss_path_reset(&path);
	printf("create under a missing root: refused\n");

	/* writes 1 (the definition) and 2 (the content) fail in turn */
	mkdir("faults", 0700);
	assert(ss_storage_set_path("./faults") == 0);
	for (n = 1; n <= 2; n++) {
		events = last_close = last_delete = 0;
		writes_left = n;
		ss_list_init(&path);
		assert(ss_fs_utils_create_record_file(&path, 0x5F100001, 2, 0x1f) < 0);
		ss_path_reset(&path);
		assert(last_close > 0 && last_delete > 0 && last_close < last_delete);
		assert(stat("faults/5f100001", &st) < 0 && stat("faults/5f100001.def", &st) < 0);
		printf("write %d fails: closed (event %d) before deleted (event %d), nothing left\n", n, last_close,
		       last_delete);
	}
	writes_left = 0;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	root();
	faults();
	return 0;
}
