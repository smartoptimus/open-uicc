/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Storage layer (src/softsim/storage.c) on the host file system: create,
 * write, read, length, FCP, delete; the stored form in both encodings.
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>

#ifdef CONFIG_COMPACT_STORAGE
#define ROOT "./rw_compact"
#define PER_BYTE 1
#else
#define ROOT "./rw_hex"
#define PER_BYTE 2
#endif

static struct ss_file mf = { .fid = 0x3f00 };
static struct ss_file df = { .fid = 0x7ff0 };
static struct ss_file ef = { .fid = 0x6f07 };
static struct ss_file seq = { .fid = 0xa105 };
static struct ss_file internal = { .fid = 0x5f100001 };

static void set_path(struct ss_list *path, struct ss_file *a, struct ss_file *b, struct ss_file *c)
{
	ss_list_init(path);
	ss_list_put(path, &a->list);
	if (b)
		ss_list_put(path, &b->list);
	if (c)
		ss_list_put(path, &c->list);
}

static long host_size(const char *p)
{
	struct stat st;

	return stat(p, &st) == 0 ? (long)st.st_size : -1;
}

static void slurp(const char *p, char *out, size_t len)
{
	FILE *f = fopen(p, "r");
	size_t n;

	assert(f);
	n = fread(out, 1, len - 1, f);
	out[n] = '\0';
	fclose(f);
}

int main(void)
{
	static const uint8_t fcp_mf[] = { 0x62, 0x03, 0x82, 0x01, 0x38 };
	static const uint8_t fcp_ef[] = { 0x62, 0x04, 0x82, 0x02, 0x41, 0x21 };
	const uint8_t data[] = { 0x12, 0x34, 0xab };
	struct ss_list path;
	struct ss_buf *b;
	char text[64];

	ss_log_mask = 0;
	(void)!system("rm -rf " ROOT);
	assert(mkdir(ROOT, 0700) == 0);
	assert(ss_storage_set_path(ROOT) == 0);

	/* MF and a DF as directories */
	mf.fci = ss_buf_alloc_and_cpy(fcp_mf, sizeof(fcp_mf));
	df.fci = ss_buf_alloc_and_cpy(fcp_mf, sizeof(fcp_mf));
	ef.fci = ss_buf_alloc_and_cpy(fcp_ef, sizeof(fcp_ef));
	set_path(&path, &mf, NULL, NULL);
	assert(ss_storage_create_dir(&path) == 0);
	assert(ss_storage_create_dir(&path) == 0); /* exists already */
	set_path(&path, &mf, &df, NULL);
	assert(ss_storage_create_dir(&path) == 0);

	/* an EF of 5 erased bytes */
	set_path(&path, &mf, &df, &ef);
	assert(ss_storage_create_file(&path, 5) == 0);
	assert(host_size(ROOT "/3f00/7ff0/6f07") == 5 * PER_BYTE);
	assert(ss_storage_get_file_len(&path) == 5);
#ifndef CONFIG_COMPACT_STORAGE
	slurp(ROOT "/3f00/7ff0/6f07.def", text, sizeof(text));
	assert(strcmp(text, "620482024121") == 0);
	slurp(ROOT "/3f00/7ff0/6f07", text, sizeof(text));
	assert(strcmp(text, "ffffffffff") == 0);
#endif

	/* write at an offset, read back */
	assert(ss_storage_write_file(&path, data, 1, sizeof(data)) == 0);
	b = ss_storage_read_file(&path, 0, 5);
	assert(b && b->len == 5 && b->data[0] == 0xff && b->data[1] == 0x12 && b->data[3] == 0xab &&
	       b->data[4] == 0xff);
	ss_buf_free(b);
	b = ss_storage_read_file(&path, 2, 2);
	assert(b && b->data[0] == 0x34 && b->data[1] == 0xab);
	ss_buf_free(b);
	assert(ss_storage_read_file(&path, 4, 2) == NULL); /* past the end */
	b = ss_storage_read_file(&path, 5, 0);
	assert(b && b->len == 0);
	ss_buf_free(b);
#ifndef CONFIG_COMPACT_STORAGE
	slurp(ROOT "/3f00/7ff0/6f07", text, sizeof(text));
	assert(strcmp(text, "ff1234abff") == 0);
#endif

	/* FCP back from storage */
	ss_buf_free(ef.fci);
	ef.fci = NULL;
	assert(ss_storage_get_file_def(&path) == 0);
	assert(ef.fci && ef.fci->len == sizeof(fcp_ef) && memcmp(ef.fci->data, fcp_ef, sizeof(fcp_ef)) == 0);
#ifndef CONFIG_COMPACT_STORAGE
	{
		/* hand edited: upper case, white space, final new line */
		FILE *f = fopen(ROOT "/3f00/7ff0/6f07.def", "w");

		fputs("62 04 82 02\n41 21\n", f);
		fclose(f);
		ss_buf_free(ef.fci);
		ef.fci = NULL;
		assert(ss_storage_get_file_def(&path) == 0 && ef.fci->len == 6 && ef.fci->data[5] == 0x21);
		f = fopen(ROOT "/3f00/7ff0/6f07.def", "w");
		fputs("6204820241zz", f);
		fclose(f);
		ss_buf_free(ef.fci);
		ef.fci = NULL;
		assert(ss_storage_get_file_def(&path) < 0 && !ef.fci);
	}
#endif

	/* the a1xx files share a100.def; 32-bit FIDs use 8 digits */
	seq.fci = ss_buf_alloc_and_cpy(fcp_ef, sizeof(fcp_ef));
	set_path(&path, &mf, &seq, NULL);
	assert(ss_storage_create_file(&path, 8) == 0);
	assert(host_size(ROOT "/3f00/a100.def") > 0 && host_size(ROOT "/3f00/a105.def") < 0);
	internal.fci = ss_buf_alloc_and_cpy(fcp_ef, sizeof(fcp_ef));
	set_path(&path, &mf, &internal, NULL);
	assert(ss_storage_create_file(&path, 2) == 0);
	assert(host_size(ROOT "/3f00/5f100001") == 2 * PER_BYTE);

	/* deleting a DF removes its content */
	set_path(&path, &mf, &df, NULL);
	assert(ss_storage_delete(&path) == 0);
	assert(host_size(ROOT "/3f00/7ff0.def") < 0 && access(ROOT "/3f00/7ff0", F_OK) != 0);

	/* a path that does not fit */
	{
		char longp[SS_STORAGE_PATH_MAX];

		memset(longp, 'x', sizeof(longp) - 6);
		longp[sizeof(longp) - 6] = '\0';
		assert(ss_storage_set_path(longp) == 0);
		set_path(&path, &mf, &df, &ef);
		assert(ss_storage_get_file_len(&path) == 0);
		assert(ss_storage_read_file(&path, 0, 1) == NULL);
	}

	ss_buf_free(mf.fci);
	ss_buf_free(df.fci);
	ss_buf_free(ef.fci);
	ss_buf_free(seq.fci);
	ss_buf_free(internal.fci);
	printf("storage_rw_test: ok\n");
	return 0;
}
