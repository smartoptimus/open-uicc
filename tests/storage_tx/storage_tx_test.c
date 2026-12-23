/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Transactions of the storage (include/open-uicc/softsim/storage.h):
 *
 * - abort takes back writes, a second write to the same bytes, a longer
 *   and a shorter file and a new file; commit keeps them; inside the
 *   transaction the changes are visible;
 * - deleting, a new directory, a new FCP and a second transaction are
 *   refused while one is open; a full journal refuses the change and leaves
 *   the transaction open;
 * - power loss: the port loses power at its n-th change (a write is torn
 *   half way, then nothing more reaches storage), for every n until the
 *   operation completes; at power-up, recovery must give the state before or
 *   after the operation, never a mix. Also with a second power loss during
 *   recovery, at every point of it.
 *
 * The port functions are weak (include/open-uicc/softsim/fs.h); this test
 * supplies the changing ones.
 */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <open-uicc/softsim/fs.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "src/softsim/uicc/fs.h"

extern uint32_t ss_log_mask;

/* ------------------------------------------------------------ the port */

static int budget; /* changes left before the power goes, 0: never */
static bool dead;
static int changes; /* changes done since the last count reset */

/* one change of storage; false when the power is gone */
static bool change(void)
{
	if (dead)
		return false;
	changes++;
	if (budget > 0 && --budget == 0) {
		dead = true;
		return false;
	}
	return true;
}

ss_FILE ss_fopen(char *path, char *mode)
{
	if ((strchr(mode, 'w') || strchr(mode, 'a')) && !change())
		return NULL;
	if (dead && strchr(mode, '+'))
		return NULL;
	return (ss_FILE)fopen(path, mode);
}

size_t ss_fwrite(const void *ptr, size_t size, size_t count, ss_FILE f)
{
	if (dead)
		return 0;
	if (!change()) {
		/* torn: half of it reaches storage */
		size_t half = size * count / 2;

		fwrite(ptr, 1, half, (FILE *)f);
		fflush((FILE *)f);
		return 0;
	}
	return fwrite(ptr, size, count, (FILE *)f);
}

int ss_delete_file(const char *path)
{
	return change() ? remove(path) : -1;
}

int ss_truncate(const char *path, size_t len)
{
	return change() ? truncate(path, (off_t)len) : -1;
}

static void power_on(void)
{
	dead = false;
	budget = 0;
	assert(ss_storage_recover() == 0);
	assert(!ss_storage_in_transaction());
}

/* ----------------------------------------------------------- the files */

static struct ss_list mf;

/* FCPs: transparent 6F91 and 6F92 of 16 bytes, cyclic 6F93 of 4 records of
 * 3 bytes, transparent 6F94 of 3000 bytes, transparent 6F95 (created in
 * transactions) */
static const char *const fcps[] = {
	"620f8202412183026f9180020010"
	"8a0105",
	"620f8202412183026f9280020010"
	"8a0105",
	"6212820546210003048302"
	"6f938002000c8a0105",
	"620f8202412183026f9480020bb8"
	"8a0105",
};
static const uint32_t fids[] = { 0x6f91, 0x6f92, 0x6f93, 0x6f94 };

static void select_ef(struct ss_list *p, uint32_t fid)
{
	ss_fs_init(p);
	assert(ss_fs_select(p, fid) == 0);
}

static void set(uint32_t fid, uint8_t v, size_t len)
{
	struct ss_list p;
	uint8_t buf[3000];

	memset(buf, v, len);
	select_ef(&p, fid);
	assert(ss_storage_write_file(&p, buf, 0, len) == 0);
	ss_path_reset(&p);
}

/* the content, or an empty buffer marker when the file is missing */
static size_t get(uint32_t fid, uint8_t *out, size_t max)
{
	struct ss_list p;
	struct ss_buf *b;
	size_t len;

	ss_fs_init(&p);
	if (ss_fs_select(&p, fid) != 0) {
		ss_path_reset(&p);
		return 0;
	}
	len = ss_storage_get_file_len(&p);
	assert(len <= max);
	b = ss_storage_read_file(&p, 0, len);
	assert(b);
	memcpy(out, b->data, len);
	ss_buf_free(b);
	ss_path_reset(&p);
	return len;
}

static bool all(const uint8_t *p, uint8_t v, size_t len)
{
	while (len--)
		if (*p++ != v)
			return false;
	return true;
}

static void setup(void)
{
	ss_fs_init(&mf);
	assert(!ss_list_empty(&mf));
	for (size_t i = 0; i < sizeof(fcps) / sizeof(fcps[0]); i++) {
		struct ss_buf *fcp = ss_buf_from_hexstr(fcps[i]);

		assert(fcp && ss_fs_create(&mf, fcp->data, fcp->len) == 0);
		ss_buf_free(fcp);
	}
}

static void cyclic_init(void)
{
	struct ss_list p;

	select_ef(&p, 0x6f93);
	for (uint8_t r = 1; r <= 4; r++) {
		uint8_t rec[3] = { r, r, r };

		assert(ss_fs_write_file_record(&p, r, rec, 3) == 0);
	}
	ss_path_reset(&p);
}

/* ------------------------------------------------------- without faults */

static void basics(void)
{
	struct ss_list a, b, d;
	uint8_t buf[3000], v[16];
	struct ss_buf *fcp;

	printf("== abort and commit\n");
	set(0x6f91, 0x00, 16);
	set(0x6f92, 0x00, 16);
	select_ef(&a, 0x6f91);
	select_ef(&b, 0x6f92);

	assert(ss_storage_begin() == 0 && ss_storage_in_transaction());
	memset(v, 0x11, 16);
	assert(ss_storage_write_file(&a, v, 0, 16) == 0);
	memset(v, 0x22, 16);
	assert(ss_storage_write_file(&b, v, 0, 16) == 0);
	memset(v, 0x33, 4);
	assert(ss_storage_write_file(&a, v, 2, 4) == 0);
	/* visible inside the transaction */
	assert(get(0x6f91, buf, sizeof(buf)) == 16 && buf[0] == 0x11 && buf[2] == 0x33 && buf[6] == 0x11);
	assert(ss_storage_abort() == 0 && !ss_storage_in_transaction());
	assert(get(0x6f91, buf, sizeof(buf)) == 16 && all(buf, 0, 16));
	assert(get(0x6f92, buf, sizeof(buf)) == 16 && all(buf, 0, 16));
	printf("abort: two files and a second write to the same bytes taken back\n");

	assert(ss_storage_begin() == 0);
	memset(v, 0x44, 16);
	assert(ss_storage_write_file(&a, v, 0, 16) == 0);
	assert(ss_storage_commit() == 0 && !ss_storage_in_transaction());
	assert(get(0x6f91, buf, sizeof(buf)) == 16 && all(buf, 0x44, 16));
	assert(ss_storage_abort() == 0 && get(0x6f91, buf, sizeof(buf)) == 16 && all(buf, 0x44, 16));
	printf("commit: kept, also by a later abort\n");

	/* lengths and a new file */
	assert(ss_storage_begin() == 0);
	assert(ss_storage_set_file_len(&a, 20) == 0);
	assert(ss_storage_set_file_len(&b, 4) == 0);
	fcp = ss_buf_from_hexstr("620f8202412183026f9580020008"
				 "8a0105");
	ss_fs_init(&d);
	assert(ss_fs_create(&d, fcp->data, fcp->len) == 0);
	assert(get(0x6f95, buf, sizeof(buf)) == 8);
	assert(ss_storage_abort() == 0);
	assert(get(0x6f91, buf, sizeof(buf)) == 16 && all(buf, 0x44, 16));
	assert(get(0x6f92, buf, sizeof(buf)) == 16 && all(buf, 0, 16));
	assert(get(0x6f95, buf, sizeof(buf)) == 0);
	assert(access("files/3f00/6f95", F_OK) != 0 && access("files/3f00/6f95.def", F_OK) != 0);
	printf("abort: a longer and a shorter file back to their length and content, a new file gone\n");

	/* refused while open */
	assert(ss_storage_begin() == 0);
	assert(ss_storage_begin() == -EBUSY);
	assert(ss_storage_delete(&a) == -EBUSY);
	assert(ss_storage_update_def(&a) == -EBUSY);
	assert(ss_fs_create(&d, fcp->data, fcp->len) == 0); /* EF: allowed */
	assert(ss_storage_abort() == 0);
	assert(get(0x6f95, buf, sizeof(buf)) == 0);
	printf("open: a second begin, delete, a new FCP refused; a new EF allowed\n");

	/* a full journal */
	{
		struct ss_list big;
		int n;

		select_ef(&big, 0x6f94);
		memset(buf, 0x55, sizeof(buf));
		assert(ss_storage_write_file(&big, buf, 0, sizeof(buf)) == 0);
		assert(ss_storage_begin() == 0);
		/* each write keeps 3000 old bytes in the journal, until it is full */
		for (n = 0x60;; n++) {
			size_t room = ss_storage_journal_room();
			int rc;

			memset(buf, n, sizeof(buf));
			rc = ss_storage_write_file(&big, buf, 0, sizeof(buf));
			if (rc == -ENOSPC) {
				assert(ss_storage_journal_room() == room);
				break;
			}
			assert(rc == 0 && n < 0x70);
		}
		assert(ss_storage_in_transaction());
		assert(get(0x6f94, buf, sizeof(buf)) == 3000 && all(buf, (uint8_t)(n - 1), 3000));
		assert(ss_storage_abort() == 0);
		assert(get(0x6f94, buf, sizeof(buf)) == 3000 && all(buf, 0x55, 3000));
		ss_path_reset(&big);
		printf("full journal: the change refused, the transaction still open, abort takes back the rest\n");
	}
	ss_buf_free(fcp);
	ss_path_reset(&a);
	ss_path_reset(&b);
	ss_path_reset(&d);
}

/* --------------------------------------------------------- power loss */

/* one operation, run with the power going at a given change */
struct op {
	const char *name;
	void (*init)(void);
	void (*run)(void);
	/* 0: the state before, 1: after, -1: neither */
	int (*state)(void);
};

static void tx3_init(void)
{
	set(0x6f91, 0x00, 16);
	set(0x6f92, 0x00, 16);
}

static void tx3_run(void)
{
	struct ss_list a, b;
	uint8_t v[16];

	select_ef(&a, 0x6f91);
	select_ef(&b, 0x6f92);
	if (ss_storage_begin() == 0) {
		memset(v, 0x11, 16);
		ss_storage_write_file(&a, v, 0, 16);
		memset(v, 0x22, 16);
		ss_storage_write_file(&b, v, 0, 16);
		memset(v, 0x33, 4);
		ss_storage_write_file(&a, v, 2, 4);
		ss_storage_commit();
	}
	ss_path_reset(&a);
	ss_path_reset(&b);
}

static int tx3_state(void)
{
	uint8_t a[16], b[16], want[16];

	assert(get(0x6f91, a, 16) == 16 && get(0x6f92, b, 16) == 16);
	if (all(a, 0, 16) && all(b, 0, 16))
		return 0;
	memset(want, 0x11, 16);
	memset(want + 2, 0x33, 4);
	if (!memcmp(a, want, 16) && all(b, 0x22, 16))
		return 1;
	return -1;
}

static void one_run(void)
{
	struct ss_list a;
	uint8_t v[16];

	select_ef(&a, 0x6f91);
	memset(v, 0x77, 16);
	ss_storage_write_file(&a, v, 0, 16);
	ss_path_reset(&a);
}

static int one_state(void)
{
	uint8_t a[16];

	assert(get(0x6f91, a, 16) == 16);
	return all(a, 0, 16) ? 0 : all(a, 0x77, 16) ? 1 : -1;
}

static void one_init(void)
{
	set(0x6f91, 0x00, 16);
}

static void cyc_run(void)
{
	struct ss_list c;
	uint8_t rec[3] = { 5, 5, 5 };

	select_ef(&c, 0x6f93);
	ss_fs_cyclic_push_record(&c, rec, 3);
	ss_path_reset(&c);
}

static int cyc_state(void)
{
	static const uint8_t before[12] = { 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4 };
	static const uint8_t after[12] = { 5, 5, 5, 1, 1, 1, 2, 2, 2, 3, 3, 3 };
	uint8_t c[12];

	assert(get(0x6f93, c, 12) == 12);
	return !memcmp(c, before, 12) ? 0 : !memcmp(c, after, 12) ? 1 : -1;
}

static void shape_init(void)
{
	struct ss_list a;

	select_ef(&a, 0x6f91);
	ss_storage_set_file_len(&a, 16);
	ss_path_reset(&a);
	set(0x6f91, 0x00, 16);
	set(0x6f92, 0x00, 16);
}

static void shape_run(void)
{
	static const char fcp[] = "620f8202412183026f9580020008"
				  "8a0105";
	struct ss_list a, b, d;
	struct ss_buf *f = ss_buf_from_hexstr(fcp);
	uint8_t v[4] = { 9, 9, 9, 9 };

	select_ef(&a, 0x6f91);
	select_ef(&b, 0x6f92);
	ss_fs_init(&d);
	if (ss_storage_begin() == 0) {
		ss_storage_set_file_len(&a, 20);
		ss_storage_write_file(&a, v, 16, 4);
		ss_storage_set_file_len(&b, 4);
		ss_fs_create(&d, f->data, f->len);
		ss_storage_commit();
	}
	ss_buf_free(f);
	ss_path_reset(&a);
	ss_path_reset(&b);
	ss_path_reset(&d);
}

static int shape_state(void)
{
	uint8_t a[32], b[32], d[16];
	size_t la = get(0x6f91, a, sizeof(a)), lb = get(0x6f92, b, sizeof(b)), ld = get(0x6f95, d, sizeof(d));

	if (la == 16 && all(a, 0, 16) && lb == 16 && all(b, 0, 16) && ld == 0 && access("files/3f00/6f95", F_OK) != 0 &&
	    access("files/3f00/6f95.def", F_OK) != 0)
		return 0;
	if (la == 20 && all(a, 0, 16) && all(a + 16, 9, 4) && lb == 4 && all(b, 0, 4) && ld == 8)
		return 1;
	return -1;
}

/* the new file of shape_run is not part of the state before */
static void shape_clean(void)
{
	struct ss_list d;

	ss_fs_init(&d);
	ss_fs_delete_child(&d, 0x6f95);
	ss_path_reset(&d);
}

static void power_loss(const struct op *op, void (*clean)(void), bool during_recovery)
{
	int n, cuts = 0, cuts2 = 0, before = 0, after = 0, total;

	/* how many changes the operation makes without a power loss */
	op->init();
	if (clean)
		clean();
	changes = 0;
	op->run();
	total = changes;
	assert(op->state() == 1);

	for (n = 1; n <= total; n++) {
		int m, rtotal;

		op->init();
		if (clean)
			clean();
		assert(op->state() == 0);
		budget = n;
		op->run();
		assert(dead);
		cuts++;
		if (!during_recovery) {
			power_on();
		} else {
			/* count the changes of recovery, then cut it at each */
			dead = false;
			changes = 0;
			power_on();
			rtotal = changes;
			/* again from the same cut: init and run up to n */
			for (m = 1; m <= rtotal; m++) {
				op->init();
				if (clean)
					clean();
				budget = n;
				op->run();
				dead = false;
				budget = m;
				ss_storage_recover();
				dead = false;
				budget = 0;
				power_on();
				cuts2++;
				assert(op->state() >= 0);
			}
			op->init();
			if (clean)
				clean();
			budget = n;
			op->run();
			power_on();
		}
		switch (op->state()) {
		case 0:
			before++;
			break;
		case 1:
			after++;
			break;
		default:
			fprintf(stderr, "%s: a mixed state after a power loss at change %d of %d\n", op->name, n,
				total);
			assert(0);
		}
	}
	assert(cuts == total && before > 0);
	printf("%s: before or after at every power loss%s\n", op->name,
	       during_recovery ? ", also with a second one during recovery" : "");
	(void)cuts2;
}

int main(void)
{
	static const struct op tx3 = { "a transaction over two files", tx3_init, tx3_run, tx3_state };
	static const struct op one = { "one write", one_init, one_run, one_state };
	static const struct op cyc = { "a cyclic record", cyclic_init, cyc_run, cyc_state };
	static const struct op shape = { "lengths and a new file", shape_init, shape_run, shape_state };

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	assert(ss_storage_set_path("./files") == 0);
	setup();
	basics();

	printf("== power loss\n");
	power_loss(&tx3, NULL, false);
	power_loss(&tx3, NULL, true);
#ifndef CONFIG_DISABLE_ATOMIC_WRITES
	power_loss(&one, NULL, false);
#endif
	power_loss(&cyc, NULL, false);
	power_loss(&cyc, NULL, true);
	power_loss(&shape, shape_clean, false);
	power_loss(&shape, shape_clean, true);
	ss_path_reset(&mf);
	return 0;
}
