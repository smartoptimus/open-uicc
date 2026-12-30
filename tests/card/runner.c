/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * uicc-test: runs the card tests against a card and prints TAP.
 *
 *   uicc-test --card sim:<dir>|pcsc[:<reader>] --conf <file>
 *             [--set key=value]... [--modify] [--destructive] [--list]
 *             [suite|suite/test ...]
 *
 * Exit status 0 when no test failed.
 */

#include <ctype.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto/ss_aes.h"
#include "milenage/ss_milenage.h"
#include "test.h"

extern uint32_t ss_log_mask;
struct card *the_card;
struct card_conf conf;
uint8_t rsp[258];
size_t rsp_len;

static jmp_buf test_end;
static bool log;
enum test_level allowed = SAFE;
static uint8_t conf_op[16];
static bool have_op;
static int failed;
static const char *skip_reason;

/* ------------------------------------------------------------- helpers */

size_t hex2bin(uint8_t *out, size_t size, const char *hex)
{
	size_t n = 0;
	int hi = -1, v;

	for (; *hex; hex++) {
		if (isspace((unsigned char)*hex))
			continue;
		if (!isxdigit((unsigned char)*hex))
			break;
		v = isdigit((unsigned char)*hex) ? *hex - '0' : (tolower((unsigned char)*hex) - 'a' + 10);
		if (hi < 0) {
			hi = v;
		} else {
			if (n < size)
				out[n++] = (uint8_t)(hi << 4 | v);
			hi = -1;
		}
	}
	return n;
}

static void print_hex(const uint8_t *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		printf("%02x", b[i]);
}

uint16_t tx_bin(const uint8_t *cmd, size_t len)
{
	uint16_t sw = card_apdu(the_card, cmd, len, rsp, &rsp_len);

	printf("#   > ");
	print_hex(cmd, len);
	printf("\n#   < ");
	print_hex(rsp, rsp_len > 48 ? 48 : rsp_len);
	printf("%s %04x\n", rsp_len > 48 ? "..." : "", sw);
	return sw;
}

uint16_t tx(const char *hex_fmt, ...)
{
	char hex[1200];
	uint8_t cmd[300];
	va_list ap;

	va_start(ap, hex_fmt);
	vsnprintf(hex, sizeof(hex), hex_fmt, ap);
	va_end(ap);
	return tx_bin(cmd, hex2bin(cmd, sizeof(cmd), hex));
}

void note(const char *fmt, ...)
{
	va_list ap;

	printf("#   ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

void check_failed(const char *file, int line, const char *what)
{
	printf("#   FAILED %s:%d: %s\n", file, line, what);
	failed = 1;
}

void require_failed(const char *file, int line, const char *what)
{
	check_failed(file, line, what);
	longjmp(test_end, 1);
}

bool CHECK_SW_(uint16_t sw, uint16_t want, const char *file, int line)
{
	char what[64];

	if (sw == want)
		return true;
	snprintf(what, sizeof(what), "status word %04x, expected %04x", sw, want);
	check_failed(file, line, what);
	return false;
}

static void (*end_fn)(void);

void at_end(void (*fn)(void))
{
	end_fn = fn;
}

void skip(const char *why)
{
	skip_reason = why;
	longjmp(test_end, 2);
}

bool has_feature(const char *f)
{
	const char *p = conf.features;
	size_t n = strlen(f);

	while ((p = strstr(p, f))) {
		if ((p == conf.features || !isalnum((unsigned char)p[-1])) && !isalnum((unsigned char)p[n]))
			return true;
		p += n;
	}
	return false;
}

const uint8_t *tlv_find(const uint8_t *buf, size_t len, uint8_t tag, size_t *vlen)
{
	size_t pos = 0, l;

	while (pos + 2 <= len) {
		uint8_t t = buf[pos++];

		l = buf[pos++];
		if (l == 0x81 && pos < len)
			l = buf[pos++];
		else if (l == 0x82 && pos + 1 < len) {
			l = (size_t)(buf[pos] << 8 | buf[pos + 1]);
			pos += 2;
		}
		if (pos + l > len)
			return NULL;
		if (t == tag) {
			*vlen = l;
			return buf + pos;
		}
		pos += l;
	}
	return NULL;
}

void select_mf(void)
{
	REQUIRE(tx("00A4 0004 02 3F00 00") == 0x9000);
}

void select_usim(void)
{
	REQUIRE(tx("00A4 0404 07 A0000000871002 00") == 0x9000);
}

void verify_adm(void)
{
	uint8_t cmd[13] = { 0x00, 0x20, 0x00, 0x0A, 0x08 };

	memcpy(cmd + 5, conf.adm, 8);
	REQUIRE(tx_bin(cmd, sizeof(cmd)) == 0x9000);
}

int pin_state(uint8_t ref)
{
	const uint8_t *c6, *ps;
	size_t n, psn, pos;
	unsigned int i = 0;

	/* STATUS: FCP of the current DF, its PIN status template DO (TS 102 221
	 * 9.5.2): '90' bitmap of enabled PINs, then a '83' key reference for
	 * each bit from b8 of the first byte, each maybe after a '95' usage
	 * qualifier */
	if (tx("80F2 0000 00") != 0x9000 || rsp_len < 2 || rsp[0] != 0x62)
		return -1;
	c6 = tlv_find(rsp + 2, rsp_len - 2, 0xC6, &n);
	if (!c6 || n < 3 || c6[0] != 0x90)
		return -1;
	psn = c6[1];
	ps = c6 + 2;
	for (pos = 2 + psn; pos + 2 <= n; pos += 2u + c6[pos + 1]) {
		if (c6[pos] != 0x83)
			continue;
		if (c6[pos + 1] == 1 && c6[pos + 2] == ref)
			return i / 8 < psn ? !!(ps[i / 8] & (0x80 >> (i % 8))) : -1;
		i++;
	}
	return -1;
}

void verify_pin1(void)
{
	uint8_t cmd[13] = { 0x00, 0x20, 0x00, 0x01, 0x08 };
	uint16_t sw;

	if (pin_state(0x01) == 0)
		return;
	/* '9000' with no data: verified already */
	sw = tx("0020 0001");
	if (sw == 0x9000)
		return;
	if ((sw & 0xFFF0) == 0x63C0 && (sw & 0x0F) < 2)
		skip("PIN1 has fewer than 2 tries left");
	memcpy(cmd + 5, conf.pin1, 8);
	REQUIRE(tx_bin(cmd, sizeof(cmd)) == 0x9000);
}

/* --------------------------------------------------- card description */

static void conf_hex(uint8_t *dst, size_t size, size_t *len, const char *v)
{
	size_t n = hex2bin(dst, size, v);

	if (len)
		*len = n;
}

/* One "key = value" line of a card description; false for an unknown key */
static bool conf_line(char *line, const char *where)
{
	char *k, *v, *e;

	k = line + strspn(line, " \t");
	if (*k == '#' || !(v = strchr(k, '=')))
		return true;
	*v++ = 0;
	for (e = v + strlen(v); e > v && isspace((unsigned char)e[-1]); e--)
		e[-1] = 0;
	v += strspn(v, " \t");
	for (e = k + strlen(k); e > k && isspace((unsigned char)e[-1]); e--)
		e[-1] = 0;
#define STR(key, dst)                                \
	if (!strcmp(k, key)) {                       \
		snprintf(dst, sizeof(dst), "%s", v); \
		return true;                         \
	}
#define HEX(key, dst, lenp)                          \
	if (!strcmp(k, key)) {                       \
		conf_hex(dst, sizeof(dst), lenp, v); \
		return true;                         \
	}
	STR("name", conf.name);
	STR("imsi", conf.imsi);
	STR("iccid", conf.iccid);
	STR("features", conf.features);
	STR("aka", conf.aka);
	STR("gsm_aka", conf.gsm_aka);
	HEX("adm", conf.adm, NULL);
	HEX("pin1", conf.pin1, NULL);
	HEX("puk1", conf.puk1, NULL);
	HEX("pin2", conf.pin2, NULL);
	HEX("puk2", conf.puk2, NULL);
	HEX("k", conf.k, &conf.k_len);
	HEX("opc", conf.opc, NULL);
	HEX("ota_tar", conf.ota_tar, NULL);
	HEX("ota_kic", conf.ota_kic, NULL);
	HEX("ota_kid", conf.ota_kid, NULL);
	HEX("ota_des_kic", conf.ota_des_kic, &conf.ota_des_kic_len);
	HEX("ota_des_kid", conf.ota_des_kid, &conf.ota_des_kid_len);
	HEX("ram_tar", conf.ram_tar, NULL);
	HEX("ram_kic", conf.ram_kic, &conf.ram_kic_len);
	HEX("ram_kid", conf.ram_kid, &conf.ram_kid_len);
	HEX("isd_aid", conf.isd_aid, &conf.isd_aid_len);
	HEX("scp03_enc", conf.scp03_enc, NULL);
	HEX("scp03_mac", conf.scp03_mac, NULL);
	HEX("scp02_enc", conf.scp02_enc, NULL);
	HEX("scp02_mac", conf.scp02_mac, NULL);
	HEX("scp02_dek", conf.scp02_dek, NULL);
#undef STR
#undef HEX
	if (!strcmp(k, "op")) {
		conf_hex(conf_op, sizeof(conf_op), NULL, v);
		have_op = true;
	} else if (!strcmp(k, "gsm_k")) {
		conf.have_gsm_keys = hex2bin(conf.gsm_k, 16, v) == 16;
	} else if (!strcmp(k, "gsm_opc")) {
		conf.have_gsm_keys = conf.have_gsm_keys && hex2bin(conf.gsm_opc, 16, v) == 16;
	} else if (!strcmp(k, "gsm_sres")) {
		conf.gsm_sres = (uint8_t)atoi(v);
	} else if (!strcmp(k, "res_len")) {
		conf.res_len = (uint8_t)atoi(v);
	} else if (!strcmp(k, "tuak_iterations")) {
		conf.tuak_iterations = (uint8_t)atoi(v);
	} else if (!strcmp(k, "ota_key_index")) {
		conf.ota_key_index = (uint8_t)strtoul(v, NULL, 0);
	} else if (!strcmp(k, "ota_exp_tar")) {
		conf.have_ota_exp_tar = hex2bin(conf.ota_exp_tar, 3, v) == 3;
	} else if (!strcmp(k, "ram_key_index")) {
		conf.ram_key_index = (uint8_t)strtoul(v, NULL, 0);
	} else if (!strcmp(k, "ota_des_key_index")) {
		conf.ota_des_key_index = (uint8_t)strtoul(v, NULL, 0);
	} else if (!strcmp(k, "scp02_kvn")) {
		conf.scp02_kvn = (uint8_t)strtoul(v, NULL, 16);
		conf.have_scp02 = true;
	} else if (!strcmp(k, "scp03_dek")) {
		conf.have_scp03_dek = hex2bin(conf.scp03_dek, 16, v) == 16;
	} else if (!strcmp(k, "scp03_kvn")) {
		conf.scp03_kvn = (uint8_t)strtoul(v, NULL, 16);
	} else if (!strcmp(k, "lchans")) {
		conf.lchans = (unsigned int)atoi(v);
	} else if (!strcmp(k, "create_arr")) {
		conf.have_create_arr = hex2bin(conf.create_arr, 3, v) == 3;
	} else if (!strcmp(k, "cave_a_key")) {
		conf.have_cave_a_key = hex2bin(conf.cave_a_key, 8, v) == 8;
	} else if (!strcmp(k, "csim_aka_k")) {
		conf.have_csim_aka_k = hex2bin(conf.csim_aka_k, 16, v) == 16;
	} else if (!strcmp(k, "csim_res_len")) {
		conf.csim_res_len = (uint8_t)atoi(v);
	} else if (!strcmp(k, "cave_ssd")) {
		conf.have_cave_ssd = hex2bin(conf.cave_ssd, 16, v) == 16;
	} else if (!strcmp(k, "ta1")) {
		conf.have_ta1 = hex2bin(&conf.ta1, 1, v) == 1;
	} else if (!strcmp(k, "suci_priv_a")) {
		conf.have_suci_a = hex2bin(conf.suci_priv_a, 32, v) == 32;
	} else if (!strcmp(k, "suci_priv_b")) {
		conf.have_suci_b = hex2bin(conf.suci_priv_b, 32, v) == 32;
	} else {
		fprintf(stderr, "%s: unknown key %s\n", where, k);
		return false;
	}
	return true;
}

static void conf_defaults(void)
{
	memset(&conf, 0, sizeof(conf));
	conf.k_len = 16;
	conf.res_len = 8;
	conf.tuak_iterations = 1;
	strcpy(conf.aka, "milenage");
}

static int load_conf(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[512];

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f))
		conf_line(line, path);
	fclose(f);
	return 0;
}

/* ------------------------------------------------------------- runner */

/* Run a test: 0 or 1 when it ended (failed tells how), 2 when skipped. In a
 * function of its own, so that longjmp() leaves the locals of main() alone */
static int run_one(const struct test *t, const char *script)
{
	int how = setjmp(test_end);

	if (how == 0) {
		if (t)
			t->run();
		else
			script_run(script);
	}
	return how;
}

/* The function of at_end() of the test that ran: a failure in it fails
 * the test, even one that was skipped */
static int run_end(int how)
{
	void (*fn)(void) = end_fn;
	const char *why = skip_reason;
	int end;

	if (!fn)
		return how;
	end_fn = NULL;
	end = setjmp(test_end);
	if (end == 0)
		fn();
	skip_reason = why;
	return how == 2 && failed ? 1 : how;
}

static bool is_script(const char *arg)
{
	size_t n = strlen(arg);

	return n > 5 && !strcmp(arg + n - 5, ".apdu");
}

/* A test is selected by its suite or suite/test among the names given; with
 * no names, all are (with only scripts given, none) */
static bool selected(const struct test *t, int argc, char **argv, int first)
{
	char full[128];
	bool names = false;
	int i;

	snprintf(full, sizeof(full), "%s/%s", t->suite, t->name);
	for (i = first; i < argc; i++) {
		if (is_script(argv[i]))
			continue;
		names = true;
		if (!strcmp(argv[i], t->suite) || !strcmp(argv[i], full))
			return true;
	}
	return !names && first >= argc;
}

/* "ok"/"not ok" line of a test that ran */
static int report(int n, int how, const char *name)
{
	if (how == 2) {
		printf("ok %d - %s # SKIP %s\n", n, name, skip_reason);
		return 0;
	}
	printf("%s %d - %s\n", failed ? "not ok" : "ok", n, name);
	return failed;
}

static bool start_test(int n, const char *name)
{
	uint8_t atr[40];
	size_t atr_len = sizeof(atr);

	printf("# %s\n", name);
	failed = 0;
	skip_reason = NULL;
	if (card_reset(the_card, atr, &atr_len) < 0) {
		printf("not ok %d - %s # reset failed\n", n, name);
		return false;
	}
	return true;
}

static void usage(void)
{
	fprintf(stderr, "uicc-test --card sim:<dir>|pcsc[:<reader>] --conf <file> [--set key=value]... "
			"[--log] [--modify] [--destructive] [--list] [suite|suite/test|script.apdu ...]\n");
}

int main(int argc, char **argv)
{
	const char *card_spec = NULL, *conf_path = NULL, *sets[16];
	int n_sets = 0;
	int i, first = argc, n = 0, n_failed = 0;
	bool list = false;
	char err[200];

	setvbuf(stdout, NULL, _IOLBF, 0);
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--card") && i + 1 < argc) {
			card_spec = argv[++i];
		} else if (!strcmp(argv[i], "--conf") && i + 1 < argc) {
			conf_path = argv[++i];
		} else if (!strcmp(argv[i], "--set") && i + 1 < argc && n_sets < 16) {
			sets[n_sets++] = argv[++i];
		} else if (!strcmp(argv[i], "--modify")) {
			if (allowed < MODIFY)
				allowed = MODIFY;
		} else if (!strcmp(argv[i], "--destructive")) {
			allowed = DESTRUCTIVE;
		} else if (!strcmp(argv[i], "--log")) {
			log = true;
		} else if (!strcmp(argv[i], "--list")) {
			list = true;
		} else if (argv[i][0] == '-') {
			usage();
			return 2;
		} else {
			first = i;
			break;
		}
	}
	if (list) {
		for (i = 0; i < (int)n_tests; i++)
			printf("%s/%s%s\n", tests[i].suite, tests[i].name,
			       tests[i].level == DESTRUCTIVE ? " (destructive)" :
			       tests[i].level == MODIFY	     ? " (modify)" :
							       "");
		return 0;
	}
	if (!card_spec || !conf_path) {
		usage();
		return 2;
	}
	conf_defaults();
	if (load_conf(conf_path) < 0) {
		fprintf(stderr, "cannot read %s\n", conf_path);
		return 2;
	}
	for (i = 0; i < n_sets; i++) {
		char line[512];

		snprintf(line, sizeof(line), "%s", sets[i]);
		if (!conf_line(line, "--set"))
			return 2;
	}
	/* OP given: OPc for MILENAGE (TS 35.206 4.1) */
	if (have_op && !strcmp(conf.aka, "milenage"))
		ss_milenage_opc(conf.opc, conf.k, conf_op);
	/* the SIM's A3/A8: that of the USIM unless the description says */
	if (!conf.gsm_aka[0])
		snprintf(conf.gsm_aka, sizeof(conf.gsm_aka), "%s", conf.aka);
	/* the library's log of a sim: card only with --log */
	if (!log)
		ss_log_mask = 0;
	the_card = card_open(card_spec, err, sizeof(err));
	if (!the_card) {
		fprintf(stderr, "%s\n", err);
		return 2;
	}

	for (i = 0; i < (int)n_tests; i++)
		n += selected(&tests[i], argc, argv, first);
	for (i = first; i < argc; i++)
		n += is_script(argv[i]);
	printf("TAP version 13\n1..%d\n# card %s (%s), description %s (%s)\n", n, card_spec, card_protocol(the_card),
	       conf_path, conf.name);
	n = 0;
	for (i = 0; i < (int)n_tests; i++) {
		const struct test *t = &tests[i];
		char name[128];

		if (!selected(t, argc, argv, first))
			continue;
		n++;
		snprintf(name, sizeof(name), "%s/%s", t->suite, t->name);
		if (t->level > allowed) {
			printf("ok %d - %s # SKIP needs %s\n", n, name,
			       t->level == DESTRUCTIVE ? "--destructive" : "--modify");
			continue;
		}
		if (t->needs && !has_feature(t->needs)) {
			printf("ok %d - %s # SKIP card without %s\n", n, name, t->needs);
			continue;
		}
		if (!start_test(n, name)) {
			n_failed++;
			continue;
		}
		n_failed += report(n, run_end(run_one(t, NULL)), name);
	}
	for (i = first; i < argc; i++) {
		const char *base;

		if (!is_script(argv[i]))
			continue;
		n++;
		base = strrchr(argv[i], '/') ? strrchr(argv[i], '/') + 1 : argv[i];
		if (!start_test(n, base)) {
			n_failed++;
			continue;
		}
		n_failed += report(n, run_one(NULL, argv[i]), base);
	}
	printf("# %d tests, %d failed\n", n, n_failed);
	card_close(the_card);
	return n_failed ? 1 : 0;
}
