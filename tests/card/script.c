/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * APDU scripts: a test written as the exchange with the card, one line per
 * step (docs/card-tests.md, "Scripts"):
 *
 *   # comment
 *   > 00A4 0004 02 3F00 00        APDU, the runner does GET RESPONSE / 6Cxx
 *   < 62..* 9000                  expected response: data, then the SW
 *   >> 00A4 0004 02 3F00          one TPDU as it is
 *   >app 00A40804 000002 2FE2 0000  APDU through the application entry
 *                                 point of the library (sim only)
 *   reset                         power cycle
 *   restart                       new context, RAM lost (sim only)
 *   poll [n]                      ss_poll() n times, as a host does (sim only)
 *   put <file> <text>             write a file of the profile (sim only)
 *   patch <file> <offset> <text>  overwrite part of a file (sim only)
 *   remove <file>                 delete a file of the profile (sim only)
 *   ota <hex APDUs>               remote APDUs in a secured SMS-PP packet
 *                                 for the TAR and keys of the description,
 *                                 PoR in the response (ota-sms: PoR by SMS)
 *   ota-hdr <spi1> <spi2> <kic> <kid> <hex APDUs>  the same with these
 *                                 header bytes (hex)
 *   smspp <udh>|- <ud>            ENVELOPE (SMS-PP DOWNLOAD) of an SMS-DELIVER
 *                                 with PID '7F', DCS 'F6', the user data
 *                                 header IEs (without UDHL; '-': no header,
 *                                 '=': a header with no IEs) and
 *                                 the user data, both hex
 *   save <name> <offset> <len>    bytes of the last response as $name
 *   needs <feature>|sim           skip the script without it
 *   level modify|destructive      skip it without --modify / --destructive
 *   profile sim|usim <hex>        TERMINAL PROFILE (class 'A0' or '80'), then
 *                                 FETCH and a TERMINAL RESPONSE of success for
 *                                 each proactive command until none is pending
 *   switch, case <SW>..., end     the steps after the case whose SW matches
 *                                 that of the last command, up to the next
 *                                 case or end
 *
 * Expected data: hex (spaces allowed) where '*' stands for any bytes, 'XX'
 * for one byte of any value, '#N' for N bytes of any value; nothing for no
 * data. The SW is 4 hex digits, 'x' matches any digit; several SWs are
 * separated by commas. $adm, $pin1, $puk1, $pin2, $puk2 are replaced by the values of
 * the card description, $<name> by a value saved with save.
 */

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "test.h"

static void put_hex(char *out, size_t size, const uint8_t *b, size_t n)
{
	size_t i;

	for (i = 0; i < n && 2 * i + 2 < size; i++)
		snprintf(out + 2 * i, 3, "%02X", b[i]);
}

/* values of save */
static struct {
	char name[16];
	char hex[520];
} saved[8];

static void save_value(const char *name, const uint8_t *data, size_t len)
{
	size_t i;

	for (i = 0; i < sizeof(saved) / sizeof(saved[0]); i++) {
		if (!saved[i].name[0] || !strcmp(saved[i].name, name))
			break;
	}
	if (i == sizeof(saved) / sizeof(saved[0]))
		i = 0;
	snprintf(saved[i].name, sizeof(saved[i].name), "%s", name);
	put_hex(saved[i].hex, sizeof(saved[i].hex), data, len);
}

static void replace_all(char *line, size_t size, const char *var, const char *value)
{
	char out[1024], *p;

	while ((p = strstr(line, var))) {
		snprintf(out, sizeof(out), "%.*s%s%s", (int)(p - line), line, value, p + strlen(var));
		snprintf(line, size, "%s", out);
	}
}

/* $name by the value of the description or of save */
static void expand(char *line, size_t size)
{
	static const struct {
		const char *name;
		const uint8_t *value;
	} vars[] = {
		{ "$adm", conf.adm },	{ "$pin1", conf.pin1 }, { "$puk1", conf.puk1 },
		{ "$pin2", conf.pin2 }, { "$puk2", conf.puk2 },
	};
	char hex[17], var[1 + sizeof(saved[0].name) + 1];
	size_t i;

	for (i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
		put_hex(hex, sizeof(hex), vars[i].value, 8);
		replace_all(line, size, vars[i].name, hex);
	}
	for (i = 0; i < sizeof(saved) / sizeof(saved[0]) && saved[i].name[0]; i++) {
		var[0] = '$';
		memcpy(var + 1, saved[i].name, sizeof(saved[i].name));
		var[sizeof(var) - 1] = 0;
		replace_all(line, size, var, saved[i].hex);
	}
}

static bool sw_matches(const char *pattern, uint16_t sw)
{
	char got[5];
	int i;

	if (strlen(pattern) != 4)
		return false;
	snprintf(got, sizeof(got), "%04x", sw);
	for (i = 0; i < 4; i++) {
		if (tolower((unsigned char)pattern[i]) != 'x' && tolower((unsigned char)pattern[i]) != got[i])
			return false;
	}
	return true;
}

/* Hex with 'XX' for any byte into want and mask (0 for any); the number of
 * bytes */
static size_t hex_mask(uint8_t *want, uint8_t *mask, size_t size, const char *hex)
{
	size_t n = 0;

	while (*hex && n < size) {
		if (isspace((unsigned char)*hex)) {
			hex++;
			continue;
		}
		if (!hex[1])
			break;
		if (tolower((unsigned char)hex[0]) == 'x' && tolower((unsigned char)hex[1]) == 'x') {
			want[n] = 0;
			mask[n++] = 0;
		} else {
			char b[3] = { hex[0], hex[1], 0 };

			want[n] = (uint8_t)strtoul(b, NULL, 16);
			mask[n++] = 0xFF;
		}
		hex += 2;
	}
	return n;
}

static bool masked_eq(const uint8_t *data, const uint8_t *want, const uint8_t *mask, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if ((data[i] & mask[i]) != want[i])
			return false;
	return true;
}

/* One of the SWs of a list separated by commas */
static bool sw_any(const char *list, uint16_t sw)
{
	char one[8];

	while (*list) {
		size_t n = strcspn(list, ",");

		snprintf(one, sizeof(one), "%.*s", (int)(n < 7 ? n : 7), list);
		if (sw_matches(one, sw))
			return true;
		list += n;
		if (*list)
			list++;
	}
	return false;
}

/* data against hex pieces separated by '*' (any bytes): the first piece at
 * the start, the last at the end unless the pattern ends in '*' */
static bool glob_hex(const char *spec, const uint8_t *data, size_t len, char *why, size_t why_len)
{
	char piece[1024];
	uint8_t want[512], mask[512];
	size_t pos = 0, n;
	bool first = true;

	for (;;) {
		const char *star = strchr(spec, '*');
		size_t plen = star ? (size_t)(star - spec) : strlen(spec);

		snprintf(piece, sizeof(piece), "%.*s", (int)plen, spec);
		n = hex_mask(want, mask, sizeof(want), piece);
		if (first && !star) {
			/* no '*': all of the data */
			if (len != n || !masked_eq(data, want, mask, n))
				break;
			return true;
		}
		if (first) {
			if (len < n || !masked_eq(data, want, mask, n))
				break;
			pos = n;
		} else if (!star) {
			/* the last piece: at the end */
			if (len - pos < n || !masked_eq(data + len - n, want, mask, n))
				break;
			return true;
		} else {
			/* a middle piece: the next place it occurs */
			while (pos + n <= len && !masked_eq(data + pos, want, mask, n))
				pos++;
			if (pos + n > len)
				break;
			pos += n;
		}
		first = false;
		spec = star + 1;
		if (!*spec)
			return true;
	}
	{
		char got[2 * 40 + 1] = "";

		put_hex(got, sizeof(got), data, len < 40 ? len : 40);
		snprintf(why, why_len, "other data than expected: %s%s", got, len > 40 ? "..." : "");
	}
	return false;
}

/* Check "< data SW" against the last response */
static bool expect(char *spec, const uint8_t *data, size_t len, uint16_t sw, char *why, size_t why_len)
{
	char *sw_tok, *e;

	for (e = spec + strlen(spec); e > spec && isspace((unsigned char)e[-1]); e--)
		e[-1] = 0;
	sw_tok = strrchr(spec, ' ');
	if (!sw_tok) {
		sw_tok = spec;
		spec = "";
	} else {
		*sw_tok++ = 0;
	}
	spec += strspn(spec, " \t");
	if (!sw_any(sw_tok, sw)) {
		snprintf(why, why_len, "status word %04x, expected %s", sw, sw_tok);
		return false;
	}
	if (!strcmp(spec, "*"))
		return true;
	if (spec[0] == '#') {
		if (len != strtoul(spec + 1, NULL, 10)) {
			snprintf(why, why_len, "%zu bytes, expected %s", len, spec + 1);
			return false;
		}
		return true;
	}
	return glob_hex(spec, data, len, why, why_len);
}

static int write_profile_file(const char *name, long offset, const char *text, bool truncate)
{
	char path[512];
	FILE *f;
	size_t n = strlen(text);

	snprintf(path, sizeof(path), "%s/%s", card_sim_dir(the_card), name);
	f = fopen(path, truncate ? "w" : "r+");
	if (!f)
		return -1;
	if ((offset && fseek(f, offset, SEEK_SET)) || fwrite(text, 1, n, f) != n) {
		fclose(f);
		return -1;
	}
	return fclose(f);
}

/* the next word of *p, NUL terminated */
static char *word(char **p)
{
	char *w;

	*p += strspn(*p, " \t");
	w = *p;
	*p += strcspn(*p, " \t");
	if (**p)
		*(*p)++ = 0;
	return w;
}

/* One TPDU as it is; the SW, the data in out (out_len) */
static uint16_t raw_tpdu(const uint8_t *cmd, size_t len, uint8_t *out, size_t out_size, size_t *out_len)
{
	size_t n = card_tpdu(the_card, cmd, len, out, out_size);
	char hex[600] = "", c[600] = "";

	put_hex(c, sizeof(c), cmd, len < 200 ? len : 200);
	note("> %s", c);
	if (n < 2) {
		*out_len = 0;
		return 0;
	}
	*out_len = n - 2;
	put_hex(hex, sizeof(hex), out, *out_len < 200 ? *out_len : 200);
	note("< %s %02x%02x", hex, out[n - 2], out[n - 1]);
	return (uint16_t)(out[n - 2] << 8 | out[n - 1]);
}

/* TERMINAL PROFILE, then each proactive command fetched and answered with
 * a TERMINAL RESPONSE of success (TS 102 223 6.8: its command details,
 * device identities ME to UICC, result '00'); the last SW */
static uint16_t terminal_profile(uint8_t cla, const uint8_t *tp, size_t tp_len)
{
	uint8_t cmd[300], out[300];
	size_t n = 0, out_len;
	uint16_t sw;
	int rounds;

	cmd[n++] = cla;
	cmd[n++] = 0x10;
	cmd[n++] = 0;
	cmd[n++] = 0;
	cmd[n++] = (uint8_t)tp_len;
	memcpy(cmd + n, tp, tp_len);
	sw = raw_tpdu(cmd, n + tp_len, out, sizeof(out), &out_len);
	for (rounds = 0; rounds < 32 && (sw >> 8) == 0x91; rounds++) {
		const uint8_t fetch[5] = { cla, 0x12, 0, 0, (uint8_t)sw };
		const uint8_t *cd;
		size_t cd_len;

		sw = raw_tpdu(fetch, sizeof(fetch), out, sizeof(out), &out_len);
		if (sw != 0x9000 || out_len < 2 || out[0] != 0xD0)
			break;
		cd = tlv_find(out + (out[1] == 0x81 ? 3 : 2), out_len - (out[1] == 0x81 ? 3 : 2), 0x81, &cd_len);
		if (!cd)
			cd = tlv_find(out + (out[1] == 0x81 ? 3 : 2), out_len - (out[1] == 0x81 ? 3 : 2), 0x01,
				      &cd_len);
		if (!cd || cd_len != 3)
			break;
		n = 0;
		cmd[n++] = cla;
		cmd[n++] = 0x14;
		cmd[n++] = 0;
		cmd[n++] = 0;
		cmd[n++] = 12;
		cmd[n++] = 0x81;
		cmd[n++] = 3;
		memcpy(cmd + n, cd, 3);
		n += 3;
		memcpy(cmd + n, "\x82\x02\x82\x81\x83\x01\x00", 7);
		n += 7;
		sw = raw_tpdu(cmd, n, out, sizeof(out), &out_len);
	}
	return sw;
}

void script_run(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[1024], why[160];
	uint8_t cmd[300], out[300];
	size_t len, out_len = 0;
	uint16_t sw = 0;
	int lineno = 0;
	bool sent = false;
	/* switch: 0 outside, 1 looking for the case, 2 in it, 3 after it */
	int in_switch = 0;
	uint16_t switch_sw = 0;

	REQUIRE(f != NULL);
	memset(saved, 0, sizeof(saved));
	while (fgets(line, sizeof(line), f)) {
		char *p = line, *op;

		lineno++;
		line[strcspn(line, "\r\n")] = 0;
		p += strspn(p, " \t");
		if (!*p || *p == '#')
			continue;
		expand(p, sizeof(line) - (size_t)(p - line));
		op = word(&p);

		if (!strcmp(op, "switch")) {
			in_switch = 1;
			switch_sw = sw;
			continue;
		}
		if (!strcmp(op, "case")) {
			if (in_switch == 1 && sw_any(p, switch_sw))
				in_switch = 2;
			else if (in_switch == 2)
				in_switch = 3;
			continue;
		}
		if (!strcmp(op, "end")) {
			in_switch = 0;
			continue;
		}
		if (in_switch == 1 || in_switch == 3)
			continue;

		if (!strcmp(op, ">") || !strcmp(op, ">>") || !strcmp(op, ">app")) {
			len = hex2bin(cmd, sizeof(cmd), p);
			if (!strcmp(op, ">")) {
				sw = tx_bin(cmd, len);
				memcpy(out, rsp, rsp_len);
				out_len = rsp_len;
			} else {
				if (op[1] == 'a' && !card_is_sim(the_card)) {
					fclose(f);
					skip(">app needs a sim: card");
				}
				out_len = op[1] == '>' ? card_tpdu(the_card, cmd, len, out, sizeof(out)) :
							 card_sim_app_apdu(the_card, cmd, len, out, sizeof(out));
				note("%s %s", op, p);
				if (out_len < 2) {
					printf("#   %s:%d: no response\n", path, lineno);
					check_failed(path, lineno, "no response");
					continue;
				}
				out_len -= 2;
				sw = (uint16_t)(out[out_len] << 8 | out[out_len + 1]);
				{
					char hex[600] = "";

					put_hex(hex, sizeof(hex), out, out_len < 200 ? out_len : 200);
					note("< %s %04x", hex, sw);
				}
			}
			sent = true;
		} else if (!strcmp(op, "ota") || !strcmp(op, "ota-sms") || !strcmp(op, "ota-hdr")) {
			uint8_t env[300];
			size_t env_len;

			if (!has_feature("ota")) {
				fclose(f);
				skip("card without ota");
			}
			if (!strcmp(op, "ota-hdr")) {
				uint8_t b[4];
				int k;

				for (k = 0; k < 4; k++)
					b[k] = (uint8_t)strtoul(word(&p), NULL, 16);
				env_len = ota_envelope_hdr(env, sizeof(env), p, ota_fresh_cntr(), b[0], b[1], b[2],
							   b[3], false);
			} else {
				env_len =
					ota_envelope(env, sizeof(env), p, ota_fresh_cntr(), op[3] ? 0x39 : 0x19, false);
			}
			if (!env_len) {
				check_failed(path, lineno, "remote APDUs do not fit one SMS");
				continue;
			}
			sw = tx_bin(env, env_len);
			memcpy(out, rsp, rsp_len);
			out_len = rsp_len;
			sent = true;
		} else if (!strcmp(op, "smspp")) {
			uint8_t env[300], udh[160], ud[200];
			char *udh_hex = word(&p);
			/* '=': a header of no IEs (UDHL 0) */
			size_t udh_len = strchr("-=", udh_hex[0]) ? 0 : hex2bin(udh, sizeof(udh), udh_hex);
			size_t ud_len = hex2bin(ud, sizeof(ud), p), n = 0, tpdu_at, ber_at;

			/* ENVELOPE header, 'D1' and its length, device identities
			 * network to UICC, SMSC address, then the SMS TPDU */
			n = hex2bin(env, sizeof(env), "80C20000 00 D1 00 82028381 8605 10426587F9 8B 00");
			ber_at = 6;
			tpdu_at = 19;
			env[n++] = udh_hex[0] != '-' ? 0x44 : 0x04;
			n += hex2bin(env + n, sizeof(env) - n, "03912143 7F F6 62408011934280");
			/* TP-UDL: octets with DCS 8 bit data */
			env[n++] = (uint8_t)((udh_hex[0] != '-' ? 1 + udh_len : 0) + ud_len);
			if (udh_hex[0] != '-') {
				env[n++] = (uint8_t)udh_len;
				memcpy(env + n, udh, udh_len);
				n += udh_len;
			}
			if (n + ud_len > sizeof(env) - 1) {
				check_failed(path, lineno, "SMS too long");
				continue;
			}
			memcpy(env + n, ud, ud_len);
			n += ud_len;
			env[tpdu_at] = (uint8_t)(n - tpdu_at - 1);
			if (n - ber_at - 1 > 127) {
				memmove(env + ber_at + 1, env + ber_at, n - ber_at);
				env[ber_at] = 0x81;
				n++;
				env[ber_at + 1] = (uint8_t)(n - ber_at - 2);
			} else {
				env[ber_at] = (uint8_t)(n - ber_at - 1);
			}
			env[4] = (uint8_t)(n - 5);
			sw = tx_bin(env, n);
			memcpy(out, rsp, rsp_len);
			out_len = rsp_len;
			sent = true;
		} else if (!strcmp(op, "profile")) {
			char *mode = word(&p);
			uint8_t tp[64];
			size_t tp_len = hex2bin(tp, sizeof(tp), p);

			sw = terminal_profile(!strcmp(mode, "sim") ? 0xA0 : 0x80, tp, tp_len);
			out_len = 0;
			sent = true;
		} else if (!strcmp(op, "save")) {
			char *name = word(&p), *off = word(&p);
			size_t o = strtoul(off, NULL, 0), n = strtoul(p, NULL, 0);

			if (!sent || o + n > out_len)
				check_failed(path, lineno, "nothing to save there");
			else
				save_value(name, out + o, n);
		} else if (!strcmp(op, "<")) {
			if (!sent) {
				check_failed(path, lineno, "'<' without a command");
				continue;
			}
			if (!expect(p, out, out_len, sw, why, sizeof(why)))
				check_failed(path, lineno, why);
		} else if (!strcmp(op, "reset")) {
			uint8_t atr[40];
			size_t l = sizeof(atr);

			REQUIRE(card_reset(the_card, atr, &l) == 0);
			sent = false;
		} else if (!strcmp(op, "needs")) {
			char *what = word(&p);

			if ((!strcmp(what, "sim") && !card_is_sim(the_card)) ||
			    (strcmp(what, "sim") && !has_feature(what))) {
				fclose(f);
				skip(strcmp(what, "sim") ? "card without a feature of the script" :
							   "needs a sim: card");
			}
		} else if (!strcmp(op, "level")) {
			char *what = word(&p);

			if ((!strcmp(what, "modify") && allowed < MODIFY) ||
			    (!strcmp(what, "destructive") && allowed < DESTRUCTIVE)) {
				fclose(f);
				skip(!strcmp(what, "modify") ? "needs --modify" : "needs --destructive");
			}
		} else if (!card_is_sim(the_card)) {
			fclose(f);
			skip("script changes the profile, needs a sim: card");
		} else if (!strcmp(op, "poll")) {
			long k = *p ? strtol(p, NULL, 0) : 1;

			while (k-- > 0)
				card_sim_poll(the_card);
		} else if (!strcmp(op, "restart")) {
			REQUIRE(card_sim_restart(the_card) == 0);
			sent = false;
		} else if (!strcmp(op, "put")) {
			char *name = word(&p);

			if (write_profile_file(name, 0, p, true) < 0)
				check_failed(path, lineno, "cannot write the file");
		} else if (!strcmp(op, "patch")) {
			char *name = word(&p), *off = word(&p);

			if (write_profile_file(name, strtol(off, NULL, 0), p, false) < 0)
				check_failed(path, lineno, "cannot write the file");
		} else if (!strcmp(op, "remove")) {
			char file[512];

			snprintf(file, sizeof(file), "%s/%s", card_sim_dir(the_card), word(&p));
			if (unlink(file) < 0 && errno != ENOENT)
				check_failed(path, lineno, "cannot remove the file");
		} else {
			check_failed(path, lineno, "unknown step");
		}
	}
	fclose(f);
}
