/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Cards under test, see card.h.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#ifdef HAVE_JCVM
#include <open-uicc/softsim/applet.h>
#include <open-uicc/softsim/jcvm.h>
#endif
#include "card.h"

#ifdef HAVE_PCSC
#include <winscard.h>
#endif

struct card {
	bool sim;
	struct ss_context *ctx;
	char dir[256];
#ifdef HAVE_PCSC
	SCARDCONTEXT pcsc;
	SCARDHANDLE handle;
	DWORD protocol;
#endif
};

bool card_is_sim(const struct card *card)
{
	return card->sim;
}

#ifdef HAVE_PCSC
static struct card *open_pcsc(const char *name, char *err, size_t err_len)
{
	struct card *card = calloc(1, sizeof(*card));
	char readers[2048], *r, *found = NULL;
	DWORD len = sizeof(readers);

	if (!card)
		return NULL;
	if (SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &card->pcsc) != SCARD_S_SUCCESS) {
		snprintf(err, err_len, "no PC/SC service");
		free(card);
		return NULL;
	}
	if (SCardListReaders(card->pcsc, NULL, readers, &len) == SCARD_S_SUCCESS) {
		for (r = readers; *r && !found; r += strlen(r) + 1) {
			if (!name || !*name || strstr(r, name))
				found = r;
		}
	}
	if (!found || SCardConnect(card->pcsc, found, SCARD_SHARE_EXCLUSIVE, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
				   &card->handle, &card->protocol) != SCARD_S_SUCCESS) {
		snprintf(err, err_len, "no card in reader %s", found ? found : name ? name : "(none)");
		SCardReleaseContext(card->pcsc);
		free(card);
		return NULL;
	}
	return card;
}
#endif

struct card *card_open(const char *spec, char *err, size_t err_len)
{
	struct card *card;

	if (strncmp(spec, "sim:", 4) == 0) {
		card = calloc(1, sizeof(*card));
		if (!card)
			return NULL;
		card->sim = true;
		snprintf(card->dir, sizeof(card->dir), "%s", spec + 4);
		ss_storage_set_path(spec + 4);
		card->ctx = ss_new_ctx();
		if (!card->ctx) {
			free(card);
			snprintf(err, err_len, "no memory");
			return NULL;
		}
#ifdef HAVE_JCVM
		ss_jcvm_init();
#endif
		return card;
	}
	if (strncmp(spec, "pcsc", 4) == 0 && (spec[4] == 0 || spec[4] == ':')) {
#ifdef HAVE_PCSC
		return open_pcsc(spec[4] ? spec + 5 : NULL, err, err_len);
#else
		snprintf(err, err_len, "built without PC/SC");
		return NULL;
#endif
	}
	snprintf(err, err_len, "unknown card %s (sim:<dir> or pcsc[:<reader>])", spec);
	return NULL;
}

void card_close(struct card *card)
{
	if (!card)
		return;
	if (card->sim) {
		ss_free_ctx(card->ctx);
#ifdef HAVE_JCVM
		ss_jcvm_exit();
#endif
	} else {
#ifdef HAVE_PCSC
		SCardDisconnect(card->handle, SCARD_UNPOWER_CARD);
		SCardReleaseContext(card->pcsc);
#endif
	}
	free(card);
}

int card_reset(struct card *card, uint8_t *atr, size_t *atr_len)
{
	if (card->sim) {
		ss_reset(card->ctx);
		*atr_len = ss_atr(card->ctx, atr, *atr_len);
		return 0;
	}
#ifdef HAVE_PCSC
	{
		char name[256];
		DWORD name_len = sizeof(name), state, proto, len = (DWORD)*atr_len;

		if (SCardReconnect(card->handle, SCARD_SHARE_EXCLUSIVE, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
				   SCARD_UNPOWER_CARD, &card->protocol) != SCARD_S_SUCCESS ||
		    SCardStatus(card->handle, name, &name_len, &state, &proto, atr, &len) != SCARD_S_SUCCESS)
			return -1;
		*atr_len = len;
		return 0;
	}
#else
	return -1;
#endif
}

/* T=1 carries the APDU as it is (ISO/IEC 7816-3 12.1) */
static bool is_t1(const struct card *card)
{
#ifdef HAVE_PCSC
	return !card->sim && card->protocol == SCARD_PROTOCOL_T1;
#else
	(void)card;
	return false;
#endif
}

const char *card_protocol(const struct card *card)
{
	return is_t1(card) ? "T=1" : "T=0";
}

/* One TPDU; the response (data and SW) into out, its length */
static size_t exchange(struct card *card, const uint8_t *tpdu, size_t len, uint8_t *out, size_t out_size)
{
	uint8_t buf[300];
	size_t used = len;

	if (card->sim) {
		memcpy(buf, tpdu, len);
		return ss_transact(card->ctx, out, out_size, buf, &used);
	}
#ifdef HAVE_PCSC
	{
		DWORD rl = (DWORD)out_size;
		const SCARD_IO_REQUEST *pci = card->protocol == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;

		if (SCardTransmit(card->handle, pci, tpdu, (DWORD)len, NULL, out, &rl) != SCARD_S_SUCCESS)
			return 0;
		return rl;
	}
#else
	return 0;
#endif
}

/* The response data of '61xx' with GET RESPONSE on the channel of cla,
 * appended to rsp; the last SW */
static uint16_t fetch_61(struct card *card, uint8_t cla, uint16_t sw, uint8_t *rsp, size_t rsp_max, size_t *got)
{
	uint8_t get[5], out[300];
	size_t n;
	int rounds;

	for (rounds = 0; rounds < 200 && (sw >> 8) == 0x61; rounds++) {
		get[0] = (uint8_t)((cla & 0x40) ? (0x40 | (cla & 0x0F)) : (cla & 0x03));
		get[1] = 0xC0;
		get[2] = 0x00;
		get[3] = 0x00;
		get[4] = (uint8_t)sw;
		n = exchange(card, get, sizeof(get), out, sizeof(out));
		if (n < 2)
			return 0;
		sw = (uint16_t)(out[n - 2] << 8 | out[n - 1]);
		if (*got + n - 2 > rsp_max)
			return 0;
		memcpy(rsp + *got, out, n - 2);
		*got += n - 2;
	}
	return sw;
}

uint16_t card_apdu_ext(struct card *card, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t rsp_max, size_t *rsp_len)
{
	uint8_t out[300], tpdu[5 + 255];
	size_t n, lc, pos, got = 0;
	uint16_t sw = 0;

	*rsp_len = 0;
	if (len < 7 || cmd[4] != 0x00)
		return 0;
	lc = len == 7 ? 0 : (size_t)cmd[5] << 8 | cmd[6];
#ifdef HAVE_PCSC
	if (!card->sim && is_t1(card)) {
		static uint8_t big[65536 + 2];
		DWORD rl = sizeof(big);

		if (SCardTransmit(card->handle, SCARD_PCI_T1, cmd, (DWORD)len, NULL, big, &rl) != SCARD_S_SUCCESS ||
		    rl < 2)
			return 0;
		sw = (uint16_t)(big[rl - 2] << 8 | big[rl - 1]);
		if (rl - 2 > rsp_max)
			return 0;
		memcpy(rsp, big, rl - 2);
		got = rl - 2;
		sw = fetch_61(card, cmd[0], sw, rsp, rsp_max, &got);
		*rsp_len = got;
		return sw;
	}
#endif
	if (!lc) {
		/* case 2E: P3 '00' */
		memcpy(tpdu, cmd, 4);
		tpdu[4] = 0x00;
		n = exchange(card, tpdu, 5, out, sizeof(out));
		if (n < 2)
			return 0;
		sw = (uint16_t)(out[n - 2] << 8 | out[n - 1]);
		if (n - 2 > rsp_max)
			return 0;
		memcpy(rsp, out, n - 2);
		got = n - 2;
	} else {
		/* case 3E, 4E: the APDU without Le in ENVELOPE commands of at
		 * most 255 bytes; Le with GET RESPONSE */
		size_t total = 7 + lc;

		if (total > len)
			return 0;
		for (pos = 0; pos < total; pos += n) {
			n = total - pos < 255 ? total - pos : 255;
			size_t m;

			tpdu[0] = (uint8_t)((cmd[0] & 0x40) ? (0x40 | (cmd[0] & 0x0F)) : (cmd[0] & 0x03));
			tpdu[1] = 0xC2;
			tpdu[2] = 0x00;
			tpdu[3] = 0x00;
			tpdu[4] = (uint8_t)n;
			memcpy(tpdu + 5, cmd + pos, n);
			m = exchange(card, tpdu, 5 + n, out, sizeof(out));
			if (m < 2)
				return 0;
			sw = (uint16_t)(out[m - 2] << 8 | out[m - 1]);
			if (pos + n < total && sw != 0x9000)
				return sw;
		}
	}
	sw = fetch_61(card, cmd[0], sw, rsp, rsp_max, &got);
	*rsp_len = got;
	return sw;
}

size_t card_tpdu(struct card *card, const uint8_t *tpdu, size_t len, uint8_t *out, size_t out_size)
{
	return exchange(card, tpdu, len, out, out_size);
}

size_t card_sim_app_apdu(struct card *card, const uint8_t *apdu, size_t len, uint8_t *out, size_t out_size)
{
	uint8_t buf[300 + 16];

	if (!card->sim || len > sizeof(buf))
		return 0;
	memcpy(buf, apdu, len);
	return ss_application_apdu_transact(card->ctx, out, out_size, buf, &len);
}

int card_sim_restart(struct card *card)
{
	if (!card->sim)
		return -1;
#ifdef HAVE_JCVM
	/* power off: the virtual machine starts again from storage */
	ss_applet_power_up();
#endif
	ss_free_ctx(card->ctx);
#ifdef HAVE_JCVM
	ss_jcvm_exit();
#endif
	card->ctx = ss_new_ctx();
	if (!card->ctx)
		return -1;
#ifdef HAVE_JCVM
	ss_jcvm_init();
#endif
	ss_reset(card->ctx);
	return 0;
}

void card_sim_poll(struct card *card)
{
	if (card->sim)
		ss_poll(card->ctx);
}

const char *card_sim_dir(const struct card *card)
{
	return card->sim ? card->dir : NULL;
}

uint16_t card_apdu(struct card *card, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t *rsp_len)
{
	uint8_t tpdu[300], out[300];
	size_t n, got = 0, tlen;
	uint16_t sw;
	int rounds;

	*rsp_len = 0;
	if (len < 4 || len > 4 + 1 + 255 + 1)
		return 0;
	/* T=0: case 1 gets P3 = 0; case 4 is sent without Le, its data
	 * comes with GET RESPONSE */
	memcpy(tpdu, cmd, len);
	tlen = len;
	if (!is_t1(card)) {
		if (len == 4)
			tpdu[tlen++] = 0x00;
		else if (len > 5 && len == 6u + cmd[4])
			tlen = len - 1;
	}

	for (rounds = 0; rounds < 16; rounds++) {
		n = exchange(card, tpdu, tlen, out, sizeof(out));
		if (n < 2)
			return 0;
		sw = (uint16_t)(out[n - 2] << 8 | out[n - 1]);
		if (n > 2 && got + n - 2 <= 256) {
			memcpy(rsp + got, out, n - 2);
			got += n - 2;
		}
		if ((sw >> 8) == 0x61) {
			/* GET RESPONSE on the channel of the command */
			tpdu[0] = (uint8_t)((cmd[0] & 0x40) ? (0x40 | (cmd[0] & 0x0F)) : (cmd[0] & 0x03));
			tpdu[1] = 0xC0;
			tpdu[2] = 0x00;
			tpdu[3] = 0x00;
			tpdu[4] = (uint8_t)sw;
			tlen = 5;
			continue;
		}
		if ((sw >> 8) == 0x6C && tlen == 5) {
			/* the same command with the right Le */
			tpdu[4] = (uint8_t)sw;
			continue;
		}
		break;
	}
	/* T=0, a command with data: a warning ('62XX', '63XX') with data to fetch by GET
	 * RESPONSE (TS 102 221 7.3.1.1.4); the warning stays the SW */
	if (!is_t1(card) && !got && len > 5 && len >= 5u + cmd[4] && ((sw >> 8) == 0x62 || (sw >> 8) == 0x63)) {
		uint8_t get[5] = { (uint8_t)((cmd[0] & 0x40) ? (0x40 | (cmd[0] & 0x0F)) : (cmd[0] & 0x03)), 0xC0, 0, 0,
				   0 };
		uint16_t gsw;

		n = exchange(card, get, sizeof(get), out, sizeof(out));
		gsw = n >= 2 ? (uint16_t)(out[n - 2] << 8 | out[n - 1]) : 0;
		if ((gsw >> 8) == 0x6C) {
			get[4] = (uint8_t)gsw;
			n = exchange(card, get, sizeof(get), out, sizeof(out));
			gsw = n >= 2 ? (uint16_t)(out[n - 2] << 8 | out[n - 1]) : 0;
		}
		if (gsw == 0x9000 && n > 2) {
			memcpy(rsp, out, n - 2);
			got = n - 2;
		}
	}
	*rsp_len = got;
	return sw;
}
