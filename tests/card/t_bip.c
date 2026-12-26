/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The card's BIP channel for remote management, with the test as the
 * terminal and as the OTA server (feature bip): a command packet with PUSH
 * '01' (open a UDP channel) and PUSH '02' (a CAT_TP link, ETSI TS 102 226
 * 9) asks for the PoR by SMS-SUBMIT; the test answers OPEN CHANNEL, SEND
 * DATA, RECEIVE DATA, TIMER MANAGEMENT and SEND SHORT MESSAGE as a terminal
 * (TS 102 223), and the CAT_TP PDUs as the server (TS 102 127: SYN/ACK);
 * once the link is open it sends a command packet with remote file
 * management on it (TS 102 225 6) and checks the response packet that
 * comes back, then resets the link and waits for CLOSE CHANNEL. Keys: the
 * AES keys of the description (ota_*).
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "crypto/ss_aes.h"
#include "test.h"

#define SERVER_PORT 0x0102
#define SERVER_ISN 0x5000

struct bip_term {
	/* what the server sends, not read by the card yet */
	uint8_t in[2048];
	size_t in_len;
	/* SEND DATA in store mode so far */
	uint8_t out[2048];
	size_t out_len;
	uint8_t channel;
	/* CAT_TP as the server sees it */
	uint16_t card_port, card_seq;
	bool syn_seen, open, cmd_sent, rsp_ok, rst_sent, closed, por_ok, open_channel;
	uint8_t rsp_data[64];
	size_t rsp_data_len;
};

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

/* RFC 793 checksum */
static uint16_t csum(const uint8_t *p, size_t len)
{
	uint32_t s = 0;
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		s += (uint32_t)(p[i] << 8 | p[i + 1]);
	if (len & 1)
		s += (uint32_t)p[len - 1] << 8;
	while (s >> 16)
		s = (s & 0xFFFF) + (s >> 16);
	return (uint16_t)~s;
}

/* a server PDU into the card's inbound data */
static void server_pdu(struct bip_term *t, uint8_t flags, uint16_t seq, uint16_t ack, const uint8_t *var,
		       size_t var_len, const uint8_t *data, size_t data_len)
{
	uint8_t *p = t->in + t->in_len;
	size_t hl = 18 + var_len;

	if (t->in_len + hl + data_len > sizeof(t->in))
		return;
	memset(p, 0, 18);
	p[0] = flags;
	p[3] = (uint8_t)hl;
	put16(p + 4, SERVER_PORT);
	put16(p + 6, t->card_port);
	put16(p + 8, (uint16_t)data_len);
	put16(p + 10, seq);
	put16(p + 12, ack);
	put16(p + 14, 4);
	if (var_len)
		memcpy(p + 18, var, var_len);
	if (data_len)
		memcpy(p + hl, data, data_len);
	put16(p + 16, csum(p, hl + data_len));
	t->in_len += hl + data_len;
}

/* A command packet for CAT_TP (TS 102 225 6): CPI '01', CPL as a BER
 * length, SPI1 '16', SPI2 '19', the AES keys of the description */
static size_t bip_command(uint8_t *out, const char *cmds, uint64_t cntr)
{
	static const uint8_t zero_iv[16];
	uint8_t data[128], sec[160], mac_in[24], cc[16];
	size_t data_len = hex2bin(data, sizeof(data), cmds), pad, sec_len, cpl, n = 0, i;
	uint8_t key = (uint8_t)(conf.ota_key_index << 4 | 0x02);
	struct ss_aes_ctx aes;

	pad = (16 - (6 + 8 + data_len) % 16) % 16;
	sec_len = 6 + 8 + data_len + pad;
	cpl = 8 + sec_len;
	out[n++] = 0x01;
	if (cpl > 0x7F)
		out[n++] = 0x81;
	out[n++] = (uint8_t)cpl;
	out[n++] = 21;
	out[n++] = 0x16;
	out[n++] = 0x19;
	out[n++] = key;
	out[n++] = key;
	memcpy(out + n, conf.ota_tar, 3);
	n += 3;
	memset(sec, 0, sizeof(sec));
	for (i = 0; i < 5; i++)
		sec[i] = (uint8_t)(cntr >> (8 * (4 - i)));
	sec[5] = (uint8_t)pad;
	memcpy(sec + 14, data, data_len);
	/* the checksum covers CPI to PCNTR in clear, then data and padding */
	memcpy(mac_in, out, n);
	memcpy(mac_in + n, sec, 6);
	ss_aes_cmac(cc, conf.ota_kid, 16, mac_in, n + 6, sec + 14, data_len + pad);
	memcpy(sec + 6, cc, 8);
	ss_aes_setkey(&aes, conf.ota_kic, 16);
	ss_aes_cbc_encrypt(&aes, zero_iv, sec, sec_len);
	ss_aes_clear(&aes);
	memcpy(out + n, sec, sec_len);
	return n + sec_len;
}

/* A response packet (RPI '02', RPL as a BER length): deciphered, its
 * checksum checked; the response data to data */
static bool bip_response(const uint8_t *pkt, size_t len, uint8_t *data, size_t *data_len)
{
	static const uint8_t zero_iv[16];
	uint8_t buf[256], cc[16];
	size_t pos = 1, rpl, hdr;
	struct ss_aes_ctx aes;

	if (len < 3 || pkt[0] != 0x02 || len > sizeof(buf))
		return false;
	rpl = pkt[1];
	if (rpl == 0x81) {
		rpl = pkt[2];
		pos = 3;
	} else {
		pos = 2;
	}
	if (pos + rpl != len || rpl < 4 + 16 || (rpl - 4) % 16)
		return false;
	memcpy(buf, pkt, len);
	/* ciphered from CNTR on: after RHL and TAR */
	ss_aes_setkey(&aes, conf.ota_kic, 16);
	ss_aes_cbc_decrypt(&aes, zero_iv, buf + pos + 4, len - pos - 4);
	ss_aes_clear(&aes);
	/* RPI to RSC, then data and padding */
	hdr = pos + 4 + 7;
	ss_aes_cmac(cc, conf.ota_kid, 16, buf, hdr, buf + hdr + 8, len - hdr - 8);
	if (memcmp(cc, buf + hdr, 8) || buf[hdr - 1] != 0x00)
		return false;
	*data_len = len - hdr - 8 - buf[hdr - 2];
	memcpy(data, buf + hdr + 8, *data_len);
	return true;
}

/* A CAT_TP PDU of the card */
static void card_pdu(struct bip_term *t, const uint8_t *p, size_t len)
{
	size_t hl, dl, n;
	uint8_t var[5] = { 0x04, 0x00, 0x04, 0x00, 0x00 };

	if (len < 18 || csum(p, len) != 0)
		return;
	hl = p[3];
	dl = get16(p + 8);
	if (hl + dl != len)
		return;
	if (p[0] & 0x80) {
		/* SYN: its identification, then the SYN/ACK */
		t->syn_seen = true;
		t->card_port = get16(p + 4);
		t->card_seq = get16(p + 10);
		note("SYN from port %u, identification of %u bytes", t->card_port, hl > 22 ? p[22] : 0);
		CHECK(get16(p + 6) == SERVER_PORT);
		server_pdu(t, 0xC0, SERVER_ISN, t->card_seq, var, sizeof(var), NULL, 0);
		return;
	}
	if (!(p[0] & 0x40))
		return;
	if (!t->open && get16(p + 12) == SERVER_ISN) {
		uint8_t cmd[160];

		t->open = true;
		/* the command packet: SELECT MF, EF.ICCID, READ BINARY */
		n = bip_command(cmd, "00A40004023F00 00A40004022FE2 00B000000A", ota_fresh_cntr());
		server_pdu(t, 0x40, SERVER_ISN + 1, get16(p + 10) - 1, NULL, 0, cmd, n);
		t->cmd_sent = true;
		return;
	}
	if (dl && t->cmd_sent && !t->rsp_ok) {
		t->rsp_ok = bip_response(p + hl, dl, t->rsp_data, &t->rsp_data_len);
		CHECK(t->rsp_ok);
		/* acknowledged, and the link reset */
		server_pdu(t, 0x40, SERVER_ISN + 2, get16(p + 10), NULL, 0, NULL, 0);
		server_pdu(t, 0x50, SERVER_ISN + 2, get16(p + 10), (const uint8_t[]){ 0x00 }, 1, NULL, 0);
		t->rst_sent = true;
	}
}

/* The PoR by SEND SHORT MESSAGE: its response packet (TS 31.115) */
static void sms_por(struct bip_term *t, const uint8_t *tpdu, size_t len)
{
	static const uint8_t zero_iv[16];
	uint8_t por[200], cc[16];
	size_t i, n;
	struct ss_aes_ctx aes;

	/* the user data header '02 71 00' and the packet after it */
	for (i = 0; i + 5 < len; i++) {
		if (tpdu[i] == 0x02 && tpdu[i + 1] == 0x71 && tpdu[i + 2] == 0x00)
			break;
	}
	if (i + 5 >= len)
		return;
	n = len - i;
	if (n > sizeof(por) || n < 24 || (n - 9) % 16)
		return;
	memcpy(por, tpdu + i, n);
	ss_aes_setkey(&aes, conf.ota_kic, 16);
	ss_aes_cbc_decrypt(&aes, zero_iv, por + 9, n - 9);
	ss_aes_clear(&aes);
	ss_aes_cmac(cc, conf.ota_kid, 16, por, 16, por + 24, n - 24);
	note("PoR of the PUSH script: status %02x, %u commands, SW %02X%02X", por[15], por[24], por[25], por[26]);
	t->por_ok = !memcmp(cc, por + 16, 8) && por[15] == 0x00 && por[24] == 2 && por[25] == 0x90 && por[26] == 0x00;
}

static const uint8_t *find(const uint8_t *tlvs, size_t len, uint8_t tag, size_t *l)
{
	size_t pos = 0, n;

	while (pos + 2 <= len) {
		n = tlvs[pos + 1];
		if (n == 0x81 && pos + 3 <= len) {
			n = tlvs[pos + 2];
			if ((tlvs[pos] & 0x7F) == (tag & 0x7F) && pos + 3 + n <= len) {
				*l = n;
				return tlvs + pos + 3;
			}
			pos += 3 + n;
			continue;
		}
		if ((tlvs[pos] & 0x7F) == (tag & 0x7F) && pos + 2 + n <= len) {
			*l = n;
			return tlvs + pos + 2;
		}
		pos += 2 + n;
	}
	return NULL;
}

/* FETCH and the terminal's response; the SW of the TERMINAL RESPONSE */
static uint16_t terminal(struct bip_term *t, uint8_t le)
{
	uint8_t cmd[256], tr[300], det[3];
	const uint8_t *v, *body;
	size_t l, len, n = 0, k;
	uint16_t sw;

	sw = tx_bin((const uint8_t[]){ 0x80, 0x12, 0x00, 0x00, le }, 5);
	REQUIRE(sw == 0x9000 && rsp_len >= 2 && rsp[0] == 0xD0);
	memcpy(cmd, rsp, rsp_len);
	len = rsp_len;
	body = cmd + (cmd[1] == 0x81 ? 3 : 2);
	len -= (size_t)(body - cmd);
	v = find(body, len, 0x01, &l);
	REQUIRE(v && l == 3);
	memcpy(det, v, 3);
	tr[n++] = 0x80;
	tr[n++] = 0x14;
	tr[n++] = 0x00;
	tr[n++] = 0x00;
	tr[n++] = 0x00;
	n += hex2bin(tr + n, sizeof(tr) - n, "8103");
	memcpy(tr + n, det, 3);
	n += 3;
	n += hex2bin(tr + n, sizeof(tr) - n, "82028281 830100");
	switch (det[1]) {
	case 0x40: /* OPEN CHANNEL */
		t->open_channel = true;
		t->channel = 1;
		n += hex2bin(tr + n, sizeof(tr) - n, "38028100");
		v = find(body, len, 0x35, &l);
		if (v) {
			tr[n++] = 0x35;
			tr[n++] = (uint8_t)l;
			memcpy(tr + n, v, l);
			n += l;
		}
		n += hex2bin(tr + n, sizeof(tr) - n, "39020578");
		break;
	case 0x43: /* SEND DATA */
		v = find(body, len, 0x36, &l);
		if (v && t->out_len + l <= sizeof(t->out)) {
			memcpy(t->out + t->out_len, v, l);
			t->out_len += l;
		}
		if (det[2] & 0x01) {
			/* one PDU at a time, as the card sends them */
			card_pdu(t, t->out, t->out_len);
			t->out_len = 0;
		}
		n += hex2bin(tr + n, sizeof(tr) - n, "3701FF");
		break;
	case 0x42: /* RECEIVE DATA */
		v = find(body, len, 0x37, &l);
		k = v && l == 1 ? v[0] : 0;
		if (k > t->in_len)
			k = t->in_len;
		tr[n++] = 0x36;
		if (k > 0x7F)
			tr[n++] = 0x81;
		tr[n++] = (uint8_t)k;
		memcpy(tr + n, t->in, k);
		n += k;
		memmove(t->in, t->in + k, t->in_len - k);
		t->in_len -= k;
		tr[n++] = 0x37;
		tr[n++] = 0x01;
		tr[n++] = (uint8_t)(t->in_len > 0xFF ? 0xFF : t->in_len);
		break;
	case 0x41: /* CLOSE CHANNEL */
		t->closed = true;
		break;
	case 0x27: /* TIMER MANAGEMENT */
		v = find(body, len, 0x24, &l);
		if (v && l == 1) {
			tr[n++] = 0x24;
			tr[n++] = 0x01;
			tr[n++] = v[0];
		}
		break;
	case 0x13: /* SEND SHORT MESSAGE */
		v = find(body, len, 0x0B, &l);
		if (v)
			sms_por(t, v, l);
		break;
	default:
		break;
	}
	tr[4] = (uint8_t)(n - 5);
	return tx_bin(tr, n);
}

void t_bip(void)
{
	static const char push[] = "80EC0101 19 350702030403041F02 39020578 3C0301AD9C 3E0521C0A80101"
				   "80EC0102 0B 3C03000102 3604 53494D31";
	struct bip_term t;
	uint8_t env[300];
	size_t env_len;
	uint8_t key = (uint8_t)(conf.ota_key_index << 4 | 0x02);
	uint16_t sw;
	unsigned int i;

	memset(&t, 0, sizeof(t));
	sw = tx("8010 0000 14 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
	REQUIRE(sw == 0x9000 || (sw >> 8) == 0x91);
	/* the PUSH script; its PoR by SMS-SUBMIT */
	env_len = ota_envelope_hdr(env, sizeof(env), push, ota_fresh_cntr(), 0x16, 0x39, key, key, false);
	REQUIRE(env_len > 0);
	sw = tx_bin(env, env_len);
	for (i = 0; i < 80 && !t.closed; i++) {
		if ((sw >> 8) == 0x91) {
			sw = terminal(&t, (uint8_t)sw);
		} else if (t.in_len && t.channel) {
			/* Data available (TS 102 223 7.5.10) */
			uint8_t ev[] = { 0x80, 0xC2, 0x00, 0x00, 0x10, 0xD6, 0x0E, 0x99, 0x01, 0x09, 0x82,
					 0x02, 0x82, 0x81, 0xB8, 0x02, 0x81, 0x00, 0xB7, 0x01, 0x00 };

			ev[sizeof(ev) - 1] = (uint8_t)(t.in_len > 0xFF ? 0xFF : t.in_len);
			sw = tx_bin(ev, sizeof(ev));
		} else {
			break;
		}
	}
	if (!t.open_channel)
		skip("no OPEN CHANNEL for PUSH");
	CHECK(t.syn_seen);
	CHECK(t.open);
	CHECK(t.por_ok);
	CHECK(t.rsp_ok);
	if (t.rsp_ok) {
		note("response data on CAT_TP: %u commands, SW %02X%02X", t.rsp_data[0], t.rsp_data[1], t.rsp_data[2]);
		CHECK(t.rsp_data_len >= 3 && t.rsp_data[0] == 3 && t.rsp_data[1] == 0x90 && t.rsp_data[2] == 0x00);
	}
	CHECK(t.closed);
}
