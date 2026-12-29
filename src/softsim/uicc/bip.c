/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The card's own BIP channel for remote management (ETSI TS 102 226 9, TS
 * 102 225 6 and 7, TS 102 127, TS 102 223 6.4.27 to 6.4.31, 7.5.10, 7.5.11).
 *
 * Two channels at a time: that of the remote commands (PUSH) and that of
 * an SCP81 administration session, each with its own state, timer and
 * queue; their proactive commands go out one at a time, the sessions in
 * turn. PUSH '01' opens a channel with OPEN CHANNEL (the PUSH's data
 * objects), PUSH '02' opens a CAT_TP link on a UDP channel, PUSH '03'
 * a TCP connection (OPEN CHANNEL, TCP in client mode), PUSH '04' sends the
 * identification packet on it. The script that sent the PUSH waits for its
 * result (uicc_remote_cmd.c). Data available leads to RECEIVE DATA; what
 * comes in is CAT_TP PDUs, or a stream of command packets on TCP, whose
 * response packets go back with SEND DATA (store mode for more than one
 * command's worth). A CAT_TP PDU waiting for its acknowledgement has the
 * card's timer started with TIMER MANAGEMENT. The proactive commands wait
 * in a small queue for the terminal to fetch the one before.
 */

#include <string.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/toolkit.h>
#include <open-uicc/softsim/utils.h>
#include "bip.h"
#include "cattp.h"
#include "context.h"
#include "fs.h"
#include "proactive.h"
#include "scp81.h"
#include "sw.h"
#include "uicc_remote_cmd.h"
#include "utils.h"

/* COMPREHENSION-TLV tags (TS 101 220 7.2) */
#define CR 0x80
#define TAG_CMD_DETAILS 0x01
#define TAG_DEV_ID 0x02
#define TAG_RESULT 0x03
#define TAG_TEXT 0x0D
#define TAG_TIMER_ID 0x24
#define TAG_TIMER_VALUE 0x25
#define TAG_BEARER 0x35
#define TAG_CHANNEL_DATA 0x36
#define TAG_CHANNEL_DATA_LEN 0x37
#define TAG_CHANNEL_STATUS 0x38
#define TAG_BUFFER_SIZE 0x39
#define TAG_TRANSPORT 0x3C
#define TAG_OTHER_ADDRESS 0x3E

/* Types of command (TS 102 223 9.4) */
#define TOC_TIMER 0x27
#define TOC_OPEN 0x40
#define TOC_CLOSE 0x41
#define TOC_RECEIVE 0x42
#define TOC_SEND 0x43

/* Device identities: UICC, terminal, channel n ('2n') */
#define DEV_UICC 0x81
#define DEV_TERMINAL 0x82
#define DEV_CHANNEL 0x20

/* UICC/terminal interface transport level: UDP and TCP, UICC in client
 * mode, remote connection (TS 102 223 8.59) */
#define PROTO_UDP 0x01
#define PROTO_TCP 0x02

/* the identification packet (TS 102 225 table 6) */
#define ID_PACKET 0x03

/* OPEN CHANNEL qualifier: immediate link establishment; SEND DATA: store
 * or send immediately */
#define OPEN_IMMEDIATE 0x01
#define SEND_STORE 0x00
#define SEND_NOW 0x01

/* Channel data per command, RECEIVE DATA asks for at most this */
#define CHUNK 200
/* The card's PDUs and SDUs, and a command or response packet */
#define PDU_MAX 1024
#define PACKET_MAX 1024
/* CAT_TP port of the card's connection (an allocable one, 5.3.1.2) */
#define CATTP_PORT 1024
/* retransmission timeout, seconds */
#define RTX_SECONDS 10

/* What the CAT_TP PUSH answers when the link does not open (TS 102 226
 * 9.2.2) */
#define CATTP_SYN_FAILED 0x01
#define CATTP_NO_SYN_ACK 0x02
#define CATTP_ACK_FAILED 0x03

#define QUEUE 16

/* the Multiplexing application (TS 101 220 annex D) */
static const uint8_t multiplexing_tar[3] = { 0xB2, 0x02, 0x00 };

enum bip_state {
	/* OPEN CHANNEL sent */
	BIP_OPENING,
	BIP_OPEN,
	/* CLOSE CHANNEL sent */
	BIP_CLOSING,
};

struct proactive_cmd {
	uint8_t tlv[CHUNK + 32];
	uint8_t len;
	uint8_t type;
	/* SEND DATA: the last chunk of what is sent */
	bool last;
};

struct ss_bip {
	enum bip_state state;
	uint8_t channel;
	bool tcp;
	uint16_t buffer_size;
	/* the PUSH whose result the script waits for (P2), 0 for none */
	uint8_t push;
	/* the application that opened the CAT_TP link: its CAT_TP port
	 * addresses it, unless it is the Multiplexing application, whose
	 * link and TCP connections forward packets by TAR (TS 102 225 6, 7) */
	uint8_t tar[3];
	bool by_tar;
	/* the TCP connection of an SCP81 administration session: its data
	 * goes to scp81.c; waiting for the card's timer before its OPEN
	 * CHANNEL (a retry), which is in open_cmd */
	bool agent, waiting;
	uint8_t open_cmd[CHUNK + 32];
	size_t open_len;
	/* proactive commands still to issue, and the one issued */
	struct proactive_cmd q[QUEUE];
	unsigned int q_len;
	struct proactive_cmd cur;
	bool cur_pending;
	/* bytes the terminal holds for us; RECEIVE DATA issued */
	size_t avail;
	bool receiving;
	/* the CAT_TP link */
	bool link;
	struct ss_cattp cattp;
	/* what has come in and is not a whole PDU or packet yet */
	uint8_t in[PDU_MAX + 8];
	size_t in_len;
	/* the card's timer, running */
	uint8_t timer;
	bool timer_running;
	uint8_t pdu[PDU_MAX];
	uint8_t packet[PACKET_MAX];
};

static void issue(struct ss_context *ctx);

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

/* the general result of a TERMINAL RESPONSE: success ('0X') or not */
static bool result_ok(const uint8_t *tr, size_t len)
{
	const uint8_t *v;
	size_t l;

	return tr && ss_tk_find_tlv(tr, len, TAG_RESULT, &v, &l) && l >= 1 && v[0] < 0x10;
}

static size_t put_tlv(uint8_t *out, size_t pos, uint8_t tag, const uint8_t *v, size_t len)
{
	out[pos++] = tag;
	out[pos++] = (uint8_t)len;
	if (len)
		memcpy(out + pos, v, len);
	return pos + len;
}

/* Command details and device identities of a command for dest */
static size_t cmd_head(uint8_t *out, uint8_t type, uint8_t qualifier, uint8_t dest)
{
	const uint8_t det[] = { 0x01, type, qualifier }, dev[] = { DEV_UICC, dest };
	size_t n = put_tlv(out, 0, TAG_CMD_DETAILS | CR, det, sizeof(det));

	return put_tlv(out, n, TAG_DEV_ID | CR, dev, sizeof(dev));
}

/* Queue a proactive command; false when the queue is full */
static bool queue(struct ss_bip *b, const uint8_t *tlv, size_t len, uint8_t type, bool last)
{
	struct proactive_cmd *c;

	if (b->q_len >= QUEUE || len > sizeof(c->tlv))
		return false;
	c = &b->q[b->q_len++];
	memcpy(c->tlv, tlv, len);
	c->len = (uint8_t)len;
	c->type = type;
	c->last = last;
	return true;
}

/* SEND DATA of a PDU or packet: store mode for all but its last chunk */
static bool send_data(struct ss_bip *b, const uint8_t *data, size_t len)
{
	uint8_t cmd[CHUNK + 32];
	size_t off = 0, n, k;

	if (!b->channel || b->state != BIP_OPEN)
		return false;
	if ((len + CHUNK - 1) / CHUNK > QUEUE - b->q_len)
		return false;
	while (off < len) {
		k = len - off > CHUNK ? CHUNK : len - off;
		n = cmd_head(cmd, TOC_SEND, off + k == len ? SEND_NOW : SEND_STORE,
			     (uint8_t)(DEV_CHANNEL | b->channel));
		cmd[n++] = TAG_CHANNEL_DATA | CR;
		if (k > 0x7F)
			cmd[n++] = 0x81;
		cmd[n++] = (uint8_t)k;
		memcpy(cmd + n, data + off, k);
		n += k;
		queue(b, cmd, n, TOC_SEND, off + k == len);
		off += k;
	}
	return true;
}

static void receive_more(struct ss_bip *b)
{
	uint8_t cmd[16];
	size_t n;
	uint8_t want;

	if (b->receiving || !b->avail || b->state != BIP_OPEN)
		return;
	want = (uint8_t)(b->avail > CHUNK ? CHUNK : b->avail);
	n = cmd_head(cmd, TOC_RECEIVE, 0x00, (uint8_t)(DEV_CHANNEL | b->channel));
	n = put_tlv(cmd, n, TAG_CHANNEL_DATA_LEN | CR, &want, 1);
	if (queue(b, cmd, n, TOC_RECEIVE, true))
		b->receiving = true;
}

static void close_channel(struct ss_bip *b)
{
	uint8_t cmd[16];
	size_t n;

	if (!b->channel || b->state == BIP_CLOSING)
		return;
	b->state = BIP_CLOSING;
	n = cmd_head(cmd, TOC_CLOSE, 0x00, (uint8_t)(DEV_CHANNEL | b->channel));
	queue(b, cmd, n, TOC_CLOSE, true);
}

/* Start the card's timer for the retransmission of a CAT_TP PDU */
static void timer_start(struct ss_context *ctx, struct ss_bip *b)
{
	uint8_t cmd[24], id, value[3] = { 0x00, 0x00, 0x00 };
	size_t n;

	if (b->timer_running || !b->link || !b->cattp.rtx_len)
		return;
	if (!b->timer)
		b->timer = ss_cat_re_free_timer(ctx);
	if (!b->timer)
		return;
	id = b->timer;
	/* hours, minutes, seconds in BCD with swapped nibbles (8.38) */
	value[2] = (uint8_t)((RTX_SECONDS % 10) << 4 | RTX_SECONDS / 10);
	n = cmd_head(cmd, TOC_TIMER, 0x00, DEV_TERMINAL);
	n = put_tlv(cmd, n, TAG_TIMER_ID | CR, &id, 1);
	n = put_tlv(cmd, n, TAG_TIMER_VALUE | CR, value, sizeof(value));
	if (queue(b, cmd, n, TOC_TIMER, true))
		b->timer_running = true;
}

static void push_result(struct ss_context *ctx, struct ss_bip *b, uint16_t sw, const uint8_t *data, size_t len)
{
	if (!b->push)
		return;
	b->push = 0;
	ss_uicc_remote_cmd_push_done(ctx, sw, data, len);
}

static void push_failed(struct ss_context *ctx, struct ss_bip *b, uint8_t reason)
{
	push_result(ctx, b, SS_SW_ERR_UNKNOWN, &reason, 1);
}

/* Whether the session is still there */
static bool alive(const struct ss_context *ctx, const struct ss_bip *b)
{
	return b && (ctx->bip == b || ctx->bip_agent == b);
}

/* The session is over: the PUSH it served fails, the state goes */
static void session_end(struct ss_context *ctx, struct ss_bip *b)
{
	if (!alive(ctx, b))
		return;
	if (b->channel && ctx->cat_re.channel_owner[b->channel] == SS_BIP_CHANNEL_OWNER)
		ctx->cat_re.channel_owner[b->channel] = 0;
	if (ctx->bip == b)
		ctx->bip = NULL;
	else
		ctx->bip_agent = NULL;
	if (b->push)
		ss_uicc_remote_cmd_push_done(ctx, SS_SW_ERR_UNKNOWN, NULL, 0);
#ifndef CONFIG_DISABLE_GP
	if (b->agent)
		ss_scp81_closed(ctx);
#endif
	ss_memzero(b, sizeof(*b));
	SS_FREE(b);
}

/* CAT_TP: the link is closed; the channel with it (TS 102 226 9.3) */
static void link_closed(struct ss_context *ctx, struct ss_bip *b)
{
	b->link = false;
	if (b->push == SS_BIP_PUSH_CATTP)
		push_failed(ctx, b, CATTP_NO_SYN_ACK);
	close_channel(b);
}

/* A command packet: its response packet, or 0 */
static size_t run_packet(struct ss_context *ctx, struct ss_bip *b, const uint8_t *pkt, size_t len)
{
	return ss_uicc_remote_cmd_receive_bip(ctx, pkt, len, b->packet, sizeof(b->packet), b->by_tar ? NULL : b->tar);
}

/* A CAT_TP PDU from the peer */
static void cattp_pdu(struct ss_context *ctx, struct ss_bip *b, const uint8_t *pdu, size_t len)
{
	struct ss_cattp_result r;
	uint8_t sdu[PACKET_MAX];
	size_t n, rsp;

	ss_cattp_input(&b->cattp, pdu, len, b->pdu, sizeof(b->pdu), &r);
	if (r.out_len)
		send_data(b, b->pdu, r.out_len);
	if (r.acked && !b->cattp.rtx_len)
		b->timer_running = false;
	if (r.closed) {
		link_closed(ctx, b);
		return;
	}
	if (r.sdu) {
		n = b->cattp.rx_len;
		memcpy(sdu, b->cattp.rx, n);
		rsp = run_packet(ctx, b, sdu, n);
		ss_memzero(sdu, n);
		/* the response packet acknowledges the command packet */
		n = rsp ? ss_cattp_send(&b->cattp, b->packet, rsp, b->pdu, sizeof(b->pdu)) : 0;
		if (!n)
			n = ss_cattp_ack(&b->cattp, b->pdu, sizeof(b->pdu));
		if (n)
			send_data(b, b->pdu, n);
	}
	timer_start(ctx, b);
}

/* Data received: CAT_TP PDUs, or command packets on TCP */
static void data_in(struct ss_context *ctx, struct ss_bip *b, const uint8_t *data, size_t len)
{
	size_t need, pos, l;

#ifndef CONFIG_DISABLE_GP
	if (b->agent) {
		ss_scp81_data(ctx, data, len);
		return;
	}
#endif
	/* UDP without a CAT_TP link: nothing to take it */
	if (!b->link && !b->tcp)
		return;
	if (b->in_len + len > sizeof(b->in)) {
		SS_LOGP(SPROACT, LERROR, "BIP: %zu bytes more than a PDU or packet, dropped\n", b->in_len + len);
		b->in_len = 0;
		return;
	}
	memcpy(b->in + b->in_len, data, len);
	b->in_len += len;
	for (;;) {
		if (b->link) {
			/* header length and data length (TS 102 127 5.6) */
			if (b->in_len < SS_CATTP_HDR_LEN)
				return;
			need = b->in[3] + (size_t)get16(b->in + 8);
		} else {
			/* CPI '01' and CPL as a BER length (TS 102 225 7) */
			pos = 1;
			if (b->in_len < 2)
				return;
			if (b->in[0] != 0x01) {
				b->in_len = 0;
				return;
			}
			if (b->in[1] < 0x80) {
				l = b->in[1];
				pos = 2;
			} else if (b->in[1] == 0x81 && b->in_len >= 3) {
				l = b->in[2];
				pos = 3;
			} else if (b->in[1] == 0x82 && b->in_len >= 4) {
				l = (size_t)get16(b->in + 2);
				pos = 4;
			} else if (b->in[1] == 0x81 || b->in[1] == 0x82) {
				return;
			} else {
				b->in_len = 0;
				return;
			}
			need = pos + l;
		}
		if (need > sizeof(b->in) || need < 2) {
			b->in_len = 0;
			return;
		}
		if (b->in_len < need)
			return;
		if (b->link) {
			cattp_pdu(ctx, b, b->in, need);
		} else {
			size_t rsp = run_packet(ctx, b, b->in, need);

			if (rsp)
				send_data(b, b->packet, rsp);
		}
		if (!alive(ctx, b))
			return;
		memmove(b->in, b->in + need, b->in_len - need);
		b->in_len -= need;
	}
}

/* TERMINAL RESPONSE of the card's command: of the session that issued it */
static void term_resp(struct ss_context *ctx, uint8_t *tr, uint8_t len)
{
	struct ss_bip *b = ctx->bip && ctx->bip->cur_pending ? ctx->bip : ctx->bip_agent;
	struct proactive_cmd c;
	const uint8_t *v;
	size_t l;
	bool ok = result_ok(tr, len);

	if (!b || !b->cur_pending)
		return;
	c = b->cur;
	b->cur_pending = false;
	switch (c.type) {
	case TOC_OPEN:
		if (!ok || !ss_tk_find_tlv(tr, len, TAG_CHANNEL_STATUS, &v, &l) || l < 1 || !(v[0] & 0x07)) {
			/* the Result TLV is the PUSH's additional response
			 * data (TS 102 226 9.2.1) */
			const uint8_t *res = NULL;
			uint8_t rd[2 + 16];
			size_t rl = 0;

			if (tr && ss_tk_find_tlv(tr, len, TAG_RESULT, &res, &rl) && rl <= 16) {
				rd[0] = TAG_RESULT | CR;
				rd[1] = (uint8_t)rl;
				memcpy(rd + 2, res, rl);
				rl += 2;
			} else {
				rl = 0;
			}
			push_result(ctx, b, SS_SW_ERR_UNKNOWN, rd, rl);
			session_end(ctx, b);
			issue(ctx);
			return;
		}
		b->channel = v[0] & 0x07;
		b->state = BIP_OPEN;
		ctx->cat_re.channel_owner[b->channel] = SS_BIP_CHANNEL_OWNER;
		if (ss_tk_find_tlv(tr, len, TAG_BUFFER_SIZE, &v, &l) && l == 2)
			b->buffer_size = get16(v);
		SS_LOGP(SPROACT, LINFO, "BIP: channel %u open\n", b->channel);
		push_result(ctx, b, SS_SW_OK, NULL, 0);
#ifndef CONFIG_DISABLE_GP
		if (b->agent)
			ss_scp81_opened(ctx, true);
		if (!alive(ctx, b))
			return;
#endif
		break;
	case TOC_SEND:
		if (!ok) {
			SS_LOGP(SPROACT, LERROR, "BIP: SEND DATA failed\n");
			if (b->push == SS_BIP_PUSH_CATTP)
				push_failed(ctx, b,
					    b->cattp.state == SS_CATTP_OPEN ? CATTP_ACK_FAILED : CATTP_SYN_FAILED);
			else if (b->push == SS_BIP_PUSH_ID)
				push_result(ctx, b, SS_SW_ERR_UNKNOWN, NULL, 0);
			b->link = false;
			close_channel(b);
			break;
		}
		if (!c.last)
			break;
		/* the identification packet went out; CAT_TP opened with the
		 * ACK of the SYN/ACK */
		if (b->push == SS_BIP_PUSH_ID)
			push_result(ctx, b, SS_SW_OK, NULL, 0);
		else if (b->push == SS_BIP_PUSH_CATTP && b->link && b->cattp.state == SS_CATTP_OPEN)
			push_result(ctx, b, SS_SW_OK, NULL, 0);
		timer_start(ctx, b);
		break;
	case TOC_RECEIVE:
		b->receiving = false;
		b->avail = 0;
		if (tr && ss_tk_find_tlv(tr, len, TAG_CHANNEL_DATA_LEN, &v, &l) && l == 1)
			b->avail = v[0];
		if (ok && ss_tk_find_tlv(tr, len, TAG_CHANNEL_DATA, &v, &l) && l)
			data_in(ctx, b, v, l);
		if (!alive(ctx, b))
			return;
		receive_more(b);
		break;
	case TOC_CLOSE:
		session_end(ctx, b);
		issue(ctx);
		return;
	case TOC_TIMER:
		if (!ok)
			b->timer_running = false;
		/* no timer for the retry: at once */
		if (!ok && b->waiting) {
			b->waiting = false;
			b->state = BIP_OPENING;
			queue(b, b->open_cmd, b->open_len, TOC_OPEN, true);
		}
		break;
	default:
		break;
	}
	issue(ctx);
}

/* Issue the next queued command when the terminal is free for it: one of
 * the card's commands at a time, the sessions in turn */
static void issue(struct ss_context *ctx)
{
	struct ss_bip *s[2] = { ctx->bip, ctx->bip_agent }, *b = NULL;
	unsigned int i, first = ctx->bip_turn;

	for (i = 0; i < 2; i++)
		if (s[i] && s[i]->cur_pending)
			return;
	for (i = 0; i < 2 && !b; i++) {
		struct ss_bip *c = s[(first + i) % 2];

		if (c && c->q_len)
			b = c;
	}
	if (!b || !ss_proactive_rts(ctx))
		return;
	ctx->bip_turn = (uint8_t)(b == ctx->bip ? 1 : 0);
	b->cur = b->q[0];
	if (ss_proactive_put(ctx, term_resp, b->cur.tlv, b->cur.len) < 0)
		return;
	b->cur_pending = true;
	memmove(b->q, b->q + 1, (b->q_len - 1) * sizeof(b->q[0]));
	b->q_len--;
}

void ss_bip_poll(struct ss_context *ctx)
{
	issue(ctx);
}

static struct ss_bip *session_new(struct ss_context *ctx, bool agent)
{
	struct ss_bip *b = SS_ALLOC(*b);

	if (!b)
		return NULL;
	memset(b, 0, sizeof(*b));
	if (agent)
		ctx->bip_agent = b;
	else
		ctx->bip = b;
	return b;
}

/* OPEN CHANNEL of the PUSH's data objects. For PUSH '01' no local address
 * ('Other address' before the transport level), login and password
 * together; TCP needs bearer description, transport level for TCP and the
 * destination address (TS 102 226 9.2.1, 9.2.3). */
static uint16_t open_channel(struct ss_context *ctx, uint8_t p2, const uint8_t *data, size_t len)
{
	uint8_t cmd[CHUNK + 32];
	size_t pos = 0, l, n, texts = 0;
	bool transport = false, local = false, dest = false, bearer = false;
	uint8_t proto = 0;
	struct ss_bip *b;

	while (pos < len) {
		uint8_t t = data[pos] & ~CR;

		if (pos + 2 > len)
			return SS_SW_ERR_DATA;
		l = data[pos + 1];
		n = 2;
		if (l == 0x81) {
			if (pos + 3 > len)
				return SS_SW_ERR_DATA;
			l = data[pos + 2];
			n = 3;
		} else if (l > 0x7F) {
			return SS_SW_ERR_DATA;
		}
		if (pos + n + l > len)
			return SS_SW_ERR_DATA;
		if (t == TAG_OTHER_ADDRESS) {
			if (transport)
				dest = true;
			else
				local = true;
		} else if (t == TAG_TRANSPORT && l >= 1) {
			transport = true;
			proto = data[pos + n];
		} else if (t == TAG_TEXT) {
			texts++;
		} else if (t == TAG_BEARER) {
			bearer = true;
		}
		pos += n + l;
	}
	if (texts == 1 || texts > 2 || (p2 == SS_BIP_PUSH_OPEN && local))
		return SS_SW_ERR_DATA;
	if (p2 == SS_BIP_PUSH_TCP && (!bearer || !transport || proto != PROTO_TCP || !dest))
		return SS_SW_ERR_DATA;
	if (ctx->bip)
		return SS_SW_ERR_CONDITIONS;
	n = cmd_head(cmd, TOC_OPEN, OPEN_IMMEDIATE, DEV_TERMINAL);
	if (n + len > sizeof(cmd))
		return SS_SW_ERR_DATA;
	memcpy(cmd + n, data, len);
	n += len;
	b = session_new(ctx, false);
	if (!b)
		return SS_SW_ERR_MEMORY;
	b->state = BIP_OPENING;
	b->tcp = p2 == SS_BIP_PUSH_TCP || proto == PROTO_TCP;
	/* TCP: packets by TAR (TS 102 225 7) */
	b->by_tar = b->tcp;
	b->push = p2;
	queue(b, cmd, n, TOC_OPEN, true);
	issue(ctx);
	return 0;
}

/* the ICCID, the identification when the PUSH has none */
static size_t iccid(uint8_t *out, size_t max)
{
	struct ss_list path;
	struct ss_buf *data = NULL;
	size_t n = 0;

	ss_fs_init(&path);
	if (ss_fs_select(&path, 0x2FE2) == 0)
		data = ss_storage_read_file(&path, 0, 10);
	ss_path_reset(&path);
	if (data) {
		n = data->len < max ? data->len : max;
		memcpy(out, data->data, n);
		ss_buf_free(data);
	}
	return n;
}

/* PUSH '02': the SYN of a CAT_TP link on the UDP channel (TS 102 226
 * 9.2.2) */
static uint16_t open_link(struct ss_context *ctx, const uint8_t *tar, const uint8_t *data, size_t len)
{
	struct ss_bip *b = ctx->bip;
	const uint8_t *v;
	size_t l, n, id_len;
	uint16_t port, sdu_max = PACKET_MAX, pdu_max = PDU_MAX, isn;
	uint8_t id[255], rnd[2];

	if (!ss_tk_find_tlv(data, len, TAG_TRANSPORT, &v, &l) || l != 3)
		return SS_SW_ERR_DATA;
	port = get16(v + 1);
	if (ss_tk_find_tlv(data, len, TAG_BUFFER_SIZE, &v, &l)) {
		if (l != 0 && l != 2)
			return SS_SW_ERR_DATA;
		/* a size the card has, else its own */
		if (l == 2 && get16(v) && get16(v) <= PACKET_MAX)
			sdu_max = get16(v);
	}
	if (ss_tk_find_tlv(data, len, TAG_CHANNEL_DATA, &v, &l)) {
		id_len = l;
		memcpy(id, v, l);
	} else {
		id_len = iccid(id, sizeof(id));
	}
	/* no UDP channel: the SYN cannot be sent */
	if (!b || b->state != BIP_OPEN || b->tcp || b->push)
		return 0x0100 | CATTP_SYN_FAILED;
	if (b->buffer_size && b->buffer_size < pdu_max)
		pdu_max = b->buffer_size;
	if (pdu_max <= SS_CATTP_HDR_LEN + 5 + id_len)
		return 0x0100 | CATTP_SYN_FAILED;
	/* a link before goes */
	if (b->link) {
		n = ss_cattp_close(&b->cattp, SS_CATTP_RST_NORMAL, b->pdu, sizeof(b->pdu));
		if (n)
			send_data(b, b->pdu, n);
	}
	if (ss_utils_random(rnd, sizeof(rnd)) < 0)
		return SS_SW_ERR_MEMORY;
	isn = get16(rnd);
	n = ss_cattp_open(&b->cattp, CATTP_PORT, port, isn, pdu_max, sdu_max, id, id_len, b->pdu, sizeof(b->pdu));
	if (!n || !send_data(b, b->pdu, n))
		return 0x0100 | CATTP_SYN_FAILED;
	b->link = true;
	b->in_len = 0;
	b->push = SS_BIP_PUSH_CATTP;
	memcpy(b->tar, tar, sizeof(b->tar));
	b->by_tar = !memcmp(tar, multiplexing_tar, sizeof(b->tar));
	issue(ctx);
	return 0;
}

/* PUSH '04': the identification packet on TCP (TS 102 225 table 6) */
static uint16_t send_id(struct ss_context *ctx, const uint8_t *data, size_t len)
{
	struct ss_bip *b = ctx->bip;
	const uint8_t *v;
	uint8_t pkt[4 + 2 + 255];
	size_t l, n = 0, id_len;
	uint8_t id[255];

	if (ss_tk_find_tlv(data, len, TAG_CHANNEL_DATA, &v, &l)) {
		id_len = l;
		memcpy(id, v, l);
	} else {
		id_len = iccid(id, sizeof(id));
	}
	if (!b || b->state != BIP_OPEN || !b->tcp || b->push)
		return SS_SW_ERR_UNKNOWN;
	pkt[n++] = ID_PACKET;
	l = 2 + id_len;
	if (l > 0x7F)
		pkt[n++] = 0x81;
	pkt[n++] = (uint8_t)l;
	pkt[n++] = TAG_CHANNEL_DATA | CR;
	pkt[n++] = (uint8_t)id_len;
	memcpy(pkt + n, id, id_len);
	n += id_len;
	if (!send_data(b, pkt, n))
		return SS_SW_ERR_UNKNOWN;
	b->push = SS_BIP_PUSH_ID;
	issue(ctx);
	return 0;
}

uint16_t ss_bip_push(struct ss_context *ctx, const uint8_t *tar, uint8_t p2, const uint8_t *data, size_t len,
		     uint8_t *rsp, size_t *rsp_len)
{
	uint16_t sw;

	*rsp_len = 0;
	switch (p2) {
	case SS_BIP_PUSH_OPEN:
	case SS_BIP_PUSH_TCP:
		return open_channel(ctx, p2, data, len);
	case SS_BIP_PUSH_CATTP:
		sw = open_link(ctx, tar, data, len);
		/* the SYN not sent: '6F00' with the reason as additional
		 * response data (9.2.2) */
		if ((sw >> 8) == 0x01) {
			rsp[0] = (uint8_t)sw;
			*rsp_len = 1;
			return SS_SW_ERR_UNKNOWN;
		}
		return sw;
	case SS_BIP_PUSH_ID:
		return send_id(ctx, data, len);
	default:
		return SS_SW_ERR_P1P2_INCORRECT;
	}
}

/* The session of the channel of an event */
static struct ss_bip *of_channel(struct ss_context *ctx, uint8_t channel)
{
	if (ctx->bip && ctx->bip->channel == channel)
		return ctx->bip;
	if (ctx->bip_agent && ctx->bip_agent->channel == channel)
		return ctx->bip_agent;
	return NULL;
}

void ss_bip_cancel(struct ss_context *ctx)
{
	if (ctx->bip)
		ctx->bip->push = 0;
}

bool ss_bip_channel_event(struct ss_context *ctx, int event, const uint8_t *env, size_t len)
{
	struct ss_bip *b;
	const uint8_t *v;
	size_t l;

	if (!ss_tk_find_tlv(env, len, TAG_CHANNEL_STATUS, &v, &l) || l < 2 || !(v[0] & 0x07))
		return false;
	b = of_channel(ctx, v[0] & 0x07);
	if (!b)
		return false;
	if (event == SS_TK_EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE) {
		if (ss_tk_find_tlv(env, len, TAG_CHANNEL_DATA_LEN, &v, &l) && l == 1)
			b->avail = v[0];
		receive_more(b);
	} else if (event == SS_TK_EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS && !(v[0] & 0x80)) {
		/* the link is gone (TS 102 223 8.56): the channel too */
		SS_LOGP(SPROACT, LINFO, "BIP: link of channel %u dropped\n", b->channel);
		if (b->link)
			ss_cattp_close(&b->cattp, SS_CATTP_RST_NORMAL, b->pdu, sizeof(b->pdu));
		b->link = false;
		if (b->push)
			push_failed(ctx, b, CATTP_NO_SYN_ACK);
		close_channel(b);
	}
	issue(ctx);
	return true;
}

bool ss_bip_timer(struct ss_context *ctx, uint8_t timer)
{
	struct ss_bip *b = ctx->bip && ctx->bip->timer == timer ? ctx->bip : ctx->bip_agent;
	bool closed;
	size_t n;

	if (!b || !b->timer || timer != b->timer)
		return false;
	b->timer_running = false;
	if (b->waiting) {
		b->waiting = false;
		b->state = BIP_OPENING;
		queue(b, b->open_cmd, b->open_len, TOC_OPEN, true);
	}
	if (b->link && b->cattp.rtx_len) {
		n = ss_cattp_timeout(&b->cattp, b->pdu, sizeof(b->pdu), &closed);
		if (n)
			send_data(b, b->pdu, n);
		if (closed)
			link_closed(ctx, b);
		else
			timer_start(ctx, b);
	}
	issue(ctx);
	return true;
}

/* An SCP81 administration session: OPEN CHANNEL of TCP in client mode
 * (Amendment B 3.7.2), after the card's timer for a retry (3.5) */
uint16_t ss_bip_agent_open(struct ss_context *ctx, const uint8_t *tlvs, size_t len, const uint8_t *delay)
{
	uint8_t cmd[24];
	const uint8_t *v;
	size_t n, l;
	struct ss_bip *b;

	if (ctx->bip_agent)
		return SS_SW_ERR_CONDITIONS;
	if (!ss_tk_find_tlv(tlvs, len, TAG_TRANSPORT, &v, &l) || l != 3 || v[0] != PROTO_TCP)
		return SS_SW_ERR_DATA;
	b = session_new(ctx, true);
	if (!b)
		return SS_SW_ERR_MEMORY;
	n = cmd_head(b->open_cmd, TOC_OPEN, OPEN_IMMEDIATE, DEV_TERMINAL);
	if (n + len > sizeof(b->open_cmd)) {
		session_end(ctx, b);
		return SS_SW_ERR_DATA;
	}
	memcpy(b->open_cmd + n, tlvs, len);
	b->open_len = n + len;
	b->tcp = true;
	b->agent = true;
	if (delay && (delay[0] || delay[1] || delay[2]) && (b->timer = ss_cat_re_free_timer(ctx))) {
		/* TIMER MANAGEMENT: start the timer with the delay */
		b->waiting = true;
		n = cmd_head(cmd, TOC_TIMER, 0x00, DEV_TERMINAL);
		n = put_tlv(cmd, n, TAG_TIMER_ID | CR, &b->timer, 1);
		n = put_tlv(cmd, n, TAG_TIMER_VALUE | CR, delay, 3);
		queue(b, cmd, n, TOC_TIMER, true);
	} else {
		b->state = BIP_OPENING;
		queue(b, b->open_cmd, b->open_len, TOC_OPEN, true);
	}
	issue(ctx);
	return 0;
}

bool ss_bip_agent_send(struct ss_context *ctx, const uint8_t *data, size_t len)
{
	struct ss_bip *b = ctx->bip_agent;

	if (!b || !b->agent || !send_data(b, data, len))
		return false;
	issue(ctx);
	return true;
}

void ss_bip_agent_close(struct ss_context *ctx)
{
	struct ss_bip *b = ctx->bip_agent;

	if (!b || !b->agent)
		return;
	if (!b->channel) {
		session_end(ctx, b);
		issue(ctx);
		return;
	}
	close_channel(b);
	issue(ctx);
}

uint8_t ss_bip_timers(const struct ss_context *ctx)
{
	uint8_t used = 0;

	if (ctx->bip && ctx->bip->timer)
		used |= (uint8_t)(1 << (ctx->bip->timer - 1));
	if (ctx->bip_agent && ctx->bip_agent->timer)
		used |= (uint8_t)(1 << (ctx->bip_agent->timer - 1));
	return used;
}

void ss_bip_free(struct ss_context *ctx)
{
	struct ss_bip *s[2] = { ctx->bip, ctx->bip_agent };
	unsigned int i;

	ctx->bip = NULL;
	ctx->bip_agent = NULL;
	for (i = 0; i < 2; i++) {
		if (!s[i])
			continue;
		ss_memzero(s[i], sizeof(*s[i]));
		SS_FREE(s[i]);
	}
}
