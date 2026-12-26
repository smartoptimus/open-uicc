/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAT_TP (ETSI TS 102 127 V15.0.0) for the UICC's own connections: active
 * open (5.4.1.1, SYN-SENT 5.4.2.4), PDU arrival in OPEN (5.4.2.2), sending
 * with segmentation (5.2), positive acknowledgement and retransmission
 * (5.3.2), flow control by the peer's window (5.3.3). The UICC accepts one
 * PDU at a time: it announces a window of one and drops what is out of
 * sequence, so it never needs EACK; it keeps one PDU of its own waiting for
 * the acknowledgement.
 */

#include <string.h>
#include "cattp.h"

/* Header fields (5.6) */
#define F_FLAGS 0
#define F_HLEN 3
#define F_SRC 4
#define F_DST 6
#define F_DLEN 8
#define F_SEQ 10
#define F_ACK 12
#define F_WIN 14
#define F_CSUM 16
#define VERSION_MASK 0x03
/* the window announced: the next PDU only */
#define RCV_WIN 1

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

/* a <= b in the cyclic sequence space */
static bool seq_le(uint16_t a, uint16_t b)
{
	return (int16_t)(a - b) <= 0;
}

uint16_t ss_cattp_checksum(const uint8_t *pdu, size_t len)
{
	uint32_t sum = 0;
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += (uint32_t)(pdu[i] << 8 | pdu[i + 1]);
	if (len & 1)
		sum += (uint32_t)pdu[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xFFFF) + (sum >> 16);
	return (uint16_t)~sum;
}

/* A PDU: header with the variable area var, then data; its length or 0 */
static size_t pdu(const struct ss_cattp *c, uint8_t flags, uint16_t seq, const uint8_t *var, size_t var_len,
		  const uint8_t *data, size_t data_len, uint8_t *out, size_t max)
{
	size_t hlen = SS_CATTP_HDR_LEN + var_len;

	if (hlen > 0xFF || hlen + data_len > max)
		return 0;
	memset(out, 0, SS_CATTP_HDR_LEN);
	out[F_FLAGS] = flags;
	out[F_HLEN] = (uint8_t)hlen;
	put16(out + F_SRC, c->src_port);
	put16(out + F_DST, c->dst_port);
	put16(out + F_DLEN, (uint16_t)data_len);
	put16(out + F_SEQ, seq);
	if (flags & SS_CATTP_ACK) {
		put16(out + F_ACK, c->rcv_cur_seq);
		put16(out + F_WIN, RCV_WIN);
	}
	if (var_len)
		memcpy(out + SS_CATTP_HDR_LEN, var, var_len);
	if (data_len)
		memcpy(out + hlen, data, data_len);
	put16(out + F_CSUM, ss_cattp_checksum(out, hlen + data_len));
	return hlen + data_len;
}

/* keep a PDU for retransmission */
static void keep(struct ss_cattp *c, const uint8_t *p, size_t len)
{
	if (len && len <= sizeof(c->rtx)) {
		memcpy(c->rtx, p, len);
		c->rtx_len = len;
		c->retries = 0;
	}
}

size_t ss_cattp_open(struct ss_cattp *c, uint16_t src_port, uint16_t dst_port, uint16_t isn, uint16_t pdu_max,
		     uint16_t sdu_max, const uint8_t *id, size_t id_len, uint8_t *out, size_t max)
{
	uint8_t var[4 + 1 + 255];
	size_t n;

	memset(c, 0, sizeof(*c));
	if (id_len > 255)
		return 0;
	c->src_port = src_port;
	c->dst_port = dst_port;
	c->rcv_pdu_max = pdu_max;
	c->rcv_sdu_max = sdu_max;
	c->snd_ini_seq = isn;
	/* the maximum PDU and SDU sizes in reception, the identification
	 * (5.7.1.4 to 5.7.1.6) */
	put16(var, pdu_max);
	put16(var + 2, sdu_max);
	var[4] = (uint8_t)id_len;
	if (id_len)
		memcpy(var + 5, id, id_len);
	n = pdu(c, SS_CATTP_SYN, isn, var, 5 + id_len, NULL, 0, out, max);
	if (!n)
		return 0;
	/* once the SYN is sent the sequence number is one higher */
	c->snd_nxt_seq = (uint16_t)(isn + 1);
	c->snd_una_seq = isn;
	c->state = SS_CATTP_SYN_SENT;
	keep(c, out, n);
	return n;
}

size_t ss_cattp_close(struct ss_cattp *c, uint8_t reason, uint8_t *out, size_t max)
{
	size_t n = 0;

	if (c->state != SS_CATTP_CLOSED)
		n = pdu(c, c->state == SS_CATTP_OPEN ? SS_CATTP_RST | SS_CATTP_ACK : SS_CATTP_RST, c->snd_nxt_seq,
			&reason, 1, NULL, 0, out, max);
	c->state = SS_CATTP_CLOSED;
	c->rtx_len = 0;
	c->tx_len = c->tx_off = 0;
	return n;
}

size_t ss_cattp_ack(struct ss_cattp *c, uint8_t *out, size_t max)
{
	if (c->state != SS_CATTP_OPEN)
		return 0;
	return pdu(c, SS_CATTP_ACK, c->snd_nxt_seq, NULL, 0, NULL, 0, out, max);
}

/* The next segment of the SDU to send, if the window allows it */
static size_t next_segment(struct ss_cattp *c, uint8_t *out, size_t max)
{
	size_t room, left, n;
	uint8_t flags = SS_CATTP_ACK;

	if (c->rtx_len || c->tx_off >= c->tx_len || !seq_le(c->snd_nxt_seq, c->snd_right))
		return 0;
	room = c->snd_pdu_max > SS_CATTP_HDR_LEN ? c->snd_pdu_max - SS_CATTP_HDR_LEN : 0;
	if (!room)
		return 0;
	left = c->tx_len - c->tx_off;
	if (left > room) {
		left = room;
		flags |= SS_CATTP_SEG;
	}
	n = pdu(c, flags, c->snd_nxt_seq, NULL, 0, c->tx + c->tx_off, left, out, max);
	if (!n)
		return 0;
	c->tx_off += left;
	c->snd_una_seq = c->snd_nxt_seq;
	c->snd_nxt_seq++;
	keep(c, out, n);
	return n;
}

size_t ss_cattp_send(struct ss_cattp *c, const uint8_t *sdu, size_t len, uint8_t *out, size_t max)
{
	if (c->state != SS_CATTP_OPEN || c->rtx_len || c->tx_off < c->tx_len || !len || len > sizeof(c->tx) ||
	    (c->snd_sdu_max && len > c->snd_sdu_max))
		return 0;
	memcpy(c->tx, sdu, len);
	c->tx_len = len;
	c->tx_off = 0;
	return next_segment(c, out, max);
}

size_t ss_cattp_timeout(struct ss_cattp *c, uint8_t *out, size_t max, bool *closed)
{
	*closed = false;
	if (!c->rtx_len || c->rtx_len > max)
		return 0;
	if (c->retries >= SS_CATTP_RETRIES) {
		*closed = true;
		return ss_cattp_close(c, SS_CATTP_RST_RETRIES, out, max);
	}
	c->retries++;
	memcpy(out, c->rtx, c->rtx_len);
	return c->rtx_len;
}

/* SYN-SENT (5.4.2.4): the SYN/ACK opens the connection */
static void syn_sent(struct ss_cattp *c, const uint8_t *p, size_t hlen, uint8_t *out, size_t max,
		     struct ss_cattp_result *r)
{
	uint8_t flags = p[F_FLAGS];
	uint8_t reason;

	if (!(flags & SS_CATTP_ACK))
		return;
	if (get16(p + F_ACK) != c->snd_ini_seq) {
		reason = SS_CATTP_RST_UNEXPECTED;
		r->out_len = pdu(c, SS_CATTP_RST, (uint16_t)(get16(p + F_ACK) + 1), &reason, 1, NULL, 0, out, max);
		return;
	}
	if (!(flags & SS_CATTP_SYN))
		return;
	/* the peer's maximum PDU and SDU sizes; a PDU size below a header
	 * is an illegal parameter */
	if (hlen < SS_CATTP_HDR_LEN + 5 || get16(p + SS_CATTP_HDR_LEN) <= SS_CATTP_HDR_LEN) {
		reason = SS_CATTP_RST_ILLEGAL;
		r->out_len = pdu(c, SS_CATTP_RST, c->snd_nxt_seq, &reason, 1, NULL, 0, out, max);
		c->state = SS_CATTP_CLOSED;
		r->closed = true;
		return;
	}
	c->rcv_cur_seq = get16(p + F_SEQ);
	c->snd_pdu_max = get16(p + SS_CATTP_HDR_LEN);
	c->snd_sdu_max = get16(p + SS_CATTP_HDR_LEN + 2);
	c->snd_right = (uint16_t)(get16(p + F_ACK) + get16(p + F_WIN));
	c->snd_una_seq = c->snd_nxt_seq;
	c->rtx_len = 0;
	c->state = SS_CATTP_OPEN;
	r->opened = true;
	r->acked = true;
	r->out_len = ss_cattp_ack(c, out, max);
}

/* OPEN (5.4.2.2) */
static void open_state(struct ss_cattp *c, const uint8_t *p, size_t hlen, size_t dlen, uint8_t *out, size_t max,
		       struct ss_cattp_result *r)
{
	uint8_t flags = p[F_FLAGS];
	uint16_t seq = get16(p + F_SEQ), ack, right;
	bool ack_needed = false;
	size_t i;

	/* a SYN/ACK again: the ACK of the SYN was lost */
	if (flags & SS_CATTP_SYN) {
		r->out_len = ss_cattp_ack(c, out, max);
		return;
	}
	if (flags & SS_CATTP_ACK) {
		ack = get16(p + F_ACK);
		right = (uint16_t)(ack + get16(p + F_WIN));
		/* a right border is never reduced */
		if (seq_le(c->snd_right, right))
			c->snd_right = right;
		if (c->rtx_len && seq_le(c->snd_una_seq, ack)) {
			c->rtx_len = 0;
			r->acked = true;
		}
		/* the extended acknowledgements of the variable area */
		for (i = SS_CATTP_HDR_LEN; c->rtx_len && (flags & SS_CATTP_EACK) && i + 2 <= hlen; i += 2) {
			if (get16(p + i) == c->snd_una_seq) {
				c->rtx_len = 0;
				r->acked = true;
			}
		}
	}
	/* data and NUL PDUs carry a sequence number to acknowledge */
	if (dlen || (flags & SS_CATTP_NUL)) {
		if (seq == (uint16_t)(c->rcv_cur_seq + 1)) {
			c->rcv_cur_seq = seq;
			ack_needed = true;
			if (dlen) {
				/* the first segment of the next SDU */
				if (c->rx_complete) {
					c->rx_len = 0;
					c->rx_complete = false;
				}
				if (c->rx_len + dlen > sizeof(c->rx) ||
				    (c->rcv_sdu_max && c->rx_len + dlen > c->rcv_sdu_max))
					c->rx_overflow = true;
				else
					memcpy(c->rx + c->rx_len, p + hlen, dlen);
				c->rx_len += dlen;
				if (!(flags & SS_CATTP_SEG)) {
					/* a whole SDU; one too long is dropped */
					r->sdu = !c->rx_overflow;
					c->rx_complete = true;
					c->rx_overflow = false;
				}
			}
		} else if (seq_le(seq, c->rcv_cur_seq)) {
			/* a duplicate: its acknowledgement was lost */
			ack_needed = true;
		}
	}
	/* the next segment goes with the acknowledgement; an SDU received
	 * is acknowledged by what the caller sends next */
	if (r->acked)
		r->out_len = next_segment(c, out, max);
	if (!r->out_len && ack_needed && !r->sdu)
		r->out_len = ss_cattp_ack(c, out, max);
}

void ss_cattp_input(struct ss_cattp *c, const uint8_t *p, size_t len, uint8_t *out, size_t max,
		    struct ss_cattp_result *r)
{
	size_t hlen, dlen;
	uint8_t reason;

	memset(r, 0, sizeof(*r));
	/* an invalid PDU (damaged, oversized, another connection) is
	 * discarded (5.3.2.3) */
	if (len < SS_CATTP_HDR_LEN || c->state == SS_CATTP_CLOSED)
		return;
	hlen = p[F_HLEN];
	dlen = get16(p + F_DLEN);
	if (hlen < SS_CATTP_HDR_LEN || hlen + dlen != len || (c->rcv_pdu_max && len > c->rcv_pdu_max) ||
	    ss_cattp_checksum(p, len) != 0 || get16(p + F_SRC) != c->dst_port || get16(p + F_DST) != c->src_port)
		return;
	if (p[F_FLAGS] & SS_CATTP_RST) {
		c->state = SS_CATTP_CLOSED;
		c->rtx_len = 0;
		r->closed = true;
		return;
	}
	if ((p[F_FLAGS] & VERSION_MASK) != 0) {
		reason = SS_CATTP_RST_VERSION;
		r->out_len = pdu(c, SS_CATTP_RST, c->snd_nxt_seq, &reason, 1, NULL, 0, out, max);
		c->state = SS_CATTP_CLOSED;
		c->rtx_len = 0;
		r->closed = true;
		return;
	}
	if (c->state == SS_CATTP_SYN_SENT)
		syn_sent(c, p, hlen, out, max, r);
	else
		open_state(c, p, hlen, dlen, out, max, r);
}
