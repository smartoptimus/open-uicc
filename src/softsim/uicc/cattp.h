/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAT_TP (ETSI TS 102 127): the client side of one connection of the UICC
 * on a UDP channel of the Bearer Independent Protocol. The UICC opens the
 * connection (active open, SYN with its identification), acknowledges the
 * peer's PDUs in sequence with a window of one PDU, reassembles segmented
 * SDUs, and sends one PDU at a time that waits for its acknowledgement and
 * is retransmitted on a timeout until the retries run out.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Header of a PDU without variable area (5.6.2) */
#define SS_CATTP_HDR_LEN 18
/* First octet (5.6.1) */
#define SS_CATTP_SYN 0x80
#define SS_CATTP_ACK 0x40
#define SS_CATTP_EACK 0x20
#define SS_CATTP_RST 0x10
#define SS_CATTP_NUL 0x08
#define SS_CATTP_SEG 0x04
/* RST reason codes (5.10.1.4) */
#define SS_CATTP_RST_NORMAL 0x00
#define SS_CATTP_RST_ILLEGAL 0x01
#define SS_CATTP_RST_UNEXPECTED 0x04
#define SS_CATTP_RST_RETRIES 0x05
#define SS_CATTP_RST_VERSION 0x06
/* retransmissions of a PDU before the connection is given up (5.3.2.4) */
#define SS_CATTP_RETRIES 3

enum ss_cattp_state {
	SS_CATTP_CLOSED,
	SS_CATTP_SYN_SENT,
	SS_CATTP_OPEN,
};

struct ss_cattp {
	enum ss_cattp_state state;
	uint16_t src_port, dst_port;
	/* sending: initial and next sequence number, the oldest one not
	 * acknowledged, the peer's window (right border) and sizes */
	uint16_t snd_ini_seq, snd_nxt_seq, snd_una_seq, snd_right;
	uint16_t snd_pdu_max, snd_sdu_max;
	/* receiving: the last PDU received in sequence; our sizes */
	uint16_t rcv_cur_seq;
	uint16_t rcv_pdu_max, rcv_sdu_max;
	/* the PDU waiting for its acknowledgement (SYN or data), for
	 * retransmission; 0 for none */
	uint8_t rtx[1024];
	size_t rtx_len;
	unsigned int retries;
	/* an SDU still to send: the segments after the one waiting */
	uint8_t tx[1024];
	size_t tx_len, tx_off;
	/* the SDU being reassembled */
	uint8_t rx[1024];
	size_t rx_len;
	bool rx_overflow, rx_complete;
};

/* What a received PDU leads to */
struct ss_cattp_result {
	/* a PDU to send now (ACK, the next segment, RST): out, out_len */
	size_t out_len;
	/* an SDU received complete: in c->rx, rx_len long */
	bool sdu;
	/* the connection reached OPEN with this PDU */
	bool opened;
	/* the connection ended (RST received or sent) */
	bool closed;
	/* the PDU waiting for its acknowledgement was acknowledged */
	bool acked;
};

/* Start a connection: the SYN PDU (5.7) in out with the identification
 * id; its length, 0 if it does not fit */
size_t ss_cattp_open(struct ss_cattp *c, uint16_t src_port, uint16_t dst_port, uint16_t isn, uint16_t pdu_max,
		     uint16_t sdu_max, const uint8_t *id, size_t id_len, uint8_t *out, size_t max);
/* A PDU from the peer */
void ss_cattp_input(struct ss_cattp *c, const uint8_t *pdu, size_t len, uint8_t *out, size_t max,
		    struct ss_cattp_result *r);
/* Send an SDU: the first PDU (ACK with data, segmented if longer than the
 * peer's PDU size) in out; its length, 0 if one is still waiting for its
 * acknowledgement or the SDU is too long. The other segments follow when
 * the one before is acknowledged. */
size_t ss_cattp_send(struct ss_cattp *c, const uint8_t *sdu, size_t len, uint8_t *out, size_t max);
/* An acknowledgement without data of what was received (5.8) */
size_t ss_cattp_ack(struct ss_cattp *c, uint8_t *out, size_t max);
/* The retransmission timeout: the PDU again, or the RST when the retries
 * have run out (the connection is then closed) */
size_t ss_cattp_timeout(struct ss_cattp *c, uint8_t *out, size_t max, bool *closed);
/* Close: the RST PDU with a reason code */
size_t ss_cattp_close(struct ss_cattp *c, uint8_t reason, uint8_t *out, size_t max);
/* The 16-bit checksum of RFC 793 over a PDU whose checksum field is zero */
uint16_t ss_cattp_checksum(const uint8_t *pdu, size_t len);
