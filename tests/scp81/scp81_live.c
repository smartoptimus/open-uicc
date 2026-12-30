/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * A terminal for the live SCP81 test (live.py): the card in the process,
 * its BIP channel on a real TCP socket. It sends TERMINAL PROFILE, then the
 * ENVELOPE (SMS-PP DOWNLOAD) of argv[1] with the administration session
 * triggering parameters, and runs the proactive commands of the session
 * (ETSI TS 102 223 6.4.27 to 6.4.31): OPEN CHANNEL connects to the address
 * and port of the command, SEND DATA writes to the socket, RECEIVE DATA
 * takes what came, CLOSE CHANNEL ends the run; the event Data available
 * (7.5.10) tells the card of data. More ENVELOPEs (argv[2], ...) start
 * sessions one after the other in the same card context, so that a session
 * can resume the TLS session of one before. Exit 0 when the card closed the
 * channel after each session, 1 otherwise (20 s at most each).
 */

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>

extern uint32_t ss_log_mask;

static struct ss_context *ctx;
static int sock = -1;
static uint8_t rx[1 << 16], tx[1 << 12];
static size_t rx_len, rx_pos, tx_len;
static bool closed;

static void hexprint(const char *what, const uint8_t *b, size_t n)
{
	printf("%s:", what);
	for (size_t i = 0; i < n; i++)
		printf(" %02x", b[i]);
	printf("\n");
}

/* one APDU; returns the SW, response data to rsp (*rsp_len) */
static uint16_t transact(const uint8_t *cmd, size_t len, uint8_t *rsp, size_t *rsp_len)
{
	static uint8_t c[300], r[600];
	size_t l = len, n;

	assert(len <= sizeof(c));
	memcpy(c, cmd, len);
	n = ss_application_apdu_transact(ctx, r, sizeof(r), c, &l);
	assert(n >= 2);
	if (rsp) {
		memcpy(rsp, r, n - 2);
		*rsp_len = n - 2;
	}
	return (uint16_t)(r[n - 2] << 8 | r[n - 1]);
}

/* a simple TLV of a proactive command by tag (comprehension required bit
 * ignored) */
static const uint8_t *find(const uint8_t *b, size_t len, uint8_t tag, size_t *l)
{
	size_t pos = 0, n, h;

	while (pos + 2 <= len) {
		n = b[pos + 1];
		h = 2;
		if (n == 0x81 && pos + 3 <= len) {
			n = b[pos + 2];
			h = 3;
		}
		if (pos + h + n > len)
			return NULL;
		if ((b[pos] & 0x7F) == (tag & 0x7F)) {
			*l = n;
			return b + pos + h;
		}
		pos += h + n;
	}
	return NULL;
}

static size_t put_tlv(uint8_t *out, uint8_t tag, const uint8_t *v, size_t n)
{
	size_t h = 0;

	out[h++] = tag;
	if (n >= 0x80)
		out[h++] = 0x81;
	out[h++] = (uint8_t)n;
	memcpy(out + h, v, n);
	return h + n;
}

/* TERMINAL RESPONSE with the result 00 and the extra TLVs */
static uint16_t terminal_response(const uint8_t *det, const uint8_t *extra, size_t extra_len)
{
	uint8_t apdu[300];
	size_t n = 5;

	apdu[0] = 0x80;
	apdu[1] = 0x14;
	apdu[2] = apdu[3] = 0x00;
	n += put_tlv(apdu + n, 0x81, det, 3);
	n += put_tlv(apdu + n, 0x82, (const uint8_t[]){ 0x82, 0x81 }, 2);
	n += put_tlv(apdu + n, 0x83, (const uint8_t[]){ 0x00 }, 1);
	memcpy(apdu + n, extra, extra_len);
	n += extra_len;
	apdu[4] = (uint8_t)(n - 5);
	return transact(apdu, n, NULL, NULL);
}

static uint8_t remaining(void)
{
	size_t left = rx_len - rx_pos;

	return left > 255 ? 255 : (uint8_t)left;
}

/* FETCH and run the proactive commands while the card has one */
static void proactive(uint16_t sw)
{
	uint8_t cmd[300], extra[300];
	size_t len, l, n;
	const uint8_t *det, *v, *body;

	while ((sw >> 8) == 0x91) {
		uint8_t fetch[5] = { 0x80, 0x12, 0x00, 0x00, (uint8_t)sw };

		sw = transact(fetch, 5, cmd, &len);
		assert(sw == 0x9000 && len >= 2 && cmd[0] == 0xD0);
		body = cmd + (cmd[1] == 0x81 ? 3 : 2);
		len -= (size_t)(body - cmd);
		det = find(body, len, 0x81, &l);
		assert(det && l == 3);
		n = 0;
		switch (det[1]) {
		case 0x40: { /* OPEN CHANNEL: TCP client to the address and port */
			struct sockaddr_in a;
			const uint8_t *addr = find(body, len, 0x3E, &l);

			memset(&a, 0, sizeof(a));
			a.sin_family = AF_INET;
			assert(addr && l == 5 && addr[0] == 0x21);
			memcpy(&a.sin_addr, addr + 1, 4);
			v = find(body, len, 0x3C, &l);
			assert(v && l == 3 && v[0] == 0x02);
			a.sin_port = htons((uint16_t)(v[1] << 8 | v[2]));
			sock = socket(AF_INET, SOCK_STREAM, 0);
			assert(sock >= 0);
			if (connect(sock, (struct sockaddr *)&a, sizeof(a)) < 0) {
				perror("connect");
				exit(1);
			}
			printf("OPEN CHANNEL: connected to port %u\n", (v[1] << 8 | v[2]));
			n += put_tlv(extra + n, 0x38, (const uint8_t[]){ 0x81, 0x00 }, 2);
			n += put_tlv(extra + n, 0x35, (const uint8_t[]){ 0x03 }, 1);
			n += put_tlv(extra + n, 0x39, (const uint8_t[]){ 0x05, 0x78 }, 2);
			break;
		}
		case 0x43: /* SEND DATA: store, then send everything */
			v = find(body, len, 0x36, &l);
			assert(v && tx_len + l <= sizeof(tx));
			memcpy(tx + tx_len, v, l);
			tx_len += l;
			if (det[2] & 0x01) {
				printf("SEND DATA: %zu bytes\n", tx_len);
				if (write(sock, tx, tx_len) != (ssize_t)tx_len) {
					perror("write");
					exit(1);
				}
				tx_len = 0;
			}
			n += put_tlv(extra + n, 0x37, (const uint8_t[]){ 0xFF }, 1);
			break;
		case 0x42: /* RECEIVE DATA */
			v = find(body, len, 0x37, &l);
			assert(v && l == 1);
			l = v[0];
			if (l > rx_len - rx_pos)
				l = rx_len - rx_pos;
			n += put_tlv(extra + n, 0x36, rx + rx_pos, l);
			rx_pos += l;
			if (rx_pos == rx_len)
				rx_pos = rx_len = 0;
			n += put_tlv(extra + n, 0x37, (const uint8_t[]){ remaining() }, 1);
			break;
		case 0x41: /* CLOSE CHANNEL */
			printf("CLOSE CHANNEL\n");
			close(sock);
			sock = -1;
			closed = true;
			break;
		default:
			printf("proactive command %02x\n", det[1]);
			break;
		}
		sw = terminal_response(det, extra, n);
	}
	assert(sw == 0x9000);
}

/* the event Data available (TS 102 223 7.5.10) */
static void data_available(void)
{
	uint8_t apdu[32];
	size_t n = 7;

	apdu[0] = 0x80;
	apdu[1] = 0xC2;
	apdu[2] = apdu[3] = 0x00;
	apdu[5] = 0xD6;
	n += put_tlv(apdu + n, 0x99, (const uint8_t[]){ 0x09 }, 1);
	n += put_tlv(apdu + n, 0x82, (const uint8_t[]){ 0x82, 0x81 }, 2);
	n += put_tlv(apdu + n, 0x38, (const uint8_t[]){ 0x81, 0x00 }, 2);
	n += put_tlv(apdu + n, 0x37, (const uint8_t[]){ remaining() }, 1);
	apdu[4] = (uint8_t)(n - 5);
	apdu[6] = (uint8_t)(n - 7);
	proactive(transact(apdu, n, NULL, NULL));
}

/* The proactive session of the channel until the card closes it: true when
 * it did before end */
static bool session(time_t end)
{
	while (!closed && time(NULL) < end) {
		struct timeval tv = { 0, 50000 };
		fd_set fds;
		ssize_t r;
		bool was_empty;

		if (sock < 0) {
			usleep(50000);
			continue;
		}
		FD_ZERO(&fds);
		FD_SET(sock, &fds);
		if (select(sock + 1, &fds, NULL, NULL, &tv) <= 0)
			continue;
		was_empty = rx_len == 0;
		r = read(sock, rx + rx_len, sizeof(rx) - rx_len);
		if (r <= 0) {
			printf("connection closed by the server\n");
			break;
		}
		rx_len += (size_t)r;
		printf("received %zd bytes\n", r);
		if (was_empty)
			data_available();
	}
	return closed;
}

int main(int argc, char **argv)
{
	static const uint8_t tp[] = { 0x80, 0x10, 0x00, 0x00, 0x14, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
				      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	uint8_t apdu[300], rsp[300];
	size_t len, rsp_len;
	uint16_t sw;
	time_t end;
	int arg;

	if (argc < 2)
		return 2;
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = getenv("SCP81_LOG") ? ~0u : 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	assert(transact(tp, sizeof(tp), NULL, NULL) == 0x9000);
	for (arg = 1; arg < argc; arg++) {
		closed = false;
		rx_len = rx_pos = tx_len = 0;
		end = time(NULL) + 20;
		len = ss_binary_from_hexstr(apdu, sizeof(apdu), argv[arg]);
		sw = transact(apdu, len, rsp, &rsp_len);
		hexprint("PoR", rsp, rsp_len);
		proactive(sw);
		if (!session(end))
			break;
	}
	ss_free_ctx(ctx);
	printf(closed ? "done\n" : "not closed\n");
	return closed ? 0 : 1;
}
