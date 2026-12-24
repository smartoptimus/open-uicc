/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The card as a virtual smart card for PC/SC: a client of vpcd (the
 * virtual reader of the vsmartcard project). Each message on the TCP
 * connection is a two-byte big-endian length and the data; a one-byte
 * message is a control code (power off, power on, reset, ATR), anything
 * longer a command TPDU, answered with the response.
 *
 *   softsim [host [port]]     default 127.0.0.1 35963
 *
 * The proactive tasks are polled every few seconds. SIGUSR1 ends the
 * program normally, so that a test run still gets the leak report of the
 * address sanitizer.
 */

#ifdef HAVE_JCVM
#include <open-uicc/softsim/jcvm.h>
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>

#define DEFAULT_HOST "127.0.0.1"
#define DEFAULT_PORT 35963

/* Control codes of vpcd */
#define CTRL_OFF 0x00
#define CTRL_ON 0x01
#define CTRL_RESET 0x02
#define CTRL_ATR 0x04

#define POLL_INTERVAL_S 5

static volatile sig_atomic_t running = 1;

static void on_sigusr1(int signum)
{
	(void)signum;
	running = 0;
}

/* Read or write exactly len bytes; false on error or end of stream */
static bool read_all(int fd, uint8_t *buf, size_t len)
{
	ssize_t n;

	while (len) {
		n = read(fd, buf, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return false;
		buf += n;
		len -= (size_t)n;
	}
	return true;
}

static bool write_all(int fd, const uint8_t *buf, size_t len)
{
	ssize_t n;

	while (len) {
		n = write(fd, buf, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return false;
		buf += n;
		len -= (size_t)n;
	}
	return true;
}

/* One message: its length, -1 when the connection is gone */
static int receive(int fd, uint8_t *buf, size_t size)
{
	uint8_t hdr[2];
	size_t len;

	if (!read_all(fd, hdr, sizeof(hdr)))
		return -1;
	len = (size_t)(hdr[0] << 8 | hdr[1]);
	if (len > size || !read_all(fd, buf, len))
		return -1;
	SS_LOGP(SVPCD, LDEBUG, "vpcd -> card: %s\n", ss_hexdump(buf, len));
	return (int)len;
}

static bool send_msg(int fd, const uint8_t *buf, size_t len)
{
	uint8_t hdr[2] = { (uint8_t)(len >> 8), (uint8_t)len };

	SS_LOGP(SVPCD, LDEBUG, "card -> vpcd: %s\n", ss_hexdump(buf, len));
	return write_all(fd, hdr, sizeof(hdr)) && write_all(fd, buf, len);
}

/* Answer one message; false when the connection is gone */
static bool serve(struct ss_context *ctx, int fd)
{
	static uint8_t msg[65536];
	uint8_t rsp[256 + 2];
	size_t rsp_len, used;
	int len = receive(fd, msg, sizeof(msg));

	if (len < 0)
		return false;
	if (len == 1) {
		switch (msg[0]) {
		case CTRL_OFF:
		case CTRL_ON:
		case CTRL_RESET:
			ss_reset(ctx);
			return true;
		case CTRL_ATR:
			rsp_len = ss_atr(ctx, rsp, sizeof(rsp));
			return send_msg(fd, rsp, rsp_len);
		default:
			SS_LOGP(SVPCD, LINFO, "unknown control code %02x ignored\n", msg[0]);
			return true;
		}
	}
	used = (size_t)len;
	rsp_len = ss_transact(ctx, rsp, sizeof(rsp), msg, &used);
	if (used < (size_t)len)
		SS_LOGP(SVPCD, LINFO, "%zu bytes after the command ignored\n", (size_t)len - used);
	return send_msg(fd, rsp, rsp_len);
}

static int connect_vpcd(const char *host, unsigned int port)
{
	struct sockaddr_in addr;
	int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;

	if (fd < 0)
		return -1;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, host, &addr.sin_addr) != 1 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static time_t now_s(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

int main(int argc, char **argv)
{
	const char *host = argc > 1 ? argv[1] : DEFAULT_HOST;
	unsigned int port = argc > 2 ? (unsigned int)strtoul(argv[2], NULL, 10) : DEFAULT_PORT;
	struct ss_context *ctx;
	struct timeval timeout;
	time_t last_poll = now_s();
	fd_set fds;
	int fd, rc;

	signal(SIGUSR1, on_sigusr1);
	fd = connect_vpcd(host, port);
	if (fd < 0) {
		SS_LOGP(SVPCD, LERROR, "no connection to vpcd at %s:%u\n", host, port);
		return 1;
	}
	ctx = ss_new_ctx();
	if (!ctx) {
		close(fd);
		return 1;
	}
#ifdef HAVE_JCVM
	/* Java Card applets of the storage, CAP files loaded by the ISD */
	if (ss_jcvm_init() < 0)
		SS_LOGP(SVPCD, LERROR, "no Java Card virtual machine\n");
#endif
	SS_LOGP(SVPCD, LINFO, "connected to vpcd at %s:%u\n", host, port);

	while (running) {
		FD_ZERO(&fds);
		FD_SET(fd, &fds);
		timeout.tv_sec = 0;
		timeout.tv_usec = 500000;
		rc = select(fd + 1, &fds, NULL, NULL, &timeout);
		if (rc > 0 && !serve(ctx, fd)) {
			SS_LOGP(SVPCD, running ? LERROR : LINFO, "vpcd connection closed\n");
			break;
		}
		if (rc < 0 && errno != EINTR)
			SS_LOGP(SVPCD, LERROR, "select: %s\n", strerror(errno));
		if (now_s() - last_poll >= POLL_INTERVAL_S) {
			ss_poll(ctx);
			last_poll = now_s();
		}
	}

	ss_free_ctx(ctx);
	close(fd);
	return 0;
}
