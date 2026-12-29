/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Default random source of the host build (see ss_utils_random() in
 * crypto.h): getrandom(), else /dev/urandom. Also its clock for SysTime of
 * the Java Card VM (ss_port_uptime_us() in utils.h): CLOCK_MONOTONIC from
 * the first call.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#include <time.h>
#include <open-uicc/softsim/crypto.h>
#include <open-uicc/softsim/utils.h>
#if defined(__linux__)
#include <sys/random.h>
#endif

int ss_utils_random(uint8_t *buf, size_t len)
{
	size_t done = 0;

#if defined(__linux__)
	while (done < len) {
		ssize_t n = getrandom(buf + done, len - done, 0);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		done += (size_t)n;
	}
	if (done == len)
		return 0;
#endif
	{
		FILE *f = fopen("/dev/urandom", "rb");

		if (!f)
			return -1;
		done = fread(buf, 1, len, f);
		fclose(f);
	}
	return done == len ? 0 : -1;
}

uint64_t ss_port_uptime_us(void)
{
	static uint64_t start;
	struct timespec ts;
	uint64_t now;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	now = (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
	if (!start)
		start = now;
	return now - start;
}
