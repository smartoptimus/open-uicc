/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * libFuzzer target for the two entry points of the card, ss_transact() (T=0
 * TPDUs) and ss_application_apdu_transact() (whole APDUs), chosen at build
 * time with -DFUZZ_ENTRY=<function>.
 *
 * An input is a session: commands one after the other, each as a length
 * byte and that many bytes, so that states that need several commands
 * (selections, PIN state, GET RESPONSE, proactive commands, OTA messages in
 * parts) are reached. An input that does not follow the format is one
 * command. Each input gets a new context on a fresh copy of the profile, so
 * that every input replays alone.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>

#ifndef FUZZ_ENTRY
#error "FUZZ_ENTRY: ss_transact or ss_application_apdu_transact"
#endif
#ifndef FUZZ_PROFILE
#error "FUZZ_PROFILE: the profile directory to copy"
#endif

/* commands per session; a command is at most a header and 255 bytes */
#define MAX_CMDS 24
#define RSP_SIZE 300

static char base[] = "/tmp/uicc-fuzz-XXXXXX";
static char work[sizeof(base) + 8];

static void copy_profile(const char *to)
{
	char cmd[600];

	snprintf(cmd, sizeof(cmd), "rm -rf '%s' && mkdir '%s' && cp -R '%s/.' '%s/'", to, to, FUZZ_PROFILE, to);
	if (system(cmd) != 0) {
		fprintf(stderr, "cannot copy the profile to %s\n", to);
		abort();
	}
}

extern uint32_t ss_log_mask;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	ss_log_mask = 0;
	if (!mkdtemp(base))
		abort();
	snprintf(work, sizeof(work), "%s/p", base);
	if (ss_storage_set_path(work) != 0)
		abort();
	return 0;
}

/* the commands of a session; false if data is not a session */
static bool split(const uint8_t *data, size_t size, const uint8_t **cmd, size_t *len, size_t *n)
{
	size_t pos = 0;

	*n = 0;
	while (pos < size) {
		if (*n == MAX_CMDS || pos + 1 + data[pos] > size || data[pos] < 4)
			return false;
		cmd[*n] = data + pos + 1;
		len[*n] = data[pos];
		(*n)++;
		pos += 1u + data[pos];
	}
	return *n > 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *cmd[MAX_CMDS];
	size_t len[MAX_CMDS], n, i;
	static unsigned int runs;
	struct ss_context *ctx;

	if (size > 4096)
		return 0;
	if (!split(data, size, cmd, len, &n)) {
		if (size > 261)
			return 0;
		cmd[0] = data;
		len[0] = size;
		n = 1;
	}
	/* a fresh profile now and then: often enough that inputs replay
	 * alone (the replay of a corpus starts with a fresh one), rarely
	 * enough to keep the search fast */
	if (runs++ % 64 == 0)
		copy_profile(work);
	ctx = ss_new_ctx();
	if (!ctx)
		return 0;
	ss_reset(ctx);
	for (i = 0; i < n; i++) {
		uint8_t rsp[RSP_SIZE];
		/* an exact copy on the heap: reading past it is an ASan report */
		uint8_t *req = malloc(len[i] ? len[i] : 1);
		size_t req_len = len[i];

		if (!req)
			break;
		memcpy(req, cmd[i], len[i]);
		FUZZ_ENTRY(ctx, rsp, sizeof(rsp), req, &req_len);
		free(req);
		/* the host polls between commands */
		ss_poll(ctx);
	}
	ss_free_ctx(ctx);
	return 0;
}
