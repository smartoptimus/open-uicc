/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Secret keys must not be left in memory that goes back to the allocator:
 * every block freed while the card authenticates (MILENAGE, K and OPc of
 * 3F00/A001), checks an OTA packet (KIc, KID of A004) and opens an SCP03
 * session (keys of A008) is searched for the keys, as bytes and as the hex
 * text in which the storage layer reads the files. free() is wrapped
 * (linker option --wrap=free), so blocks are seen when they are released,
 * whatever the allocator does with them later.
 */

#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>

extern uint32_t ss_log_mask;

void __real_free(void *ptr);

struct secret {
	const char *name;
	/* the key and its hex text, lower and upper case */
	uint8_t bin[16];
	char hex[33];
	char hex_up[33];
};

static struct secret secrets[5];
static size_t n_secrets;
static int watching, found;

static int holds(const uint8_t *block, size_t len, const void *what, size_t what_len)
{
	size_t i;

	for (i = 0; i + what_len <= len; i++)
		if (!memcmp(block + i, what, what_len))
			return 1;
	return 0;
}

void __wrap_free(void *ptr)
{
	size_t i, len;

	if (watching && ptr) {
		len = malloc_usable_size(ptr);
		for (i = 0; i < n_secrets; i++) {
			const struct secret *s = &secrets[i];

			if (holds(ptr, len, s->bin, 16) || holds(ptr, len, s->hex, 32) ||
			    holds(ptr, len, s->hex_up, 32)) {
				printf("freed block of %zu bytes holds %s\n", len, s->name);
				found++;
			}
		}
	}
	__real_free(ptr);
}

/* A key from a profile file: 16 bytes at a byte offset of its hex text */
static void add_secret(const char *name, const char *file, long offset)
{
	struct secret *s = &secrets[n_secrets++];
	FILE *f = fopen(file, "r");
	size_t i;

	if (!f || fseek(f, 2 * offset, SEEK_SET) || fread(s->hex, 1, 32, f) != 32)
		exit(2);
	fclose(f);
	s->name = name;
	for (i = 0; i < 32; i++)
		s->hex_up[i] = (char)(s->hex[i] >= 'a' && s->hex[i] <= 'f' ? s->hex[i] - 32 : s->hex[i]);
	ss_binary_from_hexstr(s->bin, 16, s->hex);
}

static void apdu(struct ss_context *ctx, const char *hex)
{
	uint8_t cmd[300], rsp[300];
	char compact[600];
	size_t len = 0;

	for (; *hex && len < sizeof(compact) - 1; hex++)
		if (*hex != ' ')
			compact[len++] = *hex;
	compact[len] = 0;
	len = ss_binary_from_hexstr(cmd, sizeof(cmd), compact);

	ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
}

int main(void)
{
	struct ss_context *ctx;

	setvbuf(stdout, NULL, _IONBF, 0);
	add_secret("K", "files/3f00/a001", 0);
	add_secret("OPc", "files/3f00/a001", 16);
	add_secret("KIc", "files/3f00/a004", 6);
	add_secret("KID", "files/3f00/a004", 22);
	add_secret("SCP03 K-DEK", "files/3f00/a008", 69);

	ss_log_mask = 0;
	watching = 1;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;
	/* AUTHENTICATE (the MAC is wrong, the keys are used all the same) */
	apdu(ctx, "00a4040c07a0000000871002");
	apdu(ctx, "0088008122 10 a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5 10 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
	apdu(ctx, "0088008011 10 c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3");
	/* an OTA packet for the TAR with the keys (its checksum is wrong) */
	apdu(ctx, "8010000014ffffffffffffffffffffffffffffffffffffffff");
	apdu(ctx, "80c200004bd14982028381860510426587f98b3c60039121437ff6624080119342802d0270000028151619"
		  "3232b00011e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7");
	/* SCP03: INITIALIZE UPDATE derives the session keys */
	apdu(ctx, "00a4040008a00000015100000000");
	apdu(ctx, "8050300008 9696969696969696 00");
	ss_free_ctx(ctx);
	watching = 0;
	printf("%zu keys, %d freed blocks holding one\n", n_secrets, found);
	return found ? 1 : 0;
}
