/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * libFuzzer target for the personalization string parser
 * (include/open-uicc/utils/ss_profile.h): its bytes come from a factory
 * tool, an AT command or an update package, so anything must be refused or
 * parsed without reading outside the input.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <open-uicc/utils/ss_profile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct ss_profile *profile;
	char *text;

	/* the length is a uint16_t */
	if (size > UINT16_MAX)
		return 0;
	profile = calloc(1, sizeof(*profile));
	text = malloc(size ? size : 1);
	if (!profile || !text)
		abort();
	memcpy(text, data, size);
	ss_profile_from_string((uint16_t)size, text, profile);
	free(text);
	free(profile);
	return 0;
}
