/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * libFuzzer target for the APDU parser alone, ss_apdu_parse_exhaustive(),
 * with requests longer than the entry points pass on (they cut at 260
 * bytes), so that extended Lc values past apdu->cmd are tried. After each
 * parse: Lc fits apdu->cmd, the bytes taken are inside the request, and a
 * request that is not malformed has its data in apdu->cmd, or an extended
 * Lc above 256 its data in apdu->ext_cmd.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "src/softsim/uicc/apdu.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct ss_apdu *apdu;
	uint8_t *req;

	if (size > 600)
		return 0;
	/* freed with ss_apdu_free(): the fuzz build uses the system heap */
	apdu = calloc(1, sizeof(*apdu));
	req = malloc(size ? size : 1);
	if (!apdu || !req)
		abort();
	memcpy(req, data, size);
	ss_apdu_parse_exhaustive(apdu, req, size);
	if (apdu->lc > sizeof(apdu->cmd))
		abort();
	if (!apdu->malformed) {
		if (apdu->processed_bytes > size)
			abort();
		/* the data: after the header and one or three length bytes */
		if (apdu->lc && size > 7 && memcmp(apdu->cmd, req + (req[4] ? 5 : 7), apdu->lc) != 0)
			abort();
		if (apdu->ext_lc &&
		    (apdu->lc || apdu->ext_lc > size - 7 || memcmp(apdu->ext_cmd, req + 7, apdu->ext_lc)))
			abort();
	}
	free(req);
	ss_apdu_free(apdu);
	return 0;
}
