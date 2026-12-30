/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The CSIM of the test profile (3GPP2 C.S0065-C, uicc_csim.c) with the
 * commands on CAVE: RUN CAVE with the vectors of S.S0053 3.1, AUTH_DATA from
 * IMSI_S1 and dialled digits, the unique challenge with RANDU and IMSI_S2,
 * GENERATE KEY/VPM from the saved registers, the SSD update (BASE STATION
 * CHALLENGE, UPDATE SSD, CONFIRM SSD) with its order and a wrong AUTHBS,
 * STORE ESN_MEID_ME, the UIMID of EF.RUIMID for EF.USGIND bit 1; the AKA
 * of S.S0055: 3G ACCESS AKA (RES, CK, IK; AUTS; a wrong MAC-A '9862'),
 * CONFIRM_KEYS into EF.3GCIK, UMAC GENERATION with the UAK of f11, EAP AKA
 * with the WLAN root key and its own SQN, service 16 of EF.CSIM_ST; OTASP
 * and OTAPA of C.S0016: the key exchanges of A_KEY_P_REV 2, 3, 4, 5, 7 and 8
 * (6 and 9 refused) with COMMIT
 * (the new A-key, SSD and root keys seen in CAVE and AKA), the SSD update
 * and re-authentication with the process control bit 3, service keys, the
 * secure mode (ESP_AES, FRESH), VALIDATE (SPC, SPASM), OTAPA REQUEST, the
 * service programming lock and the NAM lock, configuration and download of
 * the NAM and PRL blocks; PIN1, the state after a reset, the commands outside
 * the CSIM.
 *
 * The commands and the answers come from gen_vectors.py; the card's random
 * values from the ss_utils_random() below, which gen_vectors.py knows.
 */

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "vectors.h"

extern uint32_t ss_log_mask;

/* call n (from 1): the bytes n0 n1 n2 ... */
int ss_utils_random(uint8_t *buf, size_t len)
{
	static unsigned int calls;

	calls++;
	for (size_t i = 0; i < len; i++)
		buf[i] = (uint8_t)((calls << 4) | (i & 0x0f));
	return 0;
}

int main(void)
{
	struct ss_context *ctx;
	uint8_t cmd[300], rsp[300], want[300];

	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		const struct step *s = &steps[i];
		size_t len, n, want_len;

		if (strcmp(s->apdu, "reset") == 0) {
			ss_reset(ctx);
			printf("card reset\n");
			continue;
		}
		len = ss_binary_from_hexstr(cmd, sizeof(cmd), s->apdu);
		n = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
		assert(n >= 2);
		printf("%s: %02x%02x\n", s->name, rsp[n - 2], rsp[n - 1]);
		want_len = ss_binary_from_hexstr(want, sizeof(want), s->rsp);
		if (n != want_len || memcmp(rsp, want, n) != 0) {
			printf("  want %s\n", s->rsp);
			printf("  got  %s\n", ss_hexdump(rsp, n));
			assert(0);
		}
	}
	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
