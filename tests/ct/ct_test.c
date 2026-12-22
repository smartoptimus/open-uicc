/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Constant time check of the crypto primitives, run under valgrind memcheck:
 * keys and data are marked undefined, so that memcheck reports every branch
 * and every memory address that depends on them (the "ctgrind" method).
 * Results are marked defined again before they are used.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include <open-uicc/softsim/crypto.h>
#include "crypto/ss_aes.h"
#include "milenage/ss_milenage.h"

#define SECRET(x) VALGRIND_MAKE_MEM_UNDEFINED(&(x), sizeof(x))
#define PUBLIC(x) VALGRIND_MAKE_MEM_DEFINED(&(x), sizeof(x))

int main(void)
{
	uint8_t key[32] = { 1, 2, 3 }, data[64] = { 4, 5, 6 }, iv[16] = { 0 }, out[16], k1[16], k2[16];
	uint8_t opc[16], rand[16] = { 7 }, sqn[6] = { 8 }, amf[2] = { 9 }, res[8], ck[16], ik[16], ak[6], ak_s[6];
	uint8_t mac_a[8], mac_s[8], sres[4], kc[8];
	struct ss_aes_ctx ctx;
	size_t key_len;
	int eq;

	SECRET(key);
	SECRET(data);
	SECRET(rand);
	SECRET(sqn);

	for (key_len = 16; key_len <= 32; key_len += 8) {
		ss_aes_setkey(&ctx, key, key_len);
		ss_aes_encrypt_block(&ctx, data, out);
		ss_aes_decrypt_block(&ctx, data, out);
		ss_aes_cbc_encrypt(&ctx, iv, data, sizeof(data));
		ss_aes_cbc_decrypt(&ctx, iv, data, sizeof(data));
		ss_aes_cmac_subkeys(&ctx, k1, k2);
		ss_aes_cmac(out, key, key_len, data, 16, data + 16, 21);
		ss_aes_clear(&ctx);
	}

	ss_utils_aes_encrypt(data, 32, key, 16);
	ss_utils_aes_decrypt(data, 32, key, 16);

	ss_milenage_opc(opc, key, data);
	ss_milenage_f1(opc, key, rand, sqn, amf, mac_a, mac_s);
	ss_milenage_f2345(opc, key, rand, res, ck, ik, ak, ak_s);
	ss_milenage_gsm(opc, key, rand, sres, kc);

	eq = ss_ct_memcmp(mac_a, mac_s, sizeof(mac_a));
	PUBLIC(eq);
	PUBLIC(out);
	printf("constant time check done (%d, %02x)\n", eq, out[0]);
	return 0;
}
