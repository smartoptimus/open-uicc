/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * ESP_AES of 3GPP2 S.S0055-A v4.0 (see ss_esp.h). The block i of the mask
 * is AES-128 of fresh followed by the 32-bit counter i, most significant
 * byte first, repeated up to the 16 bytes of the block: the byte at
 * position p >= fresh_len is the byte p mod 4 of the counter (the
 * reference code of exhibit 3-5). The mask bits follow each other without
 * gaps and start at the bit offset of the buffer.
 */

#include <string.h>
#include "crypto/ss_aes.h"
#include "ss_esp.h"

int ss_esp_aes(const uint8_t key[16], const uint8_t *fresh, size_t fresh_len, uint8_t *buf, size_t bit_offset,
	       size_t bit_count)
{
	struct ss_aes_ctx ctx;
	uint8_t in[16], mask[16];
	uint32_t counter = 0;
	size_t i, done = 0;

	if (fresh_len > 12)
		return -1;
	if (ss_aes_setkey(&ctx, key, 16) < 0)
		return -1;
	while (done < bit_count) {
		if (fresh_len)
			memcpy(in, fresh, fresh_len);
		for (i = fresh_len; i < 16; i++)
			in[i] = (uint8_t)(counter >> (8 * (3 - i % 4)));
		ss_aes_encrypt_block(&ctx, in, mask);
		counter++;
		/* the 128 bits of this block, one by one */
		for (i = 0; i < 128 && done < bit_count; i++, done++) {
			size_t pos = bit_offset + done;

			if ((mask[i / 8] >> (7 - i % 8)) & 1)
				buf[pos / 8] ^= (uint8_t)(0x80u >> (pos % 8));
		}
	}
	ss_ct_memzero(mask, sizeof(mask));
	ss_aes_clear(&ctx);
	return 0;
}
