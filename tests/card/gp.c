/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * GlobalPlatform Card Specification 2.3 11.5 (INSTALL), 11.6 (LOAD), 11.2
 * (DELETE) in an SCP03 session of Amendment D with C-MAC: each command's
 * MAC is the CMAC of the MAC chaining value, the header (CLA '84', Lc with
 * the MAC) and the data, truncated to 8 bytes.
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "crypto/ss_aes.h"
#include "gp.h"
#include "test.h"

static uint8_t s_mac[16], chain[16];

static void kdf(uint8_t *out, size_t out_bits, const uint8_t key[16], uint8_t constant, const uint8_t ctx[16])
{
	uint8_t data[32], block[16];
	size_t done = 0;
	uint8_t i;

	for (i = 1; done < out_bits / 8; i++) {
		memset(data, 0, 11);
		data[11] = constant;
		data[12] = 0x00;
		data[13] = (uint8_t)(out_bits >> 8);
		data[14] = (uint8_t)out_bits;
		data[15] = i;
		memcpy(data + 16, ctx, 16);
		ss_aes_cmac(block, key, 16, data, sizeof(data), NULL, 0);
		memcpy(out + done, block, out_bits / 8 - done < 16 ? out_bits / 8 - done : 16);
		done += 16;
	}
}

uint16_t gp_cmd(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, bool le)
{
	uint8_t cmd[5 + 255 + 1], mac_in[16 + 5 + 255];

	if (len + 8 > 255)
		return 0x6700;
	cmd[0] = 0x84;
	cmd[1] = ins;
	cmd[2] = p1;
	cmd[3] = p2;
	cmd[4] = (uint8_t)(len + 8);
	if (len)
		memcpy(cmd + 5, data, len);
	memcpy(mac_in, chain, 16);
	memcpy(mac_in + 16, cmd, 5 + len);
	ss_aes_cmac(chain, s_mac, 16, mac_in, 16 + 5 + len, NULL, 0);
	memcpy(cmd + 5 + len, chain, 8);
	if (le) {
		cmd[5 + len + 8] = 0x00;
		return tx_bin(cmd, 5 + len + 8 + 1);
	}
	return tx_bin(cmd, 5 + len + 8);
}

bool gp_open_sd(const uint8_t *aid, size_t aid_len, uint8_t kvn, const uint8_t enc[16], const uint8_t mac[16])
{
	uint8_t host[8], ctx[16], s_enc[16], crypt[8], cmd[5 + 16 + 1];
	static unsigned int seed;
	int i;

	if (!seed)
		seed = (unsigned int)time(NULL);
	for (i = 0; i < 8; i++)
		host[i] = (uint8_t)rand_r(&seed);
	cmd[0] = 0x00;
	cmd[1] = 0xA4;
	cmd[2] = 0x04;
	cmd[3] = 0x00;
	cmd[4] = (uint8_t)aid_len;
	memcpy(cmd + 5, aid, aid_len);
	cmd[5 + aid_len] = 0x00;
	if (tx_bin(cmd, 6 + aid_len) != 0x9000)
		return false;
	memcpy(cmd, "\x80\x50\x00\x00\x08", 5);
	cmd[2] = kvn;
	memcpy(cmd + 5, host, 8);
	cmd[13] = 0x00;
	if (tx_bin(cmd, 14) != 0x9000 || rsp_len < 29 || rsp[11] != 0x03)
		return false;
	memcpy(ctx, host, 8);
	memcpy(ctx + 8, rsp + 13, 8);
	kdf(s_enc, 128, enc, 0x04, ctx);
	kdf(s_mac, 128, mac, 0x06, ctx);
	kdf(crypt, 64, s_mac, 0x00, ctx);
	if (memcmp(crypt, rsp + 21, 8))
		return false;
	kdf(crypt, 64, s_mac, 0x01, ctx);
	memset(chain, 0, sizeof(chain));
	(void)s_enc;
	return gp_cmd(0x82, 0x01, 0x00, crypt, 8, false) == 0x9000;
}

bool gp_open(void)
{
	return gp_open_sd(conf.isd_aid, conf.isd_aid_len, conf.scp03_kvn, conf.scp03_enc, conf.scp03_mac);
}

static size_t lv(uint8_t *p, const uint8_t *v, size_t n)
{
	p[0] = (uint8_t)n;
	if (n)
		memcpy(p + 1, v, n);
	return n + 1;
}

uint16_t gp_load(const uint8_t *elf_aid, size_t elf_aid_len, const uint8_t *block, size_t len)
{
	uint8_t d[64];
	size_t n = 0, off = 0;
	uint8_t nr = 0;
	uint16_t sw;

	n += lv(d + n, elf_aid, elf_aid_len);
	n += lv(d + n, NULL, 0);
	n += lv(d + n, NULL, 0);
	n += lv(d + n, NULL, 0);
	n += lv(d + n, NULL, 0);
	sw = gp_cmd(0xE6, 0x02, 0x00, d, n, true);
	while (sw == 0x9000 && off < len) {
		size_t k = len - off > 200 ? 200 : len - off;

		sw = gp_cmd(0xE8, off + k == len ? 0x80 : 0x00, nr++, block + off, k, true);
		off += k;
	}
	return sw;
}

uint16_t gp_install(const uint8_t *elf_aid, size_t elf_len, const uint8_t *module_aid, size_t module_len,
		    const uint8_t *aid, size_t aid_len, const uint8_t *c9, size_t c9_len)
{
	uint8_t d[200], params[100];
	static const uint8_t priv = 0x00;
	size_t n = 0;

	params[0] = 0xC9;
	params[1] = (uint8_t)c9_len;
	if (c9_len)
		memcpy(params + 2, c9, c9_len);
	n += lv(d + n, elf_aid, elf_len);
	n += lv(d + n, module_aid, module_len);
	n += lv(d + n, aid, aid_len);
	n += lv(d + n, &priv, 1);
	n += lv(d + n, params, 2 + c9_len);
	n += lv(d + n, NULL, 0);
	return gp_cmd(0xE6, 0x0C, 0x00, d, n, true);
}

uint16_t gp_delete(const uint8_t *aid, size_t aid_len, bool related)
{
	uint8_t d[18];

	d[0] = 0x4F;
	d[1] = (uint8_t)aid_len;
	memcpy(d + 2, aid, aid_len);
	return gp_cmd(0xE4, 0x00, related ? 0x80 : 0x00, d, 2 + aid_len, true);
}
