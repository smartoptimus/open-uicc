/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The Controlling Authority Security Domain (GlobalPlatform Card
 * Specification v2.3 Amendment A v1.2): the data that only the CASD holds,
 * for the Push Model without Application Provider Certificate (Scenario
 * #2.B, 3.2.2.2 and 3.5.3), which TS 102 226 10.3 requires:
 *
 * - SK.CASD.CT, the RSA private key that decrypts the Secure Channel Keys
 *   pushed to an Application Provider Security Domain (DGI '8010'), loaded
 *   in the CRT format (KVN '74', KID '03', 3.3.2; GP 11.11.4.2.1.3),
 * - the certificate store, DGI and GET DATA '7F21' (3.3.2), all
 *   certificates at once,
 * - the Security Domain Management Data and other data objects of DGI
 *   '0070' (3.3.1, GP 11.11.2.3); without a '66' there GET DATA '66' gives
 *   the data of table 3-1 with the CASD Capability Information of the key
 *   (tables 3-2 and 3-3: Scenario #2.B with RSA1024 or with a longer key).
 *
 * The commands are those of the security domain (gp_isd.c); the CASD keeps
 * its data in the internal EF A02A: linear fixed, 6 records of 250 bytes
 * read as one area of 1500 bytes:
 *
 *    0  key: the parts present (b1 p, b2 q, b3 dp, b4 dq, b5 qinv; 'FF'
 *       none), the length of p and q, then the five parts of 128 bytes
 *       (right aligned)
 *  642  the length and the value of DGI '0070' (at most 127 bytes)
 *  770  the length (2 bytes) and the certificate store (at most 728 bytes)
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_hash.h"
#include "crypto/ss_mpi.h"
#include "crypto/ss_rsa.h"
#include "fcp.h"
#include "fs.h"
#include "gp_casd.h"
#include "scp03.h"
#include "sw.h"
#include "utils.h"

const uint8_t ss_gp_casd_elf_aid[11] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50, 0x43, 0x41, 0x53, 0x44 };
const uint8_t ss_gp_casd_aid[12] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50, 0x43, 0x41, 0x53, 0x44, 0x00 };

#define REC_LEN 250
#define AREA (6 * REC_LEN)
#define OFF_KEY 0
#define OFF_PARTS 2
#define OFF_DATA 642
#define DATA_MAX 127
#define OFF_CERTS 770
#define CERTS_MAX (AREA - OFF_CERTS - 2)
#define KEY_ALL 0x1F

#define TAG_CERT 0x7F21

/* read (write false) or write len bytes at off of the area */
static int area_io(bool write, size_t off, uint8_t *buf, size_t len)
{
	struct ss_list path;
	struct ss_file *file;
	int rc = -1;

	ss_fs_init(&path);
	if (ss_fs_select(&path, SS_GP_CASD_FID) < 0 || !(file = ss_get_file_from_path(&path)) ||
	    file->fcp_file_descr->record_len != REC_LEN || file->fcp_file_descr->number_of_records * REC_LEN < AREA ||
	    off + len > AREA)
		goto out;
	while (len) {
		size_t rec = off / REC_LEN, at = off % REC_LEN;
		size_t n = REC_LEN - at < len ? REC_LEN - at : len;
		struct ss_buf *r = ss_fs_read_file_record(&path, rec + 1);
		bool ok = r && r->len == REC_LEN;

		if (ok && write) {
			memcpy(r->data + at, buf, n);
			ok = ss_fs_write_file_record(&path, rec + 1, r->data, REC_LEN) >= 0;
		} else if (ok) {
			memcpy(buf, r->data + at, n);
		}
		if (r) {
			ss_memzero(r->data, r->len);
			ss_buf_free(r);
		}
		if (!ok)
			goto out;
		buf += n;
		off += n;
		len -= n;
	}
	rc = 0;
out:
	ss_path_reset(&path);
	return rc;
}

static int area_read(size_t off, uint8_t *buf, size_t len)
{
	return area_io(false, off, buf, len);
}

static int area_write(size_t off, const uint8_t *buf, size_t len)
{
	return area_io(true, off, (uint8_t *)buf, len);
}

/* the slot of a part of the key, -1 for another key type */
static int part_slot(uint8_t type)
{
	switch (type) {
	case SS_GP_CASD_KEY_P:
		return 0;
	case SS_GP_CASD_KEY_Q:
		return 1;
	case SS_GP_CASD_KEY_DP:
		return 2;
	case SS_GP_CASD_KEY_DQ:
		return 3;
	case SS_GP_CASD_KEY_QINV:
		return 4;
	default:
		return -1;
	}
}

uint16_t ss_gp_casd_key_begin(size_t half)
{
	uint8_t hdr[2] = { 0x00, (uint8_t)half };

	if (half < SS_GP_CASD_HALF_MIN || half > SS_GP_CASD_HALF_MAX)
		return SS_SW_ERR_DATA;
	return area_write(OFF_KEY, hdr, 2) < 0 ? SS_SW_ERR_MEMORY : 0;
}

uint16_t ss_gp_casd_key_part(uint8_t type, const uint8_t *v, size_t len)
{
	uint8_t hdr[2], part[SS_GP_CASD_HALF_MAX];
	int slot = part_slot(type);
	int rc;

	if (slot < 0 || area_read(OFF_KEY, hdr, 2) < 0 || hdr[0] == 0xFF || hdr[1] < SS_GP_CASD_HALF_MIN ||
	    hdr[1] > SS_GP_CASD_HALF_MAX)
		return SS_SW_ERR_CONDITIONS;
	/* p and q of the length of the key, the others not longer */
	if (len > hdr[1] || (slot < 2 && len != hdr[1]) || !len)
		return SS_SW_ERR_DATA;
	memset(part, 0, sizeof(part));
	memcpy(part + SS_GP_CASD_HALF_MAX - len, v, len);
	hdr[0] |= (uint8_t)(1u << slot);
	rc = area_write(OFF_PARTS + (size_t)slot * SS_GP_CASD_HALF_MAX, part, sizeof(part));
	ss_memzero(part, sizeof(part));
	if (rc < 0 || area_write(OFF_KEY, hdr, 1) < 0)
		return SS_SW_ERR_MEMORY;
	return 0;
}

size_t ss_gp_casd_key_len(void)
{
	uint8_t hdr[2];

	if (area_read(OFF_KEY, hdr, 2) < 0 || hdr[0] != KEY_ALL || hdr[1] < SS_GP_CASD_HALF_MIN ||
	    hdr[1] > SS_GP_CASD_HALF_MAX)
		return 0;
	return 2 * (size_t)hdr[1];
}

int ss_gp_casd_decrypt(const uint8_t *in, size_t len, uint8_t *msg, size_t max)
{
	static struct ss_rsa_crt key;
	static struct ss_mpi n;
	uint8_t part[SS_GP_CASD_HALF_MAX], em[2 * SS_GP_CASD_HALF_MAX];
	size_t k = ss_gp_casd_key_len(), h = k / 2;
	struct ss_mpi *parts[5] = { &key.p, &key.q, &key.dp, &key.dq, &key.qinv };
	struct ss_mpi c;
	int rc = -1;

	if (!k || len != k)
		return -1;
	for (unsigned int i = 0; i < 5; i++) {
		if (area_read(OFF_PARTS + i * SS_GP_CASD_HALF_MAX, part, sizeof(part)) < 0)
			goto out;
		ss_mpi_from_bytes(parts[i], part + SS_GP_CASD_HALF_MAX - h, h);
	}
	/* the cryptogram is a number below the modulus */
	if (ss_mpi_mul(&n, &key.p, &key.q) < 0 || ss_mpi_bytes(&n) != k || ss_mpi_from_bytes(&c, in, len) < 0 ||
	    ss_mpi_cmp(&c, &n) >= 0 || !ss_mpi_is_odd(&key.p) || !ss_mpi_is_odd(&key.q) ||
	    ss_rsa_crt(em, in, k, &key) < 0)
		goto out;
	if (k == SS_GP_CASD_HALF_MIN * 2)
		rc = ss_rsa_pkcs1_enc_decode(msg, max, em, k);
	else
		rc = ss_rsa_oaep_decode(msg, max, em, k, SS_HASH_SHA256);
out:
	ss_memzero(part, sizeof(part));
	ss_memzero(em, sizeof(em));
	ss_memzero(&key, sizeof(key));
	ss_memzero(&n, sizeof(n));
	ss_memzero(&c, sizeof(c));
	return rc;
}

/* one data object at d (tags of one or two bytes, BER lengths up to 2
 * bytes): its tag and whole length, 0 if it is not well formed */
static size_t tlv_at(const uint8_t *d, size_t len, uint16_t *tag)
{
	size_t pos = 1, l;

	if (len < 2)
		return 0;
	*tag = d[0];
	if ((d[0] & 0x1F) == 0x1F) {
		if (len < 3 || (d[1] & 0x80))
			return 0;
		*tag = (uint16_t)(d[0] << 8 | d[1]);
		pos = 2;
	}
	if (d[pos] < 0x80) {
		l = d[pos++];
	} else if (d[pos] == 0x81 && pos + 1 < len) {
		l = d[pos + 1];
		pos += 2;
	} else if (d[pos] == 0x82 && pos + 2 < len) {
		l = (size_t)d[pos + 1] << 8 | d[pos + 2];
		pos += 3;
	} else {
		return 0;
	}
	return pos + l <= len ? pos + l : 0;
}

uint16_t ss_gp_casd_store_certs(const uint8_t *v, size_t len)
{
	uint8_t hdr[2] = { (uint8_t)(len >> 8), (uint8_t)len };
	size_t pos = 0, n;
	uint16_t tag;

	if (!len)
		return SS_SW_ERR_DATA;
	if (len > CERTS_MAX)
		return SS_SW_ERR_NO_SPACE;
	while (pos < len) {
		n = tlv_at(v + pos, len - pos, &tag);
		if (!n || tag != TAG_CERT)
			return SS_SW_ERR_DATA;
		pos += n;
	}
	if (area_write(OFF_CERTS + 2, v, len) < 0 || area_write(OFF_CERTS, hdr, 2) < 0)
		return SS_SW_ERR_MEMORY;
	return 0;
}

/* objects the security domain makes itself (GP 11.11.2.3) */
static bool tag_internal(uint16_t tag)
{
	return tag == 0xD3 || tag == 0x2F00 || tag == 0xFF21 || tag == 0xC2 || tag == 0xC1 || tag == TAG_CERT;
}

uint16_t ss_gp_casd_store_data(const uint8_t *v, size_t len)
{
	uint8_t l = (uint8_t)len;
	size_t pos = 0, n;
	uint16_t tag;

	if (len > DATA_MAX)
		return SS_SW_ERR_NO_SPACE;
	while (pos < len) {
		n = tlv_at(v + pos, len - pos, &tag);
		if (!n || tag_internal(tag))
			return SS_SW_ERR_DATA;
		pos += n;
	}
	if (area_write(OFF_DATA + 1, v, len) < 0 || area_write(OFF_DATA, &l, 1) < 0)
		return SS_SW_ERR_MEMORY;
	return 0;
}

/* table 3-1 with the CASD Capability Information of the key */
static size_t default_data(uint8_t *out)
{
	static const uint8_t oid[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B };
	size_t k = ss_gp_casd_key_len(), len = 4;

	out[len++] = 0x06;
	out[len++] = 0x07;
	memcpy(out + len, oid, 6);
	len += 6;
	out[len++] = 0x01;
	/* SD Management Type and Version, SD Identification Scheme */
	out[len++] = 0x60;
	out[len++] = 0x0B;
	out[len++] = 0x06;
	out[len++] = 0x09;
	memcpy(out + len, oid, 6);
	len += 6;
	out[len++] = 0x02;
	out[len++] = 0x02;
	out[len++] = 0x02;
	out[len++] = 0x63;
	out[len++] = 0x09;
	out[len++] = 0x06;
	out[len++] = 0x07;
	memcpy(out + len, oid, 6);
	len += 6;
	out[len++] = 0x03;
	/* the secure channel protocol of the CASD's own key sets */
	out[len++] = 0x64;
	out[len++] = 0x0B;
	out[len++] = 0x06;
	out[len++] = 0x09;
	memcpy(out + len, oid, 6);
	len += 6;
	out[len++] = 0x04;
	out[len++] = 0x03;
	out[len++] = SCP03_I_PARAM;
	/* SD Configuration Details: the Capability Information */
	out[len++] = 0x65;
	out[len++] = 0x0B;
	out[len++] = 0x06;
	out[len++] = 0x09;
	memcpy(out + len, oid, 6);
	len += 6;
	out[len++] = 0x05;
	out[len++] = k == 2 * SS_GP_CASD_HALF_MIN ? 0x04 : 0x00; /* Scenario #2.B, RSA1024 */
	out[len++] = k > 2 * SS_GP_CASD_HALF_MIN ? 0x08 : 0x00; /* Scenario #2.B, longer keys */
	out[0] = 0x66;
	out[1] = (uint8_t)(len - 2);
	out[2] = 0x73;
	out[3] = (uint8_t)(len - 4);
	return len;
}

int ss_gp_casd_get(uint16_t tag, uint8_t *out, size_t max)
{
	uint8_t data[DATA_MAX], hdr[2];
	size_t len, pos, n;
	uint16_t t;

	if (tag == TAG_CERT) {
		if (area_read(OFF_CERTS, hdr, 2) < 0)
			return -1;
		len = (size_t)hdr[0] << 8 | hdr[1];
		if (!len || len > CERTS_MAX)
			return -1;
		if (len > max)
			return -2;
		return area_read(OFF_CERTS + 2, out, len) < 0 ? -1 : (int)len;
	}
	if (area_read(OFF_DATA, hdr, 1) < 0)
		return -1;
	len = hdr[0] <= DATA_MAX ? hdr[0] : 0;
	if (len && area_read(OFF_DATA + 1, data, len) < 0)
		return -1;
	for (pos = 0; pos < len; pos += n) {
		n = tlv_at(data + pos, len - pos, &t);
		if (!n)
			break;
		if (t == tag) {
			if (n > max)
				return -2;
			memcpy(out, data + pos, n);
			return (int)n;
		}
	}
	if (tag != 0x66)
		return -1;
	if (max < 64)
		return -2;
	return (int)default_data(out);
}

void ss_gp_casd_clear(void)
{
	uint8_t ff[REC_LEN];

	memset(ff, 0xFF, sizeof(ff));
	for (size_t off = 0; off < AREA; off += REC_LEN)
		area_write(off, ff, REC_LEN);
}
