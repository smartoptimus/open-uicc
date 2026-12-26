/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The components of a CAP file as they arrive in a load file data block
 * (JCVM specification 6.1 to 6.3): each a tag, a size (2 bytes; 4 bytes for
 * the Method, Reference Location, Descriptor and Debug Components of a CAP
 * file in the extended format and for the Static Resources Component) and
 * its info item. The Header Component comes first; components of unknown
 * tags are skipped (6.2.2).
 */

#include <errno.h>
#include <string.h>
#include "jcvm_i.h"

static uint32_t be(const uint8_t *p, int n)
{
	uint32_t v = 0;

	while (n-- > 0)
		v = v << 8 | *p++;
	return v;
}

static bool wide_size(uint8_t tag, bool extended)
{
	if (tag == JC_COMP_STATIC_RESOURCES)
		return true;
	if (!extended)
		return false;
	return tag == JC_COMP_METHOD || tag == JC_COMP_REF_LOCATION || tag == JC_COMP_DESCRIPTOR ||
	       tag == JC_COMP_DEBUG || tag >= 128;
}

static int parse_header(struct jc_cap *cap)
{
	const uint8_t *h = cap->comp[JC_COMP_HEADER].info;
	uint32_t len = cap->comp[JC_COMP_HEADER].len;
	uint32_t pos, name;

	if (len < 10 || be(h, 4) != 0xDECAFFEDu)
		return -EINVAL;
	cap->format_minor = h[4];
	cap->format_major = h[5];
	cap->flags = h[6];
	if (cap->format_major != 2 || cap->format_minor < 1 || cap->format_minor > 3)
		return -ENOTSUP;
	pos = 7;
	if (cap->flags & JC_CAP_ACC_EXTENDED) {
		/* CAP version, CAP AID, package count, packages */
		if (pos + 3 > len || pos + 3 + h[pos + 2] + 1 > len)
			return -EINVAL;
		pos += 3 + h[pos + 2];
		/* only one package per CAP file is supported */
		if (h[pos] != 1)
			return -ENOTSUP;
		pos++;
	}
	if (pos + 3 > len)
		return -EINVAL;
	cap->minor = h[pos];
	cap->major = h[pos + 1];
	cap->aid_len = h[pos + 2];
	if (cap->aid_len < 5 || cap->aid_len > 16 || pos + 3 + cap->aid_len > len)
		return -EINVAL;
	memcpy(cap->aid, h + pos + 3, cap->aid_len);
	/* package_name_info after the package_info (CAP 2.2) */
	name = pos + 3 + cap->aid_len;
	cap->name = NULL;
	cap->name_len = 0;
	if (cap->format_minor >= 2 && name < len && name + 1u + h[name] <= len) {
		cap->name_len = h[name];
		cap->name = h + name + 1;
	}
	return 0;
}

static int parse_methods(struct jc_cap *cap)
{
	const uint8_t *m = cap->comp[JC_COMP_METHOD].info;
	uint32_t len = cap->comp[JC_COMP_METHOD].len;
	unsigned int i, n;

	if (!(cap->flags & JC_CAP_ACC_EXTENDED)) {
		cap->n_blocks = 1;
		cap->block[0] = m;
		cap->block_len[0] = len;
		return 0;
	}
	if (len < 1)
		return -EINVAL;
	n = m[0];
	if (n == 0 || n > 127 || 1 + 4 * n > len)
		return -EINVAL;
	for (i = 0; i < n; i++) {
		uint32_t off = be(m + 1 + 4 * i, 4);
		uint32_t end = i + 1 < n ? be(m + 1 + 4 * (i + 1), 4) : len;

		if (off < 1 + 4 * n || end > len || off >= end || end - off > 0xFFFF)
			return -EINVAL;
		cap->block[i] = m + off;
		cap->block_len[i] = end - off;
	}
	cap->n_blocks = (uint8_t)n;
	return 0;
}

int jc_cap_parse(struct jc_cap *cap, const uint8_t *data, size_t len)
{
	static const uint8_t required[] = { JC_COMP_HEADER,	   JC_COMP_DIRECTORY,	JC_COMP_IMPORT,
					    JC_COMP_CONSTANT_POOL, JC_COMP_CLASS,	JC_COMP_METHOD,
					    JC_COMP_STATIC_FIELD,  JC_COMP_REF_LOCATION };
	size_t pos = 0;
	bool extended = false;
	unsigned int i;
	int rc;

	memset(cap, 0, sizeof(*cap));
	while (pos < len) {
		uint8_t tag = data[pos];
		bool wide = wide_size(tag, extended);
		uint32_t size;

		if (pos + (wide ? 5 : 3) > len)
			return -EINVAL;
		size = be(data + pos + 1, wide ? 4 : 2);
		pos += wide ? 5 : 3;
		if (size > len - pos)
			return -EINVAL;
		if (pos == 3 && tag != JC_COMP_HEADER)
			return -EINVAL;
		if (tag >= 1 && tag < JC_COMP_COUNT) {
			if (cap->comp[tag].info)
				return -EINVAL;
			cap->comp[tag].info = data + pos;
			cap->comp[tag].len = size;
			if (tag == JC_COMP_HEADER) {
				rc = parse_header(cap);
				if (rc)
					return rc;
				extended = cap->flags & JC_CAP_ACC_EXTENDED;
			}
		}
		pos += size;
	}
	for (i = 0; i < sizeof(required); i++)
		if (!cap->comp[required[i]].info)
			return -EINVAL;
	if ((cap->flags & JC_CAP_ACC_APPLET) && !cap->comp[JC_COMP_APPLET].info)
		return -EINVAL;
	return parse_methods(cap);
}
