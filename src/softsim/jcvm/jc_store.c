/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The heap and the loaded packages in storage (blobs, storage.h).
 *
 * Each loaded package is its load file data block, JC_BLOB_PKG(slot). The
 * heap image holds everything else that persists: the packages in the order
 * they were loaded (they are linked again in that order at start), the
 * applets, and the objects with their persistent contents (the contents of
 * transient objects are not kept; temporary objects of the runtime are not
 * kept at all). It is written whole into one of two blobs, JC_BLOB_HEAP_A
 * and JC_BLOB_HEAP_B, the one not holding the newest image, with a sequence
 * number and a CRC-32 at the end: a power loss while writing leaves the
 * other one, the one before, to start from.
 *
 *   'J' 'C' 'V' 'H' version(1) seq(4)
 *   n_pkgs(1)    { slot(1) seq(4) image_len(4) image_crc(4) statics(2)
 *                  static_refs(2) resources(2) resource_arrays(2) }
 *   n_applets(1) { aid_len(1) aid(aid_len) obj(2) aid_obj(2) slot(1) }
 *   n_objs(2)    { handle(2) type(1) mem(1) flags(1) ctx(1) cls(2) len(2)
 *                  contents (persistent objects) }
 *   crc(4)
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include "jcvm_i.h"

#define VERSION 1
/* flags of an object that are kept */
#define KEPT_FLAGS (JC_OF_GLOBAL | JC_OF_PERM_ENTRY | JC_OF_SENSITIVE)

static uint32_t crc32(uint32_t crc, const uint8_t *p, size_t len)
{
	crc = ~crc;
	while (len--) {
		crc ^= *p++;
		for (int k = 0; k < 8; k++)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
	}
	return ~crc;
}

struct out {
	uint8_t *p;
	size_t len, max;
};

static void put(struct out *o, const void *d, size_t n)
{
	if (o->p && n && o->len + n <= o->max)
		memcpy(o->p + o->len, d, n);
	o->len += n;
}

static void put1(struct out *o, uint8_t v)
{
	put(o, &v, 1);
}

static void put2(struct out *o, uint16_t v)
{
	uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };

	put(o, b, 2);
}

static void put4(struct out *o, uint32_t v)
{
	uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };

	put(o, b, 4);
}

static bool kept(const struct jc_obj *o)
{
	if (o->type == JC_T_FREE || (o->flags & (JC_OF_DEAD | JC_OF_VIEW)))
		return false;
	return !(o->flags & JC_OF_TEMP_ENTRY);
}

static size_t contents(const struct jc_obj *o)
{
	if (o->mem != JC_MEM_PERSISTENT)
		return 0;
	if (o->type == JC_T_INSTANCE)
		return 2u * o->len;
	return jc_elem_size(o->type) * o->len;
}

static void image(struct jc_vm *vm, struct out *o)
{
	struct jc_pkg *pk[JC_MAX_LOADED];
	unsigned int i, n = 0, k;
	uint16_t nobj = 0;

	put(o, "JCVH", 4);
	put1(o, VERSION);
	put4(o, vm->store_seq + 1);
	for (i = JC_API_SLOTS; i < JC_MAX_PACKAGES; i++)
		if (vm->pkgs[i].used)
			pk[n++] = &vm->pkgs[i];
	/* in the order of loading */
	for (i = 1; i < n; i++)
		for (k = i; k > 0 && pk[k - 1]->seq > pk[k]->seq; k--) {
			struct jc_pkg *t = pk[k];

			pk[k] = pk[k - 1];
			pk[k - 1] = t;
		}
	put1(o, (uint8_t)n);
	for (i = 0; i < n; i++) {
		put1(o, pk[i]->slot);
		put4(o, pk[i]->seq);
		put4(o, (uint32_t)pk[i]->image_len);
		put4(o, crc32(0, pk[i]->image, pk[i]->image_len));
		put2(o, pk[i]->statics);
		put2(o, pk[i]->static_refs);
		put2(o, pk[i]->resources);
		put2(o, pk[i]->resource_arrays);
	}
	n = 0;
	for (i = 0; i < JC_MAX_APPLETS; i++)
		n += vm->applets[i].used;
	put1(o, (uint8_t)n);
	for (i = 0; i < JC_MAX_APPLETS; i++) {
		const struct jc_applet *a = &vm->applets[i];

		if (!a->used)
			continue;
		put1(o, a->aid_len);
		put(o, a->aid, a->aid_len);
		put2(o, a->obj);
		put2(o, a->aid_obj);
		put1(o, a->pkg_slot);
	}
	for (i = 1; i < JC_MAX_OBJECTS; i++)
		nobj = (uint16_t)(nobj + kept(&vm->objs[i]));
	put2(o, nobj);
	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		const struct jc_obj *x = &vm->objs[i];

		if (!kept(x))
			continue;
		put2(o, (uint16_t)i);
		put1(o, x->type);
		put1(o, x->mem);
		put1(o, x->flags & KEPT_FLAGS);
		put1(o, x->ctx);
		put2(o, x->cls);
		put2(o, x->len);
		put(o, x->data, contents(x));
	}
}

int jc_store_save(struct jc_vm *vm)
{
	struct out o = { 0 };
	uint32_t crc;
	uint8_t c[4];
	int rc;

	image(vm, &o);
	o.max = o.len + 4;
	o.p = SS_ALLOC_N(o.max);
	if (!o.p)
		return -ENOMEM;
	o.len = 0;
	image(vm, &o);
	crc = crc32(0, o.p, o.len);
	c[0] = (uint8_t)(crc >> 24);
	c[1] = (uint8_t)(crc >> 16);
	c[2] = (uint8_t)(crc >> 8);
	c[3] = (uint8_t)crc;
	put(&o, c, 4);
	rc = ss_storage_blob_write(vm->store_copy ? JC_BLOB_HEAP_A : JC_BLOB_HEAP_B, o.p, o.len);
	SS_FREE(o.p);
	if (rc < 0) {
		SS_LOGP(SJCVM, LERROR, "heap image not written: %d\n", rc);
		return rc;
	}
	vm->store_copy ^= 1;
	vm->store_seq++;
	vm->dirty = false;
	return 0;
}

void jc_store_flush(struct jc_vm *vm)
{
	if (vm->dirty)
		jc_store_save(vm);
}

/* ------------------------------------------------------------------------
 * Loading
 * ---------------------------------------------------------------------- */

struct in {
	const uint8_t *p;
	size_t len, pos;
	bool bad;
};

static const uint8_t *take(struct in *i, size_t n)
{
	const uint8_t *p = i->p + i->pos;

	if (i->bad || n > i->len - i->pos) {
		i->bad = true;
		return NULL;
	}
	i->pos += n;
	return p;
}

static uint32_t get(struct in *i, int n)
{
	const uint8_t *p = take(i, (size_t)n);
	uint32_t v = 0;

	if (!p)
		return 0;
	while (n-- > 0)
		v = v << 8 | *p++;
	return v;
}

/* a valid image in a blob: its buffer and sequence number */
static uint8_t *read_image(uint32_t id, size_t *len, uint32_t *seq)
{
	long n = ss_storage_blob_size(id);
	uint8_t *b;
	uint32_t crc;

	if (n < 14)
		return NULL;
	b = SS_ALLOC_N((size_t)n);
	if (!b)
		return NULL;
	if (ss_storage_blob_read(id, 0, b, (size_t)n) < 0)
		goto bad;
	crc = (uint32_t)b[n - 4] << 24 | (uint32_t)b[n - 3] << 16 | (uint32_t)b[n - 2] << 8 | b[n - 1];
	if (memcmp(b, "JCVH", 4) || b[4] != VERSION || crc32(0, b, (size_t)n - 4) != crc)
		goto bad;
	*seq = (uint32_t)b[5] << 24 | (uint32_t)b[6] << 16 | (uint32_t)b[7] << 8 | b[8];
	*len = (size_t)n - 4;
	return b;
bad:
	SS_FREE(b);
	return NULL;
}

static int load_package(struct jc_vm *vm, struct in *in)
{
	uint8_t slot = (uint8_t)get(in, 1);
	uint32_t seq = get(in, 4), len = get(in, 4), crc = get(in, 4);
	uint16_t statics = (uint16_t)get(in, 2), refs = (uint16_t)get(in, 2);
	uint16_t res = (uint16_t)get(in, 2), res_arrays = (uint16_t)get(in, 2);
	struct jc_pkg *p;
	uint8_t *img;
	int rc;

	if (in->bad || slot < JC_API_SLOTS || slot >= JC_MAX_PACKAGES || vm->pkgs[slot].used)
		return -EINVAL;
	if (ss_storage_blob_size(JC_BLOB_PKG(slot)) != (long)len)
		return -ENOENT;
	img = SS_ALLOC_N(len);
	if (!img)
		return -ENOMEM;
	if (ss_storage_blob_read(JC_BLOB_PKG(slot), 0, img, len) < 0 || crc32(0, img, len) != crc) {
		SS_FREE(img);
		return -EIO;
	}
	rc = jc_link_package(vm, img, len, slot, false, &p);
	if (rc) {
		SS_FREE(img);
		return rc;
	}
	p->seq = seq;
	p->statics = statics;
	p->static_refs = refs;
	p->resources = res;
	p->resource_arrays = res_arrays;
	if (seq >= vm->next_seq)
		vm->next_seq = seq + 1;
	return 0;
}

static int load_objects(struct jc_vm *vm, struct in *in)
{
	unsigned int n = get(in, 2), i;

	for (i = 0; i < n && !in->bad; i++) {
		uint16_t h = (uint16_t)get(in, 2);
		struct jc_obj *o;
		size_t size;

		if (h == 0 || h >= JC_MAX_OBJECTS || vm->objs[h].type != JC_T_FREE)
			return -EINVAL;
		o = &vm->objs[h];
		o->type = (uint8_t)get(in, 1);
		o->mem = (uint8_t)get(in, 1);
		o->flags = (uint8_t)get(in, 1) & KEPT_FLAGS;
		o->ctx = (uint8_t)get(in, 1);
		o->cls = (uint16_t)get(in, 2);
		o->len = (uint16_t)get(in, 2);
		if (in->bad || o->type == JC_T_FREE || o->mem > JC_MEM_DESELECT)
			return -EINVAL;
		size = o->type == JC_T_INSTANCE ? 2u * o->len : jc_elem_size(o->type) * o->len;
		o->data = size ? SS_ALLOC_N(size) : NULL;
		if (size && !o->data)
			return -ENOMEM;
		if (size)
			memset(o->data, 0, size);
		if (o->mem == JC_MEM_PERSISTENT) {
			const uint8_t *d = take(in, size);

			if (!d)
				return -EINVAL;
			if (size)
				memcpy(o->data, d, size);
			vm->heap_used += size;
		} else {
			vm->transient_used += size;
		}
		vm->heap_used += 16;
	}
	return in->bad ? -EINVAL : 0;
}

int jc_store_load(struct jc_vm *vm)
{
	size_t la = 0, lb = 0;
	uint32_t sa = 0, sb = 0;
	uint8_t *a = read_image(JC_BLOB_HEAP_A, &la, &sa), *b = read_image(JC_BLOB_HEAP_B, &lb, &sb);
	struct in in = { 0 };
	unsigned int n, i;
	int rc = 0;

	if (!a && !b)
		return -ENOENT;
	if (a && (!b || (int32_t)(sa - sb) > 0)) {
		in.p = a;
		in.len = la;
		vm->store_copy = 0;
		vm->store_seq = sa;
	} else {
		in.p = b;
		in.len = lb;
		vm->store_copy = 1;
		vm->store_seq = sb;
	}
	in.pos = 9;
	n = get(&in, 1);
	for (i = 0; i < n && !rc; i++)
		rc = load_package(vm, &in);
	if (!rc) {
		n = get(&in, 1);
		for (i = 0; i < n && !in.bad; i++) {
			struct jc_applet *ap = &vm->applets[i];
			const uint8_t *aid;

			if (i >= JC_MAX_APPLETS) {
				rc = -E2BIG;
				break;
			}
			ap->aid_len = (uint8_t)get(&in, 1);
			aid = take(&in, ap->aid_len);
			if (!aid || ap->aid_len > 16) {
				rc = -EINVAL;
				break;
			}
			memcpy(ap->aid, aid, ap->aid_len);
			ap->obj = (jc_ref)get(&in, 2);
			ap->aid_obj = (jc_ref)get(&in, 2);
			ap->pkg_slot = (uint8_t)get(&in, 1);
			ap->used = !in.bad;
		}
	}
	if (!rc)
		rc = load_objects(vm, &in);
	SS_FREE(a);
	SS_FREE(b);
	if (rc)
		SS_LOGP(SJCVM, LERROR, "heap image not loaded: %d\n", rc);
	vm->dirty = false;
	return rc;
}
