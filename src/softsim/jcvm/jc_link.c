/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Packages and classes: the API packages from their token tables and the
 * loaded CAP files (JCVM specification 4.3 token-based linking, 6.7 to 6.13),
 * the references of the constant pool, the virtual and interface method
 * resolution of 7.5.54.1 and 7.5.57.1 (with the token mapping of CAP
 * format 2.3) and the static field images of 6.11.
 *
 * The package slots 0 .. JC_API_SLOTS - 1 hold the API packages in the order
 * of jc_api_packages (never reordered: class ids are kept in storage), the
 * loaded packages follow. A class id is slot << 8 | index; an API class's
 * index is its class token, a loaded class's its position in the Class
 * Component.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "jcvm_i.h"

static uint16_t u2(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

/* ------------------------------------------------------------------------
 * Lookup
 * ---------------------------------------------------------------------- */

struct jc_pkg *jc_pkg_find(struct jc_vm *vm, const uint8_t *aid, size_t aid_len)
{
	unsigned int i;

	for (i = 0; i < JC_MAX_PACKAGES; i++) {
		struct jc_pkg *p = &vm->pkgs[i];

		if (p->used && p->aid_len == aid_len && !memcmp(p->aid, aid, aid_len))
			return p;
	}
	return NULL;
}

struct jc_class *jc_class_by_id(struct jc_vm *vm, uint16_t id)
{
	unsigned int slot = id >> 8, idx = id & 0xFF;

	if (slot >= JC_MAX_PACKAGES || !vm->pkgs[slot].used || idx >= vm->pkgs[slot].n_classes)
		return NULL;
	return &vm->pkgs[slot].classes[idx];
}

struct jc_class *jc_api_class(struct jc_vm *vm, const char *name)
{
	unsigned int s, i;

	for (s = 0; s < vm->n_api; s++) {
		struct jc_pkg *p = &vm->pkgs[s];

		for (i = 0; i < p->n_classes; i++)
			if (p->classes[i].nat && !strcmp(p->classes[i].nat->api->name, name))
				return &p->classes[i];
	}
	return NULL;
}

/* A loaded package's class by its class token (Export Component) */
static const uint8_t *export_class(const struct jc_pkg *p, uint8_t token)
{
	const struct jc_comp *e = &p->cap.comp[JC_COMP_EXPORT];
	uint32_t pos = 0;
	unsigned int i, n;
	bool ext = p->cap.flags & JC_CAP_ACC_EXTENDED;

	if (!e->info || e->len < 1)
		return NULL;
	if (ext) {
		/* package count (one package), then the class count */
		pos = 1;
		if (e->len < 2)
			return NULL;
	}
	n = e->info[pos++];
	for (i = 0; i < n; i++) {
		const uint8_t *c = e->info + pos;
		uint32_t size;

		if (pos + 4 > e->len)
			return NULL;
		size = 4 + 2 * c[2] + (ext ? 3 : 2) * c[3];
		if (pos + size > e->len)
			return NULL;
		if (i == token)
			return c;
		pos += size;
	}
	return NULL;
}

static struct jc_class *class_at(struct jc_pkg *p, uint16_t offset)
{
	unsigned int lo = 0, hi = p->n_classes;

	while (lo < hi) {
		unsigned int mid = (lo + hi) / 2;

		if (p->classes[mid].offset == offset)
			return &p->classes[mid];
		if (p->classes[mid].offset < offset)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static struct jc_class *class_by_token(struct jc_pkg *p, uint8_t token)
{
	const uint8_t *e;

	if (p->api)
		return token < p->n_classes ? &p->classes[token] : NULL;
	e = export_class(p, token);
	return e ? class_at(p, u2(e)) : NULL;
}

struct jc_class *jc_class_ref(struct jc_vm *vm, struct jc_pkg *pkg, uint16_t ref)
{
	(void)vm;
	if (ref & 0x8000) {
		unsigned int pt = (ref >> 8) & 0x7F;

		if (pt >= pkg->n_imports)
			return NULL;
		return class_by_token(pkg->imports[pt], ref & 0xFF);
	}
	return class_at(pkg, ref);
}

const uint8_t *jc_cp_entry(const struct jc_pkg *pkg, uint16_t i)
{
	const struct jc_comp *c = &pkg->cap.comp[JC_COMP_CONSTANT_POOL];

	if (!c->info || c->len < 2 || i >= u2(c->info) || 2u + 4u * (i + 1u) > c->len)
		return NULL;
	return c->info + 2 + 4 * i;
}

/* ------------------------------------------------------------------------
 * Class relations
 * ---------------------------------------------------------------------- */

bool jc_class_is_subclass(const struct jc_class *c, const struct jc_class *of)
{
	for (; c; c = c->super)
		if (c == of)
			return true;
	return false;
}

static bool iface_extends(const struct jc_class *i, const struct jc_class *of)
{
	unsigned int k;

	if (i == of)
		return true;
	for (k = 0; k < i->n_ifaces; k++)
		if (i->ifaces[k].iface == of)
			return true;
	return false;
}

bool jc_class_implements(const struct jc_class *c, const struct jc_class *iface)
{
	unsigned int k;

	for (; c; c = c->super)
		for (k = 0; k < c->n_ifaces; k++)
			if (iface_extends(c->ifaces[k].iface, iface))
				return true;
	return false;
}

bool jc_class_assignable(const struct jc_class *c, const struct jc_class *t)
{
	if (t->flags & JC_CLASS_INTERFACE) {
		if (c->flags & JC_CLASS_INTERFACE)
			return iface_extends(c, t);
		return jc_class_implements(c, t);
	}
	if (c->flags & JC_CLASS_INTERFACE)
		/* only Object (the root) */
		return t->super == NULL;
	return jc_class_is_subclass(c, t);
}

/* ------------------------------------------------------------------------
 * Methods
 * ---------------------------------------------------------------------- */

int jc_method_info(const struct jc_target *t, struct jc_method_info *mi)
{
	const struct jc_cap *cap = &t->pkg->cap;
	const uint8_t *b, *h;
	uint32_t blen;

	if (t->block >= cap->n_blocks)
		return -EINVAL;
	b = cap->block[t->block];
	blen = cap->block_len[t->block];
	if ((uint32_t)t->offset + 2 > blen)
		return -EINVAL;
	h = b + t->offset;
	mi->flags = h[0] >> 4;
	if (mi->flags & 0x8) {
		if ((uint32_t)t->offset + 4 > blen)
			return -EINVAL;
		mi->max_stack = h[1];
		mi->nargs = h[2];
		mi->max_locals = h[3];
		mi->code = h + 4;
	} else {
		mi->max_stack = h[0] & 0x0F;
		mi->nargs = h[1] >> 4;
		mi->max_locals = h[1] & 0x0F;
		mi->code = h + 2;
	}
	return 0;
}

/* a method table entry of a loaded class: u2 offset, or block and u2
 * offset in the extended format; false for 0xFFFF */
static bool table_entry(const struct jc_class *c, const uint8_t *tab, unsigned int i, struct jc_target *out)
{
	if (c->pkg->cap.flags & JC_CAP_ACC_EXTENDED) {
		const uint8_t *e = tab + 3 * i;

		if (u2(e + 1) == 0xFFFF)
			return false;
		out->block = e[0];
		out->offset = u2(e + 1);
	} else {
		if (u2(tab + 2 * i) == 0xFFFF)
			return false;
		out->block = 0;
		out->offset = u2(tab + 2 * i);
	}
	out->pkg = c->pkg;
	out->fn = NULL;
	out->cls = (struct jc_class *)c;
	return true;
}

/* public tokens of the classes of CAP format 2.2 and before are kept by
 * their subclasses (6.9.2.7) */
static int up_token(const struct jc_class *c, int t)
{
	unsigned int inherited;

	if (t < 0 || !c->super)
		return -1;
	if (c->tokmap)
		return t < c->tokmap_len && c->tokmap[t] != 0xFF ? c->tokmap[t] : -1;
	inherited = c->super->nat    ? c->super->nat->api->vt_count :
		    c->super->tokmap ? c->super->cap22_count :
				       (unsigned int)(c->super->pub_base + c->super->pub_count);
	return (unsigned int)t < inherited ? t : -1;
}

static int down_token(const struct jc_class *c, int t_super)
{
	unsigned int i;

	if (t_super < 0)
		return -1;
	if (!c->tokmap)
		return t_super;
	for (i = 0; i < c->tokmap_len; i++)
		if (c->tokmap[i] == t_super)
			return (int)i;
	return -1;
}

static int find_virtual(struct jc_class *c, int t, struct jc_target *out)
{
	for (; c && t >= 0; t = up_token(c, t), c = c->super) {
		if (c->nat) {
			const struct jc_native_class *n = c->nat;

			if (t < n->api->vt_count && n->vt[t]) {
				memset(out, 0, sizeof(*out));
				out->fn = n->vt[t];
				out->nargs = n->vt_nargs[t];
				out->nret = n->vt_nret[t];
				out->cls = c;
				return 0;
			}
			continue;
		}
		if (t >= c->pub_base && t < c->pub_base + c->pub_count &&
		    table_entry(c, c->pub_tab, (unsigned int)(t - c->pub_base), out))
			return 0;
	}
	return -ENOENT;
}

int jc_resolve_virtual(struct jc_vm *vm, struct jc_class *c, struct jc_class *c1, uint8_t token, struct jc_target *out)
{
	struct jc_class *chain[32];
	int n = 0, t;

	(void)vm;
	if (token & 0x80) {
		/* package-visible: classes of the same package */
		t = token & 0x7F;
		for (; c; c = c->super) {
			if (c->pkg != c1->pkg || c->nat)
				continue;
			if (t >= c->pkg_base && t < c->pkg_base + c->pkg_count &&
			    table_entry(c, c->pkg_tab, (unsigned int)(t - c->pkg_base), out))
				return 0;
		}
		return -ENOENT;
	}
	/* the token in c that denotes token of c1 */
	for (struct jc_class *x = c; x && x != c1; x = x->super) {
		if (n == (int)(sizeof(chain) / sizeof(chain[0])))
			return -ENOENT;
		chain[n++] = x;
	}
	t = token;
	while (n > 0)
		t = down_token(chain[--n], t);
	return find_virtual(c, t, out);
}

int jc_resolve_interface(struct jc_vm *vm, struct jc_class *c, struct jc_class *iface, uint8_t token,
			 struct jc_target *out)
{
	struct jc_class *x;
	unsigned int k;

	for (x = c; x; x = x->super) {
		for (k = 0; k < x->n_ifaces; k++) {
			const struct jc_iface_impl *im = &x->ifaces[k];

			if (im->iface != iface)
				continue;
			if (token >= im->count)
				return -ENOENT;
			return jc_resolve_virtual(vm, c, x, im->index[token], out);
		}
	}
	return -ENOENT;
}

static int api_static(struct jc_class *c, uint8_t token, struct jc_target *out)
{
	const struct jc_native_class *n = c->nat;

	if (!n || token >= n->api->st_count || !n->st[token])
		return -ENOENT;
	memset(out, 0, sizeof(*out));
	out->fn = n->st[token];
	out->nargs = n->st_nargs[token];
	out->nret = n->st_nret[token];
	out->cls = c;
	return 0;
}

int jc_resolve_static_cp(struct jc_vm *vm, struct jc_pkg *pkg, const uint8_t *cpe, struct jc_target *out)
{
	(void)vm;
	if (cpe[1] & 0x80) {
		unsigned int pt = cpe[1] & 0x7F;
		struct jc_pkg *p;
		struct jc_class *c;
		const uint8_t *e;

		if (pt >= pkg->n_imports)
			return -ENOENT;
		p = pkg->imports[pt];
		c = class_by_token(p, cpe[2]);
		if (!c)
			return -ENOENT;
		if (p->api)
			return api_static(c, cpe[3], out);
		e = export_class(p, cpe[2]);
		if (!e || cpe[3] >= e[3])
			return -ENOENT;
		memset(out, 0, sizeof(*out));
		out->pkg = p;
		if (p->cap.flags & JC_CAP_ACC_EXTENDED) {
			const uint8_t *m = e + 4 + 2 * e[2] + 3 * cpe[3];

			out->block = m[0];
			out->offset = u2(m + 1);
		} else {
			out->offset = u2(e + 4 + 2 * e[2] + 2 * cpe[3]);
		}
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->pkg = pkg;
	out->block = cpe[1];
	out->offset = u2(cpe + 2);
	return 0;
}

int jc_api_static(struct jc_vm *vm, const char *cls, const char *sig, struct jc_target *out)
{
	struct jc_class *c = jc_api_class(vm, cls);
	unsigned int i;

	if (!c)
		return -ENOENT;
	for (i = 0; i < c->nat->api->n_methods; i++) {
		const struct jc_api_method *m = &c->nat->api->methods[i];

		if (m->is_static && !strcmp(m->sig, sig))
			return api_static(c, m->token, out);
	}
	return -ENOENT;
}

/* ------------------------------------------------------------------------
 * API packages
 * ---------------------------------------------------------------------- */

int jc_link_api(struct jc_vm *vm)
{
	unsigned int s, i;

	for (s = 0; s < jc_api_package_count; s++) {
		const struct jc_api_package *ap = &jc_api_packages[s];
		struct jc_pkg *p = &vm->pkgs[s];

		memset(p, 0, sizeof(*p));
		p->used = true;
		p->api = true;
		p->slot = (uint8_t)s;
		p->api_pkg = ap;
		memcpy(p->aid, ap->aid, ap->aid_len);
		p->aid_len = ap->aid_len;
		p->major = ap->major;
		p->minor = ap->minor;
		p->ctx = JC_CTX_JCRE;
		p->n_classes = ap->count;
		p->classes = JC_ALLOC(struct jc_class, ap->count);
		if (!p->classes)
			return -ENOMEM;
		memset(p->classes, 0, sizeof(struct jc_class) * ap->count);
	}
	vm->n_api = (uint8_t)jc_api_package_count;
	/* classes, then their superclasses and interfaces */
	for (s = 0; s < vm->n_api; s++) {
		struct jc_pkg *p = &vm->pkgs[s];

		for (i = 0; i < p->n_classes; i++) {
			const struct jc_api_class *ac = &jc_api_classes[p->api_pkg->first + i];
			struct jc_class *c = &p->classes[i];

			c->pkg = p;
			c->id = (uint16_t)(s << 8 | i);
			c->token = ac->token;
			c->offset = 0xFFFF;
			c->flags = JC_CLASS_API;
			if (ac->flags & JC_API_ACC_INTERFACE)
				c->flags |= JC_CLASS_INTERFACE;
			if (ac->flags & JC_API_ACC_SHAREABLE)
				c->flags |= JC_CLASS_SHAREABLE;
			if (ac->flags & JC_API_ACC_ABSTRACT)
				c->flags |= JC_CLASS_ABSTRACT;
			c->first_ref = 0xFF;
		}
	}
	return 0;
}

/* the runtime class of an entry of jc_api_classes */
struct jc_class *jc_api_class_at(struct jc_vm *vm, unsigned int idx)
{
	const struct jc_api_class *ac = &jc_api_classes[idx];

	return &vm->pkgs[ac->pkg].classes[ac->token];
}

/* ------------------------------------------------------------------------
 * Loaded packages
 * ---------------------------------------------------------------------- */

/* walk the Class Component: count the classes and interfaces (mode 0),
 * note their offsets (1), link them (2) */
static int walk_classes(struct jc_vm *vm, struct jc_pkg *p, int mode)
{
	bool fill = mode == 2;
	const struct jc_comp *cc = &p->cap.comp[JC_COMP_CLASS];
	const uint8_t *d = cc->info;
	uint32_t len = cc->len, pos = 0;
	bool ext = p->cap.flags & JC_CAP_ACC_EXTENDED;
	unsigned int n = 0;

	if (p->cap.format_minor >= 2) {
		if (len < 2 || 2u + u2(d) > len)
			return -EINVAL;
		pos = 2 + u2(d);
		p->sig_pool = d + 2;
		p->sig_len = u2(d);
	}
	while (pos < len) {
		uint8_t flags = d[pos] >> 4, count = d[pos] & 0x0F;
		uint32_t start = pos;
		struct jc_class *c = fill ? &p->classes[n] : NULL;
		unsigned int k;

		pos++;
		if (flags & JC_CLASS_INTERFACE) {
			if (pos + 2u * count > len)
				return -EINVAL;
			if (c) {
				c->ifaces = count ? JC_ALLOC(struct jc_iface_impl, count) : NULL;
				if (count && !c->ifaces)
					return -ENOMEM;
				c->n_ifaces = count;
				for (k = 0; k < count; k++) {
					c->ifaces[k].iface = jc_class_ref(vm, p, u2(d + pos + 2 * k));
					c->ifaces[k].count = 0;
					c->ifaces[k].index = NULL;
					if (!c->ifaces[k].iface)
						return -ENOENT;
				}
			}
			pos += 2u * count;
			if (flags & JC_CLASS_REMOTE) {
				if (pos >= len || pos + 1u + d[pos] > len)
					return -EINVAL;
				if (c)
					c->remote = d + pos;
				pos += 1u + d[pos];
			}
		} else {
			unsigned int esz = ext ? 3 : 2, pubc, pkgc;

			if (pos + 9 > len)
				return -EINVAL;
			pubc = d[pos + 6];
			pkgc = d[pos + 8];
			if (c) {
				uint16_t sref = u2(d + pos);

				c->super = sref == 0xFFFF ? NULL : jc_class_ref(vm, p, sref);
				if (sref != 0xFFFF && (!c->super || (c->super->flags & JC_CLASS_INTERFACE)))
					return -ENOENT;
				c->own_cells = d[pos + 2];
				c->cells = (uint16_t)((c->super ? c->super->cells : 0) + c->own_cells);
				c->first_ref = d[pos + 3];
				c->ref_count = d[pos + 4];
				c->pub_base = d[pos + 5];
				c->pub_count = (uint8_t)pubc;
				c->pkg_base = d[pos + 7];
				c->pkg_count = (uint8_t)pkgc;
				c->pub_tab = d + pos + 9;
				c->pkg_tab = d + pos + 9 + esz * pubc;
			}
			pos += 9 + esz * (pubc + pkgc);
			if (pos > len)
				return -EINVAL;
			if (c) {
				c->ifaces = count ? JC_ALLOC(struct jc_iface_impl, count) : NULL;
				if (count && !c->ifaces)
					return -ENOMEM;
				c->n_ifaces = count;
			}
			for (k = 0; k < count; k++) {
				if (pos + 3 > len || pos + 3 + d[pos + 2] > len)
					return -EINVAL;
				if (c) {
					c->ifaces[k].iface = jc_class_ref(vm, p, u2(d + pos));
					c->ifaces[k].count = d[pos + 2];
					c->ifaces[k].index = d + pos + 3;
					if (!c->ifaces[k].iface)
						return -ENOENT;
				}
				pos += 3u + d[pos + 2];
			}
			if (flags & JC_CLASS_REMOTE) {
				/* remote_interface_info */
				unsigned int rm;

				if (pos >= len)
					return -EINVAL;
				if (c)
					c->remote = d + pos;
				rm = d[pos];
				pos += 1 + 5 * rm;
				if (pos >= len)
					return -EINVAL;
				pos += 1u + d[pos];
				if (pos >= len)
					return -EINVAL;
				pos += 1u + d[pos];
				if (pos >= len)
					return -EINVAL;
				pos += 1u + 2u * d[pos];
			}
			if (p->cap.format_minor >= 3) {
				unsigned int pmc = (unsigned int)d[start + 6] + pubc;

				if (pos + pmc + 1 > len)
					return -EINVAL;
				if (c) {
					c->tokmap = d + pos;
					c->tokmap_len = (uint8_t)pmc;
					c->cap22_count = d[pos + pmc];
				}
				pos += pmc + 1;
			}
		}
		if (pos > len)
			return -EINVAL;
		if (mode == 1)
			p->classes[n].offset = (uint16_t)start;
		if (c) {
			c->pkg = p;
			c->offset = (uint16_t)start;
			c->id = (uint16_t)(p->slot << 8 | n);
			c->flags = flags & (JC_CLASS_INTERFACE | JC_CLASS_SHAREABLE | JC_CLASS_REMOTE);
			c->token = 0xFF;
		}
		if (++n > 255)
			return -E2BIG;
	}
	if (mode == 0)
		p->n_classes = (uint16_t)n;
	return 0;
}

static int link_imports(struct jc_vm *vm, struct jc_pkg *p)
{
	const struct jc_comp *ic = &p->cap.comp[JC_COMP_IMPORT];
	uint32_t pos = 1;
	unsigned int i, n;

	if (ic->len < 1)
		return -EINVAL;
	n = ic->info[0];
	if (n > 128)
		return -EINVAL;
	for (i = 0; i < n; i++) {
		const uint8_t *e = ic->info + pos;
		struct jc_pkg *q;

		if (pos + 3 > ic->len || pos + 3 + e[2] > ic->len)
			return -EINVAL;
		q = jc_pkg_find(vm, e + 3, e[2]);
		/* the same major version, a minor version not above ours */
		if (!q || q->major != e[1] || q->minor < e[0]) {
			SS_LOGP(SJCVM, LERROR, "import %s %u.%u not on the card\n", ss_hexdump(e + 3, e[2]), e[1],
				e[0]);
			return -ENOENT;
		}
		p->imports[i] = q;
		pos += 3u + e[2];
	}
	p->n_imports = (uint8_t)n;
	return 0;
}

static int link_applets(struct jc_pkg *p)
{
	const struct jc_comp *ac = &p->cap.comp[JC_COMP_APPLET];
	bool ext = p->cap.flags & JC_CAP_ACC_EXTENDED;
	uint32_t pos = 1;
	unsigned int i, n;

	if (!ac->info)
		return 0;
	if (ac->len < 1)
		return -EINVAL;
	n = ac->info[0];
	if (n > sizeof(p->applets) / sizeof(p->applets[0]))
		return -E2BIG;
	for (i = 0; i < n; i++) {
		const uint8_t *e = ac->info + pos;
		struct jc_applet_def *a = &p->applets[i];
		unsigned int l;

		if (pos + 1 > ac->len)
			return -EINVAL;
		l = e[0];
		if (l < 5 || l > 16 || pos + 1 + l + (ext ? 3 : 2) > ac->len)
			return -EINVAL;
		memcpy(a->aid, e + 1, l);
		a->aid_len = (uint8_t)l;
		if (ext) {
			a->block = e[1 + l];
			a->install_offset = u2(e + 2 + l);
		} else {
			a->block = 0;
			a->install_offset = u2(e + 1 + l);
		}
		pos += 1 + l + (ext ? 3 : 2);
	}
	p->n_applets = (uint8_t)n;
	return 0;
}

/* The static field image (6.11): references, default values, non-default
 * values; the arrays of <clinit> are created */
static int init_statics(struct jc_vm *vm, struct jc_pkg *p)
{
	const struct jc_comp *sc = &p->cap.comp[JC_COMP_STATIC_FIELD];
	const uint8_t *d = sc->info;
	uint32_t pos;
	uint16_t image, refs, ainit, defc, ndefc, i;
	struct jc_obj *o;

	if (sc->len < 6)
		return -EINVAL;
	image = u2(d);
	refs = u2(d + 2);
	ainit = u2(d + 4);
	if (2u * refs > image)
		return -EINVAL;
	p->static_refs = refs;
	p->statics = jc_new_array(vm, JC_T_BYTE, image, 0, JC_MEM_PERSISTENT, JC_CTX_JCRE);
	if (!p->statics)
		return -ENOMEM;
	o = jc_obj(vm, p->statics);
	o->type = JC_T_STATICS;
	pos = 6;
	for (i = 0; i < ainit; i++) {
		uint8_t type;
		uint16_t count, n;
		size_t es;
		jc_ref a;
		struct jc_obj *ao;

		if (pos + 3 > sc->len)
			return -EINVAL;
		type = d[pos];
		count = u2(d + pos + 1);
		if (type < 2 || type > 5 || pos + 3u + count > sc->len)
			return -EINVAL;
		type = (uint8_t)(type + 8);
		es = jc_elem_size(type);
		n = (uint16_t)(count / es);
		a = jc_new_array(vm, type, n, 0, JC_MEM_PERSISTENT, p->ctx);
		if (!a)
			return -ENOMEM;
		ao = jc_obj(vm, a);
		memcpy(ao->data, d + pos + 3, (size_t)n * es);
		jc_put_short(o->data + 2 * i, (int16_t)a);
		pos += 3u + count;
	}
	if (pos + 4 > sc->len)
		return -EINVAL;
	defc = u2(d + pos);
	ndefc = u2(d + pos + 2);
	pos += 4;
	if ((uint32_t)2 * refs + defc + ndefc != image || pos + ndefc > sc->len)
		return -EINVAL;
	if (ndefc)
		memcpy(o->data + 2 * refs + defc, d + pos, ndefc);
	return 0;
}

static void free_classes(struct jc_pkg *p)
{
	unsigned int i;

	if (!p->classes)
		return;
	for (i = 0; i < p->n_classes; i++)
		SS_FREE(p->classes[i].ifaces);
	SS_FREE(p->classes);
	p->classes = NULL;
}

int jc_link_package(struct jc_vm *vm, uint8_t *image, size_t len, uint8_t slot, bool fresh, struct jc_pkg **out)
{
	struct jc_pkg *p = &vm->pkgs[slot];
	int rc;

	memset(p, 0, sizeof(*p));
	p->image = image;
	p->image_len = len;
	p->slot = slot;
	p->ctx = (uint8_t)(slot - JC_API_SLOTS + 1);
	rc = jc_cap_parse(&p->cap, image, len);
	if (rc)
		goto fail;
	memcpy(p->aid, p->cap.aid, p->cap.aid_len);
	p->aid_len = p->cap.aid_len;
	p->major = p->cap.major;
	p->minor = p->cap.minor;
	p->uses_int = p->cap.flags & JC_CAP_ACC_INT;
	if (fresh && jc_pkg_find(vm, p->aid, p->aid_len)) {
		rc = -EEXIST;
		goto fail;
	}
	rc = link_imports(vm, p);
	if (rc)
		goto fail;
	rc = walk_classes(vm, p, 0);
	if (rc)
		goto fail;
	p->classes = p->n_classes ? JC_ALLOC(struct jc_class, p->n_classes) : NULL;
	if (p->n_classes && !p->classes) {
		rc = -ENOMEM;
		goto fail;
	}
	if (p->classes)
		memset(p->classes, 0, sizeof(struct jc_class) * p->n_classes);

	/* used for references inside the package while its classes are made */
	p->used = true;
	rc = walk_classes(vm, p, 1);
	if (!rc)
		rc = walk_classes(vm, p, 2);
	if (rc)
		goto fail;
	rc = link_applets(p);
	if (rc)
		goto fail;
	if (fresh) {
		rc = init_statics(vm, p);
		if (rc)
			goto fail;
	}
	*out = p;
	return 0;
fail:
	SS_LOGP(SJCVM, LERROR, "CAP file not linked: %d\n", rc);
	free_classes(p);
	p->used = false;
	p->image = NULL;
	return rc;
}

void jc_unlink_package(struct jc_vm *vm, struct jc_pkg *p)
{
	(void)vm;
	free_classes(p);
	SS_FREE(p->image);
	memset(p, 0, sizeof(*p));
}
