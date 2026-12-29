/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The API methods implemented in C, bound by name to the tokens of the API
 * classes (jc_api_tables.c), and the classes of the runtime that are not
 * part of the API (implementations of API interfaces, as OwnerPINBuilder's
 * PINs), kept in the package slot JC_HIDDEN_SLOT. Classes of that package are
 * reached through their interfaces and Object only, so their virtual method
 * tokens are ours.
 *
 * The number of argument words and result words of each method follows
 * from its descriptor; abstract methods get them too, for the invocations
 * that resolve them.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include "jcvm_i.h"

static const struct jc_native *const tables[] = { jc_natives_lang,    jc_natives_framework, jc_natives_apdu,
						  jc_natives_service, jc_natives_keys,	    jc_natives_engines,
						  jc_natives_cipher,  jc_natives_sign,	    jc_natives_uicc,
						  jc_natives_toolkit, jc_natives_gp,	    jc_natives_usim,
						  jc_natives_x,	      jc_natives_tlv,	    jc_natives_string };

/* the classes of the runtime: append only (their ids are in storage) */
static const struct jc_hidden_def *const hidden[] = {
	&jc_hidden_pinx,
	&jc_hidden_pinx_pre,
	/* javacard.security and javacardx.crypto */
	&jc_hidden_keydes,
	&jc_hidden_keyaes,
	&jc_hidden_keyseed,
	&jc_hidden_keyhmac,
	&jc_hidden_keygeneric,
	&jc_hidden_keyrsapublic,
	&jc_hidden_keyrsaprivate,
	&jc_hidden_keyrsacrt,
	&jc_hidden_keydsapublic,
	&jc_hidden_keydsaprivate,
	&jc_hidden_keydhpublic,
	&jc_hidden_keydhprivate,
	&jc_hidden_keyecpublic,
	&jc_hidden_keyecprivate,
	&jc_hidden_keyecparams,
	&jc_hidden_keyxecpublic,
	&jc_hidden_keyxecprivate,
	&jc_hidden_md,
	&jc_hidden_imd,
	&jc_hidden_rd,
	&jc_hidden_ck,
	&jc_hidden_cipher,
	&jc_hidden_aead,
	&jc_hidden_ka,
	&jc_hidden_sig,
	&jc_hidden_keysm4,
	&jc_hidden_fileview,
	&jc_hidden_adminfileview,
	&jc_hidden_tkedit,
	&jc_hidden_tkberedit,
	&jc_hidden_tkpro,
	&jc_hidden_tkprsp,
	&jc_hidden_tkenv,
	&jc_hidden_tkenvrsp,
	&jc_hidden_tkreg,
	&jc_hidden_tktcap,
	&jc_hidden_gpreg,
	&jc_hidden_gpsc,
	&jc_hidden_gpcvm,
	&jc_hidden_gpopen,
	&jc_hidden_geoloc,
	&jc_hidden_geoinfo,
	&jc_hidden_simview,
	&jc_hidden_gphttp,
};

#define N_HIDDEN (sizeof(hidden) / sizeof(hidden[0]))

/* their jc_api_class form, made at binding */
static struct jc_api_class hidden_api[N_HIDDEN];
static uint16_t hidden_ifaces[N_HIDDEN][4];

static int api_index(const char *name)
{
	unsigned int i;

	for (i = 0; i < jc_api_class_count; i++)
		if (!strcmp(jc_api_classes[i].name, name))
			return (int)i;
	return -1;
}

static int make_hidden(unsigned int i)
{
	const struct jc_hidden_def *d = hidden[i];
	struct jc_api_class *a = &hidden_api[i];
	unsigned int k;
	int x;

	memset(a, 0, sizeof(*a));
	a->name = d->name;
	a->pkg = JC_HIDDEN_SLOT;
	a->token = (uint8_t)i;
	a->flags = JC_API_ACC_PUBLIC | JC_API_ACC_FINAL;
	x = api_index(d->super);
	if (x < 0)
		return -ENOENT;
	a->super = (int16_t)x;
	a->vt_count = d->vt_count;
	a->n_methods = d->n_methods;
	a->methods = d->methods;
	for (k = 0; k < 4 && d->ifaces[k]; k++) {
		x = api_index(d->ifaces[k]);
		if (x < 0)
			return -ENOENT;
		hidden_ifaces[i][k] = (uint16_t)x;
	}
	a->n_ifaces = (uint8_t)k;
	a->ifaces = hidden_ifaces[i];
	return 0;
}

/* words of one type in a descriptor at *p; advances *p, -1 if malformed */
static int type_words(const char **p)
{
	const char *s = *p;
	int w;

	switch (*s) {
	case 'V':
		w = 0;
		break;
	case 'I':
		w = 2;
		break;
	case 'Z':
	case 'B':
	case 'S':
	case 'C':
		w = 1;
		break;
	case 'L':
		s = strchr(s, ';');
		if (!s)
			return -1;
		w = 1;
		break;
	case '[':
		while (*s == '[')
			s++;
		if (*s == 'L') {
			s = strchr(s, ';');
			if (!s)
				return -1;
		}
		w = 1;
		break;
	default:
		return -1;
	}
	*p = s + 1;
	return w;
}

/* argument and result words of a method "name(args)ret" */
static int sig_words(const char *sig, bool is_static, uint8_t *nargs, uint8_t *nret)
{
	const char *p = strchr(sig, '(');
	int n = is_static ? 0 : 1, w;

	if (!p)
		return -1;
	p++;
	while (*p && *p != ')') {
		w = type_words(&p);
		if (w < 0)
			return -1;
		n += w;
	}
	if (*p != ')')
		return -1;
	p++;
	w = type_words(&p);
	if (w < 0)
		return -1;
	*nargs = (uint8_t)n;
	*nret = (uint8_t)w;
	return 0;
}

/* a class name of a table, or a prefix ending in '*' for several classes
 * of the runtime */
static bool class_matches(const char *pattern, const char *cls)
{
	size_t n = strlen(pattern);

	if (n && pattern[n - 1] == '*')
		return !strncmp(pattern, cls, n - 1);
	return !strcmp(pattern, cls);
}

static const struct jc_native *find_native(const char *cls, const char *sig)
{
	unsigned int t;

	for (t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
		const struct jc_native *n;

		for (n = tables[t]; n->cls; n++)
			if (class_matches(n->cls, cls) &&
			    ((!sig && !n->sig) || (sig && n->sig && !strcmp(n->sig, sig))))
				return n;
	}
	return NULL;
}

static struct jc_class *class_of_api(struct jc_vm *vm, int idx)
{
	return idx < 0 ? NULL : jc_api_class_at(vm, (unsigned int)idx);
}

static int bind_class(struct jc_class *c, const struct jc_api_class *ac)
{
	struct jc_native_class *n = JC_ALLOC(struct jc_native_class, 1);
	const struct jc_native *st;
	unsigned int i;
	size_t vt = ac->vt_count, stc = ac->st_count;

	if (!n)
		return -ENOMEM;
	memset(n, 0, sizeof(*n));
	n->api = ac;
	n->vt = vt ? JC_ALLOC(jc_native_fn, vt) : NULL;
	n->vt_nargs = vt ? JC_ALLOC(uint8_t, 2 * vt) : NULL;
	n->st = stc ? JC_ALLOC(jc_native_fn, stc) : NULL;
	n->st_nargs = stc ? JC_ALLOC(uint8_t, 2 * stc) : NULL;
	if ((vt && (!n->vt || !n->vt_nargs)) || (stc && (!n->st || !n->st_nargs)))
		return -ENOMEM;
	if (vt) {
		memset(n->vt, 0, sizeof(jc_native_fn) * vt);
		memset(n->vt_nargs, 0, 2 * vt);
		n->vt_nret = n->vt_nargs + vt;
	}
	if (stc) {
		memset(n->st, 0, sizeof(jc_native_fn) * stc);
		memset(n->st_nargs, 0, 2 * stc);
		n->st_nret = n->st_nargs + stc;
	}
	for (i = 0; i < ac->n_methods; i++) {
		const struct jc_api_method *m = &ac->methods[i];
		const struct jc_native *nat = find_native(ac->name, m->sig);
		uint8_t na, nr;

		/* a constructor is a static method token with this */
		if (sig_words(m->sig, m->is_static && strncmp(m->sig, "<init>", 6), &na, &nr) < 0)
			return -EINVAL;
		if (m->is_static) {
			n->st_nargs[m->token] = na;
			n->st_nret[m->token] = nr;
			n->st[m->token] = nat ? nat->fn : NULL;
		} else {
			n->vt_nargs[m->token] = na;
			n->vt_nret[m->token] = nr;
			n->vt[m->token] = nat ? nat->fn : NULL;
		}
	}
	st = find_native(ac->name, NULL);
	if (st) {
		n->cells = st->cells;
		n->ref_first = st->ref_first;
		n->ref_count = st->ref_count;
		n->no_new = st->fn != NULL;
	}
	c->nat = n;
	return 0;
}

/* inherited virtual methods of the API superclasses: a token without a
 * method of its own is the superclass's (they are listed in the export
 * file with the same token) */

static int cells_of(struct jc_class *c)
{
	if (c->cells || !c->nat)
		return c->cells;
	c->cells = (uint16_t)((c->super ? cells_of(c->super) : 0) + c->nat->cells);
	c->own_cells = c->nat->cells;
	return c->cells;
}

/* the virtual token of a method signature in an API class's hierarchy */
static int vtoken_of(const struct jc_class *c, const char *sig)
{
	for (; c; c = c->super) {
		const struct jc_api_class *ac = c->nat->api;
		unsigned int i;

		for (i = 0; i < ac->n_methods; i++)
			if (!ac->methods[i].is_static && !strcmp(ac->methods[i].sig, sig))
				return ac->methods[i].token;
	}
	return -1;
}

static int bind_ifaces(struct jc_vm *vm, struct jc_class *c, const struct jc_api_class *ac)
{
	unsigned int k, i;

	if (!ac->n_ifaces)
		return 0;
	c->ifaces = JC_ALLOC(struct jc_iface_impl, ac->n_ifaces);
	if (!c->ifaces)
		return -ENOMEM;
	c->n_ifaces = ac->n_ifaces;
	for (k = 0; k < ac->n_ifaces; k++) {
		struct jc_iface_impl *im = &c->ifaces[k];
		const struct jc_api_class *ia = &jc_api_classes[ac->ifaces[k]];
		uint8_t *index;

		im->iface = class_of_api(vm, ac->ifaces[k]);
		im->count = 0;
		im->index = NULL;
		if (c->flags & JC_CLASS_INTERFACE)
			continue;
		im->count = ia->vt_count;
		index = im->count ? JC_ALLOC(uint8_t, im->count) : NULL;
		if (im->count && !index)
			return -ENOMEM;
		if (index)
			memset(index, 0xFF, im->count);
		for (i = 0; i < ia->n_methods; i++) {
			const struct jc_api_method *m = &ia->methods[i];
			int t;

			if (m->is_static)
				continue;
			t = vtoken_of(c, m->sig);
			if (t >= 0)
				index[m->token] = (uint8_t)t;
		}
		im->index = index;
	}
	return 0;
}

/* An API class may give a method it inherits another virtual method token
 * than its superclass does (InitializedMessageDigest and the one-shot
 * digests: doIntermediateMessageDigest() came later). Such a class gets a
 * token map onto its superclass's tokens, as a class of CAP format 2.3. */
static int api_tokmap(struct jc_class *c)
{
	const struct jc_api_class *ac = c->nat->api;
	uint8_t *map;
	bool differs = false;
	unsigned int i;

	if (!c->super || !c->super->nat || !ac->vt_count)
		return 0;
	map = JC_ALLOC(uint8_t, ac->vt_count);
	if (!map)
		return -ENOMEM;
	memset(map, 0xFF, ac->vt_count);
	for (i = 0; i < ac->n_methods; i++) {
		const struct jc_api_method *m = &ac->methods[i];
		int t;

		if (m->is_static || m->token >= ac->vt_count)
			continue;
		t = vtoken_of(c->super, m->sig);
		if (t >= 0)
			map[m->token] = (uint8_t)t;
		if (t >= 0 && t != m->token)
			differs = true;
	}
	if (!differs) {
		SS_FREE(map);
		return 0;
	}
	c->tokmap = map;
	c->tokmap_len = ac->vt_count;
	return 0;
}

int jc_native_bind(struct jc_vm *vm)
{
	unsigned int i;
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	int rc;

	for (i = 0; i < jc_api_class_count; i++) {
		struct jc_class *c = jc_api_class_at(vm, i);

		c->super = class_of_api(vm, jc_api_classes[i].super);
		rc = bind_class(c, &jc_api_classes[i]);
		if (rc)
			return rc;
	}
	/* the runtime's own classes */
	memset(hp, 0, sizeof(*hp));
	hp->used = true;
	hp->api = true;
	hp->slot = JC_HIDDEN_SLOT;
	hp->ctx = JC_CTX_JCRE;
	hp->n_classes = (uint16_t)N_HIDDEN;
	hp->classes = JC_ALLOC(struct jc_class, N_HIDDEN);
	if (!hp->classes)
		return -ENOMEM;
	memset(hp->classes, 0, sizeof(struct jc_class) * N_HIDDEN);
	for (i = 0; i < N_HIDDEN; i++) {
		struct jc_class *c = &hp->classes[i];

		c->pkg = hp;
		c->id = (uint16_t)(JC_HIDDEN_SLOT << 8 | i);
		c->token = 0xFF;
		c->offset = 0xFFFF;
		c->first_ref = 0xFF;
		c->flags = JC_CLASS_API;
		rc = make_hidden(i);
		if (rc)
			return rc;
		c->super = class_of_api(vm, hidden_api[i].super);
		rc = bind_class(c, &hidden_api[i]);
		if (rc)
			return rc;
	}
	for (i = 0; i < jc_api_class_count; i++) {
		cells_of(jc_api_class_at(vm, i));
		rc = api_tokmap(jc_api_class_at(vm, i));
		if (rc)
			return rc;
	}
	for (i = 0; i < N_HIDDEN; i++)
		cells_of(&hp->classes[i]);
	for (i = 0; i < jc_api_class_count; i++) {
		rc = bind_ifaces(vm, jc_api_class_at(vm, i), &jc_api_classes[i]);
		if (rc)
			return rc;
	}
	for (i = 0; i < N_HIDDEN; i++) {
		rc = bind_ifaces(vm, &hp->classes[i], &hidden_api[i]);
		if (rc)
			return rc;
	}
	return 0;
}

uint8_t *jc_native_state(struct jc_vm *vm, jc_ref r, struct jc_class *api)
{
	struct jc_obj *o = jc_obj(vm, r);
	struct jc_class *c;

	if (!o || o->type != JC_T_INSTANCE)
		return NULL;
	c = jc_obj_class(vm, o);
	if (!c || !jc_class_is_subclass(c, api))
		return NULL;
	return o->data + 2 * (api->cells - api->own_cells);
}

/* ------------------------------------------------------------------------
 * Helpers of the natives
 * ---------------------------------------------------------------------- */

int jc_any_array(struct jc_vm *vm, jc_ref r, int access, uint8_t **data, uint16_t *len, struct jc_obj **obj)
{
	struct jc_obj *o = jc_obj(vm, r);

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type < JC_T_BOOLEAN || o->type > JC_T_REFERENCE)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	/* by the caller of the API method */
	if (!jc_fw_access_from(vm, o, vm->caller_ctx))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	/* the access rights of a view, for the applets */
	if ((o->flags & JC_OF_VIEW) && vm->caller_ctx != JC_CTX_JCRE && (access & ~o->view_attr))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	*data = jc_array_data(vm, o, len);
	if (!*data && o->len)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (obj)
		*obj = o;
	return 0;
}

int jc_byte_array(struct jc_vm *vm, jc_ref r, int access, uint8_t **data, uint16_t *len, struct jc_obj **obj)
{
	struct jc_obj *o = jc_obj(vm, r);

	if (o && o->type != JC_T_BYTE && o->type != JC_T_BOOLEAN)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	return jc_any_array(vm, r, access, data, len, obj);
}

int jc_no_new(struct jc_vm *vm, jc_word *args, jc_word *ret)
{
	(void)args;
	(void)ret;
	return jc_throw(vm, JC_EXC_SECURITY, 0);
}

int jc_check_range(struct jc_vm *vm, int32_t off, int32_t len, uint16_t alen)
{
	if (off < 0 || len < 0 || off + len > alen)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	return 0;
}
