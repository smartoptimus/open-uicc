/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Objects (JCVM specification 3.6, Runtime Environment Specification 5 and
 * 7): instances and arrays in a table of handles, their contents in their
 * own allocation. Contents are kept big-endian (instance words, short and
 * int elements, references), as they are stored, so the heap image of
 * jc_store.c is the contents as they are.
 *
 * Persistent objects count against JC_HEAP_SIZE, the contents of transient
 * ones against JC_TRANSIENT_SIZE; transient contents are cleared at a reset
 * (CLEAR_ON_RESET) or when the applets of their context are deselected
 * (CLEAR_ON_DESELECT) and are not stored.
 *
 * Transactions (RES 7): a write to persistent contents in a transaction
 * keeps the old bytes in a log of JC_COMMIT_CAPACITY bytes; abort puts them
 * back, from the last to the first, and marks the objects created in the
 * transaction dead: a reference to them is null from then on, and the
 * garbage collector clears it. Transient objects and global arrays are
 * never logged.
 *
 * The garbage collector (JCSystem.requestObjectDeletion) marks from the
 * static fields of the packages, the applets and the objects of the JCRE,
 * and frees what is left.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/utils.h"
#include "jc_crypto.h"
#include "jcvm_i.h"

/* bytes an object costs besides its contents */
#define OBJ_OVERHEAD 16

int16_t jc_get_short(const uint8_t *p)
{
	return (int16_t)(p[0] << 8 | p[1]);
}

void jc_put_short(uint8_t *p, int16_t v)
{
	p[0] = (uint8_t)((uint16_t)v >> 8);
	p[1] = (uint8_t)v;
}

size_t jc_elem_size(uint8_t type)
{
	switch (type) {
	case JC_T_BOOLEAN:
	case JC_T_BYTE:
	case JC_T_STATICS:
		return 1;
	case JC_T_SHORT:
	case JC_T_REFERENCE:
		return 2;
	case JC_T_INT:
		return 4;
	default:
		return 2;
	}
}

static size_t content_size(const struct jc_obj *o)
{
	if (o->flags & JC_OF_VIEW)
		return 0;
	if (o->type == JC_T_INSTANCE)
		return 2u * o->len;
	return jc_elem_size(o->type) * o->len;
}

struct jc_obj *jc_obj(struct jc_vm *vm, jc_ref r)
{
	struct jc_obj *o;

	if (r == 0 || r >= JC_MAX_OBJECTS)
		return NULL;
	o = &vm->objs[r];
	if (o->type == JC_T_FREE || (o->flags & JC_OF_DEAD))
		return NULL;
	return o;
}

static jc_ref new_handle(struct jc_vm *vm)
{
	static jc_ref hint = 1;
	unsigned int i;

	for (i = 0; i < JC_MAX_OBJECTS - 1; i++) {
		jc_ref r = (jc_ref)(1 + (hint - 1 + i) % (JC_MAX_OBJECTS - 1));

		if (vm->objs[r].type == JC_T_FREE) {
			hint = (jc_ref)(r + 1 >= JC_MAX_OBJECTS ? 1 : r + 1);
			return r;
		}
	}
	return 0;
}

static jc_ref alloc_obj(struct jc_vm *vm, uint8_t type, uint16_t len, uint8_t mem, uint8_t ctx)
{
	struct jc_obj tmp = { .type = type, .len = len };
	size_t size = content_size(&tmp);
	jc_ref r;
	struct jc_obj *o;

	if (mem == JC_MEM_PERSISTENT) {
		if (vm->heap_used + size + OBJ_OVERHEAD > JC_HEAP_SIZE) {
			jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
			return 0;
		}
	} else if (vm->transient_used + size > JC_TRANSIENT_SIZE || vm->heap_used + OBJ_OVERHEAD > JC_HEAP_SIZE) {
		jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_TRANSIENT_SPACE);
		return 0;
	}
	r = new_handle(vm);
	if (!r) {
		jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		return 0;
	}
	o = &vm->objs[r];
	memset(o, 0, sizeof(*o));
	o->data = size ? SS_ALLOC_N(size) : NULL;
	if (size && !o->data) {
		jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		return 0;
	}
	if (size)
		memset(o->data, 0, size);
	o->type = type;
	o->len = len;
	o->mem = mem;
	o->ctx = ctx;
	if (vm->tx_depth && mem == JC_MEM_PERSISTENT)
		o->flags |= JC_OF_TX_NEW;
	vm->heap_used += OBJ_OVERHEAD;
	if (mem == JC_MEM_PERSISTENT)
		vm->heap_used += size;
	else
		vm->transient_used += size;
	vm->dirty = true;
	return r;
}

jc_ref jc_new_instance(struct jc_vm *vm, struct jc_class *cls, uint8_t ctx)
{
	jc_ref r = alloc_obj(vm, JC_T_INSTANCE, cls->cells, JC_MEM_PERSISTENT, ctx);

	if (r)
		vm->objs[r].cls = cls->id;
	return r;
}

jc_ref jc_new_array(struct jc_vm *vm, uint8_t type, uint16_t len, uint16_t comp_cls, uint8_t mem, uint8_t ctx)
{
	jc_ref r = alloc_obj(vm, type, len, mem, ctx);

	if (r)
		vm->objs[r].cls = comp_cls;
	return r;
}

uint8_t *jc_array_data(struct jc_vm *vm, struct jc_obj *o, uint16_t *len)
{
	if (len)
		*len = o->len;
	if (o->flags & JC_OF_VIEW) {
		struct jc_obj *v = jc_obj(vm, o->view_of);

		if (!v)
			return NULL;
		return v->data + (size_t)o->view_off * jc_elem_size(v->type);
	}
	return o->data;
}

static void free_obj(struct jc_vm *vm, jc_ref r)
{
	struct jc_obj *o = &vm->objs[r];
	size_t size = content_size(o);

	if (o->mem == JC_MEM_PERSISTENT)
		vm->heap_used -= size;
	else
		vm->transient_used -= size;
	vm->heap_used -= OBJ_OVERHEAD;
	if (o->data) {
		ss_memzero(o->data, size);
		SS_FREE(o->data);
	}
	memset(o, 0, sizeof(*o));
	vm->dirty = true;
	jc_crypto_freed(vm, r);
	jc_uicc_freed(vm, r);
}

/* ------------------------------------------------------------------------
 * Writes and transactions
 * ---------------------------------------------------------------------- */

void jc_heap_dirty(struct jc_vm *vm)
{
	vm->dirty = true;
}

/* log record: handle (2), offset (2), length (2), old bytes */
static int tx_log(struct jc_vm *vm, jc_ref r, size_t off, const uint8_t *old, size_t len)
{
	if (vm->tx_used + 6 + len > JC_COMMIT_CAPACITY)
		return jc_throw(vm, JC_EXC_TRANSACTION, JC_TE_BUFFER_FULL);
	jc_put_short(vm->tx_log + vm->tx_used, (int16_t)r);
	jc_put_short(vm->tx_log + vm->tx_used + 2, (int16_t)off);
	jc_put_short(vm->tx_log + vm->tx_used + 4, (int16_t)len);
	memcpy(vm->tx_log + vm->tx_used + 6, old, len);
	vm->tx_used += 6 + len;
	return 0;
}

int jc_heap_write(struct jc_vm *vm, struct jc_obj *o, uint8_t *dst, const uint8_t *src, size_t len, bool atomic)
{
	struct jc_obj *owner = o;

	if (o->flags & JC_OF_VIEW)
		owner = jc_obj(vm, o->view_of);
	if (!owner)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (owner->mem == JC_MEM_PERSISTENT && !(owner->flags & JC_OF_GLOBAL)) {
		if (atomic && vm->tx_depth && !(owner->flags & JC_OF_TX_NEW) &&
		    tx_log(vm, (jc_ref)(owner - vm->objs), (size_t)(dst - owner->data), dst, len) < 0)
			return -1;
		vm->dirty = true;
	}
	memmove(dst, src, len);
	return 0;
}

int jc_tx_begin(struct jc_vm *vm)
{
	if (vm->tx_depth)
		return jc_throw(vm, JC_EXC_TRANSACTION, JC_TE_IN_PROGRESS);
	vm->tx_depth = 1;
	vm->tx_used = 0;
	return 0;
}

static void tx_end(struct jc_vm *vm, bool abort)
{
	unsigned int i;

	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *o = &vm->objs[i];

		if (o->type == JC_T_FREE || !(o->flags & JC_OF_TX_NEW))
			continue;
		o->flags &= (uint8_t)~JC_OF_TX_NEW;
		if (abort)
			o->flags |= JC_OF_DEAD;
	}
	vm->tx_depth = 0;
	vm->tx_used = 0;
	vm->dirty = true;
	jc_gp_tx_end(vm, abort);
}

int jc_tx_commit(struct jc_vm *vm)
{
	if (!vm->tx_depth)
		return jc_throw(vm, JC_EXC_TRANSACTION, JC_TE_NOT_IN_PROGRESS);
	tx_end(vm, false);
	return 0;
}

int jc_tx_abort(struct jc_vm *vm)
{
	size_t pos = 0, n = 0;
	size_t starts[JC_COMMIT_CAPACITY / 6 + 1];

	if (!vm->tx_depth)
		return jc_throw(vm, JC_EXC_TRANSACTION, JC_TE_NOT_IN_PROGRESS);
	while (pos < vm->tx_used) {
		starts[n++] = pos;
		pos += 6 + (uint16_t)jc_get_short(vm->tx_log + pos + 4);
	}
	while (n-- > 0) {
		const uint8_t *rec = vm->tx_log + starts[n];
		struct jc_obj *o = &vm->objs[(uint16_t)jc_get_short(rec)];
		uint16_t off = (uint16_t)jc_get_short(rec + 2), len = (uint16_t)jc_get_short(rec + 4);

		if (o->type != JC_T_FREE && o->data && (size_t)off + len <= content_size(o))
			memcpy(o->data + off, rec + 6, len);
	}
	tx_end(vm, true);
	return 0;
}

/* ------------------------------------------------------------------------
 * Transient memory
 * ---------------------------------------------------------------------- */

void jc_heap_clear_transient(struct jc_vm *vm, uint8_t mem, int ctx)
{
	unsigned int i;

	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *o = &vm->objs[i];

		if (o->type == JC_T_FREE || o->mem != mem || (o->flags & JC_OF_VIEW))
			continue;
		if (ctx >= 0 && o->ctx != ctx)
			continue;
		if (o->data)
			memset(o->data, 0, content_size(o));
	}
	jc_crypto_clear(vm, mem, ctx);
	jc_uicc_clear(vm, mem, ctx);
}

size_t jc_heap_available(struct jc_vm *vm, uint8_t mem)
{
	if (mem == JC_MEM_PERSISTENT)
		return vm->heap_used < JC_HEAP_SIZE ? JC_HEAP_SIZE - vm->heap_used : 0;
	return vm->transient_used < JC_TRANSIENT_SIZE ? JC_TRANSIENT_SIZE - vm->transient_used : 0;
}

/* ------------------------------------------------------------------------
 * Garbage collection
 * ---------------------------------------------------------------------- */

struct gc {
	struct jc_vm *vm;
	jc_ref *stack;
	size_t n;
};

/* a reference held in contents at p: cleared if dead, pushed if not marked */
static void gc_ref(struct gc *g, uint8_t *p)
{
	jc_ref r = (jc_ref)jc_get_short(p);
	struct jc_obj *o;

	if (!r)
		return;
	if (r >= JC_MAX_OBJECTS || g->vm->objs[r].type == JC_T_FREE || (g->vm->objs[r].flags & JC_OF_DEAD)) {
		jc_put_short(p, 0);
		return;
	}
	o = &g->vm->objs[r];
	if (o->flags & JC_OF_MARK)
		return;
	o->flags |= JC_OF_MARK;
	g->stack[g->n++] = r;
}

static void gc_root(struct gc *g, jc_ref r)
{
	uint8_t b[2];

	jc_put_short(b, (int16_t)r);
	gc_ref(g, b);
}

static void gc_scan(struct gc *g, jc_ref r)
{
	struct jc_vm *vm = g->vm;
	struct jc_obj *o = &vm->objs[r];
	unsigned int i;

	if (o->flags & JC_OF_VIEW) {
		gc_root(g, o->view_of);
		return;
	}
	if (o->type == JC_T_REFERENCE) {
		for (i = 0; i < o->len; i++)
			gc_ref(g, o->data + 2 * i);
	} else if (o->type == JC_T_INSTANCE) {
		struct jc_class *c;

		for (c = jc_class_by_id(vm, o->cls); c; c = c->super) {
			unsigned int base = c->cells - c->own_cells, first, count;

			if (c->nat) {
				first = c->nat->ref_first;
				count = c->nat->ref_count;
			} else {
				first = c->first_ref;
				count = c->first_ref == 0xFF ? 0 : c->ref_count;
			}
			for (i = 0; i < count; i++)
				if (base + first + i < o->len)
					gc_ref(g, o->data + 2 * (base + first + i));
		}
	}
}

/* statics of the packages, applets, JCRE objects */
static void gc_root_cb(void *g, jc_ref r)
{
	gc_root(g, r);
}

static void gc_roots(struct gc *g)
{
	struct jc_vm *vm = g->vm;
	unsigned int i, k;

	for (i = 0; i < JC_MAX_PACKAGES; i++) {
		struct jc_pkg *p = &vm->pkgs[i];
		struct jc_obj *s;

		if (!p->used || !p->statics)
			continue;
		gc_root(g, p->statics);
		s = &vm->objs[p->statics];
		for (k = 0; k < p->static_refs; k++)
			gc_ref(g, s->data + 2 * k);
	}
	for (i = 0; i < JC_MAX_APPLETS; i++) {
		if (!vm->applets[i].used)
			continue;
		gc_root(g, vm->applets[i].obj);
		gc_root(g, vm->applets[i].aid_obj);
	}
	gc_root(g, vm->apdu_obj);
	gc_root(g, vm->apdu_buf);
	if (vm->volatile_buf)
		gc_root(g, vm->volatile_buf);
	if (vm->gp_out)
		gc_root(g, vm->gp_out);
	if (vm->gp_sc)
		gc_root(g, vm->gp_sc);
	if (vm->gp_open)
		gc_root(g, vm->gp_open);
	if (vm->gp_http)
		gc_root(g, vm->gp_http);
	for (i = 0; i < JC_GP_CVMS; i++)
		if (vm->gp_cvm[i])
			gc_root(g, vm->gp_cvm[i]);
	for (i = 0; i < JC_SUCI_MAX; i++)
		if (vm->suci[i].calc)
			gc_root(g, vm->suci[i].calc);
	if (vm->geo_listener)
		gc_root(g, vm->geo_listener);
	for (i = 0; i < JC_EXC_COUNT; i++)
		gc_root(g, vm->sys_exc[i]);
	/* the operand stacks and locals of running frames */
	for (i = 0; i < (unsigned int)vm->n_frames; i++) {
		struct jc_frame *f = &vm->frames[i];
		jc_word *w;

		for (w = f->locals; w < f->sp; w++)
			if ((jc_ref)*w > 0 && (jc_ref)*w < JC_MAX_OBJECTS && vm->objs[(jc_ref)*w].type != JC_T_FREE)
				gc_root(g, (jc_ref)*w);
	}
	gc_root(g, vm->thrown);
	/* the keys the engines were initialized with */
	jc_crypto_roots(vm, gc_root_cb, g);
	/* the system handlers and toolkit interfaces */
	jc_tk_roots(vm, gc_root_cb, g);
}

/* Whether an object of context ctx is reachable from the static fields of
 * the packages other than skip_slot, from the applets of other contexts
 * and from the objects of the runtime (RES 11.3.4.2) */
bool jc_heap_ctx_referenced(struct jc_vm *vm, uint8_t ctx, int skip_slot)
{
	struct gc g = { .vm = vm };
	unsigned int i, k;
	bool found = false;

	g.stack = JC_ALLOC(jc_ref, JC_MAX_OBJECTS);
	if (!g.stack)
		return true;
	for (i = 1; i < JC_MAX_OBJECTS; i++)
		vm->objs[i].flags &= (uint8_t)~JC_OF_MARK;
	for (i = 0; i < JC_MAX_PACKAGES; i++) {
		struct jc_pkg *p = &vm->pkgs[i];
		struct jc_obj *s;

		if (!p->used || !p->statics || (int)i == skip_slot)
			continue;
		s = &vm->objs[p->statics];
		for (k = 0; k < p->static_refs; k++)
			gc_ref(&g, s->data + 2 * k);
	}
	for (i = 0; i < JC_MAX_APPLETS; i++) {
		struct jc_obj *o;

		if (!vm->applets[i].used)
			continue;
		o = jc_obj(vm, vm->applets[i].obj);
		if (o && o->ctx == ctx)
			continue;
		gc_root(&g, vm->applets[i].obj);
	}
	while (g.n > 0)
		gc_scan(&g, g.stack[--g.n]);
	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *o = &vm->objs[i];

		if ((o->flags & JC_OF_MARK) && o->type != JC_T_FREE && o->ctx == ctx)
			found = true;
		o->flags &= (uint8_t)~JC_OF_MARK;
	}
	SS_FREE(g.stack);
	return found;
}

int jc_heap_gc(struct jc_vm *vm)
{
	struct gc g = { .vm = vm };
	unsigned int i;
	int freed = 0;

	g.stack = JC_ALLOC(jc_ref, JC_MAX_OBJECTS);
	if (!g.stack)
		return -ENOMEM;
	for (i = 1; i < JC_MAX_OBJECTS; i++)
		vm->objs[i].flags &= (uint8_t)~JC_OF_MARK;
	gc_roots(&g);
	while (g.n > 0)
		gc_scan(&g, g.stack[--g.n]);
	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *o = &vm->objs[i];

		if (o->type == JC_T_FREE)
			continue;
		if (!(o->flags & JC_OF_MARK)) {
			free_obj(vm, (jc_ref)i);
			freed++;
		} else {
			o->flags &= (uint8_t)~JC_OF_MARK;
		}
	}
	SS_FREE(g.stack);
	SS_LOGP(SJCVM, LDEBUG, "garbage collection: %d objects deleted\n", freed);
	return freed;
}

/* ------------------------------------------------------------------------
 * Setup
 * ---------------------------------------------------------------------- */

int jc_heap_init(struct jc_vm *vm)
{
	vm->objs = JC_ALLOC(struct jc_obj, JC_MAX_OBJECTS);
	vm->tx_log = SS_ALLOC_N(JC_COMMIT_CAPACITY);
	if (!vm->objs || !vm->tx_log)
		return -ENOMEM;
	memset(vm->objs, 0, sizeof(struct jc_obj) * JC_MAX_OBJECTS);
	vm->heap_used = 0;
	vm->transient_used = 0;
	return 0;
}

void jc_heap_free_all(struct jc_vm *vm)
{
	unsigned int i;

	if (vm->objs)
		for (i = 1; i < JC_MAX_OBJECTS; i++)
			if (vm->objs[i].type != JC_T_FREE)
				free_obj(vm, (jc_ref)i);
	SS_FREE(vm->objs);
	SS_FREE(vm->tx_log);
	vm->objs = NULL;
	vm->tx_log = NULL;
}
