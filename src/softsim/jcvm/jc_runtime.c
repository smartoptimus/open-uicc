/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The Java Card runtime environment (Runtime Environment Specification,
 * Classic Edition 3.1) on the card applications of applet.c: the load file
 * handler for INSTALL [for load] and LOAD of CAP files, one executable
 * module per applet class, and its operations:
 *
 *   install_full  the applet's install(byte[], short, byte) with the
 *                 parameters of RES 11.2.1, which registers the instance
 *   select_cmd    Applet.select() or MultiSelectable.select(boolean), then
 *                 process() with the SELECT command (RES 4.6.2)
 *   process       process(APDU) with the command (RES 3.3, 9.4)
 *   deselect      Applet.deselect() or MultiSelectable.deselect(boolean)
 *                 (RES 4.7), CLEAR_ON_DESELECT contents cleared when no
 *                 applet of the context is active any more
 *   uninstall     AppletEvent.uninstall() (RES 11.3.4.1)
 *
 * A card reset (power_up) clears the CLEAR_ON_RESET contents, ends the
 * selections without deselect() and aborts a transaction (RES 3.6, 7.5).
 * An uncaught ISOException answers its reason, any other uncaught exception
 * '6F00'; a transaction left open is aborted (RES 7.6.2). The heap is saved
 * after each of them when it changed.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/jcvm.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/toolkit.h>
#include <open-uicc/softsim/utils.h>
#include "jc_crypto.h"
#include "jcvm_i.h"

struct jc_vm jc_vm;

#define SW_OK 0x9000
#define SW_UNKNOWN 0x6F00
#define SW_WRONG_DATA 0x6A80
#define SW_NO_SPACE 0x6A84
#define SW_CONDITIONS 0x6985
#define SW_SELECT_FAILED 0x6999

/* largest load file accepted */
#ifndef JC_LOAD_MAX
#define JC_LOAD_MAX (256 * 1024)
#endif

/* virtual method tokens of javacard.framework.Applet */
#define TOK_SELECT 6
#define TOK_DESELECT 4
#define TOK_PROCESS 7
#define TOK_GET_SIO 5

/* a selection, as applet.c keeps it */
struct session {
	int8_t applet;
	uint8_t channel;
	uint32_t epoch;
};

/* ------------------------------------------------------------------------
 * Applets
 * ---------------------------------------------------------------------- */

int jc_applet_find(struct jc_vm *vm, const uint8_t *aid, size_t aid_len)
{
	int i;

	for (i = 0; i < JC_MAX_APPLETS; i++)
		if (vm->applets[i].used && vm->applets[i].aid_len == aid_len &&
		    !memcmp(vm->applets[i].aid, aid, aid_len))
			return i;
	return -1;
}

uint8_t jc_applet_ctx(struct jc_vm *vm, int applet)
{
	return vm->pkgs[vm->applets[applet].pkg_slot].ctx;
}

int jc_ctx_applet(struct jc_vm *vm, uint8_t ctx)
{
	int i;

	if (ctx == JC_CTX_JCRE)
		return -1;
	if (vm->current_applet >= 0 && jc_applet_ctx(vm, vm->current_applet) == ctx)
		return vm->current_applet;
	for (i = 0; i < JC_MAX_APPLETS; i++)
		if (vm->applets[i].used && jc_applet_ctx(vm, i) == ctx)
			return i;
	return -1;
}

bool jc_ctx_active(struct jc_vm *vm, uint8_t ctx)
{
	int c;

	for (c = 0; c < JC_CHANNELS; c++)
		if (vm->active[c] >= 0 && jc_applet_ctx(vm, vm->active[c]) == ctx)
			return true;
	return false;
}

int jc_assigned_channel(struct jc_vm *vm)
{
	return vm->current_applet >= 0 && !vm->install_aid ? vm->apdu.channel : 0;
}

bool jc_int_supported(void)
{
	return true;
}

int jc_applet_register(struct jc_vm *vm, jc_ref applet, const uint8_t *aid, size_t aid_len)
{
	struct jc_obj *o = jc_obj(vm, applet);
	struct jc_applet *a;
	int i;

	/* during install, once, with the AID of the instance being installed */
	if (!vm->install_aid || vm->installed || !o || aid_len != vm->install_aid_len ||
	    memcmp(aid, vm->install_aid, aid_len) || jc_applet_find(vm, aid, aid_len) >= 0)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_AID);
	for (i = 0; i < JC_MAX_APPLETS && vm->applets[i].used; i++)
		;
	if (i == JC_MAX_APPLETS)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	a = &vm->applets[i];
	memset(a, 0, sizeof(*a));
	a->aid_obj = jc_new_aid(vm, aid, aid_len, JC_CTX_JCRE, true);
	if (!a->aid_obj)
		return -1;
	a->used = true;
	memcpy(a->aid, aid, aid_len);
	a->aid_len = (uint8_t)aid_len;
	a->obj = applet;
	a->pkg_slot = (uint8_t)vm->installing_slot;
	vm->installed = true;
	vm->current_applet = (int8_t)i;
	jc_heap_dirty(vm);
	return 0;
}

/* ------------------------------------------------------------------------
 * Running applet code
 * ---------------------------------------------------------------------- */

static struct jc_class *api(struct jc_vm *vm, const char *name)
{
	return jc_api_class(vm, name);
}

/* the status word of an uncaught exception */
static uint16_t exception_sw(struct jc_vm *vm)
{
	jc_ref e = vm->thrown;
	struct jc_obj *o = jc_obj(vm, e);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL;
	struct jc_class *iso = api(vm, "javacard/framework/ISOException");

	vm->thrown = 0;
	if (c && iso && jc_class_is_subclass(c, iso)) {
		uint8_t *s = jc_native_state(vm, e, api(vm, "javacard/framework/CardRuntimeException"));

		if (s)
			return (uint16_t)jc_get_short(s);
	}
	if (c)
		SS_LOGP(SJCVM, LINFO, "uncaught exception (class %04x)\n", c->id);
	return SW_UNKNOWN;
}

/* after a method of an applet: a transaction left open is aborted */
static bool end_tx(struct jc_vm *vm)
{
	if (!vm->tx_depth)
		return false;
	jc_tx_abort(vm);
	vm->thrown = 0;
	return true;
}

/* the end of an entry of the runtime: collect garbage, save */
static void done(struct jc_vm *vm)
{
	if (vm->gc_requested) {
		vm->gc_requested = false;
		jc_heap_gc(vm);
	}
	if (vm->dirty)
		jc_store_save(vm);
}

void jc_runtime_end(struct jc_vm *vm)
{
	end_tx(vm);
	done(vm);
}

static bool is_multiselectable(struct jc_vm *vm, int applet)
{
	struct jc_obj *o = jc_obj(vm, vm->applets[applet].obj);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL;
	struct jc_class *ms = api(vm, "javacard/framework/MultiSelectable");

	return c && ms && jc_class_implements(c, ms);
}

/* call a virtual method of the Applet class on the applet object */
static int call_applet(struct jc_vm *vm, int applet, uint8_t token, const jc_word *args, uint8_t nargs, jc_word *ret)
{
	jc_word a[4];

	a[0] = (jc_word)vm->applets[applet].obj;
	if (nargs)
		memcpy(a + 1, args, sizeof(jc_word) * nargs);
	vm->ctx = JC_CTX_JCRE;
	return jc_call_virtual(vm, vm->applets[applet].obj, api(vm, "javacard/framework/Applet"), token, a,
			       (uint8_t)(nargs + 1), ret);
}

/* MultiSelectable.select(boolean)/deselect(boolean) by interface */
static int call_multi(struct jc_vm *vm, int applet, uint8_t token, bool flag, jc_word *ret)
{
	struct jc_obj *o = jc_obj(vm, vm->applets[applet].obj);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL;
	struct jc_target t;
	jc_word a[2] = { (jc_word)vm->applets[applet].obj, flag };

	if (!c || jc_resolve_interface(vm, c, api(vm, "javacard/framework/MultiSelectable"), token, &t) < 0)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	vm->ctx = JC_CTX_JCRE;
	return jc_invoke(vm, &t, a, 2, ret, o->ctx);
}

/* The Applet object of the applet implements javacardx.apdu.ExtendedLength
 * (Runtime Environment Specification 9.4.4) */
static bool takes_extended(struct jc_vm *vm, int applet)
{
	struct jc_class *el = jc_api_class(vm, "javacardx/apdu/ExtendedLength"), *c;
	struct jc_obj *o = jc_obj(vm, vm->applets[applet].obj);

	c = o ? jc_obj_class(vm, o) : NULL;
	return el && c && jc_class_implements(c, el);
}

/* fill the APDU object for a command */
static void apdu_setup(struct jc_vm *vm, int applet, const struct ss_applet_cmd *cmd, bool selecting)
{
	struct jc_obj *b = jc_obj(vm, vm->apdu_buf);
	struct jc_apdu_state *s = &vm->apdu;
	size_t max = takes_extended(vm, applet) ? JC_APDU_EXT_MAX : 256;

	memset(s, 0, sizeof(*s));
	memset(b->data, 0, b->len);
	b->data[0] = cmd->cla;
	b->data[1] = cmd->ins;
	b->data[2] = cmd->p1;
	b->data[3] = cmd->p2;
	if (cmd->extended && max > 256) {
		/* the extended header: '00' and Lc (or Le) in two bytes, the
		 * data from offset 7 (table 9-1) */
		size_t l = cmd->lc ? cmd->lc : cmd->le > 0xFFFF ? 0 : cmd->le;

		b->data[4] = 0;
		b->data[5] = (uint8_t)(l >> 8);
		b->data[6] = (uint8_t)l;
		s->extended = true;
	} else {
		b->data[4] = (uint8_t)(cmd->lc ? cmd->lc : cmd->le);
	}
	/* the data is in the buffer before it is received, as the reference
	 * implementation has it (RES 9.4: undefined until then) */
	if (cmd->lc) {
		size_t at = s->extended ? 7 : 5;

		memcpy(b->data + at, cmd->data, cmd->lc < b->len - at ? cmd->lc : b->len - at);
	}
	s->state = JC_APDU_INITIAL;
	s->channel = cmd->channel;
	s->lc = (uint16_t)cmd->lc;
	s->le_max = (uint16_t)(cmd->le ? (cmd->le > max ? max : cmd->le) : 256);
	s->in = cmd->data;
	s->in_len = cmd->lc;
	s->rsp = cmd->rsp;
	s->rsp_max = cmd->rsp_max > max ? max : cmd->rsp_max;
	s->selecting = selecting;
}

static uint16_t run_process(struct jc_vm *vm, int applet, struct ss_applet_cmd *cmd, bool selecting)
{
	jc_word arg = (jc_word)vm->apdu_obj;
	uint16_t sw = SW_OK;

	apdu_setup(vm, applet, cmd, selecting);
	vm->current_applet = (int8_t)applet;
	jc_uicc_sim_activate(vm, applet);
	if (call_applet(vm, applet, TOK_PROCESS, &arg, 1, NULL) < 0)
		sw = exception_sw(vm);
	if (end_tx(vm))
		sw = SW_UNKNOWN;
	cmd->rsp_len = vm->apdu.rsp_len;
	vm->apdu.selecting = false;
	return sw;
}

/* ------------------------------------------------------------------------
 * Module operations
 * ---------------------------------------------------------------------- */

static const struct jc_applet_def *applet_def(struct jc_vm *vm, const uint8_t *module_aid, size_t len,
					      struct jc_pkg **pkg)
{
	unsigned int s, i;

	for (s = JC_API_SLOTS; s < JC_MAX_PACKAGES; s++) {
		struct jc_pkg *p = &vm->pkgs[s];

		if (!p->used)
			continue;
		for (i = 0; i < p->n_applets; i++)
			if (p->applets[i].aid_len == len && !memcmp(p->applets[i].aid, module_aid, len)) {
				*pkg = p;
				return &p->applets[i];
			}
	}
	return NULL;
}

/* objects created from handle mark on: deleted when an install fails */
static void drop_new_objects(struct jc_vm *vm, const uint8_t *before)
{
	unsigned int i;

	for (i = 1; i < JC_MAX_OBJECTS; i++)
		if (vm->objs[i].type != JC_T_FREE && !(before[i / 8] & (1u << (i % 8))))
			vm->objs[i].flags |= JC_OF_DEAD;
	vm->gc_requested = true;
}

static uint16_t jc_install(const uint8_t *module_aid, size_t module_aid_len, const uint8_t *aid, size_t aid_len,
			   const uint8_t *privileges, size_t privileges_len, const uint8_t *params, size_t params_len)
{
	struct jc_vm *vm = &jc_vm;
	struct jc_pkg *p;
	const struct jc_applet_def *d = applet_def(vm, module_aid, module_aid_len, &p);
	const uint8_t *c9 = NULL;
	size_t c9_len = 0, pos = 0, n;
	struct jc_target t;
	jc_ref arr;
	struct jc_obj *ao;
	uint8_t *before;
	jc_word a[3];
	uint16_t sw = SW_OK;
	unsigned int i;

	if (!d)
		return 0x6A88;
	sw = jc_gp_install_check(params, params_len);
	if (sw != SW_OK)
		return sw;
	/* the application specific parameters ('C9') */
	while (pos + 2 <= params_len && pos + 2 + params[pos + 1] <= params_len) {
		if (params[pos] == 0xC9) {
			c9 = params + pos + 2;
			c9_len = params[pos + 1];
		}
		pos += 2u + params[pos + 1];
	}
	/* RES 11.2.1: LV instance AID, LV privileges, LV application data */
	n = 3 + aid_len + privileges_len + c9_len;
	if (n > 255)
		return SW_WRONG_DATA;
	before = SS_ALLOC_N(JC_MAX_OBJECTS / 8 + 1);
	if (!before)
		return SW_NO_SPACE;
	memset(before, 0, JC_MAX_OBJECTS / 8 + 1);
	for (i = 1; i < JC_MAX_OBJECTS; i++)
		if (vm->objs[i].type != JC_T_FREE)
			before[i / 8] |= (uint8_t)(1u << (i % 8));
	arr = jc_new_array(vm, JC_T_BYTE, (uint16_t)n, 0, JC_MEM_RESET, JC_CTX_JCRE);
	if (!arr) {
		SS_FREE(before);
		vm->thrown = 0;
		return SW_NO_SPACE;
	}
	ao = &vm->objs[arr];
	ao->flags |= JC_OF_GLOBAL | JC_OF_TEMP_ENTRY;
	pos = 0;
	ao->data[pos++] = (uint8_t)aid_len;
	memcpy(ao->data + pos, aid, aid_len);
	pos += aid_len;
	ao->data[pos++] = (uint8_t)privileges_len;
	memcpy(ao->data + pos, privileges, privileges_len);
	pos += privileges_len;
	ao->data[pos++] = (uint8_t)c9_len;
	if (c9_len)
		memcpy(ao->data + pos, c9, c9_len);

	memset(&t, 0, sizeof(t));
	t.pkg = p;
	t.block = d->block;
	t.offset = d->install_offset;
	a[0] = (jc_word)arr;
	a[1] = 0;
	a[2] = (jc_word)n;
	vm->install_aid = aid;
	vm->install_aid_len = (uint8_t)aid_len;
	vm->installing_slot = (int8_t)p->slot;
	vm->installed = false;
	vm->current_applet = -1;
	vm->ctx = JC_CTX_JCRE;
	if (jc_invoke(vm, &t, a, 3, NULL, p->ctx) < 0)
		sw = exception_sw(vm);
	if (end_tx(vm))
		sw = SW_UNKNOWN;
	if (sw == SW_OK && !vm->installed)
		sw = SW_WRONG_DATA;
	if (sw == SW_OK && jc_gp_install_record(aid, aid_len, params, params_len) < 0)
		sw = SW_NO_SPACE;
	if (sw != SW_OK) {
		int k = jc_applet_find(vm, aid, aid_len);

		if (k >= 0)
			memset(&vm->applets[k], 0, sizeof(vm->applets[k]));
		drop_new_objects(vm, before);
		SS_LOGP(SJCVM, LINFO, "install of %s failed: %04x\n", ss_hexdump(aid, aid_len), sw);
		if ((sw >> 8) == 0x90 || sw == SW_OK)
			sw = SW_WRONG_DATA;
	}
	vm->install_aid = NULL;
	vm->installing_slot = -1;
	vm->current_applet = -1;
	vm->objs[arr].flags |= JC_OF_DEAD;
	vm->gc_requested = true;
	SS_FREE(before);
	done(vm);
	return sw;
}

static void jc_uninstall(const uint8_t *aid, size_t aid_len)
{
	struct jc_vm *vm = &jc_vm;
	int i = jc_applet_find(vm, aid, aid_len);
	struct jc_obj *o;
	struct jc_class *c, *ev;
	struct jc_target t;

	jc_gp_forget(aid, aid_len);
	if (i < 0)
		return;
	jc_tk_forget(vm, i);
	o = jc_obj(vm, vm->applets[i].obj);
	c = o ? jc_obj_class(vm, o) : NULL;
	ev = api(vm, "javacard/framework/AppletEvent");
	if (c && ev && jc_class_implements(c, ev) && jc_resolve_interface(vm, c, ev, 0, &t) == 0) {
		jc_word a = (jc_word)vm->applets[i].obj;

		vm->current_applet = (int8_t)i;
		vm->ctx = JC_CTX_JCRE;
		if (jc_invoke(vm, &t, &a, 1, NULL, o->ctx) < 0)
			vm->thrown = 0;
		end_tx(vm);
		vm->current_applet = -1;
	}
	{
		uint8_t ctx = jc_applet_ctx(vm, i);

		memset(&vm->applets[i], 0, sizeof(vm->applets[i]));
		jc_usim_forget(vm, ctx);
	}
	vm->gc_requested = true;
	jc_heap_dirty(vm);
	done(vm);
}

static uint16_t jc_delete_check(const uint8_t *aid, size_t aid_len)
{
	struct jc_vm *vm = &jc_vm;
	int i = jc_applet_find(vm, aid, aid_len), c;

	if (i < 0)
		return SW_OK;
	for (c = 0; c < JC_CHANNELS; c++)
		if (vm->active[c] == i)
			return SW_CONDITIONS;
	if (jc_heap_ctx_referenced(vm, jc_applet_ctx(vm, i), vm->applets[i].pkg_slot))
		return SW_CONDITIONS;
	return SW_OK;
}

static uint16_t jc_select(void **priv, const uint8_t *aid, size_t aid_len, struct ss_applet_cmd *cmd)
{
	struct jc_vm *vm = &jc_vm;
	int i = jc_applet_find(vm, aid, aid_len), c;
	uint8_t ctx;
	bool multi, ctx_active, same_active = false;
	jc_word ret[2] = { 0, 0 };
	struct session *s;
	uint16_t sw;

	*priv = NULL;
	if (i < 0 || cmd->channel >= JC_CHANNELS)
		return SW_SELECT_FAILED;
	ctx = jc_applet_ctx(vm, i);
	multi = is_multiselectable(vm, i);
	ctx_active = jc_ctx_active(vm, ctx);
	for (c = 0; c < JC_CHANNELS; c++)
		if (vm->active[c] == i)
			same_active = true;
	if (ctx_active && !multi)
		return SW_CONDITIONS;
	vm->last_deselected[cmd->channel] = -1;
	if (vm->uicc_resuming) {
		/* RESUME: selected again without select() */
		s = SS_ALLOC(*s);
		if (!s)
			return SW_UNKNOWN;
		s->applet = (int8_t)i;
		s->channel = cmd->channel;
		s->epoch = vm->epoch;
		*priv = s;
		vm->active[cmd->channel] = (int8_t)i;
		return SW_OK;
	}
	vm->reselecting = vm->last_deselected[cmd->channel] == i;
	vm->current_applet = (int8_t)i;
	vm->apdu.channel = cmd->channel;
	vm->apdu.selecting = false;
	if (ctx_active)
		sw = call_multi(vm, i, 0, same_active, ret) < 0 ? 0 : SW_OK;
	else
		sw = call_applet(vm, i, TOK_SELECT, NULL, 0, ret) < 0 ? 0 : SW_OK;
	if (sw != SW_OK)
		vm->thrown = 0;
	if (end_tx(vm) || sw != SW_OK || !ret[0]) {
		vm->current_applet = -1;
		vm->reselecting = false;
		done(vm);
		return SW_SELECT_FAILED;
	}
	s = SS_ALLOC(*s);
	if (!s) {
		vm->current_applet = -1;
		return SW_UNKNOWN;
	}
	s->applet = (int8_t)i;
	s->channel = cmd->channel;
	s->epoch = vm->epoch;
	*priv = s;
	vm->active[cmd->channel] = (int8_t)i;
	sw = run_process(vm, i, cmd, true);
	vm->reselecting = false;
	vm->current_applet = -1;
	done(vm);
	return sw;
}

static void jc_deselect(void *priv)
{
	struct jc_vm *vm = &jc_vm;
	struct session *s = priv;
	int i, c;
	uint8_t ctx;
	bool still = false, ctx_still = false;

	if (!s)
		return;
	i = s->applet;
	if (!vm->ready || s->epoch != vm->epoch || !vm->applets[i].used || vm->active[s->channel] != i) {
		SS_FREE(s);
		return;
	}
	vm->active[s->channel] = -1;
	/* RESUME: the selection comes back as it was (TS 102 241 10.2.2.3) */
	if (vm->uicc_resuming) {
		SS_FREE(s);
		return;
	}
	ctx = jc_applet_ctx(vm, i);
	for (c = 0; c < JC_CHANNELS; c++) {
		if (vm->active[c] == i)
			still = true;
		if (vm->active[c] >= 0 && jc_applet_ctx(vm, vm->active[c]) == ctx)
			ctx_still = true;
	}
	vm->current_applet = (int8_t)i;
	vm->apdu.channel = s->channel;
	if (ctx_still && is_multiselectable(vm, i)) {
		if (call_multi(vm, i, 1, still, NULL) < 0)
			vm->thrown = 0;
	} else if (call_applet(vm, i, TOK_DESELECT, NULL, 0, NULL) < 0) {
		vm->thrown = 0;
	}
	end_tx(vm);
	vm->current_applet = -1;
	vm->last_deselected[s->channel] = (int8_t)i;
	if (!ctx_still)
		jc_heap_clear_transient(vm, JC_MEM_DESELECT, ctx);
	SS_FREE(s);
	done(vm);
}

static bool jc_extended_length(void *priv)
{
	struct jc_vm *vm = &jc_vm;
	struct session *s = priv;

	return vm->ready && s && s->epoch == vm->epoch && vm->applets[s->applet].used && takes_extended(vm, s->applet);
}

static uint16_t jc_process(void *priv, struct ss_applet_cmd *cmd)
{
	struct jc_vm *vm = &jc_vm;
	struct session *s = priv;
	uint16_t sw;

	if (!vm->ready || !s || s->epoch != vm->epoch || !vm->applets[s->applet].used)
		return SW_UNKNOWN;
	vm->last_deselected[s->channel] = -1;
	sw = run_process(vm, s->applet, cmd, false);
	vm->current_applet = -1;
	done(vm);
	return sw;
}

/* the end of processToolkit() or of its resumption (TS 102 241 6.7.0): an
 * uncaught exception is ignored but ISOException '9300' (REPLY BUSY), a
 * transaction left open is aborted */
static uint16_t toolkit_end(struct jc_vm *vm, int rc)
{
	uint16_t sw = SW_OK;

	if (rc > 0)
		return (uint16_t)rc;
	if (rc != JC_SUSPEND) {
		if (rc < 0 && exception_sw(vm) == SS_TK_REPLY_BUSY)
			sw = SS_TK_REPLY_BUSY;
		end_tx(vm);
		jc_tk_done(vm);
	}
	vm->current_applet = -1;
	done(vm);
	return sw;
}

static uint16_t jc_process_toolkit(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	struct jc_vm *vm = &jc_vm;
	int i = jc_applet_find(vm, aid, aid_len);

	if (!vm->ready || i < 0)
		return SW_OK;
	return toolkit_end(vm, jc_tk_trigger(vm, i, tk));
}

void jc_tk_response(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk)
{
	struct jc_vm *vm = &jc_vm;

	if (!vm->ready || vm->tk_wait < 0 || jc_applet_find(vm, aid, aid_len) != vm->tk_wait)
		return;
	toolkit_end(vm, jc_tk_resume(vm, tk));
}

/* STORE DATA after INSTALL [for personalization] (GP Card Specification
 * 11.11): the whole command in a global array to Personalization or
 * Application processData() of the applet; an exception answers with its
 * reason (ISOException) or '6F00' */
static uint16_t jc_process_data(const uint8_t *aid, size_t aid_len, struct ss_applet_cmd *cmd)
{
	struct jc_vm *vm = &jc_vm;
	int i = jc_applet_find(vm, aid, aid_len);
	struct jc_obj *o, *in, *out;
	struct jc_class *c, *pi, *ai;
	struct jc_target t;
	jc_word a[6], ret[2] = { 0, 0 };
	uint16_t sw = SW_OK, len;
	uint8_t *d;

	if (!vm->ready || i < 0)
		return SW_CONDITIONS;
	o = jc_obj(vm, vm->applets[i].obj);
	c = o ? jc_obj_class(vm, o) : NULL;
	pi = api(vm, "org/globalplatform/Personalization");
	ai = api(vm, "org/globalplatform/Application");
	in = jc_obj(vm, vm->apdu_buf);
	out = jc_obj(vm, vm->gp_out);
	if (!c || !in || !out || cmd->lc > JC_APDU_BUF - 5)
		return SW_CONDITIONS;
	d = jc_array_data(vm, in, &len);
	d[0] = cmd->cla;
	d[1] = cmd->ins;
	d[2] = cmd->p1;
	d[3] = cmd->p2;
	d[4] = (uint8_t)cmd->lc;
	memcpy(d + 5, cmd->data, cmd->lc);
	a[0] = (jc_word)vm->applets[i].obj;
	a[1] = (jc_word)vm->apdu_buf;
	a[2] = 0;
	a[3] = (jc_word)(5 + cmd->lc);
	a[4] = (jc_word)vm->gp_out;
	a[5] = 0;
	vm->current_applet = (int8_t)i;
	vm->ctx = JC_CTX_JCRE;
	if (pi && jc_class_implements(c, pi) && jc_resolve_interface(vm, c, pi, 0, &t) == 0) {
		if (jc_invoke(vm, &t, a, 6, ret, o->ctx) < 0)
			sw = exception_sw(vm);
		else if (ret[0] < 0 || ret[0] > 256 || (size_t)ret[0] > cmd->rsp_max)
			sw = SW_UNKNOWN;
		else {
			memcpy(cmd->rsp, jc_array_data(vm, out, &len), (size_t)ret[0]);
			cmd->rsp_len = (size_t)ret[0];
		}
	} else if (ai && jc_class_implements(c, ai) && jc_resolve_interface(vm, c, ai, 0, &t) == 0) {
		if (jc_invoke(vm, &t, a, 4, NULL, o->ctx) < 0)
			sw = exception_sw(vm);
	} else {
		sw = SW_CONDITIONS;
	}
	if (end_tx(vm) && sw == SW_OK)
		sw = SW_UNKNOWN;
	vm->current_applet = -1;
	done(vm);
	return sw;
}

/* The outcome of an administration session the applet asked for (GP
 * Amendment B 4): to the HTTPReportListener (getShareableInterfaceObject
 * with GPSystem.FAMILY_HTTP_REPORT) or the AdminSessionListener
 * (AdminSessionListener.SERVICE_ADMIN_SESSION_REPORT) of the applet; its
 * exceptions are ignored */
#define FAMILY_HTTP_REPORT ((int8_t)0x85)
#define SERVICE_ADMIN_SESSION_REPORT 1
#define SESSION_NO_ERROR 1
#define SESSION_ERROR ((int16_t)0x8001)
static void jc_admin_report(const uint8_t *aid, size_t aid_len, uint8_t kind, bool ok)
{
	struct jc_vm *vm = &jc_vm;
	int i = jc_applet_find(vm, aid, aid_len);
	struct jc_class *c, *ic;
	struct jc_target t;
	struct jc_obj *o;
	jc_word sh[1], args[2];

	if (!vm->ready || i < 0 || (kind != 1 && kind != 2))
		return;
	vm->current_applet = (int8_t)i;
	vm->ctx = JC_CTX_JCRE;
	if (jc_applet_shareable_at(vm, i, kind == 1 ? FAMILY_HTTP_REPORT : SERVICE_ADMIN_SESSION_REPORT, sh) == 0 &&
	    (o = jc_obj(vm, (jc_ref)sh[0]))) {
		c = jc_obj_class(vm, o);
		ic = api(vm, kind == 1 ? "org/globalplatform/HTTPReportListener" :
					 "org/globalplatform/AdminSessionListener");
		if (c && ic && jc_class_implements(c, ic) && jc_resolve_interface(vm, c, ic, 0, &t) == 0) {
			args[0] = sh[0];
			args[1] = (jc_word)(ok ? SESSION_NO_ERROR : SESSION_ERROR);
			jc_invoke(vm, &t, args, 2, NULL, o->ctx);
		}
	}
	vm->thrown = 0;
	end_tx(vm);
	vm->current_applet = -1;
	done(vm);
}

static const struct ss_applet_ops jc_ops = {
	.process = jc_process,
	.process_data = jc_process_data,
	.process_toolkit = jc_process_toolkit,
	.admin_report = jc_admin_report,
	.deselect = jc_deselect,
	.uninstall = jc_uninstall,
	.select_cmd = jc_select,
	.install_full = jc_install,
	.delete_check = jc_delete_check,
	.extended_length = jc_extended_length,
};

/* ------------------------------------------------------------------------
 * Shareable interface objects (RES 6.2.7)
 * ---------------------------------------------------------------------- */

int jc_applet_shareable(struct jc_vm *vm, jc_ref server_aid, int8_t param, jc_word *r)
{
	uint8_t aid[16];
	size_t n = jc_aid_bytes(vm, server_aid, aid);
	int server;

	r[0] = 0;
	if (!jc_obj(vm, server_aid))
		return jc_throw(vm, JC_EXC_NULL, 0);
	server = n ? jc_applet_find(vm, aid, n) : -1;
	if (server < 0)
		return 0;
	return jc_applet_shareable_at(vm, server, param, r);
}

int jc_applet_shareable_at(struct jc_vm *vm, int server, int8_t param, jc_word *r)
{
	int client;
	jc_word a[2], ret[2] = { 0, 0 };
	struct jc_obj *o;
	struct jc_class *c;
	uint8_t saved = vm->ctx;
	int8_t cur = vm->current_applet;

	r[0] = 0;
	client = jc_ctx_applet(vm, vm->ctx);
	a[0] = client >= 0 ? (jc_word)vm->applets[client].aid_obj : 0;
	a[1] = param;
	vm->prev_ctx = vm->ctx;
	if (call_applet(vm, server, TOK_GET_SIO, a, 2, ret) < 0) {
		vm->ctx = saved;
		vm->current_applet = cur;
		return -1;
	}
	vm->ctx = saved;
	vm->current_applet = cur;
	o = jc_obj(vm, (jc_ref)ret[0]);
	c = o ? jc_obj_class(vm, o) : NULL;
	r[0] = c && (c->flags & JC_CLASS_SHAREABLE) ? ret[0] : 0;
	return 0;
}

/* ------------------------------------------------------------------------
 * Static resources (JCVM 6.16, javacard.framework.Resources)
 * ---------------------------------------------------------------------- */

static struct jc_pkg *caller_pkg(struct jc_vm *vm)
{
	return vm->n_frames ? vm->frames[vm->n_frames - 1].pkg : NULL;
}

/* the directory entry of a resource: its offset and size */
static int resource(const struct jc_pkg *p, int16_t id, uint32_t *off, uint32_t *size, unsigned int *index)
{
	const struct jc_comp *c = &p->cap.comp[JC_COMP_STATIC_RESOURCES];
	uint32_t n, i, pos;

	if (!c->info || c->len < 2)
		return -ENOENT;
	n = (uint32_t)c->info[0] << 8 | c->info[1];
	if (2 + 6 * n > c->len)
		return -EINVAL;
	pos = 2 + 6 * n;
	for (i = 0; i < n; i++) {
		const uint8_t *e = c->info + 2 + 6 * i;
		uint32_t s = (uint32_t)e[2] << 24 | (uint32_t)e[3] << 16 | (uint32_t)e[4] << 8 | e[5];

		if (pos + s > c->len || s > 0x7FFF)
			return -EINVAL;
		if (((uint16_t)(e[0] << 8 | e[1])) == (uint16_t)id) {
			*off = pos;
			*size = s;
			*index = i;
			return 0;
		}
		pos += s;
	}
	return -ENOENT;
}

int jc_resources(struct jc_vm *vm, jc_word *r)
{
	struct jc_pkg *p = caller_pkg(vm);
	struct jc_class *c = api(vm, "javacard/framework/Resources");
	jc_ref x;

	r[0] = 0;
	if (!p || p->api || !p->cap.comp[JC_COMP_STATIC_RESOURCES].info)
		return 0;
	if (jc_obj(vm, p->resources)) {
		r[0] = (jc_word)p->resources;
		return 0;
	}
	x = jc_new_instance(vm, c, JC_CTX_JCRE);
	if (!x)
		return -1;
	vm->objs[x].flags |= JC_OF_PERM_ENTRY;
	jc_put_short(vm->objs[x].data + 2 * (c->cells - c->own_cells), p->slot);
	p->resources = x;
	r[0] = (jc_word)x;
	return 0;
}

static struct jc_pkg *resources_pkg(struct jc_vm *vm, jc_ref res)
{
	uint8_t *s = jc_native_state(vm, res, api(vm, "javacard/framework/Resources"));
	int16_t slot;

	if (!s)
		return NULL;
	slot = jc_get_short(s);
	if (slot < JC_API_SLOTS || slot >= JC_MAX_PACKAGES || !vm->pkgs[slot].used)
		return NULL;
	/* only the code of the package itself */
	return caller_pkg(vm) == &vm->pkgs[slot] ? &vm->pkgs[slot] : NULL;
}

int jc_resource_size(struct jc_vm *vm, jc_ref res, int16_t id, jc_word *r)
{
	struct jc_pkg *p = resources_pkg(vm, res);
	uint32_t off, size;
	unsigned int index;

	if (!p)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (resource(p, id, &off, &size, &index) < 0)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	r[0] = (jc_word)size;
	return 0;
}

int jc_resource_view(struct jc_vm *vm, jc_ref res, int16_t id, int16_t off, int16_t len, jc_word *r)
{
	struct jc_pkg *p = resources_pkg(vm, res);
	uint32_t roff, size;
	unsigned int index;
	struct jc_obj *arrs, *data, *v;
	jc_ref x;

	if (!p)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (resource(p, id, &roff, &size, &index) < 0)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (len < 0)
		len = (int16_t)(size - (uint32_t)(off < 0 ? 0 : off));
	if (off < 0 || len < 0 || (uint32_t)off + (uint32_t)len > size)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	/* the resources as arrays of the runtime, made once */
	arrs = jc_obj(vm, p->resource_arrays);
	if (!arrs) {
		const struct jc_comp *c = &p->cap.comp[JC_COMP_STATIC_RESOURCES];

		x = jc_new_array(vm, JC_T_REFERENCE, (uint16_t)(c->info[0] << 8 | c->info[1]), 0, JC_MEM_PERSISTENT,
				 JC_CTX_JCRE);
		if (!x)
			return -1;
		p->resource_arrays = x;
		arrs = &vm->objs[x];
	}
	data = jc_obj(vm, (jc_ref)jc_get_short(arrs->data + 2 * index));
	if (!data) {
		x = jc_new_array(vm, JC_T_BYTE, (uint16_t)size, 0, JC_MEM_PERSISTENT, JC_CTX_JCRE);
		if (!x)
			return -1;
		data = &vm->objs[x];
		memcpy(data->data, p->cap.comp[JC_COMP_STATIC_RESOURCES].info + roff, size);
		jc_put_short(arrs->data + 2 * index, (int16_t)x);
	}
	x = jc_new_array(vm, JC_T_BYTE, 0, 0, JC_MEM_PERSISTENT, vm->ctx);
	if (!x)
		return -1;
	v = &vm->objs[x];
	v->flags |= JC_OF_VIEW | JC_OF_TEMP_ENTRY;
	v->len = (uint16_t)len;
	v->view_of = (jc_ref)(data - vm->objs);
	v->view_off = (uint16_t)off;
	v->view_attr = 0x01;
	r[0] = (jc_word)x;
	return 0;
}

/* ------------------------------------------------------------------------
 * Load files
 * ---------------------------------------------------------------------- */

static int register_modules(struct jc_vm *vm, struct jc_pkg *p)
{
	unsigned int i;

	if (!p->n_applets)
		return 0;
	p->modules = JC_ALLOC(struct ss_applet_module, p->n_applets);
	if (!p->modules)
		return -ENOMEM;
	memset(p->modules, 0, sizeof(struct ss_applet_module) * p->n_applets);
	for (i = 0; i < p->n_applets; i++) {
		struct ss_applet_module *m = &p->modules[i];

		m->name = "Java Card applet";
		memcpy(m->elf_aid, p->aid, p->aid_len);
		m->elf_aid_len = p->aid_len;
		memcpy(m->module_aid, p->applets[i].aid, p->applets[i].aid_len);
		m->module_aid_len = p->applets[i].aid_len;
		m->ops = &jc_ops;
		m->loaded = true;
		/* an applet unwraps its commands itself (SecureChannel) */
		m->secure_messaging = true;
		if (ss_applet_register_module(m) < 0) {
			SS_LOGP(SJCVM, LERROR, "module %s not registered\n",
				ss_hexdump(m->module_aid, m->module_aid_len));
			return -EEXIST;
		}
	}
	(void)vm;
	return 0;
}

static void unregister_modules(struct jc_pkg *p)
{
	unsigned int i;

	if (!p->modules)
		return;
	for (i = 0; i < p->n_applets; i++)
		ss_applet_unregister_module(&p->modules[i]);
	SS_FREE(p->modules);
	p->modules = NULL;
}

static uint16_t load_begin(const uint8_t *elf_aid, size_t elf_aid_len, const uint8_t *params, size_t params_len)
{
	struct jc_vm *vm = &jc_vm;

	(void)params;
	(void)params_len;
	if (elf_aid_len < 5 || elf_aid_len > 16)
		return SW_WRONG_DATA;
	if (jc_pkg_find(vm, elf_aid, elf_aid_len))
		return SW_CONDITIONS;
	SS_FREE(vm->load_buf);
	vm->load_buf = NULL;
	vm->load_len = 0;
	memcpy(vm->load_aid, elf_aid, elf_aid_len);
	vm->load_aid_len = (uint8_t)elf_aid_len;
	vm->loading = true;
	return SW_OK;
}

/* a BER-TLV length at p; its value's offset, or 0 */
static size_t ber_len(const uint8_t *p, size_t avail, size_t *len)
{
	if (avail < 1)
		return 0;
	if (p[0] < 0x80) {
		*len = p[0];
		return 1;
	}
	if (p[0] == 0x81 && avail >= 2) {
		*len = p[1];
		return 2;
	}
	if (p[0] == 0x82 && avail >= 3) {
		*len = (size_t)p[1] << 8 | p[2];
		return 3;
	}
	if (p[0] == 0x83 && avail >= 4) {
		*len = (size_t)p[1] << 16 | (size_t)p[2] << 8 | p[3];
		return 4;
	}
	return 0;
}

static int free_slot(struct jc_vm *vm)
{
	int s;

	for (s = JC_API_SLOTS; s < JC_MAX_PACKAGES; s++)
		if (!vm->pkgs[s].used)
			return s;
	return -1;
}

static uint16_t load_finish(struct jc_vm *vm)
{
	const uint8_t *b = vm->load_buf;
	size_t pos = 0, len, hl;
	uint8_t *img;
	struct jc_pkg *p;
	int slot, rc;

	/* DAP blocks ('E2') before the load file data block ('C4') */
	while (pos < vm->load_len && b[pos] == 0xE2) {
		hl = ber_len(b + pos + 1, vm->load_len - pos - 1, &len);
		if (!hl || pos + 1 + hl + len > vm->load_len)
			return SW_WRONG_DATA;
		pos += 1 + hl + len;
	}
	if (pos >= vm->load_len || b[pos] != 0xC4)
		return SW_WRONG_DATA;
	hl = ber_len(b + pos + 1, vm->load_len - pos - 1, &len);
	if (!hl || pos + 1 + hl + len != vm->load_len)
		return SW_WRONG_DATA;
	slot = free_slot(vm);
	if (slot < 0)
		return SW_NO_SPACE;
	img = SS_ALLOC_N(len);
	if (!img)
		return SW_NO_SPACE;
	memcpy(img, b + pos + 1 + hl, len);
	vm->ctx = JC_CTX_JCRE;
	rc = jc_link_package(vm, img, len, (uint8_t)slot, true, &p);
	if (rc) {
		SS_LOGP(SJCVM, LERROR, "load file %s not linked: %d\n", ss_hexdump(vm->load_aid, vm->load_aid_len), rc);
		vm->thrown = 0;
		SS_FREE(img);
		return rc == -ENOMEM ? SW_NO_SPACE : SW_WRONG_DATA;
	}
	/* the load file AID of INSTALL [for load] is the package's */
	if (p->aid_len != vm->load_aid_len || memcmp(p->aid, vm->load_aid, p->aid_len) ||
	    ss_storage_blob_write(JC_BLOB_PKG(slot), img, len) < 0 || register_modules(vm, p) < 0) {
		unregister_modules(p);
		ss_storage_blob_delete(JC_BLOB_PKG(slot));
		if (jc_obj(vm, p->statics))
			vm->objs[p->statics].flags |= JC_OF_DEAD;
		jc_unlink_package(vm, p);
		vm->gc_requested = true;
		done(vm);
		return SW_WRONG_DATA;
	}
	p->seq = vm->next_seq++;
	vm->dirty = true;
	SS_LOGP(SJCVM, LINFO, "package %s loaded: %u classes, %u applets\n", ss_hexdump(p->aid, p->aid_len),
		p->n_classes, p->n_applets);
	done(vm);
	return SW_OK;
}

static uint16_t load_block(uint8_t block_nr, bool last, const uint8_t *data, size_t len)
{
	struct jc_vm *vm = &jc_vm;
	uint8_t *nb;
	uint16_t sw;

	(void)block_nr;
	if (!vm->loading)
		return SW_CONDITIONS;
	if (vm->load_len + len > JC_LOAD_MAX) {
		vm->loading = false;
		return SW_NO_SPACE;
	}
	nb = SS_ALLOC_N(vm->load_len + len + 1);
	if (!nb) {
		vm->loading = false;
		return SW_NO_SPACE;
	}
	if (vm->load_buf)
		memcpy(nb, vm->load_buf, vm->load_len);
	memcpy(nb + vm->load_len, data, len);
	SS_FREE(vm->load_buf);
	vm->load_buf = nb;
	vm->load_len += len;
	if (!last)
		return SW_OK;
	vm->loading = false;
	sw = load_finish(vm);
	SS_FREE(vm->load_buf);
	vm->load_buf = NULL;
	vm->load_len = 0;
	return sw;
}

static uint16_t delete_elf(const uint8_t *elf_aid, size_t elf_aid_len)
{
	struct jc_vm *vm = &jc_vm;
	struct jc_pkg *p = jc_pkg_find(vm, elf_aid, elf_aid_len);
	unsigned int s, i, k;

	if (!p || p->api)
		return 0x6A88;
	/* a package another one imports stays */
	for (s = JC_API_SLOTS; s < JC_MAX_PACKAGES; s++) {
		struct jc_pkg *q = &vm->pkgs[s];

		if (!q->used || q == p)
			continue;
		for (k = 0; k < q->n_imports; k++)
			if (q->imports[k] == p)
				return SW_CONDITIONS;
	}
	for (i = 0; i < JC_MAX_APPLETS; i++)
		if (vm->applets[i].used && vm->applets[i].pkg_slot == p->slot)
			return SW_CONDITIONS;
	/* objects of its classes or its context that are still reachable */
	jc_heap_gc(vm);
	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *o = &vm->objs[i];

		if (o->type == JC_T_FREE || i == p->statics)
			continue;
		if ((o->cls >> 8) == p->slot && (o->type == JC_T_INSTANCE || o->type == JC_T_REFERENCE))
			return SW_CONDITIONS;
	}
	unregister_modules(p);
	if (jc_obj(vm, p->statics))
		vm->objs[p->statics].flags |= JC_OF_DEAD;
	if (jc_obj(vm, p->resources))
		vm->objs[p->resources].flags |= JC_OF_DEAD;
	if (jc_obj(vm, p->resource_arrays))
		vm->objs[p->resource_arrays].flags |= JC_OF_DEAD;
	ss_storage_blob_delete(JC_BLOB_PKG(p->slot));
	jc_unlink_package(vm, p);
	vm->gc_requested = true;
	vm->dirty = true;
	done(vm);
	return SW_OK;
}

static bool elf_at(unsigned int idx, uint8_t *aid, size_t *aid_len)
{
	struct jc_vm *vm = &jc_vm;
	unsigned int s, k = 0;

	for (s = JC_API_SLOTS; s < JC_MAX_PACKAGES; s++) {
		const struct jc_pkg *p = &vm->pkgs[s];

		if (!p->used || p->api || k++ != idx)
			continue;
		memcpy(aid, p->aid, p->aid_len);
		*aid_len = p->aid_len;
		return true;
	}
	return false;
}

static void power_up(void)
{
	struct jc_vm *vm = &jc_vm;
	int c;

	if (!vm->ready)
		return;
	/* sessions of the selections before are stale from now on */
	vm->epoch++;
	for (c = 0; c < JC_CHANNELS; c++) {
		vm->active[c] = -1;
		vm->last_deselected[c] = -1;
	}
	vm->current_applet = -1;
	/* an applet waiting for a TERMINAL RESPONSE does not come back */
	jc_tk_forget(vm, -1);
	if (vm->tx_depth)
		jc_tx_abort(vm);
	memset(&vm->apdu, 0, sizeof(vm->apdu));
	/* the transient memory of a suspended card waits for RESUME */
	if (vm->uicc_suspended) {
		vm->uicc_reset = true;
		return;
	}
	jc_heap_clear_transient(vm, JC_MEM_RESET, -1);
	jc_heap_clear_transient(vm, JC_MEM_DESELECT, -1);
	jc_usim_reset(vm);
}

/* ------------------------------------------------------------------------
 * SUSPEND UICC (ETSI TS 102 241 10.2)
 * ---------------------------------------------------------------------- */

#define TOK_SUSPEND_REQUEST 0
#define TOK_SUSPEND_OPERATION 1
#define TOK_RESUME_INDICATION 2

/* seconds of a duration, 0 for a unit not defined */
static uint32_t duration(uint8_t unit, uint16_t value)
{
	static const uint32_t s[] = { 1, 60, 3600, 86400, 864000 };

	return unit < 5 ? s[unit] * value : 0;
}

/* a method of SuspendMechanism of applet i, as the selected applet */
static int call_suspend(struct jc_vm *vm, int i, uint8_t token, const jc_word *args, uint8_t nargs, jc_word *ret)
{
	struct jc_obj *o = jc_obj(vm, vm->applets[i].obj);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL;
	struct jc_class *sm = api(vm, "uicc/suspendresume/SuspendMechanism");
	struct jc_target t;
	jc_word a[5];
	int rc;

	if (!c || !sm || !jc_class_implements(c, sm) || jc_resolve_interface(vm, c, sm, token, &t) < 0)
		return 1;
	a[0] = (jc_word)vm->applets[i].obj;
	if (nargs)
		memcpy(a + 1, args, sizeof(jc_word) * nargs);
	vm->current_applet = (int8_t)i;
	vm->ctx = JC_CTX_JCRE;
	rc = jc_invoke(vm, &t, a, (uint8_t)(nargs + 1), ret, o->ctx);
	if (rc < 0)
		vm->thrown = 0;
	end_tx(vm);
	vm->current_applet = -1;
	return rc < 0 ? -1 : 0;
}

static bool jc_suspend(enum ss_applet_suspend_phase phase, uint8_t min_unit, uint8_t min_value, uint8_t *unit,
		       uint8_t *value)
{
	struct jc_vm *vm = &jc_vm;
	jc_word a[4], r[2];
	bool ok = true;
	int i, rc;

	if (!vm->ready)
		return true;
	switch (phase) {
	case SS_APPLET_SUSPEND_REQUEST:
		/* the lowest maximum of the applets; one refuses with an
		 * exception, SUSPEND_REQUEST_REJECTED or less than the minimum */
		for (i = 0; i < JC_MAX_APPLETS && ok; i++) {
			uint8_t u, v;

			if (!vm->applets[i].used)
				continue;
			a[0] = min_unit;
			a[1] = min_value;
			a[2] = *unit;
			a[3] = *value;
			r[0] = 0;
			rc = call_suspend(vm, i, TOK_SUSPEND_REQUEST, a, 4, r);
			if (rc > 0)
				continue;
			u = (uint8_t)((uint16_t)r[0] >> 8);
			v = (uint8_t)r[0];
			if (rc < 0 || r[0] == -1 || u > 4 || duration(u, v) < duration(min_unit, min_value))
				ok = false;
			else if (duration(u, v) < duration(*unit, *value)) {
				*unit = u;
				*value = v;
			}
		}
		break;
	case SS_APPLET_SUSPEND_OPERATION:
		a[0] = *unit;
		a[1] = *value;
		for (i = 0; i < JC_MAX_APPLETS; i++)
			if (vm->applets[i].used)
				call_suspend(vm, i, TOK_SUSPEND_OPERATION, a, 2, NULL);
		vm->uicc_suspended = true;
		vm->uicc_reset = false;
		break;
	case SS_APPLET_RESUME_BEGIN:
		/* without the memory of the suspension (the virtual machine
		 * started again) the applets are selected as after a reset */
		vm->uicc_resuming = vm->uicc_suspended;
		break;
	case SS_APPLET_RESUME_END:
		vm->uicc_resuming = false;
		vm->uicc_suspended = false;
		vm->uicc_reset = false;
		for (i = 0; i < JC_MAX_APPLETS; i++)
			if (vm->applets[i].used)
				call_suspend(vm, i, TOK_RESUME_INDICATION, NULL, 0, NULL);
		break;
	case SS_APPLET_SUSPEND_DISCARD:
		/* the reset since the suspension clears the memory now */
		if (vm->uicc_suspended && vm->uicc_reset) {
			jc_heap_clear_transient(vm, JC_MEM_RESET, -1);
			jc_heap_clear_transient(vm, JC_MEM_DESELECT, -1);
		}
		vm->uicc_resuming = false;
		vm->uicc_suspended = false;
		vm->uicc_reset = false;
		break;
	}
	done(vm);
	return ok;
}

/* INSTALL [for registry update] with Global Service Parameters: the names
 * of an applet of the VM (jc_gp.c) */
static uint16_t update_services(const uint8_t *aid, size_t aid_len, const uint8_t *names, size_t len)
{
	if (jc_applet_find(&jc_vm, aid, aid_len) < 0)
		return SW_WRONG_DATA;
	return jc_gp_update_services(aid, aid_len, names, len);
}

static const struct ss_applet_loader jc_loader = {
	.load_begin = load_begin,
	.load_block = load_block,
	.delete_elf = delete_elf,
	.elf_at = elf_at,
	.power_up = power_up,
	.suspend = jc_suspend,
	.update_services = update_services,
};

/* ------------------------------------------------------------------------
 * Start
 * ---------------------------------------------------------------------- */

/* the objects of the runtime: the APDU, its buffer, the exceptions */
static int system_objects(struct jc_vm *vm)
{
	unsigned int e;
	struct jc_class *c;

	c = api(vm, "javacard/framework/APDU");
	vm->apdu_obj = c ? jc_new_instance(vm, c, JC_CTX_JCRE) : 0;
	vm->apdu_buf = jc_new_array(vm, JC_T_BYTE, JC_APDU_BUF, 0, JC_MEM_RESET, JC_CTX_JCRE);
	if (!vm->apdu_obj || !vm->apdu_buf)
		return -ENOMEM;
	vm->objs[vm->apdu_obj].flags |= JC_OF_TEMP_ENTRY;
	vm->objs[vm->apdu_buf].flags |= JC_OF_TEMP_ENTRY | JC_OF_GLOBAL;
	vm->gp_out = jc_new_array(vm, JC_T_BYTE, 256, 0, JC_MEM_RESET, JC_CTX_JCRE);
	if (!vm->gp_out)
		return -ENOMEM;
	vm->objs[vm->gp_out].flags |= JC_OF_TEMP_ENTRY | JC_OF_GLOBAL;
	for (e = 1; e < JC_EXC_COUNT; e++) {
		c = api(vm, jc_exc_class_name((enum jc_exc)e));
		if (!c)
			return -ENOENT;
		vm->sys_exc[e] = jc_new_instance(vm, c, JC_CTX_JCRE);
		if (!vm->sys_exc[e])
			return -ENOMEM;
		vm->objs[vm->sys_exc[e]].flags |= JC_OF_TEMP_ENTRY;
	}
	return 0;
}

int ss_jcvm_init(void)
{
	struct jc_vm *vm = &jc_vm;
	unsigned int s;
	int c, rc;

	if (vm->ready)
		return 0;
	memset(vm, 0, sizeof(*vm));
	vm->current_applet = -1;
	vm->installing_slot = -1;
	vm->tk_applet = -1;
	vm->tk_wait = -1;
	vm->geo_applet = -1;
	for (c = 0; c < JC_CHANNELS; c++) {
		vm->active[c] = -1;
		vm->last_deselected[c] = -1;
	}
	vm->stack = JC_ALLOC(jc_word, JC_STACK_WORDS);
	vm->frames = JC_ALLOC(struct jc_frame, JC_MAX_FRAMES);
	if (!vm->stack || !vm->frames)
		goto nomem;
	rc = jc_heap_init(vm);
	if (rc)
		goto fail;
	rc = jc_link_api(vm);
	if (rc)
		goto fail;
	rc = jc_native_bind(vm);
	if (rc)
		goto fail;
	vm->next_seq = 1;
	rc = jc_store_load(vm);
	if (rc == 0)
		jc_usim_load(vm);
	if (rc && rc != -ENOENT) {
		/* a heap that cannot be read: start empty, keep nothing of it */
		SS_LOGP(SJCVM, LERROR, "starting with an empty heap\n");
		for (s = JC_API_SLOTS; s < JC_MAX_PACKAGES; s++)
			if (vm->pkgs[s].used)
				jc_unlink_package(vm, &vm->pkgs[s]);
		memset(vm->applets, 0, sizeof(vm->applets));
		jc_heap_free_all(vm);
		rc = jc_heap_init(vm);
		if (rc)
			goto fail;
	}
	rc = system_objects(vm);
	if (rc)
		goto fail;
	for (s = JC_API_SLOTS; s < JC_MAX_PACKAGES; s++)
		if (vm->pkgs[s].used && register_modules(vm, &vm->pkgs[s]) < 0)
			SS_LOGP(SJCVM, LERROR, "applets of package %s not available\n",
				ss_hexdump(vm->pkgs[s].aid, vm->pkgs[s].aid_len));
	ss_applet_register_loader(&jc_loader);
	jc_usim_start(vm, true);
	vm->dirty = false;
	vm->ready = true;
	return 0;
nomem:
	rc = -ENOMEM;
fail:
	SS_LOGP(SJCVM, LERROR, "Java Card VM not started: %d\n", rc);
	ss_jcvm_exit();
	return rc;
}

void ss_jcvm_exit(void)
{
	struct jc_vm *vm = &jc_vm;
	unsigned int s;

	ss_applet_register_loader(NULL);
	jc_usim_start(vm, false);
	for (s = 0; s < JC_MAX_PACKAGES; s++) {
		struct jc_pkg *p = &vm->pkgs[s];

		if (!p->used)
			continue;
		unregister_modules(p);
		if (p->api) {
			unsigned int i;

			for (i = 0; i < p->n_classes; i++) {
				struct jc_class *c = &p->classes[i];

				if (c->nat) {
					SS_FREE(c->nat->vt);
					SS_FREE(c->nat->st);
					SS_FREE(c->nat->vt_nargs);
					SS_FREE(c->nat->st_nargs);
					SS_FREE(c->nat);
					/* the token map of an API class is ours */
					SS_FREE((void *)c->tokmap);
				}
				if (c->ifaces) {
					unsigned int k;

					for (k = 0; k < c->n_ifaces; k++)
						SS_FREE((void *)c->ifaces[k].index);
					SS_FREE(c->ifaces);
				}
			}
			SS_FREE(p->classes);
			memset(p, 0, sizeof(*p));
		} else {
			jc_unlink_package(vm, p);
		}
	}
	jc_crypto_exit(vm);
	jc_uicc_exit(vm);
	jc_heap_free_all(vm);
	SS_FREE(vm->stack);
	SS_FREE(vm->frames);
	SS_FREE(vm->load_buf);
	memset(vm, 0, sizeof(*vm));
}
