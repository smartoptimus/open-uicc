/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * javacard.framework (Java Card API, Classic Edition 3.2) but APDU
 * (jc_apdu.c): Applet, AID, the exceptions, JCSystem, OwnerPIN and the
 * PINs of OwnerPINBuilder, Util, SensitiveArrays, Resources.
 *
 * Native state of the instances (words at the start of the class's part):
 *   CardRuntimeException, CardException: the reason
 *   AID: the length, then the bytes
 *   OwnerPIN: try limit, maximum PIN size, tries remaining, PIN length,
 *             the PIN (byte[]), the validated flag (boolean[1],
 *             CLEAR_ON_RESET)
 */

#include <string.h>
#include <open-uicc/softsim/utils.h>
#include "crypto/ss_aes.h"
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r

static struct jc_class *cls(struct jc_vm *vm, const char *name)
{
	return jc_api_class(vm, name);
}

static int nop(ARGS)
{
	(void)vm;
	(void)a;
	(void)r;
	return 0;
}

/* ------------------------------------------------------------------------
 * Exceptions
 * ---------------------------------------------------------------------- */

static uint8_t *reason_of(struct jc_vm *vm, jc_ref e)
{
	uint8_t *s = jc_native_state(vm, e, cls(vm, "javacard/framework/CardRuntimeException"));

	return s ? s : jc_native_state(vm, e, cls(vm, "javacard/framework/CardException"));
}

static int exc_init(ARGS)
{
	uint8_t *s = reason_of(vm, jc_arg_ref(a, 0));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int exc_init0(ARGS)
{
	uint8_t *s = reason_of(vm, jc_arg_ref(a, 0));

	(void)r;
	if (s)
		jc_put_short(s, 0);
	return 0;
}

static int exc_get_reason(ARGS)
{
	uint8_t *s = reason_of(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = jc_get_short(s);
	return 0;
}

static int exc_set_reason(ARGS)
{
	uint8_t *s = reason_of(vm, jc_arg_ref(a, 0));

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	/* the reason of an exception of the runtime is not kept */
	jc_put_short(s, a[1]);
	return 0;
}

#define THROW_IT(name, e)                       \
	static int name(ARGS)                   \
	{                                       \
		(void)r;                        \
		return jc_throw(vm, (e), a[0]); \
	}

THROW_IT(throw_card_runtime, JC_EXC_CARD_RUNTIME)
THROW_IT(throw_card, JC_EXC_CARD)
THROW_IT(throw_iso, JC_EXC_ISO)
THROW_IT(throw_apdu, JC_EXC_APDU)
THROW_IT(throw_system, JC_EXC_SYSTEM)
THROW_IT(throw_transaction, JC_EXC_TRANSACTION)
THROW_IT(throw_pin, JC_EXC_PIN)
THROW_IT(throw_service, JC_EXC_SERVICE)
THROW_IT(throw_user, JC_EXC_USER)

/* ------------------------------------------------------------------------
 * AID
 * ---------------------------------------------------------------------- */

static uint8_t *aid_state(struct jc_vm *vm, jc_ref r)
{
	return jc_native_state(vm, r, cls(vm, "javacard/framework/AID"));
}

/* the bytes of an AID object, its length; 0 if not an AID */
size_t jc_aid_bytes(struct jc_vm *vm, jc_ref aid, uint8_t *out)
{
	uint8_t *s = aid_state(vm, aid);
	int16_t n;

	if (!s)
		return 0;
	n = jc_get_short(s);
	if (n < 5 || n > 16)
		return 0;
	if (out)
		memcpy(out, s + 2, (size_t)n);
	return (size_t)n;
}

static int set_aid(struct jc_vm *vm, jc_ref aid, const uint8_t *b, size_t n)
{
	uint8_t *s = aid_state(vm, aid);
	struct jc_obj *o = jc_obj(vm, aid);
	uint8_t tmp[18];

	if (!s || !o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	memset(tmp, 0, sizeof(tmp));
	jc_put_short(tmp, (int16_t)n);
	memcpy(tmp + 2, b, n);
	return jc_heap_write(vm, o, s, tmp, sizeof(tmp), true);
}

jc_ref jc_new_aid(struct jc_vm *vm, const uint8_t *aid, size_t len, uint8_t ctx, bool entry_point)
{
	jc_ref r = jc_new_instance(vm, cls(vm, "javacard/framework/AID"), ctx);

	if (!r)
		return 0;
	if (set_aid(vm, r, aid, len) < 0)
		return 0;
	if (entry_point)
		vm->objs[r].flags |= JC_OF_PERM_ENTRY;
	return r;
}

static int aid_init(ARGS)
{
	uint8_t *d;
	uint16_t len;
	int8_t n = (int8_t)a[3];

	(void)r;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[2], n, len) < 0)
		return -1;
	if (n < 5 || n > 16)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	return set_aid(vm, jc_arg_ref(a, 0), d + a[2], (size_t)n);
}

static int aid_equals_obj(ARGS)
{
	uint8_t x[16], y[16];
	size_t nx = jc_aid_bytes(vm, jc_arg_ref(a, 0), x), ny;
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 1));

	r[0] = 0;
	if (!o)
		return 0;
	/* the fields of the other AID, in the context of this one */
	if (vm->ctx != JC_CTX_JCRE && o->ctx != vm->ctx)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	ny = jc_aid_bytes(vm, jc_arg_ref(a, 1), y);
	r[0] = ny && nx == ny && !memcmp(x, y, nx);
	return 0;
}

static int aid_rid_equals(ARGS)
{
	uint8_t x[16], y[16];
	size_t nx = jc_aid_bytes(vm, jc_arg_ref(a, 0), x), ny;
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 1));

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (vm->ctx != JC_CTX_JCRE && o->ctx != vm->ctx)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	ny = jc_aid_bytes(vm, jc_arg_ref(a, 1), y);
	r[0] = nx && ny && !memcmp(x, y, 5);
	return 0;
}

static int aid_equals_bytes(ARGS)
{
	uint8_t x[16], *d;
	size_t nx = jc_aid_bytes(vm, jc_arg_ref(a, 0), x);
	uint16_t len;
	int8_t n = (int8_t)a[3];

	r[0] = 0;
	if (!jc_obj(vm, jc_arg_ref(a, 1)))
		return 0;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[2], n, len) < 0)
		return -1;
	r[0] = (size_t)n == nx && !memcmp(x, d + a[2], nx);
	return 0;
}

static int aid_get_bytes(ARGS)
{
	uint8_t x[16], *d;
	size_t nx = jc_aid_bytes(vm, jc_arg_ref(a, 0), x);
	uint16_t len;
	struct jc_obj *o;

	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &len, &o) < 0 ||
	    jc_check_range(vm, a[2], (int32_t)nx, len) < 0)
		return -1;
	if (jc_heap_write(vm, o, d + a[2], x, nx, true) < 0)
		return -1;
	r[0] = (jc_word)nx;
	return 0;
}

static int aid_partial_equals(ARGS)
{
	uint8_t x[16], *d;
	size_t nx = jc_aid_bytes(vm, jc_arg_ref(a, 0), x);
	uint16_t len;
	int8_t n = (int8_t)a[3];

	r[0] = 0;
	if (!jc_obj(vm, jc_arg_ref(a, 1)))
		return 0;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[2], n, len) < 0)
		return -1;
	r[0] = (size_t)n <= nx && !memcmp(x, d + a[2], (size_t)n);
	return 0;
}

static int aid_get_partial_bytes(ARGS)
{
	uint8_t x[16], *d;
	size_t nx = jc_aid_bytes(vm, jc_arg_ref(a, 0), x);
	int16_t aoff = a[1];
	int8_t n = (int8_t)a[4];
	uint16_t len;
	struct jc_obj *o;

	if (aoff < 0 || (size_t)aoff > nx || n < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (n == 0)
		n = (int8_t)(nx - (size_t)aoff);
	if ((size_t)aoff + (size_t)n > nx)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_WRITE, &d, &len, &o) < 0 || jc_check_range(vm, a[3], n, len) < 0)
		return -1;
	if (jc_heap_write(vm, o, d + a[3], x + aoff, (size_t)n, true) < 0)
		return -1;
	r[0] = n;
	return 0;
}

/* ------------------------------------------------------------------------
 * Applet
 * ---------------------------------------------------------------------- */

static int applet_install(ARGS)
{
	(void)a;
	(void)r;
	return jc_throw(vm, JC_EXC_ISO, 0x6A81);
}

static int applet_register(ARGS)
{
	(void)r;
	if (!vm->install_aid)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_AID);
	return jc_applet_register(vm, jc_arg_ref(a, 0), vm->install_aid, vm->install_aid_len);
}

static int applet_register_aid(ARGS)
{
	uint8_t *d;
	uint16_t len;
	int8_t n = (int8_t)a[3];

	(void)r;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[2], n, len) < 0)
		return -1;
	if (n < 5 || n > 16)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	return jc_applet_register(vm, jc_arg_ref(a, 0), d + a[2], (size_t)n);
}

static int applet_selecting(ARGS)
{
	int i = vm->current_applet;

	r[0] = vm->apdu.selecting && i >= 0 && vm->applets[i].obj == jc_arg_ref(a, 0);
	return 0;
}

static int applet_reselecting(ARGS)
{
	(void)a;
	r[0] = vm->apdu.selecting && vm->reselecting;
	return 0;
}

static int applet_select(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 1;
	return 0;
}

static int applet_get_sio(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 0;
	return 0;
}

/* ------------------------------------------------------------------------
 * JCSystem
 * ---------------------------------------------------------------------- */

static int sys_abort(ARGS)
{
	(void)a;
	(void)r;
	return jc_tx_abort(vm);
}

static int sys_begin(ARGS)
{
	(void)a;
	(void)r;
	return jc_tx_begin(vm);
}

static int sys_commit(ARGS)
{
	(void)a;
	(void)r;
	return jc_tx_commit(vm);
}

static int sys_get_aid(ARGS)
{
	int i = jc_ctx_applet(vm, vm->ctx);

	(void)a;
	r[0] = i >= 0 ? (jc_word)vm->applets[i].aid_obj : 0;
	return 0;
}

static int sys_lookup_aid(ARGS)
{
	uint8_t *d;
	uint16_t len;
	int8_t n = (int8_t)a[2];
	int i;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[1], n, len) < 0)
		return -1;
	i = jc_applet_find(vm, d + a[1], (size_t)n);
	r[0] = i >= 0 ? (jc_word)vm->applets[i].aid_obj : 0;
	return 0;
}

static int sys_get_sio(ARGS)
{
	return jc_applet_shareable(vm, jc_arg_ref(a, 0), (int8_t)a[1], r);
}

static int sys_max_commit(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = JC_COMMIT_CAPACITY > 0x7FFF ? 0x7FFF : JC_COMMIT_CAPACITY;
	return 0;
}

static int sys_unused_commit(ARGS)
{
	size_t left = JC_COMMIT_CAPACITY - vm->tx_used;

	(void)a;
	r[0] = (jc_word)(left > 0x7FFF ? 0x7FFF : left);
	return 0;
}

static int sys_previous_aid(ARGS)
{
	int i = vm->prev_ctx == JC_CTX_JCRE ? -1 : jc_ctx_applet(vm, vm->prev_ctx);

	(void)a;
	r[0] = i >= 0 ? (jc_word)vm->applets[i].aid_obj : 0;
	return 0;
}

static int sys_tx_depth(ARGS)
{
	(void)a;
	r[0] = vm->tx_depth;
	return 0;
}

static int sys_version(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 0x0302;
	return 0;
}

static int sys_is_transient(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	if (o && (o->flags & JC_OF_VIEW))
		o = jc_obj(vm, o->view_of);
	r[0] = o ? o->mem : 0;
	return 0;
}

static int make_transient(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t type)
{
	int16_t n = a[0];
	int8_t ev = (int8_t)a[1];
	jc_ref x;

	if (ev != JC_MEM_RESET && ev != JC_MEM_DESELECT)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (n < 0)
		return jc_throw(vm, JC_EXC_NEGATIVE_SIZE, 0);
	/* CLEAR_ON_DESELECT only for the context of the selected applet */
	if (ev == JC_MEM_DESELECT && vm->ctx != JC_CTX_JCRE &&
	    (vm->current_applet < 0 || jc_applet_ctx(vm, vm->current_applet) != vm->ctx) && !vm->install_aid)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_TRANSIENT);
	x = jc_new_array(vm, type, (uint16_t)n, 0, (uint8_t)ev, vm->ctx);
	if (!x)
		return -1;
	r[0] = (jc_word)x;
	return 0;
}

static int sys_transient_boolean(ARGS)
{
	return make_transient(vm, a, r, JC_T_BOOLEAN);
}

static int sys_transient_byte(ARGS)
{
	return make_transient(vm, a, r, JC_T_BYTE);
}

static int sys_transient_short(ARGS)
{
	return make_transient(vm, a, r, JC_T_SHORT);
}

static int sys_transient_object(ARGS)
{
	return make_transient(vm, a, r, JC_T_REFERENCE);
}

static size_t available(struct jc_vm *vm, int8_t type)
{
	if (type == JC_MEM_PERSISTENT)
		return jc_heap_available(vm, JC_MEM_PERSISTENT);
	if (type == JC_MEM_RESET || type == JC_MEM_DESELECT)
		return jc_heap_available(vm, JC_MEM_RESET);
	return (size_t)-1;
}

static int sys_available(ARGS)
{
	size_t n = available(vm, (int8_t)a[0]);

	if (n == (size_t)-1)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	r[0] = (jc_word)(n > 0x7FFF ? 0x7FFF : n);
	return 0;
}

static int sys_available_short(ARGS)
{
	size_t n = available(vm, (int8_t)a[2]);
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));
	uint8_t *d, buf[4];
	uint16_t len;

	(void)r;
	if (n == (size_t)-1)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type != JC_T_SHORT)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (jc_any_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &len, &o) < 0 || jc_check_range(vm, a[1], 2, len) < 0)
		return -1;
	jc_put_short(buf, (int16_t)(n >> 16));
	jc_put_short(buf + 2, (int16_t)n);
	return jc_heap_write(vm, o, d + 2 * a[1], buf, 4, true);
}

static int sys_available_bytes(ARGS)
{
	size_t n = available(vm, (int8_t)a[2]);
	uint8_t *d, buf[4];
	uint16_t len;
	struct jc_obj *o;

	(void)r;
	if (n == (size_t)-1)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &len, &o) < 0 || jc_check_range(vm, a[1], 4, len) < 0)
		return -1;
	jc_put_short(buf, (int16_t)(n >> 16));
	jc_put_short(buf + 2, (int16_t)n);
	return jc_heap_write(vm, o, d + a[1], buf, 4, true);
}

static int sys_deletion_supported(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 1;
	return 0;
}

static int sys_request_deletion(ARGS)
{
	(void)a;
	(void)r;
	vm->gc_requested = true;
	return 0;
}

static int sys_channel(ARGS)
{
	(void)a;
	r[0] = (jc_word)jc_assigned_channel(vm);
	return 0;
}

static int sys_applet_active(ARGS)
{
	uint8_t aid[16];
	size_t n = jc_aid_bytes(vm, jc_arg_ref(a, 0), aid);
	int i, c;

	if (!jc_obj(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = 0;
	i = n ? jc_applet_find(vm, aid, n) : -1;
	for (c = 0; i >= 0 && c < JC_CHANNELS; c++)
		if (vm->active[c] == i)
			r[0] = 1;
	return 0;
}

static const uint8_t array_types[] = { 0, JC_T_BOOLEAN, JC_T_BYTE, JC_T_SHORT, JC_T_INT, JC_T_REFERENCE };

static int sys_global_array(ARGS)
{
	int8_t type = (int8_t)a[0];
	int16_t n = a[1];
	jc_ref x;

	if (type < 1 || type > 5 || (type == 4 && !jc_int_supported()))
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (n < 0)
		return jc_throw(vm, JC_EXC_NEGATIVE_SIZE, 0);
	x = jc_new_array(vm, array_types[type], (uint16_t)n, 0, JC_MEM_RESET, JC_CTX_JCRE);
	if (!x)
		return -1;
	vm->objs[x].flags |= JC_OF_GLOBAL | JC_OF_TEMP_ENTRY;
	r[0] = (jc_word)x;
	return 0;
}

/* JCSystem.makeArrayView and the typed variants (RES 5.3) */
static int make_view(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t want)
{
	struct jc_obj *src = jc_obj(vm, jc_arg_ref(a, 0)), *v, *shared;
	int16_t off = a[1], len = a[2], attr = a[3];
	uint8_t ctx = vm->ctx, src_attr = 0x03;
	jc_ref parent, x;
	uint16_t base = 0;

	if (!src)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (src->type < JC_T_BOOLEAN || src->type > JC_T_REFERENCE || (want && src->type != want))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (!jc_fw_access(vm, src))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (attr & ~0x03)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (off < 0 || len < 0 || off + len > src->len)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	parent = jc_arg_ref(a, 0);
	if (src->flags & JC_OF_VIEW) {
		base = src->view_off;
		src_attr = src->view_attr;
		parent = src->view_of;
	}
	if (attr & ~src_attr)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	shared = jc_obj(vm, jc_arg_ref(a, 4));
	if (shared) {
		struct jc_class *c = jc_obj_class(vm, shared);

		if (!c || !(c->flags & JC_CLASS_SHAREABLE))
			return jc_throw(vm, JC_EXC_SECURITY, 0);
		ctx = shared->ctx;
	}
	x = jc_new_array(vm, src->type, 0, src->cls, jc_obj(vm, parent)->mem, ctx);
	if (!x)
		return -1;
	v = &vm->objs[x];
	v->flags |= JC_OF_VIEW | JC_OF_TEMP_ENTRY;
	v->len = (uint16_t)len;
	v->view_of = parent;
	v->view_off = (uint16_t)(base + off);
	v->view_attr = (uint8_t)attr;
	r[0] = (jc_word)x;
	return 0;
}

int jc_make_transient_array(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t type)
{
	return make_transient(vm, a, r, type);
}

int jc_make_array_view(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t type)
{
	return make_view(vm, a, r, type);
}

static int sys_view(ARGS)
{
	return make_view(vm, a, r, 0);
}

static int sys_view_boolean(ARGS)
{
	return make_view(vm, a, r, JC_T_BOOLEAN);
}

static int sys_view_byte(ARGS)
{
	return make_view(vm, a, r, JC_T_BYTE);
}

static int sys_view_short(ARGS)
{
	return make_view(vm, a, r, JC_T_SHORT);
}

static int sys_is_view(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = (o->flags & JC_OF_VIEW) != 0;
	return 0;
}

static int sys_attributes(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (!(o->flags & JC_OF_VIEW))
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	r[0] = o->view_attr;
	return 0;
}

/* ------------------------------------------------------------------------
 * OwnerPIN and the PINs of OwnerPINBuilder
 * ---------------------------------------------------------------------- */

enum { PIN_LIMIT, PIN_MAX, PIN_TRIES, PIN_LEN, PIN_VALUE, PIN_VALIDATED, PIN_PRE, PIN_CELLS };

static struct jc_class *pin_class(struct jc_vm *vm)
{
	return cls(vm, "javacard/framework/OwnerPIN");
}

static uint8_t *pin_state(struct jc_vm *vm, jc_ref p)
{
	return jc_native_state(vm, p, pin_class(vm));
}

static int16_t pin_get(const uint8_t *s, int i)
{
	return jc_get_short(s + 2 * i);
}

/* internal state of a PIN: outside any transaction */
static int pin_set(struct jc_vm *vm, jc_ref p, uint8_t *s, int i, int16_t v)
{
	uint8_t b[2];

	jc_put_short(b, v);
	return jc_heap_write(vm, jc_obj(vm, p), s + 2 * i, b, 2, false);
}

static int pin_init(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);
	int8_t limit = (int8_t)a[1], max = (int8_t)a[2];
	struct jc_obj *o = jc_obj(vm, p);
	jc_ref value, valid;

	(void)r;
	if (!s || !o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (limit < 1 || max < 1)
		return jc_throw(vm, JC_EXC_PIN, JC_PE_ILLEGAL_VALUE);
	value = jc_new_array(vm, JC_T_BYTE, (uint16_t)max, 0, JC_MEM_PERSISTENT, o->ctx);
	if (!value)
		return -1;
	valid = jc_new_array(vm, JC_T_BOOLEAN, 1, 0, JC_MEM_RESET, o->ctx);
	if (!valid)
		return -1;
	if (pin_set(vm, p, s, PIN_LIMIT, limit) < 0 || pin_set(vm, p, s, PIN_MAX, max) < 0 ||
	    pin_set(vm, p, s, PIN_TRIES, limit) < 0 || pin_set(vm, p, s, PIN_LEN, 0) < 0 ||
	    pin_set(vm, p, s, PIN_VALUE, (int16_t)value) < 0 || pin_set(vm, p, s, PIN_VALIDATED, (int16_t)valid) < 0)
		return -1;
	return 0;
}

static struct jc_obj *pin_flag(struct jc_vm *vm, const uint8_t *s)
{
	return jc_obj(vm, (jc_ref)pin_get(s, PIN_VALIDATED));
}

/* the protected methods that a subclass may override (tokens of OwnerPIN) */
#define TOK_GET_VALIDATED 3
#define TOK_SET_VALIDATED 7

static int set_validated(struct jc_vm *vm, jc_ref p, bool v)
{
	jc_word args[2] = { (jc_word)p, v };

	return jc_call_virtual(vm, p, pin_class(vm), TOK_SET_VALIDATED, args, 2, NULL);
}

static int get_validated(struct jc_vm *vm, jc_ref p, bool *v)
{
	jc_word args[1] = { (jc_word)p }, ret[2] = { 0, 0 };

	if (jc_call_virtual(vm, p, pin_class(vm), TOK_GET_VALIDATED, args, 1, ret) < 0)
		return -1;
	*v = ret[0] != 0;
	return 0;
}

static int pin_get_validated_flag(ARGS)
{
	uint8_t *s = pin_state(vm, jc_arg_ref(a, 0));
	struct jc_obj *f = s ? pin_flag(vm, s) : NULL;

	r[0] = f && f->data[0];
	return 0;
}

static int pin_set_validated_flag(ARGS)
{
	uint8_t *s = pin_state(vm, jc_arg_ref(a, 0));
	struct jc_obj *f = s ? pin_flag(vm, s) : NULL;

	(void)r;
	if (f)
		f->data[0] = a[1] ? 1 : 0;
	return 0;
}

/* compare a candidate with the PIN; tries are counted by the caller */
static int pin_compare(struct jc_vm *vm, const uint8_t *s, jc_word *a, bool *match)
{
	uint8_t *d, *v;
	uint16_t len, vlen;
	int8_t n = (int8_t)a[3];
	struct jc_obj *vo = jc_obj(vm, (jc_ref)pin_get(s, PIN_VALUE));

	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[2], n, len) < 0)
		return -1;
	v = vo ? jc_array_data(vm, vo, &vlen) : NULL;
	*match = v && n == pin_get(s, PIN_LEN) && !ss_ct_memcmp(v, d + a[2], (size_t)n);
	return 0;
}

static int pin_check(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);
	bool match = false;
	int16_t tries;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = 0;
	if (set_validated(vm, p, false) < 0)
		return -1;
	tries = pin_get(s, PIN_TRIES);
	if (tries <= 0)
		return 0;
	/* counted before the comparison, and kept over a power loss */
	if (pin_set(vm, p, s, PIN_TRIES, (int16_t)(tries - 1)) < 0)
		return -1;
	jc_store_flush(vm);
	if (pin_compare(vm, s, a, &match) < 0)
		return -1;
	if (!match)
		return 0;
	if (pin_set(vm, p, s, PIN_TRIES, pin_get(s, PIN_LIMIT)) < 0 || set_validated(vm, p, true) < 0)
		return -1;
	r[0] = 1;
	return 0;
}

static int pin_tries(ARGS)
{
	uint8_t *s = pin_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = pin_get(s, PIN_TRIES);
	return 0;
}

static int pin_is_validated(ARGS)
{
	bool v;

	if (get_validated(vm, jc_arg_ref(a, 0), &v) < 0)
		return -1;
	r[0] = v;
	return 0;
}

static int pin_reset(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);
	bool v;

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (get_validated(vm, p, &v) < 0)
		return -1;
	if (!v)
		return 0;
	if (set_validated(vm, p, false) < 0)
		return -1;
	return pin_set(vm, p, s, PIN_TRIES, pin_get(s, PIN_LIMIT));
}

static int pin_reset_unblock(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (set_validated(vm, p, false) < 0)
		return -1;
	return pin_set(vm, p, s, PIN_TRIES, pin_get(s, PIN_LIMIT));
}

static int pin_update(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p), *d, *v;
	struct jc_obj *vo;
	uint16_t len, vlen;
	int8_t n = (int8_t)a[3];

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[2], n, len) < 0)
		return -1;
	if (n > pin_get(s, PIN_MAX) || n < 0)
		return jc_throw(vm, JC_EXC_PIN, JC_PE_ILLEGAL_VALUE);
	vo = jc_obj(vm, (jc_ref)pin_get(s, PIN_VALUE));
	v = vo ? jc_array_data(vm, vo, &vlen) : NULL;
	if (!v)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_heap_write(vm, vo, v, d + a[2], (size_t)n, false) < 0 || pin_set(vm, p, s, PIN_LEN, n) < 0 ||
	    pin_set(vm, p, s, PIN_TRIES, pin_get(s, PIN_LIMIT)) < 0)
		return -1;
	return set_validated(vm, p, false);
}

/* OwnerPINx */
static int pinx_get_limit(ARGS)
{
	uint8_t *s = pin_state(vm, jc_arg_ref(a, 0));

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = pin_get(s, PIN_LIMIT);
	return 0;
}

static int pinx_set_limit(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);
	int8_t limit = (int8_t)a[1];

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (limit < 1)
		return jc_throw(vm, JC_EXC_PIN, JC_PE_ILLEGAL_VALUE);
	if (pin_set(vm, p, s, PIN_LIMIT, limit) < 0)
		return -1;
	if (pin_get(s, PIN_TRIES) > limit)
		return pin_set(vm, p, s, PIN_TRIES, limit);
	return 0;
}

static int pinx_set_tries(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);
	int8_t n = (int8_t)a[1];

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (n < 0 || n > pin_get(s, PIN_LIMIT))
		return jc_throw(vm, JC_EXC_PIN, JC_PE_ILLEGAL_VALUE);
	return pin_set(vm, p, s, PIN_TRIES, n);
}

/* OwnerPINxWithPredecrement: the try counter is decremented by the caller
 * before check(), which then does not decrement it */
static int pinx_decrement(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);
	int16_t tries;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	tries = pin_get(s, PIN_TRIES);
	if (tries <= 0)
		return jc_throw(vm, JC_EXC_PIN, JC_PE_ILLEGAL_STATE);
	if (pin_set(vm, p, s, PIN_TRIES, (int16_t)(tries - 1)) < 0 || pin_set(vm, p, s, PIN_PRE, 1) < 0)
		return -1;
	jc_store_flush(vm);
	r[0] = (jc_word)(tries - 1);
	return 0;
}

static int pinx_pre_check(ARGS)
{
	jc_ref p = jc_arg_ref(a, 0);
	uint8_t *s = pin_state(vm, p);
	bool match = false;

	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = 0;
	if (set_validated(vm, p, false) < 0)
		return -1;
	if (!pin_get(s, PIN_PRE))
		return jc_throw(vm, JC_EXC_PIN, JC_PE_ILLEGAL_STATE);
	if (pin_set(vm, p, s, PIN_PRE, 0) < 0)
		return -1;
	if (pin_compare(vm, s, a, &match) < 0)
		return -1;
	if (!match)
		return 0;
	if (pin_set(vm, p, s, PIN_TRIES, pin_get(s, PIN_LIMIT)) < 0 || set_validated(vm, p, true) < 0)
		return -1;
	r[0] = 1;
	return 0;
}

static const struct jc_api_method pinx_methods[] = {
	{ 9, 0, "getTryLimit()B" },
	{ 10, 0, "setTryLimit(B)V" },
	{ 11, 0, "setTriesRemaining(B)V" },
};

static const struct jc_api_method pinx_pre_methods[] = {
	{ 9, 0, "getTryLimit()B" },	    { 10, 0, "setTryLimit(B)V" },
	{ 11, 0, "setTriesRemaining(B)V" }, { 12, 0, "decrementTriesRemaining()B" },
	{ 1, 0, "check([BSB)Z" },
};

const struct jc_hidden_def jc_hidden_pinx = {
	.name = "jcre/OwnerPINx",
	.super = "javacard/framework/OwnerPIN",
	.ifaces = { "javacard/framework/PIN", "javacard/framework/OwnerPINx" },
	.vt_count = 12,
	.n_methods = 3,
	.methods = pinx_methods,
};

const struct jc_hidden_def jc_hidden_pinx_pre = {
	.name = "jcre/OwnerPINxWithPredecrement",
	.super = "javacard/framework/OwnerPIN",
	.ifaces = { "javacard/framework/PIN", "javacard/framework/OwnerPINx",
		    "javacard/framework/OwnerPINxWithPredecrement" },
	.vt_count = 13,
	.n_methods = 5,
	.methods = pinx_pre_methods,
};

static int pin_build(ARGS)
{
	int8_t limit = (int8_t)a[0], max = (int8_t)a[1], type = (int8_t)a[2];
	struct jc_class *c;
	jc_word args[3];
	jc_ref p;

	if (type == 1)
		c = pin_class(vm);
	else if (type == 2)
		c = jc_class_by_id(vm, JC_HIDDEN_SLOT << 8 | 0);
	else if (type == 3)
		c = jc_class_by_id(vm, JC_HIDDEN_SLOT << 8 | 1);
	else
		return jc_throw(vm, JC_EXC_PIN, JC_PE_ILLEGAL_VALUE);
	p = jc_new_instance(vm, c, vm->ctx);
	if (!p)
		return -1;
	args[0] = (jc_word)p;
	args[1] = limit;
	args[2] = max;
	if (pin_init(vm, args, NULL) < 0)
		return -1;
	r[0] = (jc_word)p;
	return 0;
}

/* ------------------------------------------------------------------------
 * Util
 * ---------------------------------------------------------------------- */

static int util_compare(ARGS)
{
	uint8_t *s, *d;
	uint16_t sl, dl;
	int16_t n = a[4];
	int i;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &s, &sl, NULL) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_READ, &d, &dl, NULL) < 0)
		return -1;
	if (n < 0 || jc_check_range(vm, a[1], n, sl) < 0 || jc_check_range(vm, a[3], n, dl) < 0)
		return n < 0 ? jc_throw(vm, JC_EXC_ARRAY_INDEX, 0) : -1;
	r[0] = 0;
	for (i = 0; i < n; i++)
		if (s[a[1] + i] != d[a[3] + i]) {
			r[0] = s[a[1] + i] < d[a[3] + i] ? -1 : 1;
			break;
		}
	return 0;
}

static int copy(struct jc_vm *vm, jc_word *a, jc_word *r, bool atomic)
{
	uint8_t *s, *d;
	uint16_t sl, dl;
	int16_t n = a[4];
	struct jc_obj *dst;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &s, &sl, NULL) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 2), JC_ACC_WRITE, &d, &dl, &dst) < 0)
		return -1;
	if (n < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (jc_check_range(vm, a[1], n, sl) < 0 || jc_check_range(vm, a[3], n, dl) < 0)
		return -1;
	/* an atomic copy outside a transaction is atomic by itself here */
	if (jc_heap_write(vm, dst, d + a[3], s + a[1], (size_t)n, atomic) < 0)
		return -1;
	r[0] = (jc_word)(a[3] + n);
	return 0;
}

static int util_copy(ARGS)
{
	return copy(vm, a, r, true);
}

static int util_copy_nonatomic(ARGS)
{
	return copy(vm, a, r, false);
}

static int fill(struct jc_vm *vm, jc_word *a, jc_word *r, bool atomic)
{
	uint8_t *d, buf[256];
	uint16_t dl;
	int16_t off = a[1], n = a[2], done = 0;
	struct jc_obj *dst;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &dl, &dst) < 0)
		return -1;
	if (n < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (jc_check_range(vm, off, n, dl) < 0)
		return -1;
	memset(buf, (uint8_t)a[3], sizeof(buf));
	while (done < n) {
		int16_t k = (int16_t)(n - done > (int16_t)sizeof(buf) ? (int16_t)sizeof(buf) : n - done);

		if (jc_heap_write(vm, dst, d + off + done, buf, (size_t)k, atomic) < 0)
			return -1;
		done = (int16_t)(done + k);
	}
	r[0] = (jc_word)(off + n);
	return 0;
}

static int util_fill(ARGS)
{
	return fill(vm, a, r, true);
}

static int util_fill_nonatomic(ARGS)
{
	return fill(vm, a, r, false);
}

static int util_get_short(ARGS)
{
	uint8_t *d;
	uint16_t len;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[1], 2, len) < 0)
		return -1;
	r[0] = jc_get_short(d + a[1]);
	return 0;
}

static int util_make_short(ARGS)
{
	(void)vm;
	r[0] = (jc_word)((uint8_t)a[0] << 8 | (uint8_t)a[1]);
	return 0;
}

static int util_set_short(ARGS)
{
	uint8_t *d, b[2];
	uint16_t len;
	struct jc_obj *o;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &len, &o) < 0 || jc_check_range(vm, a[1], 2, len) < 0)
		return -1;
	jc_put_short(b, a[2]);
	if (jc_heap_write(vm, o, d + a[1], b, 2, true) < 0)
		return -1;
	r[0] = (jc_word)(a[1] + 2);
	return 0;
}

/* ------------------------------------------------------------------------
 * SensitiveArrays
 * ---------------------------------------------------------------------- */

static int sa_assert(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	(void)r;
	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type < JC_T_BOOLEAN || o->type > JC_T_INT)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	/* contents are held in memory the host protects: always intact */
	return 0;
}

static int sa_is_sensitive(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->flags & JC_OF_VIEW)
		o = jc_obj(vm, o->view_of);
	/* the bit of an instance says exported (RMI) */
	r[0] = o && o->type != JC_T_INSTANCE && (o->flags & JC_OF_SENSITIVE);
	return 0;
}

static int sa_supported(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 1;
	return 0;
}

static int sa_make(ARGS)
{
	int8_t type = (int8_t)a[0], mem = (int8_t)a[1];
	int16_t n = a[2];
	jc_ref x;

	if (type < 1 || type > 4 || (type == 4 && !jc_int_supported()) || mem < 0 || mem > 2)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (n < 0)
		return jc_throw(vm, JC_EXC_NEGATIVE_SIZE, 0);
	x = jc_new_array(vm, array_types[type], (uint16_t)n, 0, (uint8_t)mem, vm->ctx);
	if (!x)
		return -1;
	vm->objs[x].flags |= JC_OF_SENSITIVE;
	r[0] = (jc_word)x;
	return 0;
}

static int sa_clear(ARGS)
{
	uint8_t *d;
	uint16_t len;
	struct jc_obj *o;
	size_t es;

	if (jc_any_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &len, &o) < 0)
		return -1;
	if (!(o->flags & JC_OF_VIEW ? jc_obj(vm, o->view_of)->flags & JC_OF_SENSITIVE : o->flags & JC_OF_SENSITIVE))
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	es = jc_elem_size(o->type);
	/* cleared at once, also in a transaction */
	memset(d, 0, (size_t)len * es);
	jc_heap_dirty(vm);
	r[0] = 0;
	return 0;
}

/* ------------------------------------------------------------------------
 * Resources (static resources of CAP format 2.3)
 * ---------------------------------------------------------------------- */

static int res_get(ARGS)
{
	(void)a;
	return jc_resources(vm, r);
}

static int res_size(ARGS)
{
	return jc_resource_size(vm, jc_arg_ref(a, 0), a[1], r);
}

static int res_view(ARGS)
{
	return jc_resource_view(vm, jc_arg_ref(a, 0), a[1], 0, -1, r);
}

static int res_view_range(ARGS)
{
	return jc_resource_view(vm, jc_arg_ref(a, 0), a[1], a[2], a[3], r);
}

/* ------------------------------------------------------------------------
 * The table
 * ---------------------------------------------------------------------- */

#define FW "javacard/framework/"
#define N(c, s, f)                  \
	{                           \
		FW c, s, f, 0, 0, 0 \
	}
#define STATE(c, cells, rf, rc)                 \
	{                                       \
		FW c, NULL, NULL, cells, rf, rc \
	}
#define STATE_NO_NEW(c, cells, rf, rc)               \
	{                                            \
		FW c, NULL, jc_no_new, cells, rf, rc \
	}
#define EXC(c, t)                                                                                                  \
	N(c, "<init>(S)V", exc_init), N(c, "getReason()S", exc_get_reason), N(c, "setReason(S)V", exc_set_reason), \
		N(c, "throwIt(S)V", t)

const struct jc_native jc_natives_framework[] = {
	/* Applet */
	N("Applet", "<init>()V", nop),
	N("Applet", "register()V", applet_register),
	N("Applet", "register([BSB)V", applet_register_aid),
	N("Applet", "selectingApplet()Z", applet_selecting),
	N("Applet", "deselect()V", nop),
	N("Applet", "getShareableInterfaceObject(Ljavacard/framework/AID;B)Ljavacard/framework/Shareable;",
	  applet_get_sio),
	N("Applet", "select()Z", applet_select),
	N("Applet", "install([BSB)V", applet_install),
	N("Applet", "reSelectingApplet()Z", applet_reselecting),
	/* exceptions */
	STATE("CardException", 1, 0, 0),
	EXC("CardException", throw_card),
	STATE("CardRuntimeException", 1, 0, 0),
	EXC("CardRuntimeException", throw_card_runtime),
	EXC("ISOException", throw_iso),
	EXC("APDUException", throw_apdu),
	EXC("SystemException", throw_system),
	EXC("TransactionException", throw_transaction),
	EXC("PINException", throw_pin),
	{ "javacard/framework/service/ServiceException", "<init>(S)V", exc_init, 0, 0, 0 },
	{ "javacard/framework/service/ServiceException", "throwIt(S)V", throw_service, 0, 0, 0 },
	N("UserException", "<init>()V", exc_init0),
	N("UserException", "<init>(S)V", exc_init),
	N("UserException", "throwIt(S)V", throw_user),
	/* AID */
	STATE("AID", 9, 0, 0),
	N("AID", "<init>([BSB)V", aid_init),
	N("AID", "equals(Ljava/lang/Object;)Z", aid_equals_obj),
	N("AID", "RIDEquals(Ljavacard/framework/AID;)Z", aid_rid_equals),
	N("AID", "equals([BSB)Z", aid_equals_bytes),
	N("AID", "getBytes([BS)B", aid_get_bytes),
	N("AID", "partialEquals([BSB)Z", aid_partial_equals),
	N("AID", "getPartialBytes(S[BSB)B", aid_get_partial_bytes),
	/* JCSystem */
	N("JCSystem", "abortTransaction()V", sys_abort),
	N("JCSystem", "beginTransaction()V", sys_begin),
	N("JCSystem", "commitTransaction()V", sys_commit),
	N("JCSystem", "getAID()Ljavacard/framework/AID;", sys_get_aid),
	N("JCSystem", "getAppletShareableInterfaceObject(Ljavacard/framework/AID;B)Ljavacard/framework/Shareable;",
	  sys_get_sio),
	N("JCSystem", "getMaxCommitCapacity()S", sys_max_commit),
	N("JCSystem", "getPreviousContextAID()Ljavacard/framework/AID;", sys_previous_aid),
	N("JCSystem", "getTransactionDepth()B", sys_tx_depth),
	N("JCSystem", "getUnusedCommitCapacity()S", sys_unused_commit),
	N("JCSystem", "getVersion()S", sys_version),
	N("JCSystem", "isTransient(Ljava/lang/Object;)B", sys_is_transient),
	N("JCSystem", "lookupAID([BSB)Ljavacard/framework/AID;", sys_lookup_aid),
	N("JCSystem", "makeTransientBooleanArray(SB)[Z", sys_transient_boolean),
	N("JCSystem", "makeTransientByteArray(SB)[B", sys_transient_byte),
	N("JCSystem", "makeTransientObjectArray(SB)[Ljava/lang/Object;", sys_transient_object),
	N("JCSystem", "makeTransientShortArray(SB)[S", sys_transient_short),
	N("JCSystem", "getAvailableMemory(B)S", sys_available),
	N("JCSystem", "isObjectDeletionSupported()Z", sys_deletion_supported),
	N("JCSystem", "requestObjectDeletion()V", sys_request_deletion),
	N("JCSystem", "getAssignedChannel()B", sys_channel),
	N("JCSystem", "isAppletActive(Ljavacard/framework/AID;)Z", sys_applet_active),
	N("JCSystem", "makeGlobalArray(BS)Ljava/lang/Object;", sys_global_array),
	N("JCSystem", "getAvailableMemory([SSB)V", sys_available_short),
	N("JCSystem", "makeArrayView(Ljava/lang/Object;SSSLjavacard/framework/Shareable;)Ljava/lang/Object;", sys_view),
	N("JCSystem", "isArrayView(Ljava/lang/Object;)Z", sys_is_view),
	N("JCSystem", "getAttributes(Ljava/lang/Object;)S", sys_attributes),
	N("JCSystem", "makeBooleanArrayView([ZSSSLjavacard/framework/Shareable;)[Z", sys_view_boolean),
	N("JCSystem", "makeByteArrayView([BSSSLjavacard/framework/Shareable;)[B", sys_view_byte),
	N("JCSystem", "makeShortArrayView([SSSSLjavacard/framework/Shareable;)[S", sys_view_short),
	N("JCSystem", "getAvailableMemory([BSB)V", sys_available_bytes),
	/* OwnerPIN */
	{ FW "OwnerPIN", NULL, NULL, PIN_CELLS, PIN_VALUE, 2 },
	N("OwnerPIN", "<init>(BB)V", pin_init),
	N("OwnerPIN", "check([BSB)Z", pin_check),
	N("OwnerPIN", "getTriesRemaining()B", pin_tries),
	N("OwnerPIN", "getValidatedFlag()Z", pin_get_validated_flag),
	N("OwnerPIN", "isValidated()Z", pin_is_validated),
	N("OwnerPIN", "reset()V", pin_reset),
	N("OwnerPIN", "resetAndUnblock()V", pin_reset_unblock),
	N("OwnerPIN", "setValidatedFlag(Z)V", pin_set_validated_flag),
	N("OwnerPIN", "update([BSB)V", pin_update),
	{ "jcre/OwnerPINx", "getTryLimit()B", pinx_get_limit, 0, 0, 0 },
	{ "jcre/OwnerPINx", "setTryLimit(B)V", pinx_set_limit, 0, 0, 0 },
	{ "jcre/OwnerPINx", "setTriesRemaining(B)V", pinx_set_tries, 0, 0, 0 },
	{ "jcre/OwnerPINxWithPredecrement", "getTryLimit()B", pinx_get_limit, 0, 0, 0 },
	{ "jcre/OwnerPINxWithPredecrement", "setTryLimit(B)V", pinx_set_limit, 0, 0, 0 },
	{ "jcre/OwnerPINxWithPredecrement", "setTriesRemaining(B)V", pinx_set_tries, 0, 0, 0 },
	{ "jcre/OwnerPINxWithPredecrement", "decrementTriesRemaining()B", pinx_decrement, 0, 0, 0 },
	{ "jcre/OwnerPINxWithPredecrement", "check([BSB)Z", pinx_pre_check, 0, 0, 0 },
	N("OwnerPINBuilder", "buildOwnerPIN(BBB)Ljavacard/framework/PIN;", pin_build),
	/* Util */
	N("Util", "arrayCompare([BS[BSS)B", util_compare),
	N("Util", "arrayCopy([BS[BSS)S", util_copy),
	N("Util", "arrayCopyNonAtomic([BS[BSS)S", util_copy_nonatomic),
	N("Util", "arrayFillNonAtomic([BSSB)S", util_fill_nonatomic),
	N("Util", "getShort([BS)S", util_get_short),
	N("Util", "makeShort(BB)S", util_make_short),
	N("Util", "setShort([BSS)S", util_set_short),
	N("Util", "arrayFill([BSSB)S", util_fill),
	/* SensitiveArrays */
	N("SensitiveArrays", "assertIntegrity(Ljava/lang/Object;)V", sa_assert),
	N("SensitiveArrays", "isIntegritySensitive(Ljava/lang/Object;)Z", sa_is_sensitive),
	N("SensitiveArrays", "isIntegritySensitiveArraysSupported()Z", sa_supported),
	N("SensitiveArrays", "makeIntegritySensitiveArray(BBS)Ljava/lang/Object;", sa_make),
	N("SensitiveArrays", "clearArray(Ljava/lang/Object;)S", sa_clear),
	/* Resources */
	STATE_NO_NEW("Resources", 1, 0, 0),
	N("Resources", "getResources()Ljavacard/framework/Resources;", res_get),
	N("Resources", "getSize(S)S", res_size),
	N("Resources", "getView(S)[B", res_view),
	N("Resources", "getView(SSS)[B", res_view_range),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
