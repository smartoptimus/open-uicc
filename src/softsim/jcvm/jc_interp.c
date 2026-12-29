/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The byte code interpreter (JCVM specification chapter 7) with the firewall
 * of the Runtime Environment Specification 6.2.8: every access to an object
 * of another context is checked, and invocations of methods of objects of
 * another context switch to that context.
 *
 * Frames live on one stack of words: the arguments and locals of a method,
 * then its operand stack. A native (an API method in C) works on the words
 * of its arguments on the caller's operand stack. jc_invoke() runs a method
 * from C until it returns, also from a native that calls back into byte
 * code (Applet.process from the runtime, a virtual method of an applet's
 * subclass of an API class).
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include "jcvm_i.h"

#define U2(p) ((uint16_t)((p)[0] << 8 | (p)[1]))
#define S2(p) ((int16_t)U2(p))
#define S4(p) ((int32_t)((uint32_t)(p)[0] << 24 | (uint32_t)(p)[1] << 16 | (uint32_t)(p)[2] << 8 | (p)[3]))

static const char *const exc_class[JC_EXC_COUNT] = {
	[JC_EXC_ARITHMETIC] = "java/lang/ArithmeticException",
	[JC_EXC_ARRAY_INDEX] = "java/lang/ArrayIndexOutOfBoundsException",
	[JC_EXC_ARRAY_STORE] = "java/lang/ArrayStoreException",
	[JC_EXC_CLASS_CAST] = "java/lang/ClassCastException",
	[JC_EXC_INDEX] = "java/lang/IndexOutOfBoundsException",
	[JC_EXC_NEGATIVE_SIZE] = "java/lang/NegativeArraySizeException",
	[JC_EXC_NULL] = "java/lang/NullPointerException",
	[JC_EXC_SECURITY] = "java/lang/SecurityException",
	[JC_EXC_ISO] = "javacard/framework/ISOException",
	[JC_EXC_APDU] = "javacard/framework/APDUException",
	[JC_EXC_SYSTEM] = "javacard/framework/SystemException",
	[JC_EXC_TRANSACTION] = "javacard/framework/TransactionException",
	[JC_EXC_PIN] = "javacard/framework/PINException",
	[JC_EXC_CARD_RUNTIME] = "javacard/framework/CardRuntimeException",
	[JC_EXC_CARD] = "javacard/framework/CardException",
	[JC_EXC_USER] = "javacard/framework/UserException",
	[JC_EXC_CRYPTO] = "javacard/security/CryptoException",
	[JC_EXC_UICC] = "uicc/access/UICCException",
	[JC_EXC_ADMIN] = "uicc/access/fileadministration/AdminException",
	[JC_EXC_TOOLKIT] = "uicc/toolkit/ToolkitException",
	[JC_EXC_UICC_SYSTEM] = "uicc/system/UICCSystemException",
	[JC_EXC_SUSPEND] = "uicc/suspendresume/SuspendException",
	[JC_EXC_SUCI] = "uicc/usim/suci/SUCIException",
	[JC_EXC_GEOLOCATION] = "uicc/usim/geolocation/GeoLocationException",
	[JC_EXC_SIM_TOOLKIT] = "sim/toolkit/ToolkitException",
	[JC_EXC_SIM_VIEW] = "sim/access/SIMViewException",
	[JC_EXC_SERVICE] = "javacard/framework/service/ServiceException",
	[JC_EXC_UTIL] = "javacardx/framework/util/UtilException",
	[JC_EXC_DATETIME] = "javacardx/framework/time/DateTimeException",
	[JC_EXC_TLV] = "javacardx/framework/tlv/TLVException",
	[JC_EXC_STRING] = "javacardx/framework/string/StringException",
};

const char *jc_exc_class_name(enum jc_exc e)
{
	return e < JC_EXC_COUNT ? exc_class[e] : NULL;
}

/* ------------------------------------------------------------------------
 * Exceptions
 * ---------------------------------------------------------------------- */

int jc_throw(struct jc_vm *vm, enum jc_exc e, int16_t reason)
{
	jc_ref r = e < JC_EXC_COUNT ? vm->sys_exc[e] : 0;
	struct jc_obj *o = jc_obj(vm, r);

	if (!o) {
		/* before the runtime is up: no instance */
		vm->thrown = 0xFFFF;
		return -1;
	}
	if (e >= JC_EXC_ISO && o->len >= 1)
		/* the reason: the first word of CardRuntimeException/CardException */
		jc_put_short(o->data, reason);
	vm->thrown = r;
	return -1;
}

int jc_throw_ref(struct jc_vm *vm, jc_ref exc)
{
	if (!jc_obj(vm, exc))
		return jc_throw(vm, JC_EXC_NULL, 0);
	vm->thrown = exc;
	return -1;
}

/* ------------------------------------------------------------------------
 * Firewall (RES 6.2.8)
 * ---------------------------------------------------------------------- */

static bool selected_ctx(struct jc_vm *vm, uint8_t ctx)
{
	return vm->current_applet >= 0 && vm->applets[vm->current_applet].used &&
	       vm->pkgs[vm->applets[vm->current_applet].pkg_slot].ctx == ctx;
}

bool jc_fw_access_from(struct jc_vm *vm, const struct jc_obj *o, uint8_t ctx)
{
	if (ctx == JC_CTX_JCRE)
		return true;
	/* a CLEAR_ON_DESELECT array of a context other than the selected one */
	if (o->type != JC_T_INSTANCE && o->mem == JC_MEM_DESELECT && !(o->flags & JC_OF_VIEW) &&
	    !selected_ctx(vm, o->ctx))
		return false;
	if (o->ctx == ctx)
		return true;
	return (o->flags & JC_OF_GLOBAL) && o->type != JC_T_INSTANCE;
}

bool jc_fw_access(struct jc_vm *vm, const struct jc_obj *o)
{
	return jc_fw_access_from(vm, o, vm->ctx);
}

bool jc_fw_storable(struct jc_vm *vm, jc_ref r)
{
	struct jc_obj *o = jc_obj(vm, r);

	if (vm->ctx == JC_CTX_JCRE || !o)
		return true;
	return !(o->flags & JC_OF_TEMP_ENTRY);
}

static bool entry_point(const struct jc_obj *o)
{
	return o->flags & (JC_OF_TEMP_ENTRY | JC_OF_PERM_ENTRY);
}

/* invokevirtual on an object: allowed? and the context to switch to */
static bool fw_invoke(struct jc_vm *vm, const struct jc_obj *o, uint8_t *ctx)
{
	*ctx = o->ctx;
	if (o->type != JC_T_INSTANCE) {
		if (o->mem == JC_MEM_DESELECT && !selected_ctx(vm, o->ctx) && vm->ctx != JC_CTX_JCRE)
			return false;
		if (o->ctx == vm->ctx || (o->flags & JC_OF_GLOBAL) || vm->ctx == JC_CTX_JCRE)
			return true;
		return false;
	}
	return o->ctx == vm->ctx || entry_point(o) || vm->ctx == JC_CTX_JCRE;
}

/* ------------------------------------------------------------------------
 * Classes of objects
 * ---------------------------------------------------------------------- */

struct jc_class *jc_obj_class(struct jc_vm *vm, const struct jc_obj *o)
{
	if (o->type == JC_T_INSTANCE)
		return jc_class_by_id(vm, o->cls);
	return NULL;
}

static struct jc_class *object_class(struct jc_vm *vm)
{
	return jc_api_class_at(vm, 0);
}

/* checkcast/instanceof of o against atype and class t (RES/JCVM 7.5.16) */
static bool instance_of(struct jc_vm *vm, const struct jc_obj *o, uint8_t atype, struct jc_class *t)
{
	if (atype == 0) {
		if (o->type == JC_T_INSTANCE)
			return jc_class_assignable(jc_obj_class(vm, o), t);
		/* an array: only Object */
		return !(t->flags & JC_CLASS_INTERFACE) && t->super == NULL;
	}
	if (atype >= JC_T_BOOLEAN && atype <= JC_T_INT)
		return o->type == atype;
	if (atype == JC_T_REFERENCE) {
		struct jc_class *c;

		if (o->type != JC_T_REFERENCE)
			return false;
		c = o->cls ? jc_class_by_id(vm, o->cls) : object_class(vm);
		return c && jc_class_assignable(c, t);
	}
	return false;
}

/* ------------------------------------------------------------------------
 * Frames
 * ---------------------------------------------------------------------- */

static int push_frame(struct jc_vm *vm, const struct jc_target *t, jc_word *args_dst, uint8_t ctx, bool boundary)
{
	struct jc_method_info mi;
	struct jc_frame *f;
	jc_word *base = args_dst;

	if (jc_method_info(t, &mi) < 0 || (mi.flags & 0x4))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (vm->n_frames >= JC_MAX_FRAMES ||
	    base + mi.nargs + mi.max_locals + mi.max_stack > vm->stack + JC_STACK_WORDS)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	SS_LOGP(SJCVM, LDEBUG, "call %04x:%u nargs %u locals %u stack %u depth %d\n", t->offset, t->block, mi.nargs,
		mi.max_locals, mi.max_stack, vm->n_frames + 1);
	f = &vm->frames[vm->n_frames++];
	memset(f, 0, sizeof(*f));
	f->pkg = t->pkg;
	f->block = t->pkg->cap.block[t->block];
	f->code = mi.code;
	f->pc = mi.code;
	f->locals = base;
	memset(base + mi.nargs, 0, sizeof(jc_word) * mi.max_locals);
	f->stack = base + mi.nargs + mi.max_locals;
	f->sp = f->stack;
	f->prev_ctx = vm->ctx;
	f->ctx = ctx;
	f->native_boundary = boundary;
	vm->ctx = ctx;
	return 0;
}

/* words a method takes as arguments (this included): for natives from the
 * descriptor, for byte code from its header */
static int target_nargs(const struct jc_target *t)
{
	struct jc_method_info mi;

	if (t->fn)
		return t->nargs;
	if (jc_method_info(t, &mi) < 0)
		return -1;
	return mi.nargs;
}

/* nargs of a virtual method token as declared in the hierarchy of c1 */
static int virtual_nargs(struct jc_vm *vm, struct jc_class *c1, uint8_t token)
{
	struct jc_target t;
	struct jc_class *c;

	for (c = c1; c; c = c->super) {
		if (c->nat && !(token & 0x80)) {
			if (token < c->nat->api->vt_count && c->nat->vt_nargs[token])
				return c->nat->vt_nargs[token];
			/* tokens of the API keep their meaning down the hierarchy */
			continue;
		}
	}
	if (jc_resolve_virtual(vm, c1, c1, token, &t) < 0)
		return -1;
	return target_nargs(&t);
}

/* ------------------------------------------------------------------------
 * The interpreter
 * ---------------------------------------------------------------------- */

/* find a handler in the current frame for the pending exception; true when
 * execution continues there */
static bool find_handler(struct jc_vm *vm, struct jc_frame *f, const uint8_t *ipc)
{
	const uint8_t *b = f->block;
	unsigned int n = b[0], i;
	uint32_t pc = (uint32_t)(ipc - b);
	struct jc_obj *eo = jc_obj(vm, vm->thrown);
	struct jc_class *ec = eo ? jc_obj_class(vm, eo) : NULL;

	for (i = 0; i < n; i++) {
		const uint8_t *h = b + 1 + 8 * i;
		uint32_t start = U2(h), alen = U2(h + 2) & 0x7FFF;
		uint16_t catch_idx = U2(h + 6);

		if (pc < start || pc >= start + alen) {
			continue;
		}
		if (catch_idx) {
			const uint8_t *cpe = jc_cp_entry(f->pkg, catch_idx);
			struct jc_class *cc = cpe ? jc_class_ref(vm, f->pkg, U2(cpe + 1)) : NULL;

			if (!cc || !ec || !jc_class_is_subclass(ec, cc)) {
				if ((U2(h + 2) & 0x8000) && pc < start + alen)
					return false;
				continue;
			}
		}
		f->sp = f->stack;
		*f->sp++ = (jc_word)vm->thrown;
		vm->thrown = 0;
		f->pc = b + U2(h + 4);
		return true;
	}
	return false;
}

#define PUSH(v) (*f->sp++ = (jc_word)(v))
#define POP() (*--f->sp)
#define PUSH_INT(v)                                       \
	do {                                              \
		int32_t v_ = (v);                         \
		f->sp[0] = (jc_word)((uint32_t)v_ >> 16); \
		f->sp[1] = (jc_word)v_;                   \
		f->sp += 2;                               \
	} while (0)
#define POP_INT() (f->sp -= 2, (int32_t)((uint32_t)(uint16_t)f->sp[0] << 16 | (uint16_t)f->sp[1]))
#define LOCAL_INT(i) ((int32_t)((uint32_t)(uint16_t)f->locals[i] << 16 | (uint16_t)f->locals[(i) + 1]))
#define SET_LOCAL_INT(i, v)                                   \
	do {                                                  \
		int32_t v_ = (v);                             \
		f->locals[i] = (jc_word)((uint32_t)v_ >> 16); \
		f->locals[(i) + 1] = (jc_word)v_;             \
	} while (0)
#define THROW(e, r)                                                                                                  \
	do {                                                                                                         \
		SS_LOGP(SJCVM, LDEBUG, "exception %d at %04x (op %02x)\n", (int)(e), (unsigned int)(ipc - f->block), \
			*ipc);                                                                                       \
		jc_throw(vm, (e), (r));                                                                              \
		goto exception;                                                                                      \
	} while (0)

static int field_cell(struct jc_vm *vm, struct jc_pkg *pkg, uint16_t idx, unsigned int *cell)
{
	const uint8_t *cpe = jc_cp_entry(pkg, idx);
	struct jc_class *c;

	if (!cpe || cpe[0] != 2)
		return -1;
	c = jc_class_ref(vm, pkg, U2(cpe + 1));
	if (!c)
		return -1;
	*cell = (unsigned int)(c->cells - c->own_cells) + cpe[3];
	return 0;
}

/* the static field at a constant pool entry: its bytes */
static uint8_t *static_field(struct jc_vm *vm, struct jc_pkg *pkg, uint16_t idx, unsigned int size,
			     struct jc_obj **image)
{
	const uint8_t *cpe = jc_cp_entry(pkg, idx);
	struct jc_pkg *p = pkg;
	uint16_t off;
	struct jc_obj *s;

	if (!cpe || cpe[0] != 5)
		return NULL;
	if (cpe[1] & 0x80) {
		const struct jc_comp *e;
		uint32_t pos;
		unsigned int i, n;

		if ((cpe[1] & 0x7F) >= pkg->n_imports)
			return NULL;
		p = pkg->imports[cpe[1] & 0x7F];
		e = &p->cap.comp[JC_COMP_EXPORT];
		if (p->api || !e->info)
			return NULL;
		pos = (p->cap.flags & JC_CAP_ACC_EXTENDED) ? 1 : 0;
		n = e->info[pos++];
		for (i = 0; i < n; i++) {
			const uint8_t *c = e->info + pos;

			if (pos + 4 > e->len)
				return NULL;
			if (i == cpe[2]) {
				if (cpe[3] >= c[2])
					return NULL;
				off = U2(c + 4 + 2 * cpe[3]);
				goto found;
			}
			pos += 4 + 2 * c[2] + ((p->cap.flags & JC_CAP_ACC_EXTENDED) ? 3 : 2) * c[3];
		}
		return NULL;
	}
	off = U2(cpe + 2);
found:
	s = jc_obj(vm, p->statics);
	if (!s || (size_t)off + size > s->len)
		return NULL;
	*image = s;
	return s->data + off;
}

/* call a native with the words at args, results into the same place */
/* a native runs in the context ctx (the owner of its object, the caller's
 * for a static method); vm->caller_ctx tells it whose arrays it may use */
static int call_native(struct jc_vm *vm, const struct jc_target *t, jc_word *args, jc_word *ret, uint8_t ctx)
{
	uint8_t saved = vm->caller_ctx;
	int rc;

	vm->caller_ctx = vm->ctx;
	vm->ctx = ctx;
	vm->native_depth++;
	rc = t->fn(vm, args, ret);
	vm->native_depth--;
	vm->caller_ctx = saved;
	return rc;
}

bool jc_can_suspend(struct jc_vm *vm)
{
	/* the native is called by the byte code of the suspendable call, not
	 * from inside another native */
	return vm->suspendable && vm->native_depth == 1 && !vm->susp.on;
}

static int run(struct jc_vm *vm, int base);

/* invoke target t with nargs words at args (on the operand stack of f):
 * returns 0 when the caller continues (native done or frame pushed), -1 on
 * an exception, JC_SUSPEND when the native suspends the thread */
static int invoke(struct jc_vm *vm, struct jc_frame *f, const struct jc_target *t, uint8_t nargs, uint8_t ctx)
{
	jc_word *args = f->sp - nargs;

	if (t->fn) {
		jc_word ret[2] = { 0, 0 };
		uint8_t saved = vm->ctx;
		int rc;

		rc = call_native(vm, t, args, ret, ctx);
		vm->ctx = saved;
		if (rc == JC_SUSPEND) {
			/* the arguments are taken; the result comes at the
			 * resumption */
			f->sp = args;
			vm->susp.nret = t->nret;
			return JC_SUSPEND;
		}
		if (rc < 0)
			return -1;
		f->sp = args;
		if (t->nret >= 1)
			*f->sp++ = ret[0];
		if (t->nret == 2)
			*f->sp++ = ret[1];
		return 0;
	}
	f->sp = args;
	return push_frame(vm, t, args, ctx, false);
}

static int run(struct jc_vm *vm, int base)
{
	struct jc_frame *f;
	const uint8_t *pc, *ipc = NULL;

reload:
	f = &vm->frames[vm->n_frames - 1];
	pc = f->pc;
	if (vm->resume_ipc) {
		/* thrown by the native the thread was suspended in */
		ipc = vm->resume_ipc;
		vm->resume_ipc = NULL;
		goto exception;
	}
	for (;;) {
		uint8_t op;

		ipc = pc;
		op = *pc++;
		switch (op) {
		case 0x00: /* nop */
			break;
		case 0x01: /* aconst_null */
			PUSH(0);
			break;
		case 0x02:
		case 0x03:
		case 0x04:
		case 0x05:
		case 0x06:
		case 0x07:
		case 0x08: /* sconst_<s> */
			PUSH(op - 0x03);
			break;
		case 0x09:
		case 0x0A:
		case 0x0B:
		case 0x0C:
		case 0x0D:
		case 0x0E:
		case 0x0F: /* iconst_<i> */
			PUSH_INT(op - 0x0A);
			break;
		case 0x10: /* bspush */
			PUSH((int8_t)*pc++);
			break;
		case 0x11: /* sspush */
			PUSH(S2(pc));
			pc += 2;
			break;
		case 0x12: /* bipush */
			PUSH_INT((int8_t)*pc++);
			break;
		case 0x13: /* sipush */
			PUSH_INT(S2(pc));
			pc += 2;
			break;
		case 0x14: /* iipush */
			PUSH_INT(S4(pc));
			pc += 4;
			break;
		case 0x15: /* aload */
		case 0x16: /* sload */
			PUSH(f->locals[*pc++]);
			break;
		case 0x17: /* iload */
			PUSH_INT(LOCAL_INT(*pc));
			pc++;
			break;
		case 0x18:
		case 0x19:
		case 0x1A:
		case 0x1B: /* aload_<n> */
			PUSH(f->locals[op - 0x18]);
			break;
		case 0x1C:
		case 0x1D:
		case 0x1E:
		case 0x1F: /* sload_<n> */
			PUSH(f->locals[op - 0x1C]);
			break;
		case 0x20:
		case 0x21:
		case 0x22:
		case 0x23: /* iload_<n> */
			PUSH_INT(LOCAL_INT(op - 0x20));
			break;
		case 0x24: /* aaload */
		case 0x25: /* baload */
		case 0x26: /* saload */
		case 0x27: /* iaload */
		{
			int16_t i = POP();
			jc_ref r = (jc_ref)POP();
			struct jc_obj *o = jc_obj(vm, r);
			uint8_t *d;
			uint16_t len;

			if (!o)
				THROW(JC_EXC_NULL, 0);
			if (!jc_fw_access(vm, o) || ((o->flags & JC_OF_VIEW) && !(o->view_attr & 0x01) && vm->ctx))
				THROW(JC_EXC_SECURITY, 0);
			if ((op == 0x24 && o->type != JC_T_REFERENCE) ||
			    (op == 0x25 && o->type != JC_T_BYTE && o->type != JC_T_BOOLEAN) ||
			    (op == 0x26 && o->type != JC_T_SHORT) || (op == 0x27 && o->type != JC_T_INT))
				THROW(JC_EXC_SECURITY, 0);
			d = jc_array_data(vm, o, &len);
			if (!d)
				THROW(JC_EXC_NULL, 0);
			if (i < 0 || i >= len)
				THROW(JC_EXC_ARRAY_INDEX, 0);
			if (op == 0x25)
				PUSH((int8_t)d[i]);
			else if (op == 0x27)
				PUSH_INT(S4(d + 4 * i));
			else
				PUSH(S2(d + 2 * i));
			break;
		}
		case 0x28: /* astore */
		case 0x29: /* sstore */
			f->locals[*pc++] = POP();
			break;
		case 0x2A: /* istore */
		{
			int32_t v = POP_INT();

			SET_LOCAL_INT(*pc, v);
			pc++;
			break;
		}
		case 0x2B:
		case 0x2C:
		case 0x2D:
		case 0x2E: /* astore_<n> */
			f->locals[op - 0x2B] = POP();
			break;
		case 0x2F:
		case 0x30:
		case 0x31:
		case 0x32: /* sstore_<n> */
			f->locals[op - 0x2F] = POP();
			break;
		case 0x33:
		case 0x34:
		case 0x35:
		case 0x36: /* istore_<n> */
		{
			int32_t v = POP_INT();

			SET_LOCAL_INT(op - 0x33, v);
			break;
		}
		case 0x37: /* aastore */
		case 0x38: /* bastore */
		case 0x39: /* sastore */
		case 0x3A: /* iastore */
		{
			int32_t v = op == 0x3A ? POP_INT() : POP();
			int16_t i = POP();
			jc_ref r = (jc_ref)POP();
			struct jc_obj *o = jc_obj(vm, r);
			uint8_t buf[4], *d;
			uint16_t len;
			size_t es;

			if (!o)
				THROW(JC_EXC_NULL, 0);
			if (!jc_fw_access(vm, o) || ((o->flags & JC_OF_VIEW) && !(o->view_attr & 0x02) && vm->ctx))
				THROW(JC_EXC_SECURITY, 0);
			if ((op == 0x37 && o->type != JC_T_REFERENCE) ||
			    (op == 0x38 && o->type != JC_T_BYTE && o->type != JC_T_BOOLEAN) ||
			    (op == 0x39 && o->type != JC_T_SHORT) || (op == 0x3A && o->type != JC_T_INT))
				THROW(JC_EXC_SECURITY, 0);
			d = jc_array_data(vm, o, &len);
			if (!d)
				THROW(JC_EXC_NULL, 0);
			if (i < 0 || i >= len)
				THROW(JC_EXC_ARRAY_INDEX, 0);
			if (op == 0x37 && v) {
				struct jc_obj *vo = jc_obj(vm, (jc_ref)v);
				struct jc_class *cc = o->cls ? jc_class_by_id(vm, o->cls) : NULL;

				if (!jc_fw_storable(vm, (jc_ref)v))
					THROW(JC_EXC_SECURITY, 0);
				if (vo && cc && !instance_of(vm, vo, 0, cc))
					THROW(JC_EXC_ARRAY_STORE, 0);
			}
			es = jc_elem_size(o->type);
			if (es == 1)
				buf[0] = (uint8_t)v;
			else if (es == 2)
				jc_put_short(buf, (int16_t)v);
			else {
				jc_put_short(buf, (int16_t)(v >> 16));
				jc_put_short(buf + 2, (int16_t)v);
			}
			if (jc_heap_write(vm, o, d + es * (size_t)i, buf, es, true) < 0)
				goto exception;
			break;
		}
		case 0x3B: /* pop */
			f->sp--;
			break;
		case 0x3C: /* pop2 */
			f->sp -= 2;
			break;
		case 0x3D: /* dup */
			f->sp[0] = f->sp[-1];
			f->sp++;
			break;
		case 0x3E: /* dup2 */
			f->sp[0] = f->sp[-2];
			f->sp[1] = f->sp[-1];
			f->sp += 2;
			break;
		case 0x3F: /* dup_x */
		{
			unsigned int m = *pc >> 4, n = *pc & 0x0F;
			jc_word tmp[4];

			pc++;
			if (m < 1 || m > 4 || (n != 0 && (n < m || n > m + 4)))
				THROW(JC_EXC_SECURITY, 0);
			memcpy(tmp, f->sp - m, sizeof(jc_word) * m);
			if (n == 0) {
				memcpy(f->sp, tmp, sizeof(jc_word) * m);
			} else {
				/* the top m words, inserted n words down */
				memmove(f->sp - n + m, f->sp - n, sizeof(jc_word) * n);
				memcpy(f->sp - n, tmp, sizeof(jc_word) * m);
			}
			f->sp += m;
			break;
		}
		case 0x40: /* swap_x */
		{
			unsigned int m = *pc >> 4, n = *pc & 0x0F;
			jc_word tmp[4];

			pc++;
			if (m < 1 || m > 2 || n < 1 || n > 2)
				THROW(JC_EXC_SECURITY, 0);
			memcpy(tmp, f->sp - m, sizeof(jc_word) * m);
			memmove(f->sp - m - n + m, f->sp - m - n, sizeof(jc_word) * n);
			memcpy(f->sp - m - n, tmp, sizeof(jc_word) * m);
			break;
		}
		case 0x41: /* sadd */
		{
			int16_t b = POP(), a = POP();

			PUSH((int16_t)(a + b));
			break;
		}
		case 0x42: /* iadd */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT((int32_t)((uint32_t)a + (uint32_t)b));
			break;
		}
		case 0x43: /* ssub */
		{
			int16_t b = POP(), a = POP();

			PUSH((int16_t)(a - b));
			break;
		}
		case 0x44: /* isub */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT((int32_t)((uint32_t)a - (uint32_t)b));
			break;
		}
		case 0x45: /* smul */
		{
			int16_t b = POP(), a = POP();

			PUSH((int16_t)((int32_t)a * b));
			break;
		}
		case 0x46: /* imul */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT((int32_t)((uint32_t)a * (uint32_t)b));
			break;
		}
		case 0x47: /* sdiv */
		case 0x49: /* srem */
		{
			int16_t b = POP(), a = POP();

			if (b == 0)
				THROW(JC_EXC_ARITHMETIC, 0);
			if (op == 0x47)
				PUSH((int16_t)((int32_t)a / b));
			else
				PUSH((int16_t)((int32_t)a % b));
			break;
		}
		case 0x48: /* idiv */
		case 0x4A: /* irem */
		{
			int32_t b = POP_INT(), a = POP_INT();

			if (b == 0)
				THROW(JC_EXC_ARITHMETIC, 0);
			if (a == INT32_MIN && b == -1)
				PUSH_INT(op == 0x48 ? a : 0);
			else
				PUSH_INT(op == 0x48 ? a / b : a % b);
			break;
		}
		case 0x4B: /* sneg */
			f->sp[-1] = (jc_word)(-(int32_t)f->sp[-1]);
			break;
		case 0x4C: /* ineg */
		{
			int32_t a = POP_INT();

			PUSH_INT((int32_t)(0u - (uint32_t)a));
			break;
		}
		case 0x4D: /* sshl */
		{
			int16_t b = POP(), a = POP();

			PUSH((int16_t)((uint32_t)(int32_t)a << (b & 0x1F)));
			break;
		}
		case 0x4E: /* ishl */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT((int32_t)((uint32_t)a << (b & 0x1F)));
			break;
		}
		case 0x4F: /* sshr */
		{
			int16_t b = POP(), a = POP();

			PUSH((int16_t)((int32_t)a >> (b & 0x1F)));
			break;
		}
		case 0x50: /* ishr */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT(a >> (b & 0x1F));
			break;
		}
		case 0x51: /* sushr: of the value sign-extended to 32 bits */
		{
			int16_t b = POP(), a = POP();

			PUSH((int16_t)((uint32_t)(int32_t)a >> (b & 0x1F)));
			break;
		}
		case 0x52: /* iushr */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT((int32_t)((uint32_t)a >> (b & 0x1F)));
			break;
		}
		case 0x53: /* sand */
		{
			int16_t b = POP(), a = POP();

			PUSH(a & b);
			break;
		}
		case 0x54: /* iand */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT(a & b);
			break;
		}
		case 0x55: /* sor */
		{
			int16_t b = POP(), a = POP();

			PUSH(a | b);
			break;
		}
		case 0x56: /* ior */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT(a | b);
			break;
		}
		case 0x57: /* sxor */
		{
			int16_t b = POP(), a = POP();

			PUSH(a ^ b);
			break;
		}
		case 0x58: /* ixor */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH_INT(a ^ b);
			break;
		}
		case 0x59: /* sinc */
			f->locals[pc[0]] = (jc_word)(f->locals[pc[0]] + (int8_t)pc[1]);
			pc += 2;
			break;
		case 0x5A: /* iinc */
			SET_LOCAL_INT(pc[0], (int32_t)((uint32_t)LOCAL_INT(pc[0]) + (uint32_t)(int8_t)pc[1]));
			pc += 2;
			break;
		case 0x5B: /* s2b */
			f->sp[-1] = (jc_word)(int8_t)f->sp[-1];
			break;
		case 0x5C: /* s2i */
		{
			int16_t a = POP();

			PUSH_INT(a);
			break;
		}
		case 0x5D: /* i2b */
		{
			int32_t a = POP_INT();

			PUSH((int8_t)a);
			break;
		}
		case 0x5E: /* i2s */
		{
			int32_t a = POP_INT();

			PUSH((int16_t)a);
			break;
		}
		case 0x5F: /* icmp */
		{
			int32_t b = POP_INT(), a = POP_INT();

			PUSH(a < b ? -1 : a > b ? 1 : 0);
			break;
		}
		case 0x60:
		case 0x61:
		case 0x62:
		case 0x63:
		case 0x64:
		case 0x65: /* if<cond> */
		case 0x98:
		case 0x99:
		case 0x9A:
		case 0x9B:
		case 0x9C:
		case 0x9D: /* if<cond>_w */
		{
			bool w = op >= 0x98;
			int16_t v = POP();
			int16_t off = w ? S2(pc) : (int8_t)*pc;
			bool jump;

			switch (w ? op - 0x98 : op - 0x60) {
			case 0:
				jump = v == 0;
				break;
			case 1:
				jump = v != 0;
				break;
			case 2:
				jump = v < 0;
				break;
			case 3:
				jump = v >= 0;
				break;
			case 4:
				jump = v > 0;
				break;
			default:
				jump = v <= 0;
				break;
			}
			pc = jump ? ipc + off : pc + (w ? 2 : 1);
			break;
		}
		case 0x66: /* ifnull */
		case 0x67: /* ifnonnull */
		case 0x9E:
		case 0x9F: {
			bool w = op >= 0x9E;
			jc_ref r = (jc_ref)POP();
			bool isnull = !jc_obj(vm, r);
			bool jump = (op == 0x66 || op == 0x9E) ? isnull : !isnull;
			int16_t off = w ? S2(pc) : (int8_t)*pc;

			pc = jump ? ipc + off : pc + (w ? 2 : 1);
			break;
		}
		case 0x68: /* if_acmpeq */
		case 0x69: /* if_acmpne */
		case 0xA0:
		case 0xA1: {
			bool w = op >= 0xA0;
			jc_ref b = (jc_ref)POP(), a = (jc_ref)POP();
			bool eq;
			bool jump;
			int16_t off = w ? S2(pc) : (int8_t)*pc;

			/* a dead reference is null */
			if (!jc_obj(vm, a))
				a = 0;
			if (!jc_obj(vm, b))
				b = 0;
			eq = a == b;
			jump = (op == 0x68 || op == 0xA0) ? eq : !eq;
			pc = jump ? ipc + off : pc + (w ? 2 : 1);
			break;
		}
		case 0x6A:
		case 0x6B:
		case 0x6C:
		case 0x6D:
		case 0x6E:
		case 0x6F: /* if_scmp<cond> */
		case 0xA2:
		case 0xA3:
		case 0xA4:
		case 0xA5:
		case 0xA6:
		case 0xA7: {
			bool w = op >= 0xA2;
			int16_t b = POP(), a = POP();
			int16_t off = w ? S2(pc) : (int8_t)*pc;
			bool jump;

			switch (w ? op - 0xA2 : op - 0x6A) {
			case 0:
				jump = a == b;
				break;
			case 1:
				jump = a != b;
				break;
			case 2:
				jump = a < b;
				break;
			case 3:
				jump = a >= b;
				break;
			case 4:
				jump = a > b;
				break;
			default:
				jump = a <= b;
				break;
			}
			pc = jump ? ipc + off : pc + (w ? 2 : 1);
			break;
		}
		case 0x70: /* goto */
			pc = ipc + (int8_t)*pc;
			break;
		case 0xA8: /* goto_w */
			pc = ipc + S2(pc);
			break;
		case 0x71: /* jsr */
			PUSH((int16_t)(pc + 2 - f->code));
			pc = ipc + S2(pc);
			break;
		case 0x72: /* ret */
			pc = f->code + (uint16_t)f->locals[*pc];
			break;
		case 0x73: /* stableswitch */
		{
			int16_t i = POP(), def = S2(pc), lo = S2(pc + 2), hi = S2(pc + 4);

			if (i < lo || i > hi)
				pc = ipc + def;
			else
				pc = ipc + S2(pc + 6 + 2 * (i - lo));
			break;
		}
		case 0x74: /* itableswitch */
		{
			int32_t i = POP_INT(), lo = S4(pc + 2), hi = S4(pc + 6);
			int16_t def = S2(pc);

			if (i < lo || i > hi)
				pc = ipc + def;
			else
				pc = ipc + S2(pc + 10 + 2 * (i - lo));
			break;
		}
		case 0x75: /* slookupswitch */
		{
			int16_t key = POP(), def = S2(pc);
			uint16_t n = U2(pc + 2), k;
			const uint8_t *target = ipc + def;

			for (k = 0; k < n; k++)
				if (S2(pc + 4 + 4 * k) == key) {
					target = ipc + S2(pc + 6 + 4 * k);
					break;
				}
			pc = target;
			break;
		}
		case 0x76: /* ilookupswitch */
		{
			int32_t key = POP_INT();
			int16_t def = S2(pc);
			uint16_t n = U2(pc + 2), k;
			const uint8_t *target = ipc + def;

			for (k = 0; k < n; k++)
				if (S4(pc + 4 + 6 * k) == key) {
					target = ipc + S2(pc + 8 + 6 * k);
					break;
				}
			pc = target;
			break;
		}
		case 0x77: /* areturn */
		case 0x78: /* sreturn */
		case 0x79: /* ireturn */
		case 0x7A: /* return */
		{
			jc_word rv[2];
			int n = op == 0x7A ? 0 : op == 0x79 ? 2 : 1;
			jc_word *dst = f->locals;
			bool boundary = f->native_boundary;

			if (n)
				memcpy(rv, f->sp - n, sizeof(jc_word) * n);
			vm->ctx = f->prev_ctx;
			vm->n_frames--;
			if (boundary || vm->n_frames <= base) {
				/* the result for jc_invoke() at the base of the stack */
				memcpy(dst, rv, sizeof(jc_word) * n);
				return n;
			}
			f = &vm->frames[vm->n_frames - 1];
			memcpy(f->sp, rv, sizeof(jc_word) * n);
			f->sp += n;
			pc = f->pc;
			break;
		}
		case 0x7B: /* getstatic_a */
		case 0x7C: /* getstatic_b */
		case 0x7D: /* getstatic_s */
		case 0x7E: /* getstatic_i */
		{
			unsigned int size = op == 0x7C ? 1 : op == 0x7E ? 4 : 2;
			struct jc_obj *so;
			uint8_t *p = static_field(vm, f->pkg, U2(pc), size, &so);

			if (!p)
				THROW(JC_EXC_SECURITY, 0);
			pc += 2;
			if (op == 0x7C)
				PUSH((int8_t)p[0]);
			else if (op == 0x7E)
				PUSH_INT(S4(p));
			else
				PUSH(S2(p));
			break;
		}
		case 0x7F: /* putstatic_a */
		case 0x80: /* putstatic_b */
		case 0x81: /* putstatic_s */
		case 0x82: /* putstatic_i */
		{
			unsigned int size = op == 0x80 ? 1 : op == 0x82 ? 4 : 2;
			struct jc_obj *so;
			uint8_t *p = static_field(vm, f->pkg, U2(pc), size, &so);
			int32_t v = op == 0x82 ? POP_INT() : POP();
			uint8_t buf[4];

			if (!p)
				THROW(JC_EXC_SECURITY, 0);
			pc += 2;
			if (op == 0x7F && !jc_fw_storable(vm, (jc_ref)v))
				THROW(JC_EXC_SECURITY, 0);
			if (size == 1)
				buf[0] = (uint8_t)v;
			else if (size == 2)
				jc_put_short(buf, (int16_t)v);
			else {
				jc_put_short(buf, (int16_t)(v >> 16));
				jc_put_short(buf + 2, (int16_t)v);
			}
			if (jc_heap_write(vm, so, p, buf, size, true) < 0)
				goto exception;
			break;
		}
		case 0x83: /* getfield_<t> */
		case 0x84:
		case 0x85:
		case 0x86:
		case 0xA9: /* getfield_<t>_w */
		case 0xAA:
		case 0xAB:
		case 0xAC:
		case 0xAD: /* getfield_<t>_this */
		case 0xAE:
		case 0xAF:
		case 0xB0: {
			unsigned int kind, cell;
			uint16_t idx;
			jc_ref r;
			struct jc_obj *o;

			if (op <= 0x86) {
				kind = op - 0x83;
				idx = *pc++;
				r = (jc_ref)POP();
			} else if (op <= 0xAC) {
				kind = op - 0xA9;
				idx = U2(pc);
				pc += 2;
				r = (jc_ref)POP();
			} else {
				kind = op - 0xAD;
				idx = *pc++;
				r = (jc_ref)f->locals[0];
			}
			o = jc_obj(vm, r);
			if (!o)
				THROW(JC_EXC_NULL, 0);
			if (o->type != JC_T_INSTANCE || (vm->ctx != JC_CTX_JCRE && o->ctx != vm->ctx))
				THROW(JC_EXC_SECURITY, 0);
			if (field_cell(vm, f->pkg, idx, &cell) < 0 || cell + (kind == 3 ? 2 : 1) > o->len)
				THROW(JC_EXC_SECURITY, 0);
			if (kind == 3)
				PUSH_INT(S4(o->data + 2 * cell));
			else if (kind == 1)
				PUSH((int8_t)S2(o->data + 2 * cell));
			else
				PUSH(S2(o->data + 2 * cell));
			break;
		}
		case 0x87: /* putfield_<t> */
		case 0x88:
		case 0x89:
		case 0x8A:
		case 0xB1: /* putfield_<t>_w */
		case 0xB2:
		case 0xB3:
		case 0xB4:
		case 0xB5: /* putfield_<t>_this */
		case 0xB6:
		case 0xB7:
		case 0xB8: {
			unsigned int kind, cell;
			uint16_t idx;
			int32_t v;
			jc_ref r;
			struct jc_obj *o;
			uint8_t buf[4];

			if (op <= 0x8A) {
				kind = op - 0x87;
				idx = *pc++;
			} else if (op <= 0xB4) {
				kind = op - 0xB1;
				idx = U2(pc);
				pc += 2;
			} else {
				kind = op - 0xB5;
				idx = *pc++;
			}
			v = kind == 3 ? POP_INT() : POP();
			r = op >= 0xB5 ? (jc_ref)f->locals[0] : (jc_ref)POP();
			o = jc_obj(vm, r);
			if (!o)
				THROW(JC_EXC_NULL, 0);
			if (o->type != JC_T_INSTANCE)
				THROW(JC_EXC_SECURITY, 0);
			if (vm->ctx != JC_CTX_JCRE &&
			    (o->ctx != vm->ctx || (kind == 0 && !jc_fw_storable(vm, (jc_ref)v))))
				THROW(JC_EXC_SECURITY, 0);
			if (field_cell(vm, f->pkg, idx, &cell) < 0 || cell + (kind == 3 ? 2 : 1) > o->len)
				THROW(JC_EXC_SECURITY, 0);
			if (kind == 3) {
				jc_put_short(buf, (int16_t)(v >> 16));
				jc_put_short(buf + 2, (int16_t)v);
			} else {
				jc_put_short(buf, kind == 1 ? (int8_t)v : (int16_t)v);
			}
			if (jc_heap_write(vm, o, o->data + 2 * cell, buf, kind == 3 ? 4 : 2, true) < 0)
				goto exception;
			break;
		}
		case 0x8B: /* invokevirtual */
		case 0x8C: /* invokespecial */
		case 0x8D: /* invokestatic */
		{
			uint16_t idx = U2(pc);
			const uint8_t *cpe = jc_cp_entry(f->pkg, idx);
			struct jc_target t;
			uint8_t ctx = vm->ctx;
			int nargs, rc;

			if (!cpe)
				THROW(JC_EXC_SECURITY, 0);
			f->pc = pc + 2;
			if (cpe[0] == 6) {
				/* static method or constructor/private method */
				if (jc_resolve_static_cp(vm, f->pkg, cpe, &t) < 0)
					THROW(JC_EXC_SECURITY, 0);
				nargs = target_nargs(&t);
				if (nargs < 0 || f->sp - nargs < f->stack)
					THROW(JC_EXC_SECURITY, 0);
				if (op == 0x8C && nargs > 0 && !jc_obj(vm, (jc_ref)f->sp[-nargs]))
					THROW(JC_EXC_NULL, 0);
			} else if (cpe[0] == 3 || cpe[0] == 4) {
				struct jc_class *c1 = jc_class_ref(vm, f->pkg, U2(cpe + 1));
				struct jc_class *dyn;
				struct jc_obj *o;

				if (!c1)
					THROW(JC_EXC_SECURITY, 0);
				if (cpe[0] == 4) {
					/* super.m(): in the hierarchy of the superclass */
					c1 = c1->super;
					if (!c1)
						THROW(JC_EXC_SECURITY, 0);
				}
				nargs = virtual_nargs(vm, c1, cpe[3]);
				if (nargs <= 0 || f->sp - nargs < f->stack)
					THROW(JC_EXC_SECURITY, 0);
				o = jc_obj(vm, (jc_ref)f->sp[-nargs]);
				if (!o)
					THROW(JC_EXC_NULL, 0);
				if (cpe[0] == 4) {
					dyn = c1;
				} else {
					if (!fw_invoke(vm, o, &ctx))
						THROW(JC_EXC_SECURITY, 0);
					dyn = o->type == JC_T_INSTANCE ? jc_obj_class(vm, o) : object_class(vm);
				}
				if (!dyn || jc_resolve_virtual(vm, dyn, c1, cpe[3], &t) < 0)
					THROW(JC_EXC_SECURITY, 0);
			} else {
				THROW(JC_EXC_SECURITY, 0);
			}
			rc = invoke(vm, f, &t, (uint8_t)nargs, ctx);
			if (rc == JC_SUSPEND) {
				vm->susp.ipc = ipc;
				return JC_SUSPEND;
			}
			if (rc < 0)
				goto exception;
			if (!t.fn)
				goto reload;
			pc += 2;
			break;
		}
		case 0x8E: /* invokeinterface */
		{
			uint8_t nargs = pc[0], token = pc[3];
			const uint8_t *cpe = jc_cp_entry(f->pkg, U2(pc + 1));
			struct jc_class *iface, *dyn;
			struct jc_target t;
			struct jc_obj *o;
			uint8_t ctx = vm->ctx;
			int rc;

			if (!cpe || cpe[0] != 1 || nargs == 0 || f->sp - nargs < f->stack)
				THROW(JC_EXC_SECURITY, 0);
			iface = jc_class_ref(vm, f->pkg, U2(cpe + 1));
			if (!iface || !(iface->flags & JC_CLASS_INTERFACE))
				THROW(JC_EXC_SECURITY, 0);
			o = jc_obj(vm, (jc_ref)f->sp[-nargs]);
			if (!o)
				THROW(JC_EXC_NULL, 0);
			dyn = jc_obj_class(vm, o);
			if (!dyn)
				THROW(JC_EXC_SECURITY, 0);
			if (!fw_invoke(vm, o, &ctx)) {
				/* a shareable interface of an object of another context */
				if (!(iface->flags & JC_CLASS_SHAREABLE) || !jc_class_implements(dyn, iface))
					THROW(JC_EXC_SECURITY, 0);
				ctx = o->ctx;
			}
			if (jc_resolve_interface(vm, dyn, iface, token, &t) < 0)
				THROW(JC_EXC_SECURITY, 0);
			f->pc = pc + 4;
			rc = invoke(vm, f, &t, nargs, ctx);
			if (rc == JC_SUSPEND) {
				vm->susp.ipc = ipc;
				return JC_SUSPEND;
			}
			if (rc < 0)
				goto exception;
			if (!t.fn)
				goto reload;
			pc += 4;
			break;
		}
		case 0x8F: /* new */
		{
			const uint8_t *cpe = jc_cp_entry(f->pkg, U2(pc));
			struct jc_class *c = cpe && cpe[0] == 1 ? jc_class_ref(vm, f->pkg, U2(cpe + 1)) : NULL;
			jc_ref r;

			if (!c || (c->flags & JC_CLASS_INTERFACE) || (c->nat && c->nat->no_new))
				THROW(JC_EXC_SECURITY, 0);
			r = jc_new_instance(vm, c, vm->ctx);
			if (!r)
				goto exception;
			PUSH(r);
			pc += 2;
			break;
		}
		case 0x90: /* newarray */
		case 0x91: /* anewarray */
		{
			int16_t n = POP();
			uint8_t type = op == 0x90 ? *pc : JC_T_REFERENCE;
			uint16_t comp = 0;
			jc_ref r;

			if (op == 0x91) {
				const uint8_t *cpe = jc_cp_entry(f->pkg, U2(pc));
				struct jc_class *c = cpe && cpe[0] == 1 ? jc_class_ref(vm, f->pkg, U2(cpe + 1)) : NULL;

				if (!c)
					THROW(JC_EXC_SECURITY, 0);
				comp = c->id;
			} else if (type < JC_T_BOOLEAN || type > JC_T_INT) {
				THROW(JC_EXC_SECURITY, 0);
			}
			if (n < 0)
				THROW(JC_EXC_NEGATIVE_SIZE, 0);
			r = jc_new_array(vm, type, (uint16_t)n, comp, JC_MEM_PERSISTENT, vm->ctx);
			if (!r)
				goto exception;
			PUSH(r);
			pc += op == 0x90 ? 1 : 2;
			break;
		}
		case 0x92: /* arraylength */
		{
			jc_ref r = (jc_ref)POP();
			struct jc_obj *o = jc_obj(vm, r);

			if (!o)
				THROW(JC_EXC_NULL, 0);
			if (o->type == JC_T_INSTANCE || o->type == JC_T_STATICS || !jc_fw_access(vm, o))
				THROW(JC_EXC_SECURITY, 0);
			PUSH(o->len);
			break;
		}
		case 0x93: /* athrow */
		{
			jc_ref r = (jc_ref)POP();
			struct jc_obj *o = jc_obj(vm, r);

			if (!o)
				THROW(JC_EXC_NULL, 0);
			if (vm->ctx != JC_CTX_JCRE && o->ctx != vm->ctx && !entry_point(o))
				THROW(JC_EXC_SECURITY, 0);
			vm->thrown = r;
			goto exception;
		}
		case 0x94: /* checkcast */
		case 0x95: /* instanceof */
		{
			uint8_t atype = pc[0];
			uint16_t idx = U2(pc + 1);
			jc_ref r = (jc_ref)f->sp[-1];
			struct jc_obj *o = jc_obj(vm, r);
			struct jc_class *c = NULL;
			bool ok;

			pc += 3;
			if (atype == 0 || atype == JC_T_REFERENCE) {
				const uint8_t *cpe = jc_cp_entry(f->pkg, idx);

				c = cpe && cpe[0] == 1 ? jc_class_ref(vm, f->pkg, U2(cpe + 1)) : NULL;
				if (!c)
					THROW(JC_EXC_SECURITY, 0);
			}
			if (!o) {
				if (op == 0x95)
					f->sp[-1] = 0;
				break;
			}
			if (vm->ctx != JC_CTX_JCRE && o->ctx != vm->ctx && !entry_point(o) &&
			    !(o->flags & JC_OF_GLOBAL) && !(c && (c->flags & JC_CLASS_SHAREABLE)))
				THROW(JC_EXC_SECURITY, 0);
			ok = instance_of(vm, o, atype, c);
			if (op == 0x95)
				f->sp[-1] = ok ? 1 : 0;
			else if (!ok)
				THROW(JC_EXC_CLASS_CAST, 0);
			break;
		}
		case 0x96: /* sinc_w */
			f->locals[pc[0]] = (jc_word)(f->locals[pc[0]] + S2(pc + 1));
			pc += 3;
			break;
		case 0x97: /* iinc_w */
			SET_LOCAL_INT(pc[0], (int32_t)((uint32_t)LOCAL_INT(pc[0]) + (uint32_t)(int32_t)S2(pc + 1)));
			pc += 3;
			break;
		default:
			SS_LOGP(SJCVM, LERROR, "opcode %02x not valid\n", op);
			THROW(JC_EXC_SECURITY, 0);
		}
		continue;

exception:
		/* unwind to a handler, or out of the base frame */
		for (;;) {
			f = &vm->frames[vm->n_frames - 1];
			if (find_handler(vm, f, ipc)) {
				pc = f->pc;
				break;
			}
			vm->ctx = f->prev_ctx;
			vm->n_frames--;
			if (f->native_boundary || vm->n_frames <= base)
				return -1;
			f = &vm->frames[vm->n_frames - 1];
			/* the invoke instruction of the caller */
			ipc = f->pc - 1;
		}
		f = &vm->frames[vm->n_frames - 1];
	}
}

int jc_invoke(struct jc_vm *vm, const struct jc_target *t, const jc_word *args, uint8_t nargs, jc_word *ret,
	      uint8_t ctx)
{
	jc_word *base;
	int n, rc;
	int depth = vm->n_frames;
	uint8_t saved = vm->ctx;

	vm->thrown = 0;
	if (t->fn) {
		jc_word tmp[8];

		if (nargs > sizeof(tmp) / sizeof(tmp[0]))
			return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
		if (nargs)
			memcpy(tmp, args, sizeof(jc_word) * nargs);
		rc = call_native(vm, t, tmp, ret, ctx);
		vm->ctx = saved;
		return rc < 0 ? -1 : 0;
	}
	/* the words above the running frames */
	base = depth ? vm->frames[depth - 1].sp : vm->stack;
	if (base + nargs > vm->stack + JC_STACK_WORDS)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	memcpy(base, args, sizeof(jc_word) * nargs);
	if (depth) {
		/* keep the caller's operand stack below the new frame */
		vm->frames[depth - 1].sp = base + nargs;
	}
	if (push_frame(vm, t, base, ctx, true) < 0) {
		if (depth)
			vm->frames[depth - 1].sp = base;
		vm->ctx = saved;
		return -1;
	}
	n = run(vm, depth);
	if (n == JC_SUSPEND) {
		/* the frames stay, from the base of the stack */
		vm->susp.on = true;
		vm->susp.depth = depth;
		vm->ctx = saved;
		return JC_SUSPEND;
	}
	if (depth)
		vm->frames[depth - 1].sp = base;
	vm->n_frames = depth;
	vm->ctx = saved;
	if (n < 0)
		return -1;
	if (ret)
		memcpy(ret, base, sizeof(jc_word) * (size_t)n);
	return 0;
}

int jc_resume(struct jc_vm *vm, const jc_word *v, enum jc_exc exc, int16_t reason)
{
	struct jc_frame *f;
	int n, depth = vm->susp.depth;
	uint8_t saved = vm->ctx;

	if (!vm->susp.on || vm->n_frames <= depth)
		return -1;
	vm->susp.on = false;
	vm->thrown = 0;
	f = &vm->frames[vm->n_frames - 1];
	vm->ctx = f->ctx;
	if (exc != JC_EXC_NONE) {
		jc_throw(vm, exc, reason);
		vm->resume_ipc = vm->susp.ipc;
	} else {
		memcpy(f->sp, v, sizeof(jc_word) * vm->susp.nret);
		f->sp += vm->susp.nret;
	}
	n = run(vm, depth);
	if (n == JC_SUSPEND) {
		vm->susp.on = true;
		vm->ctx = saved;
		return JC_SUSPEND;
	}
	vm->n_frames = depth;
	vm->ctx = saved;
	return n < 0 ? -1 : 0;
}

void jc_drop_suspended(struct jc_vm *vm)
{
	if (!vm->susp.on)
		return;
	vm->susp.on = false;
	vm->n_frames = vm->susp.depth;
	vm->resume_ipc = NULL;
}

int jc_call_virtual(struct jc_vm *vm, jc_ref obj, struct jc_class *c1, uint8_t token, const jc_word *args,
		    uint8_t nargs, jc_word *ret)
{
	struct jc_obj *o = jc_obj(vm, obj);
	struct jc_class *c;
	struct jc_target t;

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	c = jc_obj_class(vm, o);
	if (!c || jc_resolve_virtual(vm, c, c1, token, &t) < 0)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	return jc_invoke(vm, &t, args, nargs, ret, o->ctx);
}
