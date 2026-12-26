/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Java Card RMI and the service framework (Runtime Environment
 * Specification chapter 8, javacard.framework.service, java.rmi, java.io):
 *
 * - BasicService and its Common Service Format in the APDU buffer: Init and
 *   Input Ready (CLA INS P1 P2 Lc data), Output Ready (CLA INS SW1 SW2 La
 *   data); the status word is kept in bytes 2 and 3, La in byte 4 (and the
 *   real output length, 256 too, in the APDU state);
 * - Dispatcher: services by phase (input data, command, output data) in the
 *   order of their registration, process() sending the Output Ready data;
 * - RMIService: the answer to SELECT (8.4.1) with the initial reference,
 *   INVOKE (8.4.2): the remote object of an identifier returned in this
 *   selection, the remote method by its hash in the remote_interface_info
 *   of the Class Component, the parameters by the signature of the method
 *   (primitive values, arrays as global arrays), the call as invokevirtual,
 *   the return value, an exception or an error (8.3.5);
 * - CardRemoteObject: export() and unexport() mark an instance as remote
 *   accessible (kept in the heap).
 *
 * The remote object identifier is the object's handle in the heap.
 */

#include <string.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define SVC "javacard/framework/service/"

/* ServiceException reasons */
#define SV_ILLEGAL_PARAM 1
#define SV_DISPATCH_TABLE_FULL 2
#define SV_COMMAND_DATA_TOO_LONG 3
#define SV_CANNOT_ACCESS_IN_COMMAND 4
#define SV_CANNOT_ACCESS_OUT_COMMAND 5
#define SV_REMOTE_OBJECT_NOT_EXPORTED 7

/* Dispatcher phases */
#define PROCESS_INPUT_DATA 1
#define PROCESS_COMMAND 2
#define PROCESS_OUTPUT_DATA 3

/* interface method tokens of Service */
#define TOK_DATA_IN 0

#define DEFAULT_INVOKE_INS 0x38
/* remote identifiers kept per selection (at least 8, 8.5.2) */
#define SESSION_REFS 16

static uint8_t *buffer(struct jc_vm *vm)
{
	struct jc_obj *o = jc_obj(vm, vm->apdu_buf);

	return o ? o->data : NULL;
}

static int svc_throw(struct jc_vm *vm, int16_t reason)
{
	return jc_throw(vm, JC_EXC_SERVICE, reason);
}

static bool apdu_ok(struct jc_vm *vm, jc_ref apdu)
{
	return apdu == vm->apdu_obj;
}

static bool in_state(const struct jc_apdu_state *s)
{
	return s->state == JC_APDU_INITIAL || s->state == JC_APDU_FULL_INCOMING;
}

static bool processed(const struct jc_apdu_state *s)
{
	return s->state >= JC_APDU_OUTGOING || s->state < 0;
}

/* ------------------------------------------------------------------------
 * BasicService
 * ---------------------------------------------------------------------- */

static int bs_false(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 0;
	return 0;
}

static int bs_nop(ARGS)
{
	(void)vm;
	(void)a;
	(void)r;
	return 0;
}

/* the data in the buffer from offset 5, Lc in byte 4 */
static int receive_in(struct jc_vm *vm, int16_t *n)
{
	struct jc_apdu_state *s = &vm->apdu;
	uint8_t *b = buffer(vm);

	if (!in_state(s))
		return svc_throw(vm, SV_CANNOT_ACCESS_IN_COMMAND);
	if (s->state == JC_APDU_INITIAL) {
		if (s->extended || 5u + s->lc > JC_APDU_BUF)
			return svc_throw(vm, SV_COMMAND_DATA_TOO_LONG);
		memcpy(b + 5, s->in, s->lc);
		b[4] = (uint8_t)s->lc;
		s->received = s->lc;
		s->state = JC_APDU_FULL_INCOMING;
	}
	*n = (int16_t)s->received;
	return 0;
}

static int bs_receive(ARGS)
{
	int16_t n = 0;

	if (!apdu_ok(vm, jc_arg_ref(a, 1)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (receive_in(vm, &n) < 0)
		return -1;
	r[0] = n;
	return 0;
}

static int set_processed(struct jc_vm *vm)
{
	struct jc_apdu_state *s = &vm->apdu;

	if (s->state < 0)
		return svc_throw(vm, SV_CANNOT_ACCESS_OUT_COMMAND);
	if (s->state < JC_APDU_OUTGOING) {
		s->state = JC_APDU_OUTGOING;
		s->no_chaining = false;
	}
	return 0;
}

static int bs_set_processed(ARGS)
{
	(void)r;
	return set_processed(vm);
}

static int bs_is_processed(ARGS)
{
	(void)a;
	r[0] = processed(&vm->apdu);
	return 0;
}

static int set_out_len(struct jc_vm *vm, int16_t len)
{
	if (len < 0 || len > 256)
		return svc_throw(vm, SV_ILLEGAL_PARAM);
	buffer(vm)[4] = (uint8_t)len;
	vm->apdu.svc_len = (uint16_t)len;
	return 0;
}

static int bs_set_out_len(ARGS)
{
	(void)r;
	return set_out_len(vm, (int16_t)a[2]);
}

static int bs_get_out_len(ARGS)
{
	(void)a;
	if (!processed(&vm->apdu) || vm->apdu.state < 0)
		return svc_throw(vm, SV_CANNOT_ACCESS_OUT_COMMAND);
	r[0] = (jc_word)vm->apdu.svc_len;
	return 0;
}

static void set_sw(struct jc_vm *vm, uint16_t sw)
{
	uint8_t *b = buffer(vm);

	b[2] = (uint8_t)(sw >> 8);
	b[3] = (uint8_t)sw;
}

static uint16_t get_sw(struct jc_vm *vm)
{
	uint8_t *b = buffer(vm);

	return (uint16_t)(b[2] << 8 | b[3]);
}

static int bs_set_sw(ARGS)
{
	(void)r;
	set_sw(vm, (uint16_t)a[2]);
	return 0;
}

static int bs_get_sw(ARGS)
{
	(void)a;
	if (!processed(&vm->apdu) || vm->apdu.state < 0)
		return svc_throw(vm, SV_CANNOT_ACCESS_OUT_COMMAND);
	r[0] = (jc_word)(int16_t)get_sw(vm);
	return 0;
}

static int bs_fail(ARGS)
{
	if (set_processed(vm) < 0 || set_out_len(vm, 0) < 0)
		return -1;
	set_sw(vm, (uint16_t)a[2]);
	r[0] = 1;
	return 0;
}

static int bs_succeed(ARGS)
{
	(void)a;
	if (set_processed(vm) < 0)
		return -1;
	set_sw(vm, 0x9000);
	r[0] = 1;
	return 0;
}

static int bs_succeed_sw(ARGS)
{
	if (set_processed(vm) < 0)
		return -1;
	set_sw(vm, (uint16_t)a[2]);
	r[0] = 1;
	return 0;
}

static int bs_cla(ARGS)
{
	(void)a;
	r[0] = (int8_t)buffer(vm)[0];
	return 0;
}

static int bs_ins(ARGS)
{
	(void)a;
	r[0] = (int8_t)buffer(vm)[1];
	return 0;
}

static int bs_p(struct jc_vm *vm, jc_word *r, int i)
{
	if (!in_state(&vm->apdu))
		return svc_throw(vm, SV_CANNOT_ACCESS_IN_COMMAND);
	r[0] = (int8_t)buffer(vm)[i];
	return 0;
}

static int bs_p1(ARGS)
{
	(void)a;
	return bs_p(vm, r, 2);
}

static int bs_p2(ARGS)
{
	(void)a;
	return bs_p(vm, r, 3);
}

static int bs_selecting(ARGS)
{
	(void)a;
	r[0] = vm->apdu.selecting;
	return 0;
}

/* ------------------------------------------------------------------------
 * Dispatcher
 * ---------------------------------------------------------------------- */

enum { D_SERVICES, D_PHASES, D_MAX, D_COUNT, D_CELLS };

static uint8_t *disp_state(struct jc_vm *vm, jc_ref d)
{
	return jc_native_state(vm, d, jc_api_class(vm, SVC "Dispatcher"));
}

static int16_t cell(const uint8_t *s, int i)
{
	return jc_get_short(s + 2 * i);
}

static int set_cell(struct jc_vm *vm, jc_ref obj, uint8_t *s, int i, int16_t v)
{
	uint8_t b[2];

	jc_put_short(b, v);
	return jc_heap_write(vm, jc_obj(vm, obj), s + 2 * i, b, 2, true);
}

static int disp_init(ARGS)
{
	jc_ref d = jc_arg_ref(a, 0);
	int16_t max = (int16_t)a[1];
	uint8_t *s = disp_state(vm, d);
	struct jc_obj *o = jc_obj(vm, d);
	jc_ref sv, ph;

	(void)r;
	if (!s || !o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (max < 0)
		return svc_throw(vm, SV_ILLEGAL_PARAM);
	sv = jc_new_array(vm, JC_T_REFERENCE, (uint16_t)max, 0, JC_MEM_PERSISTENT, o->ctx);
	if (!sv)
		return -1;
	ph = jc_new_array(vm, JC_T_BYTE, (uint16_t)max, 0, JC_MEM_PERSISTENT, o->ctx);
	if (!ph)
		return -1;
	if (set_cell(vm, d, s, D_SERVICES, (int16_t)sv) < 0 || set_cell(vm, d, s, D_PHASES, (int16_t)ph) < 0 ||
	    set_cell(vm, d, s, D_MAX, max) < 0 || set_cell(vm, d, s, D_COUNT, 0) < 0)
		return -1;
	return 0;
}

struct reg {
	uint8_t *s;
	struct jc_obj *sv, *ph;
	int16_t max, count;
};

static int reg_of(struct jc_vm *vm, jc_ref d, struct reg *g)
{
	g->s = disp_state(vm, d);
	if (!g->s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	g->sv = jc_obj(vm, (jc_ref)cell(g->s, D_SERVICES));
	g->ph = jc_obj(vm, (jc_ref)cell(g->s, D_PHASES));
	g->max = cell(g->s, D_MAX);
	g->count = cell(g->s, D_COUNT);
	if (!g->sv || !g->ph)
		return jc_throw(vm, JC_EXC_NULL, 0);
	return 0;
}

static jc_ref reg_service(const struct reg *g, int i)
{
	return (jc_ref)jc_get_short(g->sv->data + 2 * i);
}

static int disp_add(ARGS)
{
	jc_ref d = jc_arg_ref(a, 0), svc = jc_arg_ref(a, 1);
	int8_t phase = (int8_t)a[2];
	struct reg g;
	uint8_t b[2];
	int i;

	(void)r;
	if (reg_of(vm, d, &g) < 0)
		return -1;
	if (!jc_obj(vm, svc) || phase < PROCESS_INPUT_DATA || phase > PROCESS_OUTPUT_DATA)
		return svc_throw(vm, SV_ILLEGAL_PARAM);
	for (i = 0; i < g.count; i++)
		if (reg_service(&g, i) == svc && g.ph->data[i] == (uint8_t)phase)
			return 0;
	if (g.count >= g.max)
		return svc_throw(vm, SV_DISPATCH_TABLE_FULL);
	jc_put_short(b, (int16_t)svc);
	if (jc_heap_write(vm, g.sv, g.sv->data + 2 * g.count, b, 2, true) < 0 ||
	    jc_heap_write(vm, g.ph, g.ph->data + g.count, (const uint8_t *)&phase, 1, true) < 0)
		return -1;
	return set_cell(vm, d, g.s, D_COUNT, (int16_t)(g.count + 1));
}

static int disp_remove(ARGS)
{
	jc_ref d = jc_arg_ref(a, 0), svc = jc_arg_ref(a, 1);
	int8_t phase = (int8_t)a[2];
	struct reg g;
	int i;

	(void)r;
	if (reg_of(vm, d, &g) < 0)
		return -1;
	if (!jc_obj(vm, svc) || phase < PROCESS_INPUT_DATA || phase > PROCESS_OUTPUT_DATA)
		return svc_throw(vm, SV_ILLEGAL_PARAM);
	for (i = 0; i < g.count; i++) {
		if (reg_service(&g, i) != svc || g.ph->data[i] != (uint8_t)phase)
			continue;
		/* the later ones move up: their order stays */
		if (i + 1 < g.count &&
		    (jc_heap_write(vm, g.sv, g.sv->data + 2 * i, g.sv->data + 2 * (i + 1), 2u * (g.count - i - 1),
				   true) < 0 ||
		     jc_heap_write(vm, g.ph, g.ph->data + i, g.ph->data + i + 1, (size_t)(g.count - i - 1), true) < 0))
			return -1;
		{
			uint8_t z[2] = { 0, 0 };

			if (jc_heap_write(vm, g.sv, g.sv->data + 2 * (g.count - 1), z, 2, true) < 0)
				return -1;
		}
		return set_cell(vm, d, g.s, D_COUNT, (int16_t)(g.count - 1));
	}
	return 0;
}

/* processDataIn, processCommand or processDataOut of a service */
static int call_service(struct jc_vm *vm, jc_ref svc, int phase, bool *done)
{
	struct jc_class *ti = jc_api_class(vm, SVC "Service"), *c;
	struct jc_obj *o = jc_obj(vm, svc);
	jc_word args[2] = { (jc_word)svc, (jc_word)vm->apdu_obj }, ret[2] = { 0, 0 };
	struct jc_target t;

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	c = jc_obj_class(vm, o);
	if (!c || !ti || jc_resolve_interface(vm, c, ti, (uint8_t)(TOK_DATA_IN + phase - 1), &t) < 0)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (jc_invoke(vm, &t, args, 2, ret, o->ctx) < 0)
		return -1;
	*done = ret[0] != 0;
	return 0;
}

/* the Output Ready data with APDU.sendBytes, the status word by an
 * ISOException unless it is '9000' */
static int send_output(struct jc_vm *vm)
{
	struct jc_apdu_state *s = &vm->apdu;
	uint16_t sw = get_sw(vm), n = s->svc_len;

	if (s->state == JC_APDU_OUTGOING && n) {
		if (n > s->rsp_max)
			return jc_throw(vm, JC_EXC_APDU, JC_AE_BAD_LENGTH);
		memcpy(s->rsp, buffer(vm) + 5, n);
		s->rsp_len = n;
		s->out_len = n;
		s->sent = n;
		s->state = JC_APDU_FULL_OUTGOING;
	}
	if (sw != 0x9000)
		return jc_throw(vm, JC_EXC_ISO, (int16_t)sw);
	return 0;
}

/* the phases from phase on; *exc an exception a service threw (then 0
 * returned), the return -1 with an exception of the dispatcher itself */
static int dispatch(struct jc_vm *vm, jc_ref d, int8_t phase, jc_ref *exc)
{
	struct reg g;
	int ph, i;

	*exc = 0;
	if (reg_of(vm, d, &g) < 0)
		return -1;
	if (phase < PROCESS_INPUT_DATA || phase > PROCESS_OUTPUT_DATA)
		return svc_throw(vm, SV_ILLEGAL_PARAM);
	for (ph = phase; ph <= PROCESS_OUTPUT_DATA; ph++) {
		/* output data only after a command processed normally */
		if (ph == PROCESS_OUTPUT_DATA && vm->apdu.state != JC_APDU_OUTGOING)
			break;
		for (i = 0; i < g.count; i++) {
			bool done = false;

			/* the registry as it is now: a service may change it */
			if (reg_of(vm, d, &g) < 0)
				return -1;
			if (i >= g.count)
				break;
			if (g.ph->data[i] != ph)
				continue;
			if (call_service(vm, reg_service(&g, i), ph, &done) < 0) {
				*exc = vm->thrown;
				vm->thrown = 0;
				return 0;
			}
			if (done)
				break;
		}
	}
	if (processed(&vm->apdu) && vm->apdu.state >= 0)
		return send_output(vm);
	return 0;
}

static int disp_dispatch(ARGS)
{
	jc_ref exc;

	if (dispatch(vm, jc_arg_ref(a, 0), (int8_t)a[2], &exc) < 0)
		return -1;
	r[0] = (jc_word)exc;
	return 0;
}

static int disp_process(ARGS)
{
	jc_ref exc;

	(void)r;
	if (dispatch(vm, jc_arg_ref(a, 0), PROCESS_INPUT_DATA, &exc) < 0)
		return -1;
	if (exc)
		return jc_throw(vm, JC_EXC_ISO, (int16_t)0x6F00);
	if (!processed(&vm->apdu))
		return jc_throw(vm, JC_EXC_ISO, (int16_t)0x6D00);
	return 0;
}

/* ------------------------------------------------------------------------
 * CardRemoteObject
 * ---------------------------------------------------------------------- */

static int export_obj(struct jc_vm *vm, jc_ref ref, bool on)
{
	struct jc_obj *o = jc_obj(vm, ref);

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (o->type != JC_T_INSTANCE || (vm->ctx != JC_CTX_JCRE && o->ctx != vm->ctx))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (on)
		o->flags |= JC_OF_EXPORTED;
	else
		o->flags &= (uint8_t)~JC_OF_EXPORTED;
	jc_heap_dirty(vm);
	return 0;
}

static int cro_init(ARGS)
{
	(void)r;
	return export_obj(vm, jc_arg_ref(a, 0), true);
}

static int cro_export(ARGS)
{
	(void)r;
	return export_obj(vm, jc_arg_ref(a, 0), true);
}

static int cro_unexport(ARGS)
{
	(void)r;
	return export_obj(vm, jc_arg_ref(a, 0), false);
}

/* ------------------------------------------------------------------------
 * RMIService
 * ---------------------------------------------------------------------- */

enum { R_INITIAL, R_SESSION, R_INS, R_NEXT_INS, R_IFACES, R_CELLS };

static uint8_t *rmi_state(struct jc_vm *vm, jc_ref s)
{
	return jc_native_state(vm, s, jc_api_class(vm, SVC "RMIService"));
}

static int rmi_init(ARGS)
{
	jc_ref svc = jc_arg_ref(a, 0), init = jc_arg_ref(a, 1);
	uint8_t *s = rmi_state(vm, svc);
	struct jc_obj *o = jc_obj(vm, svc);
	jc_ref list;

	(void)r;
	if (!s || !o || !jc_obj(vm, init))
		return jc_throw(vm, JC_EXC_NULL, 0);
	/* the identifiers returned in a selection, cleared at deselection */
	list = jc_new_array(vm, JC_T_REFERENCE, SESSION_REFS, 0, JC_MEM_DESELECT, o->ctx);
	if (!list)
		return -1;
	if (set_cell(vm, svc, s, R_INITIAL, (int16_t)init) < 0 || set_cell(vm, svc, s, R_SESSION, (int16_t)list) < 0 ||
	    set_cell(vm, svc, s, R_INS, DEFAULT_INVOKE_INS) < 0 ||
	    set_cell(vm, svc, s, R_NEXT_INS, DEFAULT_INVOKE_INS) < 0 || set_cell(vm, svc, s, R_IFACES, 0) < 0)
		return -1;
	return 0;
}

static int rmi_set_ins(ARGS)
{
	jc_ref svc = jc_arg_ref(a, 0);
	uint8_t *s = rmi_state(vm, svc);

	(void)r;
	if (!s)
		return jc_throw(vm, JC_EXC_NULL, 0);
	return set_cell(vm, svc, s, R_NEXT_INS, (int16_t)(uint8_t)a[1]);
}

/* the response being built at offset 5 of the buffer */
struct out {
	uint8_t *p;
	size_t n, max;
	bool full;
};

static void put(struct out *o, const void *d, size_t n)
{
	if (!n)
		return;
	if (o->n + n > o->max) {
		o->full = true;
		return;
	}
	memcpy(o->p + o->n, d, n);
	o->n += n;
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

/* the remote_interface_info of a loaded remote class, NULL if none */
static const uint8_t *remote_info(const struct jc_class *c)
{
	return c && !(c->flags & JC_CLASS_API) && (c->flags & JC_CLASS_REMOTE) ? c->remote : NULL;
}

/* parts of a remote_interface_info */
struct rinfo {
	uint8_t n_methods;
	const uint8_t *methods;
	uint8_t hm_len;
	const uint8_t *hm;
	uint8_t name_len;
	const uint8_t *name;
	uint8_t n_ifaces;
	const uint8_t *ifaces;
};

static void rinfo_of(const uint8_t *p, struct rinfo *ri)
{
	ri->n_methods = p[0];
	ri->methods = p + 1;
	p += 1 + 5 * ri->n_methods;
	ri->hm_len = p[0];
	ri->hm = p + 1;
	p += 1 + ri->hm_len;
	ri->name_len = p[0];
	ri->name = p + 1;
	p += 1 + ri->name_len;
	ri->n_ifaces = p[0];
	ri->ifaces = p + 1;
}

static void put_name(struct out *o, const char *s, size_t n)
{
	put1(o, (uint8_t)n);
	put(o, s, n);
}

/* package name of a class: the Header Component's, or the API package's */
static void pkg_name(const struct jc_class *c, const char **s, size_t *n)
{
	if (c->pkg->api) {
		*s = c->pkg->api_pkg->name;
		*n = strlen(*s);
	} else {
		*s = (const char *)c->pkg->cap.name;
		*n = c->pkg->cap.name_len;
	}
}

/* simple name of an interface */
static void iface_name(const struct jc_class *c, const char **s, size_t *n)
{
	if (c->flags & JC_CLASS_API) {
		const char *full = c->nat->api->name, *slash = strrchr(full, '/');

		*s = slash ? slash + 1 : full;
		*n = strlen(*s);
	} else if (c->remote) {
		*s = (const char *)c->remote + 1;
		*n = c->remote[0];
	} else {
		*s = "";
		*n = 0;
	}
}

/* the class implements a remote interface that its superclass does not */
static bool direct_remote(const struct jc_class *c)
{
	unsigned int k;

	for (k = 0; k < c->n_ifaces; k++) {
		const struct jc_class *i = c->ifaces[k].iface;

		if ((i->flags & JC_CLASS_REMOTE) && !(c->super && jc_class_implements(c->super, i)))
			return true;
	}
	return false;
}

/* a remote object reference descriptor (8.3.2), with the normal tag */
static void put_ref(struct jc_vm *vm, struct out *o, jc_ref ref, bool ifaces)
{
	struct jc_obj *ob = jc_obj(vm, ref);
	struct jc_class *c = ob ? jc_obj_class(vm, ob) : NULL, *dc;
	struct rinfo ri;
	const char *s, *prev = NULL;
	size_t n, prev_n = 0;
	unsigned int k;

	put1(o, 0x81);
	if (!c || !remote_info(c)) {
		put2(o, 0xFFFF);
		return;
	}
	put2(o, ref);
	if (ifaces) {
		rinfo_of(remote_info(c), &ri);
		put1(o, ri.hm_len);
		put(o, ri.hm, ri.hm_len);
		put1(o, ri.n_ifaces);
		for (k = 0; k < ri.n_ifaces; k++) {
			const uint8_t *cr = ri.ifaces + 2 * k;
			struct jc_class *ic = jc_class_ref(vm, c->pkg, (uint16_t)(cr[0] << 8 | cr[1]));

			if (!ic) {
				put_name(o, "", 0);
				put_name(o, "", 0);
				continue;
			}
			pkg_name(ic, &s, &n);
			/* the package of the one before: length 0 */
			if (prev && n == prev_n && !memcmp(s, prev, n)) {
				put1(o, 0);
			} else {
				put_name(o, s, n);
				prev = s;
				prev_n = n;
			}
			iface_name(ic, &s, &n);
			put_name(o, s, n);
		}
		return;
	}
	/* the closest class that implements a remote interface itself */
	for (dc = c; dc && remote_info(dc) && !direct_remote(dc); dc = dc->super)
		;
	if (!dc || !remote_info(dc))
		dc = c;
	rinfo_of(remote_info(dc), &ri);
	put1(o, ri.hm_len);
	put(o, ri.hm, ri.hm_len);
	pkg_name(dc, &s, &n);
	put_name(o, s, n);
	put1(o, ri.name_len);
	put(o, ri.name, ri.name_len);
}

static void put_error(struct out *o, uint16_t detail)
{
	o->n = 0;
	o->full = false;
	put1(o, 0x99);
	put2(o, detail);
}

/* the session list: index of ref, or -1 */
static int session_find(struct jc_obj *list, jc_ref ref)
{
	int i;

	for (i = 0; i < list->len; i++)
		if ((jc_ref)jc_get_short(list->data + 2 * i) == ref)
			return i;
	return -1;
}

static int session_add(struct jc_vm *vm, struct jc_obj *list, jc_ref ref)
{
	uint8_t b[2];
	int i;

	if (session_find(list, ref) >= 0)
		return 0;
	i = session_find(list, 0);
	if (i < 0)
		return -1;
	jc_put_short(b, (int16_t)ref);
	return jc_heap_write(vm, list, list->data + 2 * i, b, 2, false);
}

/* the context of the selected applet's package */
static uint8_t selected_ctx(struct jc_vm *vm)
{
	int i = vm->current_applet;

	return i >= 0 ? jc_applet_ctx(vm, i) : JC_CTX_JCRE;
}

/* the response to SELECT (8.4.1) */
static int rmi_select(struct jc_vm *vm, jc_ref svc, uint8_t *s, struct out *o)
{
	struct jc_obj *list = jc_obj(vm, (jc_ref)cell(s, R_SESSION));
	jc_ref init = (jc_ref)cell(s, R_INITIAL);
	struct jc_obj *io = jc_obj(vm, init);
	uint8_t *b = buffer(vm);
	bool ifaces = (b[3] & 0x10) != 0;
	uint8_t ins = (uint8_t)cell(s, R_NEXT_INS);
	struct out ref = { NULL, 0, 0, false };
	uint8_t tmp[256];

	if (!list)
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (set_cell(vm, svc, s, R_INS, ins) < 0 || set_cell(vm, svc, s, R_IFACES, ifaces) < 0)
		return -1;
	memset(list->data, 0, 2u * list->len);
	ref.p = tmp;
	ref.max = sizeof(tmp) - 7;
	if (io && (io->flags & JC_OF_EXPORTED)) {
		put_ref(vm, &ref, init, ifaces);
		if (session_add(vm, list, init) < 0)
			put_error(&ref, 0x0005);
	} else {
		put1(&ref, 0x81);
		put2(&ref, 0xFFFF);
	}
	if (ref.full)
		put_error(&ref, 0x0005);
	put1(o, 0x6F);
	put1(o, (uint8_t)(ref.n + 7));
	put1(o, 0x6E);
	put1(o, (uint8_t)(ref.n + 5));
	put1(o, 0x5E);
	put1(o, (uint8_t)(ref.n + 3));
	put2(o, 0x0202);
	put1(o, ins);
	put(o, tmp, ref.n);
	return 0;
}

/* the API exceptions and their exception_type (8.3.5.2) */
static const struct {
	const char *name;
	uint8_t type;
} exc_types[] = {
	{ "java/lang/Throwable", 0x00 },
	{ "java/lang/ArithmeticException", 0x01 },
	{ "java/lang/ArrayIndexOutOfBoundsException", 0x02 },
	{ "java/lang/ArrayStoreException", 0x03 },
	{ "java/lang/ClassCastException", 0x04 },
	{ "java/lang/Exception", 0x05 },
	{ "java/lang/IndexOutOfBoundsException", 0x06 },
	{ "java/lang/NegativeArraySizeException", 0x07 },
	{ "java/lang/NullPointerException", 0x08 },
	{ "java/lang/RuntimeException", 0x09 },
	{ "java/lang/SecurityException", 0x0A },
	{ "java/io/IOException", 0x0B },
	{ "java/rmi/RemoteException", 0x0C },
	{ "javacard/framework/APDUException", 0x20 },
	{ "javacard/framework/CardException", 0x21 },
	{ "javacard/framework/CardRuntimeException", 0x22 },
	{ "javacard/framework/ISOException", 0x23 },
	{ "javacard/framework/PINException", 0x24 },
	{ "javacard/framework/SystemException", 0x25 },
	{ "javacard/framework/TransactionException", 0x26 },
	{ "javacard/framework/UserException", 0x27 },
	{ "javacard/security/CryptoException", 0x30 },
	{ SVC "ServiceException", 0x40 },
};

/* an exception thrown by the remote method (8.3.5.2) */
static void put_exception(struct jc_vm *vm, struct out *o, jc_ref exc)
{
	struct jc_obj *eo = jc_obj(vm, exc);
	struct jc_class *c = eo ? jc_obj_class(vm, eo) : NULL, *k;
	struct jc_class *ce = jc_api_class(vm, "javacard/framework/CardException");
	struct jc_class *cre = jc_api_class(vm, "javacard/framework/CardRuntimeException");
	bool exact = true;
	uint8_t type = 0x00;
	int16_t reason = 0;
	unsigned int i;

	for (k = c; k; k = k->super, exact = false) {
		for (i = 0; i < SS_ARRAY_SIZE(exc_types); i++)
			if (jc_api_class(vm, exc_types[i].name) == k)
				break;
		if (i < SS_ARRAY_SIZE(exc_types)) {
			type = exc_types[i].type;
			break;
		}
	}
	/* an API exception not in the list counts as exact */
	if (c && (c->flags & JC_CLASS_API))
		exact = true;
	if (c && ((ce && jc_class_is_subclass(c, ce)) || (cre && jc_class_is_subclass(c, cre)))) {
		uint8_t *st = jc_native_state(vm, exc, jc_class_is_subclass(c, ce) ? ce : cre);

		if (st)
			reason = jc_get_short(st);
	}
	o->n = 0;
	o->full = false;
	put1(o, exact ? 0x82 : 0x83);
	put1(o, type);
	put2(o, (uint16_t)reason);
}

/* type descriptor nibble i of a signature */
static uint8_t nib(const uint8_t *t, unsigned int i)
{
	return (uint8_t)(i & 1 ? t[i / 2] & 0x0F : t[i / 2] >> 4);
}

static uint8_t array_type(uint8_t n)
{
	switch (n) {
	case 0xA:
		return JC_T_BOOLEAN;
	case 0xB:
		return JC_T_BYTE;
	case 0xC:
		return JC_T_SHORT;
	case 0xD:
		return JC_T_INT;
	default:
		return 0;
	}
}

/* INVOKE (8.4.2); the response in o; -1 with an exception to throw out of
 * processCommand */
static int rmi_invoke(struct jc_vm *vm, uint8_t *s, struct out *o)
{
	struct jc_obj *list = jc_obj(vm, (jc_ref)cell(s, R_SESSION));
	bool ifaces = cell(s, R_IFACES) != 0;
	uint8_t *b = buffer(vm);
	jc_word args[1 + 2 * 127], ret[2] = { 0, 0 };
	unsigned int nargs = 1, np, i, nibbles, ptypes = 0;
	const uint8_t *d, *sig = NULL, *m;
	struct jc_class *c, *mc = NULL;
	struct jc_obj *ob;
	struct rinfo ri;
	uint16_t id, mid, sig_off = 0;
	uint8_t vtok = 0, rtype = 0x1;
	size_t pos, len;
	int16_t n = 0;
	int rc;

	if (receive_in(vm, &n) < 0)
		return -1;
	d = b + 5;
	len = (size_t)n;
	if (len < 4 || !list) {
		put_error(o, 0x0006);
		return 0;
	}
	id = (uint16_t)(d[0] << 8 | d[1]);
	mid = (uint16_t)(d[2] << 8 | d[3]);
	ob = jc_obj(vm, id);
	if (id == 0xFFFF || session_find(list, id) < 0 || !ob || ob->type != JC_T_INSTANCE ||
	    !(ob->flags & JC_OF_EXPORTED)) {
		put_error(o, 0x0001);
		return 0;
	}
	/* the method: the remote methods of the object's class */
	for (c = jc_obj_class(vm, ob); c && !mc; c = c->super) {
		if (!remote_info(c))
			continue;
		rinfo_of(remote_info(c), &ri);
		for (i = 0; i < ri.n_methods; i++) {
			m = ri.methods + 5 * i;
			if ((uint16_t)(m[0] << 8 | m[1]) == mid) {
				mc = c;
				sig_off = (uint16_t)(m[2] << 8 | m[3]);
				vtok = m[4];
				break;
			}
		}
	}
	if (!mc || sig_off >= mc->pkg->sig_len) {
		put_error(o, 0x0002);
		return 0;
	}
	sig = mc->pkg->sig_pool + sig_off;
	nibbles = sig[0];
	if (!nibbles || sig_off + 1u + (nibbles + 1) / 2 > mc->pkg->sig_len) {
		put_error(o, 0x0002);
		return 0;
	}
	sig++;
	/* the parameters: all types but the last, which is the return type */
	args[0] = (jc_word)id;
	pos = 4;
	for (i = 0, np = 0; i < nibbles; np++) {
		uint8_t t = nib(sig, i);
		unsigned int width = (t == 0x6 || t == 0xE) ? 5 : 1;

		if (i + width >= nibbles) {
			rtype = t;
			break;
		}
		ptypes++;
		i += width;
		if (nargs + 2 > SS_ARRAY_SIZE(args)) {
			put_error(o, 0x0004);
			return 0;
		}
		switch (t) {
		case 0x2:
		case 0x3:
			if (pos + 1 > len || (t == 0x2 && d[pos] > 1)) {
				put_error(o, 0x0003);
				return 0;
			}
			args[nargs++] = t == 0x2 ? d[pos] : (int8_t)d[pos];
			pos += 1;
			break;
		case 0x4:
			if (pos + 2 > len) {
				put_error(o, 0x0003);
				return 0;
			}
			args[nargs++] = (jc_word)(int16_t)(d[pos] << 8 | d[pos + 1]);
			pos += 2;
			break;
		case 0x5:
			if (pos + 4 > len) {
				put_error(o, 0x0003);
				return 0;
			}
			args[nargs++] = (jc_word)(int16_t)(d[pos] << 8 | d[pos + 1]);
			args[nargs++] = (jc_word)(int16_t)(d[pos + 2] << 8 | d[pos + 3]);
			pos += 4;
			break;
		case 0xA:
		case 0xB:
		case 0xC:
		case 0xD: {
			uint8_t at = array_type(t), cnt;
			size_t es = jc_elem_size(at);
			jc_ref arr;
			struct jc_obj *ao;

			if (pos + 1 > len) {
				put_error(o, 0x0003);
				return 0;
			}
			cnt = d[pos++];
			if (cnt == 0xFF) {
				args[nargs++] = 0;
				break;
			}
			if (pos + cnt * es > len) {
				put_error(o, 0x0003);
				return 0;
			}
			/* a global array of the runtime (8.5.2.1) */
			arr = jc_new_array(vm, at, cnt, 0, JC_MEM_RESET, JC_CTX_JCRE);
			ao = jc_obj(vm, arr);
			if (!ao) {
				vm->thrown = 0;
				put_error(o, 0x0004);
				return 0;
			}
			ao->flags |= JC_OF_GLOBAL | JC_OF_TEMP_ENTRY;
			if (at == JC_T_BOOLEAN) {
				for (size_t k = 0; k < cnt; k++) {
					if (d[pos + k] > 1) {
						put_error(o, 0x0003);
						return 0;
					}
				}
			}
			if (cnt)
				memcpy(ao->data, d + pos, cnt * es);
			pos += cnt * es;
			args[nargs++] = (jc_word)arr;
			break;
		}
		default:
			/* references cannot be parameters */
			put_error(o, 0x0003);
			return 0;
		}
	}
	(void)ptypes;
	if (pos != len) {
		put_error(o, 0x0003);
		return 0;
	}
	if (ob->ctx != selected_ctx(vm))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	rc = jc_call_virtual(vm, id, mc, vtok, args, (uint8_t)nargs, ret);
	o->n = 0;
	o->full = false;
	if (rc < 0) {
		jc_ref exc = vm->thrown;

		vm->thrown = 0;
		put_exception(vm, o, exc);
		return 0;
	}
	put1(o, 0x81);
	switch (rtype) {
	case 0x1:
		break;
	case 0x2:
	case 0x3:
		put1(o, (uint8_t)ret[0]);
		break;
	case 0x4:
		put2(o, (uint16_t)ret[0]);
		break;
	case 0x5:
		put2(o, (uint16_t)ret[0]);
		put2(o, (uint16_t)ret[1]);
		break;
	case 0x6: {
		jc_ref rr = (jc_ref)ret[0];
		struct jc_obj *ro = jc_obj(vm, rr);

		if (!ro) {
			put2(o, 0xFFFF);
			break;
		}
		if (!jc_fw_access_from(vm, ro, selected_ctx(vm)))
			return jc_throw(vm, JC_EXC_SECURITY, 0);
		if (ro->type != JC_T_INSTANCE || !(ro->flags & JC_OF_EXPORTED))
			return svc_throw(vm, SV_REMOTE_OBJECT_NOT_EXPORTED);
		if (session_add(vm, list, rr) < 0) {
			put_error(o, 0x0005);
			return 0;
		}
		o->n = 0;
		put_ref(vm, o, rr, ifaces);
		break;
	}
	case 0xA:
	case 0xB:
	case 0xC:
	case 0xD: {
		uint8_t *ad;
		uint16_t alen;
		struct jc_obj *ao;

		if (!jc_obj(vm, (jc_ref)ret[0])) {
			put2(o, 0xFFFF);
			break;
		}
		if (jc_any_array(vm, (jc_ref)ret[0], JC_ACC_READ, &ad, &alen, &ao) < 0) {
			vm->thrown = 0;
			return jc_throw(vm, JC_EXC_SECURITY, 0);
		}
		if (alen >= 0xFF) {
			put_error(o, 0x0005);
			return 0;
		}
		put1(o, (uint8_t)alen);
		put(o, ad, (size_t)alen * jc_elem_size(ao->type));
		break;
	}
	default:
		put_error(o, 0x0005);
		return 0;
	}
	if (o->full)
		put_error(o, 0x0005);
	return 0;
}

static int rmi_process(ARGS)
{
	jc_ref svc = jc_arg_ref(a, 0);
	uint8_t *s = rmi_state(vm, svc), *b = buffer(vm);
	struct jc_apdu_state *st = &vm->apdu;
	struct out o;
	int rc;

	if (!s || !apdu_ok(vm, jc_arg_ref(a, 1)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	o.p = b + 5;
	o.n = 0;
	o.max = 256;
	o.full = false;
	if (st->selecting && b[1] == 0xA4 && b[2] == 0x04 && (b[0] & 0x80) == 0) {
		if (!in_state(st))
			return svc_throw(vm, SV_CANNOT_ACCESS_IN_COMMAND);
		rc = rmi_select(vm, svc, s, &o);
	} else if ((b[0] & 0x80) && b[1] == (uint8_t)cell(s, R_INS) && b[2] == 0x02 && b[3] == 0x02) {
		if (!in_state(st))
			return svc_throw(vm, SV_CANNOT_ACCESS_IN_COMMAND);
		rc = rmi_invoke(vm, s, &o);
	} else {
		r[0] = 0;
		return 0;
	}
	if (rc < 0)
		return -1;
	/* Output Ready: the response at offset 5, '9000' */
	if (set_processed(vm) < 0 || set_out_len(vm, (int16_t)o.n) < 0)
		return -1;
	set_sw(vm, 0x9000);
	r[0] = 1;
	return 0;
}

/* ------------------------------------------------------------------------
 * The natives
 * ---------------------------------------------------------------------- */

#define BS(c)                                                                                            \
	{ SVC c, "processDataIn(Ljavacard/framework/APDU;)Z", bs_false, 0, 0, 0 },                       \
		{ SVC c, "processCommand(Ljavacard/framework/APDU;)Z", bs_false, 0, 0, 0 },              \
		{ SVC c, "processDataOut(Ljavacard/framework/APDU;)Z", bs_false, 0, 0, 0 },              \
		{ SVC c, "receiveInData(Ljavacard/framework/APDU;)S", bs_receive, 0, 0, 0 },             \
		{ SVC c, "setProcessed(Ljavacard/framework/APDU;)V", bs_set_processed, 0, 0, 0 },        \
		{ SVC c, "isProcessed(Ljavacard/framework/APDU;)Z", bs_is_processed, 0, 0, 0 },          \
		{ SVC c, "setOutputLength(Ljavacard/framework/APDU;S)V", bs_set_out_len, 0, 0, 0 },      \
		{ SVC c, "getOutputLength(Ljavacard/framework/APDU;)S", bs_get_out_len, 0, 0, 0 },       \
		{ SVC c, "setStatusWord(Ljavacard/framework/APDU;S)V", bs_set_sw, 0, 0, 0 },             \
		{ SVC c, "getStatusWord(Ljavacard/framework/APDU;)S", bs_get_sw, 0, 0, 0 },              \
		{ SVC c, "fail(Ljavacard/framework/APDU;S)Z", bs_fail, 0, 0, 0 },                        \
		{ SVC c, "succeed(Ljavacard/framework/APDU;)Z", bs_succeed, 0, 0, 0 },                   \
		{ SVC c, "succeedWithStatusWord(Ljavacard/framework/APDU;S)Z", bs_succeed_sw, 0, 0, 0 }, \
		{ SVC c, "getCLA(Ljavacard/framework/APDU;)B", bs_cla, 0, 0, 0 },                        \
		{ SVC c, "getINS(Ljavacard/framework/APDU;)B", bs_ins, 0, 0, 0 },                        \
		{ SVC c, "getP1(Ljavacard/framework/APDU;)B", bs_p1, 0, 0, 0 },                          \
		{ SVC c, "getP2(Ljavacard/framework/APDU;)B", bs_p2, 0, 0, 0 },                          \
	{                                                                                                \
		SVC c, "selectingApplet()Z", bs_selecting, 0, 0, 0                                       \
	}

const struct jc_native jc_natives_service[] = {
	{ "java/io/IOException", "<init>()V", bs_nop, 0, 0, 0 },
	{ "java/rmi/RemoteException", "<init>()V", bs_nop, 0, 0, 0 },
	{ SVC "BasicService", "<init>()V", bs_nop, 0, 0, 0 },
	BS("BasicService"),
	{ SVC "RMIService", NULL, NULL, R_CELLS, R_INITIAL, 2 },
	{ SVC "RMIService", "<init>(Ljava/rmi/Remote;)V", rmi_init, 0, 0, 0 },
	{ SVC "RMIService", "processCommand(Ljavacard/framework/APDU;)Z", rmi_process, 0, 0, 0 },
	{ SVC "RMIService", "setInvokeInstructionByte(B)V", rmi_set_ins, 0, 0, 0 },
	{ SVC "Dispatcher", NULL, NULL, D_CELLS, D_SERVICES, 2 },
	{ SVC "Dispatcher", "<init>(S)V", disp_init, 0, 0, 0 },
	{ SVC "Dispatcher", "addService(Ljavacard/framework/service/Service;B)V", disp_add, 0, 0, 0 },
	{ SVC "Dispatcher", "removeService(Ljavacard/framework/service/Service;B)V", disp_remove, 0, 0, 0 },
	{ SVC "Dispatcher", "dispatch(Ljavacard/framework/APDU;B)Ljava/lang/Exception;", disp_dispatch, 0, 0, 0 },
	{ SVC "Dispatcher", "process(Ljavacard/framework/APDU;)V", disp_process, 0, 0, 0 },
	{ SVC "CardRemoteObject", "<init>()V", cro_init, 0, 0, 0 },
	{ SVC "CardRemoteObject", "export(Ljava/rmi/Remote;)V", cro_export, 0, 0, 0 },
	{ SVC "CardRemoteObject", "unexport(Ljava/rmi/Remote;)V", cro_unexport, 0, 0, 0 },
	{ NULL, NULL, NULL, 0, 0, 0 },
};
