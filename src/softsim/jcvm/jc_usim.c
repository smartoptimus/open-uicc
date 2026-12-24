/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The uicc.usim API of 3GPP TS 31.130 next to uicc.usim.toolkit
 * (jc_toolkit.c): uicc.usim.suci, the SUCI calculators of applets (9).
 *
 * SUCIRegistry keeps one SUCICalculator per USIM (the AID of EF.DIR); the
 * registrations are kept in a blob and hold their objects. GET IDENTITY in
 * SUCI context of the USIM (uicc_suci.c) calls getSUCI() of the calculator
 * with the APDU buffer, a global array, in the context of the calculator;
 * an exception there answers '6F00'. The calculators of an applet's
 * package go when its last applet is deleted.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/storage.h>
#include "jcvm_i.h"
#include "uicc/uicc_cat.h"
#include "uicc/uicc_suci.h"
#include <open-uicc/softsim/toolkit.h>

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define SUCI "uicc/usim/suci/"

/* SUCIException reasons */
#define SE_NO_USIM 1
#define SE_ALREADY_REGISTERED 2
#define SE_NOT_REGISTERED 3
#define SE_WRONG_INTERFACE 4

/* blob: records of AID length, AID (16), object (2) */
#define REC_LEN 19

static void save(struct jc_vm *vm)
{
	uint8_t raw[JC_SUCI_MAX * REC_LEN];
	size_t n = 0;
	int i;

	for (i = 0; i < JC_SUCI_MAX; i++) {
		if (!vm->suci[i].calc)
			continue;
		memset(raw + n, 0, REC_LEN);
		raw[n] = vm->suci[i].aid_len;
		memcpy(raw + n + 1, vm->suci[i].aid, vm->suci[i].aid_len);
		raw[n + 17] = (uint8_t)(vm->suci[i].calc >> 8);
		raw[n + 18] = (uint8_t)vm->suci[i].calc;
		n += REC_LEN;
	}
	if (n)
		ss_storage_blob_write(JC_BLOB_SUCI, raw, n);
	else if (ss_storage_blob_size(JC_BLOB_SUCI) > 0)
		ss_storage_blob_delete(JC_BLOB_SUCI);
}

void jc_usim_load(struct jc_vm *vm)
{
	uint8_t raw[JC_SUCI_MAX * REC_LEN];
	long size = ss_storage_blob_size(JC_BLOB_SUCI);
	int i;

	memset(vm->suci, 0, sizeof(vm->suci));
	if (size <= 0 || size > (long)sizeof(raw) || size % REC_LEN ||
	    ss_storage_blob_read(JC_BLOB_SUCI, 0, raw, (size_t)size) < 0)
		return;
	for (i = 0; i < size / REC_LEN; i++) {
		const uint8_t *p = raw + i * REC_LEN;
		jc_ref calc = (jc_ref)(p[17] << 8 | p[18]);

		if (p[0] > 16 || !jc_obj(vm, calc))
			continue;
		vm->suci[i].aid_len = p[0];
		memcpy(vm->suci[i].aid, p + 1, p[0]);
		vm->suci[i].calc = calc;
	}
}

void jc_usim_forget(struct jc_vm *vm, uint8_t ctx)
{
	bool changed = false;
	int i;

	for (i = 0; i < JC_MAX_APPLETS; i++)
		if (vm->applets[i].used && jc_applet_ctx(vm, i) == ctx)
			return;
	for (i = 0; i < JC_SUCI_MAX; i++) {
		struct jc_obj *o = jc_obj(vm, vm->suci[i].calc);

		if (vm->suci[i].calc && (!o || o->ctx == ctx)) {
			memset(&vm->suci[i], 0, sizeof(vm->suci[i]));
			changed = true;
		}
	}
	if (changed)
		save(vm);
}

static int find(struct jc_vm *vm, const uint8_t *aid, size_t len)
{
	int i;

	for (i = 0; i < JC_SUCI_MAX; i++)
		if (vm->suci[i].calc && vm->suci[i].aid_len == len && !memcmp(vm->suci[i].aid, aid, len))
			return i;
	return -1;
}

static bool is_calculator(struct jc_vm *vm, jc_ref h)
{
	struct jc_obj *o = jc_obj(vm, h);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL, *i = jc_api_class(vm, SUCI "SUCICalculator");

	return c && i && jc_class_implements(c, i);
}

/* the USIM of an AID object, or the first one (aid 0): its AID; SystemException
 * ILLEGAL_VALUE for an AID that is no USIM, SUCIException NO_USIM else */
static int usim(struct jc_vm *vm, jc_word *a, bool with_aid, uint8_t *out, size_t *len)
{
	uint8_t aid[16];
	size_t n;

	if (with_aid) {
		if (!jc_obj(vm, jc_arg_ref(a, 0)) || !jc_obj(vm, jc_arg_ref(a, 1)))
			return jc_throw(vm, JC_EXC_NULL, 0);
		n = jc_aid_bytes(vm, jc_arg_ref(a, 0), aid);
		*len = n ? ss_suci_usim_aid(aid, n, out) : 0;
		return *len ? 0 : jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	}
	if (!jc_obj(vm, jc_arg_ref(a, 0)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	*len = ss_suci_usim_aid(NULL, 0, out);
	return *len ? 0 : jc_throw(vm, JC_EXC_SUCI, SE_NO_USIM);
}

static int reg(struct jc_vm *vm, jc_word *a, bool with_aid)
{
	uint8_t aid[16];
	size_t len;
	jc_ref calc = jc_arg_ref(a, with_aid ? 1 : 0);
	int i;

	if (usim(vm, a, with_aid, aid, &len) < 0)
		return -1;
	/* all applications are in the security domain of the USIM, the
	 * ISD: no WRONG_OWNERSHIP */
	if (!is_calculator(vm, calc))
		return jc_throw(vm, JC_EXC_SUCI, SE_WRONG_INTERFACE);
	if (find(vm, aid, len) >= 0)
		return jc_throw(vm, JC_EXC_SUCI, SE_ALREADY_REGISTERED);
	for (i = 0; i < JC_SUCI_MAX && vm->suci[i].calc; i++)
		;
	if (i == JC_SUCI_MAX)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	vm->suci[i].aid_len = (uint8_t)len;
	memcpy(vm->suci[i].aid, aid, len);
	vm->suci[i].calc = calc;
	save(vm);
	return 0;
}

static int dereg(struct jc_vm *vm, jc_word *a, bool with_aid)
{
	uint8_t aid[16];
	size_t len;
	jc_ref calc = jc_arg_ref(a, with_aid ? 1 : 0);
	int i;

	if (usim(vm, a, with_aid, aid, &len) < 0)
		return -1;
	i = find(vm, aid, len);
	if (i < 0 || vm->suci[i].calc != calc)
		return jc_throw(vm, JC_EXC_SUCI, SE_NOT_REGISTERED);
	memset(&vm->suci[i], 0, sizeof(vm->suci[i]));
	save(vm);
	return 0;
}

static int sr_register_aid(ARGS)
{
	(void)r;
	return reg(vm, a, true);
}

static int sr_register(ARGS)
{
	(void)r;
	return reg(vm, a, false);
}

static int sr_deregister_aid(ARGS)
{
	(void)r;
	return dereg(vm, a, true);
}

static int sr_deregister(ARGS)
{
	(void)r;
	return dereg(vm, a, false);
}

static int se_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), jc_api_class(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int se_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_SUCI, a[0]);
}

/* GET IDENTITY of the USIM aid (uicc_suci.c): getSUCI(buffer, 0, max) of
 * its calculator, with the APDU buffer */
static int calculate(const uint8_t *aid, size_t aid_len, uint8_t *out, size_t max)
{
	struct jc_vm *vm = &jc_vm;
	int i = find(vm, aid, aid_len), n;
	struct jc_obj *o, *b;
	struct jc_class *c;
	struct jc_target t;
	jc_word args[4], ret[2] = { 0, 0 };
	uint16_t room;

	if (i < 0)
		return -ENOENT;
	o = jc_obj(vm, vm->suci[i].calc);
	b = jc_obj(vm, vm->apdu_buf);
	c = o ? jc_obj_class(vm, o) : NULL;
	if (!c || !b || vm->tk || vm->native_depth || vm->n_frames)
		return -EBUSY;
	if (jc_resolve_interface(vm, c, jc_api_class(vm, SUCI "SUCICalculator"), 0, &t) < 0)
		return -EINVAL;
	room = (uint16_t)(max < JC_APDU_BUF ? max : JC_APDU_BUF);
	memset(b->data, 0, JC_APDU_BUF);
	args[0] = (jc_word)vm->suci[i].calc;
	args[1] = (jc_word)vm->apdu_buf;
	args[2] = 0;
	args[3] = (jc_word)room;
	vm->current_applet = (int8_t)jc_ctx_applet(vm, o->ctx);
	vm->ctx = JC_CTX_JCRE;
	n = jc_invoke(vm, &t, args, 4, ret, o->ctx);
	if (n < 0)
		vm->thrown = 0;
	else if ((int16_t)ret[0] <= 0 || (int16_t)ret[0] > room)
		n = -1;
	else
		memcpy(out, b->data, (size_t)(int16_t)ret[0]);
	memset(b->data, 0, JC_APDU_BUF);
	jc_runtime_end(vm);
	vm->current_applet = -1;
	return n < 0 ? -EIO : (int16_t)ret[0];
}

/* -------- uicc.usim.geolocation */

#define GEO "uicc/usim/geolocation/"

/* GeoLocationException reasons */
#define GE_INCORRECT_PARAMETERS 1
#define GE_FUNCTION_DISABLED 2
#define GE_UNABLE_TO_PROCESS_COMMAND 3
#define GE_INCORRECT_INFORMATION 5
#define GE_LOCATION_REQUEST_PROCESSING 6

/* the cells of a GeoLocation: the six parameter bytes (8.94), the icon
 * (qualifier, record; -1 none), the alpha identifier TLV (array of the
 * object's context or null) */
enum { G_HACC, G_VERT, G_VEL, G_GAD, G_NMEA, G_TIME, G_ICON, G_ALPHA, G_CELLS };

/* the cell of a GeoLocationInfo: the ENVELOPE value (a JCRE array) */
enum { I_ENV, I_CELLS };

#define TOC_GEO_REQUEST 0x16
#define TAG_GEO_PARAMS 0x76
#define TAG_GAD_SHAPES 0x77
#define TAG_NMEA 0x78
#define TAG_ALPHA 0x05
#define TAG_ICON 0x1E
#define TAG_RESULT 0x03
#define CR 0x80
/* TERMINAL PROFILE: class "n", Geographical Location Request (TS 31.111
 * 5.2, USATTerminalProfile index 237) */
#define TP_GEO_BYTE 29
#define TP_GEO_BIT 0x20

static int geo_throw(struct jc_vm *vm, int16_t reason)
{
	return jc_throw(vm, JC_EXC_GEOLOCATION, reason);
}

static struct jc_class *hidden_class(struct jc_vm *vm, const char *name)
{
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	unsigned int i;

	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, name))
			return &hp->classes[i];
	return NULL;
}

static int16_t cell(struct jc_obj *o, int c)
{
	return jc_get_short(o->data + 2 * c);
}

static void set_cell(struct jc_vm *vm, struct jc_obj *o, int c, int16_t v)
{
	uint8_t b[2];

	jc_put_short(b, v);
	jc_heap_write(vm, o, o->data + 2 * c, b, 2, false);
}

/* GeoLocationBuilder.buildGeoLocation(): an object of the caller */
static int gb_build(ARGS)
{
	struct jc_class *c = hidden_class(vm, "jcre/GeoLoc");
	struct jc_obj *o;
	jc_ref h;

	(void)a;
	if (!c)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	h = jc_new_instance(vm, c, vm->ctx);
	if (!h)
		return -1;
	o = &vm->objs[h];
	jc_put_short(o->data + 2 * G_HACC, 0x81);
	jc_put_short(o->data + 2 * G_VERT, 0x80);
	jc_put_short(o->data + 2 * G_TIME, 0x07);
	jc_put_short(o->data + 2 * G_ICON, -1);
	jc_heap_dirty(vm);
	r[0] = (jc_word)h;
	return 0;
}

static struct jc_obj *geo_this(struct jc_vm *vm, jc_word *a)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	if (!o)
		jc_throw(vm, JC_EXC_NULL, 0);
	return o;
}

/* setAlphaIdentifier(byte[] alpha): the TLV (tag '05' or '85'), kept in
 * an array of the object's context; null for none */
static int gl_alpha(ARGS)
{
	struct jc_obj *o = geo_this(vm, a), *x;
	uint8_t *d;
	uint16_t l, vl, hl;
	jc_ref copy = 0;

	(void)r;
	if (!o)
		return -1;
	if (jc_obj(vm, jc_arg_ref(a, 1))) {
		if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &l, NULL) < 0)
			return -1;
		hl = l >= 2 && d[1] == 0x81 ? 3 : 2;
		vl = l >= hl ? (hl == 3 ? d[2] : d[1]) : 0;
		if (l < 2 || (d[0] & 0x7F) != TAG_ALPHA || (hl == 2 && d[1] > 0x7F) || hl + vl != l)
			return geo_throw(vm, GE_INCORRECT_PARAMETERS);
		copy = jc_new_array(vm, JC_T_BYTE, l, 0, JC_MEM_PERSISTENT, o->ctx);
		if (!copy)
			return -1;
		x = &vm->objs[copy];
		memcpy(x->data, d, l);
	}
	set_cell(vm, o, G_ALPHA, (int16_t)copy);
	return 0;
}

/* setIconIdentifier(short): qualifier (b1 only) and record number */
static int gl_icon(ARGS)
{
	struct jc_obj *o = geo_this(vm, a);
	uint16_t v = (uint16_t)a[1];

	(void)r;
	if (!o)
		return -1;
	if ((v >> 8) > 1)
		return geo_throw(vm, GE_INCORRECT_PARAMETERS);
	set_cell(vm, o, G_ICON, (int16_t)v);
	return 0;
}

/* a parameter byte that passes ok() */
static int gl_param(struct jc_vm *vm, jc_word *a, int c, bool (*ok)(uint8_t))
{
	struct jc_obj *o = geo_this(vm, a);
	uint8_t v = (uint8_t)a[1];

	if (!o)
		return -1;
	if (!ok(v))
		return geo_throw(vm, GE_INCORRECT_PARAMETERS);
	set_cell(vm, o, c, v);
	return 0;
}

static bool ok_hacc(uint8_t v)
{
	return v <= 0x7F || v == 0x81;
}

static bool ok_vert(uint8_t v)
{
	return v <= 0x7F || v == 0x80 || v == 0x81;
}

/* the velocity requests: '01', '03', '05', '0F' and their ORs, b1 with
 * the others */
static bool ok_vel(uint8_t v)
{
	return !(v & 0xF0) && (!v || (v & 0x01));
}

static bool ok_gad(uint8_t v)
{
	return !(v & 0x80);
}

static bool ok_nmea(uint8_t v)
{
	return !(v & 0xF0);
}

static bool ok_time(uint8_t v)
{
	return v >= 0x02 && v <= 0x07;
}

static int gl_hacc(ARGS)
{
	(void)r;
	return gl_param(vm, a, G_HACC, ok_hacc);
}

static int gl_vert(ARGS)
{
	(void)r;
	return gl_param(vm, a, G_VERT, ok_vert);
}

static int gl_vel(ARGS)
{
	(void)r;
	return gl_param(vm, a, G_VEL, ok_vel);
}

static int gl_gad(ARGS)
{
	(void)r;
	return gl_param(vm, a, G_GAD, ok_gad);
}

static int gl_nmea(ARGS)
{
	(void)r;
	return gl_param(vm, a, G_NMEA, ok_nmea);
}

static int gl_time(ARGS)
{
	(void)r;
	return gl_param(vm, a, G_TIME, ok_time);
}

/* performGeoLocationRequest(GeoLocationEventListener): GEOGRAPHICAL
 * LOCATION REQUEST, the applet waits for the TERMINAL RESPONSE */
static int gl_perform(ARGS)
{
	struct jc_obj *o = geo_this(vm, a), *x;
	const uint8_t *tp;
	uint8_t cmd[16 + 3 + 255], *d;
	size_t n = 0, tp_len = 0;
	uint16_t l;
	int16_t icon;
	int rc, c;

	(void)r;
	if (!o)
		return -1;
	if (!jc_obj(vm, jc_arg_ref(a, 1)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (vm->geo_listener || vm->geo_wait)
		return geo_throw(vm, GE_LOCATION_REQUEST_PROCESSING);
	tp = ss_tk_terminal_profile(&tp_len);
	if (!tp || tp_len <= TP_GEO_BYTE || !(tp[TP_GEO_BYTE] & TP_GEO_BIT))
		return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
	/* command details, device identities (UICC to ME), alpha identifier,
	 * icon identifier, Geographical Location Parameters */
	memcpy(cmd, "\x81\x03\x01\x16\x00\x82\x02\x81\x82", 9);
	n = 9;
	x = jc_obj(vm, (jc_ref)cell(o, G_ALPHA));
	if (x && jc_byte_array(vm, (jc_ref)cell(o, G_ALPHA), JC_ACC_READ, &d, &l, NULL) == 0 && l <= 255 + 3) {
		memcpy(cmd + n, d, l);
		n += l;
	}
	vm->thrown = 0;
	icon = cell(o, G_ICON);
	if (icon != -1) {
		cmd[n++] = TAG_ICON | CR;
		cmd[n++] = 2;
		cmd[n++] = (uint8_t)(icon >> 8);
		cmd[n++] = (uint8_t)icon;
	}
	cmd[n++] = TAG_GEO_PARAMS | CR;
	cmd[n++] = 6;
	for (c = G_HACC; c <= G_TIME; c++)
		cmd[n++] = (uint8_t)cell(o, c);
	rc = jc_tk_send(vm, cmd, n);
	if (rc != JC_SUSPEND)
		return rc;
	vm->geo_wait = true;
	vm->geo_listener = jc_arg_ref(a, 1);
	vm->geo_applet = vm->tk_applet;
	return JC_SUSPEND;
}

enum jc_exc jc_usim_geo_result(struct jc_vm *vm, int result, int16_t *reason)
{
	/* '0x': performed (TS 102 223 8.12); the ENVELOPE comes later */
	if (result >= 0 && result <= 0x0F)
		return JC_EXC_NONE;
	vm->geo_listener = 0;
	vm->geo_applet = -1;
	*reason = result == 0x20 ? GE_FUNCTION_DISABLED : GE_UNABLE_TO_PROCESS_COMMAND;
	return JC_EXC_GEOLOCATION;
}

void jc_usim_reset(struct jc_vm *vm)
{
	vm->geo_wait = false;
	vm->geo_listener = 0;
	vm->geo_applet = -1;
}

/* -------- GeoLocationInfo */

/* the ENVELOPE value of the object */
static int info_env(struct jc_vm *vm, jc_word *a, const uint8_t **env, uint16_t *len)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0)), *e;

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	e = jc_obj(vm, (jc_ref)cell(o, I_ENV));
	if (!e)
		return geo_throw(vm, GE_INCORRECT_INFORMATION);
	*env = jc_array_data(vm, e, len);
	return 0;
}

/* the location of the ENVELOPE: its GAD shape (shape, velocity) or its
 * NMEA sentence ($ to the end of the first one of the four sentences) */
struct location {
	const uint8_t *shape, *velocity, *sentence, *gad;
	size_t shape_len, velocity_len, sentence_len, gad_len;
	char kind[4];
};

/* 0, or the reason: INCORRECT_INFORMATION without location,
 * UNABLE_TO_PROCESS_COMMAND without a usable one */
static int16_t location(const uint8_t *env, size_t len, struct location *loc)
{
	const uint8_t *v;
	size_t l, i, j;

	memset(loc, 0, sizeof(*loc));
	if (ss_tk_find_tlv(env, len, TAG_GAD_SHAPES, &v, &l)) {
		/* length and shape, length and velocity (31.111 8.95) */
		if (l < 1 || 1 + (size_t)v[0] > l)
			return GE_UNABLE_TO_PROCESS_COMMAND;
		loc->gad = v;
		loc->gad_len = l;
		loc->shape = v + 1;
		loc->shape_len = v[0];
		if (1 + (size_t)v[0] < l) {
			loc->velocity_len = v[1 + v[0]];
			loc->velocity = v + 2 + v[0];
			if (2 + (size_t)v[0] + loc->velocity_len > l)
				return GE_UNABLE_TO_PROCESS_COMMAND;
		}
		return loc->shape_len ? 0 : GE_UNABLE_TO_PROCESS_COMMAND;
	}
	if (!ss_tk_find_tlv(env, len, TAG_NMEA, &v, &l))
		return GE_INCORRECT_INFORMATION;
	for (i = 0; i + 6 < l + 1 && i < l; i++) {
		if (v[i] != '$' || i + 6 > l || v[i + 6] != ',')
			continue;
		if (memcmp(v + i + 3, "RMC", 3) && memcmp(v + i + 3, "GGA", 3) && memcmp(v + i + 3, "GLL", 3) &&
		    memcmp(v + i + 3, "GNS", 3))
			continue;
		for (j = i + 1; j < l && v[j] != '$' && v[j] != '\r' && v[j] != '\n'; j++)
			;
		loc->sentence = v + i;
		loc->sentence_len = j - i;
		memcpy(loc->kind, v + i + 3, 3);
		return 0;
	}
	return GE_UNABLE_TO_PROCESS_COMMAND;
}

/* field n (0: the address field) of the sentence, up to the checksum */
static bool nmea_field(const struct location *loc, int n, const uint8_t **f, size_t *flen)
{
	size_t i = 0, start = 0;
	int k = 0;

	for (i = 0; i <= loc->sentence_len; i++) {
		if (i == loc->sentence_len || loc->sentence[i] == ',' || loc->sentence[i] == '*') {
			if (k == n) {
				*f = loc->sentence + start;
				*flen = i - start;
				return *flen > 0;
			}
			if (i == loc->sentence_len || loc->sentence[i] == '*')
				return false;
			k++;
			start = i + 1;
		}
	}
	return false;
}

/* a decimal number of the sentence in thousandths; false if none */
static bool nmea_milli(const uint8_t *f, size_t n, int64_t *out)
{
	int64_t v = 0;
	int frac = -1;
	bool neg = false, any = false;
	size_t i = 0;

	if (n && (f[0] == '-' || f[0] == '+')) {
		neg = f[0] == '-';
		i++;
	}
	for (; i < n; i++) {
		if (f[i] == '.' && frac < 0) {
			frac = 0;
		} else if (f[i] >= '0' && f[i] <= '9') {
			if (frac < 0 || frac < 3) {
				v = v * 10 + (f[i] - '0');
				if (frac >= 0)
					frac++;
			}
			any = true;
		} else {
			return false;
		}
	}
	if (!any)
		return false;
	for (frac = frac < 0 ? 0 : frac; frac < 3; frac++)
		v *= 10;
	*out = neg ? -v : v;
	return true;
}

/* the field numbers of latitude, longitude, altitude and geoidal
 * separation (-1: none), speed and course of a sentence */
static void nmea_fields(const struct location *loc, int *lat, int *alt, int *speed)
{
	*alt = *speed = -1;
	if (!memcmp(loc->kind, "RMC", 3)) {
		*lat = 3;
		*speed = 7;
	} else if (!memcmp(loc->kind, "GLL", 3)) {
		*lat = 1;
	} else {
		/* GGA, GNS: time, latitude, ..., altitude (9), separation (10
		 * for GNS, 11 for GGA) */
		*lat = 2;
		*alt = 9;
	}
}

/* NMEA DDMM.mm (lat) or DDDMM.mm and the hemisphere: the result of
 * getLatitude() and getLongitude() */
static int16_t nmea_angle(const struct location *loc, int field, char neg, int32_t *out)
{
	const uint8_t *f, *h;
	size_t n, hn, dot;
	int64_t minutes;
	uint32_t deg = 0, sec;
	size_t i;

	if (!nmea_field(loc, field, &f, &n) || !nmea_field(loc, field + 1, &h, &hn))
		return GE_UNABLE_TO_PROCESS_COMMAND;
	for (dot = 0; dot < n && f[dot] != '.'; dot++)
		;
	if (dot < 2)
		return GE_UNABLE_TO_PROCESS_COMMAND;
	for (i = 0; i < dot - 2; i++) {
		if (f[i] < '0' || f[i] > '9')
			return GE_UNABLE_TO_PROCESS_COMMAND;
		deg = deg * 10 + (uint32_t)(f[i] - '0');
	}
	if (!nmea_milli(f + dot - 2, n - (dot - 2), &minutes) || minutes < 0 || minutes >= 60000 || deg > 180)
		return GE_UNABLE_TO_PROCESS_COMMAND;
	sec = (uint32_t)((minutes % 1000) * 60 / 1000);
	*out = (int32_t)((hn && h[0] == neg ? 0x80000000u : 0) | deg << 16 | (uint32_t)(minutes / 1000) << 8 | sec);
	return 0;
}

/* degrees, minutes, seconds of an angle of whole seconds */
static int32_t dms(bool neg, uint64_t seconds)
{
	return (int32_t)((neg ? 0x80000000u : 0) | (uint32_t)(seconds / 3600) << 16 |
			 (uint32_t)(seconds / 60 % 60) << 8 | (uint32_t)(seconds % 60));
}

/* the points of a GAD shape (TS 23.032 7): latitude (sign, 23 bits) and
 * longitude (24 bits, two's complement) as signed values; the number of
 * points, 0 for a shape without position */
static int gad_points(const struct location *loc, int64_t *lat, int64_t *lon)
{
	const uint8_t *s = loc->shape;
	size_t len = loc->shape_len, need, i;
	int type = s[0] >> 4, n = 1;

	switch (type) {
	case 0:
		need = 7;
		break;
	case 1:
		need = 8;
		break;
	case 3:
		need = 11;
		break;
	case 5:
		n = s[0] & 0x0F;
		need = 1 + 6 * (size_t)n;
		if (n < 3)
			return 0;
		break;
	case 8:
		need = 9;
		break;
	case 9:
		need = 14;
		break;
	case 10:
		need = 13;
		break;
	default:
		return 0;
	}
	if (len < need)
		return 0;
	*lat = *lon = 0;
	for (i = 0; i < (size_t)n; i++) {
		const uint8_t *p = s + 1 + 6 * i;
		int32_t la = (int32_t)((p[0] & 0x7F) << 16 | p[1] << 8 | p[2]);
		int32_t lo = (int32_t)(p[3] << 16 | p[4] << 8 | p[5]);

		if (p[0] & 0x80)
			la = -la;
		if (lo & 0x800000)
			lo -= 0x1000000;
		*lat += la;
		*lon += lo;
	}
	return n;
}

/* getLatitude(), getLongitude(): the point, or the centroid of a polygon */
static int gi_angle(struct jc_vm *vm, jc_word *a, jc_word *r, bool lat)
{
	struct location loc;
	const uint8_t *env = NULL;
	uint16_t len = 0;
	int16_t why;
	int32_t v = 0;
	int f, alt, speed;

	if (info_env(vm, a, &env, &len) < 0)
		return -1;
	why = location(env, len, &loc);
	if (!why && loc.shape) {
		int64_t sla, slo, x;
		int n = gad_points(&loc, &sla, &slo);

		if (!n)
			return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
		x = lat ? sla : slo;
		/* 90 degrees in 2^23 steps, 360 in 2^24 */
		v = dms(x < 0,
			(uint64_t)(x < 0 ? -x : x) * (lat ? 324000u : 1296000u) / ((uint64_t)n << (lat ? 23 : 24)));
	} else if (!why) {
		nmea_fields(&loc, &f, &alt, &speed);
		why = nmea_angle(&loc, lat ? f : f + 2, lat ? 'S' : 'W', &v);
	}
	if (why)
		return geo_throw(vm, why);
	jc_ret_int(r, v);
	return 0;
}

static int gi_latitude(ARGS)
{
	return gi_angle(vm, a, r, true);
}

static int gi_longitude(ARGS)
{
	return gi_angle(vm, a, r, false);
}

/* getAltitude(): the altitude of TS 23.032 6.3 (direction b16: depth,
 * metres) */
static int gi_altitude(ARGS)
{
	struct location loc;
	const uint8_t *env = NULL, *f;
	uint16_t len = 0;
	size_t n;
	int64_t h, sep = 0;
	int16_t why;
	int lat, alt, speed;

	if (info_env(vm, a, &env, &len) < 0)
		return -1;
	why = location(env, len, &loc);
	if (why)
		return geo_throw(vm, why);
	if (loc.shape) {
		int type = loc.shape[0] >> 4;

		if ((type != 8 && type != 9) || loc.shape_len < 9)
			return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
		jc_ret_int(r, loc.shape[7] << 8 | loc.shape[8]);
		return 0;
	}
	/* NMEA: altitude above mean sea level plus geoidal separation */
	nmea_fields(&loc, &lat, &alt, &speed);
	if (alt < 0 || !nmea_field(&loc, alt, &f, &n) || !nmea_milli(f, n, &h))
		return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
	if (nmea_field(&loc, !memcmp(loc.kind, "GGA", 3) ? 11 : 10, &f, &n) && !nmea_milli(f, n, &sep))
		sep = 0;
	h = (h + sep) / 1000;
	if (h > 0x7FFF)
		h = 0x7FFF;
	if (h < -0x7FFF)
		h = -0x7FFF;
	jc_ret_int(r, (int32_t)(h < 0 ? 0x8000 | -h : h));
	return 0;
}

#define GET_HORIZONTAL_VELOCITY 0
#define GET_VERTICAL_VELOCITY 1
#define GET_HORIZONTAL_UNCERTAINTY_VELOCITY 2
#define GET_VERTICAL_UNCERTAINTY_VELOCITY 3

/* getVelocity(byte field): of the velocity of TS 23.032 8 (types 0 to
 * 3), or speed and course of $--RMC */
static int gi_velocity(ARGS)
{
	struct location loc;
	const uint8_t *env = NULL, *v, *f;
	uint16_t len = 0;
	size_t n, vl;
	int8_t field = (int8_t)a[1];
	int16_t why;
	int64_t knots, course;
	uint32_t res = 0;
	int type;

	if (info_env(vm, a, &env, &len) < 0)
		return -1;
	why = location(env, len, &loc);
	if (why)
		return geo_throw(vm, why);
	if (field < GET_HORIZONTAL_VELOCITY || field > GET_VERTICAL_UNCERTAINTY_VELOCITY)
		return geo_throw(vm, GE_INCORRECT_PARAMETERS);
	if (loc.sentence) {
		if (memcmp(loc.kind, "RMC", 3) || field != GET_HORIZONTAL_VELOCITY || !nmea_field(&loc, 7, &f, &n) ||
		    !nmea_milli(f, n, &knots) || !nmea_field(&loc, 8, &v, &vl) || !nmea_milli(v, vl, &course) ||
		    knots < 0 || course < 0)
			return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
		/* knots to km/h: 1.852 */
		knots = knots * 1852 / 1000000;
		course /= 1000;
		if (knots > 0xFFFF)
			knots = 0xFFFF;
		jc_ret_int(r, (int32_t)(0x80000000u | (uint32_t)(course & 0x1FF) << 16 | (uint32_t)knots));
		return 0;
	}
	v = loc.velocity;
	vl = loc.velocity_len;
	type = vl ? v[0] >> 4 : -1;
	/* the lengths of the velocity types */
	if (type < 0 || type > 3 || vl < (size_t)(type == 0 ? 4 : type == 3 ? 7 : 5))
		return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
	res = (uint32_t)type << 28 | (uint32_t)field << 26;
	switch (field) {
	case GET_HORIZONTAL_VELOCITY:
		/* bearing (9 bits), horizontal speed */
		res |= (uint32_t)(v[0] & 1) << 24 | (uint32_t)v[1] << 16 | (uint32_t)v[2] << 8 | v[3];
		break;
	case GET_VERTICAL_VELOCITY:
		if (type != 1 && type != 3)
			return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
		/* direction, vertical speed */
		res |= (uint32_t)((v[0] >> 1) & 1) << 25 | v[4];
		break;
	case GET_HORIZONTAL_UNCERTAINTY_VELOCITY:
		if (type != 2 && type != 3)
			return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
		res |= type == 2 ? v[4] : v[5];
		break;
	default:
		if (type != 3)
			return geo_throw(vm, GE_UNABLE_TO_PROCESS_COMMAND);
		res |= v[6];
		break;
	}
	jc_ret_int(r, (int32_t)res);
	return 0;
}

/* getResponseBuffer(byte[] buf, short off, short len): the GAD shapes
 * object's value, or the NMEA sentence; nothing without a location */
static int gi_buffer(ARGS)
{
	struct location loc;
	const uint8_t *env = NULL, *src = NULL;
	uint16_t len = 0;
	size_t n = 0;
	struct jc_obj *o;
	uint8_t *d;
	uint16_t l;

	if (info_env(vm, a, &env, &len) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &l, &o) < 0)
		return -1;
	if (location(env, len, &loc) == 0) {
		src = loc.gad ? loc.gad : loc.sentence;
		n = loc.gad ? loc.gad_len : loc.sentence_len;
	}
	if (a[3] < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (n > (size_t)a[3])
		n = (size_t)a[3];
	if (jc_check_range(vm, a[2], (int16_t)n, l) < 0 || (n && jc_heap_write(vm, o, d + a[2], src, n, false) < 0))
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

/* ENVELOPE (Geographical Location Reporting): to the listener of the
 * request, in its context (exceptions ignored); -ENOENT without one */
static int geo_envelope(struct ss_context *ctx, const uint8_t *env, size_t len)
{
	struct jc_vm *vm = &jc_vm;
	jc_ref listener = vm->geo_listener;
	struct jc_obj *lo = jc_obj(vm, listener), *io;
	struct jc_class *c = lo ? jc_obj_class(vm, lo) : NULL, *ic = hidden_class(vm, "jcre/GeoInfo");
	struct jc_target t;
	jc_ref info, arr;
	jc_word args[2];
	int8_t applet = vm->geo_applet;

	(void)ctx;
	if (!lo || vm->geo_wait)
		return -ENOENT;
	if (vm->tk || vm->native_depth || vm->n_frames)
		return SS_TK_REPLY_BUSY;
	vm->geo_listener = 0;
	vm->geo_applet = -1;
	if (!c || !ic || len > 0x7FFF ||
	    jc_resolve_interface(vm, c, jc_api_class(vm, GEO "GeoLocationEventListener"), 0, &t) < 0)
		return 0x9000;
	arr = jc_new_array(vm, JC_T_BYTE, (uint16_t)len, 0, JC_MEM_RESET, JC_CTX_JCRE);
	info = arr ? jc_new_instance(vm, ic, JC_CTX_JCRE) : 0;
	if (!info) {
		vm->thrown = 0;
		return 0x9000;
	}
	memcpy(vm->objs[arr].data, env, len);
	io = &vm->objs[info];
	io->flags |= JC_OF_TEMP_ENTRY;
	vm->objs[arr].flags |= JC_OF_TEMP_ENTRY;
	jc_put_short(io->data + 2 * I_ENV, (int16_t)arr);
	args[0] = (jc_word)listener;
	args[1] = (jc_word)info;
	vm->current_applet = applet;
	vm->ctx = JC_CTX_JCRE;
	if (jc_invoke(vm, &t, args, 2, NULL, lo->ctx) < 0)
		vm->thrown = 0;
	/* the information is gone with the call */
	jc_put_short(io->data + 2 * I_ENV, 0);
	vm->gc_requested = true;
	jc_runtime_end(vm);
	vm->current_applet = -1;
	return 0x9000;
}

static int ge_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), jc_api_class(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int ge_throw(ARGS)
{
	(void)r;
	return geo_throw(vm, a[0]);
}

static const struct jc_api_method m_geoloc[] = {
	{ 1, 0, "setAlphaIdentifier([B)V" },
	{ 2, 0, "setIconIdentifier(S)V" },
	{ 3, 0, "setHorizontalAccuracy(B)V" },
	{ 4, 0, "setVerticalCoordinate(B)V" },
	{ 5, 0, "setVelocity(B)V" },
	{ 6, 0, "setAcceptedGADShapes(B)V" },
	{ 7, 0, "setPreferredNMEASentences(B)V" },
	{ 8, 0, "setPreferredMaximumResponseTime(B)V" },
	{ 9, 0, "performGeoLocationRequest(Luicc/usim/geolocation/GeoLocationEventListener;)V" },
};
const struct jc_hidden_def jc_hidden_geoloc = { "jcre/GeoLoc", "java/lang/Object", { GEO "GeoLocation" }, 10, 9,
						m_geoloc };

static const struct jc_api_method m_geoinfo[] = {
	{ 1, 0, "getLatitude()I" },  { 2, 0, "getLongitude()I" },	   { 3, 0, "getAltitude()I" },
	{ 4, 0, "getVelocity(B)I" }, { 5, 0, "getResponseBuffer([BSS)S" },
};
const struct jc_hidden_def jc_hidden_geoinfo = { "jcre/GeoInfo", "java/lang/Object", { GEO "GeoLocationInfo" }, 6, 5,
						 m_geoinfo };

void jc_usim_start(struct jc_vm *vm, bool on)
{
	(void)vm;
	ss_suci_calculator_set(on ? calculate : NULL);
	ss_uicc_cat_geo_set(on ? geo_envelope : NULL);
}

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_usim[] = {
	N(SUCI "SUCIRegistry", "registerSUCICalculator(Ljavacard/framework/AID;Luicc/usim/suci/SUCICalculator;)V",
	  sr_register_aid),
	N(SUCI "SUCIRegistry", "registerSUCICalculator(Luicc/usim/suci/SUCICalculator;)V", sr_register),
	N(SUCI "SUCIRegistry", "deregisterSUCICalculator(Ljavacard/framework/AID;Luicc/usim/suci/SUCICalculator;)V",
	  sr_deregister_aid),
	N(SUCI "SUCIRegistry", "deregisterSUCICalculator(Luicc/usim/suci/SUCICalculator;)V", sr_deregister),
	{ SUCI "SUCIException", "<init>(S)V", se_init, 0, 0, 0 },
	N(SUCI "SUCIException", "throwIt(S)V", se_throw),
	N(GEO "GeoLocationBuilder", "buildGeoLocation()Luicc/usim/geolocation/GeoLocation;", gb_build),
	{ GEO "GeoLocationException", "<init>(S)V", ge_init, 0, 0, 0 },
	N(GEO "GeoLocationException", "throwIt(S)V", ge_throw),
	{ "jcre/GeoLoc", NULL, jc_no_new, G_CELLS, G_ALPHA, 1 },
	N("jcre/GeoLoc", "setAlphaIdentifier([B)V", gl_alpha),
	N("jcre/GeoLoc", "setIconIdentifier(S)V", gl_icon),
	N("jcre/GeoLoc", "setHorizontalAccuracy(B)V", gl_hacc),
	N("jcre/GeoLoc", "setVerticalCoordinate(B)V", gl_vert),
	N("jcre/GeoLoc", "setVelocity(B)V", gl_vel),
	N("jcre/GeoLoc", "setAcceptedGADShapes(B)V", gl_gad),
	N("jcre/GeoLoc", "setPreferredNMEASentences(B)V", gl_nmea),
	N("jcre/GeoLoc", "setPreferredMaximumResponseTime(B)V", gl_time),
	N("jcre/GeoLoc", "performGeoLocationRequest(Luicc/usim/geolocation/GeoLocationEventListener;)V", gl_perform),
	{ "jcre/GeoInfo", NULL, jc_no_new, I_CELLS, I_ENV, 1 },
	N("jcre/GeoInfo", "getLatitude()I", gi_latitude),
	N("jcre/GeoInfo", "getLongitude()I", gi_longitude),
	N("jcre/GeoInfo", "getAltitude()I", gi_altitude),
	N("jcre/GeoInfo", "getVelocity(B)I", gi_velocity),
	N("jcre/GeoInfo", "getResponseBuffer([BSS)S", gi_buffer),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
