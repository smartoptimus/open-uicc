/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The file access API of ETSI TS 102 241 5, 8 and the BER-TLV file view
 * (uicc.access, uicc.access.bertlvfile, uicc.access.fileadministration)
 * on the views of fileview.h.
 *
 * UICCSystem and AdminFileViewBuilder make FileView objects (instances of
 * runtime classes that implement BERTLVFileView, and AdminFileView with
 * AdminBERTLVFileView) for the registered applet that asks, owned by its
 * context. An object holds the applet's AID, the AID of the ADF (none for
 * the UICC file system), whether it is administrative and the transient
 * type of its file context; the view of fileview.h, with the current file,
 * is kept outside the heap and opened when it is first used. A view is
 * closed (its file context back to the MF or the ADF) at a card reset for
 * CLEAR_ON_RESET and CLEAR_ON_DESELECT, and when the applets of its context
 * are deselected for CLEAR_ON_DESELECT. A status word of the file system
 * becomes the reason of a UICCException (or AdminException).
 *
 * The SIMView of 3GPP TS 43.019 (sim.access) is a view of the UICC file
 * system through the GSM interface of TS 51.011 (class 'A0'), with the
 * access domain of the SIM toolkit parameters of the applet: one object of
 * a runtime class per applet, whose file context is back at the MF at each
 * activation of the applet (its processToolkit() or process()). A status
 * word of TS 51.011 9.4 becomes the reason of a SIMViewException.
 */

#include <string.h>
#include <open-uicc/softsim/fileview.h>
#include <open-uicc/softsim/mem.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define ACC "uicc/access/"

/* UICCException reasons (TS 102 241 Annex A, uicc.access.UICCException) */
#define UE_NO_EF_SELECTED 1
#define UE_COMMAND_INCOMPATIBLE 2
#define UE_SECURITY_STATUS_NOT_SATISFIED 3
#define UE_FILE_NOT_FOUND 4
#define UE_INTERNAL_ERROR 5
#define UE_REF_DATA_INVALIDATED 6
#define UE_OUT_OF_FILE_BOUNDARIES 7
#define UE_OUT_OF_RECORD_BOUNDARIES 8
#define UE_RECORD_NOT_FOUND 9
#define UE_INVALID_MODE 10
#define UE_COMMAND_NOT_ALLOWED 11
#define UE_MAX_VALUE_REACHED 12
#define UE_MEMORY_PROBLEM 13
#define UE_CONDITIONS_OF_USE_NOT_SATISFIED 14
#define UE_REFERENCED_DATA_NOT_FOUND 15
#define UE_OUT_OF_DATA_BOUNDARIES 16
#define UE_NOT_ENOUGH_MEMORY_SPACE 17
#define UE_INVALID_TAG_VALUE 18

/* AdminException reasons */
#define AE_INCORRECT_PARAMETERS 1
#define AE_FILE_ALREADY_EXISTS 2
#define AE_CONDITIONS_OF_USE_NOT_SATISFIED 3
#define AE_NOT_ENOUGH_MEMORY_SPACE 4
#define AE_DF_NAME_ALREADY_EXISTS 5

/* the object's words: transient type, administrative, then the
 * references: the applet's AID, the ADF's AID (0 for the UICC) */
enum { FV_EVENT, FV_ADMIN, FV_APP, FV_FS, FV_CELLS };

/* SIMViewException reasons (TS 43.019) */
#define SVE_NO_EF_SELECTED 1
#define SVE_FILE_INCONSISTENT 2
#define SVE_AC_NOT_FULFILLED 3
#define SVE_FILE_NOT_FOUND 4
#define SVE_INTERNAL_ERROR 5
#define SVE_INVALIDATION_STATUS_CONTRADICTION 6
#define SVE_OUT_OF_FILE_BOUNDARIES 7
#define SVE_OUT_OF_RECORD_BOUNDARIES 8
#define SVE_RECORD_NUMBER_NOT_AVAILABLE 9
#define SVE_INVALID_MODE 10
#define SVE_PATTERN_NOT_FOUND 11
#define SVE_MAX_VALUE_REACHED 12
#define SVE_MEMORY_PROBLEM 13

#define SIM_VIEW "jcre/SimView"

/* the open views */
struct jc_fview {
	struct jc_fview *next;
	jc_ref obj;
	uint8_t ctx;
	uint8_t event;
	struct ss_fileview *fv;
	/* getTAGList(): the index of the next tag for BER_TLV_ACC_MODE_NEXT */
	uint16_t tag_next;
};

/* ------------------------------------------------------------------------
 * Exceptions
 * ---------------------------------------------------------------------- */

static int ex_init(ARGS)
{
	uint8_t *s = jc_native_state(vm, jc_arg_ref(a, 0), jc_api_class(vm, "javacard/framework/CardRuntimeException"));

	(void)r;
	if (s)
		jc_put_short(s, a[1]);
	return 0;
}

static int ue_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_UICC, a[0]);
}

static int ae_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_ADMIN, a[0]);
}

/* the UICCException of a status word of TS 102 221 */
static int sw_throw(struct jc_vm *vm, uint16_t sw, bool record)
{
	int16_t reason;

	switch (sw) {
	case 0x6986:
		reason = UE_NO_EF_SELECTED;
		break;
	case 0x6981:
		reason = UE_COMMAND_INCOMPATIBLE;
		break;
	case 0x6982:
		reason = UE_SECURITY_STATUS_NOT_SATISFIED;
		break;
	case 0x6A82:
		reason = UE_FILE_NOT_FOUND;
		break;
	case 0x6984:
	case 0x6283:
		reason = UE_REF_DATA_INVALIDATED;
		break;
	case 0x6B00:
	case 0x6700:
	case 0x6282:
		/* also the end of the file or record reached before Le bytes */
		reason = record ? UE_OUT_OF_RECORD_BOUNDARIES : UE_OUT_OF_FILE_BOUNDARIES;
		break;
	case 0x6A83:
		reason = UE_RECORD_NOT_FOUND;
		break;
	case 0x6285:
		reason = UE_COMMAND_NOT_ALLOWED;
		break;
	case 0x9850:
		reason = UE_MAX_VALUE_REACHED;
		break;
	case 0x6581:
		reason = UE_MEMORY_PROBLEM;
		break;
	case 0x6985:
		reason = UE_CONDITIONS_OF_USE_NOT_SATISFIED;
		break;
	case 0x6A88:
		reason = UE_REFERENCED_DATA_NOT_FOUND;
		break;
	case 0x6A84:
		reason = UE_NOT_ENOUGH_MEMORY_SPACE;
		break;
	case 0x6A80:
		reason = UE_INVALID_TAG_VALUE;
		break;
	default:
		/* '6Cxx': fewer bytes than asked for are there */
		reason = (sw >> 8) == 0x6C ? (record ? UE_OUT_OF_RECORD_BOUNDARIES : UE_OUT_OF_FILE_BOUNDARIES) :
					     UE_INTERNAL_ERROR;
		break;
	}
	return jc_throw(vm, JC_EXC_UICC, reason);
}

/* the AdminException of CREATE, DELETE, RESIZE FILE */
static int sw_admin_throw(struct jc_vm *vm, uint16_t sw)
{
	switch (sw) {
	case 0x6A89:
		return jc_throw(vm, JC_EXC_ADMIN, AE_FILE_ALREADY_EXISTS);
	case 0x6A8A:
		return jc_throw(vm, JC_EXC_ADMIN, AE_DF_NAME_ALREADY_EXISTS);
	case 0x6A84:
		return jc_throw(vm, JC_EXC_ADMIN, AE_NOT_ENOUGH_MEMORY_SPACE);
	case 0x6985:
		return jc_throw(vm, JC_EXC_ADMIN, AE_CONDITIONS_OF_USE_NOT_SATISFIED);
	case 0x6A80:
	case 0x6A86:
	case 0x6700:
		return jc_throw(vm, JC_EXC_ADMIN, AE_INCORRECT_PARAMETERS);
	default:
		return sw_throw(vm, sw, false);
	}
}

/* ------------------------------------------------------------------------
 * The views
 * ---------------------------------------------------------------------- */

static uint8_t *fv_state(struct jc_vm *vm, jc_ref obj)
{
	struct jc_obj *o = jc_obj(vm, obj);

	return o && o->type == JC_T_INSTANCE ? o->data : NULL;
}

static struct jc_class *rt_class(struct jc_vm *vm, const char *name);

/* the view of obj, opened when first used */
static struct ss_fileview *fv_get(struct jc_vm *vm, jc_ref obj)
{
	uint8_t *s = fv_state(vm, obj), *app, *fs = NULL;
	uint16_t al, fl = 0;
	struct jc_fview *v;
	struct jc_obj *o;

	if (!s) {
		jc_throw(vm, JC_EXC_NULL, 0);
		return NULL;
	}
	for (v = vm->fviews; v; v = v->next)
		if (v->obj == obj && v->fv)
			return v->fv;
	o = jc_obj(vm, (jc_ref)jc_get_short(s + 2 * FV_APP));
	app = o ? jc_array_data(vm, o, &al) : NULL;
	o = jc_obj(vm, (jc_ref)jc_get_short(s + 2 * FV_FS));
	if (o)
		fs = jc_array_data(vm, o, &fl);
	if (!app) {
		jc_throw(vm, JC_EXC_UICC, UE_INTERNAL_ERROR);
		return NULL;
	}
	if (!v) {
		v = SS_ALLOC(struct jc_fview);
		if (!v) {
			jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
			return NULL;
		}
		memset(v, 0, sizeof(*v));
		v->obj = obj;
		v->ctx = jc_obj(vm, obj)->ctx;
		v->event = (uint8_t)jc_get_short(s + 2 * FV_EVENT);
		v->next = vm->fviews;
		vm->fviews = v;
	}
	v->fv = ss_fv_open(app, al, fs, fl, jc_get_short(s + 2 * FV_ADMIN) != 0);
	if (!v->fv) {
		/* no access domain for this file system */
		if (jc_obj_class(vm, jc_obj(vm, obj)) == rt_class(vm, SIM_VIEW))
			jc_throw(vm, JC_EXC_SIM_VIEW, SVE_AC_NOT_FULFILLED);
		else
			jc_throw(vm, JC_EXC_UICC, UE_SECURITY_STATUS_NOT_SATISFIED);
		return NULL;
	}
	return v->fv;
}

struct ss_fileview *jc_uicc_view(struct jc_vm *vm, jc_ref obj)
{
	struct jc_obj *o = jc_obj(vm, obj);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL;
	struct jc_class *fv = jc_api_class(vm, ACC "FileView");

	if (!o) {
		jc_throw(vm, JC_EXC_NULL, 0);
		return NULL;
	}
	if (!c || !fv || !jc_class_implements(c, fv) || c->pkg != &vm->pkgs[JC_HIDDEN_SLOT]) {
		jc_throw(vm, JC_EXC_SECURITY, 0);
		return NULL;
	}
	return fv_get(vm, obj);
}

static void fv_drop(struct jc_fview *v)
{
	ss_fv_close(v->fv);
	v->fv = NULL;
}

void jc_uicc_freed(struct jc_vm *vm, jc_ref r)
{
	struct jc_fview **pp = &vm->fviews;

	while (*pp) {
		struct jc_fview *v = *pp;

		if (v->obj == r) {
			*pp = v->next;
			fv_drop(v);
			SS_FREE(v);
		} else {
			pp = &v->next;
		}
	}
}

void jc_uicc_clear(struct jc_vm *vm, uint8_t mem, int ctx)
{
	struct jc_fview *v;

	for (v = vm->fviews; v; v = v->next) {
		if (mem == JC_MEM_RESET && (v->event == JC_MEM_RESET || v->event == JC_MEM_DESELECT))
			fv_drop(v);
		else if (mem == JC_MEM_DESELECT && v->event == JC_MEM_DESELECT && (ctx < 0 || v->ctx == ctx))
			fv_drop(v);
	}
}

void jc_uicc_exit(struct jc_vm *vm)
{
	while (vm->fviews)
		jc_uicc_freed(vm, vm->fviews->obj);
}

/* a class of the runtime (slot JC_HIDDEN_SLOT) */
static struct jc_class *rt_class(struct jc_vm *vm, const char *name)
{
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	unsigned int i;

	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, name))
			return &hp->classes[i];
	return NULL;
}

/* a new view object for the applet calling, of the UICC (fs NULL) or of
 * an ADF; null before the applet is registered */
static int fv_new(struct jc_vm *vm, const uint8_t *fs, size_t fl, int8_t event, bool admin, jc_word *r)
{
	struct jc_class *c = rt_class(vm, admin ? "jcre/FileViewAdmin" : "jcre/FileView");
	uint8_t ctx = vm->caller_ctx;
	jc_ref o, app, adf = 0;
	struct jc_obj *ap;
	int applet = vm->current_applet;
	uint16_t al;
	uint8_t *d, *s;

	r[0] = 0;
	if (event != JC_MEM_PERSISTENT && event != JC_MEM_RESET && event != JC_MEM_DESELECT)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	if (applet < 0 || !vm->applets[applet].used || jc_applet_ctx(vm, applet) != ctx)
		return 0;
	if (event == JC_MEM_DESELECT && !vm->install_aid && vm->active[vm->apdu.channel] != applet)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_TRANSIENT);
	if (!c)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	if (!vm->install_aid) {
		/* not while installing: the access domain is known */
		struct ss_fileview *fv =
			ss_fv_open(vm->applets[applet].aid, vm->applets[applet].aid_len, fs, fl, admin);

		if (!fv)
			return 0;
		ss_fv_close(fv);
	}
	app = jc_new_array(vm, JC_T_BYTE, vm->applets[applet].aid_len, 0, JC_MEM_PERSISTENT, ctx);
	if (!app)
		return -1;
	ap = jc_obj(vm, app);
	d = jc_array_data(vm, ap, &al);
	memcpy(d, vm->applets[applet].aid, al);
	if (fs) {
		adf = jc_new_array(vm, JC_T_BYTE, (uint16_t)fl, 0, JC_MEM_PERSISTENT, ctx);
		if (!adf)
			return -1;
		d = jc_array_data(vm, jc_obj(vm, adf), &al);
		memcpy(d, fs, fl);
	}
	o = jc_new_instance(vm, c, ctx);
	if (!o)
		return -1;
	s = jc_obj(vm, o)->data;
	jc_put_short(s + 2 * FV_EVENT, event);
	jc_put_short(s + 2 * FV_ADMIN, admin);
	jc_put_short(s + 2 * FV_APP, (int16_t)app);
	jc_put_short(s + 2 * FV_FS, (int16_t)adf);
	jc_heap_dirty(vm);
	r[0] = (jc_word)o;
	return 0;
}

static int get_uicc_view(ARGS)
{
	return fv_new(vm, NULL, 0, (int8_t)a[0], false, r);
}

static int get_uicc_admin_view(ARGS)
{
	return fv_new(vm, NULL, 0, (int8_t)a[0], true, r);
}

static int adf_view_aid(struct jc_vm *vm, jc_word *a, jc_word *r, bool admin)
{
	uint8_t aid[16];
	size_t n;

	if (!jc_arg_ref(a, 0))
		return jc_throw(vm, JC_EXC_NULL, 0);
	n = jc_aid_bytes(vm, jc_arg_ref(a, 0), aid);
	return fv_new(vm, aid, n, (int8_t)a[1], admin, r);
}

static int get_adf_view_aid(ARGS)
{
	return adf_view_aid(vm, a, r, false);
}

static int get_adf_admin_view_aid(ARGS)
{
	return adf_view_aid(vm, a, r, true);
}

static int adf_view_bytes(struct jc_vm *vm, jc_word *a, jc_word *r, bool admin)
{
	uint8_t *buf, aid[16];
	uint16_t bl;
	int8_t len = (int8_t)a[2];

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &buf, &bl, NULL) < 0 ||
	    jc_check_range(vm, a[1], len, bl) < 0)
		return -1;
	if (len < 5 || len > 16)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_ILLEGAL_VALUE);
	memcpy(aid, buf + a[1], (size_t)len);
	return fv_new(vm, aid, (size_t)len, (int8_t)a[3], admin, r);
}

static int get_adf_view_bytes(ARGS)
{
	return adf_view_bytes(vm, a, r, false);
}

static int get_adf_admin_view_bytes(ARGS)
{
	return adf_view_bytes(vm, a, r, true);
}

/* ------------------------------------------------------------------------
 * FileView
 * ---------------------------------------------------------------------- */

/* out (a byte array of the caller) at off, len bytes: range checked */
static int out_array(struct jc_vm *vm, jc_ref arr, int16_t off, int16_t len, uint8_t **d, struct jc_obj **o)
{
	uint16_t l;

	if (jc_byte_array(vm, arr, JC_ACC_WRITE, d, &l, o) < 0 || jc_check_range(vm, off, len, l) < 0)
		return -1;
	*d += off;
	return 0;
}

static int in_array(struct jc_vm *vm, jc_ref arr, int16_t off, int16_t len, const uint8_t **d)
{
	uint8_t *p;
	uint16_t l;

	if (jc_byte_array(vm, arr, JC_ACC_READ, &p, &l, NULL) < 0 || jc_check_range(vm, off, len, l) < 0)
		return -1;
	*d = p + off;
	return 0;
}

/* an FCP into (arr, off, len): the bytes copied, at most len */
static int fcp_out(struct jc_vm *vm, jc_ref arr, int16_t off, int16_t len, const uint8_t *fcp, size_t fl, jc_word *r)
{
	struct jc_obj *o;
	uint8_t *d;
	size_t n = fl < (size_t)len ? fl : (size_t)len;

	if (out_array(vm, arr, off, len, &d, &o) < 0)
		return -1;
	if (n && jc_heap_write(vm, o, d, fcp, n, false) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

/* select(short fid, byte[] fcp, short off, short len) */
static int fv_select_fcp(ARGS)
{
	struct ss_fileview *fv;
	uint8_t fcp[256], *d;
	struct jc_obj *o;
	size_t fl = sizeof(fcp);
	uint16_t sw;

	/* the buffer before the selection */
	if (out_array(vm, jc_arg_ref(a, 2), a[3], a[4], &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	sw = ss_fv_select(fv, (uint16_t)a[1], fcp, &fl);
	if (sw != 0x9000)
		return sw_throw(vm, sw, false);
	return fcp_out(vm, jc_arg_ref(a, 2), a[3], a[4], fcp, fl, r);
}

static int fv_select(ARGS)
{
	struct ss_fileview *fv = fv_get(vm, jc_arg_ref(a, 0));
	uint16_t sw;

	(void)r;
	if (!fv)
		return -1;
	sw = ss_fv_select(fv, (uint16_t)a[1], NULL, NULL);
	return sw == 0x9000 ? 0 : sw_throw(vm, sw, false);
}

static int fv_select_sfi(ARGS)
{
	struct ss_fileview *fv = fv_get(vm, jc_arg_ref(a, 0));
	uint16_t sw;

	(void)r;
	if (!fv)
		return -1;
	sw = ss_fv_select_sfi(fv, (uint8_t)a[1]);
	return sw == 0x9000 ? 0 : sw_throw(vm, sw, false);
}

static int fv_status(ARGS)
{
	struct ss_fileview *fv;
	uint8_t fcp[256], *d;
	struct jc_obj *o;
	size_t fl = sizeof(fcp);
	uint16_t sw;

	if (out_array(vm, jc_arg_ref(a, 1), a[2], a[3], &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	sw = ss_fv_status(fv, fcp, &fl);
	if (sw != 0x9000)
		return sw_throw(vm, sw, false);
	return fcp_out(vm, jc_arg_ref(a, 1), a[2], a[3], fcp, fl, r);
}

/* readBinary(short fileOffset, byte[] resp, short off, short len) */
static int fv_read_binary(ARGS)
{
	struct ss_fileview *fv;
	struct jc_obj *o;
	uint8_t *d, buf[256];
	int16_t off = a[1], len = a[4], done = 0;
	uint16_t sw;

	if (out_array(vm, jc_arg_ref(a, 2), a[3], len, &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (off < 0)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_FILE_BOUNDARIES);
	while (done < len) {
		int16_t n = (int16_t)(len - done > 256 ? 256 : len - done);

		sw = ss_fv_read_binary(fv, (uint16_t)(off + done), buf, (size_t)n);
		if (sw != 0x9000)
			return sw_throw(vm, sw, false);
		if (jc_heap_write(vm, o, d + done, buf, (size_t)n, false) < 0)
			return -1;
		done = (int16_t)(done + n);
	}
	r[0] = (jc_word)(a[3] + len);
	return 0;
}

static int fv_update_binary(ARGS)
{
	struct ss_fileview *fv;
	const uint8_t *d;
	uint8_t buf[255];
	int16_t off = a[1], len = a[4], done = 0;
	uint16_t sw;

	(void)r;
	if (in_array(vm, jc_arg_ref(a, 2), a[3], len, &d) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (off < 0)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_FILE_BOUNDARIES);
	while (done < len) {
		int16_t n = (int16_t)(len - done > 255 ? 255 : len - done);

		/* a copy: the heap may move while the view works */
		memcpy(buf, d + done, (size_t)n);
		sw = ss_fv_update_binary(fv, (uint16_t)(off + done), buf, (size_t)n);
		if (sw != 0x9000)
			return sw_throw(vm, sw, false);
		if (in_array(vm, jc_arg_ref(a, 2), a[3], len, &d) < 0)
			return -1;
		done = (int16_t)(done + n);
	}
	return 0;
}

/* the record mode (TS 102 241 UICCConstants): next, previous, absolute or
 * current */
static bool rec_mode(int8_t mode, int16_t rec, uint8_t *p1, uint8_t *p2)
{
	switch (mode) {
	case 0x02:
	case 0x03:
		*p1 = 0;
		*p2 = (uint8_t)mode;
		return true;
	case 0x04:
		if (rec < 0 || rec > 254)
			return false;
		*p1 = (uint8_t)rec;
		*p2 = 0x04;
		return true;
	default:
		return false;
	}
}

/* readRecord(short rec, byte mode, short recOffset, byte[] resp, short
 * off, short len) */
static int fv_read_record(ARGS)
{
	struct ss_fileview *fv;
	struct jc_obj *o;
	uint8_t *d, rec[256], p1, p2;
	size_t rl = sizeof(rec);
	int16_t ro = a[3], len = a[6];
	uint16_t sw;

	if (out_array(vm, jc_arg_ref(a, 4), a[5], len, &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (!rec_mode((int8_t)a[2], a[1], &p1, &p2))
		return jc_throw(vm, JC_EXC_UICC, UE_INVALID_MODE);
	if (ro < 0)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_RECORD_BOUNDARIES);
	sw = ss_fv_read_record_full(fv, p1, p2, rec, &rl);
	if (sw != 0x9000)
		return sw_throw(vm, sw, true);
	if ((size_t)ro + (size_t)len > rl)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_RECORD_BOUNDARIES);
	if (len && jc_heap_write(vm, o, d, rec + ro, (size_t)len, false) < 0)
		return -1;
	r[0] = (jc_word)(a[5] + len);
	return 0;
}

/* updateRecord(short rec, byte mode, short recOffset, byte[] data, short
 * off, short len): a part of a record is read first, changed and written */
static int fv_update_record(ARGS)
{
	struct ss_fileview *fv;
	const uint8_t *d;
	uint8_t rec[256], p1, p2;
	int16_t ro = a[3], len = a[6];
	uint16_t sw;

	(void)r;
	if (in_array(vm, jc_arg_ref(a, 4), a[5], len, &d) < 0)
		return -1;
	memcpy(rec, d, (size_t)len > sizeof(rec) ? sizeof(rec) : (size_t)len);
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (!rec_mode((int8_t)a[2], a[1], &p1, &p2))
		return jc_throw(vm, JC_EXC_UICC, UE_INVALID_MODE);
	if (ro < 0 || len > 255)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_RECORD_BOUNDARIES);
	if (ro == 0 && p2 != 0x02 && p2 != 0x03) {
		uint8_t cur[256];
		size_t cl = sizeof(cur);

		/* the whole record or a part of it from its start: its length
		 * decides */
		sw = ss_fv_read_record_full(fv, p1, p2, cur, &cl);
		if (sw != 0x9000)
			return sw_throw(vm, sw, true);
		if ((size_t)len > cl)
			return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_RECORD_BOUNDARIES);
		memcpy(cur, rec, (size_t)len);
		sw = ss_fv_update_record(fv, p1, p2, cur, cl);
		return sw == 0x9000 ? 0 : sw_throw(vm, sw, true);
	}
	if (ro != 0 || len == 0) {
		uint8_t cur[256];
		size_t cl = sizeof(cur);

		/* NEXT and PREVIOUS move the record pointer: a part of a record
		 * only in the absolute (or current) mode */
		if (p2 != 0x04)
			return jc_throw(vm, JC_EXC_UICC, UE_INVALID_MODE);
		sw = ss_fv_read_record_full(fv, p1, p2, cur, &cl);
		if (sw != 0x9000)
			return sw_throw(vm, sw, true);
		if ((size_t)ro + (size_t)len > cl)
			return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_RECORD_BOUNDARIES);
		memcpy(cur + ro, rec, (size_t)len);
		sw = ss_fv_update_record(fv, p1, p2, cur, cl);
		return sw == 0x9000 ? 0 : sw_throw(vm, sw, true);
	}
	/* NEXT and PREVIOUS with the whole record */
	sw = ss_fv_update_record(fv, p1, p2, rec, (size_t)len);
	return sw == 0x9000 ? 0 : sw_throw(vm, sw, true);
}

/* searchRecord(byte mode, short recordNum, short searchIndication, byte[]
 * patt, short off, short len, short[] response, short respOffset, short
 * respLength): the numbers of the records found */
static int fv_search_record(ARGS)
{
	struct ss_fileview *fv;
	const uint8_t *pat;
	uint8_t data[256], found[256], *resp;
	struct jc_obj *ro;
	uint16_t rl;
	size_t dl = 0, count = sizeof(found), i, n;
	int8_t mode = (int8_t)a[1];
	int16_t rec = a[2], ind = a[3], plen = a[6], roff = a[8], rlen = a[9];
	uint8_t p2;
	uint16_t sw;

	if (in_array(vm, jc_arg_ref(a, 4), a[5], plen, &pat) < 0)
		return -1;
	if (jc_any_array(vm, jc_arg_ref(a, 7), JC_ACC_WRITE, &resp, &rl, &ro) < 0)
		return -1;
	if (ro->type != JC_T_SHORT)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (jc_check_range(vm, roff, rlen, rl) < 0)
		return -1;
	if (plen > 253)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_RECORD_BOUNDARIES);
	switch (mode) {
	case 0x04:
	case 0x05:
		p2 = (uint8_t)mode;
		break;
	case 0x06:
		/* enhanced: the search indication (2 bytes) before the pattern */
		data[dl++] = (uint8_t)(ind >> 8);
		data[dl++] = (uint8_t)ind;
		p2 = 0x06;
		break;
	default:
		return jc_throw(vm, JC_EXC_UICC, UE_INVALID_MODE);
	}
	if (rec < 0 || rec > 254)
		return jc_throw(vm, JC_EXC_UICC, UE_RECORD_NOT_FOUND);
	memcpy(data + dl, pat, (size_t)plen);
	dl += (size_t)plen;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	sw = ss_fv_search(fv, (uint8_t)rec, p2, data, dl, found, &count);
	if (sw != 0x9000 && sw != 0x6282)
		return sw_throw(vm, sw, true);
	if (sw == 0x6282)
		count = 0;
	n = count < (size_t)rlen ? count : (size_t)rlen;
	for (i = 0; i < n; i++) {
		uint8_t b[2] = { 0, found[i] };

		if (jc_heap_write(vm, ro, resp + 2 * (roff + (int16_t)i), b, 2, false) < 0)
			return -1;
	}
	r[0] = (jc_word)n;
	return 0;
}

/* increase(byte[] incr, short off, short len, byte[] resp, short off): the
 * length of the record value */
static int fv_increase(ARGS)
{
	struct ss_fileview *fv;
	const uint8_t *inc;
	uint8_t value[128], res[512], *d;
	struct jc_obj *o;
	uint16_t l;
	size_t rl = sizeof(res), vl;
	int16_t len = a[3], roff = a[5];
	uint16_t sw;

	if (in_array(vm, jc_arg_ref(a, 1), a[2], len, &inc) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 4), JC_ACC_WRITE, &d, &l, &o) < 0)
		return -1;
	if (roff < 0 || roff > l)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (len >= 128)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_RECORD_BOUNDARIES);
	memcpy(value, inc, (size_t)len);
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (len == 0) {
		/* the value of the last increased (or updated) record into the
		 * oldest one, which becomes record 1: UPDATE RECORD PREVIOUS of
		 * a cyclic EF (TS 102 221 11.1.6) */
		vl = sizeof(res);
		sw = ss_fv_read_record_full(fv, 1, 0x04, res, &vl);
		if (sw == 0x9000)
			sw = ss_fv_update_record(fv, 0, 0x03, res, vl);
		if (sw != 0x9000)
			return sw_throw(vm, sw, true);
	} else {
		sw = ss_fv_increase(fv, value, (size_t)len, res, &rl);
		if (sw != 0x9000)
			return sw_throw(vm, sw, true);
		/* the response: the record, then the value added */
		vl = rl > (size_t)len ? rl - (size_t)len : 0;
	}
	if (jc_byte_array(vm, jc_arg_ref(a, 4), JC_ACC_WRITE, &d, &l, &o) < 0)
		return -1;
	if ((size_t)roff + vl > l)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (vl && jc_heap_write(vm, o, d + roff, res, vl, false) < 0)
		return -1;
	r[0] = (jc_word)vl;
	return 0;
}

static int fv_activate(ARGS)
{
	struct ss_fileview *fv = fv_get(vm, jc_arg_ref(a, 0));
	uint16_t sw;

	(void)r;
	if (!fv)
		return -1;
	sw = ss_fv_activate(fv);
	return sw == 0x9000 ? 0 : sw_throw(vm, sw, false);
}

static int fv_deactivate(ARGS)
{
	struct ss_fileview *fv = fv_get(vm, jc_arg_ref(a, 0));
	uint16_t sw;

	(void)r;
	if (!fv)
		return -1;
	sw = ss_fv_deactivate(fv);
	return sw == 0x9000 ? 0 : sw_throw(vm, sw, false);
}

/* ------------------------------------------------------------------------
 * BERTLVFileView (TS 102 241 Annex A, uicc.access.bertlvfile)
 * ---------------------------------------------------------------------- */

/* the tag (1 to 3 bytes of a context-specific class) of an int */
static bool tag_ok(int32_t tag)
{
	return tag > 0 && tag <= 0xFFFFFF;
}

/* retrieveData(int tag, int dataObjectOffset, byte[] resp, short off,
 * short len): the bytes of the value from the offset; the bytes left */
static int bt_retrieve(ARGS)
{
	struct ss_fileview *fv;
	int32_t tag = jc_arg_int(a, 1), doff = jc_arg_int(a, 3), total = 0, got = 0;
	int16_t roff = a[6], rlen = a[7];
	uint8_t *d, *buf;
	struct jc_obj *o;
	uint16_t sw;
	size_t n;
	bool first = true;

	if (out_array(vm, jc_arg_ref(a, 5), roff, rlen, &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (!tag_ok(tag))
		return jc_throw(vm, JC_EXC_UICC, UE_INVALID_TAG_VALUE);
	if (doff < 0)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_DATA_BOUNDARIES);
	buf = SS_ALLOC_N(256);
	if (!buf)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	/* the whole value, block by block */
	for (;;) {
		n = 256;
		sw = ss_fv_retrieve_data(fv, (uint32_t)tag, first, buf, &n);
		if (sw != 0x9000 && sw != 0x62F1) {
			SS_FREE(buf);
			return sw_throw(vm, sw, false);
		}
		{
			size_t skip = 0;

			if (first) {
				/* the first block starts with the tag and length */
				size_t i = 1, tl;

				if ((buf[0] & 0x1F) == 0x1F)
					while (i < n && (buf[i++] & 0x80))
						;
				tl = i;
				if (tl < n && buf[tl] == 0x81)
					tl += 2;
				else if (tl < n && buf[tl] == 0x82)
					tl += 3;
				else if (tl < n && buf[tl] == 0x83)
					tl += 4;
				else
					tl += 1;
				skip = tl > n ? n : tl;
			}
			for (; skip < n; skip++, total++) {
				if (total >= doff && got < rlen) {
					if (jc_heap_write(vm, o, d + got, buf + skip, 1, false) < 0) {
						SS_FREE(buf);
						return -1;
					}
					got++;
				}
			}
		}
		first = false;
		if (sw == 0x9000)
			break;
	}
	SS_FREE(buf);
	if (doff > total)
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_DATA_BOUNDARIES);
	{
		int32_t left = total - doff - got;

		jc_ret_int(r, left < 0 ? 0 : left);
	}
	return 0;
}

#define BER_TLV_ACC_MODE_FIRST 0x80
#define BER_TLV_ACC_MODE_NEXT 0x00
#define TAG_LIST 0x5C

/* getTAGList(byte mode, int[] resp, short off, short len) (TS 102 241
 * BERTLVFileView): the top level tags of the file (RETRIEVE DATA of the tag
 * list '5C', TS 102 221 11.3.0) into resp, from the first one or after the
 * last one given before; the number of tags left */
static int bt_taglist(ARGS)
{
	struct ss_fileview *fv;
	struct jc_fview *v;
	struct jc_obj *o;
	uint8_t mode = (uint8_t)a[1], *d, *buf, tl[4];
	int16_t roff = a[3], rlen = a[4];
	uint16_t al, sw;
	size_t n, total = 0, pos, len = 0, skip, idx = 0, i;
	uint32_t tag = 0;
	uint8_t want = 0, got = 0;
	bool first = true;

	if (jc_any_array(vm, jc_arg_ref(a, 2), JC_ACC_WRITE, &d, &al, &o) < 0)
		return -1;
	if (o->type != JC_T_INT)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (jc_check_range(vm, roff, rlen, al) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	for (v = vm->fviews; v && v->obj != jc_arg_ref(a, 0); v = v->next)
		;
	if (mode != BER_TLV_ACC_MODE_FIRST && mode != BER_TLV_ACC_MODE_NEXT)
		return jc_throw(vm, JC_EXC_UICC, UE_INVALID_MODE);
	if (mode == BER_TLV_ACC_MODE_NEXT && v)
		idx = v->tag_next;
	buf = SS_ALLOC_N(256);
	if (!buf)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	/* the TLV '5C' block by block: its tags one after the other */
	for (;;) {
		n = 256;
		sw = ss_fv_retrieve_data(fv, TAG_LIST, first, buf, &n);
		if (sw != 0x9000 && sw != 0x62F1) {
			SS_FREE(buf);
			return sw_throw(vm, sw, false);
		}
		pos = 0;
		if (first) {
			/* '5C' and its length */
			skip = n >= 2 && buf[1] > 0x80 ? 2u + (buf[1] & 0x7F) : 2u;
			if (n < skip || buf[0] != TAG_LIST) {
				SS_FREE(buf);
				return jc_throw(vm, JC_EXC_UICC, UE_INTERNAL_ERROR);
			}
			pos = skip;
		}
		for (; pos < n; pos++) {
			/* a tag of one byte, or '9F'/'BF' and one or two more
			 * (TS 102 221 11.3.0) */
			if (!want) {
				tag = 0;
				got = 0;
				want = (buf[pos] & 0x1F) == 0x1F ? 2 : 1;
			}
			tag = tag << 8 | buf[pos];
			got++;
			if (got == 2 && (buf[pos] & 0x80))
				want = 3;
			if (got < want)
				continue;
			want = 0;
			if (total >= idx && len < (size_t)rlen) {
				for (i = 0; i < 4; i++)
					tl[i] = (uint8_t)(tag >> (24 - 8 * i));
				if (jc_heap_write(vm, o, d + 4 * ((size_t)roff + len), tl, 4, false) < 0) {
					SS_FREE(buf);
					return -1;
				}
				len++;
			}
			total++;
		}
		first = false;
		if (sw == 0x9000)
			break;
	}
	SS_FREE(buf);
	if (v)
		v->tag_next = (uint16_t)(idx + len);
	jc_ret_int(r, total > idx + len ? (int32_t)(total - idx - len) : 0);
	return 0;
}

/* setData(int tag, byte mode, int valueFieldLength, byte[] data, short
 * off, short len): the first or a next block; the bytes left to set */
static int bt_set(ARGS)
{
	struct ss_fileview *fv;
	int32_t tag = jc_arg_int(a, 1), vlen = jc_arg_int(a, 4);
	int8_t mode = (int8_t)a[3];
	int16_t off = a[7], len = a[8];
	const uint8_t *d;
	uint8_t buf[255];
	size_t bl = 0;
	uint16_t sw;

	if (in_array(vm, jc_arg_ref(a, 6), off, len, &d) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (mode != (int8_t)0x80 && mode != 0x00)
		return jc_throw(vm, JC_EXC_UICC, UE_INVALID_MODE);
	if (mode == (int8_t)0x80) {
		if (!tag_ok(tag))
			return jc_throw(vm, JC_EXC_UICC, UE_INVALID_TAG_VALUE);
		if (vlen < 0 || vlen > 0xFFFFFF || len > vlen)
			return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_DATA_BOUNDARIES);
		/* the tag */
		if (tag > 0xFFFF)
			buf[bl++] = (uint8_t)(tag >> 16);
		if (tag > 0xFF)
			buf[bl++] = (uint8_t)(tag >> 8);
		buf[bl++] = (uint8_t)tag;
		/* the length */
		if (vlen < 0x80) {
			buf[bl++] = (uint8_t)vlen;
		} else if (vlen < 0x100) {
			buf[bl++] = 0x81;
			buf[bl++] = (uint8_t)vlen;
		} else if (vlen < 0x10000) {
			buf[bl++] = 0x82;
			buf[bl++] = (uint8_t)(vlen >> 8);
			buf[bl++] = (uint8_t)vlen;
		} else {
			buf[bl++] = 0x83;
			buf[bl++] = (uint8_t)(vlen >> 16);
			buf[bl++] = (uint8_t)(vlen >> 8);
			buf[bl++] = (uint8_t)vlen;
		}
	}
	if (bl + (size_t)len > sizeof(buf))
		return jc_throw(vm, JC_EXC_UICC, UE_OUT_OF_DATA_BOUNDARIES);
	memcpy(buf + bl, d, (size_t)len);
	bl += (size_t)len;
	sw = ss_fv_set_data(fv, mode == (int8_t)0x80, buf, bl);
	/* '63F1': more of the value expected */
	if (sw != 0x9000 && sw != 0x63F1)
		return sw_throw(vm, sw, false);
	jc_ret_int(r, mode == (int8_t)0x80 ? vlen - len : 0);
	return 0;
}

static int bt_delete(ARGS)
{
	struct ss_fileview *fv;
	int32_t tag = jc_arg_int(a, 1);
	uint8_t buf[4];
	size_t bl = 0;
	uint16_t sw;

	(void)r;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	if (!tag_ok(tag))
		return jc_throw(vm, JC_EXC_UICC, UE_INVALID_TAG_VALUE);
	/* SET DATA with the tag and no value deletes the object */
	if (tag > 0xFFFF)
		buf[bl++] = (uint8_t)(tag >> 16);
	if (tag > 0xFF)
		buf[bl++] = (uint8_t)(tag >> 8);
	buf[bl++] = (uint8_t)tag;
	sw = ss_fv_set_data(fv, true, buf, bl);
	return sw == 0x9000 ? 0 : sw_throw(vm, sw, false);
}

/* ------------------------------------------------------------------------
 * AdminFileView (TS 102 241 8)
 * ---------------------------------------------------------------------- */

static int adm_delete(ARGS)
{
	struct ss_fileview *fv = fv_get(vm, jc_arg_ref(a, 0));
	uint16_t sw;

	(void)r;
	if (!fv)
		return -1;
	sw = ss_fv_delete_file(fv, (uint16_t)a[1]);
	return sw == 0x9000 ? 0 : sw_admin_throw(vm, sw);
}

/* CREATE or RESIZE FILE with the FCP template of a ViewHandler */
static int adm_with_handler(struct jc_vm *vm, jc_word *a, bool create)
{
	struct ss_fileview *fv;
	uint8_t buf[256];
	size_t len;
	uint16_t sw;

	if (!jc_arg_ref(a, 1))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_tk_handler_bytes(vm, jc_arg_ref(a, 1), buf, sizeof(buf), &len) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	sw = create ? ss_fv_create_file(fv, buf, len) : ss_fv_resize_file(fv, buf, len);
	return sw == 0x9000 ? 0 : sw_admin_throw(vm, sw);
}

static int adm_create(ARGS)
{
	(void)r;
	return adm_with_handler(vm, a, true);
}

static int adm_resize(ARGS)
{
	(void)r;
	return adm_with_handler(vm, a, false);
}

/* ------------------------------------------------------------------------
 * sim.access (3GPP TS 43.019)
 * ---------------------------------------------------------------------- */

static int sve_throw(ARGS)
{
	(void)r;
	return jc_throw(vm, JC_EXC_SIM_VIEW, a[0]);
}

/* what a command was for, to tell the reasons of a status word apart */
enum sv_op { SV_FILE, SV_SELECT, SV_RECORD, SV_SEEK };

/* the SIMViewException of a status word of TS 51.011 9.4 */
static int sv_throw(struct jc_vm *vm, uint16_t sw, enum sv_op op)
{
	int16_t reason;

	switch (sw) {
	case 0x9400:
		reason = SVE_NO_EF_SELECTED;
		break;
	case 0x9402:
		reason = op == SV_RECORD ? SVE_RECORD_NUMBER_NOT_AVAILABLE :
			 op == SV_SEEK	 ? SVE_OUT_OF_RECORD_BOUNDARIES :
					   SVE_OUT_OF_FILE_BOUNDARIES;
		break;
	case 0x9404:
		reason = op == SV_SEEK ? SVE_PATTERN_NOT_FOUND : SVE_FILE_NOT_FOUND;
		break;
	case 0x9408:
		reason = SVE_FILE_INCONSISTENT;
		break;
	case 0x9802:
	case 0x9804:
	case 0x9840:
		reason = SVE_AC_NOT_FULFILLED;
		break;
	case 0x9810:
		reason = SVE_INVALIDATION_STATUS_CONTRADICTION;
		break;
	case 0x9850:
		reason = SVE_MAX_VALUE_REACHED;
		break;
	case 0x9240:
		reason = SVE_MEMORY_PROBLEM;
		break;
	case 0x6B00:
		reason = op == SV_RECORD || op == SV_SEEK ? SVE_INVALID_MODE : SVE_OUT_OF_FILE_BOUNDARIES;
		break;
	default:
		reason = (sw >> 8) == 0x67 ?
				 (op == SV_RECORD ? SVE_OUT_OF_RECORD_BOUNDARIES : SVE_OUT_OF_FILE_BOUNDARIES) :
				 SVE_INTERNAL_ERROR;
		break;
	}
	return jc_throw(vm, JC_EXC_SIM_VIEW, reason);
}

static bool sv_ok(uint16_t sw)
{
	return sw == 0x9000 || (sw >> 8) == 0x91;
}

/* one command of the GSM interface on the view of obj */
static uint16_t sv_cmd(struct ss_fileview *fv, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t p3, const uint8_t *data,
		       size_t lc, uint8_t *out, size_t *out_len)
{
	uint8_t cmd[5 + 255] = { 0xA0, ins, p1, p2, p3 };

	if (lc)
		memcpy(cmd + 5, data, lc);
	return ss_fv_gsm(fv, cmd, 5 + lc, out, out_len);
}

/* the AID of the applet calling: the one being installed, also before
 * Applet.register() */
static bool caller_aid(struct jc_vm *vm, const uint8_t **aid, size_t *len)
{
	int k;

	if (vm->install_aid && vm->installing_slot >= 0 && vm->caller_ctx == vm->pkgs[vm->installing_slot].ctx) {
		*aid = vm->install_aid;
		*len = vm->install_aid_len;
		return true;
	}
	k = jc_ctx_applet(vm, vm->caller_ctx);
	if (k < 0)
		return false;
	*aid = vm->applets[k].aid;
	*len = vm->applets[k].aid_len;
	return true;
}

/* SIMSystem.getTheSIMView(): the view of the applet calling, owned by its
 * context, the same object each time */
static int get_sim_view(ARGS)
{
	struct jc_class *c = rt_class(vm, SIM_VIEW);
	uint8_t ctx = vm->caller_ctx, *d, *s;
	const uint8_t *aid;
	size_t len;
	unsigned int i;
	uint16_t l;
	jc_ref app, o;

	(void)a;
	r[0] = 0;
	if (!c)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	if (!caller_aid(vm, &aid, &len))
		return 0;
	for (i = 1; i < JC_MAX_OBJECTS; i++) {
		struct jc_obj *v = &vm->objs[i], *b;

		if (v->type != JC_T_INSTANCE || (v->flags & JC_OF_DEAD) || jc_obj_class(vm, v) != c || v->ctx != ctx)
			continue;
		b = jc_obj(vm, (jc_ref)jc_get_short(v->data + 2 * FV_APP));
		d = b ? jc_array_data(vm, b, &l) : NULL;
		if (d && l == len && !memcmp(d, aid, len)) {
			r[0] = (jc_word)i;
			return 0;
		}
	}
	app = jc_new_array(vm, JC_T_BYTE, (uint16_t)len, 0, JC_MEM_PERSISTENT, ctx);
	if (!app)
		return -1;
	d = jc_array_data(vm, jc_obj(vm, app), &l);
	memcpy(d, aid, len);
	o = jc_new_instance(vm, c, ctx);
	if (!o)
		return -1;
	s = jc_obj(vm, o)->data;
	jc_put_short(s + 2 * FV_EVENT, JC_MEM_RESET);
	jc_put_short(s + 2 * FV_ADMIN, 0);
	jc_put_short(s + 2 * FV_APP, (int16_t)app);
	jc_put_short(s + 2 * FV_FS, 0);
	jc_heap_dirty(vm);
	r[0] = (jc_word)o;
	return 0;
}

void jc_uicc_sim_activate(struct jc_vm *vm, int applet)
{
	struct jc_class *c = rt_class(vm, SIM_VIEW);
	uint8_t ctx = jc_applet_ctx(vm, applet);
	struct jc_fview *v;

	for (v = vm->fviews; v; v = v->next) {
		struct jc_obj *o = jc_obj(vm, v->obj);

		if (o && v->fv && v->ctx == ctx && jc_obj_class(vm, o) == c)
			fv_drop(v);
	}
}

/* the response of a SELECT or STATUS into (arr, off, len): the bytes
 * copied, at most len */
static int sv_out(struct jc_vm *vm, jc_ref arr, int16_t off, int16_t len, const uint8_t *rsp, size_t n, jc_word *r)
{
	return fcp_out(vm, arr, off, len, rsp, n, r);
}

static int sv_select_fci(ARGS)
{
	uint8_t fid[2] = { (uint8_t)((uint16_t)a[1] >> 8), (uint8_t)a[1] }, rsp[256], *d;
	struct ss_fileview *fv;
	struct jc_obj *o;
	size_t n = sizeof(rsp);
	uint16_t sw;

	if (out_array(vm, jc_arg_ref(a, 2), a[3], a[4], &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	sw = sv_cmd(fv, 0xA4, 0x00, 0x00, 2, fid, 2, rsp, &n);
	if (!sv_ok(sw))
		return sv_throw(vm, sw, SV_SELECT);
	return sv_out(vm, jc_arg_ref(a, 2), a[3], a[4], rsp, n, r);
}

static int sv_select(ARGS)
{
	uint8_t fid[2] = { (uint8_t)((uint16_t)a[1] >> 8), (uint8_t)a[1] };
	struct ss_fileview *fv = fv_get(vm, jc_arg_ref(a, 0));
	uint16_t sw;

	(void)r;
	if (!fv)
		return -1;
	sw = sv_cmd(fv, 0xA4, 0x00, 0x00, 2, fid, 2, NULL, NULL);
	return sv_ok(sw) ? 0 : sv_throw(vm, sw, SV_SELECT);
}

static int sv_status(ARGS)
{
	struct ss_fileview *fv;
	uint8_t rsp[256], *d;
	struct jc_obj *o;
	size_t n = sizeof(rsp);
	uint16_t sw;

	if (out_array(vm, jc_arg_ref(a, 1), a[2], a[3], &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	/* the 22 bytes of an MF or DF (TS 51.011 9.2.1) */
	sw = sv_cmd(fv, 0xF2, 0x00, 0x00, 22, NULL, 0, rsp, &n);
	if (!sv_ok(sw))
		return sv_throw(vm, sw, SV_FILE);
	return sv_out(vm, jc_arg_ref(a, 1), a[2], a[3], rsp, n, r);
}

/* readBinary(short fileOffset, byte[] resp, short off, short len): in
 * READ BINARY commands of up to 255 bytes */
static int sv_read_binary(ARGS)
{
	struct ss_fileview *fv;
	struct jc_obj *o;
	uint8_t *d, buf[256];
	int16_t off = a[1], len = a[4], done = 0;
	uint16_t sw;

	if (out_array(vm, jc_arg_ref(a, 2), a[3], len, &d, &o) < 0)
		return -1;
	if (off < 0)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_FILE_BOUNDARIES);
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	while (done < len) {
		int16_t n = len - done > 255 ? 255 : len - done;
		int32_t at = (int32_t)off + done;
		size_t got = sizeof(buf);

		if (at > 0x7FFF)
			return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_FILE_BOUNDARIES);
		sw = sv_cmd(fv, 0xB0, (uint8_t)(at >> 8), (uint8_t)at, (uint8_t)n, NULL, 0, buf, &got);
		if (!sv_ok(sw))
			return sv_throw(vm, sw, SV_FILE);
		if (got != (size_t)n)
			return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_FILE_BOUNDARIES);
		if (jc_heap_write(vm, o, d + done, buf, (size_t)n, false) < 0)
			return -1;
		done += n;
	}
	r[0] = (jc_word)(a[3] + len);
	return 0;
}

static int sv_update_binary(ARGS)
{
	struct ss_fileview *fv;
	const uint8_t *d;
	int16_t off = a[1], len = a[4], done = 0;
	uint16_t sw;

	(void)r;
	if (in_array(vm, jc_arg_ref(a, 2), a[3], len, &d) < 0)
		return -1;
	if (off < 0)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_FILE_BOUNDARIES);
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv)
		return -1;
	while (done < len) {
		int16_t n = len - done > 255 ? 255 : len - done;
		int32_t at = (int32_t)off + done;

		if (at > 0x7FFF)
			return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_FILE_BOUNDARIES);
		sw = sv_cmd(fv, 0xD6, (uint8_t)(at >> 8), (uint8_t)at, (uint8_t)n, d + done, (size_t)n, NULL, NULL);
		if (!sv_ok(sw))
			return sv_throw(vm, sw, SV_FILE);
		done += n;
	}
	return 0;
}

/* the current record EF of the view: its structure and record length */
static int sv_record_ef(struct jc_vm *vm, struct ss_fileview *fv, uint8_t *structure, uint16_t *rec_len)
{
	uint16_t records;
	uint32_t size;

	if (!ss_fv_ef(fv, structure, rec_len, &records, &size))
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_NO_EF_SELECTED);
	if (*structure == 0x00)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_FILE_INCONSISTENT);
	return 0;
}

static bool sv_mode(int8_t mode)
{
	return mode == 0x02 || mode == 0x03 || mode == 0x04;
}

/* readRecord(short rec, byte mode, short recOffset, byte[] resp, short off,
 * short len): READ RECORD of the whole record, the part asked for */
static int sv_read_record(ARGS)
{
	struct ss_fileview *fv;
	struct jc_obj *o;
	uint8_t *d, buf[256], structure;
	int16_t rec = a[1], roff = a[3], len = a[6];
	uint16_t rl, sw;
	size_t got = sizeof(buf);

	if (out_array(vm, jc_arg_ref(a, 4), a[5], len, &d, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv || sv_record_ef(vm, fv, &structure, &rl) < 0)
		return -1;
	if (!sv_mode((int8_t)a[2]))
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_INVALID_MODE);
	if (roff < 0 || (int32_t)roff + len > rl)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_RECORD_BOUNDARIES);
	if (rec < 0 || rec > 255)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_RECORD_NUMBER_NOT_AVAILABLE);
	sw = sv_cmd(fv, 0xB2, (uint8_t)rec, (uint8_t)a[2], (uint8_t)rl, NULL, 0, buf, &got);
	if (!sv_ok(sw))
		return sv_throw(vm, sw, SV_RECORD);
	if (got < (size_t)rl)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_INTERNAL_ERROR);
	if (len && jc_heap_write(vm, o, d, buf + roff, (size_t)len, false) < 0)
		return -1;
	r[0] = (jc_word)(a[5] + len);
	return 0;
}

/* updateRecord(short rec, byte mode, short recOffset, byte[] data, short
 * off, short len): UPDATE RECORD of the whole record; for a part, READ
 * RECORD of the record first, then UPDATE RECORD of that record */
static int sv_update_record(ARGS)
{
	struct ss_fileview *fv;
	const uint8_t *d;
	uint8_t buf[256], structure;
	int16_t rec = a[1], roff = a[3], len = a[6];
	uint16_t rl, sw;
	size_t got = sizeof(buf);

	(void)r;
	if (in_array(vm, jc_arg_ref(a, 4), a[5], len, &d) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv || sv_record_ef(vm, fv, &structure, &rl) < 0)
		return -1;
	if (!sv_mode((int8_t)a[2]))
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_INVALID_MODE);
	if (roff < 0 || (int32_t)roff + len > rl)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_RECORD_BOUNDARIES);
	if (rec < 0 || rec > 255)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_RECORD_NUMBER_NOT_AVAILABLE);
	if (roff == 0 && len == (int16_t)rl) {
		sw = sv_cmd(fv, 0xDC, (uint8_t)rec, (uint8_t)a[2], (uint8_t)rl, d, rl, NULL, NULL);
		return sv_ok(sw) ? 0 : sv_throw(vm, sw, SV_RECORD);
	}
	/* a cyclic EF is updated as a whole, its previous record */
	if (structure == 0x03)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_RECORD_BOUNDARIES);
	sw = sv_cmd(fv, 0xB2, (uint8_t)rec, (uint8_t)a[2], (uint8_t)rl, NULL, 0, buf, &got);
	if (!sv_ok(sw))
		return sv_throw(vm, sw, SV_RECORD);
	if (got < (size_t)rl)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_INTERNAL_ERROR);
	memcpy(buf + roff, d, (size_t)len);
	/* the record read: the one of absolute mode, which leaves the record
	 * pointer, or the current one that NEXT or PREVIOUS made it */
	sw = sv_cmd(fv, 0xDC, (uint8_t)a[2] == 0x04 ? (uint8_t)rec : 0x00, 0x04, (uint8_t)rl, buf, rl, NULL, NULL);
	return sv_ok(sw) ? 0 : sv_throw(vm, sw, SV_RECORD);
}

/* seek(byte mode, byte[] patt, short off, short len): SEEK of type 2, the
 * number of the record found */
static int sv_seek(ARGS)
{
	struct ss_fileview *fv;
	const uint8_t *d;
	uint8_t structure, num[4];
	int16_t len = a[4];
	uint16_t rl, sw;
	size_t got = sizeof(num);

	if (in_array(vm, jc_arg_ref(a, 2), a[3], len, &d) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv || sv_record_ef(vm, fv, &structure, &rl) < 0)
		return -1;
	if ((uint8_t)a[1] > 0x03)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_INVALID_MODE);
	if (len > (int16_t)rl)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_OUT_OF_RECORD_BOUNDARIES);
	if (len == 0)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_PATTERN_NOT_FOUND);
	sw = sv_cmd(fv, 0xA2, 0x00, (uint8_t)(0x10 | a[1]), (uint8_t)len, d, (size_t)len, num, &got);
	if (!sv_ok(sw))
		return sv_throw(vm, sw, SV_SEEK);
	if (got < 1)
		return jc_throw(vm, JC_EXC_SIM_VIEW, SVE_INTERNAL_ERROR);
	r[0] = (jc_word)num[0];
	return 0;
}

/* increase(byte[] incr, short off, byte[] resp, short respOff): the new
 * value of the record (INCREASE answers it with the value added) */
static int sv_increase(ARGS)
{
	struct ss_fileview *fv;
	struct jc_obj *o;
	const uint8_t *v;
	uint8_t *d, buf[256 + 3], structure;
	uint16_t rl, sw, l;
	size_t got = sizeof(buf);
	int16_t n;

	if (in_array(vm, jc_arg_ref(a, 1), a[2], 3, &v) < 0)
		return -1;
	if (jc_byte_array(vm, jc_arg_ref(a, 3), JC_ACC_WRITE, &d, &l, &o) < 0)
		return -1;
	fv = fv_get(vm, jc_arg_ref(a, 0));
	if (!fv || sv_record_ef(vm, fv, &structure, &rl) < 0)
		return -1;
	if (jc_check_range(vm, a[4], (int16_t)rl, l) < 0)
		return -1;
	sw = sv_cmd(fv, 0x32, 0x00, 0x00, 3, v, 3, buf, &got);
	if (!sv_ok(sw))
		return sv_throw(vm, sw, SV_RECORD);
	n = got >= 3 ? (int16_t)(got - 3) : 0;
	if (n > (int16_t)rl)
		n = (int16_t)rl;
	if (n && jc_heap_write(vm, o, d + a[4], buf, (size_t)n, false) < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

static int sv_simple(struct jc_vm *vm, jc_word *a, uint8_t ins)
{
	struct ss_fileview *fv = fv_get(vm, jc_arg_ref(a, 0));
	uint16_t sw;

	if (!fv)
		return -1;
	sw = sv_cmd(fv, ins, 0x00, 0x00, 0x00, NULL, 0, NULL, NULL);
	return sv_ok(sw) ? 0 : sv_throw(vm, sw, SV_FILE);
}

static int sv_invalidate(ARGS)
{
	(void)r;
	return sv_simple(vm, a, 0x04);
}

static int sv_rehabilitate(ARGS)
{
	(void)r;
	return sv_simple(vm, a, 0x44);
}

/* ------------------------------------------------------------------------
 * Classes and table
 * ---------------------------------------------------------------------- */

static const struct jc_api_method m_fv[] = {
	{ 1, 0, "select(S[BSS)S" },
	{ 2, 0, "select(S)V" },
	{ 3, 0, "select(B)V" },
	{ 4, 0, "status([BSS)S" },
	{ 5, 0, "readBinary(S[BSS)S" },
	{ 6, 0, "updateBinary(S[BSS)V" },
	{ 7, 0, "readRecord(SBS[BSS)S" },
	{ 8, 0, "updateRecord(SBS[BSS)V" },
	{ 9, 0, "searchRecord(BSS[BSS[SSS)S" },
	{ 10, 0, "increase([BSS[BS)S" },
	{ 11, 0, "deactivateFile()V" },
	{ 12, 0, "activateFile()V" },
	{ 13, 0, "retrieveData(II[BSS)I" },
	{ 14, 0, "getTAGList(B[ISS)I" },
	{ 15, 0, "setData(IBI[BSS)I" },
	{ 16, 0, "deleteData(I)V" },
};
const struct jc_hidden_def jc_hidden_fileview = {
	"jcre/FileView", "java/lang/Object", { ACC "FileView", ACC "bertlvfile/BERTLVFileView" }, 17, 16, m_fv
};

static const struct jc_api_method m_afv[] = {
	{ 1, 0, "select(S[BSS)S" },
	{ 2, 0, "select(S)V" },
	{ 3, 0, "select(B)V" },
	{ 4, 0, "status([BSS)S" },
	{ 5, 0, "readBinary(S[BSS)S" },
	{ 6, 0, "updateBinary(S[BSS)V" },
	{ 7, 0, "readRecord(SBS[BSS)S" },
	{ 8, 0, "updateRecord(SBS[BSS)V" },
	{ 9, 0, "searchRecord(BSS[BSS[SSS)S" },
	{ 10, 0, "increase([BSS[BS)S" },
	{ 11, 0, "deactivateFile()V" },
	{ 12, 0, "activateFile()V" },
	{ 13, 0, "retrieveData(II[BSS)I" },
	{ 14, 0, "getTAGList(B[ISS)I" },
	{ 15, 0, "setData(IBI[BSS)I" },
	{ 16, 0, "deleteData(I)V" },
	{ 17, 0, "createFile(Luicc/toolkit/ViewHandler;)V" },
	{ 18, 0, "deleteFile(S)V" },
	{ 19, 0, "resizeFile(Luicc/toolkit/ViewHandler;)V" },
};
const struct jc_hidden_def jc_hidden_adminfileview = { "jcre/FileViewAdmin",
						       "java/lang/Object",
						       { ACC "FileView", ACC "bertlvfile/BERTLVFileView",
							 ACC "fileadministration/AdminFileView",
							 ACC "bertlvfile/AdminBERTLVFileView" },
						       20,
						       19,
						       m_afv };

static const struct jc_api_method m_sv[] = {
	{ 0, 0, "status([BSS)S" },	   { 1, 0, "increase([BS[BS)S" },
	{ 2, 0, "invalidate()V" },	   { 3, 0, "rehabilitate()V" },
	{ 4, 0, "readRecord(SBS[BSS)S" },  { 5, 0, "updateRecord(SBS[BSS)V" },
	{ 6, 0, "select(S[BSS)S" },	   { 7, 0, "select(S)V" },
	{ 8, 0, "seek(B[BSS)S" },	   { 9, 0, "readBinary(S[BSS)S" },
	{ 10, 0, "updateBinary(S[BSS)V" },
};
const struct jc_hidden_def jc_hidden_simview = { SIM_VIEW, "java/lang/Object", { "sim/access/SIMView" }, 11, 11, m_sv };

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}
#define V(s, f)                                 \
	{                                       \
		"jcre/FileView*", s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_uicc[] = {
	{ ACC "UICCException", "<init>(S)V", ex_init, 0, 0, 0 },
	N(ACC "UICCException", "throwIt(S)V", ue_throw),
	{ ACC "fileadministration/AdminException", "<init>(S)V", ex_init, 0, 0, 0 },
	N(ACC "fileadministration/AdminException", "throwIt(S)V", ae_throw),
	N(ACC "UICCSystem", "getTheUICCView(B)Luicc/access/FileView;", get_uicc_view),
	N(ACC "UICCSystem", "getTheFileView(Ljavacard/framework/AID;B)Luicc/access/FileView;", get_adf_view_aid),
	N(ACC "UICCSystem", "getTheFileView([BSBB)Luicc/access/FileView;", get_adf_view_bytes),
	N(ACC "fileadministration/AdminFileViewBuilder",
	  "getTheUICCAdminFileView(B)Luicc/access/fileadministration/AdminFileView;", get_uicc_admin_view),
	N(ACC "fileadministration/AdminFileViewBuilder",
	  "getTheAdminFileView(Ljavacard/framework/AID;B)Luicc/access/fileadministration/AdminFileView;",
	  get_adf_admin_view_aid),
	N(ACC "fileadministration/AdminFileViewBuilder",
	  "getTheAdminFileView([BSBB)Luicc/access/fileadministration/AdminFileView;", get_adf_admin_view_bytes),
	{ "sim/access/SIMViewException", "<init>(S)V", ex_init, 0, 0, 0 },
	N("sim/access/SIMViewException", "throwIt(S)V", sve_throw),
	N("sim/access/SIMSystem", "getTheSIMView()Lsim/access/SIMView;", get_sim_view),
	{ SIM_VIEW, NULL, jc_no_new, FV_CELLS, FV_APP, 2 },
	N(SIM_VIEW, "select(S[BSS)S", sv_select_fci),
	N(SIM_VIEW, "select(S)V", sv_select),
	N(SIM_VIEW, "status([BSS)S", sv_status),
	N(SIM_VIEW, "readBinary(S[BSS)S", sv_read_binary),
	N(SIM_VIEW, "updateBinary(S[BSS)V", sv_update_binary),
	N(SIM_VIEW, "readRecord(SBS[BSS)S", sv_read_record),
	N(SIM_VIEW, "updateRecord(SBS[BSS)V", sv_update_record),
	N(SIM_VIEW, "seek(B[BSS)S", sv_seek),
	N(SIM_VIEW, "increase([BS[BS)S", sv_increase),
	N(SIM_VIEW, "invalidate()V", sv_invalidate),
	N(SIM_VIEW, "rehabilitate()V", sv_rehabilitate),
	{ "jcre/FileView", NULL, jc_no_new, FV_CELLS, FV_APP, 2 },
	{ "jcre/FileViewAdmin", NULL, jc_no_new, FV_CELLS, FV_APP, 2 },
	V("select(S[BSS)S", fv_select_fcp),
	V("select(S)V", fv_select),
	V("select(B)V", fv_select_sfi),
	V("status([BSS)S", fv_status),
	V("readBinary(S[BSS)S", fv_read_binary),
	V("updateBinary(S[BSS)V", fv_update_binary),
	V("readRecord(SBS[BSS)S", fv_read_record),
	V("updateRecord(SBS[BSS)V", fv_update_record),
	V("searchRecord(BSS[BSS[SSS)S", fv_search_record),
	V("increase([BSS[BS)S", fv_increase),
	V("deactivateFile()V", fv_deactivate),
	V("activateFile()V", fv_activate),
	V("retrieveData(II[BSS)I", bt_retrieve),
	V("getTAGList(B[ISS)I", bt_taglist),
	V("setData(IBI[BSS)I", bt_set),
	V("deleteData(I)V", bt_delete),
	V("createFile(Luicc/toolkit/ViewHandler;)V", adm_create),
	V("deleteFile(S)V", adm_delete),
	V("resizeFile(Luicc/toolkit/ViewHandler;)V", adm_resize),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
