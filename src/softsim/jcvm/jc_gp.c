/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The GlobalPlatform Card API (org.globalplatform 1.8) on the Issuer
 * Security Domain and the registry of applet.c: GPSystem (the life cycle
 * states of the card and of the applet, the registry entries, the card
 * information, the historical bytes of the ATR) and GPRegistryEntry.
 * Personalization data (STORE DATA after INSTALL [for personalization])
 * reach an applet through its Application or Personalization interface
 * (jc_runtime.c).
 *
 * A registry entry is a permanent entry point of the JCRE holding the AID
 * object of its application.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include "jcvm_i.h"
#include "uicc/applet.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define GP "org/globalplatform/"

/* privileges (GPRegistryEntry.PRIVILEGE_*, GP Card Specification 2.3
 * table 6-1): privilege n is bit 8 - n % 8 of byte n / 8 */
#define PRIV_CARD_LOCK 0x03
#define PRIV_CARD_TERMINATE 0x04
#define PRIV_CARD_RESET 0x05
#define PRIV_GLOBAL_LOCK 0x0C
#define PRIV_GLOBAL_REGISTRY 0x0D

#define CARD_INFO_ATR_HISTORICAL_BYTES 0x80

#define SW_WRONG_DATA 0x6A80
#define SW_DATA_NOT_FOUND 0x6A88
#define SW_FUNCTION_NOT_SUPPORTED 0x6A81

/* the cells of a registry entry */
enum { E_AID, E_CELLS };

static bool priv_has(const uint8_t p[3], int n)
{
	return n >= 0 && n < 24 && (p[n / 8] & (0x80 >> (n % 8)));
}

/* an application of the GlobalPlatform registry: its record (-1 for the
 * ISD) and its data */
struct entry {
	int idx;
	struct ss_applet_instance inst;
};

static bool is_isd(const uint8_t *aid, size_t len)
{
	return len == sizeof(ss_gp_isd_aid) && !memcmp(aid, ss_gp_isd_aid, len);
}

static bool entry_find(const uint8_t *aid, size_t len, struct entry *e)
{
	memset(e, 0, sizeof(*e));
	if (is_isd(aid, len)) {
		e->idx = -1;
		e->inst.aid_len = (uint8_t)len;
		memcpy(e->inst.aid, aid, len);
		e->inst.lifecycle = ss_gp_card_lifecycle();
		memcpy(e->inst.privileges, ss_gp_isd_privileges, 3);
		return true;
	}
	e->idx = ss_applet_registry_find(aid, len, &e->inst);
	return e->idx >= 0;
}

/* the applet of the caller's context: the one installing itself once
 * registered */
static int caller_applet(struct jc_vm *vm)
{
	if (vm->install_aid && vm->installing_slot >= 0 && vm->caller_ctx == vm->pkgs[vm->installing_slot].ctx)
		return vm->installed ? jc_applet_find(vm, vm->install_aid, vm->install_aid_len) : -1;
	return jc_ctx_applet(vm, vm->caller_ctx);
}

static bool caller_entry(struct jc_vm *vm, struct entry *e)
{
	int k = caller_applet(vm);

	return k >= 0 && entry_find(vm->applets[k].aid, vm->applets[k].aid_len, e);
}

static int entry_write(const struct entry *e)
{
	return e->idx >= 0 ? ss_applet_registry_write((unsigned int)e->idx, &e->inst) : -EINVAL;
}

/* -------- GPSystem */

static int gs_content_state(ARGS)
{
	struct entry e;

	(void)a;
	r[0] = caller_entry(vm, &e) ? (int8_t)e.inst.lifecycle : 0;
	return 0;
}

static int gs_card_state(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = (int8_t)ss_gp_card_lifecycle();
	return 0;
}

/* lockCard(), terminateCard(): with the privilege for it */
static int card_to(struct jc_vm *vm, int privilege, uint8_t state, jc_word *r)
{
	struct entry e;

	r[0] = caller_entry(vm, &e) && priv_has(e.inst.privileges, privilege) && ss_gp_card_lifecycle_change(state);
	return 0;
}

static int gs_lock_card(ARGS)
{
	(void)a;
	return card_to(vm, PRIV_CARD_LOCK, SS_GP_CARD_LOCKED, r);
}

static int gs_terminate_card(ARGS)
{
	(void)a;
	return card_to(vm, PRIV_CARD_TERMINATE, SS_GP_CARD_TERMINATED, r);
}

/* the life cycle state of an application after bState from the applet
 * itself: from an application specific state to another one or locked
 * (b8); false if not allowed */
static bool own_state(uint8_t cur, uint8_t state, uint8_t *next)
{
	if ((cur & 0x07) != 0x07 || (cur & SS_GP_APP_LOCKED))
		return false;
	if (state & 0x80) {
		*next = cur | SS_GP_APP_LOCKED;
		return true;
	}
	if ((state & 0x07) != 0x07)
		return false;
	*next = state;
	return true;
}

static int gs_set_content_state(ARGS)
{
	struct entry e;
	uint8_t next;

	r[0] = 0;
	if (caller_entry(vm, &e) && e.idx >= 0 && own_state(e.inst.lifecycle, (uint8_t)a[0], &next)) {
		e.inst.lifecycle = next;
		r[0] = entry_write(&e) == 0;
	}
	return 0;
}

/* setATRHistBytes(byte[] buf, short off, byte len): with Card Reset */
static int gs_set_atr(ARGS)
{
	struct entry e;
	uint8_t *d;
	uint16_t l;
	int8_t n = (int8_t)a[2];

	r[0] = 0;
	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_READ, &d, &l, NULL) < 0 ||
	    jc_check_range(vm, a[1], n < 0 ? 0 : n, l) < 0)
		return -1;
	if (n > 0 && n < 16 && caller_entry(vm, &e) && priv_has(e.inst.privileges, PRIV_CARD_RESET))
		r[0] = ss_atr_set_historical(d + a[1], (size_t)n) == 0;
	return 0;
}

/* a registry entry object for an application */
static int entry_object(struct jc_vm *vm, const struct entry *e, jc_word *r)
{
	struct jc_class *hc = NULL;
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	jc_ref aid = 0, h;
	unsigned int i;
	int k;
	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, "jcre/GpReg"))
			hc = &hp->classes[i];
	if (!hc)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	k = jc_applet_find(vm, e->inst.aid, e->inst.aid_len);
	if (k >= 0)
		aid = vm->applets[k].aid_obj;
	else if (!(aid = jc_new_aid(vm, e->inst.aid, e->inst.aid_len, JC_CTX_JCRE, true)))
		return -1;
	h = jc_new_instance(vm, hc, JC_CTX_JCRE);
	if (!h)
		return -1;
	vm->objs[h].flags |= JC_OF_PERM_ENTRY;
	jc_put_short(vm->objs[h].data + 2 * E_AID, (int16_t)aid);
	jc_heap_dirty(vm);
	r[0] = (jc_word)h;
	return 0;
}

/* getRegistryEntry(AID aid): the caller's own (null), another one with the
 * Global Registry privilege */
static int gs_registry_entry(ARGS)
{
	struct entry self, e;
	uint8_t aid[16];
	size_t n;

	r[0] = 0;
	if (!caller_entry(vm, &self))
		return 0;
	if (!jc_obj(vm, jc_arg_ref(a, 0)))
		return entry_object(vm, &self, r);
	n = jc_aid_bytes(vm, jc_arg_ref(a, 0), aid);
	if (!n || !entry_find(aid, n, &e))
		return 0;
	if ((e.inst.aid_len != self.inst.aid_len || memcmp(e.inst.aid, self.inst.aid, e.inst.aid_len)) &&
	    !priv_has(self.inst.privileges, PRIV_GLOBAL_REGISTRY))
		return 0;
	return entry_object(vm, &e, r);
}

/* the card information info: its length, the value into buf */
static int card_info(struct jc_vm *vm, int16_t info, uint8_t *buf, size_t max)
{
	uint8_t atr[40];
	size_t n;
	int len;

	if (info == CARD_INFO_ATR_HISTORICAL_BYTES) {
		size_t p = 2;
		uint8_t y;

		n = ss_atr(NULL, atr, sizeof(atr));
		len = atr[1] & 0x0F;
		/* the historical bytes follow the interface bytes (ISO/IEC
		 * 7816-3 8.2) */
		for (y = atr[1] >> 4; p < n;) {
			p += (y & 1) + ((y >> 1) & 1) + ((y >> 2) & 1);
			if (!(y & 8) || p >= n)
				break;
			y = atr[p++] >> 4;
		}
		if (p + (size_t)len > n)
			return jc_throw(vm, JC_EXC_ISO, (int16_t)SW_DATA_NOT_FOUND);
		if ((size_t)len > max)
			return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
		memcpy(buf, atr + p, (size_t)len);
		return len;
	}
	/* a BER-TLV tag of the data of the ISD: one or two bytes, the second
	 * of a two byte tag with b8 0 */
	if (info == 0 || ((info & 0xFF00) && ((info >> 8) & 0x1F) != 0x1F) ||
	    (!(info & 0xFF00) && (info & 0x1F) == 0x1F))
		return jc_throw(vm, JC_EXC_ISO, (int16_t)SW_WRONG_DATA);
	len = ss_gp_card_data((uint16_t)info, buf, max);
	if (len == -ENOSPC)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (len < 0)
		return jc_throw(vm, JC_EXC_ISO, (int16_t)SW_DATA_NOT_FOUND);
	return len;
}

/* getCardInfo(byte[] buf, short off, short info) */
static int gs_card_info(ARGS)
{
	uint8_t tmp[256];
	uint8_t *d;
	uint16_t l;
	struct jc_obj *o;
	int n;

	if (jc_byte_array(vm, jc_arg_ref(a, 0), JC_ACC_WRITE, &d, &l, &o) < 0)
		return -1;
	if (a[1] < 0 || a[1] > l)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	n = card_info(vm, a[2], tmp, sizeof(tmp));
	if (n < 0)
		return -1;
	if (jc_check_range(vm, a[1], n, l) < 0 || (n && jc_heap_write(vm, o, d + a[1], tmp, (size_t)n, false) < 0))
		return -1;
	r[0] = (jc_word)(a[1] + n);
	return 0;
}

static int gs_card_info_length(ARGS)
{
	uint8_t tmp[256];
	int n = card_info(vm, a[0], tmp, sizeof(tmp));

	if (n < 0)
		return -1;
	r[0] = (jc_word)n;
	return 0;
}

/* -------- GPRegistryEntry */

/* the entry of object h */
static int entry_of(struct jc_vm *vm, jc_ref h, struct entry *e)
{
	struct jc_obj *o = jc_obj(vm, h);
	uint8_t aid[16];
	size_t n;

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	n = jc_aid_bytes(vm, (jc_ref)jc_get_short(o->data + 2 * E_AID), aid);
	if (!n || !entry_find(aid, n, e))
		return jc_throw(vm, JC_EXC_ISO, (int16_t)SW_DATA_NOT_FOUND);
	return 0;
}

static int re_aid(ARGS)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	if (!o)
		return jc_throw(vm, JC_EXC_NULL, 0);
	r[0] = jc_get_short(o->data + 2 * E_AID);
	return 0;
}

/* getPrivileges(byte[] buf, short off) */
static int re_privileges(ARGS)
{
	struct entry e;
	struct jc_obj *o;
	uint8_t *d;
	uint16_t l;

	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0 ||
	    jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_WRITE, &d, &l, &o) < 0 || jc_check_range(vm, a[2], 3, l) < 0 ||
	    jc_heap_write(vm, o, d + a[2], e.inst.privileges, 3, false) < 0)
		return -1;
	r[0] = (jc_word)(a[2] + 3);
	return 0;
}

static int re_state(ARGS)
{
	struct entry e;

	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0)
		return -1;
	r[0] = (int8_t)e.inst.lifecycle;
	return 0;
}

/* isAssociated(AID sdAID): every application is associated with the ISD,
 * the only Security Domain */
static int re_associated(ARGS)
{
	struct entry e;
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 1));
	uint8_t aid[16];
	size_t n;

	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0)
		return -1;
	if (o && !jc_fw_access_from(vm, o, vm->caller_ctx))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	n = o ? jc_aid_bytes(vm, jc_arg_ref(a, 1), aid) : 0;
	r[0] = n && is_isd(aid, n) && e.idx >= 0;
	return 0;
}

static int re_privileged(ARGS)
{
	struct entry e;

	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0)
		return -1;
	r[0] = priv_has(e.inst.privileges, (int8_t)a[1]);
	return 0;
}

/* setState(byte state) by the caller (GP Card Specification 5.1, 5.3) */
static int re_set_state(ARGS)
{
	struct entry e, self;
	uint8_t state = (uint8_t)a[1], next;
	bool own;

	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0)
		return -1;
	r[0] = 0;
	if (!caller_entry(vm, &self))
		return 0;
	own = self.inst.aid_len == e.inst.aid_len && !memcmp(self.inst.aid, e.inst.aid, e.inst.aid_len);
	if (e.idx < 0) {
		/* the ISD: the card life cycle */
		int priv = state == SS_GP_CARD_TERMINATED ? PRIV_CARD_TERMINATE : PRIV_CARD_LOCK;

		r[0] = (state == SS_GP_CARD_TERMINATED || state == SS_GP_CARD_LOCKED || state == SS_GP_CARD_SECURED) &&
		       priv_has(self.inst.privileges, priv) && ss_gp_card_lifecycle_change(state);
		return 0;
	}
	if (state & 0x80) {
		/* lock: the application itself or with Global Lock */
		if (!own && !priv_has(self.inst.privileges, PRIV_GLOBAL_LOCK))
			return 0;
		e.inst.lifecycle |= SS_GP_APP_LOCKED;
	} else if ((e.inst.lifecycle & SS_GP_APP_LOCKED) && !own) {
		/* unlock with Global Lock, to the state before; never by itself */
		if (!priv_has(self.inst.privileges, PRIV_GLOBAL_LOCK) || (state & 0x07) != (e.inst.lifecycle & 0x07))
			return 0;
		e.inst.lifecycle &= (uint8_t)~SS_GP_APP_LOCKED;
	} else {
		/* an application specific state, by the application itself;
		 * never from INSTALLED to SELECTABLE */
		if (!own || !own_state(e.inst.lifecycle, state, &next))
			return 0;
		e.inst.lifecycle = next;
	}
	r[0] = entry_write(&e) == 0;
	return 0;
}

/* the Global Services of the card: none yet */
static int re_service(ARGS)
{
	(void)a;
	(void)r;
	return jc_throw(vm, JC_EXC_ISO, (int16_t)SW_FUNCTION_NOT_SUPPORTED);
}

/* -------- SecureChannel: the sessions of the ISD (gp_isd.c) on the
 * channel of the command, for the caller's applet */

#define SW_OK 0x9000

struct sc_ctx {
	uint8_t channel;
	uint8_t aid[16];
	size_t aid_len;
};

static int sc_ctx(struct jc_vm *vm, struct sc_ctx *c)
{
	int k = caller_applet(vm);

	if (k < 0)
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	c->channel = vm->apdu.channel;
	c->aid_len = vm->applets[k].aid_len;
	memcpy(c->aid, vm->applets[k].aid, c->aid_len);
	return 0;
}

static int iso(struct jc_vm *vm, int sw)
{
	return jc_throw(vm, JC_EXC_ISO, (int16_t)(uint16_t)sw);
}

/* a command (header and data) from the APDU buffer through the protocol,
 * the response data to out */
static int sc_command(struct jc_vm *vm, const uint8_t *cmd, size_t len, uint8_t *out, size_t max, jc_word *r)
{
	struct sc_ctx c;
	size_t n = 0;
	uint16_t sw;

	if (sc_ctx(vm, &c) < 0)
		return -1;
	sw = ss_gp_sc_process(c.channel, c.aid, c.aid_len, cmd, len, out, max, &n);
	if (sw != SW_OK)
		return iso(vm, sw);
	r[0] = (jc_word)n;
	return 0;
}

/* processSecurity(APDU): the data received here if not yet, the response
 * data at ISO7816.OFFSET_CDATA */
static int sc_process_apdu(ARGS)
{
	struct jc_apdu_state *s = &vm->apdu;
	struct jc_obj *b = jc_obj(vm, vm->apdu_buf);
	uint8_t cmd[5 + 255], out[256];
	size_t len;
	int rc;

	if (!b || !jc_obj(vm, jc_arg_ref(a, 1)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (s->state == JC_APDU_INITIAL) {
		memcpy(b->data + 5, s->in, s->lc);
		s->received = s->lc;
		s->state = JC_APDU_FULL_INCOMING;
	}
	len = 5 + (s->received < 255 ? s->received : 255);
	memcpy(cmd, b->data, len);
	if (len == 5 && !s->lc)
		len = 4;
	rc = sc_command(vm, cmd, len, out, JC_APDU_BUF - 5, r);
	if (rc == 0 && r[0])
		memcpy(b->data + 5, out, (size_t)r[0]);
	return rc;
}

/* processSecurity(byte[] buf, short inOff, short inLen, short outOff) */
static int sc_process_buf(ARGS)
{
	struct jc_obj *o;
	uint8_t *d, cmd[5 + 255], out[256];
	uint16_t l;
	int rc;

	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ | JC_ACC_WRITE, &d, &l, &o) < 0 ||
	    jc_check_range(vm, a[2], a[3], l) < 0)
		return -1;
	if (a[3] > (int16_t)sizeof(cmd))
		return iso(vm, 0x6700);
	memcpy(cmd, d + a[2], (size_t)a[3]);
	rc = sc_command(vm, cmd, (size_t)a[3], out, sizeof(out), r);
	if (rc < 0)
		return -1;
	if (jc_check_range(vm, a[4], r[0], l) < 0 ||
	    (r[0] && jc_heap_write(vm, o, d + a[4], out, (size_t)r[0], false) < 0))
		return -1;
	return 0;
}

/* the bytes of (arr, off, len) through fn in place, room up to the end
 * of the array for wrap() */
enum sc_op { SC_UNWRAP, SC_WRAP, SC_DECRYPT, SC_ENCRYPT };

static int sc_bytes(struct jc_vm *vm, jc_word *a, jc_word *r, enum sc_op op)
{
	struct sc_ctx c;
	struct jc_obj *o;
	uint8_t *d, buf[300];
	uint16_t l;
	size_t room;
	int n;

	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ | JC_ACC_WRITE, &d, &l, &o) < 0 ||
	    jc_check_range(vm, a[2], a[3], l) < 0 || sc_ctx(vm, &c) < 0)
		return -1;
	room = (size_t)(l - a[2]) < sizeof(buf) ? (size_t)(l - a[2]) : sizeof(buf);
	if ((size_t)a[3] > room)
		return iso(vm, 0x6700);
	memcpy(buf, d + a[2], (size_t)a[3]);
	switch (op) {
	case SC_UNWRAP:
		n = ss_gp_sc_unwrap(c.channel, c.aid, c.aid_len, buf, (size_t)a[3]);
		break;
	case SC_WRAP:
		n = ss_gp_sc_wrap(c.channel, c.aid, c.aid_len, buf, (size_t)a[3], room);
		break;
	default:
		n = ss_gp_sc_crypt(c.channel, c.aid, c.aid_len, op == SC_ENCRYPT, buf, (size_t)a[3]);
		break;
	}
	if (n < 0)
		return iso(vm, -n);
	if (n && jc_heap_write(vm, o, d + a[2], buf, (size_t)n, false) < 0)
		return -1;
	memset(buf, 0, sizeof(buf));
	r[0] = (jc_word)n;
	return 0;
}

static int sc_unwrap(ARGS)
{
	return sc_bytes(vm, a, r, SC_UNWRAP);
}

static int sc_wrap(ARGS)
{
	return sc_bytes(vm, a, r, SC_WRAP);
}

static int sc_decrypt(ARGS)
{
	return sc_bytes(vm, a, r, SC_DECRYPT);
}

static int sc_encrypt(ARGS)
{
	return sc_bytes(vm, a, r, SC_ENCRYPT);
}

static int sc_reset(ARGS)
{
	struct sc_ctx c;

	(void)a;
	(void)r;
	if (sc_ctx(vm, &c) < 0)
		return -1;
	ss_gp_sc_reset(c.channel, c.aid, c.aid_len);
	return 0;
}

static int sc_get_level(ARGS)
{
	struct sc_ctx c;

	(void)a;
	if (sc_ctx(vm, &c) < 0)
		return -1;
	r[0] = (int8_t)ss_gp_sc_level(c.channel, c.aid, c.aid_len);
	return 0;
}

static int sc_set_level(ARGS)
{
	struct sc_ctx c;
	int rc;

	(void)r;
	if (sc_ctx(vm, &c) < 0)
		return -1;
	rc = ss_gp_sc_set_level(c.channel, c.aid, c.aid_len, (uint8_t)a[1]);
	return rc < 0 ? iso(vm, -rc) : 0;
}

/* GPSystem.getSecureChannel(): the one object of the runtime */
static int gs_secure_channel(ARGS)
{
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	struct jc_class *hc = NULL;
	unsigned int i;
	jc_ref h;

	(void)a;
	if (jc_obj(vm, vm->gp_sc)) {
		r[0] = (jc_word)vm->gp_sc;
		return 0;
	}
	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, "jcre/GpSc"))
			hc = &hp->classes[i];
	if (!hc)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	h = jc_new_instance(vm, hc, JC_CTX_JCRE);
	if (!h)
		return -1;
	vm->objs[h].flags |= JC_OF_PERM_ENTRY;
	vm->gp_sc = h;
	r[0] = (jc_word)h;
	return 0;
}

/* -------- classes and table */

static const struct jc_api_method m_reg[] = {
	{ 1, 0, "deregisterService(S)V" },
	{ 2, 0, "getAID()Ljavacard/framework/AID;" },
	{ 3, 0, "getPrivileges([BS)S" },
	{ 4, 0, "getState()B" },
	{ 5, 0, "isAssociated(Ljavacard/framework/AID;)Z" },
	{ 6, 0, "isPrivileged(B)Z" },
	{ 7, 0, "registerService(S)V" },
	{ 8, 0, "setState(B)Z" },
};
const struct jc_hidden_def jc_hidden_gpreg = { "jcre/GpReg", "java/lang/Object", { GP "GPRegistryEntry" }, 9, 8, m_reg };

static const struct jc_api_method m_sc[] = {
	{ 1, 0, "processSecurity(Ljavacard/framework/APDU;)S" },
	{ 2, 0, "wrap([BSS)S" },
	{ 3, 0, "unwrap([BSS)S" },
	{ 4, 0, "decryptData([BSS)S" },
	{ 5, 0, "encryptData([BSS)S" },
	{ 6, 0, "resetSecurity()V" },
	{ 7, 0, "getSecurityLevel()B" },
	{ 8, 0, "setSecurityLevel(B)V" },
	{ 9, 0, "processSecurity([BSSS)S" },
};
const struct jc_hidden_def jc_hidden_gpsc = {
	"jcre/GpSc", "java/lang/Object", { GP "SecureChannel", GP "SecureChannelx", GP "SecureChannelx2" }, 10, 9, m_sc
};

#define N(c, s, f)               \
	{                        \
		c, s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_gp[] = {
	N(GP "GPSystem", "getCardContentState()B", gs_content_state),
	N(GP "GPSystem", "getCardState()B", gs_card_state),
	N(GP "GPSystem", "lockCard()Z", gs_lock_card),
	N(GP "GPSystem", "terminateCard()Z", gs_terminate_card),
	N(GP "GPSystem", "setATRHistBytes([BSB)Z", gs_set_atr),
	N(GP "GPSystem", "setCardContentState(B)Z", gs_set_content_state),
	N(GP "GPSystem", "getRegistryEntry(Ljavacard/framework/AID;)Lorg/globalplatform/GPRegistryEntry;",
	  gs_registry_entry),
	N(GP "GPSystem", "getCardInfo([BSS)S", gs_card_info),
	N(GP "GPSystem", "getCardInfoLength(S)S", gs_card_info_length),
	N(GP "GPSystem", "getSecureChannel()Lorg/globalplatform/SecureChannel;", gs_secure_channel),
	{ "jcre/GpSc", NULL, jc_no_new, 0, 0, 0 },
	N("jcre/GpSc", "processSecurity(Ljavacard/framework/APDU;)S", sc_process_apdu),
	N("jcre/GpSc", "processSecurity([BSSS)S", sc_process_buf),
	N("jcre/GpSc", "wrap([BSS)S", sc_wrap),
	N("jcre/GpSc", "unwrap([BSS)S", sc_unwrap),
	N("jcre/GpSc", "decryptData([BSS)S", sc_decrypt),
	N("jcre/GpSc", "encryptData([BSS)S", sc_encrypt),
	N("jcre/GpSc", "resetSecurity()V", sc_reset),
	N("jcre/GpSc", "getSecurityLevel()B", sc_get_level),
	N("jcre/GpSc", "setSecurityLevel(B)V", sc_set_level),
	{ "jcre/GpReg", NULL, jc_no_new, E_CELLS, E_AID, 1 },
	N("jcre/GpReg", "getAID()Ljavacard/framework/AID;", re_aid),
	N("jcre/GpReg", "getPrivileges([BS)S", re_privileges),
	N("jcre/GpReg", "getState()B", re_state),
	N("jcre/GpReg", "isAssociated(Ljavacard/framework/AID;)Z", re_associated),
	N("jcre/GpReg", "isPrivileged(B)Z", re_privileged),
	N("jcre/GpReg", "setState(B)Z", re_set_state),
	N("jcre/GpReg", "registerService(S)V", re_service),
	N("jcre/GpReg", "deregisterService(S)V", re_service),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
