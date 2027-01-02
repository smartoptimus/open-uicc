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
 *
 * CVMs (GPSystem.getCVM(), GP Card Specification 2.3.1 8.2): the OPEN has
 * the PINs of the UICC (TS 102 221 9.4: '01' to '08', the Universal PIN
 * '11', '81' to '88') as CVMs with their key reference as CVM identifier
 * (uicc_pin.c). Other CVM identifiers are Global Services.
 *
 * Global Services (8.1): an applet with the Global Service privilege
 * offers services through the GlobalService object it gives for
 * GPSystem.GLOBAL_SERVICE_IDENTIFIER. Service names recorded at INSTALL
 * (Global Service Parameters, 'CB' in 'EF') and those registered as unique
 * (GPRegistryEntry.registerService()) are kept in a blob. The OPEN has the
 * service names of its CVMs ('82' and the key reference) and of the High
 * Update Array Builder of TS 102 241 9.1 ('A101') registered as unique; its
 * GlobalService is a permanent entry point of the JCRE.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#include "jcvm_i.h"
#include "uicc/applet.h"
#include "uicc/context.h"
#include "uicc/scp81.h"
#include "uicc/sw.h"
#include "uicc/uicc_pin.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r
#define GP "org/globalplatform/"

/* privileges (GPRegistryEntry.PRIVILEGE_*, GP Card Specification 2.3
 * table 6-1): privilege n is bit 8 - n % 8 of byte n / 8 */
#define PRIV_CARD_LOCK 0x03
#define PRIV_CARD_TERMINATE 0x04
#define PRIV_CARD_RESET 0x05
#define PRIV_CVM_MANAGEMENT 0x06
#define PRIV_GLOBAL_LOCK 0x0C
#define PRIV_GLOBAL_REGISTRY 0x0D
#define PRIV_GLOBAL_SERVICE 0x0F

#define CARD_INFO_ATR_HISTORICAL_BYTES 0x80

#define SW_WRONG_DATA 0x6A80
#define SW_DATA_NOT_FOUND 0x6A88
#define SW_CONDITIONS 0x6985
#define SW_NO_SPACE 0x6A84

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
		ss_gp_isd_privileges_now(e->inst.privileges);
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

/* isAssociated(AID sdAID): whether the entry is associated with that
 * Security Domain (GP Card Specification 6.4.1, 7.3), the one of its record
 * in the registry: the ISD, or a Supplementary Security Domain (the ISD
 * itself with none) */
static int re_associated(ARGS)
{
	struct entry e;
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 1));
	struct ss_applet_instance sd;
	uint8_t aid[16];
	size_t n;

	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0)
		return -1;
	if (o && !jc_fw_access_from(vm, o, vm->caller_ctx))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	n = o ? jc_aid_bytes(vm, jc_arg_ref(a, 1), aid) : 0;
	r[0] = 0;
	if (!n || e.idx < 0)
		return 0;
	if (e.inst.sd == 0 || e.inst.sd == 0xFF)
		r[0] = is_isd(aid, n);
	else if (ss_applet_registry_read(e.inst.sd - 1u, &sd) == 1)
		r[0] = sd.aid_len == n && !memcmp(sd.aid, aid, n);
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

/* registerService(short name), deregisterService(short name): below */
static int re_register(ARGS);
static int re_deregister(ARGS);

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
	/* '61xx': 256 bytes of a longer response, the rest by GET RESPONSE
	 * (GP Amendment F 4.7); the caller puts them out, then throws */
	if (sw != SW_OK && (sw & 0xFF00) != 0x6100)
		return iso(vm, sw);
	r[0] = (jc_word)n;
	return sw == SW_OK ? 0 : (int)sw;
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
	if (rc >= 0 && r[0])
		memcpy(b->data + 5, out, (size_t)r[0]);
	return rc > 0 ? iso(vm, rc) : rc;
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
	return rc > 0 ? iso(vm, rc) : 0;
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

/* -------- Global Services */

#define GLOBAL_SERVICE_IDENTIFIER 0x80
#define FAMILY_CVM 0x82
/* GPSystem.FAMILY_HTTP_ADMINISTRATION: the administration sessions of GP
 * Amendment B 4 (HTTPAdministration, AdministrationSession) */
#define FAMILY_HTTP_ADMINISTRATION 0x84
#define SERVICE_HIGH_UPDATE_ARRAY_BUILDER 0xA101
/* HighUpdateArrayBuilder.HIGH_UPDATE_ARRAY_MIN_UPDATE_JC: the arrays are
 * those of the heap, which has no limit of updates */
#define HIGH_UPDATE_JC 3

/* a service name of an applet: recorded at INSTALL or registered as
 * unique */
enum { SVC_RECORDED = 1, SVC_UNIQUE = 2 };
struct svc {
	uint8_t aid_len;
	uint8_t aid[16];
	uint8_t kind;
	uint16_t name;
};
#define SVC_MAX 32
#define SVC_REC_LEN 20

static int svc_load(struct svc *t)
{
	uint8_t raw[SVC_MAX * SVC_REC_LEN];
	long size = ss_storage_blob_size(JC_BLOB_GP_SERVICES);
	int n, i;

	if (size <= 0)
		return 0;
	if (size > (long)sizeof(raw) || size % SVC_REC_LEN ||
	    ss_storage_blob_read(JC_BLOB_GP_SERVICES, 0, raw, (size_t)size) < 0)
		return 0;
	n = (int)(size / SVC_REC_LEN);
	for (i = 0; i < n; i++) {
		const uint8_t *r = raw + i * SVC_REC_LEN;

		t[i].aid_len = r[0] <= 16 ? r[0] : 16;
		memcpy(t[i].aid, r + 1, 16);
		t[i].kind = r[17];
		t[i].name = (uint16_t)(r[18] << 8 | r[19]);
	}
	return n;
}

static int svc_save(const struct svc *t, int n)
{
	uint8_t raw[SVC_MAX * SVC_REC_LEN];
	int i;

	if (!n)
		return ss_storage_blob_size(JC_BLOB_GP_SERVICES) > 0 ? ss_storage_blob_delete(JC_BLOB_GP_SERVICES) : 0;
	memset(raw, 0, sizeof(raw));
	for (i = 0; i < n; i++) {
		uint8_t *r = raw + i * SVC_REC_LEN;

		r[0] = t[i].aid_len;
		memcpy(r + 1, t[i].aid, t[i].aid_len);
		r[17] = t[i].kind;
		r[18] = (uint8_t)(t[i].name >> 8);
		r[19] = (uint8_t)t[i].name;
	}
	return ss_storage_blob_write(JC_BLOB_GP_SERVICES, raw, (size_t)n * SVC_REC_LEN);
}

static bool svc_of(const struct svc *v, const uint8_t *aid, size_t len)
{
	return v->aid_len == len && !memcmp(v->aid, aid, len);
}

/* a registered (or recorded) name serves a requested one: the same, or of
 * the same family when one of them is the whole family (service id '00') */
static bool name_match(uint16_t reg, uint16_t want)
{
	if (reg == want)
		return true;
	return (reg >> 8) == (want >> 8) && (!(reg & 0xFF) || !(want & 0xFF));
}

/* the key references of the CVMs of the OPEN, in jc_gp_cvm_slot() order */
static uint8_t cvm_ref(int slot)
{
	if (slot < 8)
		return (uint8_t)(0x01 + slot);
	if (slot == 8)
		return 0x11;
	return (uint8_t)(0x81 + slot - 9);
}

static int cvm_slot(uint8_t key_ref)
{
	int i;

	for (i = 0; i < JC_GP_CVMS; i++)
		if (cvm_ref(i) == key_ref)
			return i;
	return -1;
}

static struct ss_pin_state *pins(void)
{
	static struct ss_pin_state none;
	struct ss_context *ctx = ss_applet_ctx();

	return ctx ? &ctx->pin_state : &none;
}

/* a PIN of the card is a CVM of the OPEN */
static bool open_cvm(uint8_t key_ref)
{
	struct ss_pin_cvm st;

	return cvm_slot(key_ref) >= 0 && ss_uicc_pin_cvm_state(pins(), key_ref, &st) == 0;
}

/* the service names of the OPEN registered as unique */
static int open_names(uint16_t *out)
{
	int n = 0, i;

	out[n++] = SERVICE_HIGH_UPDATE_ARRAY_BUILDER;
#ifndef CONFIG_DISABLE_SMS
	out[n++] = FAMILY_HTTP_ADMINISTRATION << 8;
#endif
	for (i = 0; i < JC_GP_CVMS; i++)
		if (open_cvm(cvm_ref(i)))
			out[n++] = (uint16_t)(FAMILY_CVM << 8 | cvm_ref(i));
	return n;
}

/* the provider of a service: none, the OPEN or an applet */
enum { PROVIDER_NONE, PROVIDER_OPEN, PROVIDER_APPLET };

/* the provider of name among the unique ones: an exact one first, then a
 * family; *applet set for an applet */
static int provider_unique(struct jc_vm *vm, uint16_t name, int *applet)
{
	uint16_t open[2 + JC_GP_CVMS];
	struct svc t[SVC_MAX];
	int no = open_names(open), nt = svc_load(t), pass, i;

	for (pass = 0; pass < 2; pass++) {
		for (i = 0; i < no; i++)
			if (pass ? name_match(open[i], name) : open[i] == name)
				return PROVIDER_OPEN;
		for (i = 0; i < nt; i++) {
			if (t[i].kind != SVC_UNIQUE || !(pass ? name_match(t[i].name, name) : t[i].name == name))
				continue;
			*applet = jc_applet_find(vm, t[i].aid, t[i].aid_len);
			if (*applet >= 0)
				return PROVIDER_APPLET;
		}
	}
	return PROVIDER_NONE;
}

/* the provider of name for the AID of a Global Services Application (GP
 * Card Specification 8.1.2) */
static int provider_at(struct jc_vm *vm, const uint8_t *aid, size_t len, uint16_t name, int *applet)
{
	uint16_t open[2 + JC_GP_CVMS];
	struct svc t[SVC_MAX];
	struct entry e;
	bool recorded = false, ok = false;
	int n, i;

	if (is_isd(aid, len)) {
		n = open_names(open);
		for (i = 0; i < n; i++)
			if (name_match(open[i], name))
				return PROVIDER_OPEN;
		return PROVIDER_NONE;
	}
	*applet = jc_applet_find(vm, aid, len);
	if (*applet < 0 || !entry_find(aid, len, &e) || !priv_has(e.inst.privileges, PRIV_GLOBAL_SERVICE))
		return PROVIDER_NONE;
	n = svc_load(t);
	for (i = 0; i < n; i++) {
		if (t[i].kind != SVC_RECORDED || !svc_of(&t[i], aid, len))
			continue;
		recorded = true;
		ok |= name_match(t[i].name, name);
	}
	return !recorded || ok ? PROVIDER_APPLET : PROVIDER_NONE;
}

/* a permanent JCRE object of a hidden class */
static int jcre_object(struct jc_vm *vm, const char *cls, jc_ref *out)
{
	struct jc_pkg *hp = &vm->pkgs[JC_HIDDEN_SLOT];
	struct jc_class *hc = NULL;
	unsigned int i;
	jc_ref h;

	for (i = 0; i < hp->n_classes; i++)
		if (hp->classes[i].nat && !strcmp(hp->classes[i].nat->api->name, cls))
			hc = &hp->classes[i];
	if (!hc)
		return jc_throw(vm, JC_EXC_SYSTEM, JC_SE_NO_RESOURCE);
	h = jc_new_instance(vm, hc, JC_CTX_JCRE);
	if (!h)
		return -1;
	vm->objs[h].flags |= JC_OF_PERM_ENTRY;
	jc_heap_dirty(vm);
	*out = h;
	return 0;
}

/* the CVM object of a PIN */
static int cvm_object(struct jc_vm *vm, uint8_t key_ref, jc_word *r)
{
	int k = cvm_slot(key_ref);

	r[0] = 0;
	if (k < 0 || !open_cvm(key_ref))
		return 0;
	if (!jc_obj(vm, vm->gp_cvm[k])) {
		if (jcre_object(vm, "jcre/GpCvm", &vm->gp_cvm[k]) < 0)
			return -1;
		jc_put_short(vm->objs[vm->gp_cvm[k]].data, key_ref);
	}
	r[0] = (jc_word)vm->gp_cvm[k];
	return 0;
}

static int open_service(struct jc_vm *vm, jc_word *r)
{
	if (!jc_obj(vm, vm->gp_open) && jcre_object(vm, "jcre/GpOpen", &vm->gp_open) < 0)
		return -1;
	r[0] = (jc_word)vm->gp_open;
	return 0;
}

/* an object implements an interface of the API */
static bool implements(struct jc_vm *vm, jc_ref h, const char *iface)
{
	struct jc_obj *o = jc_obj(vm, h);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL, *i = jc_api_class(vm, iface);

	return c && i && jc_class_implements(c, i);
}

/* the GlobalService of a provider */
static int global_service(struct jc_vm *vm, int provider, int applet, jc_word *r)
{
	r[0] = 0;
	if (provider == PROVIDER_OPEN)
		return open_service(vm, r);
	if (provider != PROVIDER_APPLET)
		return 0;
	if (jc_applet_shareable_at(vm, applet, (int8_t)GLOBAL_SERVICE_IDENTIFIER, r) < 0)
		return -1;
	if (!implements(vm, (jc_ref)r[0], GP "GlobalService"))
		r[0] = 0;
	return 0;
}

/* GPSystem.getService(AID serverAID, short name) */
static int gs_service(ARGS)
{
	uint16_t name = (uint16_t)a[1];
	uint8_t aid[16];
	size_t n;
	int applet = -1, provider;

	r[0] = 0;
	if (jc_obj(vm, jc_arg_ref(a, 0))) {
		n = jc_aid_bytes(vm, jc_arg_ref(a, 0), aid);
		provider = n ? provider_at(vm, aid, n, name, &applet) : PROVIDER_NONE;
	} else {
		provider = provider_unique(vm, name, &applet);
	}
	return global_service(vm, provider, applet, r);
}

/* GlobalService.getServiceInterface() of gs for the caller's entry */
static int service_interface(struct jc_vm *vm, jc_ref gs, uint16_t name, jc_word *r)
{
	struct entry self;
	struct jc_obj *o = jc_obj(vm, gs);
	struct jc_class *c = o ? jc_obj_class(vm, o) : NULL;
	struct jc_target t;
	jc_word args[6], ent[1], ret[2] = { 0, 0 };
	uint8_t saved = vm->ctx;
	int rc;

	r[0] = 0;
	if (!c || !caller_entry(vm, &self) || entry_object(vm, &self, ent) < 0)
		return c ? -1 : 0;
	if (jc_resolve_interface(vm, c, jc_api_class(vm, GP "GlobalService"), 0, &t) < 0)
		return 0;
	args[0] = (jc_word)gs;
	args[1] = ent[0];
	args[2] = (jc_word)(int16_t)name;
	args[3] = 0;
	args[4] = 0;
	args[5] = 0;
	vm->prev_ctx = vm->ctx;
	rc = jc_invoke(vm, &t, args, 6, ret, o->ctx);
	vm->ctx = saved;
	if (rc < 0)
		return -1;
	r[0] = ret[0];
	return 0;
}

/* GPSystem.getCVM(byte id): a PIN of the OPEN, else the CVM of a Global
 * Service registered as unique for the name ('82', id) or for the family */
static int gs_cvm(ARGS)
{
	uint8_t id = (uint8_t)a[0];
	uint16_t name = (uint16_t)(FAMILY_CVM << 8 | id);
	jc_word gs[1];
	int applet = -1, provider;

	r[0] = 0;
	if (!id)
		return 0;
	provider = provider_unique(vm, name, &applet);
	if (provider == PROVIDER_OPEN)
		return cvm_object(vm, id, r);
	if (provider != PROVIDER_APPLET)
		return 0;
	if (global_service(vm, provider, applet, gs) < 0)
		return -1;
	if (!gs[0])
		return 0;
	if (service_interface(vm, (jc_ref)gs[0], name, r) < 0)
		return -1;
	if (!implements(vm, (jc_ref)r[0], GP "CVM"))
		r[0] = 0;
	return 0;
}

/* registerService(short name) of an entry: by its application, with the
 * Global Service privilege, a name recorded for it (or any when none is),
 * not one of another unique registration (8.1.1) */
static int re_register(ARGS)
{
	uint16_t open[2 + JC_GP_CVMS];
	struct svc t[SVC_MAX];
	struct entry e, self;
	uint16_t name = (uint16_t)a[1];
	bool recorded = false, ok = false;
	int n, no, i;

	(void)r;
	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0)
		return -1;
	if (!caller_entry(vm, &self) || e.idx < 0 || self.inst.aid_len != e.inst.aid_len ||
	    memcmp(self.inst.aid, e.inst.aid, e.inst.aid_len) || !priv_has(e.inst.privileges, PRIV_GLOBAL_SERVICE) ||
	    (name >> 8) == 0x80 || (name >> 8) == 0xFF)
		return iso(vm, SW_CONDITIONS);
	n = svc_load(t);
	for (i = 0; i < n; i++) {
		if (t[i].kind != SVC_RECORDED || !svc_of(&t[i], e.inst.aid, e.inst.aid_len))
			continue;
		recorded = true;
		ok |= t[i].name == name || (!(t[i].name & 0xFF) && t[i].name >> 8 == name >> 8);
	}
	if (recorded && !ok)
		return iso(vm, SW_CONDITIONS);
	no = open_names(open);
	for (i = 0; i < no; i++)
		if (name_match(open[i], name))
			return iso(vm, SW_CONDITIONS);
	for (i = 0; i < n; i++)
		if (t[i].kind == SVC_UNIQUE && name_match(t[i].name, name))
			return iso(vm, SW_CONDITIONS);
	if (n == SVC_MAX)
		return iso(vm, SW_NO_SPACE);
	memset(&t[n], 0, sizeof(t[n]));
	t[n].aid_len = e.inst.aid_len;
	memcpy(t[n].aid, e.inst.aid, e.inst.aid_len);
	t[n].kind = SVC_UNIQUE;
	t[n].name = name;
	return svc_save(t, n + 1) < 0 ? iso(vm, SW_NO_SPACE) : 0;
}

static int re_deregister(ARGS)
{
	struct svc t[SVC_MAX];
	struct entry e, self;
	uint16_t name = (uint16_t)a[1];
	int n, i;

	(void)r;
	if (entry_of(vm, jc_arg_ref(a, 0), &e) < 0)
		return -1;
	if (!caller_entry(vm, &self) || e.idx < 0 || self.inst.aid_len != e.inst.aid_len ||
	    memcmp(self.inst.aid, e.inst.aid, e.inst.aid_len) || !priv_has(e.inst.privileges, PRIV_GLOBAL_SERVICE))
		return iso(vm, SW_CONDITIONS);
	n = svc_load(t);
	for (i = 0; i < n; i++)
		if (t[i].kind == SVC_UNIQUE && t[i].name == name && svc_of(&t[i], e.inst.aid, e.inst.aid_len))
			break;
	if (i == n)
		return iso(vm, SW_DATA_NOT_FOUND);
	for (; i + 1 < n; i++)
		t[i] = t[i + 1];
	return svc_save(t, n - 1) < 0 ? iso(vm, SW_NO_SPACE) : 0;
}

/* the Global Service Parameters of install parameters: 'CB' in 'EF' */
static const uint8_t *service_params(const uint8_t *p, size_t len, size_t *n)
{
	size_t pos = 0, q;

	while (pos + 2 <= len && pos + 2 + p[pos + 1] <= len) {
		if (p[pos] == 0xEF) {
			const uint8_t *ef = p + pos + 2;
			size_t ef_len = p[pos + 1];

			for (q = 0; q + 2 <= ef_len && q + 2 + ef[q + 1] <= ef_len; q += 2u + ef[q + 1])
				if (ef[q] == 0xCB) {
					*n = ef[q + 1];
					return ef + q + 2;
				}
		}
		pos += 2u + p[pos + 1];
	}
	return NULL;
}

uint16_t jc_gp_install_check(const uint8_t *params, size_t len)
{
	size_t n = 0;
	const uint8_t *v = params ? service_params(params, len, &n) : NULL;

	return v && (n < 2 || n % 2 || n / 2 > SVC_MAX) ? SW_WRONG_DATA : SW_OK;
}

int jc_gp_install_record(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t len)
{
	struct svc t[SVC_MAX];
	size_t n = 0, i;
	const uint8_t *v = params ? service_params(params, len, &n) : NULL;
	int k;

	if (!v)
		return 0;
	jc_gp_forget(aid, aid_len);
	k = svc_load(t);
	if (k + n / 2 > SVC_MAX)
		return -ENOSPC;
	for (i = 0; i + 1 < n; i += 2, k++) {
		memset(&t[k], 0, sizeof(t[k]));
		t[k].aid_len = (uint8_t)aid_len;
		memcpy(t[k].aid, aid, aid_len);
		t[k].kind = SVC_RECORDED;
		t[k].name = (uint16_t)(v[i] << 8 | v[i + 1]);
	}
	return svc_save(t, k);
}

uint16_t jc_gp_update_services(const uint8_t *aid, size_t aid_len, const uint8_t *names, size_t len)
{
	struct svc t[SVC_MAX];
	int n = svc_load(t), k = 0, i;
	size_t j;

	if (len < 2 || len % 2)
		return SW_WRONG_DATA;
	/* the names of its INSTALL go, those it registered as unique stay */
	for (i = 0; i < n; i++)
		if (!svc_of(&t[i], aid, aid_len) || t[i].kind != SVC_RECORDED)
			t[k++] = t[i];
	if (k + len / 2 > SVC_MAX)
		return SW_NO_SPACE;
	for (j = 0; j + 1 < len; j += 2, k++) {
		memset(&t[k], 0, sizeof(t[k]));
		t[k].aid_len = (uint8_t)aid_len;
		memcpy(t[k].aid, aid, aid_len);
		t[k].kind = SVC_RECORDED;
		t[k].name = (uint16_t)(names[j] << 8 | names[j + 1]);
	}
	return svc_save(t, k) < 0 ? SW_NO_SPACE : SW_OK;
}

void jc_gp_forget(const uint8_t *aid, size_t aid_len)
{
	struct svc t[SVC_MAX];
	int n = svc_load(t), k = 0, i;

	for (i = 0; i < n; i++)
		if (!svc_of(&t[i], aid, aid_len))
			t[k++] = t[i];
	if (k != n)
		svc_save(t, k);
}

/* -------- the GlobalService of the OPEN and the HighUpdateArrayBuilder */

/* getServiceInterface(GPRegistryEntry client, short name, byte[], short,
 * short): for a client entry that is the caller's own (or with Global
 * Registry), the builder for its name, the CVM of a PIN for ('82', key
 * reference), that of PIN1 for the family */
static int op_interface(ARGS)
{
	struct entry client, self;
	uint16_t name = (uint16_t)a[2];
	int i;

	r[0] = 0;
	if (!jc_obj(vm, jc_arg_ref(a, 1)) || entry_of(vm, jc_arg_ref(a, 1), &client) < 0) {
		vm->thrown = 0;
		return 0;
	}
	if (!caller_entry(vm, &self) ||
	    ((self.inst.aid_len != client.inst.aid_len || memcmp(self.inst.aid, client.inst.aid, self.inst.aid_len)) &&
	     !priv_has(self.inst.privileges, PRIV_GLOBAL_REGISTRY)))
		return 0;
	if (name_match(SERVICE_HIGH_UPDATE_ARRAY_BUILDER, name) && (name >> 8) != FAMILY_CVM) {
		r[0] = a[0];
		return 0;
	}
#ifndef CONFIG_DISABLE_SMS
	if (name == FAMILY_HTTP_ADMINISTRATION << 8) {
		if (!jc_obj(vm, vm->gp_http) && jcre_object(vm, "jcre/GpHttp", &vm->gp_http) < 0)
			return -1;
		r[0] = (jc_word)vm->gp_http;
		return 0;
	}
#endif
	if ((name >> 8) != FAMILY_CVM)
		return 0;
	if (name & 0xFF)
		return cvm_object(vm, (uint8_t)name, r);
	for (i = 0; i < JC_GP_CVMS; i++)
		if (open_cvm(cvm_ref(i)))
			return cvm_object(vm, cvm_ref(i), r);
	return 0;
}

#ifndef CONFIG_DISABLE_SMS
/* requestHTTPAdministrationSession / requestAdministrationSession(byte[]
 * triggeringParameters, short offset, short length) (GP Amendment B 4):
 * an SCP81 session of the caller's security domain, the outcome to its
 * listener of kind */
static int admin_request(struct jc_vm *vm, jc_word *a, uint8_t kind)
{
	struct entry self;
	uint8_t *d;
	uint16_t l, sw;
	int16_t len = (int16_t)a[3];

	if (!jc_obj(vm, jc_arg_ref(a, 1)))
		return jc_throw(vm, JC_EXC_NULL, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &l, NULL) < 0 ||
	    jc_check_range(vm, a[2], len < 0 ? 0 : len, l) < 0)
		return -1;
	if (len < 0)
		return jc_throw(vm, JC_EXC_ARRAY_INDEX, 0);
	if (!caller_entry(vm, &self))
		return iso(vm, SW_CONDITIONS);
	sw = ss_scp81_request(self.inst.aid, self.inst.aid_len, kind, d + a[2], (size_t)len);
	if (sw == SS_SW_ERR_DATA)
		return iso(vm, SW_WRONG_DATA);
	return sw ? iso(vm, SW_CONDITIONS) : 0;
}

static int http_request(ARGS)
{
	(void)r;
	return admin_request(vm, a, SS_SCP81_REPORT_HTTP);
}

static int session_request(ARGS)
{
	(void)r;
	return admin_request(vm, a, SS_SCP81_REPORT_ADMIN);
}
#endif

static int hua_make(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t type)
{
	int16_t n = a[1];
	jc_ref x;

	if (n < 0)
		return jc_throw(vm, JC_EXC_NEGATIVE_SIZE, 0);
	x = jc_new_array(vm, type, (uint16_t)n, 0, JC_MEM_PERSISTENT, vm->caller_ctx);
	if (!x)
		return -1;
	r[0] = (jc_word)x;
	return 0;
}

static int hua_boolean(ARGS)
{
	return hua_make(vm, a, r, JC_T_BOOLEAN);
}

static int hua_byte(ARGS)
{
	return hua_make(vm, a, r, JC_T_BYTE);
}

static int hua_short(ARGS)
{
	return hua_make(vm, a, r, JC_T_SHORT);
}

static int hua_object(ARGS)
{
	return hua_make(vm, a, r, JC_T_REFERENCE);
}

static int hua_property(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = HIGH_UPDATE_JC;
	return 0;
}

/* -------- the CVM objects of the PINs */

#define FORMAT_ASCII 0x01
#define FORMAT_BCD 0x02

static uint8_t cvm_key(struct jc_vm *vm, jc_word *a)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 0));

	return o ? (uint8_t)jc_get_short(o->data) : 0;
}

static int cvm_state(struct jc_vm *vm, jc_word *a, struct ss_pin_cvm *st)
{
	memset(st, 0, sizeof(*st));
	/* a PIN taken out of the profile: never ready */
	ss_uicc_pin_cvm_state(pins(), cvm_key(vm, a), st);
	return 0;
}

static int cvm_active(ARGS)
{
	struct ss_pin_cvm st;

	cvm_state(vm, a, &st);
	r[0] = st.active;
	return 0;
}

static int cvm_submitted(ARGS)
{
	struct ss_pin_cvm st;

	cvm_state(vm, a, &st);
	r[0] = st.submitted;
	return 0;
}

static int cvm_verified(ARGS)
{
	struct ss_pin_cvm st;

	cvm_state(vm, a, &st);
	r[0] = st.verified;
	return 0;
}

static int cvm_blocked(ARGS)
{
	struct ss_pin_cvm st;

	cvm_state(vm, a, &st);
	r[0] = st.blocked;
	return 0;
}

static int cvm_tries(ARGS)
{
	struct ss_pin_cvm st;

	cvm_state(vm, a, &st);
	r[0] = st.tries;
	return 0;
}

/* a CVM value in the coding of the PIN (TS 102 221 9.5.1: ASCII digits
 * padded with 'FF' to 8 bytes): ASCII as it is, BCD expanded to ASCII
 * (8.2.2.3); HEX does not convert. For a new value, 4 to 8 digits. */
static bool pin_value(const uint8_t *v, size_t n, uint8_t format, bool update, uint8_t out[8])
{
	size_t k = 0, i;

	memset(out, 0xFF, 8);
	if (format == FORMAT_ASCII) {
		if (!n || n > 8)
			return false;
		for (i = 0; i < n; i++) {
			if (v[i] < 0x20 || v[i] > 0x7E || (update && (v[i] < '0' || v[i] > '9')))
				return false;
			out[i] = v[i];
		}
		k = n;
	} else if (format == FORMAT_BCD) {
		for (i = 0; i < n; i++) {
			uint8_t hi = v[i] >> 4, lo = v[i] & 0x0F;

			if (hi > 9 || k + 1 > 8)
				return false;
			out[k++] = (uint8_t)('0' + hi);
			if (lo == 0x0F && i == n - 1)
				break;
			if (lo > 9 || k + 1 > 8)
				return false;
			out[k++] = (uint8_t)('0' + lo);
		}
	} else {
		return false;
	}
	return k > 0 && (!update || k >= 4);
}

/* (byte[] buf, short off, byte len, byte format): a global array */
static int cvm_input(struct jc_vm *vm, jc_word *a, uint8_t **d, int8_t *len)
{
	struct jc_obj *o = jc_obj(vm, jc_arg_ref(a, 1));
	uint16_t l;

	*len = (int8_t)a[3];
	if (o && !(o->flags & JC_OF_GLOBAL))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, d, &l, NULL) < 0 ||
	    jc_check_range(vm, a[2], *len < 0 ? 0 : *len, l) < 0)
		return -1;
	*d += a[2];
	return 0;
}

/* keep a PIN before a change in the open transaction */
static int cvm_undo(struct jc_vm *vm, uint8_t key_ref)
{
	int i, free = -1;

	if (!vm->tx_depth)
		return 0;
	for (i = 0; i < JC_GP_UNDO; i++) {
		if (vm->gp_undo[i].used && vm->gp_undo[i].key_ref == key_ref)
			return 0;
		if (!vm->gp_undo[i].used && free < 0)
			free = i;
	}
	if (free < 0)
		return jc_throw(vm, JC_EXC_TRANSACTION, JC_TE_BUFFER_FULL);
	if (ss_uicc_pin_cvm_save(pins(), key_ref, vm->gp_undo[free].saved) < 0)
		return 0;
	vm->gp_undo[free].used = true;
	vm->gp_undo[free].key_ref = key_ref;
	return 0;
}

void jc_gp_tx_end(struct jc_vm *vm, bool abort)
{
	int i;

	for (i = 0; i < JC_GP_UNDO; i++) {
		if (vm->gp_undo[i].used && abort)
			ss_uicc_pin_cvm_restore(pins(), vm->gp_undo[i].key_ref, vm->gp_undo[i].saved);
		memset(&vm->gp_undo[i], 0, sizeof(vm->gp_undo[i]));
	}
}

/* a change of the CVM: with the CVM Management privilege for all but
 * resetState(); in the transaction */
static int cvm_change(struct jc_vm *vm, jc_word *a, jc_word *r, enum ss_pin_cvm_op op, const uint8_t *value,
		      uint8_t limit)
{
	struct entry self;
	uint8_t key = cvm_key(vm, a);
	int rc;

	r[0] = 0;
	if (op != SS_PIN_CVM_RESET &&
	    (!caller_entry(vm, &self) || !priv_has(self.inst.privileges, PRIV_CVM_MANAGEMENT)))
		return 0;
	if (op != SS_PIN_CVM_UNBLOCK && cvm_undo(vm, key) < 0)
		return -1;
	rc = ss_uicc_pin_cvm_change(pins(), key, op, value, limit);
	r[0] = rc == 1;
	return 0;
}

/* update(byte[] buf, short off, byte len, byte format) */
static int cvm_update(ARGS)
{
	uint8_t value[8], *d;
	int8_t len;
	int rc;

	if (cvm_input(vm, a, &d, &len) < 0)
		return -1;
	if (len < 0 || !pin_value(d, (size_t)len, (uint8_t)a[4], true, value)) {
		r[0] = 0;
		return 0;
	}
	rc = cvm_change(vm, a, r, SS_PIN_CVM_UPDATE, value, 0);
	memset(value, 0, sizeof(value));
	return rc;
}

static int cvm_reset(ARGS)
{
	return cvm_change(vm, a, r, SS_PIN_CVM_RESET, NULL, 0);
}

static int cvm_block(ARGS)
{
	return cvm_change(vm, a, r, SS_PIN_CVM_BLOCK, NULL, 0);
}

/* resetAndUnblockState(): not in the transaction */
static int cvm_unblock(ARGS)
{
	return cvm_change(vm, a, r, SS_PIN_CVM_UNBLOCK, NULL, 0);
}

static int cvm_limit(ARGS)
{
	return cvm_change(vm, a, r, SS_PIN_CVM_TRY_LIMIT, NULL, (uint8_t)a[1]);
}

/* verify(byte[] buf, short off, byte len, byte format): CVM_SUCCESS (0)
 * or CVM_FAILURE (-1); the try counter and the state are not in the
 * transaction. A null array or one too short is a failed comparison, an
 * array that is not global none. */
static int cvm_verify(ARGS)
{
	uint8_t value[8], *d = NULL;
	int8_t len = 0;
	bool valid;
	int rc = cvm_input(vm, a, &d, &len), v;

	if (rc < 0 && vm->thrown == vm->sys_exc[JC_EXC_SECURITY])
		return -1;
	memset(value, 0xFF, sizeof(value));
	valid = rc == 0 && len >= 0 && pin_value(d, (size_t)len, (uint8_t)a[4], false, value);
	v = ss_uicc_pin_cvm_verify(pins(), cvm_key(vm, a), value, valid);
	memset(value, 0, sizeof(value));
	if (rc < 0)
		return -1;
	r[0] = v == 0 ? 0 : -1;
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
static const struct jc_api_method m_cvm[] = {
	{ 1, 0, "isActive()Z" },      { 2, 0, "isSubmitted()Z" },	{ 3, 0, "isVerified()Z" },
	{ 4, 0, "isBlocked()Z" },     { 5, 0, "getTriesRemaining()B" }, { 6, 0, "update([BSBB)Z" },
	{ 7, 0, "resetState()Z" },    { 8, 0, "blockState()Z" },	{ 9, 0, "resetAndUnblockState()Z" },
	{ 10, 0, "setTryLimit(B)Z" }, { 11, 0, "verify([BSBB)S" },
};
const struct jc_hidden_def jc_hidden_gpcvm = { "jcre/GpCvm", "java/lang/Object", { GP "CVM" }, 12, 11, m_cvm };

static const struct jc_api_method m_open[] = {
	{ 1, 0, "getServiceInterface(Lorg/globalplatform/GPRegistryEntry;S[BSS)Ljavacard/framework/Shareable;" },
	{ 2, 0, "makeHighUpdateBooleanArray(S)[Z" },
	{ 3, 0, "makeHighUpdateByteArray(S)[B" },
	{ 4, 0, "makeHighUpdateObjectArray(S)[Ljava/lang/Object;" },
	{ 5, 0, "makeHighUpdateShortArray(S)[S" },
	{ 6, 0, "getHighUpdateMinimumUpdateProperty()S" },
};
const struct jc_hidden_def jc_hidden_gpopen = {
	"jcre/GpOpen",
	"java/lang/Object",
	{ GP "GlobalService", "uicc/services/highupdatearray/HighUpdateArrayBuilder" },
	7,
	6,
	m_open
};

static const struct jc_api_method m_http[] = {
	{ 1, 0, "requestHTTPAdministrationSession([BSS)V" },
	{ 2, 0, "requestAdministrationSession([BSS)V" },
};
const struct jc_hidden_def jc_hidden_gphttp = {
	"jcre/GpHttp", "java/lang/Object", { GP "HTTPAdministration", GP "AdministrationSession" }, 3, 2, m_http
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
	N(GP "GPSystem", "getCVM(B)Lorg/globalplatform/CVM;", gs_cvm),
	N(GP "GPSystem", "getService(Ljavacard/framework/AID;S)Lorg/globalplatform/GlobalService;", gs_service),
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
	N("jcre/GpReg", "registerService(S)V", re_register),
	N("jcre/GpReg", "deregisterService(S)V", re_deregister),
	{ "jcre/GpCvm", NULL, jc_no_new, 1, 0, 0 },
	N("jcre/GpCvm", "isActive()Z", cvm_active),
	N("jcre/GpCvm", "isSubmitted()Z", cvm_submitted),
	N("jcre/GpCvm", "isVerified()Z", cvm_verified),
	N("jcre/GpCvm", "isBlocked()Z", cvm_blocked),
	N("jcre/GpCvm", "getTriesRemaining()B", cvm_tries),
	N("jcre/GpCvm", "update([BSBB)Z", cvm_update),
	N("jcre/GpCvm", "resetState()Z", cvm_reset),
	N("jcre/GpCvm", "blockState()Z", cvm_block),
	N("jcre/GpCvm", "resetAndUnblockState()Z", cvm_unblock),
	N("jcre/GpCvm", "setTryLimit(B)Z", cvm_limit),
	N("jcre/GpCvm", "verify([BSBB)S", cvm_verify),
	{ "jcre/GpOpen", NULL, jc_no_new, 0, 0, 0 },
	N("jcre/GpOpen", "getServiceInterface(Lorg/globalplatform/GPRegistryEntry;S[BSS)Ljavacard/framework/Shareable;",
	  op_interface),
	N("jcre/GpOpen", "makeHighUpdateBooleanArray(S)[Z", hua_boolean),
	N("jcre/GpOpen", "makeHighUpdateByteArray(S)[B", hua_byte),
	N("jcre/GpOpen", "makeHighUpdateObjectArray(S)[Ljava/lang/Object;", hua_object),
	N("jcre/GpOpen", "makeHighUpdateShortArray(S)[S", hua_short),
	N("jcre/GpOpen", "getHighUpdateMinimumUpdateProperty()S", hua_property),
	{ "jcre/GpHttp", NULL, jc_no_new, 0, 0, 0 },
#ifndef CONFIG_DISABLE_SMS
	N("jcre/GpHttp", "requestHTTPAdministrationSession([BSS)V", http_request),
	N("jcre/GpHttp", "requestAdministrationSession([BSS)V", session_request),
#endif
	{ NULL, NULL, NULL, 0, 0, 0 },
};
