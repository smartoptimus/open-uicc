/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The CAT Runtime Environment (ETSI TS 102 241 6), see cat_re.h.
 *
 * Toolkit registry (file SS_TK_REGISTRY_FID, record n for record n of the
 * application registry), struct tk_record: the resources given by the
 * toolkit parameters of INSTALL (TS 102 226 8.2.1.3.2.2.1: priority, timers,
 * menu entries with position and identifier, channels, MSL, TARs), the
 * events the application is registered to, its menu entries, timers, its
 * poll interval request and the files of its file events.
 *
 * The Menu Entries' list (TS 102 241 6.7.1.1) is the order field of the
 * menu entries of all records, 1 for the first entry. Item identifiers
 * '01'..'7F' come from the installation, '80'..'FF' are given here.
 */

#include <assert.h>
#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "uicc_cat.h"
#include "applet.h"
#include "cat_re.h"
#include "context.h"
#include "fcp.h"
#include "bip.h"
#include "fs.h"
#include "proactive.h"
#include "sw.h"
#include "uicc_ins.h"
#include "uicc_lchan.h"

#define TK_USED 0x01
#define TK_MENU_MAX 4
#define TK_TEXT_MAX 20
#define TK_FILES_MAX 4
#define TK_TARS_MAX 3
#define TK_EVENTS_BYTES 17
#define TK_TIMERS 8
#define TK_CHANNELS 7
/* the toolkit applications kept in candidates at a time */
#define TK_INSTANCES_MAX 32

#define MENU_ENABLED 0x01
#define MENU_HELP 0x02

#define FILE_EXTERNAL 0x01
#define FILE_REMOTE 0x02

struct tk_menu {
	/* place in the Menu Entries' list, 0: no entry */
	uint8_t order;
	uint8_t id;
	uint8_t flags;
	uint8_t next_action;
	uint8_t text_len;
	uint8_t text[TK_TEXT_MAX];
} __attribute__((packed));

struct tk_file {
	/* FILE_EXTERNAL, FILE_REMOTE; 0: no file */
	uint8_t events;
	uint8_t aid_len;
	uint8_t aid[16];
	uint8_t path_len;
	uint8_t path[8];
} __attribute__((packed));

struct tk_record {
	uint8_t used;
	uint8_t priority;
	uint8_t max_timers;
	uint8_t max_text;
	uint8_t max_menus;
	uint8_t max_channels;
	/* installation order, the newest has the highest */
	uint8_t seq[2];
	/* poll interval asked for: unit, interval (0: none) */
	uint8_t poll[2];
	/* timers 1..8 allocated: bit n-1 */
	uint8_t timers;
	/* position and identifier of the menu entries, given at installation
	 * and taken by init_menu_entry() one after the other */
	uint8_t slots[TK_MENU_MAX][2];
	/* registered events: bit e for event e, bit 0 for
	 * EVENT_UNRECOGNIZED_ENVELOPE */
	uint8_t events[TK_EVENTS_BYTES];
	uint8_t msl;
	uint8_t tar_count;
	uint8_t tars[TK_TARS_MAX][3];
	struct tk_menu menu[TK_MENU_MAX];
	struct tk_file files[TK_FILES_MAX];
} __attribute__((packed));

_Static_assert(sizeof(struct tk_record) == SS_TK_RECORD_LEN, "toolkit record length");

/* Device identities (TS 102 223 8.7) */
#define DEV_KEYPAD 0x01
#define DEV_DISPLAY 0x02
#define DEV_UICC 0x81
#define DEV_TERMINAL 0x82
#define DEV_NETWORK 0x83

/* COMPREHENSION-TLV tags (TS 101 220 7.2) */
#define TAG_CMD_DETAILS 0x01
#define TAG_DEV_ID 0x02
#define TAG_RESULT 0x03
#define TAG_DURATION 0x04
#define TAG_ALPHA 0x05
#define TAG_ITEM 0x0F
#define TAG_ITEM_ID 0x10
#define TAG_FILE_LIST 0x12
#define TAG_HELP_REQUEST 0x15
#define TAG_NEXT_ACTION 0x18
#define TAG_ITEM_ICON_LIST 0x1F
#define TAG_ITEM_TEXT_ATTR_LIST 0x51
#define TAG_EVENT_LIST 0x19
/* Call control/Poll Interval Negotiation result (TS 102 223 8.97, tag
 * '11' of TS 101 220) and its values for the negotiation */
#define TAG_CC_RESULT 0x11
#define PIN_ACCEPTED 0x00
#define PIN_MODIFIED 0x02
#define TAG_TIMER_ID 0x24
#define TAG_AID 0x2F
#define TAG_CHANNEL_STATUS 0x38
#define TAG_FILE_UPDATE_INFO 0x3B
#define CR 0x80

/* BER-TLV tags of ENVELOPE (TS 101 220 7.2) */
#define BTAG_MENU_SELECTION 0xD3
#define BTAG_CALL_CONTROL 0xD4
#define BTAG_EVENT_DOWNLOAD 0xD6
#define BTAG_TIMER_EXPIRATION 0xD7
#define BTAG_TERMINAL_APPLICATIONS 0xDC
#define BTAG_MO_SM_CONTROL 0xD5

/* Type of command (TS 102 223 9.4) */
#define TOC_POLL_INTERVAL 0x03
#define TOC_POLLING_OFF 0x04
#define TOC_SET_UP_EVENT_LIST 0x05
#define TOC_SET_UP_MENU 0x25
#define TOC_TIMER_MANAGEMENT 0x27
#define TOC_OPEN_CHANNEL 0x40
#define TOC_CLOSE_CHANNEL 0x41
#define TOC_RECEIVE_DATA 0x42
#define TOC_SEND_DATA 0x43
#define TOC_DECLARE_SERVICE 0x47
/* Service record (TS 102 223 8.63) */
#define TAG_SERVICE_RECORD 0x41
#define DECLARE_DELETE 0x01
#define TOC_LSI_COMMAND 0x79

/* DF.TELECOM/EF.SUME (TS 102 222 7.1) */
#define DF_TELECOM_FID 0x7F10
#define EF_SUME_FID 0x6F54

/* Event list values (TS 102 223 8.25) and their toolkit events */
static const struct {
	uint8_t value;
	int16_t event;
} event_download[] = {
	{ 0x00, SS_TK_EVENT_EVENT_DOWNLOAD_MT_CALL },
	{ 0x01, SS_TK_EVENT_EVENT_DOWNLOAD_CALL_CONNECTED },
	{ 0x02, SS_TK_EVENT_EVENT_DOWNLOAD_CALL_DISCONNECTED },
	{ 0x03, SS_TK_EVENT_EVENT_DOWNLOAD_LOCATION_STATUS },
	{ 0x04, SS_TK_EVENT_EVENT_DOWNLOAD_USER_ACTIVITY },
	{ 0x05, SS_TK_EVENT_EVENT_DOWNLOAD_IDLE_SCREEN_AVAILABLE },
	{ 0x06, SS_TK_EVENT_EVENT_DOWNLOAD_CARD_READER_STATUS },
	{ 0x07, SS_TK_EVENT_EVENT_DOWNLOAD_LANGUAGE_SELECTION },
	{ 0x08, SS_TK_EVENT_EVENT_DOWNLOAD_BROWSER_TERMINATION },
	{ 0x09, SS_TK_EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE },
	{ 0x0A, SS_TK_EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS },
	{ 0x0B, SS_TK_EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE },
	{ 0x0C, SS_TK_EVENT_EVENT_DOWNLOAD_DISPLAY_PARAMETER_CHANGED },
	{ 0x0D, SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION },
	{ 0x0E, SS_TK_EVENT_EVENT_DOWNLOAD_NETWORK_SEARCH_MODE_CHANGE },
	{ 0x0F, SS_TK_EVENT_EVENT_DOWNLOAD_BROWSING_STATUS },
	{ 0x10, SS_TK_EVENT_EVENT_DOWNLOAD_FRAMES_INFORMATION_CHANGED },
	/* 3GPP TS 31.111 8.25 */
	{ 0x11, SS_TK_EVENT_EVENT_DOWNLOAD_IWLAN_ACCESS_STATUS },
	{ 0x12, SS_TK_EVENT_EVENT_DOWNLOAD_NETWORK_REJECTION },
	{ 0x13, SS_TK_EVENT_EVENT_DOWNLOAD_HCI_CONNECTIVITY },
	{ 0x14, SS_TK_EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE_MULTIPLE },
	{ 0x15, SS_TK_EVENT_EVENT_DOWNLOAD_CSG_CELL_SELECTION },
	{ 0x16, SS_TK_EVENT_EVENT_DOWNLOAD_CONTACTLESS_STATE_REQUEST },
	{ 0x17, SS_TK_EVENT_EVENT_DOWNLOAD_IMS_REGISTRATION },
	{ 0x18, SS_TK_EVENT_EVENT_DOWNLOAD_INCOMING_IMS_DATA },
	{ 0x1C, SS_TK_EVENT_POLL_INTERVAL_NEGOTIATION },
	{ 0x1D, SS_TK_EVENT_EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE },
	{ 0x1E, SS_TK_EVENT_EVENT_DOWNLOAD_CAG_CELL_SELECTION },
};

/* Handler availability */
#define AV_ENVELOPE 0x01
#define AV_ENV_RESPONSE 0x02
#define AV_PROACTIVE 0x04
#define AV_BUSY 0x08

struct ss_toolkit {
	struct ss_context *ctx;
	int idx;
	struct tk_record rec;
	bool rec_changed;
	int event;
	const uint8_t *aid;
	size_t aid_len;
	const uint8_t *env;
	size_t env_len;
	/* the APDU that takes an envelope response, NULL when the handler is
	 * not available (any more) */
	struct ss_apdu **rsp_apdu;
	bool proactive;
	const uint8_t *tr;
	size_t tr_len;
	bool tr_valid;
	/* _FORMATTED_ events: the application data */
	const uint8_t *secured;
	size_t secured_len;
	/* the AID of a handle of ss_tk_open() */
	uint8_t aid_buf[16];
	/* the BER tag of an unrecognized envelope */
	uint8_t env_tag;
};

/* ------------------------------------------------------------------------
 * The toolkit registry EF
 * ---------------------------------------------------------------------- */

static int reg_path(struct ss_list *path)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, SS_TK_REGISTRY_FID) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || !file->fcp_file_descr || file->fcp_file_descr->record_len != SS_TK_RECORD_LEN)
		return -1;
	return file->fcp_file_descr->number_of_records;
}

/* Record idx; false when there is none or it is free */
static bool rec_read(int idx, struct tk_record *rec)
{
	struct ss_list path;
	struct ss_buf *buf = NULL;
	int n = reg_path(&path);
	bool ok = false;

	if (n > 0 && idx >= 0 && idx < n)
		buf = ss_fs_read_file_record(&path, (size_t)idx + 1);
	if (buf && buf->len == sizeof(*rec)) {
		memcpy(rec, buf->data, sizeof(*rec));
		ok = rec->used == TK_USED;
	}
	ss_buf_free(buf);
	ss_path_reset(&path);
	return ok;
}

/* Write record idx; rec NULL frees it */
static int rec_write(int idx, const struct tk_record *rec)
{
	struct ss_list path;
	uint8_t raw[SS_TK_RECORD_LEN];
	int n = reg_path(&path), rc = -1;

	if (rec)
		memcpy(raw, rec, sizeof(raw));
	else
		memset(raw, 0xFF, sizeof(raw));
	if (n > 0 && idx >= 0 && idx < n)
		rc = ss_fs_write_file_record(&path, (size_t)idx + 1, raw, sizeof(raw)) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

static int rec_count(void)
{
	struct ss_list path;
	int n = reg_path(&path);

	ss_path_reset(&path);
	return n;
}

static unsigned int event_bit(int event)
{
	return event < 0 ? 0 : (unsigned int)event;
}

static bool event_valid(int event)
{
	return event == SS_TK_EVENT_UNRECOGNIZED_ENVELOPE || (event > 0 && event < TK_EVENTS_BYTES * 8);
}

static bool rec_event(const struct tk_record *rec, int event)
{
	unsigned int b = event_bit(event);

	return event_valid(event) && (rec->events[b / 8] >> (b % 8)) & 1;
}

static uint16_t rec_seq(const struct tk_record *rec)
{
	return (uint16_t)(rec->seq[0] << 8 | rec->seq[1]);
}

/* The context of the card: remote commands run on an inner context */
static struct ss_context *main_ctx(struct ss_context *ctx)
{
	return ctx && ctx->remote_parent ? ctx->remote_parent : ctx;
}

/* ------------------------------------------------------------------------
 * Applications
 * ---------------------------------------------------------------------- */

/* The module and AID of a toolkit application of record idx that can be
 * triggered: selectable, its module registered with process_toolkit() */
static const struct ss_applet_module *app_get(int idx, struct ss_applet_instance *inst)
{
#ifdef CONFIG_DISABLE_GP
	/* no applications without GlobalPlatform */
	(void)idx;
	(void)inst;
	return NULL;
#else
	const struct ss_applet_module *m;

	if (ss_applet_registry_read((unsigned int)idx, inst) != 1 || !ss_applet_instance_selectable(inst))
		return NULL;
	m = ss_applet_module_find(NULL, 0, inst->module_aid, inst->module_aid_len);
	if (!m || !m->ops->process_toolkit)
		return NULL;
	return m;
#endif
}

/* Comprehension tag without CR flag */
static uint8_t ctag(uint8_t t)
{
	return t & 0x7F;
}

bool ss_tk_find_tlv(const uint8_t *tlvs, size_t len, uint8_t tag, const uint8_t **value, size_t *value_len)
{
	size_t pos = 0, l;
	uint8_t t;

	while (tlvs && pos + 2 <= len) {
		t = tlvs[pos++];
		l = tlvs[pos++];
		if (l == 0x81) {
			if (pos >= len)
				return false;
			l = tlvs[pos++];
		} else if (l == 0x82) {
			/* a reassembled message (TS 31.130 6.2) */
			if (pos + 2 > len)
				return false;
			l = (size_t)tlvs[pos] << 8 | tlvs[pos + 1];
			pos += 2;
		} else if (l > 0x7F) {
			return false;
		}
		if (l > len - pos)
			return false;
		if (ctag(t) == ctag(tag)) {
			*value = tlvs + pos;
			*value_len = l;
			return true;
		}
		pos += l;
	}
	return false;
}

/* Put a COMPREHENSION-TLV; returns the new position, 0 when it does not
 * fit */
static size_t put_tlv(uint8_t *buf, size_t size, size_t pos, uint8_t tag, const uint8_t *v, size_t len)
{
	if (len > 0xFF || pos + 3 + len > size)
		return 0;
	buf[pos++] = tag;
	if (len > 0x7F)
		buf[pos++] = 0x81;
	buf[pos++] = (uint8_t)len;
	memcpy(buf + pos, v, len);
	return pos + len;
}

/* Candidates of a trigger: in the order of TS 102 241 6.1 (highest
 * priority first, then the newest) */
struct candidate {
	int idx;
	uint8_t priority;
	uint16_t seq;
};

static void sort_candidates(struct candidate *c, int n)
{
	int i, j;

	for (i = 1; i < n; i++) {
		struct candidate x = c[i];

		for (j = i - 1;
		     j >= 0 && (c[j].priority > x.priority || (c[j].priority == x.priority && c[j].seq < x.seq)); j--)
			c[j + 1] = c[j];
		c[j + 1] = x;
	}
}

typedef bool (*filter_fn)(const struct tk_record *rec, int idx, const void *arg);

/* Whether the proactive handler can be given now */
static bool proactive_free(struct ss_context *ctx)
{
	return ctx->proactive.enabled && ss_proactive_rts(ctx) && ctx->cat_re.cmd_owner < 0;
}

static void tk_finish(struct ss_toolkit *tk)
{
	if (tk->rec_changed && rec_write(tk->idx, &tk->rec) < 0)
		SS_LOGP(SPROACT, LERROR, "toolkit record %d not written\n", tk->idx);
	tk->rec_changed = false;
}

/* -------- service identifiers (EF A011) */

static bool svc_rec(int idx, uint8_t rec[SS_TK_SERVICES_LEN])
{
	struct ss_list path;
	struct ss_buf *buf = NULL;
	struct ss_file *file;
	bool ok = false;

	ss_fs_init(&path);
	if (ss_fs_select(&path, SS_TK_SERVICES_FID) == 0 && (file = ss_get_file_from_path(&path)) &&
	    file->fcp_file_descr && file->fcp_file_descr->record_len == SS_TK_SERVICES_LEN &&
	    idx < file->fcp_file_descr->number_of_records)
		buf = ss_fs_read_file_record(&path, (size_t)idx + 1);
	if (buf && buf->len == SS_TK_SERVICES_LEN) {
		memcpy(rec, buf->data, SS_TK_SERVICES_LEN);
		/* an erased record */
		if (rec[0] > SS_TK_SERVICES)
			rec[0] = rec[1] = 0;
		ok = true;
	}
	ss_buf_free(buf);
	ss_path_reset(&path);
	return ok;
}

static int svc_write(int idx, const uint8_t rec[SS_TK_SERVICES_LEN])
{
	struct ss_list path;
	int rc = -ENOENT;

	ss_fs_init(&path);
	if (ss_fs_select(&path, SS_TK_SERVICES_FID) == 0)
		rc = ss_fs_write_file_record(&path, (size_t)idx + 1, rec, SS_TK_SERVICES_LEN) < 0 ? -EIO : 0;
	ss_path_reset(&path);
	return rc;
}

/* Identifiers allocated to the application of record idx */
static uint8_t svc_allocated(int idx)
{
	uint8_t rec[SS_TK_SERVICES_LEN];

	return svc_rec(idx, rec) ? rec[1] : 0;
}

/* Identifiers allocated to any application */
static uint8_t svc_all(void)
{
	uint8_t all = 0;
	int i, n = rec_count();

	for (i = 0; i < n; i++)
		all |= svc_allocated(i);
	return all;
}

static struct tk_menu *menu_find(struct ss_toolkit *tk, uint8_t id);
static void menu_changed(struct ss_toolkit *tk);

/* -------- icons and text attributes of menu entries (EF A01D): for each
 * entry of the record, the icon list qualifier, the icon identifier (0:
 * none) and the text attribute ('FFFFFFFF': none) */

#define MX_ENTRY 6
#define MX_NONE 0xFF

static bool mx_rec(int idx, uint8_t rec[SS_TK_MENU_LEN])
{
	struct ss_list path;
	struct ss_buf *buf = NULL;
	struct ss_file *file;
	bool ok = false;

	ss_fs_init(&path);
	if (ss_fs_select(&path, SS_TK_MENU_FID) == 0 && (file = ss_get_file_from_path(&path)) && file->fcp_file_descr &&
	    file->fcp_file_descr->record_len == SS_TK_MENU_LEN && idx < file->fcp_file_descr->number_of_records)
		buf = ss_fs_read_file_record(&path, (size_t)idx + 1);
	if (buf && buf->len == SS_TK_MENU_LEN) {
		memcpy(rec, buf->data, SS_TK_MENU_LEN);
		ok = true;
	}
	ss_buf_free(buf);
	ss_path_reset(&path);
	return ok;
}

static int mx_write(int idx, const uint8_t rec[SS_TK_MENU_LEN])
{
	struct ss_list path;
	int rc = -ENOENT;

	ss_fs_init(&path);
	if (ss_fs_select(&path, SS_TK_MENU_FID) == 0)
		rc = ss_fs_write_file_record(&path, (size_t)idx + 1, rec, SS_TK_MENU_LEN) < 0 ? -EIO : 0;
	ss_path_reset(&path);
	return rc;
}

static void mx_clear(int idx)
{
	uint8_t rec[SS_TK_MENU_LEN];

	memset(rec, MX_NONE, sizeof(rec));
	mx_write(idx, rec);
}

/* the icon (0: none) and text attribute (false: none) of entry j */
static uint8_t mx_get(const uint8_t *rec, unsigned int j, uint8_t *qualifier, uint8_t attr[4], bool *has_attr)
{
	const uint8_t *e = rec + j * MX_ENTRY;
	uint8_t icon = e[1] == MX_NONE && e[0] == MX_NONE ? 0 : e[1];

	*qualifier = e[0] == MX_NONE ? 0 : e[0];
	memcpy(attr, e + 2, 4);
	*has_attr = memcmp(attr, "\xFF\xFF\xFF\xFF", 4) != 0;
	return icon;
}

static int mx_set(struct ss_toolkit *tk, uint8_t id, const uint8_t *icon, const uint8_t *attr)
{
	struct tk_menu *m = menu_find(tk, id);
	uint8_t rec[SS_TK_MENU_LEN], *e;

	if (!m)
		return -ENOENT;
	/* without the EF there are no icons nor text attributes */
	if (!mx_rec(tk->idx, rec))
		return 0;
	e = rec + (m - tk->rec.menu) * MX_ENTRY;
	if (icon)
		memcpy(e, icon, 2);
	if (attr)
		memcpy(e + 2, attr, 4);
	if (mx_write(tk->idx, rec) < 0)
		return -EIO;
	menu_changed(tk);
	return 0;
}

int ss_tk_set_menu_icon(struct ss_toolkit *tk, uint8_t id, uint8_t qualifier, uint8_t icon)
{
	uint8_t v[2] = { qualifier, icon };

	return mx_set(tk, id, v, NULL);
}

int ss_tk_set_menu_text_attribute(struct ss_toolkit *tk, uint8_t id, const uint8_t attr[4])
{
	return mx_set(tk, id, NULL, attr);
}

int ss_tk_allocate_service_identifier(struct ss_toolkit *tk)
{
	uint8_t rec[SS_TK_SERVICES_LEN], all = svc_all();
	unsigned int i, mine = 0;

	if (!svc_rec(tk->idx, rec))
		return -ENOSPC;
	for (i = 0; i < SS_TK_SERVICES; i++)
		mine += (rec[1] >> i) & 1;
	if (mine >= rec[0])
		return -ENOSPC;
	for (i = 0; i < SS_TK_SERVICES; i++) {
		if (!(all & (1u << i))) {
			rec[1] |= (uint8_t)(1u << i);
			return svc_write(tk->idx, rec) < 0 ? -ENOSPC : (int)i;
		}
	}
	return -ENOSPC;
}

int ss_tk_release_service_identifier(struct ss_toolkit *tk, uint8_t id)
{
	struct ss_context *ctx = main_ctx(tk->ctx);
	uint8_t rec[SS_TK_SERVICES_LEN];

	if (id >= SS_TK_SERVICES || !svc_rec(tk->idx, rec) || !(rec[1] & (1u << id)))
		return -EINVAL;
	rec[1] &= (uint8_t) ~(1u << id);
	if (ctx && ctx->cat_re.service_owner[id] == tk->idx + 1) {
		ctx->cat_re.service_owner[id] = 0;
		ctx->cat_re.events_dirty = true;
	}
	return svc_write(tk->idx, rec) < 0 ? -EIO : 0;
}

/* Call one application */
static uint16_t call_app(struct ss_toolkit *tk)
{
	struct ss_applet_instance inst;
	const struct ss_applet_module *m = app_get(tk->idx, &inst);
	struct ss_context *prev;
	uint16_t sw;

	/* the registration at installation also before the application is
	 * selectable */
#ifndef CONFIG_DISABLE_GP
	if (!m && tk->event == 0 && ss_applet_registry_read((unsigned int)tk->idx, &inst) == 1) {
		m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
		if (m && !m->ops->process_toolkit)
			m = NULL;
	}
#endif
	if (!m)
		return SS_SW_OK;
	tk->aid = inst.aid;
	tk->aid_len = inst.aid_len;
	SS_LOGP(SPROACT, LDEBUG, "toolkit event %d for %s\n", tk->event, ss_hexdump(inst.aid, inst.aid_len));
	prev = ss_applet_ctx_set(main_ctx(tk->ctx));
	sw = m->ops->process_toolkit(inst.aid, inst.aid_len, tk);
	ss_applet_ctx_set(prev);
	tk_finish(tk);
	tk->aid = NULL;
	tk->aid_len = 0;
	return sw;
}

/* Keep the candidates c[0..n-1] to be triggered when the application
 * that waits has finished; false when they cannot be kept */
static bool defer_rest(struct ss_context *ctx, int event, const uint8_t *env, size_t env_len, unsigned int avail,
		       const struct candidate *c, int n)
{
	struct ss_cat_re *re = &ctx->cat_re;
	int i;

	if (re->defer.on || n > SS_CAT_RE_DEFER_MAX || env_len > sizeof(re->defer.env) ||
	    re->secured_len > sizeof(re->defer.secured))
		return false;
	re->defer.on = true;
	re->defer.event = event;
	/* the response to the ENVELOPE is over */
	re->defer.avail = avail & ~(unsigned int)(AV_ENV_RESPONSE | AV_BUSY);
	re->defer.env_tag = re->env_tag;
	re->defer.env_len = env ? env_len : 0;
	if (env && env_len)
		memcpy(re->defer.env, env, env_len);
	re->defer.secured_len = re->secured ? re->secured_len : 0;
	if (re->defer.secured_len)
		memcpy(re->defer.secured, re->secured, re->defer.secured_len);
	for (i = 0; i < n; i++)
		re->defer.idx[i] = (uint8_t)c[i].idx;
	re->defer.n = (uint8_t)n;
	re->defer.next = 0;
	return true;
}

/* The applications kept by defer_rest(), while none waits */
static void run_deferred(struct ss_context *ctx)
{
	struct ss_cat_re *re = &ctx->cat_re;
	struct ss_toolkit tk;
	bool was_busy = re->busy;

	if (!re->defer.on || re->busy)
		return;
	re->busy = true;
	while (re->defer.next < re->defer.n && re->cmd_owner < 0) {
		struct ss_apdu *none = NULL;

		memset(&tk, 0, sizeof(tk));
		tk.ctx = ctx;
		tk.idx = re->defer.idx[re->defer.next++];
		tk.event = re->defer.event;
		if (re->defer.avail & AV_ENVELOPE) {
			tk.env = re->defer.env;
			tk.env_len = re->defer.env_len;
			tk.env_tag = re->defer.env_tag;
		}
		tk.rsp_apdu = &none;
		tk.secured = re->defer.secured_len ? re->defer.secured : NULL;
		tk.secured_len = re->defer.secured_len;
		tk.proactive = (re->defer.avail & AV_PROACTIVE) && proactive_free(ctx);
		if (!rec_read(tk.idx, &tk.rec))
			continue;
		call_app(&tk);
	}
	if (re->defer.next >= re->defer.n)
		memset(&re->defer, 0, sizeof(re->defer));
	re->busy = was_busy;
}

/* Trigger the applications registered to event that pass filter.
 * Returns the number triggered; *busy when the only one asked for
 * REPLY_BUSY and the event allows it. */
static int trigger(struct ss_context *ctx, int event, const uint8_t *env, size_t env_len, unsigned int avail,
		   filter_fn filter, const void *arg, struct ss_apdu *apdu, bool *busy)
{
	struct candidate c[TK_INSTANCES_MAX];
	struct ss_applet_instance inst;
	struct ss_toolkit tk;
	struct tk_record rec;
	struct ss_apdu *rsp_apdu = (avail & AV_ENV_RESPONSE) ? apdu : NULL;
	int n = 0, i, count = rec_count();
	uint16_t sw = SS_SW_OK;
	bool was_busy = ctx->cat_re.busy;

	if (busy)
		*busy = false;
	for (i = 0; i < count && n < (int)SS_ARRAY_SIZE(c); i++) {
		/* menu entries and timers are registrations of their own */
		if (!rec_read(i, &rec) || !app_get(i, &inst))
			continue;
		if (!rec_event(&rec, event) && event != SS_TK_EVENT_MENU_SELECTION &&
		    event != SS_TK_EVENT_MENU_SELECTION_HELP_REQUEST && event != SS_TK_EVENT_TIMER_EXPIRATION &&
		    event != SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION)
			continue;
		if (filter && !filter(&rec, i, arg))
			continue;
		c[n].idx = i;
		c[n].priority = rec.priority;
		c[n].seq = rec_seq(&rec);
		n++;
	}
	sort_candidates(c, n);

	ctx->cat_re.busy = true;
	for (i = 0; i < n; i++) {
		/* the one triggered waits for its TERMINAL RESPONSE: the others
		 * after it */
		if (i > 0 && (avail & AV_PROACTIVE) && ctx->cat_re.cmd_owner >= 0 &&
		    defer_rest(ctx, event, env, env_len, avail, c + i, n - i))
			break;
		memset(&tk, 0, sizeof(tk));
		tk.ctx = ctx;
		tk.idx = c[i].idx;
		tk.event = event;
		if (avail & AV_ENVELOPE) {
			tk.env = env;
			tk.env_len = env_len;
			tk.env_tag = ctx->cat_re.env_tag;
		}
		tk.rsp_apdu = &rsp_apdu;
		tk.secured = ctx->cat_re.secured;
		tk.secured_len = ctx->cat_re.secured_len;
		tk.proactive = (avail & AV_PROACTIVE) && proactive_free(ctx);
		if (!rec_read(tk.idx, &tk.rec))
			continue;
		sw = call_app(&tk);
	}
	ctx->cat_re.busy = was_busy;
	if (busy && n == 1 && (avail & AV_BUSY) && sw == SS_TK_REPLY_BUSY)
		*busy = true;
	return n;
}

/* ------------------------------------------------------------------------
 * The API of toolkit.h
 * ---------------------------------------------------------------------- */

int ss_tk_event(const struct ss_toolkit *tk)
{
	return tk->event;
}

static bool event_download_value(int event, uint8_t *value)
{
	size_t i;

	for (i = 0; i < SS_ARRAY_SIZE(event_download); i++) {
		if (event_download[i].event == event) {
			*value = event_download[i].value;
			return true;
		}
	}
	return false;
}

/* A registration that changes what the terminal has to be told */
static void registration_changed(struct ss_toolkit *tk, int event)
{
	struct ss_context *ctx = main_ctx(tk->ctx);
	uint8_t v;

	if (!ctx)
		return;
	if (event_download_value(event, &v))
		ctx->cat_re.events_dirty = true;
	if (event == SS_TK_EVENT_STATUS_COMMAND)
		ctx->cat_re.poll_dirty = true;
}

/* The events of TS 102 241 table 1 and TS 31.130 table 1 */
static bool event_defined(int event)
{
	switch (event) {
	case SS_TK_EVENT_UNRECOGNIZED_ENVELOPE:
	case SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE:
	case SS_TK_EVENT_EXTERNAL_FILE_UPDATE:
	case SS_TK_EVENT_REMOTE_FILE_UPDATE:
	case SS_TK_EVENT_APPLICATION_DESELECT:
	case SS_TK_EVENT_FIRST_COMMAND_AFTER_ATR:
	case SS_TK_EVENT_EVENT_DOWNLOAD_ACCESS_TECHNOLOGY_CHANGE_MULTIPLE:
	case SS_TK_EVENT_MEMORY_FAILURE:
	case SS_TK_EVENT_TERMINAL_APPLICATIONS:
	case SS_TK_EVENT_TERMINAL_CAPABILITY:
		return true;
	default:
		/* 1 to 37 (TS 102 241 table 1, TS 31.130 table 1), the 3GPP
		 * events 118 to 122 */
		return (event >= SS_TK_EVENT_PROFILE_DOWNLOAD &&
			event <= SS_TK_EVENT_EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE) ||
		       (event >= SS_TK_EVENT_EVENT_DOWNLOAD_CAG_CELL_SELECTION &&
			event <= SS_TK_EVENT_UNFORMATTED_USSD);
	}
}

int ss_tk_set_event(struct ss_toolkit *tk, int event)
{
	unsigned int b = event_bit(event);

	if (!event_valid(event))
		return -EINVAL;
	if (!event_defined(event))
		return -ENOTSUP;
	/* events registered by the CAT RE itself, or not supported */
	if (event == SS_TK_EVENT_MEMORY_FAILURE)
		return -ENOTSUP;
	if (event == SS_TK_EVENT_TIMER_EXPIRATION || event == SS_TK_EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE ||
	    event == SS_TK_EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS ||
	    event == SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION || event == SS_TK_EVENT_MENU_SELECTION ||
	    event == SS_TK_EVENT_MENU_SELECTION_HELP_REQUEST || event == SS_TK_EVENT_EXTERNAL_FILE_UPDATE ||
	    event == SS_TK_EVENT_REMOTE_FILE_UPDATE)
		return -EPERM;
	/* the formatted events need a TAR (TS 31.130 6.3) */
	if ((event == SS_TK_EVENT_FORMATTED_SMS_PP_ENV || event == SS_TK_EVENT_FORMATTED_SMS_PP_UPD ||
	     event == SS_TK_EVENT_FORMATTED_SMS_CB || event == SS_TK_EVENT_FORMATTED_USSD) &&
	    tk->rec.tar_count == 0)
		return -ENOENT;
	/* only one application for call control (TS 102 241 6.2) and MO
	 * short message control (TS 31.130 6.2) */
	if (event == SS_TK_EVENT_CALL_CONTROL_BY_NAA || event == SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA) {
		struct tk_record other;
		int i, n = rec_count();

		for (i = 0; i < n; i++) {
			if (i != tk->idx && rec_read(i, &other) && rec_event(&other, event))
				return -EBUSY;
		}
	}
	if (rec_event(&tk->rec, event))
		return 0;
	tk->rec.events[b / 8] |= (uint8_t)(1 << (b % 8));
	tk->rec_changed = true;
	registration_changed(tk, event);
	return 0;
}

int ss_tk_clear_event(struct ss_toolkit *tk, int event)
{
	unsigned int b = event_bit(event);
	unsigned int i;

	if (!event_valid(event))
		return -EINVAL;
	if (event == SS_TK_EVENT_EXTERNAL_FILE_UPDATE || event == SS_TK_EVENT_REMOTE_FILE_UPDATE) {
		uint8_t f = event == SS_TK_EVENT_EXTERNAL_FILE_UPDATE ? FILE_EXTERNAL : FILE_REMOTE;

		for (i = 0; i < TK_FILES_MAX; i++)
			tk->rec.files[i].events &= (uint8_t)~f;
	}
	if (!rec_event(&tk->rec, event))
		return 0;
	tk->rec.events[b / 8] &= (uint8_t) ~(1 << (b % 8));
	tk->rec_changed = true;
	registration_changed(tk, event);
	return 0;
}

bool ss_tk_is_event_set(const struct ss_toolkit *tk, int event)
{
	return rec_event(&tk->rec, event);
}

static void set_bit(struct tk_record *rec, int event, bool on)
{
	unsigned int b = event_bit(event);

	if (on)
		rec->events[b / 8] |= (uint8_t)(1 << (b % 8));
	else
		rec->events[b / 8] &= (uint8_t) ~(1 << (b % 8));
}

/* -------- menu entries */

/* Number of entries in the Menu Entries' list and whether an identifier is
 * used, over all records but the one in tk (taken from tk) */
static unsigned int menu_scan(const struct ss_toolkit *tk, uint8_t id, bool *id_used)
{
	struct tk_record rec;
	unsigned int count = 0, j;
	int i, n = rec_count();

	*id_used = false;
	for (i = 0; i < n; i++) {
		const struct tk_record *r = &rec;

		if (i == tk->idx)
			r = &tk->rec;
		else if (!rec_read(i, &rec))
			continue;
		for (j = 0; j < TK_MENU_MAX; j++) {
			if (!r->menu[j].order)
				continue;
			count++;
			if (id && r->menu[j].id == id)
				*id_used = true;
		}
	}
	return count;
}

/* Move the entries of the list from order 'from' on by delta, in all
 * records but tk's (tk's are moved in tk->rec) */
static int menu_shift(struct ss_toolkit *tk, uint8_t from, int delta)
{
	struct tk_record rec;
	unsigned int j;
	int i, n = rec_count();
	bool changed;

	for (i = 0; i < n; i++) {
		struct tk_record *r = &rec;

		if (i == tk->idx)
			r = &tk->rec;
		else if (!rec_read(i, &rec))
			continue;
		changed = false;
		for (j = 0; j < TK_MENU_MAX; j++) {
			if (r->menu[j].order && r->menu[j].order >= from) {
				r->menu[j].order = (uint8_t)(r->menu[j].order + delta);
				changed = true;
			}
		}
		if (!changed)
			continue;
		if (i == tk->idx)
			tk->rec_changed = true;
		else if (rec_write(i, &rec) < 0)
			return -EIO;
	}
	return 0;
}

static void menu_changed(struct ss_toolkit *tk)
{
	struct ss_context *ctx = main_ctx(tk->ctx);

	tk->rec_changed = true;
	if (ctx)
		ctx->cat_re.menu_dirty = true;
}

static struct tk_menu *menu_find(struct ss_toolkit *tk, uint8_t id)
{
	unsigned int j;

	for (j = 0; j < TK_MENU_MAX; j++) {
		if (tk->rec.menu[j].order && tk->rec.menu[j].id == id)
			return &tk->rec.menu[j];
	}
	return NULL;
}

int ss_tk_init_menu_entry(struct ss_toolkit *tk, const uint8_t *text, size_t len, uint8_t next_action, bool help)
{
	unsigned int j, slot, count;
	uint8_t pos, id;
	bool used, tx;
	int rc;

	if (len > tk->rec.max_text || len > TK_TEXT_MAX || (len && !text))
		return -EINVAL;
	/* the next position and identifier given at installation */
	for (slot = 0; slot < tk->rec.max_menus && slot < TK_MENU_MAX; slot++) {
		if (tk->rec.slots[slot][0] != 0xFF || tk->rec.slots[slot][1] != 0xFF)
			break;
	}
	for (j = 0; j < TK_MENU_MAX && tk->rec.menu[j].order; j++)
		;
	if (slot >= tk->rec.max_menus || slot >= TK_MENU_MAX || j >= TK_MENU_MAX)
		return -ENOSPC;
	pos = tk->rec.slots[slot][0];
	id = tk->rec.slots[slot][1];

	if (id) {
		menu_scan(tk, id, &used);
		if (used)
			return -EEXIST;
	} else {
		/* the first free identifier of '80'..'FF' */
		for (rc = 0x80; rc <= 0xFF; rc++) {
			menu_scan(tk, (uint8_t)rc, &used);
			if (!used)
				break;
		}
		if (rc > 0xFF)
			return -ENOSPC;
		id = (uint8_t)rc;
	}
	count = menu_scan(tk, 0, &used);
	if (pos == 0 || pos > count)
		pos = (uint8_t)(count + 1);

	tx = !ss_storage_in_transaction() && ss_storage_begin() == 0;
	rc = menu_shift(tk, pos, 1);
	if (rc < 0) {
		if (tx)
			ss_storage_abort();
		return rc;
	}
	tk->rec.menu[j].order = pos;
	tk->rec.menu[j].id = id;
	tk->rec.menu[j].flags = (uint8_t)(MENU_ENABLED | (help ? MENU_HELP : 0));
	tk->rec.menu[j].next_action = next_action;
	tk->rec.menu[j].text_len = (uint8_t)len;
	memset(tk->rec.menu[j].text, 0xFF, TK_TEXT_MAX);
	if (len)
		memcpy(tk->rec.menu[j].text, text, len);
	tk->rec.slots[slot][0] = 0xFF;
	tk->rec.slots[slot][1] = 0xFF;
	menu_changed(tk);
	tk_finish(tk);
	if (tx)
		ss_storage_commit();
	return id;
}

int ss_tk_change_menu_entry(struct ss_toolkit *tk, uint8_t id, const uint8_t *text, size_t len, uint8_t next_action,
			    bool help)
{
	struct tk_menu *m = menu_find(tk, id);

	if (!m)
		return -ENOENT;
	if (len > tk->rec.max_text || len > TK_TEXT_MAX || (len && !text))
		return -EINVAL;
	m->text_len = (uint8_t)len;
	memset(m->text, 0xFF, TK_TEXT_MAX);
	if (len)
		memcpy(m->text, text, len);
	m->next_action = next_action;
	m->flags = (uint8_t)((m->flags & MENU_ENABLED) | (help ? MENU_HELP : 0));
	menu_changed(tk);
	return 0;
}

static int menu_enable(struct ss_toolkit *tk, uint8_t id, bool on)
{
	struct tk_menu *m = menu_find(tk, id);

	if (!m)
		return -ENOENT;
	if (!!(m->flags & MENU_ENABLED) == on)
		return 0;
	m->flags = (uint8_t)(on ? m->flags | MENU_ENABLED : m->flags & ~MENU_ENABLED);
	menu_changed(tk);
	return 0;
}

bool ss_tk_has_menu_entry(struct ss_toolkit *tk, uint8_t id)
{
	return menu_find(tk, id) != NULL;
}

int ss_tk_enable_menu_entry(struct ss_toolkit *tk, uint8_t id)
{
	return menu_enable(tk, id, true);
}

int ss_tk_disable_menu_entry(struct ss_toolkit *tk, uint8_t id)
{
	return menu_enable(tk, id, false);
}

/* -------- timers */

/* Timers allocated to other applications */
static uint8_t timers_used(const struct ss_toolkit *tk)
{
	struct tk_record rec;
	uint8_t used = tk->rec.timers;
	int i, n = rec_count();

	for (i = 0; i < n; i++) {
		if (i != tk->idx && rec_read(i, &rec))
			used |= rec.timers;
	}
	return used;
}

static unsigned int bits(uint8_t v)
{
	unsigned int n = 0;

	for (; v; v &= (uint8_t)(v - 1))
		n++;
	return n;
}

/* A timer for the card itself (bip.c): the highest one no application
 * has, 0 for none */
uint8_t ss_cat_re_free_timer(struct ss_context *ctx)
{
	struct tk_record rec;
	uint8_t used = 0;
	int i, n = rec_count(), t;

	for (i = 0; i < n; i++) {
		if (rec_read(i, &rec))
			used |= rec.timers;
	}
#ifndef CONFIG_DISABLE_SMS
	/* nor those of the card's other BIP session */
	used |= ss_bip_timers(ctx);
#else
	(void)ctx;
#endif
	for (t = TK_TIMERS - 1; t >= 0; t--) {
		if (!(used & (1 << t)))
			return (uint8_t)(t + 1);
	}
	return 0;
}

int ss_tk_allocate_timer(struct ss_toolkit *tk)
{
	uint8_t used = timers_used(tk);
	unsigned int t;

#ifndef CONFIG_DISABLE_SMS
	/* not the one the card uses */
	if (tk->ctx)
		used |= ss_bip_timers(tk->ctx);
#endif
	if (bits(tk->rec.timers) >= tk->rec.max_timers)
		return -ENOSPC;
	for (t = 0; t < TK_TIMERS; t++) {
		if (!(used & (1 << t))) {
			tk->rec.timers |= (uint8_t)(1 << t);
			set_bit(&tk->rec, SS_TK_EVENT_TIMER_EXPIRATION, true);
			tk->rec_changed = true;
			return (int)t + 1;
		}
	}
	return -ENOSPC;
}

int ss_tk_release_timer(struct ss_toolkit *tk, uint8_t timer)
{
	if (timer < 1 || timer > TK_TIMERS || !(tk->rec.timers & (1 << (timer - 1))))
		return -EINVAL;
	tk->rec.timers &= (uint8_t) ~(1 << (timer - 1));
	if (!tk->rec.timers)
		set_bit(&tk->rec, SS_TK_EVENT_TIMER_EXPIRATION, false);
	tk->rec_changed = true;
	return 0;
}

/* -------- poll interval */

/* A duration in tenths of seconds */
static unsigned int tenths(uint8_t unit, uint8_t interval)
{
	return unit == 0 ? interval * 600u : unit == 1 ? interval * 10u : interval;
}

int ss_tk_request_poll_interval(struct ss_toolkit *tk, uint8_t unit, uint8_t interval)
{
	struct ss_context *ctx = main_ctx(tk->ctx);

	if (unit > 2)
		return -EINVAL;
	tk->rec.poll[0] = interval ? unit : 0;
	tk->rec.poll[1] = interval;
	tk->rec_changed = true;
	if (ctx)
		ctx->cat_re.poll_dirty = true;
	return 0;
}

/* The system poll interval: the shortest asked for by the applications
 * registered to EVENT_STATUS_COMMAND (TS 102 241 6.7.1.3) */
static bool system_poll(uint8_t *unit, uint8_t *interval)
{
	struct ss_applet_instance inst;
	struct tk_record rec;
	unsigned int best = 0;
	int i, n = rec_count();

	for (i = 0; i < n; i++) {
		if (!rec_read(i, &rec) || !rec.poll[1] || !rec_event(&rec, SS_TK_EVENT_STATUS_COMMAND) ||
		    !app_get(i, &inst))
			continue;
		if (!best || tenths(rec.poll[0], rec.poll[1]) < best) {
			best = tenths(rec.poll[0], rec.poll[1]);
			*unit = rec.poll[0];
			*interval = rec.poll[1];
		}
	}
	return best != 0;
}

int ss_tk_get_poll_interval(const struct ss_toolkit *tk, uint8_t *unit, uint8_t *interval)
{
	(void)tk;
	return system_poll(unit, interval) ? 0 : -ENOENT;
}

/* -------- file events */

static int file_event_flag(int event)
{
	if (event == SS_TK_EVENT_EXTERNAL_FILE_UPDATE)
		return FILE_EXTERNAL;
	if (event == SS_TK_EVENT_REMOTE_FILE_UPDATE)
		return FILE_REMOTE;
	return 0;
}

static bool file_match(const struct tk_file *f, const uint8_t *aid, size_t aid_len, const uint8_t *path,
		       size_t path_len)
{
	return f->aid_len == aid_len && (!aid_len || memcmp(f->aid, aid, aid_len) == 0) && f->path_len == path_len &&
	       memcmp(f->path, path, path_len) == 0;
}

int ss_tk_register_file_event(struct ss_toolkit *tk, int event, const uint8_t *aid, size_t aid_len, const uint8_t *path,
			      size_t path_len)
{
	int flag = file_event_flag(event);
	unsigned int i, free_i = TK_FILES_MAX;

	if (!flag || aid_len > 16 || path_len < 2 || path_len > 8 || path_len % 2 || (aid_len && !aid))
		return -EINVAL;
	/* the path starts at the MF, or at the ADF of the AID */
	if ((aid_len ? 0x7FFF : 0x3F00) != (path[0] << 8 | path[1]))
		return -EINVAL;
	for (i = 0; i < TK_FILES_MAX; i++) {
		struct tk_file *f = &tk->rec.files[i];

		if (f->events && file_match(f, aid, aid_len, path, path_len)) {
			f->events |= (uint8_t)flag;
			break;
		}
		if (!f->events && free_i == TK_FILES_MAX)
			free_i = i;
	}
	if (i == TK_FILES_MAX) {
		struct tk_file *f;

		if (free_i == TK_FILES_MAX)
			return -ENOSPC;
		f = &tk->rec.files[free_i];
		memset(f, 0, sizeof(*f));
		f->events = (uint8_t)flag;
		f->aid_len = (uint8_t)aid_len;
		if (aid_len)
			memcpy(f->aid, aid, aid_len);
		f->path_len = (uint8_t)path_len;
		memcpy(f->path, path, path_len);
	}
	set_bit(&tk->rec, event, true);
	tk->rec_changed = true;
	return 0;
}

int ss_tk_deregister_file_event(struct ss_toolkit *tk, int event, const uint8_t *aid, size_t aid_len,
				const uint8_t *path, size_t path_len)
{
	int flag = file_event_flag(event);
	unsigned int i;
	bool any = false;

	if (!flag)
		return -EINVAL;
	for (i = 0; i < TK_FILES_MAX; i++) {
		struct tk_file *f = &tk->rec.files[i];

		if (f->events && file_match(f, aid, aid_len, path, path_len)) {
			f->events &= (uint8_t)~flag;
			tk->rec_changed = true;
		}
		if (f->events & flag)
			any = true;
	}
	if (!any)
		set_bit(&tk->rec, event, false);
	return 0;
}

/* -------- handlers */

int ss_tk_envelope(const struct ss_toolkit *tk, const uint8_t **tlvs, size_t *len)
{
	if (!tk->env)
		return -EBUSY;
	*tlvs = tk->env;
	*len = tk->env_len;
	return 0;
}

const uint8_t *ss_tk_terminal_profile(size_t *len)
{
	struct ss_context *ctx = main_ctx(ss_applet_ctx());

	*len = 0;
	if (!ctx || !ctx->proactive.enabled)
		return NULL;
	*len = sizeof(ctx->proactive.term_profile);
	return ctx->proactive.term_profile;
}

const uint8_t *ss_tk_terminal_capability(size_t *len)
{
	struct ss_context *ctx = main_ctx(ss_applet_ctx());

	*len = 0;
	if (!ctx || !ctx->term_cap.present)
		return NULL;
	*len = ctx->term_cap.tmpl_len;
	return ctx->term_cap.tmpl;
}

uint8_t ss_tk_envelope_tag(const struct ss_toolkit *tk)
{
	switch (tk->event) {
	case SS_TK_EVENT_MENU_SELECTION:
	case SS_TK_EVENT_MENU_SELECTION_HELP_REQUEST:
		return 0xD3;
	case SS_TK_EVENT_CALL_CONTROL_BY_NAA:
		return 0xD4;
	case SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA:
		return 0xD5;
	case SS_TK_EVENT_TIMER_EXPIRATION:
		return 0xD7;
	case SS_TK_EVENT_FORMATTED_SMS_PP_ENV:
	case SS_TK_EVENT_FORMATTED_SMS_PP_UPD:
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV:
	case SS_TK_EVENT_UNFORMATTED_SMS_PP_UPD:
		return 0xD1;
	case SS_TK_EVENT_FORMATTED_SMS_CB:
	case SS_TK_EVENT_UNFORMATTED_SMS_CB:
		return 0xD2;
	case SS_TK_EVENT_FORMATTED_USSD:
	case SS_TK_EVENT_UNFORMATTED_USSD:
		/* USSD download (TS 31.111 9.1) */
		return 0xD9;
	case SS_TK_EVENT_EXTERNAL_FILE_UPDATE:
	case SS_TK_EVENT_REMOTE_FILE_UPDATE:
	case SS_TK_EVENT_APPLICATION_DESELECT:
		/* intra-UICC communication (TS 101 220 7.2) */
		return 0xD8;
	case SS_TK_EVENT_TERMINAL_APPLICATIONS:
		return 0xDC;
	case SS_TK_EVENT_UNRECOGNIZED_ENVELOPE:
		return tk->env_tag;
	default:
		return 0xD6;
	}
}

int ss_tk_post(struct ss_toolkit *tk, const uint8_t *tlvs, size_t len, bool success)
{
	struct ss_apdu *apdu = tk->rsp_apdu ? *tk->rsp_apdu : NULL;

	if (!apdu)
		return -EBUSY;
	if (len > sizeof(apdu->rsp) || (len && !tlvs))
		return -EINVAL;
	memcpy(apdu->rsp, tlvs, len);
	apdu->rsp_len = len;
	/* the boolean means nothing for call control (TS 102 241 6.5) and
	 * MO short message control (TS 31.130 6.5) */
	if (tk->event == SS_TK_EVENT_CALL_CONTROL_BY_NAA || tk->event == SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA)
		success = true;
	apdu->sw = success ? SS_SW_OK : SS_SW_WARN_UNCHANGED;
	/* no longer available, for this and the other applications */
	*tk->rsp_apdu = NULL;
	return 0;
}

int ss_tk_secured_data(const struct ss_toolkit *tk, const uint8_t **data, size_t *len)
{
	if (!tk->secured)
		return -EBUSY;
	*data = tk->secured;
	*len = tk->secured_len;
	return 0;
}

bool ss_tk_pha_prioritized(const struct ss_toolkit *tk)
{
	struct ss_applet_instance inst;
	struct tk_record rec;
	int i, n = rec_count();

	for (i = 0; i < n; i++) {
		if (i == tk->idx || !rec_read(i, &rec) || !rec_event(&rec, SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE) ||
		    !app_get(i, &inst))
			continue;
		/* a lower value is a higher priority (TS 102 226 8.2.1.3.2.2.1) */
		if (rec.priority <= tk->rec.priority)
			return true;
	}
	return false;
}

bool ss_tk_post_available(const struct ss_toolkit *tk)
{
	return tk->rsp_apdu && *tk->rsp_apdu;
}

bool ss_tk_proactive_available(const struct ss_toolkit *tk)
{
	return tk->proactive && proactive_free(tk->ctx);
}

static void term_resp(struct ss_context *ctx, uint8_t *data, uint8_t len);

/* The channel of a SEND DATA, RECEIVE DATA or CLOSE CHANNEL: the
 * destination of the device identities ('21'..'27') */
static int command_channel(const uint8_t *tlvs, size_t len)
{
	const uint8_t *v;
	size_t l;

	if (!ss_tk_find_tlv(tlvs, len, TAG_DEV_ID, &v, &l) || l != 2 || v[1] < 0x21 || v[1] > 0x27)
		return -1;
	return v[1] - 0x20;
}

int ss_tk_send(struct ss_toolkit *tk, const uint8_t *tlvs, size_t len, ss_tk_response_cb cb)
{
	struct ss_context *ctx = tk->ctx;
	struct ss_cat_re *re = &ctx->cat_re;
	const uint8_t *v;
	size_t l;
	uint8_t type, owned = 0, service = 0xFF;
	int ch, rc;
	unsigned int i;

	if (!ss_tk_proactive_available(tk))
		return -EBUSY;
	if (!tlvs || len < 5 || ctag(tlvs[0]) != TAG_CMD_DETAILS || tlvs[1] != 3)
		return -EINVAL;
	type = tlvs[3];
	switch (type) {
	case TOC_SET_UP_MENU:
	case TOC_SET_UP_EVENT_LIST:
	case TOC_POLL_INTERVAL:
	case TOC_POLLING_OFF:
	case TOC_LSI_COMMAND:
		/* system proactive commands (TS 102 241 6.4) */
		return -EPERM;
	case TOC_TIMER_MANAGEMENT:
		if (!ss_tk_find_tlv(tlvs, len, TAG_TIMER_ID, &v, &l) || l != 1 || v[0] < 1 || v[0] > TK_TIMERS ||
		    !(tk->rec.timers & (1 << (v[0] - 1))))
			return -EPERM;
		break;
	case TOC_DECLARE_SERVICE:
		/* only a service identifier allocated to the application
		 * (TS 102 241 6.4) */
		if (!ss_tk_find_tlv(tlvs, len, TAG_SERVICE_RECORD, &v, &l) || l < 2 || v[1] >= SS_TK_SERVICES ||
		    !(svc_allocated(tk->idx) & (1u << v[1])))
			return -EPERM;
		service = v[1];
		break;
	case TOC_SEND_DATA:
	case TOC_RECEIVE_DATA:
	case TOC_CLOSE_CHANNEL:
		ch = command_channel(tlvs, len);
		if (ch < 0 || re->channel_owner[ch] != tk->idx + 1)
			return -EPERM;
		break;
	case TOC_OPEN_CHANNEL:
		for (i = 1; i <= TK_CHANNELS; i++)
			owned += re->channel_owner[i] == tk->idx + 1;
		if (owned >= tk->rec.max_channels)
			return -EPERM;
		break;
	default:
		break;
	}
	rc = ss_proactive_put(ctx, term_resp, tlvs, len);
	if (rc < 0)
		return rc == -EBUSY ? -EBUSY : -EINVAL;
	re->cmd_owner = tk->idx;
	re->cmd_cb = cb;
	re->cmd_event = tk->event;
	re->cmd_type = type;
	re->cmd_qualifier = tlvs[4];
	ch = command_channel(tlvs, len);
	re->cmd_channel = ch > 0 ? (uint8_t)ch : 0;
	re->cmd_service = service;
	tk->proactive = false;
	/* the envelope response handler is gone with the first command */
	if (tk->rsp_apdu)
		*tk->rsp_apdu = NULL;
	return 0;
}

int ss_tk_response(const struct ss_toolkit *tk, const uint8_t **tlvs, size_t *len)
{
	if (!tk->tr_valid)
		return -EBUSY;
	*tlvs = tk->tr;
	*len = tk->tr_len;
	return 0;
}

/* TERMINAL RESPONSE of an application's command */
static void term_resp(struct ss_context *ctx, uint8_t *data, uint8_t len)
{
	struct ss_cat_re *re = &ctx->cat_re;
	struct ss_toolkit tk;
	ss_tk_response_cb cb = re->cmd_cb;
	int owner = re->cmd_owner;
	const uint8_t *v;
	size_t l;
	bool ok = false;

	re->cmd_owner = -1;
	re->cmd_cb = NULL;
	if (owner < 0)
		return;
	if (data && ss_tk_find_tlv(data, len, TAG_RESULT, &v, &l) && l >= 1)
		ok = (v[0] & 0xF0) == 0x00;
	/* channels (TS 102 241 6.2) */
	if (data && ok && re->cmd_type == TOC_OPEN_CHANNEL && ss_tk_find_tlv(data, len, TAG_CHANNEL_STATUS, &v, &l) &&
	    l >= 1 && (v[0] & 0x07) >= 1)
		re->channel_owner[v[0] & 0x07] = (uint8_t)(owner + 1);
	/* services declared: EVENT_DOWNLOAD_LOCAL_CONNECTION for them
	 * (TS 102 241 6.2) */
	if (data && ok && re->cmd_type == TOC_DECLARE_SERVICE && re->cmd_service < SS_TK_SERVICES) {
		re->service_owner[re->cmd_service] = (re->cmd_qualifier & DECLARE_DELETE) ? 0 : (uint8_t)(owner + 1);
		re->events_dirty = true;
	}
	if (data && ok && re->cmd_type == TOC_CLOSE_CHANNEL && !(re->cmd_qualifier & 0x01)) {
		unsigned int i;

		for (i = 1; i <= TK_CHANNELS; i++) {
			if (re->channel_owner[i] == owner + 1 && i == re->cmd_channel)
				re->channel_owner[i] = 0;
		}
	}
	if (cb) {
		struct ss_applet_instance inst;
		struct ss_context *prev;

		memset(&tk, 0, sizeof(tk));
		tk.ctx = ctx;
		tk.idx = owner;
		tk.event = re->cmd_event;
		tk.tr = data;
		tk.tr_len = len;
		tk.tr_valid = data != NULL;
		tk.proactive = true;
		if (rec_read(owner, &tk.rec) && app_get(owner, &inst)) {
			tk.aid = inst.aid;
			tk.aid_len = inst.aid_len;
			prev = ss_applet_ctx_set(ctx);
			re->busy = true;
			cb(inst.aid, inst.aid_len, &tk);
			re->busy = false;
			ss_applet_ctx_set(prev);
			tk_finish(&tk);
		}
	}
	run_deferred(ctx);
	ss_cat_re_poll(ctx);
}

/* ------------------------------------------------------------------------
 * System proactive commands (TS 102 241 6.7.1)
 * ---------------------------------------------------------------------- */

static void system_resp(struct ss_context *ctx, uint8_t *data, uint8_t len)
{
	ss_proactive_get_rc(data, len, SPROACT);
	ss_cat_re_poll(ctx);
}

/* Command details and device identities (UICC to terminal) */
static size_t system_hdr(uint8_t *buf, uint8_t type, uint8_t qualifier)
{
	static const uint8_t dev[] = { DEV_UICC, DEV_TERMINAL };
	uint8_t det[] = { 0x01, type, qualifier };
	size_t n = put_tlv(buf, 16, 0, TAG_CMD_DETAILS | CR, det, sizeof(det));

	return put_tlv(buf, 16, n, TAG_DEV_ID | CR, dev, sizeof(dev));
}

/* The title of the menu: the TLVs of EF.SUME up to the padding */
static size_t sume_title(uint8_t *out, size_t size)
{
	struct ss_list path;
	struct ss_buf *data = NULL;
	size_t len, pos = 0, l;

	ss_fs_init(&path);
	if (ss_fs_select(&path, DF_TELECOM_FID) == 0 && ss_fs_select(&path, EF_SUME_FID) == 0) {
		len = ss_storage_get_file_len(&path);
		if (len)
			data = ss_storage_read_file(&path, 0, len);
	}
	ss_path_reset(&path);
	if (data) {
		while (pos + 2 <= data->len && data->data[pos] != 0xFF) {
			l = data->data[pos + 1];
			if (l > 0x7F || pos + 2 + l > data->len || pos + 2 + l > size)
				break;
			pos += 2 + l;
		}
		memcpy(out, data->data, pos);
		ss_buf_free(data);
	}
	/* the title is mandatory */
	if (!pos || ctag(out[0]) != TAG_ALPHA) {
		out[0] = TAG_ALPHA | CR;
		out[1] = 0;
		pos = 2;
	}
	return pos;
}

struct menu_item {
	uint8_t order;
	const struct tk_menu *m;
	/* the record and the entry in it */
	int idx;
	unsigned int slot;
};

/* SET UP MENU with the enabled entries of the selectable applications, in
 * the order of the Menu Entries' list; an empty list removes the menu */
static bool send_menu(struct ss_context *ctx)
{
	static struct tk_record recs[TK_INSTANCES_MAX];
	struct menu_item items[SS_ARRAY_SIZE(recs) * TK_MENU_MAX];
	struct ss_applet_instance inst;
	static const uint8_t default_attr[4] = { 0x00, 0x00, 0x03, 0x90 };
	uint8_t buf[250], next[SS_ARRAY_SIZE(items)], item[1 + TK_TEXT_MAX];
	static uint8_t icon_ids[SS_ARRAY_SIZE(items)], attrs[4 * SS_ARRAY_SIZE(items)];
	uint8_t icon_qualifier = 0;
	size_t n, k, count = 0, reserve;
	int i, j, nrec = rec_count();
	bool help = false, any_next = false, icons, any_attr = false;

	if (nrec > (int)SS_ARRAY_SIZE(recs))
		nrec = SS_ARRAY_SIZE(recs);
	for (i = 0; i < nrec; i++) {
		if (!rec_read(i, &recs[i]) || !app_get(i, &inst))
			continue;
		for (j = 0; j < TK_MENU_MAX; j++) {
			const struct tk_menu *m = &recs[i].menu[j];

			if (!m->order || !(m->flags & MENU_ENABLED))
				continue;
			items[count].order = m->order;
			items[count].m = m;
			items[count].idx = i;
			items[count].slot = (unsigned int)j;
			count++;
		}
	}
	for (k = 1; k < count; k++) {
		struct menu_item x = items[k];
		size_t p = k;

		for (; p > 0 && items[p - 1].order > x.order; p--)
			items[p] = items[p - 1];
		items[p] = x;
	}

	/* the icons when every item has one, 'not self-explanatory' when one
	 * of the applications prefers it; the text attributes when one is not
	 * the default (TS 102 241 initMenuEntry(), 6.7.1.1) */
	icons = count > 0;
	for (k = 0; k < count; k++) {
		uint8_t mx[SS_TK_MENU_LEN], q = 0, a[4];
		bool has_attr = false;

		memset(mx, MX_NONE, sizeof(mx));
		mx_rec(items[k].idx, mx);
		icon_ids[k] = mx_get(mx, items[k].slot, &q, a, &has_attr);
		icons &= icon_ids[k] != 0;
		icon_qualifier |= q & 0x01;
		memcpy(attrs + 4 * k, has_attr ? a : default_attr, 4);
		any_attr |= has_attr && memcmp(a, default_attr, 4) != 0;
	}
	reserve = 2 + count + (icons ? 3 + count : 0) + (any_attr ? 2 + 4 * count : 0);

	n = system_hdr(buf, TOC_SET_UP_MENU, 0);
	n += sume_title(buf + n, sizeof(buf) - n - 4);
	if (!count) {
		buf[n++] = TAG_ITEM | CR;
		buf[n++] = 0;
	}
	for (k = 0; k < count; k++) {
		size_t m;

		item[0] = items[k].m->id;
		memcpy(item + 1, items[k].m->text, items[k].m->text_len);
		/* the lists after the items must fit as well */
		m = reserve < sizeof(buf) ?
			    put_tlv(buf, sizeof(buf) - reserve, n, TAG_ITEM | CR, item, 1u + items[k].m->text_len) :
			    0;
		if (!m) {
			SS_LOGP(SPROACT, LERROR, "SET UP MENU: %zu of %zu items fit\n", k, count);
			count = k;
			break;
		}
		n = m;
		next[k] = items[k].m->next_action;
		any_next |= next[k] != 0;
		help |= (items[k].m->flags & MENU_HELP) != 0;
	}
	if (any_next && count)
		n = put_tlv(buf, sizeof(buf), n, TAG_NEXT_ACTION, next, count);
	if (icons && count) {
		static uint8_t list[1 + SS_ARRAY_SIZE(items)];

		list[0] = icon_qualifier;
		memcpy(list + 1, icon_ids, count);
		n = put_tlv(buf, sizeof(buf), n, TAG_ITEM_ICON_LIST, list, 1 + count);
	}
	if (any_attr && count)
		n = put_tlv(buf, sizeof(buf), n, TAG_ITEM_TEXT_ATTR_LIST, attrs, 4 * count);
	/* help information available: bit 8 of the qualifier */
	if (help)
		buf[4] = 0x80;
	if (ss_proactive_put(ctx, system_resp, buf, n) < 0)
		return false;
	ctx->cat_re.menu_sent = count != 0;
	SS_LOGP(SPROACT, LINFO, "SET UP MENU with %zu items\n", count);
	return true;
}

/* The event list the applications need */
static size_t event_list(struct ss_context *ctx, uint8_t *list)
{
	struct ss_applet_instance inst;
	struct tk_record rec;
	bool want[SS_ARRAY_SIZE(event_download)];
	size_t k, n = 0;
	int i, count = rec_count();

	memset(want, 0, sizeof(want));
	for (i = 0; i < count; i++) {
		if (!rec_read(i, &rec) || !app_get(i, &inst))
			continue;
		for (k = 0; k < SS_ARRAY_SIZE(event_download); k++)
			want[k] |= rec_event(&rec, event_download[k].event);
	}
	/* data available and channel status come with a channel (6.2) */
	for (i = 1; i <= TK_CHANNELS; i++) {
		if (!ctx->cat_re.channel_owner[i])
			continue;
		for (k = 0; k < SS_ARRAY_SIZE(event_download); k++)
			want[k] |= event_download[k].event == SS_TK_EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE ||
				   event_download[k].event == SS_TK_EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS;
	}
	/* local connection comes with a declared service */
	for (i = 0; i < SS_TK_SERVICES; i++) {
		if (!ctx->cat_re.service_owner[i])
			continue;
		for (k = 0; k < SS_ARRAY_SIZE(event_download); k++)
			want[k] |= event_download[k].event == SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION;
	}
	for (k = 0; k < SS_ARRAY_SIZE(event_download); k++) {
		if (want[k])
			list[n++] = event_download[k].value;
	}
	return n;
}

static bool send_events(struct ss_context *ctx)
{
	uint8_t buf[64], list[SS_ARRAY_SIZE(event_download)];
	size_t n = system_hdr(buf, TOC_SET_UP_EVENT_LIST, 0), len = event_list(ctx, list);

	/* nothing to set up and nothing to remove */
	if (!len && !ctx->cat_re.events_sent)
		return true;
	n = put_tlv(buf, sizeof(buf), n, TAG_EVENT_LIST | CR, list, len);
	if (ss_proactive_put(ctx, system_resp, buf, n) < 0)
		return false;
	ctx->cat_re.events_sent = len != 0;
	SS_LOGP(SPROACT, LINFO, "SET UP EVENT LIST with %zu events\n", len);
	return true;
}

static bool send_poll(struct ss_context *ctx)
{
	struct ss_cat_re *re = &ctx->cat_re;
	uint8_t buf[32], unit = 0, interval = 0;
	size_t n;
	bool want = system_poll(&unit, &interval);

	if (!want) {
		if (!re->poll_interval)
			return true;
		n = system_hdr(buf, TOC_POLLING_OFF, 0);
	} else {
		uint8_t d[] = { unit, interval };

		if (re->poll_interval && tenths(re->poll_unit, re->poll_interval) == tenths(unit, interval))
			return true;
		n = system_hdr(buf, TOC_POLL_INTERVAL, 0);
		n = put_tlv(buf, sizeof(buf), n, TAG_DURATION | CR, d, sizeof(d));
	}
	if (ss_proactive_put(ctx, system_resp, buf, n) < 0)
		return false;
	re->poll_unit = unit;
	re->poll_interval = interval;
	return true;
}

/* The answer to POLL INTERVAL NEGOTIATION (TS 102 223 7.5.22, TS 102 241
 * 6.2): a shorter interval asked for by the applications is "Modified"
 * with that duration, else the proposal is "Accepted"; requests for longer
 * intervals are ignored. Either way it is the interval in use, so no POLL
 * INTERVAL follows for it. */
static void poll_negotiated(struct ss_context *ctx, struct ss_apdu *apdu, uint8_t unit, uint8_t interval)
{
	struct ss_cat_re *re = &ctx->cat_re;
	uint8_t u = 0, i = 0, result[] = { PIN_ACCEPTED }, d[2];
	size_t n;
	bool want = system_poll(&u, &i);

	if (want && tenths(u, i) < tenths(unit, interval)) {
		result[0] = PIN_MODIFIED;
		unit = u;
		interval = i;
	}
	d[0] = unit;
	d[1] = interval;
	n = put_tlv(apdu->rsp, sizeof(apdu->rsp), 0, TAG_CC_RESULT | CR, result, sizeof(result));
	if (result[0] == PIN_MODIFIED)
		n = put_tlv(apdu->rsp, sizeof(apdu->rsp), n, TAG_DURATION | CR, d, sizeof(d));
	apdu->rsp_len = n;
	apdu->sw = SS_SW_OK;
	/* without a request the card leaves the interval to the terminal */
	re->poll_unit = want ? unit : 0;
	re->poll_interval = want ? interval : 0;
	re->poll_dirty = false;
	SS_LOGP(SPROACT, LINFO, "poll interval negotiation: %s\n", result[0] == PIN_MODIFIED ? "modified" : "accepted");
}

/* PROACTIVE_HANDLER_AVAILABLE (TS 102 241 6.2): the application with the
 * highest priority; among equal ones the next older than the last one
 * triggered, else the newest. It is deregistered when triggered. */
static bool trigger_pha(struct ss_context *ctx)
{
	struct candidate c[TK_INSTANCES_MAX];
	struct ss_applet_instance inst;
	struct ss_toolkit tk;
	struct tk_record rec;
	int n = 0, i, pick = 0, count = rec_count();

	for (i = 0; i < count && n < (int)SS_ARRAY_SIZE(c); i++) {
		if (!rec_read(i, &rec) || !rec_event(&rec, SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE) ||
		    !app_get(i, &inst))
			continue;
		c[n].idx = i;
		c[n].priority = rec.priority;
		c[n].seq = rec_seq(&rec);
		n++;
	}
	if (!n)
		return false;
	sort_candidates(c, n);
	if (ctx->cat_re.pha_last >= 0 && rec_read(ctx->cat_re.pha_last, &rec) && rec.priority == c[0].priority) {
		uint16_t last = rec_seq(&rec);

		for (i = 0; i < n && c[i].priority == c[0].priority; i++) {
			if (c[i].seq < last) {
				pick = i;
				break;
			}
		}
	}
	memset(&tk, 0, sizeof(tk));
	tk.ctx = ctx;
	tk.idx = c[pick].idx;
	tk.event = SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE;
	tk.proactive = true;
	if (!rec_read(tk.idx, &tk.rec))
		return false;
	set_bit(&tk.rec, SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE, false);
	tk.rec_changed = true;
	ctx->cat_re.pha_last = tk.idx;
	ctx->cat_re.busy = true;
	call_app(&tk);
	ctx->cat_re.busy = false;
	return true;
}

/* A proactive command the terminal supports: its bit (byte, b1 = 1) in the
 * TERMINAL PROFILE (TS 102 223 5.2); none is sent that is not there */
static bool tp_has(const struct ss_context *ctx, unsigned int byte, unsigned int bit)
{
	return byte >= 1 && byte <= sizeof(ctx->proactive.term_profile) &&
	       (ctx->proactive.term_profile[byte - 1] >> (bit - 1)) & 1;
}

void ss_cat_re_poll(struct ss_context *ctx)
{
	struct ss_cat_re *re = &ctx->cat_re;
	unsigned int rounds;

	if (ctx->remote_parent || !re->session || re->busy)
		return;
	/* system commands first, then PROACTIVE_HANDLER_AVAILABLE while the
	 * channel stays free */
	for (rounds = 0; rounds < 16 && proactive_free(ctx); rounds++) {
		if (re->menu_dirty) {
			re->menu_dirty = false;
			if (tp_has(ctx, 4, 6) && send_menu(ctx))
				continue;
		}
		if (re->events_dirty) {
			re->events_dirty = false;
			if (tp_has(ctx, 5, 1) && send_events(ctx) && !proactive_free(ctx))
				continue;
		}
		if (re->poll_dirty) {
			re->poll_dirty = false;
			if (tp_has(ctx, 3, 6) && send_poll(ctx) && !proactive_free(ctx))
				continue;
		}
		if (!trigger_pha(ctx))
			break;
	}
}

/* ------------------------------------------------------------------------
 * Events
 * ---------------------------------------------------------------------- */

void ss_cat_re_free(struct ss_context *ctx)
{
	unsigned int i;

	SS_FREE(ctx->cat_re.cb.content);
	ctx->cat_re.cb.content = NULL;
	for (i = 0; i < SS_USSD_PARTS; i++) {
		SS_FREE(ctx->cat_re.ussd.um[i]);
		ctx->cat_re.ussd.um[i] = NULL;
	}
}

void ss_cat_re_reset(struct ss_context *ctx)
{
	ss_cat_re_free(ctx);
	memset(&ctx->cat_re, 0, sizeof(ctx->cat_re));
	ctx->cat_re.cmd_owner = -1;
	ctx->cat_re.pha_last = -1;
}

static bool any_menu(void)
{
	struct ss_applet_instance inst;
	struct tk_record rec;
	int i, j, n = rec_count();

	for (i = 0; i < n; i++) {
		if (!rec_read(i, &rec) || !app_get(i, &inst))
			continue;
		for (j = 0; j < TK_MENU_MAX; j++) {
			if (rec.menu[j].order && (rec.menu[j].flags & MENU_ENABLED))
				return true;
		}
	}
	return false;
}

void ss_cat_re_profile(struct ss_context *ctx)
{
	struct ss_cat_re *re = &ctx->cat_re;
	uint8_t list[SS_ARRAY_SIZE(event_download)], u, v;

	/* a new CAT session: the terminal has no menu, list or interval */
	re->session = true;
	re->menu_sent = re->events_sent = false;
	re->poll_unit = re->poll_interval = 0;
	re->menu_dirty = any_menu();
	re->events_dirty = event_list(ctx, list) != 0;
	re->poll_dirty = system_poll(&u, &v);
	trigger(ctx, SS_TK_EVENT_PROFILE_DOWNLOAD, NULL, 0, AV_PROACTIVE, NULL, NULL, NULL, NULL);
	ss_cat_re_poll(ctx);
}

static bool owns_menu(const struct tk_record *rec, int idx, const void *arg)
{
	uint8_t id = *(const uint8_t *)arg;
	unsigned int j;

	(void)idx;
	for (j = 0; j < TK_MENU_MAX; j++) {
		if (rec->menu[j].order && rec->menu[j].id == id && (rec->menu[j].flags & MENU_ENABLED))
			return true;
	}
	return false;
}

static bool owns_menu_help(const struct tk_record *rec, int idx, const void *arg)
{
	uint8_t id = *(const uint8_t *)arg;
	unsigned int j;

	(void)idx;
	for (j = 0; j < TK_MENU_MAX; j++) {
		if (rec->menu[j].order && rec->menu[j].id == id && (rec->menu[j].flags & MENU_ENABLED) &&
		    (rec->menu[j].flags & MENU_HELP))
			return true;
	}
	return false;
}

static bool owns_index(const struct tk_record *rec, int idx, const void *arg)
{
	(void)rec;
	return idx == *(const int *)arg;
}

static bool owns_timer(const struct tk_record *rec, int idx, const void *arg)
{
	uint8_t t = *(const uint8_t *)arg;

	(void)idx;
	return t >= 1 && t <= TK_TIMERS && (rec->timers & (1 << (t - 1)));
}

/* Channel events go to the owner of the channel (TS 102 241 6.2) */
struct channel_arg {
	const struct ss_cat_re *re;
	uint8_t channel;
};

static bool owns_channel(const struct tk_record *rec, int idx, const void *arg)
{
	const struct channel_arg *a = arg;

	(void)rec;
	return a->channel >= 1 && a->channel <= TK_CHANNELS && a->re->channel_owner[a->channel] == idx + 1;
}

/* The channel of a channel event: Channel status ('38'), byte 1 b3..b1 */
static uint8_t envelope_channel(const uint8_t *v, size_t len)
{
	const uint8_t *s;
	size_t l;

	if (ss_tk_find_tlv(v, len, TAG_CHANNEL_STATUS, &s, &l) && l >= 1)
		return s[0] & 0x07;
	return 0;
}

/* Channel events need no registration: the owner gets them */
static int trigger_channel_event(struct ss_context *ctx, int event, const uint8_t *v, size_t len, bool *busy)
{
	struct channel_arg a = { .re = &ctx->cat_re, .channel = envelope_channel(v, len) };
	struct ss_applet_instance inst;
	struct ss_toolkit tk;
	int owner;

	*busy = false;
	if (a.channel < 1 || a.channel > TK_CHANNELS || !ctx->cat_re.channel_owner[a.channel])
		return 0;
#ifndef CONFIG_DISABLE_SMS
	/* a channel of the card itself */
	if (ctx->cat_re.channel_owner[a.channel] == SS_BIP_CHANNEL_OWNER)
		return ss_bip_channel_event(ctx, event, v, len) ? 1 : 0;
#endif
	owner = ctx->cat_re.channel_owner[a.channel] - 1;
	if (!app_get(owner, &inst))
		return 0;
	memset(&tk, 0, sizeof(tk));
	tk.ctx = ctx;
	tk.idx = owner;
	tk.event = event;
	tk.env = v;
	tk.env_len = len;
	tk.proactive = proactive_free(ctx);
	if (!rec_read(owner, &tk.rec))
		return 0;
	ctx->cat_re.busy = true;
	*busy = call_app(&tk) == SS_TK_REPLY_BUSY;
	ctx->cat_re.busy = false;
	(void)owns_channel;
	return 1;
}

int ss_cat_re_envelope(struct ss_apdu *apdu, uint8_t tag, const uint8_t *value, size_t value_len)
{
	struct ss_context *ctx = apdu->ctx;
	const uint8_t *v;
	size_t l;
	uint8_t id;
	int event, n = 0;
	unsigned int k;
	bool busy = false;

	apdu->rsp_len = 0;
	apdu->sw = 0;
	ctx->cat_re.env_tag = tag;
	switch (tag) {
	case BTAG_MENU_SELECTION:
		if (!ss_tk_find_tlv(value, value_len, TAG_ITEM_ID, &v, &l) || l != 1)
			return SS_SW_ERR_DATA;
		id = v[0];
		if (ss_tk_find_tlv(value, value_len, TAG_HELP_REQUEST, &v, &l))
			n = trigger(ctx, SS_TK_EVENT_MENU_SELECTION_HELP_REQUEST, value, value_len,
				    AV_ENVELOPE | AV_PROACTIVE | AV_BUSY, owns_menu_help, &id, apdu, &busy);
		else
			n = trigger(ctx, SS_TK_EVENT_MENU_SELECTION, value, value_len,
				    AV_ENVELOPE | AV_PROACTIVE | AV_BUSY, owns_menu, &id, apdu, &busy);
		break;
	case BTAG_TIMER_EXPIRATION:
		if (!ss_tk_find_tlv(value, value_len, TAG_TIMER_ID, &v, &l) || l != 1)
			return SS_SW_ERR_DATA;
		id = v[0];
#ifndef CONFIG_DISABLE_SMS
		/* the card's own timer */
		if (ss_bip_timer(ctx, id)) {
			n = 1;
			break;
		}
#endif
		n = trigger(ctx, SS_TK_EVENT_TIMER_EXPIRATION, value, value_len, AV_ENVELOPE | AV_PROACTIVE | AV_BUSY,
			    owns_timer, &id, apdu, &busy);
		break;
	case BTAG_CALL_CONTROL:
		n = trigger(ctx, SS_TK_EVENT_CALL_CONTROL_BY_NAA, value, value_len,
			    AV_ENVELOPE | AV_ENV_RESPONSE | AV_PROACTIVE, NULL, NULL, apdu, NULL);
		break;
	case BTAG_MO_SM_CONTROL:
		n = trigger(ctx, SS_TK_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA, value, value_len,
			    AV_ENVELOPE | AV_ENV_RESPONSE | AV_PROACTIVE, NULL, NULL, apdu, NULL);
		break;
	case BTAG_TERMINAL_APPLICATIONS:
		n = trigger(ctx, SS_TK_EVENT_TERMINAL_APPLICATIONS, value, value_len,
			    AV_ENVELOPE | AV_PROACTIVE | AV_BUSY, NULL, NULL, apdu, &busy);
		break;
	case BTAG_EVENT_DOWNLOAD:
		if (!ss_tk_find_tlv(value, value_len, TAG_EVENT_LIST, &v, &l) || l != 1)
			return SS_SW_ERR_DATA;
		event = 0;
		for (k = 0; k < SS_ARRAY_SIZE(event_download); k++) {
			if (event_download[k].value == v[0])
				event = event_download[k].event;
		}
		if (event == SS_TK_EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE ||
		    event == SS_TK_EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS) {
			n = trigger_channel_event(ctx, event, value, value_len, &busy);
		} else if (event == SS_TK_EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION) {
			/* the application that declared the service */
			if (!ss_tk_find_tlv(value, value_len, TAG_SERVICE_RECORD, &v, &l) || l < 2)
				return SS_SW_ERR_DATA;
			if (v[1] < SS_TK_SERVICES && ctx->cat_re.service_owner[v[1]]) {
				int owner = ctx->cat_re.service_owner[v[1]] - 1;

				n = trigger(ctx, event, value, value_len, AV_ENVELOPE | AV_PROACTIVE | AV_BUSY,
					    owns_index, &owner, apdu, &busy);
			}
		} else if (event == SS_TK_EVENT_POLL_INTERVAL_NEGOTIATION) {
			if (!ss_tk_find_tlv(value, value_len, TAG_DURATION, &v, &l) || l != 2 || v[0] > 2 || !v[1])
				return SS_SW_ERR_DATA;
			/* no proactive handler for this event */
			n = trigger(ctx, event, value, value_len, AV_ENVELOPE, NULL, NULL, apdu, NULL);
			poll_negotiated(ctx, apdu, v[0], v[1]);
		} else if (event) {
			n = trigger(ctx, event, value, value_len, AV_ENVELOPE | AV_PROACTIVE | AV_BUSY, NULL, NULL,
				    apdu, &busy);
		}
		break;
	default:
		/* a template the CAT RE does not define (TS 102 241 6.2) */
		n = trigger(ctx, SS_TK_EVENT_UNRECOGNIZED_ENVELOPE, value, value_len,
			    AV_ENVELOPE | AV_ENV_RESPONSE | AV_PROACTIVE | AV_BUSY, NULL, NULL, apdu, &busy);
		break;
	}
	SS_LOGP(SPROACT, LDEBUG, "ENVELOPE %02x: %d applications triggered\n", tag, n);
	ss_cat_re_poll(ctx);
	if (busy)
		return SS_TK_REPLY_BUSY;
	/* a syntactically correct ENVELOPE does not fail for an application
	 * (TS 102 241 6.1) */
	return apdu->sw ? apdu->sw : 0;
}

/* -------- the (U)SAT framework (TS 31.130 6.2) */

static bool rec_has_tar(const struct tk_record *rec, const uint8_t *tar)
{
	unsigned int j;

	for (j = 0; j < rec->tar_count && j < TK_TARS_MAX; j++) {
		if (memcmp(rec->tars[j], tar, 3) == 0)
			return true;
	}
	return false;
}

static bool owns_tar(const struct tk_record *rec, int idx, const void *arg)
{
	(void)idx;
	return rec_has_tar(rec, arg);
}

bool ss_cat_re_registered(int event)
{
	struct ss_applet_instance inst;
	struct tk_record rec;
	int i, n = rec_count();

	for (i = 0; i < n; i++) {
		if (rec_read(i, &rec) && app_get(i, &inst) && rec_event(&rec, event))
			return true;
	}
	return false;
}

int ss_cat_re_tar_owner(const uint8_t *tar, uint8_t *msl)
{
	struct tk_record rec;
	int i, n = rec_count();

	for (i = 0; i < n; i++) {
		if (!rec_read(i, &rec) || !rec_has_tar(&rec, tar))
			continue;
		if (msl)
			*msl = rec.msl;
		return i;
	}
	return -1;
}

bool ss_cat_re_tar_msl(const uint8_t *tar, uint8_t *msl)
{
	struct ss_applet_instance inst;
	struct tk_record rec;
	int i, n = rec_count();

	for (i = 0; i < n; i++) {
		if (!rec_read(i, &rec) || !app_get(i, &inst) || !rec_has_tar(&rec, tar))
			continue;
		*msl = rec.msl;
		return true;
	}
	return false;
}

int ss_cat_re_formatted(struct ss_context *ctx, int event, const uint8_t *tar, const uint8_t *env, size_t env_len,
			const uint8_t *secured, size_t secured_len, uint8_t *rsp, size_t *rsp_len)
{
	struct ss_apdu *apdu = NULL;
	unsigned int avail = AV_ENVELOPE | AV_PROACTIVE;
	int n;

	/* the envelope response becomes the additional response data of
	 * the response packet */
	if (rsp && (event == SS_TK_EVENT_FORMATTED_SMS_PP_ENV || event == SS_TK_EVENT_FORMATTED_USSD)) {
		apdu = SS_ALLOC(struct ss_apdu);
		if (!apdu)
			return -ENOMEM;
		memset(apdu, 0, sizeof(*apdu));
		apdu->ctx = ctx;
		avail |= AV_ENV_RESPONSE;
	}
	ctx->cat_re.secured = secured;
	ctx->cat_re.secured_len = secured_len;
	n = trigger(ctx, event, env, env_len, avail, owns_tar, tar, apdu, NULL);
	ctx->cat_re.secured = NULL;
	ctx->cat_re.secured_len = 0;
	if (rsp_len) {
		if (apdu && apdu->rsp_len <= *rsp_len) {
			memcpy(rsp, apdu->rsp, apdu->rsp_len);
			*rsp_len = apdu->rsp_len;
		} else {
			*rsp_len = 0;
		}
	}
	ss_apdu_free(apdu);
	ss_cat_re_poll(ctx);
	SS_LOGP(SPROACT, LDEBUG, "formatted event %d for TAR %02x%02x%02x: %d applications triggered\n", event, tar[0],
		tar[1], tar[2], n);
	return n;
}

int ss_cat_re_unformatted(struct ss_apdu *apdu, int event, const uint8_t *env, size_t env_len)
{
	unsigned int avail = AV_ENVELOPE | AV_PROACTIVE | AV_BUSY;
	bool busy = false;
	int n;

	apdu->rsp_len = 0;
	apdu->sw = 0;
	/* only the first application can post a response (TS 31.130 6.2) */
	if (event == SS_TK_EVENT_UNFORMATTED_SMS_PP_ENV || event == SS_TK_EVENT_UNFORMATTED_USSD)
		avail |= AV_ENV_RESPONSE;
	n = trigger(apdu->ctx, event, env, env_len, avail, NULL, NULL, apdu, &busy);
	SS_LOGP(SPROACT, LDEBUG, "unformatted event %d: %d applications triggered\n", event, n);
	ss_cat_re_poll(apdu->ctx);
	if (!n)
		return -ENOENT;
	if (busy)
		return SS_TK_REPLY_BUSY;
	return apdu->sw ? apdu->sw : 0;
}

size_t ss_cat_re_env_replace(uint8_t *out, size_t size, const uint8_t *env, size_t env_len, uint8_t tag,
			     const uint8_t *v, size_t len)
{
	size_t pos = 0, o = 0, l, hl;

	/* the other objects as they are */
	while (pos + 2 <= env_len) {
		hl = 2;
		l = env[pos + 1];
		if (l == 0x81) {
			if (pos + 3 > env_len)
				return 0;
			l = env[pos + 2];
			hl = 3;
		} else if (l > 0x7F) {
			return 0;
		}
		if (pos + hl + l > env_len)
			return 0;
		if (ctag(env[pos]) != ctag(tag)) {
			if (o + hl + l > size)
				return 0;
			memcpy(out + o, env + pos, hl + l);
			o += hl + l;
		}
		pos += hl + l;
	}
	if (len > 0xFFFF || o + 4 + len > size)
		return 0;
	out[o++] = tag;
	if (len > 0xFF) {
		out[o++] = 0x82;
		out[o++] = (uint8_t)(len >> 8);
	} else if (len > 0x7F) {
		out[o++] = 0x81;
	}
	out[o++] = (uint8_t)len;
	memcpy(out + o, v, len);
	return o + len;
}

/* -------- file updates */

/* Path of the file at the tip of a channel's path: FIDs from the MF, an
 * ADF as '7FFF' with its AID; false for a path that does not fit */
bool ss_cat_re_file_path(const struct ss_list *path, uint8_t *out, size_t *len, uint8_t *aid, size_t *aid_len)
{
	const struct ss_file *file;
	size_t n = 0;

	*aid_len = 0;
	SS_LIST_FOR_EACH(path, file, const struct ss_file, list) {
		struct ss_buf name;
		uint16_t fid = (uint16_t)file->fid;

		if (n + 2 > 8)
			return false;
		if (file->fci && ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &name) == 0 &&
		    name.len <= 16) {
			fid = 0x7FFF;
			memcpy(aid, name.data, name.len);
			*aid_len = name.len;
			/* the path in the ADF starts again */
			n = 0;
		}
		out[n++] = (uint8_t)(fid >> 8);
		out[n++] = (uint8_t)fid;
	}
	*len = n;
	return n >= 2;
}

size_t ss_cat_re_adf_aid(struct ss_lchan *lchan, uint8_t *aid)
{
	uint8_t path[8];
	size_t len, aid_len = 0;

	if (!lchan || ss_list_empty(&lchan->adf_path) ||
	    !ss_cat_re_file_path(&lchan->adf_path, path, &len, aid, &aid_len))
		return 0;
	return aid_len;
}

/* File Update Information of a successful update (TS 102 241 6.2) */
static size_t update_info(struct ss_apdu *apdu, bool btlv_complete_before, uint8_t *fui)
{
	struct ss_lchan *lchan = apdu->lchan;
	struct ss_file *file = ss_get_file_from_path(&lchan->fs_path);
	size_t pos, nbytes, n;
	uint32_t tag;

	switch (apdu->hdr.ins) {
	case TS_102_221_INS_UPDATE_BINARY:
		pos = (apdu->hdr.p1 & 0x80) ? apdu->hdr.p2 : (size_t)(apdu->hdr.p1 << 8 | apdu->hdr.p2);
		nbytes = apdu->lc;
		break;
	case TS_102_221_INS_UPDATE_RECORD:
		pos = (apdu->hdr.p2 & 0x07) == 0x04 && apdu->hdr.p1 ? apdu->hdr.p1 : lchan->current_record;
		nbytes = apdu->lc;
		break;
	case TS_102_221_INS_INCREASE:
		/* the new value is record 1 of the cyclic EF */
		pos = 1;
		nbytes = file && file->fcp_file_descr ? file->fcp_file_descr->record_len : 0;
		break;
	case TS_102_221_INS_SET_DATA:
		/* once the data object is complete, or deleted */
		if (lchan->btlv.op == 0 || !lchan->btlv.complete || (btlv_complete_before && (apdu->hdr.p1 & 0xC0)))
			return 0;
		tag = lchan->btlv.tag;
		n = 0;
		fui[n++] = TAG_FILE_UPDATE_INFO;
		fui[n++] = tag > 0xFFFF ? 3 : tag > 0xFF ? 2 : 1;
		if (tag > 0xFFFF)
			fui[n++] = (uint8_t)(tag >> 16);
		if (tag > 0xFF)
			fui[n++] = (uint8_t)(tag >> 8);
		fui[n++] = (uint8_t)tag;
		if (lchan->btlv.total) {
			uint32_t l = (uint32_t)lchan->btlv.total;
			uint8_t ll = l > 0xFFFFFF ? 4 : l > 0xFFFF ? 3 : l > 0xFF ? 2 : 1;

			fui[n++] = TAG_FILE_UPDATE_INFO;
			fui[n++] = ll;
			for (; ll; ll--)
				fui[n++] = (uint8_t)(l >> (8 * (ll - 1)));
		}
		return n;
	default:
		return 0;
	}
	fui[0] = TAG_FILE_UPDATE_INFO;
	fui[1] = 4;
	fui[2] = (uint8_t)(pos >> 8);
	fui[3] = (uint8_t)pos;
	fui[4] = (uint8_t)(nbytes >> 8);
	fui[5] = (uint8_t)nbytes;
	return 6;
}

struct file_arg {
	int flag;
	const uint8_t *aid;
	size_t aid_len;
	const uint8_t *path;
	size_t path_len;
};

static bool watches_file(const struct tk_record *rec, int idx, const void *arg)
{
	const struct file_arg *a = arg;
	unsigned int i;

	(void)idx;
	for (i = 0; i < TK_FILES_MAX; i++) {
		if ((rec->files[i].events & a->flag) &&
		    file_match(&rec->files[i], a->aid, a->aid_len, a->path, a->path_len))
			return true;
	}
	return false;
}

/* Envelope data of a file event: device identities, AID, file list and
 * the File Update Information objects of the updates */
static size_t file_envelope(uint8_t *buf, size_t size, uint8_t source, const uint8_t *aid, size_t aid_len,
			    const struct ss_cat_re_update *u, unsigned int count)
{
	uint8_t dev[] = { source, DEV_UICC }, list[1 + SS_CAT_RE_REMOTE_UPDATES * 8];
	size_t n = put_tlv(buf, size, 0, TAG_DEV_ID | CR, dev, sizeof(dev)), l = 1;
	unsigned int i;

	if (aid_len)
		n = put_tlv(buf, size, n, TAG_AID | CR, aid, aid_len);
	list[0] = (uint8_t)count;
	for (i = 0; i < count; i++) {
		memcpy(list + l, u[i].path, u[i].path_len);
		l += u[i].path_len;
	}
	n = put_tlv(buf, size, n, TAG_FILE_LIST | CR, list, l);
	for (i = 0; i < count && n; i++) {
		if (n + u[i].fui_len > size)
			break;
		memcpy(buf + n, u[i].fui, u[i].fui_len);
		n += u[i].fui_len;
	}
	return n;
}

static void external_update(struct ss_context *ctx, struct ss_apdu *apdu, bool btlv_complete_before)
{
	struct ss_cat_re_update u;
	struct file_arg a;
	uint8_t env[96];
	size_t n, aid_len;

	memset(&u, 0, sizeof(u));
	u.fui_len = (uint8_t)update_info(apdu, btlv_complete_before, u.fui);
	if (!u.fui_len || !ss_cat_re_file_path(&apdu->lchan->fs_path, u.path, &n, u.aid, &aid_len))
		return;
	u.path_len = (uint8_t)n;
	u.aid_len = (uint8_t)aid_len;
	if (ctx->remote_parent) {
		struct ss_cat_re *re = &ctx->remote_parent->cat_re;

		if (re->remote_count < SS_CAT_RE_REMOTE_UPDATES)
			re->remote[re->remote_count++] = u;
		return;
	}
	a.flag = FILE_EXTERNAL;
	a.aid = u.aid;
	a.aid_len = u.aid_len;
	a.path = u.path;
	a.path_len = u.path_len;
	n = file_envelope(env, sizeof(env), DEV_TERMINAL, u.aid, u.aid_len, &u, 1);
	trigger(ctx, SS_TK_EVENT_EXTERNAL_FILE_UPDATE, env, n, AV_ENVELOPE | AV_PROACTIVE, watches_file, &a, NULL,
		NULL);
}

/* A file deleted by the remote command string leaves the list */
static void remote_delete(struct ss_context *ctx, struct ss_apdu *apdu)
{
	struct ss_cat_re *re = &ctx->remote_parent->cat_re;
	uint8_t path[8], aid[16];
	size_t n, aid_len;
	unsigned int i, j;

	if (apdu->lc != 2 || !ss_cat_re_file_path(&apdu->lchan->fs_path, path, &n, aid, &aid_len) || n + 2 > 8)
		return;
	path[n] = apdu->cmd[0];
	path[n + 1] = apdu->cmd[1];
	n += 2;
	for (i = 0, j = 0; i < re->remote_count; i++) {
		if (re->remote[i].path_len >= n && memcmp(re->remote[i].path, path, n) == 0 &&
		    re->remote[i].aid_len == aid_len && memcmp(re->remote[i].aid, aid, aid_len) == 0)
			continue;
		re->remote[j++] = re->remote[i];
	}
	re->remote_count = j;
}

void ss_cat_re_remote_done(struct ss_context *ctx)
{
	struct ss_cat_re *re = &ctx->cat_re;
	struct ss_applet_instance inst;
	struct ss_cat_re_update mine[SS_CAT_RE_REMOTE_UPDATES];
	struct ss_toolkit tk;
	struct tk_record rec;
	struct candidate c[TK_INSTANCES_MAX];
	uint8_t env[200];
	const uint8_t *aid = NULL;
	size_t aid_len = 0, len;
	unsigned int i, j, k, count;
	int n = 0, nrec = rec_count();

	if (!re->remote_count)
		return;
	if (nrec < 0)
		nrec = 0;
	for (i = 0; i < (unsigned int)nrec && n < (int)SS_ARRAY_SIZE(c); i++) {
		if (!rec_read((int)i, &rec) || !rec_event(&rec, SS_TK_EVENT_REMOTE_FILE_UPDATE) ||
		    !app_get((int)i, &inst))
			continue;
		c[n].idx = (int)i;
		c[n].priority = rec.priority;
		c[n].seq = rec_seq(&rec);
		n++;
	}
	sort_candidates(c, n);
	for (k = 0; k < (unsigned int)n; k++) {
		if (!rec_read(c[k].idx, &rec))
			continue;
		/* the updates of the files this application registered */
		count = 0;
		for (i = 0; i < re->remote_count; i++) {
			for (j = 0; j < TK_FILES_MAX; j++) {
				if ((rec.files[j].events & FILE_REMOTE) &&
				    file_match(&rec.files[j], re->remote[i].aid, re->remote[i].aid_len,
					       re->remote[i].path, re->remote[i].path_len)) {
					mine[count++] = re->remote[i];
					if (re->remote[i].aid_len) {
						aid = re->remote[i].aid;
						aid_len = re->remote[i].aid_len;
					}
					break;
				}
			}
		}
		if (!count)
			continue;
		len = file_envelope(env, sizeof(env), DEV_NETWORK, aid, aid_len, mine, count);
		memset(&tk, 0, sizeof(tk));
		tk.ctx = ctx;
		tk.idx = c[k].idx;
		tk.event = SS_TK_EVENT_REMOTE_FILE_UPDATE;
		tk.env = env;
		tk.env_len = len;
		tk.rec = rec;
		re->busy = true;
		call_app(&tk);
		re->busy = false;
	}
	re->remote_count = 0;
	ss_cat_re_poll(ctx);
}

void ss_cat_re_before_apdu(struct ss_context *ctx, struct ss_apdu *apdu)
{
	struct ss_cat_re *re = &ctx->cat_re;

	(void)apdu;
	if (ctx->remote_parent || re->first_done)
		return;
	re->first_done = true;
	/* queued while a suspended state waits for RESUME (TS 102 241 6.1) */
	if (ctx->is_suspended) {
		re->first_queued = true;
		return;
	}
	trigger(ctx, SS_TK_EVENT_FIRST_COMMAND_AFTER_ATR, NULL, 0, 0, NULL, NULL, NULL, NULL);
}

void ss_cat_re_after_apdu(struct ss_context *ctx, struct ss_apdu *apdu, const uint8_t *adf_aid, size_t adf_aid_len,
			  bool btlv_complete_before)
{
	struct ss_cat_re *re = &ctx->cat_re;
	uint8_t aid[16], env[32];
	size_t aid_len, n;
	bool ok = ss_sw_is_successful(apdu->sw);

	if (!apdu->lchan)
		return;
	if (apdu->lchan->applet) {
		/* the application may have changed its registration (menu
		 * entries, events, poll interval) */
		if (!ctx->remote_parent)
			ss_cat_re_poll(ctx);
		return;
	}
	if (re->first_queued && !ctx->is_suspended) {
		re->first_queued = false;
		/* voided by a RESUME that worked */
		if (!(apdu->hdr.ins == TS_102_221_INS_SUSPEND_UICC && apdu->hdr.p1 == 0x01 && ok))
			trigger(ctx, SS_TK_EVENT_FIRST_COMMAND_AFTER_ATR, NULL, 0, 0, NULL, NULL, NULL, NULL);
	}
	if (!ok)
		return;
	switch (apdu->hdr.ins) {
	case TS_102_221_INS_UPDATE_RECORD:
		external_update(ctx, apdu, btlv_complete_before);
		if (!ctx->remote_parent)
			ss_uicc_cat_sms_update(apdu);
		break;
	case TS_102_221_INS_UPDATE_BINARY:
	case TS_102_221_INS_INCREASE:
	case TS_102_221_INS_SET_DATA:
		external_update(ctx, apdu, btlv_complete_before);
		break;
	case TS_102_222_INS_DELETE_FILE:
		if (ctx->remote_parent)
			remote_delete(ctx, apdu);
		break;
	case TS_102_221_INS_STATUS:
		if (!ctx->remote_parent)
			trigger(ctx, SS_TK_EVENT_STATUS_COMMAND, NULL, 0, 0, NULL, NULL, NULL, NULL);
		break;
	case TS_102_221_INS_TERMINAL_CAPABILITY:
		if (!ctx->remote_parent)
			trigger(ctx, SS_TK_EVENT_TERMINAL_CAPABILITY, NULL, 0, 0, NULL, NULL, NULL, NULL);
		break;
	default:
		break;
	}
	/* the application session of an ADF ended (TS 102 221 8.6) */
	if (!ctx->remote_parent && adf_aid_len) {
		aid_len = apdu->lchan->close_pending ? 0 : ss_cat_re_adf_aid(apdu->lchan, aid);
		if (aid_len != adf_aid_len || memcmp(aid, adf_aid, aid_len) != 0) {
			n = put_tlv(env, sizeof(env), 0, TAG_AID | CR, adf_aid, adf_aid_len);
			trigger(ctx, SS_TK_EVENT_APPLICATION_DESELECT, env, n, AV_ENVELOPE, NULL, NULL, NULL, NULL);
		}
	}
	if (!ctx->remote_parent)
		ss_cat_re_poll(ctx);
}

/* ------------------------------------------------------------------------
 * INSTALL and DELETE
 * ---------------------------------------------------------------------- */

/* Toolkit parameters: tag '80' in 'EA' (UICC), or 'CA' in 'EF' (SIM, with
 * the access domain first) */
struct tk_params {
	uint8_t priority, timers, text, menus, channels, msl, tar_count, services;
	uint8_t slots[TK_MENU_MAX][2];
	uint8_t tars[TK_TARS_MAX][3];
};

/* The value of the first TLV with a one byte tag and length */
static bool find_tl(const uint8_t *d, size_t len, uint8_t tag, const uint8_t **v, size_t *vlen)
{
	size_t pos = 0, l;

	while (pos + 2 <= len) {
		l = d[pos + 1];
		if (l == 0x81 && pos + 3 <= len) {
			l = d[pos + 2];
			if (pos + 3 + l > len)
				return false;
			if (d[pos] == tag) {
				*v = d + pos + 3;
				*vlen = l;
				return true;
			}
			pos += 3 + l;
			continue;
		}
		if (l > 0x7F || pos + 2 + l > len)
			return false;
		if (d[pos] == tag) {
			*v = d + pos + 2;
			*vlen = l;
			return true;
		}
		pos += 2 + l;
	}
	return false;
}

/* SW_OK with *found set when there are toolkit parameters */
static uint16_t parse_params(const uint8_t *params, size_t len, struct tk_params *p, bool *found)
{
	const uint8_t *ef = NULL, *ea = NULL, *v = NULL;
	size_t ef_len = 0, ea_len = 0, vlen = 0, pos = 0;
	bool sim = false;
	unsigned int i;

	*found = false;
	memset(p, 0, sizeof(*p));
	if (!params)
		return SS_SW_OK;
	find_tl(params, len, 0xEF, &ef, &ef_len);
	find_tl(params, len, 0xEA, &ea, &ea_len);
	if (ef && find_tl(ef, ef_len, 0xCA, &v, &vlen))
		sim = true;
	if (ea) {
		const uint8_t *u;
		size_t ulen;

		if (find_tl(ea, ea_len, 0x80, &u, &ulen)) {
			/* both kinds: TS 102 226 8.2.1.3.2.2 */
			if (sim)
				return SS_SW_ERR_DATA;
			v = u;
			vlen = ulen;
		}
	}
	if (!v)
		return SS_SW_OK;
	if (sim) {
		/* the access domain comes first */
		if (vlen < 1 || 1u + v[0] > vlen)
			return SS_SW_ERR_DATA;
		pos = 1u + v[0];
	}
	/* priority, timers, text length, menu entries */
	if (pos + 4 > vlen)
		return SS_SW_ERR_DATA;
	p->priority = v[pos++];
	p->timers = v[pos++];
	p->text = v[pos++];
	p->menus = v[pos++];
	/* 'CA' may end after the menu entries (TS 102 226 8.2.1.3.2.1: 6 to n
	 * bytes); the number of channels comes in '80' of 'EA' */
	if (p->priority == 0 || p->timers > TK_TIMERS || pos + 2u * p->menus + (sim ? 0 : 1) > vlen)
		return SS_SW_ERR_DATA;
	/* more than this card keeps */
	if (p->menus > TK_MENU_MAX || p->text > TK_TEXT_MAX)
		return SS_SW_ERR_NO_SPACE;
	for (i = 0; i < p->menus; i++) {
		p->slots[i][0] = v[pos++];
		p->slots[i][1] = v[pos++];
		if (p->slots[i][1] >= 0x80)
			return SS_SW_ERR_DATA;
	}
	p->channels = pos < vlen ? v[pos++] : 0;
	/* more than TS 102 223 allows (TS 102 226 8.2.1.3.2.3) */
	if (p->channels > TK_CHANNELS)
		return SS_SW_ERR_DATA;
	/* MSL and TARs */
	if (pos < vlen) {
		size_t l = v[pos++];

		if (pos + l > vlen || l > 1)
			return SS_SW_ERR_DATA;
		p->msl = l ? v[pos] : 0;
		pos += l;
	}
	if (pos < vlen) {
		size_t l = v[pos++];

		if (pos + l > vlen || l % 3 || l / 3 > TK_TARS_MAX)
			return SS_SW_ERR_DATA;
		p->tar_count = (uint8_t)(l / 3);
		memcpy(p->tars, v + pos, l);
		pos += l;
	}
	/* maximum number of services (TS 102 226 8.2.1.3.2.3: at most 8) */
	if (pos < vlen) {
		if (v[pos] > SS_TK_SERVICES)
			return SS_SW_ERR_DATA;
		p->services = v[pos];
	}
	*found = true;
	return SS_SW_OK;
}

/* A TAR already given to another toolkit application */
static bool tar_taken(const uint8_t *tar)
{
	struct tk_record rec;
	int i, j, n = rec_count();

	for (i = 0; i < n; i++) {
		if (!rec_read(i, &rec))
			continue;
		for (j = 0; j < rec.tar_count && j < TK_TARS_MAX; j++) {
			if (memcmp(rec.tars[j], tar, 3) == 0)
				return true;
		}
	}
	return false;
}

/* An item identifier given to an application, or waiting in its slots */
static bool item_taken(uint8_t id)
{
	struct tk_record rec;
	int i, j, n = rec_count();

	for (i = 0; i < n; i++) {
		if (!rec_read(i, &rec))
			continue;
		for (j = 0; j < TK_MENU_MAX; j++) {
			if ((rec.menu[j].order && rec.menu[j].id == id) ||
			    (rec.slots[j][0] != 0xFF && rec.slots[j][1] == id))
				return true;
		}
	}
	return false;
}

uint16_t ss_cat_re_install_check(const uint8_t *params, size_t len)
{
	struct tk_params p;
	bool found;
	uint16_t sw = parse_params(params, len, &p, &found);
	unsigned int i, j;

	if (sw != SS_SW_OK || !found)
		return sw;
	/* an item identifier already allocated, or twice in the parameters
	 * (TS 102 226 8.2.1.3.2.3) */
	for (i = 0; i < p.menus; i++) {
		if (!p.slots[i][1])
			continue;
		if (item_taken(p.slots[i][1]))
			return SS_SW_ERR_DATA;
		for (j = 0; j < i; j++) {
			if (p.slots[j][1] == p.slots[i][1])
				return SS_SW_ERR_DATA;
		}
	}
	for (i = 0; i < p.tar_count; i++) {
		if (tar_taken(p.tars[i]))
			return SS_SW_ERR_DATA;
	}
	if (rec_count() < 0)
		return SS_SW_ERR_NO_SPACE;
	return SS_SW_OK;
}

uint16_t ss_cat_re_install(int idx, const uint8_t *params, size_t len)
{
	struct tk_params p;
	struct tk_record rec, other;
	uint8_t svc[SS_TK_SERVICES_LEN];
	uint16_t seq = 0, s;
	bool found;
	int i, n = rec_count();
	uint16_t sw = parse_params(params, len, &p, &found);

	if (sw != SS_SW_OK)
		return sw;
	if (!found)
		return n > idx ? (rec_write(idx, NULL) < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK) : SS_SW_OK;
	if (n <= idx)
		return SS_SW_ERR_NO_SPACE;
	for (i = 0; i < n; i++) {
		if (i != idx && rec_read(i, &other) && (s = rec_seq(&other)) > seq)
			seq = s;
	}
	memset(&rec, 0, sizeof(rec));
	rec.used = TK_USED;
	rec.priority = p.priority;
	rec.max_timers = p.timers;
	rec.max_text = p.text;
	rec.max_menus = p.menus;
	rec.max_channels = p.channels;
	rec.seq[0] = (uint8_t)((seq + 1) >> 8);
	rec.seq[1] = (uint8_t)(seq + 1);
	memset(rec.slots, 0xFF, sizeof(rec.slots));
	memcpy(rec.slots, p.slots, 2u * p.menus);
	rec.msl = p.msl;
	rec.tar_count = p.tar_count;
	memcpy(rec.tars, p.tars, sizeof(rec.tars));
	/* without TAR values the TAR of the AID, its bytes 13 to 15 (TS 102 226
	 * 8.2.1.3.2.7, TS 101 220 annex D), unless another has it */
#ifndef CONFIG_DISABLE_GP
	if (!p.tar_count) {
		struct ss_applet_instance inst;

		if (ss_applet_registry_read(idx, &inst) == 1 && inst.aid_len == 16 && !tar_taken(inst.aid + 12)) {
			rec.tar_count = 1;
			memcpy(rec.tars[0], inst.aid + 12, 3);
		}
	}
#endif
	/* services need EF A011 */
	svc[0] = p.services;
	svc[1] = 0;
	if (svc_write(idx, svc) < 0 && p.services)
		return SS_SW_ERR_NO_SPACE;
	mx_clear(idx);
	return rec_write(idx, &rec) < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK;
}

void ss_cat_re_state_changed(struct ss_context *ctx, int idx)
{
	struct ss_context *mc = main_ctx(ctx);
	struct tk_record rec;
	unsigned int j;

	if (!mc || !rec_read(idx, &rec))
		return;
	for (j = 0; j < TK_MENU_MAX; j++)
		if (rec.menu[j].order)
			mc->cat_re.menu_dirty = true;
	mc->cat_re.events_dirty = true;
	mc->cat_re.poll_dirty = true;
}

void ss_cat_re_uninstall(struct ss_context *ctx, int idx)
{
	struct ss_context *mc = main_ctx(ctx);
	struct ss_toolkit tk;
	unsigned int j;
	int i;

	memset(&tk, 0, sizeof(tk));
	tk.ctx = ctx;
	tk.idx = idx;
	if (!rec_read(idx, &tk.rec))
		return;
	/* its menu entries leave the list */
	for (j = 0; j < TK_MENU_MAX; j++) {
		uint8_t order = tk.rec.menu[j].order;

		if (!order)
			continue;
		tk.rec.menu[j].order = 0;
		menu_shift(&tk, (uint8_t)(order + 1), -1);
		if (mc)
			mc->cat_re.menu_dirty = true;
	}
	if (mc) {
		for (i = 1; i <= TK_CHANNELS; i++) {
			if (mc->cat_re.channel_owner[i] == idx + 1)
				mc->cat_re.channel_owner[i] = 0;
		}
		for (j = 0; j < SS_TK_SERVICES; j++) {
			if (mc->cat_re.service_owner[j] == idx + 1)
				mc->cat_re.service_owner[j] = 0;
		}
		mc->cat_re.events_dirty = true;
		mc->cat_re.poll_dirty = true;
		if (mc->cat_re.cmd_owner == idx)
			mc->cat_re.cmd_cb = NULL;
	}
	/* its service identifiers are free again */
	{
		static const uint8_t none[SS_TK_SERVICES_LEN] = { 0 };

		svc_write(idx, none);
	}
	mx_clear(idx);
	rec_write(idx, NULL);
}

/* The registration at installation: the module's process_toolkit() with
 * event 0 and the registry only */
void ss_cat_re_installed(struct ss_context *ctx, int idx)
{
	struct ss_toolkit tk;

	memset(&tk, 0, sizeof(tk));
	tk.ctx = ctx;
	tk.idx = idx;
	tk.event = 0;
	if (rec_read(idx, &tk.rec))
		call_app(&tk);
}

struct ss_toolkit *ss_tk_open(const uint8_t *aid, size_t aid_len)
{
#ifndef CONFIG_DISABLE_GP
	struct ss_applet_instance inst;
	struct ss_toolkit *tk;
	int idx;

	if (!aid || aid_len > sizeof(inst.aid))
		return NULL;
	idx = ss_applet_registry_find(aid, aid_len, &inst);
	if (idx < 0)
		return NULL;
	tk = SS_ALLOC(struct ss_toolkit);
	if (!tk)
		return NULL;
	memset(tk, 0, sizeof(*tk));
	tk->ctx = ss_applet_ctx();
	tk->idx = idx;
	if (!rec_read(idx, &tk->rec)) {
		SS_FREE(tk);
		return NULL;
	}
	memcpy(tk->aid_buf, aid, aid_len);
	tk->aid = tk->aid_buf;
	tk->aid_len = aid_len;
	return tk;
#else
	(void)aid;
	(void)aid_len;
	return NULL;
#endif
}

void ss_tk_close(struct ss_toolkit *tk)
{
	if (!tk)
		return;
	tk_finish(tk);
	SS_FREE(tk);
}
