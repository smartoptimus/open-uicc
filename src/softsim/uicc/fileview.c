/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * File access of card applications, see <open-uicc/softsim/fileview.h>.
 *
 * Access domains (file SS_ACCESS_DOMAIN_FID, record n for record n of the
 * application registry): up to four entries of kind (1 FileView, 2
 * AdminFileView), the AID of the file system (none: the UICC file
 * system), the access domain parameter and data. INSTALL writes them from
 * the UICC access and administrative access parameters ('EA' / '81', '82')
 * or the access domain of the SIM toolkit parameters ('EF' / 'CA').
 *
 * A view runs the commands of TS 102 221 and TS 102 222 on a context of
 * its own, whose access domain access.c uses in place of the PIN states.
 */

#include <errno.h>
#include <string.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/fileview.h>
#include <open-uicc/softsim/list.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#include <open-uicc/softsim/utils.h>
#include "applet.h"
#include "cat_re.h"
#include "context.h"
#include "fcp.h"
#include "fileview_int.h"
#include "fs.h"
#include "fs_utils.h"
#include "sfi.h"
#include "sw.h"
#include "uicc_lchan.h"
#include "utils.h"

#define AD_ENTRIES 4
#define KIND_ACCESS 1
#define KIND_ADMIN 2

struct ad_entry {
	uint8_t kind;
	uint8_t aid_len;
	uint8_t aid[16];
	uint8_t adp;
	uint8_t add[3];
} __attribute__((packed));

struct ad_record {
	struct ad_entry e[AD_ENTRIES];
} __attribute__((packed));

_Static_assert(sizeof(struct ad_record) == SS_ACCESS_DOMAIN_REC_LEN, "access domain record length");

struct ss_fileview {
	struct ss_context *ctx;
	/* the root of the view: the ADF of this AID, or the MF */
	uint8_t aid[16];
	size_t aid_len;
	bool admin;
};

/* ------------------------------------------------------------------------
 * The access domain EF
 * ---------------------------------------------------------------------- */

static int ad_path(struct ss_list *path)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, SS_ACCESS_DOMAIN_FID) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || !file->fcp_file_descr || file->fcp_file_descr->record_len != SS_ACCESS_DOMAIN_REC_LEN)
		return -1;
	return file->fcp_file_descr->number_of_records;
}

static bool ad_read(int idx, struct ad_record *rec)
{
	struct ss_list path;
	struct ss_buf *buf = NULL;
	int n = ad_path(&path);
	bool ok = false;

	if (n > 0 && idx >= 0 && idx < n)
		buf = ss_fs_read_file_record(&path, (size_t)idx + 1);
	if (buf && buf->len == sizeof(*rec)) {
		memcpy(rec, buf->data, sizeof(*rec));
		ok = true;
	}
	ss_buf_free(buf);
	ss_path_reset(&path);
	return ok;
}

static int ad_write(int idx, const struct ad_record *rec)
{
	struct ss_list path;
	uint8_t raw[SS_ACCESS_DOMAIN_REC_LEN];
	int n = ad_path(&path), rc = -1;

	if (rec)
		memcpy(raw, rec, sizeof(raw));
	else
		memset(raw, 0xFF, sizeof(raw));
	if (n > 0 && idx >= 0 && idx < n)
		rc = ss_fs_write_file_record(&path, (size_t)idx + 1, raw, sizeof(raw)) < 0 ? -1 : 0;
	ss_path_reset(&path);
	return rc;
}

/* ------------------------------------------------------------------------
 * INSTALL
 * ---------------------------------------------------------------------- */

static bool find_tl(const uint8_t *d, size_t len, uint8_t tag, const uint8_t **v, size_t *vlen)
{
	size_t pos = 0, l, h;

	while (pos + 2 <= len) {
		l = d[pos + 1];
		h = 2;
		if (l == 0x81) {
			if (pos + 3 > len)
				return false;
			l = d[pos + 2];
			h = 3;
		} else if (l > 0x7F) {
			return false;
		}
		if (pos + h + l > len)
			return false;
		if (d[pos] == tag) {
			*v = d + pos + h;
			*vlen = l;
			return true;
		}
		pos += h + l;
	}
	return false;
}

/* One access domain (TS 102 226 8.2.1.3.2.5) into an entry */
static uint16_t domain(const uint8_t *ad, size_t len, struct ad_entry *e)
{
	if (len < 1)
		return SS_SW_ERR_DATA;
	e->adp = ad[0];
	memset(e->add, 0, sizeof(e->add));
	switch (ad[0]) {
	case SS_ADP_FULL:
	case SS_ADP_NONE:
		return len == 1 ? SS_SW_OK : SS_SW_ERR_DATA;
	case SS_ADP_UICC:
		if (len != 4)
			return SS_SW_ERR_DATA;
		memcpy(e->add, ad + 1, 3);
		return SS_SW_OK;
	default:
		/* not supported (8.2.1.3.2.5.1) */
		return SS_SW_ERR_DATA;
	}
}

/* The entries of the UICC (administrative) access parameters: per file
 * system the AID, the access domain and its DAP (8.2.1.3.2.2.2) */
static uint16_t access_list(const uint8_t *v, size_t len, uint8_t kind, struct ad_record *rec, unsigned int *n)
{
	size_t pos = 0, aid_len, ad_len, dap_len;
	uint16_t sw;

	while (pos < len) {
		struct ad_entry e;

		aid_len = v[pos++];
		if ((aid_len && (aid_len < 5 || aid_len > 16)) || pos + aid_len + 1 > len)
			return SS_SW_ERR_DATA;
		memset(&e, 0, sizeof(e));
		e.kind = kind;
		e.aid_len = (uint8_t)aid_len;
		memcpy(e.aid, v + pos, aid_len);
		pos += aid_len;
		ad_len = v[pos++];
		if (pos + ad_len + 1 > len)
			return SS_SW_ERR_DATA;
		sw = domain(v + pos, ad_len, &e);
		if (sw != SS_SW_OK)
			return sw;
		pos += ad_len;
		/* the DAP is optional for the card issuer's policy; this card
		 * does not ask for it */
		dap_len = v[pos++];
		if (pos + dap_len > len)
			return SS_SW_ERR_DATA;
		pos += dap_len;
		if (*n >= AD_ENTRIES)
			return SS_SW_ERR_NO_SPACE;
		rec->e[(*n)++] = e;
	}
	return SS_SW_OK;
}

static uint16_t parse(const uint8_t *params, size_t len, struct ad_record *rec, bool *found)
{
	const uint8_t *ea, *ef, *v;
	size_t ea_len, ef_len, vlen;
	unsigned int n = 0;
	uint16_t sw;

	memset(rec, 0xFF, sizeof(*rec));
	*found = false;
	if (!params)
		return SS_SW_OK;
	if (find_tl(params, len, 0xEA, &ea, &ea_len)) {
		if (find_tl(ea, ea_len, 0x81, &v, &vlen)) {
			sw = access_list(v, vlen, KIND_ACCESS, rec, &n);
			if (sw != SS_SW_OK)
				return sw;
		}
		if (find_tl(ea, ea_len, 0x82, &v, &vlen)) {
			sw = access_list(v, vlen, KIND_ADMIN, rec, &n);
			if (sw != SS_SW_OK)
				return sw;
		}
	}
	/* SIM file access and toolkit parameters: the access domain comes
	 * first and is for the UICC file system */
	if (find_tl(params, len, 0xEF, &ef, &ef_len) && find_tl(ef, ef_len, 0xCA, &v, &vlen)) {
		struct ad_entry e;

		if (vlen < 1 || 1u + v[0] > vlen)
			return SS_SW_ERR_DATA;
		memset(&e, 0, sizeof(e));
		e.kind = KIND_ACCESS;
		sw = domain(v + 1, v[0], &e);
		if (sw != SS_SW_OK)
			return sw;
		if (n >= AD_ENTRIES)
			return SS_SW_ERR_NO_SPACE;
		rec->e[n++] = e;
	}
	*found = n > 0;
	return SS_SW_OK;
}

uint16_t ss_fv_install_check(const uint8_t *params, size_t len)
{
	struct ad_record rec;
	bool found;

	return parse(params, len, &rec, &found);
}

uint16_t ss_fv_install(int idx, const uint8_t *params, size_t len)
{
	struct ad_record rec;
	bool found;
	uint16_t sw = parse(params, len, &rec, &found);
	struct ss_list path;
	int n = ad_path(&path);

	ss_path_reset(&path);
	if (sw != SS_SW_OK)
		return sw;
	if (!found)
		return n > idx ? (ad_write(idx, NULL) < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK) : SS_SW_OK;
	if (n <= idx)
		return SS_SW_ERR_NO_SPACE;
	return ad_write(idx, &rec) < 0 ? SS_SW_ERR_MEMORY : SS_SW_OK;
}

void ss_fv_uninstall(int idx)
{
	struct ss_list path;
	int n = ad_path(&path);

	ss_path_reset(&path);
	if (n > idx)
		ad_write(idx, NULL);
}

/* ------------------------------------------------------------------------
 * Views
 * ---------------------------------------------------------------------- */

/* One command on the view's context: response data to out (at most
 * *out_len, set to the length); a case 4 answer comes with GET RESPONSE */
static uint16_t xfer(struct ss_fileview *fv, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc,
		     bool le, uint8_t p3_le, uint8_t *out, size_t *out_len)
{
	uint8_t cmd[5 + 255], rsp[2 + 258], gr[5] = { 0x00, 0xC0, 0x00, 0x00, 0x00 };
	size_t used, n, room = out_len ? *out_len : 0;
	uint16_t sw;

	if (lc > 255)
		return SS_SW_ERR_LENGTH;
	/* INCREASE, RESIZE FILE, RETRIEVE DATA, SET DATA: class '80' */
	cmd[0] = (ins == 0x32 || ins == 0xD4 || ins == 0xCB || ins == 0xDB) ? 0x80 : 0x00;
	cmd[1] = ins;
	cmd[2] = p1;
	cmd[3] = p2;
	cmd[4] = lc ? (uint8_t)lc : (le ? p3_le : 0);
	if (lc)
		memcpy(cmd + 5, data, lc);
	used = 5 + lc;
	n = ss_transact(fv->ctx, rsp, sizeof(rsp), cmd, &used);
	if (n < 2)
		return SS_SW_ERR_UNKNOWN;
	sw = (uint16_t)(rsp[n - 2] << 8 | rsp[n - 1]);
	n -= 2;
	if ((sw >> 8) == 0x61) {
		gr[4] = (uint8_t)sw;
		used = sizeof(gr);
		n = ss_transact(fv->ctx, rsp, sizeof(rsp), gr, &used);
		if (n < 2)
			return SS_SW_ERR_UNKNOWN;
		sw = (uint16_t)(rsp[n - 2] << 8 | rsp[n - 1]);
		n -= 2;
	} else if (lc && le && n == 0 && ((sw >> 8) == 0x62 || (sw >> 8) == 0x63)) {
		/* case 4 with a warning (RETRIEVE DATA '62F1'): the data come
		 * with GET RESPONSE, the warning stays */
		uint16_t warn = sw;

		used = sizeof(gr);
		n = ss_transact(fv->ctx, rsp, sizeof(rsp), gr, &used);
		if (n >= 2 && (rsp[n - 2] == 0x6C)) {
			gr[4] = rsp[n - 1];
			used = sizeof(gr);
			n = ss_transact(fv->ctx, rsp, sizeof(rsp), gr, &used);
		}
		if (n < 2)
			return SS_SW_ERR_UNKNOWN;
		sw = (uint16_t)(rsp[n - 2] << 8 | rsp[n - 1]);
		n -= 2;
		if (ss_sw_is_successful(sw))
			sw = warn;
		else
			n = 0;
	}
	if (out_len) {
		if (n > room)
			n = room;
		if (n)
			memcpy(out, rsp, n);
		*out_len = n;
	}
	return sw;
}

static struct ss_lchan *view_lchan(struct ss_fileview *fv)
{
	return &fv->ctx->lchan;
}

/* Whether the current file of the view is inside its file system */
static bool inside(struct ss_fileview *fv)
{
	const struct ss_list *path = &view_lchan(fv)->fs_path;
	const struct ss_file *file;
	unsigned int i = 0;
	bool in_adf = false;

	SS_LIST_FOR_EACH(path, file, const struct ss_file, list) {
		struct ss_buf name;
		bool is_adf = file->fci && ss_fcp_get_tag_min_len(file->fci, TS_102_221_IEI_FCP_DF_NAME, 1, &name) == 0;

		if (is_adf) {
			if (!fv->aid_len || i != 1 || name.len < fv->aid_len ||
			    memcmp(name.data, fv->aid, fv->aid_len) != 0)
				return false;
			in_adf = true;
		}
		i++;
	}
	/* an ADF view never goes up to the MF and its other files */
	return fv->aid_len ? in_adf : true;
}

/* SELECT, confined to the file system of the view */
static uint16_t view_select(struct ss_fileview *fv, uint8_t p1, const uint8_t *data, size_t len, uint8_t *fcp,
			    size_t *fcp_len)
{
	struct ss_lchan *lchan = view_lchan(fv);
	struct ss_list backup;
	uint16_t sw;

	ss_list_init(&backup);
	ss_fs_utils_path_clone(&backup, &lchan->fs_path);
	sw = xfer(fv, 0xA4, p1, fcp ? 0x04 : 0x0C, data, len, false, 0, fcp, fcp_len);
	if (ss_sw_is_successful(sw) && !inside(fv)) {
		ss_path_reset(&lchan->fs_path);
		ss_fs_utils_path_select(&lchan->fs_path, &backup);
		if (fcp_len)
			*fcp_len = 0;
		sw = SS_SW_ERR_FILE_NOT_FOUND;
	}
	ss_path_reset(&backup);
	return sw;
}

struct ss_fileview *ss_fv_open(const uint8_t *app_aid, size_t app_aid_len, const uint8_t *fs_aid, size_t fs_aid_len,
			       bool admin)
{
	struct ss_applet_instance inst;
	struct ad_record rec;
	struct ss_fileview *fv;
	const struct ad_entry *found = NULL;
	unsigned int i;
	int idx;

	if (!app_aid || (fs_aid_len && !fs_aid) || fs_aid_len > 16)
		return NULL;
	idx = ss_applet_registry_find(app_aid, app_aid_len, &inst);
	if (idx < 0 || !ad_read(idx, &rec))
		return NULL;
	for (i = 0; i < AD_ENTRIES; i++) {
		const struct ad_entry *e = &rec.e[i];

		if (e->kind != (admin ? KIND_ADMIN : KIND_ACCESS) || e->aid_len != fs_aid_len ||
		    (fs_aid_len && memcmp(e->aid, fs_aid, fs_aid_len) != 0))
			continue;
		found = e;
		break;
	}
	if (!found || found->adp == SS_ADP_NONE)
		return NULL;

	fv = SS_ALLOC(struct ss_fileview);
	if (!fv)
		return NULL;
	memset(fv, 0, sizeof(*fv));
	fv->ctx = ss_new_reporting_ctx(NULL);
	if (!fv->ctx) {
		SS_FREE(fv);
		return NULL;
	}
	ss_reset(fv->ctx);
	fv->ctx->access_domain.on = true;
	fv->ctx->access_domain.adp = found->adp;
	memcpy(fv->ctx->access_domain.add, found->add, 3);
	fv->admin = admin;
	ss_fs_select(&fv->ctx->lchan.fs_path, 0x3F00);
	if (fs_aid_len) {
		memcpy(fv->aid, fs_aid, fs_aid_len);
		fv->aid_len = fs_aid_len;
		/* the ADF, as SELECT by AID selects it */
		if (!ss_sw_is_successful(xfer(fv, 0xA4, 0x04, 0x0C, fs_aid, fs_aid_len, false, 0, NULL, NULL)) ||
		    !inside(fv)) {
			ss_fv_close(fv);
			return NULL;
		}
	}
	return fv;
}

void ss_fv_close(struct ss_fileview *fv)
{
	if (!fv)
		return;
	ss_free_ctx(fv->ctx);
	ss_memzero(fv, sizeof(*fv));
	SS_FREE(fv);
}

uint16_t ss_fv_select(struct ss_fileview *fv, uint16_t fid, uint8_t *fcp, size_t *fcp_len)
{
	uint8_t d[2] = { (uint8_t)(fid >> 8), (uint8_t)fid };

	return view_select(fv, 0x00, d, sizeof(d), fcp, fcp_len);
}

uint16_t ss_fv_select_path(struct ss_fileview *fv, const uint8_t *path, size_t path_len, uint8_t *fcp, size_t *fcp_len)
{
	uint16_t sw;

	if (!path || path_len < 2 || path_len % 2 || path_len > 16)
		return SS_SW_ERR_DATA;
	if (!fv->aid_len)
		/* from the MF, without its FID */
		return view_select(fv, 0x08, path, path_len, fcp, fcp_len);
	/* from the ADF: select it, then the path below it */
	sw = view_select(fv, 0x04, fv->aid, fv->aid_len, NULL, NULL);
	if (!ss_sw_is_successful(sw))
		return sw;
	return view_select(fv, 0x09, path, path_len, fcp, fcp_len);
}

uint16_t ss_fv_select_sfi(struct ss_fileview *fv, uint8_t sfi)
{
	int fid;

	/* SFI 1 to 30 of an EF of the current DF */
	if (sfi < 1 || sfi > 30)
		return SS_SW_ERR_FILE_NOT_FOUND;
	fid = ss_sfi_resolve(&view_lchan(fv)->fs_path, sfi);
	if (fid < 0)
		return SS_SW_ERR_FILE_NOT_FOUND;
	return ss_fv_select(fv, (uint16_t)fid, NULL, NULL);
}

bool ss_fv_path(struct ss_fileview *fv, uint8_t *path, size_t *path_len, uint8_t *aid, size_t *aid_len)
{
	*path_len = 0;
	*aid_len = 0;
	return fv && !ss_list_empty(&view_lchan(fv)->fs_path) &&
	       ss_cat_re_file_path(&view_lchan(fv)->fs_path, path, path_len, aid, aid_len);
}

uint16_t ss_fv_status(struct ss_fileview *fv, uint8_t *fcp, size_t *fcp_len)
{
	return xfer(fv, 0xF2, 0x00, 0x00, NULL, 0, true, 0, fcp, fcp_len);
}

uint16_t ss_fv_gsm(struct ss_fileview *fv, const uint8_t *cmd, size_t cmd_len, uint8_t *out, size_t *out_len)
{
	uint8_t buf[5 + 255], rsp[2 + 258], gr[5] = { 0xA0, 0xC0, 0x00, 0x00, 0x00 };
	size_t used, n, room = out_len ? *out_len : 0;
	uint16_t sw;

	if (out_len)
		*out_len = 0;
	if (cmd_len < 5 || cmd_len > sizeof(buf) || (cmd_len > 5 && cmd_len != 5u + cmd[4]))
		return SS_SW_ERR_LENGTH;
	memcpy(buf, cmd, cmd_len);
	buf[0] = 0xA0;
	used = cmd_len;
	n = ss_transact(fv->ctx, rsp, sizeof(rsp), buf, &used);
	if (n < 2)
		return SS_SW_ERR_UNKNOWN;
	sw = (uint16_t)(rsp[n - 2] << 8 | rsp[n - 1]);
	n -= 2;
	if ((sw >> 8) == 0x9F) {
		gr[4] = (uint8_t)sw;
		used = sizeof(gr);
		n = ss_transact(fv->ctx, rsp, sizeof(rsp), gr, &used);
		if (n < 2)
			return SS_SW_ERR_UNKNOWN;
		sw = (uint16_t)(rsp[n - 2] << 8 | rsp[n - 1]);
		n -= 2;
	}
	if (out_len) {
		if (n > room)
			n = room;
		if (n)
			memcpy(out, rsp, n);
		*out_len = n;
	}
	return sw;
}

bool ss_fv_ef(struct ss_fileview *fv, uint8_t *structure, uint16_t *rec_len, uint16_t *records, uint32_t *size)
{
	struct ss_list *path = &view_lchan(fv)->fs_path;
	const struct ss_file *f = ss_get_file_from_path(path);
	const struct ss_fcp_file_descr *d;

	*structure = 0;
	*rec_len = 0;
	*records = 0;
	*size = 0;
	if (!f || !f->fcp_file_descr || f->fcp_file_descr->type == SS_FCP_DF_OR_ADF)
		return false;
	d = f->fcp_file_descr;
	if (d->structure == SS_FCP_LINEAR_FIXED || d->structure == SS_FCP_CYCLIC) {
		*structure = d->structure == SS_FCP_CYCLIC ? 0x03 : 0x01;
		*rec_len = (uint16_t)d->record_len;
		*records = (uint16_t)d->number_of_records;
		*size = (uint32_t)d->record_len * d->number_of_records;
	} else {
		*size = (uint32_t)ss_storage_get_file_len(path);
	}
	return true;
}

uint16_t ss_fv_read_binary(struct ss_fileview *fv, uint16_t offset, uint8_t *data, size_t len)
{
	size_t n = len;
	uint16_t sw;

	if (len == 0 || len > 256 || offset > 0x7FFF)
		return SS_SW_ERR_LENGTH;
	sw = xfer(fv, 0xB0, (uint8_t)(offset >> 8), (uint8_t)offset, NULL, 0, true, (uint8_t)len, data, &n);
	if (sw == SS_SW_OK && n != len)
		return SS_SW_ERR_LENGTH;
	return sw;
}

uint16_t ss_fv_update_binary(struct ss_fileview *fv, uint16_t offset, const uint8_t *data, size_t len)
{
	if (len == 0 || len > 255 || offset > 0x7FFF)
		return SS_SW_ERR_LENGTH;
	return xfer(fv, 0xD6, (uint8_t)(offset >> 8), (uint8_t)offset, data, len, false, 0, NULL, NULL);
}

uint16_t ss_fv_read_record(struct ss_fileview *fv, uint8_t record, uint8_t mode, uint8_t *data, size_t len)
{
	size_t n = len;
	uint16_t sw;

	if (len == 0 || len > 255)
		return SS_SW_ERR_LENGTH;
	sw = xfer(fv, 0xB2, record, mode, NULL, 0, true, (uint8_t)len, data, &n);
	if (sw == SS_SW_OK && n != len)
		return SS_SW_ERR_LENGTH;
	return sw;
}

uint16_t ss_fv_read_record_full(struct ss_fileview *fv, uint8_t record, uint8_t mode, uint8_t *data, size_t *len)
{
	size_t n = *len;
	uint16_t sw;

	/* Le '00', then the record length that '6Cxx' gives */
	sw = xfer(fv, 0xB2, record, mode, NULL, 0, true, 0, data, &n);
	if ((sw >> 8) == 0x6C) {
		n = *len;
		sw = xfer(fv, 0xB2, record, mode, NULL, 0, true, (uint8_t)sw, data, &n);
	}
	*len = ss_sw_is_successful(sw) ? n : 0;
	return sw;
}

uint16_t ss_fv_update_record(struct ss_fileview *fv, uint8_t record, uint8_t mode, const uint8_t *data, size_t len)
{
	if (len == 0 || len > 255)
		return SS_SW_ERR_LENGTH;
	return xfer(fv, 0xDC, record, mode, data, len, false, 0, NULL, NULL);
}

uint16_t ss_fv_search_record(struct ss_fileview *fv, const uint8_t *pattern, size_t len, uint8_t *found, size_t *count)
{
	if (len == 0 || len > 255)
		return SS_SW_ERR_LENGTH;
	return xfer(fv, 0xA2, 0x01, 0x04, pattern, len, true, 0, found, count);
}

uint16_t ss_fv_search(struct ss_fileview *fv, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, uint8_t *found,
		      size_t *count)
{
	if (len == 0 || len > 255)
		return SS_SW_ERR_LENGTH;
	return xfer(fv, 0xA2, p1, p2, data, len, true, 0, found, count);
}

uint16_t ss_fv_increase(struct ss_fileview *fv, const uint8_t *value, size_t len, uint8_t *result, size_t *result_len)
{
	if (len == 0 || len > 255)
		return SS_SW_ERR_LENGTH;
	return xfer(fv, 0x32, 0x00, 0x00, value, len, true, 0, result, result_len);
}

/* P2 of RETRIEVE DATA and SET DATA (TS 102 221 table 11.35): first block
 * '80', next block '00'; no SFI */
#define BTLV_FIRST 0x80
#define BTLV_NEXT 0x00

uint16_t ss_fv_retrieve_data(struct ss_fileview *fv, uint32_t tag, bool first, uint8_t *data, size_t *len)
{
	uint8_t t[3];
	size_t n = 0;

	if (!len || !*len || (first && (tag == 0 || tag > 0xFFFFFF)))
		return SS_SW_ERR_LENGTH;
	if (first) {
		if (tag > 0xFFFF)
			t[n++] = (uint8_t)(tag >> 16);
		if (tag > 0xFF)
			t[n++] = (uint8_t)(tag >> 8);
		t[n++] = (uint8_t)tag;
	}
	if (*len > 256)
		*len = 256;
	return xfer(fv, 0xCB, 0x00, first ? BTLV_FIRST : BTLV_NEXT, t, n, true, (uint8_t)*len, data, len);
}

uint16_t ss_fv_set_data(struct ss_fileview *fv, bool first, const uint8_t *data, size_t len)
{
	if (len == 0 || len > 255)
		return SS_SW_ERR_LENGTH;
	return xfer(fv, 0xDB, 0x00, first ? BTLV_FIRST : BTLV_NEXT, data, len, false, 0, NULL, NULL);
}

uint16_t ss_fv_activate(struct ss_fileview *fv)
{
	return xfer(fv, 0x44, 0x00, 0x00, NULL, 0, false, 0, NULL, NULL);
}

uint16_t ss_fv_deactivate(struct ss_fileview *fv)
{
	return xfer(fv, 0x04, 0x00, 0x00, NULL, 0, false, 0, NULL, NULL);
}

uint16_t ss_fv_create_file(struct ss_fileview *fv, const uint8_t *fcp, size_t fcp_len)
{
	uint16_t sw;

	if (!fv->admin)
		return SS_SW_ERR_SECURITY_STATUS;
	sw = xfer(fv, 0xE0, 0x00, 0x00, fcp, fcp_len, false, 0, NULL, NULL);
	/* a new DF is current and must be in the file system as well */
	if (ss_sw_is_successful(sw) && !inside(fv))
		return SS_SW_ERR_UNKNOWN;
	return sw;
}

uint16_t ss_fv_delete_file(struct ss_fileview *fv, uint16_t fid)
{
	uint8_t d[2] = { (uint8_t)(fid >> 8), (uint8_t)fid };

	if (!fv->admin)
		return SS_SW_ERR_SECURITY_STATUS;
	return xfer(fv, 0xE4, 0x00, 0x00, d, sizeof(d), false, 0, NULL, NULL);
}

uint16_t ss_fv_resize_file(struct ss_fileview *fv, const uint8_t *data, size_t len)
{
	if (!fv->admin)
		return SS_SW_ERR_SECURITY_STATUS;
	return xfer(fv, 0xD4, 0x00, 0x00, data, len, false, 0, NULL, NULL);
}
