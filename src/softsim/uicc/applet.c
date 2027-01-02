/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Card applications next to the file system: the registry of executable
 * modules (registered by the integrator or a load file handler), the
 * registry of their instances (kept in an EF), selection by AID and the
 * routing of the commands of a logical channel to the selected application.
 *
 * Selection follows ISO/IEC 7816-4 7.1.1 and GlobalPlatform Card
 * Specification v2.3.1 11.9: SELECT by DF name with the complete AID or a
 * right-truncated one; an application that is not SELECTABLE or that is
 * LOCKED cannot be selected, and while the card is CARD_LOCKED or TERMINATED
 * only the Issuer Security Domain can be selected (5.1.1).
 */

#include <assert.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/utils.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>
#include "fcp.h"
#include "applet.h"
#include "apdu.h"
#include "context.h"
#include "fs.h"
#include "sw.h"
#include "uicc_ins.h"
#include "uicc_lchan.h"
#include "ara.h"
#include "utils.h"

const uint8_t ss_gp_isd_aid[8] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00 };

/* Shortest right-truncated AID accepted for SELECT: the RID */
#define AID_MIN_PARTIAL 5

static const struct ss_applet_module *modules[SS_APPLET_MODULES_MAX];

/* modules built into the firmware, after the registered ones */
static const struct ss_applet_module *const builtin[SS_APPLET_BUILTIN] = { &ss_ara_module, &ss_gp_sd_module,
									   &ss_gp_casd_module };
static const struct ss_applet_loader *loader;

/*! Register an executable module.
 *  \param[in] module module description; must stay valid while registered.
 *  \returns 0 on success, -1 if the description is invalid, a module with
 *  the same load file and module AID is registered, or no slot is left. */
int ss_applet_register_module(const struct ss_applet_module *module)
{
	unsigned int i;
	int free_slot = -1;

	if (!module || !module->ops || !module->ops->process || module->module_aid_len < AID_MIN_PARTIAL ||
	    module->module_aid_len > SS_APPLET_AID_MAX || module->elf_aid_len < AID_MIN_PARTIAL ||
	    module->elf_aid_len > SS_APPLET_AID_MAX)
		return -1;

	for (i = 0; i < SS_APPLET_MODULES_MAX; i++) {
		if (!modules[i]) {
			if (free_slot < 0)
				free_slot = i;
			continue;
		}
		if (ss_applet_module_find(module->elf_aid, module->elf_aid_len, module->module_aid,
					  module->module_aid_len))
			return -1;
	}
	if (free_slot < 0)
		return -1;
	modules[free_slot] = module;
	SS_LOGP(SADMIN, LINFO, "module %s registered\n", module->name ? module->name : "(unnamed)");
	return 0;
}

/*! Unregister an executable module. Must not be called while an instance of
 *  it is selected on a logical channel. Its instances stay in the registry
 *  and become selectable again when the module is registered again. */
void ss_applet_unregister_module(const struct ss_applet_module *module)
{
	unsigned int i;

	for (i = 0; i < SS_APPLET_MODULES_MAX; i++) {
		if (modules[i] == module)
			modules[i] = NULL;
	}
}

/*! Register the handler of INSTALL [for load] and LOAD (NULL to remove it). */
void ss_applet_register_loader(const struct ss_applet_loader *new_loader)
{
	loader = new_loader;
}

const struct ss_applet_loader *ss_applet_loader_get(void)
{
	return loader;
}

void ss_applet_power_up(void)
{
	if (loader && loader->power_up)
		loader->power_up();
}

bool ss_applet_suspend(enum ss_applet_suspend_phase phase, uint8_t min_unit, uint8_t min_value, uint8_t *unit,
		       uint8_t *value)
{
	if (!loader || !loader->suspend)
		return true;
	return loader->suspend(phase, min_unit, min_value, unit, value);
}

/*! Module idx: the registered ones (0 .. SS_APPLET_MODULES_MAX - 1), then
 *  the built-in ones, up to SS_APPLET_MODULES_ALL - 1 */
const struct ss_applet_module *ss_applet_module_get(unsigned int idx)
{
	if (idx >= SS_APPLET_MODULES_ALL)
		return NULL;
	return idx < SS_APPLET_MODULES_MAX ? modules[idx] : builtin[idx - SS_APPLET_MODULES_MAX];
}

static bool aid_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
	return a_len == b_len && memcmp(a, b, a_len) == 0;
}

/*! Find a registered module by its module AID and, unless elf_aid is NULL,
 *  its load file AID. */
const struct ss_applet_module *ss_applet_module_find(const uint8_t *elf_aid, size_t elf_aid_len,
						     const uint8_t *module_aid, size_t module_aid_len)
{
	unsigned int i;

	for (i = 0; i < SS_APPLET_MODULES_ALL; i++) {
		const struct ss_applet_module *m = ss_applet_module_get(i);

		if (!m)
			continue;
		if (!aid_equal(m->module_aid, m->module_aid_len, module_aid, module_aid_len))
			continue;
		if (elf_aid && !aid_equal(m->elf_aid, m->elf_aid_len, elf_aid, elf_aid_len))
			continue;
		return m;
	}
	return NULL;
}

/* Select the registry EF; returns its number of records or -1 */
static int registry_path(struct ss_list *path)
{
	struct ss_file *file;

	ss_fs_init(path);
	if (ss_fs_select(path, SS_GP_REGISTRY_FID) < 0)
		return -1;
	file = ss_get_file_from_path(path);
	if (!file || file->fcp_file_descr->number_of_records == 0 ||
	    file->fcp_file_descr->record_len != SS_APPLET_INSTANCE_REC_LEN)
		return -1;
	return file->fcp_file_descr->number_of_records;
}

/*! Number of records of the registry, -1 if there is no registry EF */
int ss_applet_registry_count(void)
{
	struct ss_list path;
	int n = registry_path(&path);

	ss_path_reset(&path);
	return n;
}

/*! Read record idx (counted from 0) of the registry.
 *  \returns 1 for an installed application, 0 for a free record, -1 on
 *  error. */
int ss_applet_registry_read(unsigned int idx, struct ss_applet_instance *inst)
{
	struct ss_list path;
	struct ss_buf *buf;
	int n = registry_path(&path);
	int rc = -1;

	if (n < 0 || idx >= (unsigned int)n)
		goto out;
	buf = ss_fs_read_file_record(&path, idx + 1);
	if (!buf)
		goto out;
	if (buf->len == sizeof(*inst)) {
		memcpy(inst, buf->data, sizeof(*inst));
		if (inst->aid_len == 0 || inst->aid_len > SS_APPLET_AID_MAX || inst->module_aid_len == 0 ||
		    inst->module_aid_len > SS_APPLET_AID_MAX)
			rc = 0;
		else
			rc = 1;
	}
	ss_buf_free(buf);
out:
	ss_path_reset(&path);
	return rc;
}

/*! Write record idx of the registry; inst NULL frees it.
 *  \returns 0 on success, -1 on error. */
int ss_applet_registry_write(unsigned int idx, const struct ss_applet_instance *inst)
{
	struct ss_list path;
	uint8_t rec[SS_APPLET_INSTANCE_REC_LEN];
	int n = registry_path(&path);
	int rc = -1;

	if (n < 0 || idx >= (unsigned int)n)
		goto out;
	if (inst)
		memcpy(rec, inst, sizeof(rec));
	else
		memset(rec, 0xFF, sizeof(rec));
	rc = ss_fs_write_file_record(&path, idx + 1, rec, sizeof(rec)) < 0 ? -1 : 0;
out:
	ss_path_reset(&path);
	return rc;
}

/*! Find an installed application by its complete AID.
 *  \returns its record index, or -1. */
int ss_applet_registry_find(const uint8_t *aid, size_t aid_len, struct ss_applet_instance *inst)
{
	int n = ss_applet_registry_count();
	int i;

	for (i = 0; i < n; i++) {
		if (ss_applet_registry_read(i, inst) == 1 && aid_equal(inst->aid, inst->aid_len, aid, aid_len))
			return i;
	}
	return -1;
}

/*! Whether an application in the given life cycle state can be selected:
 *  SELECTABLE or an application specific state, and not LOCKED (GP 5.3.1) */
bool ss_applet_instance_selectable(const struct ss_applet_instance *inst)
{
	return !(inst->lifecycle & SS_GP_APP_LOCKED) &&
	       (inst->lifecycle & SS_GP_APP_SELECTABLE) == SS_GP_APP_SELECTABLE;
}

static struct ss_lchan *lchan_by_index(struct ss_context *ctx, unsigned int i)
{
	if (i == 0)
		return &ctx->lchan;
	if (i < SS_LCHAN_MAX)
		return ctx->lchan_ext[i - 1];
	return NULL;
}

/*! Whether the application with the given AID is selected on a logical
 *  channel of the context */
bool ss_applet_is_selected(struct ss_context *ctx, const uint8_t *aid, size_t aid_len)
{
	unsigned int i;
	struct ss_lchan *lchan;

	for (i = 0; i < SS_LCHAN_MAX; i++) {
		lchan = lchan_by_index(ctx, i);
		if (lchan && lchan->applet && aid_equal(lchan->applet->aid, lchan->applet->aid_len, aid, aid_len))
			return true;
	}
	return false;
}

/*! End the selection of the application on a logical channel, if any. */
void ss_applet_deselect(struct ss_lchan *lchan)
{
	struct ss_applet_session *s = lchan->applet;

	if (!s)
		return;
	if (s->is_isd)
		ss_gp_isd_deselect(s);
	else if (s->module && s->module->ops->deselect)
		s->module->ops->deselect(s->priv);
	/* a secure channel session of the application ends with it */
	if (!s->is_isd)
		ss_gp_sc_end(lchan->nr);
	ss_memzero(s, sizeof(*s));
	SS_FREE(s);
	lchan->applet = NULL;
}

/* AID of a SELECT matches an application AID: completely or as the
 * beginning of it (right truncation) */
static bool aid_matches(const uint8_t *sel, size_t sel_len, const uint8_t *aid, size_t aid_len)
{
	if (sel_len == aid_len)
		return memcmp(sel, aid, aid_len) == 0;
	return sel_len >= AID_MIN_PARTIAL && sel_len < aid_len && memcmp(sel, aid, sel_len) == 0;
}

/*! SELECT by DF name of an application.
 *  \returns -1 if no application matches the AID (the file system is asked
 *  next), otherwise the status word (0 on success). */
static int applet_select(struct ss_apdu *apdu)
{
	struct ss_applet_instance inst;
	struct ss_applet_session *s;
	const struct ss_applet_module *module = NULL;
	uint8_t card_lc;
	bool is_isd = false, keep_rsp = false;
	uint16_t sw;
	size_t rsp_len;
	int n, i, sd = -1;

	/* first or only occurrence; FCI, FCP or no data */
	if ((apdu->hdr.p2 & 0x03) != 0x00)
		return -1;
	if (apdu->lc < AID_MIN_PARTIAL || apdu->lc > SS_APPLET_AID_MAX)
		return -1;

	if (aid_matches(apdu->cmd, apdu->lc, ss_gp_isd_aid, sizeof(ss_gp_isd_aid))) {
		is_isd = true;
		memset(&inst, 0, sizeof(inst));
		inst.aid_len = sizeof(ss_gp_isd_aid);
		memcpy(inst.aid, ss_gp_isd_aid, sizeof(ss_gp_isd_aid));
	} else {
		n = ss_applet_registry_count();
		for (i = 0; i < n; i++) {
			if (ss_applet_registry_read(i, &inst) == 1 &&
			    aid_matches(apdu->cmd, apdu->lc, inst.aid, inst.aid_len))
				break;
		}
		if (i >= n)
			return -1;

		card_lc = ss_gp_card_lifecycle();
		if (card_lc == SS_GP_CARD_LOCKED || card_lc == SS_GP_CARD_TERMINATED ||
		    !ss_applet_instance_selectable(&inst)) {
			SS_LOGP(SADMIN, LINFO, "application %s not selectable\n", ss_hexdump(inst.aid, inst.aid_len));
			return SS_SW_ERR_FILE_NOT_FOUND;
		}
		module = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len);
		if (ss_gp_sd_module_is(module)) {
			/* a Supplementary Security Domain: the ISD's commands
			 * with its own keys */
			is_isd = true;
			sd = i;
			module = NULL;
		} else if (!module) {
			SS_LOGP(SADMIN, LERROR, "module of application %s not registered\n",
				ss_hexdump(inst.aid, inst.aid_len));
			return SS_SW_ERR_FILE_NOT_FOUND;
		}
	}

	/* The previous application of the channel is deselected first */
	ss_applet_deselect(apdu->lchan);

	s = SS_ALLOC(*s);
	if (!s)
		return SS_SW_ERR_MEMORY;
	memset(s, 0, sizeof(*s));
	s->is_isd = is_isd;
	s->sd = sd;
	s->module = module;
	s->aid_len = inst.aid_len;
	memcpy(s->aid, inst.aid, inst.aid_len);
	s->ctx = apdu->ctx;
	s->lchan = apdu->lchan;

	rsp_len = sizeof(apdu->rsp);
	if (is_isd) {
		sw = ss_gp_isd_select(s, apdu->rsp, &rsp_len);
	} else if (module->ops->select_cmd) {
		struct ss_applet_cmd cmd;

		memset(&cmd, 0, sizeof(cmd));
		cmd.cla = apdu->hdr.cla;
		cmd.ins = apdu->hdr.ins;
		cmd.p1 = apdu->hdr.p1;
		cmd.p2 = apdu->hdr.p2;
		cmd.channel = apdu->lchan->nr;
		cmd.data = apdu->cmd;
		cmd.lc = apdu->lc;
		cmd.le = apdu->processed_bytes ? apdu->le : 0;
		cmd.rsp = apdu->rsp;
		cmd.rsp_max = sizeof(apdu->rsp);
		sw = module->ops->select_cmd(&s->priv, s->aid, s->aid_len, &cmd);
		rsp_len = cmd.rsp_len;
		/* the instance answers P2 '0C' itself */
		keep_rsp = true;
	} else if (module->ops->select)
		sw = module->ops->select(&s->priv, s->aid, s->aid_len, apdu->rsp, &rsp_len);
	else {
		sw = SS_SW_OK;
		rsp_len = 0;
	}
	/* with select_cmd() the instance stays selected while it keeps a
	 * session (priv), whatever the status word of its response */
	if (keep_rsp ? !s->priv : sw != SS_SW_OK) {
		ss_memzero(s, sizeof(*s));
		SS_FREE(s);
		return sw && sw != SS_SW_OK ? sw : SS_SW_ERR_UNKNOWN;
	}
	apdu->lchan->applet = s;

	/* Return the FCI unless no response data is requested */
	if ((apdu->hdr.p2 & 0x0C) == 0x0C && !keep_rsp)
		rsp_len = 0;
	if (keep_rsp && sw != SS_SW_OK) {
		apdu->rsp_len = rsp_len > sizeof(apdu->rsp) ? sizeof(apdu->rsp) : rsp_len;
		SS_LOGP(SADMIN, LINFO, "application %s selected on channel %u (%04x)\n", ss_hexdump(s->aid, s->aid_len),
			apdu->lchan->nr, sw);
		return sw ? sw : SS_SW_ERR_UNKNOWN;
	}
	apdu->rsp_len = rsp_len > sizeof(apdu->rsp) ? sizeof(apdu->rsp) : rsp_len;
	SS_LOGP(SADMIN, LINFO, "application %s selected on channel %u\n", ss_hexdump(s->aid, s->aid_len),
		apdu->lchan->nr);
	return 0;
}

/*! Whether a command goes to the application selected on its channel.
 *  The card keeps SELECT, MANAGE CHANNEL and GET RESPONSE (handled before
 *  this is asked), and the commands that concern the whole card: the CAT
 *  commands TERMINAL PROFILE, ENVELOPE, FETCH and TERMINAL RESPONSE (TS 102
 *  221 11.2), SUSPEND UICC and TERMINAL CAPABILITY. */
bool ss_applet_routes(const struct ss_apdu *apdu)
{
	uint8_t cla = ss_apdu_cla_strip(apdu->hdr.cla);

	if (!apdu->lchan || !apdu->lchan->applet)
		return false;
	if ((cla & 0x80) == 0x00 &&
	    (apdu->hdr.ins == TS_102_221_INS_SELECT_FILE || apdu->hdr.ins == TS_102_221_INS_MANAGE_CHANNEL))
		return false;
	if (cla == 0x80) {
		switch (apdu->hdr.ins) {
		case TS_102_221_INS_TERMINAL_PROFILE:
		case TS_102_221_INS_ENVELOPE:
		case TS_102_221_INS_FETCH:
		case TS_102_221_INS_TERMINAL_RESPONSE:
		case TS_102_221_INS_SUSPEND_UICC:
		case TS_102_221_INS_TERMINAL_CAPABILITY:
			return false;
		default:
			break;
		}
	}
	return true;
}

/*! Whether the application selected on the channel takes commands with
 *  secure messaging */
bool ss_applet_accepts_sm(const struct ss_lchan *lchan)
{
	const struct ss_applet_session *s = lchan ? lchan->applet : NULL;

	return s && (s->is_isd || (s->module && s->module->secure_messaging));
}

/*! Pass a command to the application selected on its channel.
 *  \returns the number of bytes of the request the command consumed, or -1
 *  if it was rejected before. */
/* The selected instance takes extended length APDUs */
/* the response buffer of GET DATA, INSTALL, LOAD and DELETE of a security
 * domain */
#define SD_RSP_MAX 1024

static bool session_extended(const struct ss_applet_session *s)
{
	return !s->is_isd && s->module->ops->extended_length && s->module->ops->extended_length(s->priv);
}

static int applet_dispatch(struct ss_apdu *apdu)
{
	struct ss_applet_session *s = apdu->lchan->applet;
	struct ss_applet_cmd cmd;
	bool t0 = !apdu->processed_bytes, ext = session_extended(s);
	uint8_t *big = NULL;
	int processed;
	uint16_t sw;

	if (!t0) {
		/* Parsed exhaustively (application interface): lc and le are known */
		processed = apdu->processed_bytes;
	} else if (apdu->lc == 0) {
		/* T=0 without data: case 1 or 2, P3 is Le ('00' meaning 256) */
		apdu->le = apdu->hdr.p3;
		processed = APDU_HEADER_SIZE + 1;
	} else if (apdu->lc >= apdu->hdr.p3 && apdu->hdr.p3) {
		/* T=0 with data: case 3 or 4, P3 is Lc; a case 4 response is
		 * announced with '61xx' */
		apdu->lc = apdu->hdr.p3;
		apdu->le = 0;
		processed = APDU_HEADER_SIZE + 1 + apdu->lc;
	} else {
		apdu->lc = 0;
		apdu->sw = SS_SW_ERR_LENGTH;
		return -1;
	}

	/* extended length only for an instance that takes it (Runtime
	 * Environment Specification 9.4.4): more than 256 bytes of data, or
	 * the extended form to an applet that says no */
	if ((apdu->ext_lc && !ext) || (apdu->extended && !s->is_isd && s->module->ops->extended_length && !ext)) {
		apdu->lc = 0;
		apdu->sw = SS_SW_ERR_LENGTH;
		return processed;
	}

	memset(&cmd, 0, sizeof(cmd));
	cmd.cla = apdu->hdr.cla;
	cmd.ins = apdu->hdr.ins;
	cmd.p1 = apdu->hdr.p1;
	cmd.p2 = apdu->hdr.p2;
	cmd.channel = apdu->lchan->nr;
	cmd.data = apdu->ext_lc ? apdu->ext_cmd : apdu->cmd;
	cmd.lc = apdu->ext_lc ? apdu->ext_lc : apdu->lc;
	if (t0 && apdu->lc == 0)
		/* T=0 case 2: P3 '00' is case 2E for an applet with extended
		 * length (9.4.4.1.4) */
		cmd.le = apdu->hdr.p3 ? apdu->hdr.p3 : ext ? SS_APDU_EXT_MAX : 256;
	else if (apdu->ne)
		cmd.le = apdu->ne > SS_APDU_EXT_MAX ? SS_APDU_EXT_MAX : apdu->ne;
	else
		cmd.le = apdu->le;
	cmd.extended = apdu->extended;
	cmd.rsp = apdu->rsp;
	cmd.rsp_max = sizeof(apdu->rsp);
	if (ext) {
		big = SS_ALLOC_N(SS_APDU_EXT_MAX);
		if (big) {
			cmd.rsp = big;
			cmd.rsp_max = SS_APDU_EXT_MAX;
		}
	} else if (s->is_isd && (cmd.ins == 0xCA || cmd.ins == 0xE6 || cmd.ins == 0xE8 || cmd.ins == 0xE4)) {
		/* GET DATA of a security domain (the certificate store of the
		 * CASD, GP Amendment A 3.3.2), INSTALL, LOAD and DELETE (a
		 * confirmation with an RSA receipt of 2048 bits, GP 11.1.6)
		 * can take more than 256 bytes, fetched by GET RESPONSE
		 * (GP 11.1.5.2) */
		big = SS_ALLOC_N(SD_RSP_MAX);
		if (big) {
			cmd.rsp = big;
			cmd.rsp_max = SD_RSP_MAX;
		}
	}

	if (s->is_isd)
		sw = ss_gp_isd_process(s, &cmd);
	else
		sw = s->module->ops->process(s->priv, &cmd);

	if (big && cmd.rsp_len > sizeof(apdu->rsp) && cmd.rsp_len <= cmd.rsp_max) {
		/* fetched by GET RESPONSE, or sent whole on the application
		 * interface */
		apdu->ext_rsp = big;
		apdu->ext_rsp_len = cmd.rsp_len;
		apdu->ext_rsp_off = 0;
		apdu->rsp_len = 0;
		big = NULL;
	} else if (big) {
		apdu->rsp_len = cmd.rsp_len > sizeof(apdu->rsp) ? 0 : cmd.rsp_len;
		memcpy(apdu->rsp, big, apdu->rsp_len);
	} else {
		apdu->rsp_len = cmd.rsp_len > sizeof(apdu->rsp) ? 0 : cmd.rsp_len;
	}
	if (big)
		SS_FREE(big);
	apdu->sw = sw ? sw : SS_SW_ERR_UNKNOWN;
	if (!ss_sw_is_successful(apdu->sw) && (apdu->sw >> 8) != 0x62 && (apdu->sw >> 8) != 0x63) {
		apdu->rsp_len = 0;
		if (apdu->ext_rsp) {
			SS_FREE(apdu->ext_rsp);
			apdu->ext_rsp = NULL;
			apdu->ext_rsp_len = 0;
		}
	}

	/* T=0 case 2: the card answers with exactly Le bytes, otherwise it
	 * tells the right length with '6Cxx' (ISO/IEC 7816-3 12.2.2). */
	if (t0 && apdu->lc == 0 && apdu->hdr.p3 && apdu->sw == SS_SW_OK && apdu->rsp_len &&
	    apdu->rsp_len != apdu->hdr.p3 && apdu->rsp_len < 256 && !apdu->ext_rsp) {
		apdu->sw = 0x6C00 | apdu->rsp_len;
		apdu->rsp_len = 0;
	}
	return processed;
}

/* Largest extended APDU in ENVELOPE commands: header, 3 bytes of Lc, the
 * data, 2 bytes of Le */
#define ENV_MAX (APDU_HEADER_SIZE + 3 + SS_APDU_EXT_MAX + 2)

static int applet_envelope(struct ss_apdu *apdu)
{
	struct ss_lchan *lchan = apdu->lchan;
	struct ss_applet_session *s = lchan->applet;
	bool t0 = !apdu->processed_bytes;
	struct ss_apdu *inner;
	size_t n, need, lc;
	int processed;

	if (!s || !session_extended(s))
		return -2;
	/* the data of the ENVELOPE: P3 bytes over T=0 */
	if (t0) {
		if (!apdu->hdr.p3 || apdu->lc < apdu->hdr.p3) {
			apdu->lc = 0;
			apdu->sw = SS_SW_ERR_LENGTH;
			return -1;
		}
		apdu->lc = apdu->hdr.p3;
		processed = APDU_HEADER_SIZE + 1 + apdu->lc;
	} else {
		processed = apdu->processed_bytes;
	}
	n = apdu->lc;
	if (!lchan->env)
		lchan->env = SS_ALLOC_N(ENV_MAX);
	if (!lchan->env || lchan->env_len + n > ENV_MAX) {
		lchan->env_len = 0;
		apdu->sw = lchan->env ? SS_SW_ERR_LENGTH : SS_SW_ERR_MEMORY;
		return processed;
	}
	memcpy(lchan->env + lchan->env_len, apdu->cmd, n);
	lchan->env_len += n;

	/* complete: a case 2E APDU (00 Le Le), or the header, the extended
	 * Lc, the data and maybe Le (ISO/IEC 7816-4 annex A, case 3E and 4E;
	 * Le may also come with GET RESPONSE) */
	if (lchan->env_len < APDU_HEADER_SIZE + 3) {
		apdu->sw = SS_SW_OK;
		return processed;
	}
	if (lchan->env[4] != 0x00) {
		/* not an extended APDU */
		lchan->env_len = 0;
		apdu->sw = SS_SW_ERR_LENGTH;
		return processed;
	}
	lc = (size_t)lchan->env[5] << 8 | lchan->env[6];
	need = APDU_HEADER_SIZE + 3 + lc;
	if (lchan->env_len < need) {
		apdu->sw = SS_SW_OK;
		return processed;
	}
	if (lchan->env_len != need && (lc == 0 || lchan->env_len != need + 2)) {
		lchan->env_len = 0;
		apdu->sw = SS_SW_ERR_LENGTH;
		return processed;
	}

	inner = ss_apdu_new(apdu->ctx);
	if (!inner) {
		lchan->env_len = 0;
		apdu->sw = SS_SW_ERR_MEMORY;
		return processed;
	}
	ss_apdu_parse_exhaustive(inner, lchan->env, lchan->env_len);
	lchan->env_len = 0;
	inner->lchan = lchan;
	if (inner->malformed) {
		apdu->sw = SS_SW_ERR_LENGTH;
	} else {
		/* the command of the enclosed APDU, its response announced
		 * with '61xx' after the ENVELOPE (T=0, case 4) */
		applet_dispatch(inner);
		apdu->sw = inner->sw;
		memcpy(apdu->rsp, inner->rsp, inner->rsp_len);
		apdu->rsp_len = inner->rsp_len;
		apdu->ext_rsp = inner->ext_rsp;
		apdu->ext_rsp_len = inner->ext_rsp_len;
		apdu->ext_rsp_off = 0;
		inner->ext_rsp = NULL;
	}
	ss_apdu_free(inner);
	return processed;
}

/* The context of the command an application runs for (selection,
 * command): what ss_tk_open() takes for the toolkit registry */
static struct ss_context *applet_ctx;

struct ss_context *ss_applet_ctx(void)
{
	return applet_ctx;
}

struct ss_context *ss_applet_ctx_set(struct ss_context *ctx)
{
	struct ss_context *prev = applet_ctx;

	applet_ctx = ctx;
	return prev;
}

int ss_applet_select(struct ss_apdu *apdu)
{
	struct ss_context *prev = applet_ctx;
	int rc;

	applet_ctx = apdu->ctx;
	rc = applet_select(apdu);
	applet_ctx = prev;
	return rc;
}

int ss_applet_dispatch_envelope(struct ss_apdu *apdu)
{
	struct ss_context *prev = applet_ctx;
	int rc;

	applet_ctx = apdu->ctx;
	rc = applet_envelope(apdu);
	applet_ctx = prev;
	return rc;
}

int ss_applet_dispatch(struct ss_apdu *apdu)
{
	struct ss_context *prev = applet_ctx;
	int rc;

	applet_ctx = apdu->ctx;
	rc = applet_dispatch(apdu);
	applet_ctx = prev;
	return rc;
}
