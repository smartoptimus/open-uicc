/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/applet.h>

struct ss_apdu;
struct ss_lchan;
struct ss_context;

/* applet classes of the loaded packages (a package has up to 32) */
#define SS_APPLET_MODULES_MAX 32
/* modules built into the firmware: the ARA (ara.c), the Supplementary
 * Security Domains (gp_isd.c) */
#define SS_APPLET_BUILTIN 3
#define SS_APPLET_MODULES_ALL (SS_APPLET_MODULES_MAX + SS_APPLET_BUILTIN)

/* Proprietary EFs under the MF */
#define SS_GP_CARD_FID 0xA006 /* card life cycle state */
#define SS_GP_REGISTRY_FID 0xA007 /* installed applications */
#define SS_GP_KEYS_FID 0xA008 /* SCP03 key sets */
#define SS_GP_SD_KEYS_FID 0xA020 /* key sets of the Supplementary Security Domains */
#define SS_GP_ELF_SD_FID 0xA021 /* security domains of the load files */
#define SS_GP_IMPLICIT_FID 0xA02B /* implicit selection of the applications */

/* Application life cycle coding (GlobalPlatform Card Specification v2.3.1
 * table 11-4) */
#define SS_GP_APP_INSTALLED 0x03
#define SS_GP_APP_SELECTABLE 0x07
#define SS_GP_APP_LOCKED 0x80
/* Security domain life cycle (table 11-6): PERSONALIZED */
#define SS_GP_SD_PERSONALIZED 0x0F

/* Privileges (table 11-7): byte 1 security domain, delegated management;
 * byte 2 authorized management, global registry */
#define SS_GP_PRIV_SD 0x80
#define SS_GP_PRIV_DM 0x20
#define SS_GP_PRIV_CARD_RESET 0x04
#define SS_GP_PRIV2_AM 0x40
#define SS_GP_PRIV2_GLOBAL_LOCK 0x08
#define SS_GP_PRIV2_GLOBAL_REGISTRY 0x04
#define SS_GP_PRIV2_FINAL_APP 0x02

/* Card life cycle coding (table 11-3) */
#define SS_GP_CARD_OP_READY 0x01
#define SS_GP_CARD_INITIALIZED 0x07
#define SS_GP_CARD_SECURED 0x0F
#define SS_GP_CARD_LOCKED 0x7F
#define SS_GP_CARD_TERMINATED 0xFF

/* Executable load file life cycle (table 11-4) */
#define SS_GP_ELF_LOADED 0x01

/*! Record of the registry EF (SS_GP_REGISTRY_FID): an installed
 *  application. A record with aid_len 0 or 0xFF is free. */
struct ss_applet_instance {
	uint8_t aid_len;
	uint8_t aid[SS_APPLET_AID_MAX];
	uint8_t module_aid_len;
	uint8_t module_aid[SS_APPLET_AID_MAX];
	uint8_t lifecycle;
	uint8_t privileges[3];
	/* the associated security domain: 0 (or 'FF') the ISD, n the
	 * Supplementary Security Domain in record n of the registry */
	uint8_t sd;
	/* of a security domain: the functions disabled by INSTALL [for
	 * registry update] (GP CS v2.3.1 table 11-53); 0 or b8 set: none */
	uint8_t restricted;
} __attribute__((packed));

#define SS_APPLET_INSTANCE_REC_LEN 40

/*! The application selected on a logical channel */
struct ss_applet_session {
	/* a security domain: the Issuer Security Domain (built in, sd -1) or
	 * a Supplementary Security Domain (an instance of the built-in
	 * module, sd its registry record) */
	bool is_isd;
	int sd;
	const struct ss_applet_module *module;
	uint8_t aid[SS_APPLET_AID_MAX];
	uint8_t aid_len;
	void *priv;
	struct ss_context *ctx;
	struct ss_lchan *lchan;
};

extern const uint8_t ss_gp_isd_aid[8];
/* the module of the Supplementary Security Domains: load file
 * 'A0000001515350', module 'A000000151535041' (gp_isd.c) */
extern const struct ss_applet_module ss_gp_sd_module;
/* the module of the Controlling Authority Security Domain (GP Amendment A
 * 3.1), a security domain too */
extern const struct ss_applet_module ss_gp_casd_module;
/* whether m makes security domains */
bool ss_gp_sd_module_is(const struct ss_applet_module *m);

#ifndef CONFIG_DISABLE_GP
/* whether an SCP03 session is open on a logical channel (gp_isd.c) */
bool ss_gp_secure_channel_open(struct ss_context *ctx);
/* whether a LOAD sequence goes on in the ISD of the basic channel */
bool ss_gp_load_pending(struct ss_context *ctx);

/* selection and dispatch */
int ss_applet_select(struct ss_apdu *apdu);
void ss_applet_deselect(struct ss_lchan *lchan);
bool ss_applet_routes(const struct ss_apdu *apdu);
bool ss_applet_accepts_sm(const struct ss_lchan *lchan);
int ss_applet_dispatch(struct ss_apdu *apdu);
/* An ENVELOPE (CLA '0X', INS 'C2') for an instance that takes extended
 * length APDUs: a part of an extended APDU over T=0, run once it is
 * complete. Returns the length of the request taken, -1 on a wrong length,
 * -2 when the instance does not take them (the ENVELOPE is an ordinary
 * command then). */
int ss_applet_dispatch_envelope(struct ss_apdu *apdu);
/* the context of the command being dispatched to an application, NULL
 * outside one */
struct ss_context *ss_applet_ctx(void);
/* the context of a trigger of the CAT Runtime Environment; returns the one
 * before */
struct ss_context *ss_applet_ctx_set(struct ss_context *ctx);
#else
/* Compiled out: no application is ever selected */
static inline bool ss_gp_secure_channel_open(struct ss_context *ctx)
{
	(void)ctx;
	return false;
}
static inline int ss_applet_select(struct ss_apdu *apdu)
{
	(void)apdu;
	return -1;
}
static inline void ss_applet_deselect(struct ss_lchan *lchan)
{
	(void)lchan;
}
static inline bool ss_applet_routes(const struct ss_apdu *apdu)
{
	(void)apdu;
	return false;
}
static inline bool ss_applet_accepts_sm(const struct ss_lchan *lchan)
{
	(void)lchan;
	return false;
}
static inline int ss_applet_dispatch(struct ss_apdu *apdu)
{
	(void)apdu;
	return -1;
}
static inline int ss_applet_dispatch_envelope(struct ss_apdu *apdu)
{
	(void)apdu;
	return -2;
}
static inline struct ss_context *ss_applet_ctx(void)
{
	return NULL;
}
static inline struct ss_context *ss_applet_ctx_set(struct ss_context *ctx)
{
	(void)ctx;
	return NULL;
}
#endif

/* registry of modules and instances, for the security domain */
const struct ss_applet_module *ss_applet_module_get(unsigned int idx);
const struct ss_applet_module *ss_applet_module_find(const uint8_t *elf_aid, size_t elf_aid_len,
						     const uint8_t *module_aid, size_t module_aid_len);
const struct ss_applet_loader *ss_applet_loader_get(void);
int ss_applet_registry_count(void);
int ss_applet_registry_read(unsigned int idx, struct ss_applet_instance *inst);
int ss_applet_registry_write(unsigned int idx, const struct ss_applet_instance *inst);
int ss_applet_registry_find(const uint8_t *aid, size_t aid_len, struct ss_applet_instance *inst);
bool ss_applet_is_selected(struct ss_context *ctx, const uint8_t *aid, size_t aid_len);
bool ss_applet_instance_selectable(const struct ss_applet_instance *inst);

/* Issuer Security Domain (gp_isd.c) */
uint8_t ss_gp_card_lifecycle(void);
/* a transition of the card life cycle (GP 5.1.1); false if not allowed */
bool ss_gp_card_lifecycle_change(uint8_t state);
/* the PSK of the PSK TLS key set kvn, key identifier kid, of the security
 * domain of registry record sd_rec, -1 the ISD (SCP81): 0 with *len set,
 * -1 if there is none */
int ss_gp_psk(int sd_rec, uint8_t kvn, uint8_t kid, uint8_t *psk, size_t *len);
/* How a remote APDU string of an SCP81 session reaches the security domain
 * aid that X-Admin-Targeted-Application names (GP Amendment B 3.3.3.2);
 * the security domain of registry record unwrap_rec (-1 the ISD) unwraps
 * the session: */
enum ss_gp_target {
	/* no such application: "unknown-application" */
	SS_GP_TARGET_UNKNOWN,
	/* an application that is no security domain:
	 * "not-a-security-domain" */
	SS_GP_TARGET_NOT_SD,
	/* the security domain that unwraps the session: trusted, no other
	 * secure channel in it */
	SS_GP_TARGET_SELF,
	/* no key sets, associated with the security domain that unwraps the
	 * session: trusted (rule 1a) */
	SS_GP_TARGET_TRUSTED,
	/* no key sets: its associated security domain's secure channel
	 * verifies the commands, *sc_rec that one, -1 the ISD (rule 1b) */
	SS_GP_TARGET_ASSOCIATED_SC,
	/* its own SCP02 or SCP03 secure channel verifies them (rule 2) */
	SS_GP_TARGET_OWN_SC,
	/* it cannot verify them (key sets of SCP81 only, or none to verify
	 * with): "security-error" */
	SS_GP_TARGET_SECURITY_ERROR,
};
/* sms: the packet of a secured SMS (SCP80) instead: a PSK TLS key set is
 * no key set to verify with there, the ascendant security domain that
 * unwraps the packet processes its security (TS 102 226 6.1) */
int ss_gp_scp81_target(int unwrap_rec, const uint8_t *aid, size_t aid_len, bool sms, int *sc_rec);
/* The Supplementary Security Domain a TAR addresses for remote application
 * management (TS 102 226 8, 10.2): the TAR values of its install
 * parameters (the MSL there to msl, else 0), else the TAR of its 16-byte
 * AID; its registry record, -1 for none */
int ss_gp_sd_of_tar(const uint8_t *tar, uint8_t *msl);
/* the value of the administration session parameters (TLV '85', GP
 * Amendment B 3.7.1) of the security domain of registry record sd_rec (-1
 * the ISD) to v of *len bytes: 0 with *len set, -1 for none */
int ss_gp_admin_params(int sd_rec, uint8_t *v, size_t *len);
/* the privileges of the ISD (GP table 6-1) */
extern const uint8_t ss_gp_isd_privileges[3];
/*! The privileges of the ISD now: ss_gp_isd_privileges without Card Reset
 *  or Final Application while another application has it (GP Card
 *  Specification v2.3.1 6.6.2) */
void ss_gp_isd_privileges_now(uint8_t out[3]);
/* the value of a data object of the ISD that GET DATA gives, its length or
 * -ENOENT */
int ss_gp_card_data(uint16_t tag, uint8_t *out, size_t max);

/* Secure channel sessions of the ISD for applications (the SecureChannel of
 * the GlobalPlatform Card API), one for each logical channel, bound to the
 * application aid: INITIALIZE UPDATE and EXTERNAL AUTHENTICATE as the ISD
 * does them (a status word); unwrap() of a whole command in place and
 * wrap() of response data and status word, crypt() of sensitive data with
 * the DEK: their new length or a status word negated; the security level
 * ('80' authenticated and the levels of the session) */
uint16_t ss_gp_sc_process(uint8_t channel, const uint8_t *aid, size_t aid_len, const uint8_t *apdu, size_t len,
			  uint8_t *rsp, size_t rsp_max, size_t *rsp_len);
int ss_gp_sc_unwrap(uint8_t channel, const uint8_t *aid, size_t aid_len, uint8_t *apdu, size_t len);
int ss_gp_sc_wrap(uint8_t channel, const uint8_t *aid, size_t aid_len, uint8_t *rsp, size_t len, size_t max);
int ss_gp_sc_crypt(uint8_t channel, const uint8_t *aid, size_t aid_len, bool encrypt, uint8_t *data, size_t len);
uint8_t ss_gp_sc_level(uint8_t channel, const uint8_t *aid, size_t aid_len);
int ss_gp_sc_set_level(uint8_t channel, const uint8_t *aid, size_t aid_len, uint8_t level);
/* resetSecurity(); the session of a channel ends with its application */
void ss_gp_sc_reset(uint8_t channel, const uint8_t *aid, size_t aid_len);
void ss_gp_sc_end(uint8_t channel);
uint16_t ss_gp_isd_select(struct ss_applet_session *s, uint8_t *rsp, size_t *rsp_len);
void ss_gp_isd_deselect(struct ss_applet_session *s);
uint16_t ss_gp_isd_process(struct ss_applet_session *s, struct ss_applet_cmd *cmd);
