/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SCP81 administration sessions of the ISD (GlobalPlatform Card
 * Specification Amendment B 3.3 to 3.7; ETSI TS 102 225 8, TS 102 226 8.3).
 *
 * The parameters come from the triggering message (tag '81', within it
 * '83' or directly: '84' connection, '85' security, '86' retry policy,
 * '89' with '8A' host, '8B' agent ID, '8C' URI); those missing from the
 * ISD's own ones, the value of tag '85' in EF A022 (3.7.1). The connection
 * parameters are the data objects of OPEN CHANNEL for TCP (3.7.2); the
 * security parameters the PSK identity and the KVN and KID of a PSK TLS key
 * of the ISD (3.7.3). One session at a time; one more trigger waits for
 * its end (3.3.1).
 *
 * Retries (3.5, 3.7.4): after a communication breakdown (OPEN CHANNEL
 * failed, the channel closed or its link dropped by the terminal) the
 * session opens the channel again, as often as the retry counter of the
 * retry policy parameters says, after their retry waiting delay (the
 * card's timer); once the server has answered, it resumes: the last
 * request again, with "X-Admin-Resume: true" (after a whole script it is
 * the request with its response string). Without retry policy parameters
 * no retry. A failure of TLS or an HTTP error ends the session at once.
 *
 * HTTP (3.4): the first POST without a body, then each response string
 * with X-Admin-Script-Status; the server's response: 200 with a remote
 * APDU string in the expanded format or 204, X-Admin-Next-URI (or
 * SCWS-Next-URI) for the next request, Content-Length or chunked transfer
 * coding.
 *
 * Targeted security domains (3.3.3, 3.3.3.2, 3.6): without
 * X-Admin-Targeted-Application the ISD, which unwraps the session, takes
 * the string as trusted and refuses a secure channel in it; another
 * security domain takes it in a command session whose context lasts from
 * string to string until the target or the content type changes, the
 * channel closes or the session ends: without key sets and associated
 * with the ISD as trusted (rule 1a), without key sets and associated with
 * another security domain through that one's secure channel (1b), with
 * SCP02 or SCP03 key sets through its own secure channel (2a, 2b), with
 * SCP81 key sets only not at all ("security-error"). An unknown AID gets
 * "unknown-application", an application that is no security domain
 * "not-a-security-domain"; no response string with them.
 */

#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/mem.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/storage.h>
#include "applet.h"
#include "bip.h"
#include "context.h"
#include "fs.h"
#include "scp81.h"
#include "sw.h"
#include "tls.h"
#include "uicc_remote_cmd.h"
#include "utils.h"

/* the ISD's administration session parameters (3.7.1) */

#define TAG_TRIGGER 0x81
#define TAG_SD_PARAMS 0x83
#define TAG_CONNECTION 0x84
#define TAG_SECURITY 0x85
#define TAG_RETRY 0x86
#define TAG_HTTP 0x89
#define TAG_HOST 0x8A
#define TAG_AGENT 0x8B
#define TAG_URI 0x8C

#define PROTOCOL "globalplatform-remote-admin/1.0"
#define CT_GP "application/vnd.globalplatform.card-content-mgt;version=1.0"
#define CT_GP_RSP "application/vnd.globalplatform.card-content-mgt-response;version=1.0"
#define CT_ETSI "application/vnd.etsi.scp.command-data;version=1.0"
#define CT_ETSI_RSP "application/vnd.etsi.scp.response-data;version=1.0"

#define HTTP_MAX 4096
#define TEXT_MAX 128
#define TRIGGER_MAX 255

enum state {
	S_OPENING,
	S_HANDSHAKE,
	/* a POST sent, its response being received */
	S_WAIT,
	S_CLOSING,
};

struct params {
	uint8_t conn[TRIGGER_MAX];
	size_t conn_len;
	uint8_t identity[SS_TLS_IDENTITY_MAX];
	size_t identity_len;
	uint8_t kvn, kid;
	bool security;
	char host[TEXT_MAX], agent[TEXT_MAX], uri[TEXT_MAX];
	/* retry policy: counter, waiting delay (TS 102 223 8.38) */
	bool retry;
	uint16_t retry_counter;
	uint8_t retry_delay[3];
};

struct ss_scp81 {
	enum state state;
	/* the security domain whose session it is: registry record, -1 the
	 * ISD; the application that asked for it (GP Amendment B 4) */
	int owner;
	struct ss_scp81_req req;
	/* the session ended as the server asked (its final response) */
	bool success;
	struct params p;
	struct ss_tls tls;
	/* the HTTP response so far */
	uint8_t rx[HTTP_MAX];
	size_t rx_len;
	/* a trigger waiting for the end of this session: its parameters,
	 * security domain, requester */
	uint8_t next[TRIGGER_MAX];
	size_t next_len;
	bool has_next;
	int next_owner;
	struct ss_scp81_req next_req;
	uint8_t out[2 * SS_TLS_RECORD_MAX];
	uint8_t body[HTTP_MAX];
	uint8_t rsp[1024];
	/* the last request: its status, content type and response string
	 * length (in rsp); the server has answered; the retries so far; a
	 * resumed session */
	const char *last_status, *last_ct;
	size_t last_len;
	bool answered, resume;
	uint16_t retries;
	/* the command session (3.6): whether one runs, its targeted security
	 * domain (cmd_target: X-Admin-Targeted-Application was there; its
	 * AID), its content type; the context of a security domain other
	 * than the ISD, kept across remote APDU strings */
	bool cmd_on, cmd_target, cmd_etsi;
	uint8_t cmd_aid[16];
	size_t cmd_aid_len;
	struct ss_context *cmd_ctx;
};

/* -------- parameters */

static const uint8_t *find(const uint8_t *tlv, size_t len, uint8_t tag, size_t *l)
{
	size_t pos = 0, n, h;

	while (pos + 2 <= len) {
		n = tlv[pos + 1];
		h = 2;
		if (n == 0x81) {
			if (pos + 3 > len)
				return NULL;
			n = tlv[pos + 2];
			h = 3;
		} else if (n == 0x82) {
			if (pos + 4 > len)
				return NULL;
			n = (size_t)tlv[pos + 2] << 8 | tlv[pos + 3];
			h = 4;
		} else if (n > 0x7F) {
			return NULL;
		}
		if (pos + h + n > len)
			return NULL;
		if (tlv[pos] == tag) {
			*l = n;
			return tlv + pos + h;
		}
		pos += h + n;
	}
	return NULL;
}

static void text(char *out, const uint8_t *v, size_t l)
{
	if (l >= TEXT_MAX)
		l = TEXT_MAX - 1;
	memcpy(out, v, l);
	out[l] = '\0';
}

/* The parameters of a '85' or '83' value into p, only those not set yet */
static void params_take(struct params *p, const uint8_t *v, size_t len)
{
	const uint8_t *x, *h;
	size_t l, hl;

	if (!p->conn_len && (x = find(v, len, TAG_CONNECTION, &l)) && l && l <= sizeof(p->conn)) {
		memcpy(p->conn, x, l);
		p->conn_len = l;
	}
	/* PSK identity (LV), KVN and KID (LV of 2) (3.7.3) */
	if (!p->security && (x = find(v, len, TAG_SECURITY, &l)) && l >= 1 && x[0] <= sizeof(p->identity) &&
	    1u + x[0] + 3 == l && x[1 + x[0]] == 2) {
		memcpy(p->identity, x + 1, x[0]);
		p->identity_len = x[0];
		p->kvn = x[2 + x[0]];
		p->kid = x[3 + x[0]];
		p->security = true;
	}
	/* retry counter (2), retry waiting delay (a Timer value TLV of TS
	 * 102 223), retry report failure (3.7.4) */
	if (!p->retry && (x = find(v, len, TAG_RETRY, &l)) && l >= 7 && (x[2] & 0x7F) == 0x25 && x[3] == 3) {
		p->retry_counter = (uint16_t)(x[0] << 8 | x[1]);
		memcpy(p->retry_delay, x + 4, 3);
		p->retry = true;
	}
	if ((h = find(v, len, TAG_HTTP, &hl))) {
		if (!p->host[0] && (x = find(h, hl, TAG_HOST, &l)))
			text(p->host, x, l);
		if (!p->agent[0] && (x = find(h, hl, TAG_AGENT, &l)))
			text(p->agent, x, l);
		if (!p->uri[0] && (x = find(h, hl, TAG_URI, &l)))
			text(p->uri, x, l);
	}
}

/* the parameters of a security domain (record sd_rec, -1 the ISD): the
 * value of its TLV '85' (3.7.1) */
static void params_sd(struct params *p, int sd_rec)
{
	uint8_t v[256];
	size_t len = sizeof(v);

	if (ss_gp_admin_params(sd_rec, v, &len) == 0)
		params_take(p, v, len);
	ss_memzero(v, sizeof(v));
}

/* -------- the connection */

/* the end of the command session (3.6): its secure channel ends with it */
static void cmd_session_end(struct ss_scp81 *s)
{
	if (s->cmd_ctx)
		ss_free_ctx(s->cmd_ctx);
	s->cmd_ctx = NULL;
	s->cmd_on = false;
}

/* the outcome to the application that asked for the session (GP Card API
 * HTTPReportListener, AdminSessionListener) */
static void report(struct ss_context *ctx, const struct ss_scp81_req *req, bool ok)
{
	const struct ss_applet_module *m;
	struct ss_applet_instance inst;
	struct ss_context *prev;

	if (!req || !req->kind || ss_applet_registry_find(req->aid, req->aid_len, &inst) < 0 ||
	    !(m = ss_applet_module_find(NULL, 0, inst.module_aid, inst.module_aid_len)) || !m->ops->admin_report)
		return;
	prev = ss_applet_ctx_set(ctx);
	m->ops->admin_report(req->aid, req->aid_len, req->kind, ok);
	ss_applet_ctx_set(prev);
}

static void session_end(struct ss_context *ctx)
{
	struct ss_scp81 *s = ctx->scp81;
	struct ss_scp81_req req, next_req;
	uint8_t next[TRIGGER_MAX];
	size_t next_len = 0;
	int next_owner = -1;
	bool ok;

	if (!s)
		return;
	cmd_session_end(s);
	if (s->has_next) {
		next_len = s->next_len;
		memcpy(next, s->next, next_len);
		next_owner = s->next_owner;
		next_req = s->next_req;
	}
	req = s->req;
	ok = s->success;
	ctx->scp81 = NULL;
	ss_memzero(s, sizeof(*s));
	SS_FREE(s);
	SS_LOGP(SREMOTECMD, LINFO, "SCP81: administration session ended\n");
	report(ctx, &req, ok);
	/* the trigger that waited (3.3.1) */
	if (next_len && ss_scp81_trigger(ctx, next_owner, next, next_len, &next_req))
		report(ctx, &next_req, false);
}

static void send_out(struct ss_context *ctx, const uint8_t *data, size_t len)
{
	if (len && !ss_bip_agent_send(ctx, data, len))
		SS_LOGP(SREMOTECMD, LERROR, "SCP81: %zu bytes not sent\n", len);
}

/* close_notify, then the channel (3.3.4) */
static void session_close(struct ss_context *ctx)
{
	struct ss_scp81 *s = ctx->scp81;
	size_t n;

	if (!s || s->state == S_CLOSING)
		return;
	n = ss_tls_close(&s->tls, s->out, sizeof(s->out));
	send_out(ctx, s->out, n);
	s->state = S_CLOSING;
	ss_bip_agent_close(ctx);
}

/* An HTTP POST request (3.4.1), the response string in its body */
static void post(struct ss_context *ctx, const char *status, const char *ct, const uint8_t *body, size_t len)
{
	struct ss_scp81 *s = ctx->scp81;
	char hdr[3 * TEXT_MAX + 400];
	size_t n, h;

	s->last_status = status;
	s->last_ct = ct;
	s->last_len = len;
	h = (size_t)snprintf(hdr, sizeof(hdr),
			     "POST %s HTTP/1.1\r\nHost: %s\r\nX-Admin-Protocol: " PROTOCOL "\r\nX-Admin-From: %s\r\n",
			     s->p.uri, s->p.host, s->p.agent);
	if (s->resume)
		h += (size_t)snprintf(hdr + h, sizeof(hdr) - h, "X-Admin-Resume: true\r\n");
	if (status && len)
		h += (size_t)snprintf(hdr + h, sizeof(hdr) - h, "Content-Type: %s\r\nContent-Length: %zu\r\n", ct, len);
	if (status)
		h += (size_t)snprintf(hdr + h, sizeof(hdr) - h, "X-Admin-Script-Status: %s\r\n", status);
	h += (size_t)snprintf(hdr + h, sizeof(hdr) - h, "\r\n");
	if (h >= sizeof(hdr) || h + len > sizeof(s->body)) {
		session_close(ctx);
		return;
	}
	memcpy(s->body, hdr, h);
	if (len)
		memcpy(s->body + h, body, len);
	n = ss_tls_write(&s->tls, s->body, h + len, s->out, sizeof(s->out));
	if (!n) {
		session_close(ctx);
		return;
	}
	send_out(ctx, s->out, n);
	s->rx_len = 0;
	s->state = S_WAIT;
}

/* -------- the HTTP response (3.4.2) */

static bool name_is(const char *line, size_t len, const char *name)
{
	size_t n = strlen(name), i;

	if (len <= n || line[n] != ':')
		return false;
	for (i = 0; i < n; i++) {
		char a = line[i], b = name[i];

		if (a >= 'A' && a <= 'Z')
			a = (char)(a - 'A' + 'a');
		if (b >= 'A' && b <= 'Z')
			b = (char)(b - 'A' + 'a');
		if (a != b)
			return false;
	}
	return true;
}

/* the value of a header line, without spaces around it */
static size_t value(const char *line, size_t len, size_t name_len, char *out, size_t max)
{
	size_t a = name_len + 1, b = len;

	while (a < b && (line[a] == ' ' || line[a] == '\t'))
		a++;
	while (b > a && (line[b - 1] == ' ' || line[b - 1] == '\t'))
		b--;
	if (b - a >= max)
		return 0;
	memcpy(out, line + a, b - a);
	out[b - a] = '\0';
	return b - a;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* the AID of //aid/<RID>/<PIX> (3.4.2); its length, 0 if wrong */
static size_t aid_of(const char *v, uint8_t *aid)
{
	size_t n = 0;
	int h, l;

	if (strncmp(v, "//aid/", 6))
		return 0;
	v += 6;
	while (*v && n < 16) {
		if (*v == '/') {
			if (n != 5)
				return 0;
			v++;
			continue;
		}
		h = hexval(v[0]);
		l = v[1] ? hexval(v[1]) : -1;
		if (h < 0 || l < 0)
			return 0;
		aid[n++] = (uint8_t)(h << 4 | l);
		v += 2;
	}
	return *v || n < 5 ? 0 : n;
}

struct http_rsp {
	int status;
	bool protocol, next, target, etsi;
	char next_uri[TEXT_MAX], target_aid[64];
	size_t body_at, body_len;
};

/* A whole response in s->rx: 1, not yet: 0, wrong: -1. A chunked body is
 * decoded in place. */
static int http_parse(struct ss_scp81 *s, struct http_rsp *r)
{
	char *p = (char *)s->rx, *end, *line, *eol, buf[TEXT_MAX];
	size_t hdr_len, cl = 0, pos, out, chunk;
	bool has_cl = false, chunked = false;
	int c;

	memset(r, 0, sizeof(*r));
	end = NULL;
	for (pos = 0; pos + 4 <= s->rx_len; pos++) {
		if (!memcmp(s->rx + pos, "\r\n\r\n", 4)) {
			end = p + pos;
			break;
		}
	}
	if (!end)
		return s->rx_len >= sizeof(s->rx) ? -1 : 0;
	hdr_len = (size_t)(end - p) + 4;
	/* the status line */
	eol = memchr(p, '\r', (size_t)(end - p) + 1);
	if (!eol || (size_t)(eol - p) < 12 || strncmp(p, "HTTP/1.1 ", 9))
		return -1;
	r->status = (p[9] - '0') * 100 + (p[10] - '0') * 10 + (p[11] - '0');
	for (line = eol + 2; line < end; line = eol + 2) {
		size_t l;

		eol = memchr(line, '\r', (size_t)(end - line) + 1);
		if (!eol)
			return -1;
		l = (size_t)(eol - line);
		if (name_is(line, l, "X-Admin-Protocol")) {
			value(line, l, 16, buf, sizeof(buf));
			r->protocol = !strcmp(buf, PROTOCOL);
		} else if (name_is(line, l, "X-Admin-Next-URI")) {
			r->next = value(line, l, 16, r->next_uri, sizeof(r->next_uri)) > 0;
		} else if (name_is(line, l, "SCWS-Next-URI")) {
			r->next = value(line, l, 13, r->next_uri, sizeof(r->next_uri)) > 0;
		} else if (name_is(line, l, "X-Admin-Targeted-Application")) {
			r->target = value(line, l, 28, r->target_aid, sizeof(r->target_aid)) > 0;
		} else if (name_is(line, l, "Content-Type")) {
			value(line, l, 12, buf, sizeof(buf));
			r->etsi = !strcmp(buf, CT_ETSI);
		} else if (name_is(line, l, "Content-Length")) {
			value(line, l, 14, buf, sizeof(buf));
			has_cl = true;
			cl = 0;
			for (c = 0; buf[c]; c++) {
				if (buf[c] < '0' || buf[c] > '9' || cl > HTTP_MAX)
					return -1;
				cl = cl * 10 + (size_t)(buf[c] - '0');
			}
		} else if (name_is(line, l, "Transfer-Encoding")) {
			value(line, l, 17, buf, sizeof(buf));
			chunked = !strcmp(buf, "chunked");
		}
	}
	r->body_at = hdr_len;
	if (chunked) {
		/* chunk size in hex, CRLF, data, CRLF; the last chunk 0 */
		pos = hdr_len;
		out = hdr_len;
		for (;;) {
			chunk = 0;
			while (pos < s->rx_len && (c = hexval((char)s->rx[pos])) >= 0) {
				chunk = chunk * 16 + (size_t)c;
				if (chunk > HTTP_MAX)
					return -1;
				pos++;
			}
			/* chunk extensions up to CRLF */
			while (pos + 1 < s->rx_len && !(s->rx[pos] == '\r' && s->rx[pos + 1] == '\n'))
				pos++;
			if (pos + 2 > s->rx_len)
				return s->rx_len >= sizeof(s->rx) ? -1 : 0;
			pos += 2;
			if (!chunk)
				break;
			if (pos + chunk + 2 > s->rx_len)
				return s->rx_len >= sizeof(s->rx) ? -1 : 0;
			memmove(s->rx + out, s->rx + pos, chunk);
			out += chunk;
			pos += chunk + 2;
			/* decoded in place: parse again from out on */
			memmove(s->rx + out, s->rx + pos, s->rx_len - pos);
			s->rx_len -= pos - out;
			pos = out;
		}
		r->body_len = out - hdr_len;
		return 1;
	}
	if (!has_cl) {
		r->body_len = 0;
		return 1;
	}
	if (hdr_len + cl > sizeof(s->rx))
		return -1;
	if (s->rx_len < hdr_len + cl)
		return 0;
	r->body_len = cl;
	return 1;
}

/* A remote APDU string for the security domain the response targets (3.3.3,
 * 3.3.3.2): the response string to s->rsp, its length; the script status
 * of the next POST */
static size_t run_targeted(struct ss_context *ctx, struct http_rsp *r, const char **status)
{
	struct ss_scp81 *s = ctx->scp81;
	uint8_t aid[16];
	size_t aid_len = 0, n;
	int target = SS_GP_TARGET_SELF, sc_rec = -1;

	if (r->target) {
		aid_len = aid_of(r->target_aid, aid);
		target = aid_len ? ss_gp_scp81_target(s->owner, aid, aid_len, false, &sc_rec) : SS_GP_TARGET_UNKNOWN;
	}
	/* a new command session for another target or content type (3.6) */
	if (s->cmd_on && (s->cmd_target != r->target || s->cmd_etsi != r->etsi || s->cmd_aid_len != aid_len ||
			  memcmp(s->cmd_aid, aid, aid_len)))
		cmd_session_end(s);
	if (!s->cmd_on) {
		s->cmd_on = true;
		s->cmd_target = r->target;
		s->cmd_etsi = r->etsi;
		s->cmd_aid_len = aid_len;
		memcpy(s->cmd_aid, aid, aid_len);
	}
	switch (target) {
	case SS_GP_TARGET_UNKNOWN:
		*status = "unknown-application";
		return 0;
	case SS_GP_TARGET_NOT_SD:
		*status = "not-a-security-domain";
		return 0;
	case SS_GP_TARGET_SECURITY_ERROR:
		*status = "security-error";
		return 0;
	default:
		/* the ISD's own strings as remote application management on
		 * its TAR */
		if (target == SS_GP_TARGET_SELF && s->owner < 0) {
			n = ss_uicc_remote_cmd_run_http(ctx, s->p.kvn, NULL, s->rx + r->body_at, r->body_len, s->rsp,
							sizeof(s->rsp));
			break;
		}
		if (!s->cmd_ctx) {
			struct ss_applet_instance inst;

			/* the security domain of the session itself */
			if (!r->target && ss_applet_registry_read((unsigned int)s->owner, &inst) == 1) {
				aid_len = inst.aid_len;
				memcpy(aid, inst.aid, aid_len);
			}
			s->cmd_ctx = ss_uicc_remote_cmd_sd_ctx(ctx, s->owner, aid, aid_len, false);
		}
		n = s->cmd_ctx ? ss_uicc_remote_cmd_run_http(ctx, s->p.kvn, s->cmd_ctx, s->rx + r->body_at, r->body_len,
							     s->rsp, sizeof(s->rsp)) :
				 0;
		break;
	}
	if (!n)
		*status = "security-error";
	return n;
}

/* The response: its remote APDU string run, the next POST or the end */
static void http_response(struct ss_context *ctx, struct http_rsp *r)
{
	struct ss_scp81 *s = ctx->scp81;
	const char *status = "ok", *ct = r->etsi ? CT_ETSI_RSP : CT_GP_RSP;
	size_t n = 0;

	if (!r->protocol || (r->status != 200 && r->status != 204)) {
		SS_LOGP(SREMOTECMD, LERROR, "SCP81: HTTP status %d, session closed\n", r->status);
		session_close(ctx);
		return;
	}
	s->answered = true;
	s->resume = false;
	if (r->body_len)
		n = run_targeted(ctx, r, &status);
	if (!r->next) {
		/* the final response, or a script without a response */
		s->success = true;
		session_close(ctx);
		return;
	}
	text(s->p.uri, (const uint8_t *)r->next_uri, strlen(r->next_uri));
	post(ctx, r->body_len ? status : NULL, ct, s->rsp, strcmp(status, "ok") ? 0 : n);
}

/* -------- events */

void ss_scp81_opened(struct ss_context *ctx, bool ok)
{
	struct ss_scp81 *s = ctx->scp81;
	uint8_t psk[SS_TLS_PSK_MAX];
	size_t psk_len = sizeof(psk), n;

	if (!s)
		return;
	if (!ok) {
		SS_LOGP(SREMOTECMD, LERROR, "SCP81: no connection\n");
		session_end(ctx);
		return;
	}
	if (ss_gp_psk(s->owner, s->p.kvn, s->p.kid, psk, &psk_len) < 0) {
		SS_LOGP(SREMOTECMD, LERROR, "SCP81: no PSK TLS key %02x/%02x\n", s->p.kvn, s->p.kid);
		s->state = S_CLOSING;
		ss_bip_agent_close(ctx);
		return;
	}
	if (!ctx->tls_cache) {
		ctx->tls_cache = SS_ALLOC(struct ss_tls_cache);
		ss_tls_cache_clear(ctx->tls_cache);
	}
	n = ss_tls_start(&s->tls, psk, psk_len, s->p.identity, s->p.identity_len, ctx->tls_cache, s->out,
			 sizeof(s->out));
	ss_memzero(psk, sizeof(psk));
	s->state = S_HANDSHAKE;
	send_out(ctx, s->out, n);
}

void ss_scp81_data(struct ss_context *ctx, const uint8_t *data, size_t len)
{
	struct ss_scp81 *s = ctx->scp81;
	struct http_rsp r;
	size_t out_len = 0;
	int rc;

	if (!s || s->state == S_CLOSING)
		return;
	rc = ss_tls_input(&s->tls, data, len, s->out, sizeof(s->out), &out_len, s->rx, sizeof(s->rx), &s->rx_len);
	send_out(ctx, s->out, out_len);
	if (rc < 0) {
		/* a failure of TLS ends the session (3.3.1) */
		SS_LOGP(SREMOTECMD, LERROR, "SCP81: TLS failed, alert %u\n", s->tls.alert);
		s->state = S_CLOSING;
		ss_bip_agent_close(ctx);
		return;
	}
	if (s->tls.state == SS_TLS_CLOSED) {
		session_close(ctx);
		return;
	}
	if (s->state == S_HANDSHAKE && s->tls.state == SS_TLS_OPEN) {
		SS_LOGP(SREMOTECMD, LINFO, "SCP81: PSK TLS session open\n");
		if (s->resume) {
			/* the last request again (3.5) */
			post(ctx, s->last_status, s->last_ct, s->rsp, s->last_len);
			return;
		}
		/* the first request: no optional header, no body */
		post(ctx, NULL, NULL, NULL, 0);
		return;
	}
	if (s->state != S_WAIT)
		return;
	rc = http_parse(s, &r);
	if (rc < 0) {
		SS_LOGP(SREMOTECMD, LERROR, "SCP81: HTTP response not understood\n");
		session_close(ctx);
	} else if (rc > 0) {
		http_response(ctx, &r);
	}
}

void ss_scp81_closed(struct ss_context *ctx)
{
	struct ss_scp81 *s = ctx->scp81;

	/* a communication breakdown: a retry by the retry policy (3.5) */
	if (s && s->state != S_CLOSING && s->p.retry && s->retries < s->p.retry_counter) {
		s->retries++;
		SS_LOGP(SREMOTECMD, LINFO, "SCP81: communication breakdown, retry %u of %u\n", s->retries,
			s->p.retry_counter);
		ss_memzero(&s->tls, sizeof(s->tls));
		s->rx_len = 0;
		s->resume = s->answered;
		/* the channel closed: so did the command session (3.6) */
		cmd_session_end(s);
		s->state = S_OPENING;
		if (ss_bip_agent_open(ctx, s->p.conn, s->p.conn_len, s->p.retry_delay) == 0)
			return;
	}
	session_end(ctx);
}

uint16_t ss_scp81_trigger(struct ss_context *ctx, int sd_rec, const uint8_t *v, size_t len,
			  const struct ss_scp81_req *req)
{
	struct ss_scp81 *s = ctx->scp81;
	const uint8_t *x;
	size_t l;
	uint16_t sw;

	if (s) {
		/* one more waits for the end of this one */
		if (s->has_next || len > sizeof(s->next))
			return SS_SW_ERR_CONDITIONS;
		memcpy(s->next, v, len);
		s->next_len = len;
		s->has_next = true;
		s->next_owner = sd_rec;
		memset(&s->next_req, 0, sizeof(s->next_req));
		if (req)
			s->next_req = *req;
		return 0;
	}
	s = SS_ALLOC(*s);
	if (!s)
		return SS_SW_ERR_MEMORY;
	memset(s, 0, sizeof(*s));
	s->owner = sd_rec;
	if (req)
		s->req = *req;
	/* the trigger's parameters ('83' or directly), then those of the
	 * triggered security domain, then the ISD's (3.7) */
	x = find(v, len, TAG_SD_PARAMS, &l);
	params_take(&s->p, x ? x : v, x ? l : len);
	if (sd_rec >= 0)
		params_sd(&s->p, sd_rec);
	params_sd(&s->p, -1);
	if (!s->p.conn_len || !s->p.security || !s->p.uri[0] || !s->p.host[0]) {
		SS_LOGP(SREMOTECMD, LERROR, "SCP81: administration session parameters missing\n");
		ss_memzero(s, sizeof(*s));
		SS_FREE(s);
		return SS_SW_ERR_DATA;
	}
	ctx->scp81 = s;
	s->state = S_OPENING;
	sw = ss_bip_agent_open(ctx, s->p.conn, s->p.conn_len, NULL);
	if (sw) {
		ctx->scp81 = NULL;
		ss_memzero(s, sizeof(*s));
		SS_FREE(s);
		return sw;
	}
	SS_LOGP(SREMOTECMD, LINFO, "SCP81: administration session triggered\n");
	return 0;
}

void ss_scp81_free(struct ss_context *ctx)
{
	struct ss_scp81 *s = ctx->scp81;

	/* the sessions to resume are RAM */
	if (ctx->tls_cache) {
		ss_tls_cache_clear(ctx->tls_cache);
		SS_FREE(ctx->tls_cache);
		ctx->tls_cache = NULL;
	}

	if (!s)
		return;
	ctx->scp81 = NULL;
	cmd_session_end(s);
	ss_memzero(s, sizeof(*s));
	SS_FREE(s);
}

uint16_t ss_scp81_request(const uint8_t *aid, size_t aid_len, uint8_t kind, const uint8_t *params, size_t len)
{
	struct ss_context *ctx = ss_applet_ctx();
	struct ss_applet_instance inst;
	struct ss_scp81_req req;
	size_t pos = 1, l;
	int rec, sd;

	while (ctx && ctx->remote_parent)
		ctx = ctx->remote_parent;
	rec = ss_applet_registry_find(aid, aid_len, &inst);
	if (!ctx || rec < 0 || aid_len > sizeof(req.aid))
		return SS_SW_ERR_CONDITIONS;
	/* the parameters in their tag '81' (3.7, table 3-3), or its value */
	if (len && params[0] == TAG_TRIGGER) {
		if (len < 2)
			return SS_SW_ERR_DATA;
		l = params[1];
		if (l == 0x81 && len >= 3) {
			l = params[2];
			pos = 3;
		} else if (l > 0x80) {
			return SS_SW_ERR_DATA;
		} else {
			pos = 2;
		}
		if (pos + l != len)
			return SS_SW_ERR_DATA;
		params += pos;
		len = l;
	}
	/* the security domain of the application handles the session; a
	 * security domain's own one for itself */
	sd = (inst.privileges[0] & SS_GP_PRIV_SD) ? rec : (inst.sd == 0 || inst.sd == 0xFF ? -1 : inst.sd - 1);
	memset(&req, 0, sizeof(req));
	memcpy(req.aid, aid, aid_len);
	req.aid_len = (uint8_t)aid_len;
	req.kind = kind;
	return ss_scp81_trigger(ctx, sd, params, len, &req);
}
