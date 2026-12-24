/* "filter xngin": asks XNAP agents about each request and response.
 *
 * Request: the NOTIFY goes out before the frontend's http-request rules run
 * (so they can use the variables the agent sets) and the stream waits there.
 * With several agents, each is asked once the one before has allowed the
 * request, and is shown what that one made of it.
 *
 * A request body, when held, goes to the agent as it arrives. It stays in the
 * channel; only one that does not fit there is moved into our own memory, and
 * put back after an "allow", at once as far as it fits and the rest from
 * http_payload.
 *
 * Response: the wait happens in the http_headers callback. Until it returns,
 * HAProxy has marked no byte of the response for sending, so the body can be
 * held in the same way, whatever its size, and the client gets nothing
 * before the verdict. It is put back from http_payload too.
 *
 * A tap only copies a response to the agent while it passes.
 */
#include <ctype.h>
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/cfgparse.h>
#include <haproxy/channel.h>
#include <haproxy/connection.h>
#include <haproxy/dynbuf.h>
#include <haproxy/errors.h>
#include <haproxy/filters.h>
#include <haproxy/global.h>
#include <haproxy/http.h>
#include <haproxy/http_ana.h>
#include <haproxy/http_htx.h>
#include <haproxy/htx.h>
#include <haproxy/init.h>
#include <haproxy/log.h>
#include <haproxy/pool.h>
#include <haproxy/proxy.h>
#include <haproxy/sample.h>
#include <haproxy/sc_strm.h>
#include <haproxy/session.h>
#include <haproxy/ssl_sock.h>
#include <haproxy/stconn.h>
#include <haproxy/stream.h>
#include <haproxy/tools.h>
#include <haproxy/vars.h>

#include "xngin.h"

const char *xngin_id = "xngin filter";

#define TAP_TIME        10000   /* ms after which a copy is cut */

enum hold {
	HOLD_NONE = 0,  /* not looked at yet, or not ours to touch */
	HOLD_WAIT,      /* collecting the body and waiting for the verdict */
	HOLD_DISCARD,   /* replaced: waiting for the end of the original body */
	HOLD_REPLAY,    /* released: putting the stored body back */
};

#define BURST           65536   /* a body waits for more of itself up to here, see burst() */

/* the body of one message, held in its channel or taken out of it */
struct body {
	enum hold hold;
	int eom;                        /* the end of the message was seen */
	int cut;                        /* the agent gets a prefix only */
	int last_sent;                  /* BODY LAST was sent */
	int eos;                        /* see hide_close() */
	int stored;                     /* it is in <data>, and nothing of it in the channel */
	size_t len;                     /* bytes held, wherever they are */
	size_t grown;                   /* those that came since the last look */
	struct xbuf data;
	size_t sent;                    /* part of <len> the agent has */
	size_t pos;                     /* part of <data> put back */
	size_t ahead;                   /* put back, not yet seen by http_payload */
	struct xbuf trailers;           /* as KV entries */
	int pause;                      /* until then, see burst(); a tick */
	int exp;                        /* the channel's analyse_exp meanwhile */
};

struct xngin_ctx {
	struct xngin_xstream req, res;  /* of the agent asked now */
	int step;                       /* which of the request's agents that is */
	int retried;                    /* it is the second one asked in its place */
	int res_retried;
	int begun, passed;              /* the request's inspection */
	struct xngin_xstream bg;        /* of an agent that is not waited for */
	struct xbuf kept[XNGIN_MAX_STEPS]; /* verdicts with something for the response */
	int nb_kept;
	struct xbuf cache_key;
	int cached;                     /* the verdict comes from the cache */
	int drain;                      /* and allows a body whose size is not known */
	char id[33];                    /* request-id */
	struct xbuf uri;                /* as the client sent it */
	struct xbuf req_hdrs;           /* likewise, as KV entries; only for a hold */
	struct xbuf ja4h_hdrs;          /* likewise, all of them; only for JA4H */
	int ranged;                     /* the server got the client's Range */
	int continued;                  /* we answered "Expect: 100-continue" */
	int clash;                      /* another xngin filter holds the same bodies */
	struct body req_body, res_body;
	int replaced;                   /* the request's is an agent's */
	int res_replace;                /* and the response's shall be */
	int res_counted;
	struct xbuf vars;               /* the request's, as KV entries */
	struct xbuf page;               /* rest of a reply that did not fit a buffer */
	size_t page_pos;                /* part of <page> sent */
	struct xngin_xstream tap;       /* copy of the response */
	size_t tap_sent;
	int tap_exp;
};

DECLARE_STATIC_TYPED_POOL(pool_head_ctx, "xngin_ctx", struct xngin_ctx);

/* what a verdict, or the lack of one, comes down to */
enum { DO_WAIT = 0, DO_PASS = 1, DO_REPLIED = -1 };

/************************** helpers **************************/

static struct xstr ist2x(struct ist s)
{
	return xstr2(s.ptr, s.len);
}

static struct ist x2ist(struct xstr s)
{
	return ist2(s.p, s.n);
}

/* Where a NOTIFY is put together, and its headers. Each thread keeps its own, so
 * that a request does not have to allocate any.
 */
static THREAD_LOCAL struct xbuf notify_buf, list_buf;

static struct xbuf *scratch(struct xbuf *b)
{
	b->n = 0;
	b->err = 0;
	return b;
}

static void free_scratch(void)
{
	xbuf_free(&notify_buf);
	xbuf_free(&list_buf);
	xngin_hash_free();
}

REGISTER_PER_THREAD_FREE(free_scratch);

/* <v> in decimal, in <out> */
static struct xstr utoa10(char out[20], uint64_t v)
{
	size_t at = 20;

	do
		out[--at] = '0' + v % 10;
	while (v /= 10);
	return xstr2(out + at, 20 - at);
}

/* headers that describe the body, dropped with it */
static const char *const entity_hdrs[] = {
	"content-encoding", "content-language", "content-location",
	"content-md5", "content-range", "content-disposition",
	"content-length", "etag", "last-modified", "content-digest",
	"repr-digest", "digest", "trailer", "transfer-encoding",
};

/* the declared length, or -1. A header value is not NUL-terminated: anything
 * that reads on past its end would misjudge the size, and the size decides
 * whether a response is inspected.
 */
static int64_t content_length(const struct htx *htx)
{
	struct http_hdr_ctx hdr = { .blk = NULL };
	long long v;

	if (!http_find_header(htx, ist("content-length"), &hdr, 1) ||
	    strl2llrc(hdr.value.ptr, hdr.value.len, &v) != 0 || v < 0)
		return -1;
	return v;
}

/* describes a body, so makes no sense without one */
static int is_entity_hdr(const char *name)
{
	size_t i;

	for (i = 0; i < sizeof(entity_hdrs) / sizeof(entity_hdrs[0]); i++)
		if (strcmp(name, entity_hdrs[i]) == 0)
			return 1;
	return strcmp(name, "content-type") == 0;
}

static void remove_header(struct htx *htx, struct ist name)
{
	struct http_hdr_ctx hdr = { .blk = NULL };

	while (http_find_header(htx, name, &hdr, 1))
		http_remove_header(htx, &hdr);
}

/* copies a header name in lower case; 0 when it is not one, or when it is one
 * of those that delimit the message and are not the agent's to change
 */
static int header_name(struct xstr name, char *out, size_t size)
{
	size_t i;

	if (!name.n || name.n >= size)
		return 0;
	for (i = 0; i < name.n; i++) {
		if (!HTTP_IS_TOKEN(name.p[i]))
			return 0;
		out[i] = tolower((unsigned char)name.p[i]);
	}
	out[i] = 0;
	return strcmp(out, "content-length") && strcmp(out, "transfer-encoding");
}

static int header_value_ok(struct xstr v)
{
	size_t i;

	for (i = 0; i < v.n; i++)
		if (v.p[i] == '\r' || v.p[i] == '\n' || !v.p[i])
			return 0;
	return 1;
}

/* the name in a Set-Cookie value, empty when there is none */
static struct ist cookie_name(struct ist v)
{
	struct ist name = iststop(v, ';');
	const char *eq = memchr(name.ptr, '=', name.len);

	name.len = eq ? eq - name.ptr : 0;
	while (name.len && (*name.ptr == ' ' || *name.ptr == '\t'))
		name = istnext(name);
	while (name.len && (name.ptr[name.len - 1] == ' ' || name.ptr[name.len - 1] == '\t'))
		name.len--;
	return name;
}

/* an agent that sets a cookie replaces that cookie, not the others */
static void remove_cookie(struct htx *htx, struct ist value)
{
	struct http_hdr_ctx hdr = { .blk = NULL };
	const struct ist name = cookie_name(value);

	while (http_find_header(htx, ist("set-cookie"), &hdr, 1))
		if (isteq(cookie_name(hdr.value), name))
			http_remove_header(htx, &hdr);
}

enum edit { EDIT_REQ, EDIT_RES, EDIT_BARE /* a response without a body */ };

/* applies hdr-unset and hdr-set; 0 when the headers do not fit */
static int edit_headers(struct htx *htx, struct xstr set, struct xstr unset, enum edit mode)
{
	struct xstr name, item;
	char lower[256];
	struct xval v;

	while (xnap_str_next(&unset, &item) > 0)
		if (header_name(item, lower, sizeof(lower)))
			remove_header(htx, ist(lower));
	while (xnap_kv_next(&set, &name, &v) > 0) {
		if ((v.type != XNAP_T_STR && v.type != XNAP_T_BIN) ||
		    !header_name(name, lower, sizeof(lower)) || !header_value_ok(v.s))
			continue;
		if (mode == EDIT_BARE && is_entity_hdr(lower))
			continue;
		if (mode != EDIT_REQ && strcmp(lower, "set-cookie") == 0)
			remove_cookie(htx, x2ist(v.s));
		else
			remove_header(htx, ist(lower));
		if (!http_add_header(htx, ist(lower), x2ist(v.s), mode == EDIT_REQ))
			return 0;
	}
	return 1;
}

/* sets txn.xngin.<name> for every entry of <vars> */
static void set_vars(struct stream *s, struct xstr vars)
{
	struct xstr name;
	struct xval v;
	char var[128], num[24];
	struct sample smp;
	size_t n, i;

	while (xnap_kv_next(&vars, &name, &v) > 0) {
		n = strlen("txn.xngin.");
		if (!name.n || name.n > sizeof(var) - n)
			continue;
		memcpy(var, "txn.xngin.", n);
		for (i = 0; i < name.n; i++, n++)
			var[n] = isalnum((unsigned char)name.p[i]) || name.p[i] == '.' ?
			         name.p[i] : '_';

		if (v.type == XNAP_T_UINT32 || v.type == XNAP_T_UINT64 ||
		    v.type == XNAP_T_TRUE || v.type == XNAP_T_FALSE)
			v.s = xstr2(num, snprintf(num, sizeof(num), "%llu", (ullong)v.u));
		else if (v.type == XNAP_T_INT32 || v.type == XNAP_T_INT64)
			v.s = xstr2(num, snprintf(num, sizeof(num), "%lld", (long long)v.i));
		else if (v.type != XNAP_T_STR && v.type != XNAP_T_BIN)
			continue;

		memset(&smp, 0, sizeof(smp));
		smp_set_owner(&smp, s->be, s->sess, s, SMP_OPT_FINAL);
		smp.flags = SMP_F_CONST;
		smp.data.type = SMP_T_STR;
		smp.data.u.str = b_make((char *)v.s.p, v.s.n, 0, v.s.n);
		vars_set_by_name(var, n, &smp);
	}
}

/* our own variables, whose names are looked up once: at the start */
enum var_id { V_ACTION, V_REASON, V_SCORE, V_AGENT, V_RTT, V_ERROR, V_CACHE, V_TAP, NB_VARS };

static struct var_desc var_descs[NB_VARS];

int xngin_vars_init(char **err)
{
	static const char *const names[NB_VARS] = {
		[V_ACTION] = "txn.xngin.action", [V_REASON] = "txn.xngin.reason",
		[V_SCORE] = "txn.xngin.score",   [V_AGENT] = "txn.xngin.agent",
		[V_RTT] = "txn.xngin.agent_rtt_us", [V_ERROR] = "txn.xngin.error",
		[V_CACHE] = "txn.xngin.cache",   [V_TAP] = "txn.xngin.tap",
	};
	struct arg arg;
	size_t len;
	int i;

	for (i = 0; i < NB_VARS && !var_descs[i].name; i++) {
		len = strlen(names[i]);
		arg.type = ARGT_STR;
		arg.data.str = b_make(strdup(names[i]), len + 1, 0, len);
		if (!arg.data.str.area) {
			memprintf(err, "out of memory");
			return 0;
		}
		if (!vars_check_arg(&arg, err)) {
			chunk_destroy(&arg.data.str);
			return 0;
		}
		var_descs[i] = arg.data.var;
		/* it made a copy of the name, but ours lasts */
		free((char *)var_descs[i].name);
		var_descs[i].name = names[i] + len - var_descs[i].name_len;
		var_descs[i].flags &= ~VDF_NAME_ALLOCATED;
	}
	return 1;
}

/* a NULL <p> removes it */
static void set_var(struct stream *s, enum var_id id, struct xstr v)
{
	struct sample smp;

	memset(&smp, 0, sizeof(smp));
	smp_set_owner(&smp, s->be, s->sess, s, SMP_OPT_FINAL);
	if (!v.p) {
		var_unset(&var_descs[id], &smp);
		return;
	}
	smp.flags = SMP_F_CONST;
	smp.data.type = SMP_T_STR;
	smp.data.u.str = b_make((char *)v.p, v.n, 0, v.n);
	var_set(&var_descs[id], &smp, 0);
}

static void set_var_txt(struct stream *s, enum var_id id, const char *txt)
{
	set_var(s, id, xstr2(txt, txt ? strlen(txt) : 0));
}

/* The verdict as variables, for logs and rules. The agent's own ones come last
 * and win. <xs> is NULL when no agent was asked.
 */
static void note_verdict(struct stream *s, const struct xngin_xstream *xs, const struct xnap_verdict *v)
{
	static const char *const actions[] = {
		[XNAP_ACT_ALLOW] = "allow", [XNAP_ACT_DENY] = "deny", [XNAP_ACT_REDIRECT] = "redirect",
	};
	char num[24];

	set_var_txt(s, V_ACTION, actions[v->action]);
	set_var(s, V_REASON, v->reason);
	if (v->has_score)
		snprintf(num, sizeof(num), "%lld", (long long)v->score);
	set_var_txt(s, V_SCORE, v->has_score ? num : NULL);
	if (xs) {
		set_var_txt(s, V_AGENT, xs->agent);
		set_var(s, V_RTT, utoa10(num, xs->rtt_us));
	}
	set_vars(s, v->vars);
}

static void count_verdict(struct xngin_group *grp, const struct xnap_verdict *v)
{
	if (v->action == XNAP_ACT_ALLOW)
		GRP_INC(grp, allowed);
	else if (v->action == XNAP_ACT_DENY)
		GRP_INC(grp, denied);
	else if (v->action == XNAP_ACT_REDIRECT)
		GRP_INC(grp, redirected);
}

/* what the verdicts on the request have for the response; 0 when it does not fit */
static int edit_response(const struct xngin_ctx *ctx, struct htx *htx, enum edit mode)
{
	struct xnap_verdict v;
	int i;

	for (i = 0; i < ctx->nb_kept; i++)
		if (xnap_verdict_get(xstr2(ctx->kept[i].p, ctx->kept[i].n), &v) >= 0 &&
		    !edit_headers(htx, v.res_hdr_set, v.res_hdr_unset, mode))
			return 0;
	return 1;
}

/************************** answers **************************/

/* Returns how much of <body> is in the reply, or -1 when not even the headers
 * fit. The usual reserve stays free, for what "http-after-response" adds. With
 * <v>, a verdict, its edits are made, and those of the agents asked before.
 */
static ssize_t reply_htx(const struct xngin_ctx *ctx, struct stream *s, int status, struct xstr body, struct xstr ctype,
                         struct xstr location, const struct xnap_verdict *v)
{
	struct channel *res = &s->res;
	struct htx *htx = htx_from_buf(&res->buf);
	struct htx_sl *sl;
	char code[4], len[24];
	ssize_t put = 0;
	int ok, room;

	channel_htx_truncate(res, htx);
	snprintf(code, sizeof(code), "%d", status);
	snprintf(len, sizeof(len), "%zu", body.n);

	sl = htx_add_stline(htx, HTX_BLK_RES_SL,
	                    HTX_SL_F_IS_RESP | HTX_SL_F_VER_11 | HTX_SL_F_XFER_LEN |
	                    HTX_SL_F_CLEN | (body.n ? 0 : HTX_SL_F_BODYLESS),
	                    ist("HTTP/1.1"), ist(code), ist(http_get_reason(status)));
	ok = sl != NULL;
	if (ok)
		sl->info.res.status = status;
	ok = ok && htx_add_header(htx, ist("content-length"), ist(len));
	ok = ok && htx_add_header(htx, ist("cache-control"), ist("no-cache"));
	if (body.n)
		ok = ok && htx_add_header(htx, ist("content-type"),
		                          ctype.p ? x2ist(ctype) : ist("text/plain"));
	if (location.p)
		ok = ok && htx_add_header(htx, ist("location"), x2ist(location));
	ok = ok && htx_add_endof(htx, HTX_BLK_EOH);
	if (v && ctx && !ctx->passed)
		ok = ok && edit_response(ctx, htx, body.n ? EDIT_RES : EDIT_BARE);
	if (v)
		ok = ok && edit_headers(htx, v->res_hdr_set, v->res_hdr_unset, body.n ? EDIT_RES : EDIT_BARE);
	if (ok && body.n) {
		room = (int)htx_free_data_space(htx) - global.tune.maxrewrite;
		if (room > 0)
			put = htx_add_data(htx, ist2(body.p, MIN((size_t)room, body.n)));
		ok = put > 0;
	}
	ok = ok && htx_set_eom(htx);
	if (!ok)
		channel_htx_truncate(res, htx);
	htx_to_buf(htx, &res->buf);
	return ok ? put : -1;
}

/* Answers the client in place of the server and ends the transaction. Returns
 * DO_REPLIED, which the callbacks hand to HAProxy as an error: that stops the
 * analysis, and keeps the reply since it is already marked for sending. What
 * does not fit in a buffer follows from send_page(); only a reply with a body
 * needs <ctx>.
 */
static int reply(struct xngin_ctx *ctx, struct stream *s, int status, struct xstr body,
                 struct xstr ctype, struct xstr location, const struct xnap_verdict *v)
{
	static const struct xstr none = { 0 };
	struct http_txn *txn = s->txn.http;
	struct htx_blk *tail;
	ssize_t put;

	txn->status = status;
	if (!(s->flags & SF_ERR_MASK))
		s->flags |= SF_ERR_PRXCOND;

	put = reply_htx(ctx, s, status, body, ctype, location, v);
	if (put >= 0 && (size_t)put < body.n && txn->meth != HTTP_METH_HEAD) {
		ctx->page_pos = 0;
		xbuf_put(&ctx->page, body.p + put, body.n - put);
		if (ctx->page.err)
			put = -1;
	}
	if (put < 0) {
		send_log(s->sess->fe, LOG_WARNING,
		         "xngin: headers of the %d reply do not fit in a buffer, sent without them\n", status);
		if (reply_htx(ctx, s, status, none, none, location, NULL) < 0)
			return DO_REPLIED;
	}
	if (!http_forward_proxy_resp(s, 1)) {
		/* "http-after-response" rules failed: HAProxy answers 500 without them */
		if (ctx)
			ctx->page.n = 0;
		txn->status = 500;
		txn->flags |= TX_CONST_REPLY;
		if (reply_htx(ctx, s, 500, none, none, none, NULL) >= 0)
			http_forward_proxy_resp(s, 1);
		return DO_REPLIED;
	}
	if (ctx && ctx->page.n) {
		tail = htx_get_tail_blk(htxbuf(&s->res.buf));
		if (tail)
			tail->flags &= ~HTX_BLK_FL_EOM;
		s->scb->flags &= ~SC_FL_EOI;
	}
	return DO_REPLIED;
}

/* The rest of a reply larger than a buffer, piece by piece as the client takes
 * it. Returns 0 until all of it is in the channel.
 */
static int send_page(struct xngin_ctx *ctx, struct stream *s)
{
	struct channel *res = &s->res;
	struct xbuf *page = &ctx->page;
	struct htx *htx;
	int room;

	/* A client that left in the middle of its upload: the error stays pending
	 * until the upload is read, which nobody does any more. What is in the
	 * channel would wait for "timeout client".
	 */
	if (sc_ep_test(s->scf, SE_FL_ERROR | SE_FL_ERR_PENDING)) {
		if (b_size(&res->buf))
			channel_htx_erase(res, htxbuf(&res->buf));
		channel_auto_close(res);
		xbuf_free(page);
		return 1;
	}
	if (s->scf->flags & (SC_FL_ERROR | SC_FL_SHUT_DONE)) {
		xbuf_free(page);
		return 1;
	}
	res->analyse_exp = TICK_ETERNITY;
	if (!b_size(&res->buf) && !b_alloc(&res->buf, DB_CHANNEL))
		res->analyse_exp = tick_add(now_ms, 10);
	else {
		htx = htx_from_buf(&res->buf);
		room = htx_free_data_space(htx);
		if (room > 0)
			ctx->page_pos += htx_add_data(htx, ist2(page->p + ctx->page_pos,
			                                        MIN((size_t)room, page->n - ctx->page_pos)));
		if (ctx->page_pos == page->n && htx_set_eom(htx)) {
			s->scb->flags |= SC_FL_EOI;
			xbuf_free(page);
		}
		c_adv(res, htx->data - co_data(res));
		htx->first = -1;
		htx_to_buf(htx, &res->buf);
	}
	if (!page->n) {
		channel_auto_close(res);
		return 1;
	}
	channel_dont_close(res);
	res->flags |= CF_WAKE_WRITE;
	return 0;
}

static int reply_status(struct stream *s, int status)
{
	static const struct xstr none = { 0 };

	return reply(NULL, s, status, none, none, none, NULL);
}

/* <err>: for txn.xngin.error, as nginx-xngin has it */
static int fail_policy(const struct xngin_conf *conf, const struct xngin_step *st, struct stream *s,
                       const char *err, const char *why)
{
	set_var_txt(s, V_ERROR, err);
	send_log(conf->px, LOG_WARNING, "xngin: %s (%s), %s\n", why, st->grp->name,
	         st->fail_open ? "passing" : "answering 503");
	return st->fail_open ? DO_PASS : reply_status(s, 503);
}

/* deny and redirect, for both directions */
static int reply_verdict(struct xngin_ctx *ctx, struct stream *s, const struct xnap_verdict *v)
{
	static const struct xstr none = { 0 };
	int64_t st = v->status;

	if (v->action == XNAP_ACT_REDIRECT) {
		if (!v->has_status || (st != 301 && st != 302 && st != 303 && st != 307 && st != 308))
			st = 302;
		return reply(ctx, s, st, none, none, v->location, v);
	}
	if (!v->has_status || st < 400 || st > 599)
		st = 403;
	return reply(ctx, s, st, v->body, v->content_type, none, v);
}

/* No usable answer: "fail" decides, unless the agent had. A deny whose page got
 * lost is a deny. A message whose replacement got lost was not to pass.
 */
static int failed(const struct xngin_conf *conf, const struct xngin_step *st, struct xngin_ctx *ctx,
                  struct xngin_xstream *xs, struct stream *s, const char *err, const char *why)
{
	struct xnap_verdict v;

	if (!xs->committed || xnap_verdict_get(xstr2(xs->verdict.p, xs->verdict.n), &v) < 0)
		return fail_policy(conf, st, s, err, why);
	note_verdict(s, xs, &v);
	set_var_txt(s, V_ERROR, err);
	if (v.action == XNAP_ACT_DENY) {
		send_log(conf->px, LOG_WARNING, "xngin: %s, answering without the agent's page\n", why);
		v.body = xstr2(NULL, 0);
		return reply_verdict(ctx, s, &v);
	}
	send_log(conf->px, LOG_WARNING, "xngin: %s with a replacement body due, answering 503\n", why);
	return reply_status(s, 503);
}

/* Sends a stream that failed a second time, if another agent may still answer
 * it: all of the message has to be here, and no part of an answer.
 */
static int retry(const struct xngin_step *st, struct xngin_xstream *xs, struct body *b, int *retried,
                 struct stream *s, struct channel *chn)
{
	if (*retried || xs->committed || !xs->fid || (b->hold == HOLD_WAIT && !b->last_sent))
		return 0;
	*retried = 1;
	xngin_xs_close(xs);
	xngin_xs_reset(xs);
	b->sent = b->last_sent = 0;
	chn->analyse_exp = tick_add(now_ms, st->timeout);
	if (!xngin_xs_connect(st->grp, xs, s, 1))
		return 0;
	GRP_INC(st->grp, retries);
	return 1;
}

/* gives a message the length of its new body as its Content-Length */
static int set_length(struct http_msg *msg, struct htx *htx, size_t len, int is_req)
{
	struct htx_sl *sl;
	char txt[24];

	remove_header(htx, ist("transfer-encoding"));
	remove_header(htx, ist("content-length"));
	snprintf(txt, sizeof(txt), "%zu", len);
	if (!http_add_header(htx, ist("content-length"), ist(txt), is_req))
		return 0;
	sl = http_get_stline(htx);
	sl->flags &= ~(HTX_SL_F_CHNK | HTX_SL_F_XFER_ENC | HTX_SL_F_BODYLESS);
	sl->flags |= HTX_SL_F_XFER_LEN | HTX_SL_F_CLEN;
	msg->flags &= ~(HTTP_MSGF_TE_CHNK | HTTP_MSGF_BODYLESS);
	msg->flags |= HTTP_MSGF_XFER_LEN | HTTP_MSGF_CNT_LEN;
	if (is_req && !len) {
		sl->flags |= HTX_SL_F_BODYLESS;
		msg->flags |= HTTP_MSGF_BODYLESS;
	}
	return 1;
}

/* waits for the rest of a body-stream; 0 once the agent took too long */
static int stream_due(const struct xngin_step *st, struct xngin_xstream *xs, struct channel *chn)
{
	if (xs->progress) {
		xs->progress = 0;
		chn->analyse_exp = tick_add(now_ms, st->timeout);
	}
	return !tick_is_expired(chn->analyse_exp, now_ms);
}

/************************** NOTIFY **************************/

static void put_addr(struct xbuf *b, const char *addr, const char *port,
                     const struct sockaddr_storage *ss)
{
	if (!ss)
		return;
	if (ss->ss_family == AF_INET)
		xnap_kv_ip(b, addr, &((struct sockaddr_in *)ss)->sin_addr, 0);
	else if (ss->ss_family == AF_INET6)
		xnap_kv_ip(b, addr, &((struct sockaddr_in6 *)ss)->sin6_addr, 1);
	else
		return;
	if (port)
		xnap_kv_uint(b, port, XNAP_T_UINT64, get_host_port(ss));
}

enum headers {
	HDRS_REQ,       /* "headers" of a request */
	HDRS_RES,       /* of a response: without the two that have a field of their own */
	HDRS_COPY,      /* "req-headers" */
	HDRS_ALL,       /* for ourselves */
};

/* headers left out to make a NOTIFY fit */
struct trim {
	uint8_t *skip;                  /* one per header of the request */
	struct xbuf names;
};

/* may the agent see it? It reads a body by its coding, whatever the filters say */
static int hdr_pass(const struct xngin_conf *conf, struct ist name, enum headers which)
{
	if (which == HDRS_ALL || xnap_hdr_pass(&conf->hdrs, ist2x(name)))
		return 1;
	return (which == HDRS_RES || (which == HDRS_REQ && conf->req_hold)) &&
	       isteq(name, ist("content-encoding"));
}

static void encode_headers(struct xbuf *kvl, const struct htx *htx, const struct xngin_conf *conf,
                           enum headers which, const uint8_t *skip)
{
	struct htx_blk *blk;
	struct ist name;
	size_t i = 0;

	for (blk = htx_get_first_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		if (htx_get_blk_type(blk) == HTX_BLK_EOH)
			break;
		if (htx_get_blk_type(blk) != HTX_BLK_HDR)
			continue;
		if (skip && skip[i++])
			continue;
		name = htx_get_blk_name(htx, blk);
		if (which == HDRS_RES && (isteq(name, ist("content-type")) || isteq(name, ist("content-length"))))
			continue;
		if (hdr_pass(conf, name, which))
			xnap_ent_str(kvl, ist2x(name), ist2x(htx_get_blk_value(htx, blk)));
	}
}

/* The "var"s of the configuration. The response's NOTIFY gives those that are
 * empty by then the value they had for the request.
 */
static void put_vars(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                     struct xngin_ctx *ctx, int response)
{
	struct xstr old = xstr2(ctx->vars.p, ctx->vars.n), name;
	struct xbuf *kvl = scratch(&list_buf);
	struct buffer *txt;
	struct xngin_var *var;
	struct xval was;

	if (LIST_ISEMPTY(&conf->vars) || !(txt = alloc_trash_chunk()))
		return;
	list_for_each_entry(var, &conf->vars, list) {
		txt->data = sess_build_logline(s->sess, s, txt->area, txt->size, &var->fmt);
		if (response && xnap_kv_next(&old, &name, &was) > 0 && !txt->data)
			xnap_ent_str(kvl, name, was.s);
		else
			xnap_ent_str(kvl, xstr2(var->name, strlen(var->name)), xstr2(txt->area, txt->data));
	}
	xnap_kv_kvl(b, "vars", kvl);
	if (!response && !kvl->err) {
		ctx->vars.n = 0;
		xbuf_put(&ctx->vars, kvl->p, kvl->n);
	}
	free_trash_chunk(txt);
}

/* the same in every NOTIFY about a request; made for the first */
static void put_id(struct xbuf *b, struct xngin_ctx *ctx)
{
	uint64_t id = 0;
	int i;

	if (!ctx->id[0]) {
		for (i = 0; i < 32; i++, id >>= 4) {
			if (i % 16 == 0)
				id = ha_random64();
			ctx->id[i] = "0123456789abcdef"[id & 15];
		}
	}
	xnap_kv_str(b, "request-id", xstr2(ctx->id, 32));
}

static void put_version(struct xbuf *b, const struct http_msg *msg)
{
	/* HAProxy made both of one digit */
	const char vsn[3] = { '0' + (msg->vsn >> 4), '.', '0' + (msg->vsn & 15) };

	xnap_kv_str(b, "http-version", xstr2(vsn, sizeof(vsn)));
}

/* the request's target without scheme and authority */
static struct ist get_target(const struct htx *htx)
{
	struct ist uri = htx_sl_req_uri(http_get_stline(htx));
	struct http_uri_parser parser = http_uri_parser_init(uri);
	struct ist path = http_parse_path(&parser);

	return isttest(path) ? path : uri;
}

/* Kept for the response: the request is gone by then, and http-request rules
 * may have rewritten it. So may an agent before the next one is asked, but the
 * JA4H is that of the client.
 */
static int save_request(struct xngin_ctx *ctx, const struct xngin_conf *conf, const struct stream *s)
{
	struct htx *htx = htxbuf(&s->req.buf);
	struct ist uri = get_target(htx);

	if (conf->res_hold || conf->res_tap)
		xbuf_put(&ctx->uri, uri.ptr, uri.len);
	if (conf->res_hold)
		encode_headers(&ctx->req_hdrs, htx, conf, HDRS_COPY, NULL);
	if (conf->ja4h_inspect)
		encode_headers(&ctx->ja4h_hdrs, htx, conf, HDRS_ALL, NULL);
	return !ctx->uri.err && !ctx->ja4h_hdrs.err;
}

/* the host alone: lower case, without port and trailing dot. An absolute
 * request target wins over the Host header.
 */
static void put_host(struct xbuf *b, struct ist uri, struct ist host)
{
	struct http_uri_parser parser = http_uri_parser_init(uri);
	struct ist auth = http_parse_authority(&parser, 1);
	size_t i;

	if (istlen(auth))
		host = auth;
	for (i = host.len; i > 0 && isdigit((uint8_t)host.ptr[i - 1]); i--)
		;
	if (i > 0 && host.ptr[i - 1] == ':')
		host.len = i - 1;
	if (host.len && host.ptr[host.len - 1] == '.')
		host.len--;
	if (!host.len)
		return;
	xnap_kv_str(b, "host", ist2x(host));
	if (!b->err)
		ist2bin_lc(b->p + b->n - host.len, host);
}

/* HAProxy marks a request bodyless from its framing, also when it asks for an
 * upgrade: a client cannot hide a body behind one.
 */
static int has_body(const struct stream *s)
{
	return s->txn.http->meth != HTTP_METH_CONNECT &&
	       !(s->txn.http->req.flags & HTTP_MSGF_BODYLESS);
}

static void put_msg_name(struct xbuf *b, const char *name)
{
	xbuf_varint(b, strlen(name));
	xbuf_put(b, name, strlen(name));
}

static void notify_request(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                           struct xngin_ctx *ctx, int slim, const struct trim *trim)
{
	struct connection *conn = objt_conn(s->sess->origin);
	struct http_msg *msg = &s->txn.http->req;
	struct htx *htx = htxbuf(&s->req.buf);
	struct htx_sl *sl = http_get_stline(htx);
	struct http_hdr_ctx hdr = { .blk = NULL };
	struct xbuf *hdrs = scratch(&list_buf);
	int tls = conn && conn_is_ssl(conn);
	const char *str;
	int len;

	put_msg_name(b, "http-request");
	xnap_kv_str(b, "method", ist2x(htx_sl_req_meth(sl)));
	xnap_kv_str(b, "scheme", tls ? xstr2("https", 5) : xstr2("http", 4));
	http_find_header(htx, ist("host"), &hdr, 1);
	put_host(b, htx_sl_req_uri(sl), hdr.blk ? hdr.value : IST_NULL);
	xnap_kv_str(b, "uri", ist2x(get_target(htx)));
	put_version(b, msg);
	encode_headers(hdrs, htx, conf, HDRS_REQ, trim ? trim->skip : NULL);
	xnap_kv_kvl(b, "headers", hdrs);
	if (trim) {
		xnap_kv_bool(b, "headers-truncated", 1);
		xnap_kv_str(b, "headers-dropped", xstr2(trim->names.p, trim->names.n));
	}
	xngin_client_put(b, conf, s, xstr2(ctx->ja4h_hdrs.p, ctx->ja4h_hdrs.n), slim);
	put_vars(b, conf, s, ctx, 0);
	put_addr(b, "src-ip", "src-port", sc_get_src(s->scf) ? sc_src(s->scf) : NULL);
	put_addr(b, "dst-ip", "dst-port", sc_get_dst(s->scf) ? sc_dst(s->scf) : NULL);
	put_id(b, ctx);
	xnap_kv_bool(b, "tls", tls);
	if (tls) {
		if ((str = ssl_sock_get_proto_version(conn)))
			xnap_kv_str(b, "tls-version", xstr2(str, strlen(str)));
		if ((str = ssl_sock_get_sni(conn)))
			xnap_kv_str(b, "sni", xstr2(str, strlen(str)));
		if (conn_get_alpn(conn, &str, &len) && len)
			xnap_kv_str(b, "alpn", xstr2(str, len));
	}

	if (has_body(s)) {
		int64_t clen = content_length(htx);

		if (clen >= 0)
			xnap_kv_uint(b, "body-len", XNAP_T_UINT64, clen);
		if (ctx->req_body.hold == HOLD_NONE || (clen > conf->req_max && !ctx->replaced))
			xnap_kv_bool(b, "body-truncated", 1);
	}
}

struct trim_ent {
	size_t pos, size;
	struct ist name;
};

/* the largest first, those of one size in their order */
static int trim_cmp(const void *a, const void *b)
{
	const struct trim_ent *x = a, *y = b;

	if (x->size != y->size)
		return x->size > y->size ? -1 : 1;
	return x->pos < y->pos ? -1 : 1;
}

/* Leaves out whole headers, one at a time, until the NOTIFY in <b> fits <max>;
 * but none that the agent needs to read a body. Returns 0 when it never does.
 */
static int trim_notify(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                       struct xngin_ctx *ctx, size_t max)
{
	static const char *const needed[] = {
		"content-encoding", "content-type", "content-length", "transfer-encoding",
	};
	struct htx *htx = htxbuf(&s->req.buf);
	int nb = htx_nbblks(htx), n = 0, i, ok = 0;
	struct trim trim = { .skip = calloc(nb, 1) };
	struct trim_ent *ents = calloc(nb, sizeof(*ents));
	size_t pos = 0, len = b->n, saved = 0, k;
	struct xbuf one = { 0 };
	struct htx_blk *blk;
	struct ist name;

	if (!trim.skip || !ents)
		goto out;
	for (blk = htx_get_first_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		if (htx_get_blk_type(blk) == HTX_BLK_EOH)
			break;
		if (htx_get_blk_type(blk) != HTX_BLK_HDR)
			continue;
		name = htx_get_blk_name(htx, blk);
		for (k = 0; k < sizeof(needed) / sizeof(needed[0]); k++)
			if (conf->req_hold && isteq(name, ist(needed[k])))
				break;
		if (k == sizeof(needed) / sizeof(needed[0]) && hdr_pass(conf, name, HDRS_REQ)) {
			one.n = 0;
			xnap_ent_str(&one, ist2x(name), ist2x(htx_get_blk_value(htx, blk)));
			ents[n++] = (struct trim_ent){ .pos = pos, .size = one.n, .name = name };
		}
		pos++;
	}
	qsort(ents, n, sizeof(*ents), trim_cmp);
	for (i = 0; i < n && !ok; i++) {
		trim.skip[ents[i].pos] = 1;
		saved += ents[i].size;
		for (k = 0; k < (size_t)i; k++)
			if (isteq(ents[k].name, ents[i].name))
				break;
		if (k == (size_t)i) {
			if (trim.names.n)
				xbuf_put(&trim.names, ",", 1);
			xbuf_put(&trim.names, ents[i].name.ptr, ents[i].name.len);
		}
		if (len + trim.names.n > max + saved)
			continue;               /* no need to try yet */
		b->n = 0;
		notify_request(b, conf, s, ctx, 2, &trim);
		ok = !b->err && !trim.names.err && b->n <= max;
	}
 out:
	xbuf_free(&one);
	xbuf_free(&trim.names);
	free(trim.skip);
	free(ents);
	return ok;
}

/* The NOTIFY for <xs>, without what is optional when it is too large. Returns 0
 * when it remains so, or there is no memory.
 */
static int build_notify(struct xbuf *b, const struct xngin_conf *conf, const struct xngin_step *st,
                        struct stream *s, struct xngin_ctx *ctx, const struct xngin_xstream *xs)
{
	const size_t max = xngin_xs_max_payload(xs);
	int slim;

	for (slim = 0; slim <= 2; slim++) {
		b->n = 0;
		notify_request(b, conf, s, ctx, slim, NULL);
		if (b->err)
			return 0;
		if (b->n <= max)
			return 1;
	}
	GRP_INC(st->grp, head_oversize);
	set_var_txt(s, V_ERROR, "head-oversize");
	return conf->head == HEAD_TRIM && trim_notify(b, conf, s, ctx, max);
}

static void notify_response(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                            struct xngin_ctx *ctx, int64_t clen, size_t max)
{
	struct connection *conn = objt_conn(s->sess->origin);
	struct http_txn *txn = s->txn.http;
	struct htx *htx = htxbuf(&s->res.buf);
	struct http_hdr_ctx hdr = { .blk = NULL };
	struct ist meth = http_known_methods[txn->meth];
	struct xbuf *hdrs = scratch(&list_buf);
	const struct xngin_hello *hello;
	size_t n;

	put_msg_name(b, "http-response");
	xnap_kv_uint(b, "status", XNAP_T_UINT32, txn->status);
	put_version(b, &txn->rsp);
	if (txn->meth != HTTP_METH_OTHER)
		xnap_kv_str(b, "method", ist2x(meth));
	xnap_kv_str(b, "uri", xstr2(ctx->uri.p, ctx->uri.n));
	put_id(b, ctx);
	put_addr(b, "src-ip", NULL, sc_get_src(s->scf) ? sc_src(s->scf) : NULL);
	encode_headers(hdrs, htx, conf, HDRS_RES, NULL);
	xnap_kv_kvl(b, "headers", hdrs);
	put_vars(b, conf, s, ctx, 1);
	if (http_find_header(htx, ist("content-type"), &hdr, 1))
		xnap_kv_str(b, "content-type", ist2x(hdr.value));
	if (clen >= 0) {
		xnap_kv_uint(b, "content-length", XNAP_T_UINT64, clen);
		xnap_kv_uint(b, "body-len", XNAP_T_UINT64, clen);
	}
	hello = conn ? xngin_tls_hello(conn) : NULL;
	if (hello && hello->shown && hello->ja4[0])
		xnap_kv_str(b, "ja4", xstr2(hello->ja4, strlen(hello->ja4)));

	/* a WAF runs its request rules again from these; dropped if too much */
	n = b->n;
	if (ctx->req_hdrs.n && !ctx->req_hdrs.err)
		xnap_kv_kvl(b, "req-headers", &ctx->req_hdrs);
	if (b->n > max)
		b->n = n;
}

/************************** held bodies **************************/

static void take_trailer(struct body *b, const struct htx *htx, const struct htx_blk *blk)
{
	xnap_ent_str(&b->trailers, ist2x(htx_get_blk_name(htx, blk)),
	             ist2x(htx_get_blk_value(htx, blk)));
}

/* Moves everything from <blk> on, <skip> bytes into it, out of <htx>. Returns
 * 0 when out of memory.
 */
static int take_blocks(struct body *b, struct htx *htx, struct htx_blk *blk, uint32_t skip)
{
	struct ist v;

	while (blk) {
		if (blk->flags & HTX_BLK_FL_EOM)
			b->eom = 1;
		switch (htx_get_blk_type(blk)) {
		case HTX_BLK_DATA:
			v = htx_get_blk_value(htx, blk);
			if (b->hold != HOLD_DISCARD)
				xbuf_put(&b->data, v.ptr + skip, v.len - skip);
			if (skip) {
				/* its start is already on its way out */
				blk->flags &= ~HTX_BLK_FL_EOM;
				htx_change_blk_value_len(htx, blk, skip);
				blk = htx_get_next_blk(htx, blk);
				skip = 0;
				continue;
			}
			break;
		case HTX_BLK_TLR:
			if (b->hold != HOLD_DISCARD)
				take_trailer(b, htx, blk);
			break;
		default:
			break;
		}
		blk = htx_remove_blk(htx, blk);
	}
	return !b->data.err && !b->trailers.err;
}

/* the end-of-headers block of the message being analysed */
static struct htx_blk *eoh_blk(const struct htx *htx)
{
	struct htx_blk *blk = htx_get_first_blk(htx);

	while (blk && htx_get_blk_type(blk) != HTX_BLK_EOH)
		blk = htx_get_next_blk(htx, blk);
	return blk;
}

/* Moves the body received so far out of the channel. Returns 0 when out of memory. */
static int store(struct body *b, struct channel *chn)
{
	struct htx *htx = htx_from_buf(&chn->buf);
	struct htx_blk *blk = eoh_blk(htx);
	int ret = 1;

	/* a body that comes here is a large one: spare it the small steps */
	if (b->hold != HOLD_DISCARD && !b->data.size)
		xbuf_room(&b->data, 65536);
	if (blk) {
		if (blk->flags & HTX_BLK_FL_EOM) {
			b->eom = 1;
			blk->flags &= ~HTX_BLK_FL_EOM;
		}
		blk = htx_get_next_blk(htx, blk);
		if (blk) {
			ret = take_blocks(b, htx, blk, 0);
			sc_have_room(chn_prod(chn));
		}
	}
	htx_to_buf(htx, &chn->buf);
	b->stored = 1;
	b->len = b->data.n;
	return ret;
}

/* Gives a held body a large buffer to stay in, when there are any
 * ("tune.bufsize.large"). HAProxy puts nothing more into one after something was
 * sent from the channel, so not behind an interim response.
 */
static int enlarge(struct channel *chn)
{
	struct buffer large = BUF_NULL;

	if (!global.tune.bufsize_large || b_is_large(&chn->buf) ||
	    co_data(chn) || (chn->flags & CF_WROTE_DATA) || !htx_move_to_large_buffer(&large, &chn->buf))
		return 0;
	b_free(&chn->buf);
	offer_buffers(chn_strm(chn), 1);
	chn->buf = large;
	sc_have_room(chn_prod(chn));
	return 1;
}

/* Looks at what was received so far. It can stay where it is until the channel
 * has no room for the rest.
 */
static int collect(struct body *b, struct channel *chn)
{
	const struct htx *htx = htxbuf(&chn->buf);
	const struct htx_blk *blk = htx_get_tail_blk(htx);
	int ended = blk && (blk->flags & HTX_BLK_FL_EOM);
	size_t had = b->len;
	int ret = 1;

	if (b->stored || b->hold != HOLD_WAIT ||
	    (!ended && (channel_htx_full(chn, htx, global.tune.maxrewrite) || sc_waiting_room(chn_prod(chn))) &&
	     !enlarge(chn)))
		ret = store(b, chn);
	else {
		if (ended)
			b->eom = 1;
		b->len = 0;
		htx = htxbuf(&chn->buf);
		for (blk = eoh_blk(htx); blk; blk = htx_get_next_blk(htx, blk))
			if (htx_get_blk_type(blk) == HTX_BLK_DATA)
				b->len += htx_get_blksz(blk);
	}
	b->grown = b->len > had ? b->len - had : 0;
	return ret;
}

/* Every write wakes the agent up. So while a body comes in quickly, half a buffer
 * or more at once, the rest is waited for, up to BURST bytes and for a millisecond
 * or two. Returns 1 to do that; resume() comes first on the way back.
 */
static int burst(struct body *b, struct channel *chn)
{
	if (b->hold != HOLD_WAIT || b->eom || b->cut || b->grown < global.tune.bufsize / 2 ||
	    b->len - b->sent >= BURST)
		return 0;
	b->exp = chn->analyse_exp;
	b->pause = tick_add(now_ms, 1);
	chn->analyse_exp = b->pause;
	return 1;
}

static void resume(struct body *b, struct channel *chn)
{
	if (tick_isset(b->pause))
		chn->analyse_exp = b->exp;
	b->pause = TICK_ETERNITY;
}

/* makes room in the head for <n> bytes of headers, which a body may be taking */
static int make_room(struct body *b, struct channel *chn, size_t n)
{
	if (!n || b->hold != HOLD_WAIT || b->stored ||
	    htx_free_data_space(htxbuf(&chn->buf)) >= 2 * n + global.tune.maxrewrite)
		return 1;
	return store(b, chn);
}

/* from here on nobody wants what is left of the original body */
static void discard(struct body *b, struct channel *chn)
{
	b->hold = HOLD_DISCARD;
	b->data.n = b->trailers.n = 0;
	store(b, chn);
}

/* what the agent gets next, at most <max> bytes of it */
static struct xstr next_piece(const struct body *b, const struct channel *chn, size_t max)
{
	const struct htx *htx = htxbuf(&chn->buf);
	const struct htx_blk *blk;
	size_t skip = b->sent;
	struct ist v;

	if (b->stored)
		return xstr2(b->data.p + skip, MIN(max, b->data.n - skip));
	for (blk = eoh_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		if (htx_get_blk_type(blk) != HTX_BLK_DATA)
			continue;
		v = htx_get_blk_value(htx, blk);
		if (skip < v.len)
			return xstr2(v.ptr + skip, MIN(max, v.len - skip));
		skip -= v.len;
	}
	return xstr2(NULL, 0);
}

/* sends the agent the part of the body it does not have yet; of one that is
 * cut, <limit> bytes in all
 */
static void send_body(struct xngin_xstream *xs, struct body *b, const struct channel *chn, size_t limit)
{
	uint32_t last = b->cut ? XNAP_F_LAST | XNAP_F_TRUNCATED : b->eom ? XNAP_F_LAST : 0;
	size_t max = xngin_xs_max_payload(xs), end = b->cut ? limit : b->len;
	struct xstr v;

	xngin_batch(xs);
	while (!b->last_sent && (b->sent < end || last)) {
		v = next_piece(b, chn, MIN(max, end - b->sent));
		b->last_sent = last && b->sent + v.n == end;
		if (!xngin_xs_send(xs, XNAP_BODY, b->last_sent ? last : 0, v))
			break;
		b->sent += v.n;
	}
	xngin_batch_end();
}

/* Puts the stored body back into <htx>, as much as fits. Once all of it is,
 * the store is freed and HAProxy has the message to itself again.
 */
static void refill(struct body *b, struct htx *htx)
{
	struct xstr in = xstr2(b->trailers.p, b->trailers.n), name;
	struct xval v;
	size_t n;
	int room;

	/* leave the usual reserve free: rules that add headers and filters such
	 * as compression need room to work in
	 */
	while (b->pos < b->data.n) {
		room = (int)htx_free_data_space(htx) - global.tune.maxrewrite;
		if (room <= 0)
			break;
		n = htx_add_data(htx, ist2(b->data.p + b->pos, MIN(b->data.n - b->pos, room)));
		if (!n)
			break;
		b->pos += n;
	}
	if (b->pos < b->data.n) {
		if (b->pos > b->data.n / 2) {
			memmove(b->data.p, b->data.p + b->pos, b->data.n - b->pos);
			b->data.n -= b->pos;
			b->pos = 0;
		}
		return;
	}
	b->pos = b->data.n = 0;

	if (b->eom) {
		if (in.n) {
			/* all of them or none: they are added in one go */
			n = 2 * sizeof(struct htx_blk) + 1;
			while (xnap_kv_next(&in, &name, &v) > 0)
				n += name.n + v.s.n + sizeof(struct htx_blk);
			if (htx_free_space(htx) < n)
				return;
			in = xstr2(b->trailers.p, b->trailers.n);
			while (xnap_kv_next(&in, &name, &v) > 0)
				if (!htx_add_trailer(htx, x2ist(name), x2ist(v.s)))
					return;
			if (!htx_add_endof(htx, HTX_BLK_EOT))
				return;
		}
		if (!htx_set_eom(htx))
			return;
	}
	b->hold = HOLD_NONE;
	xbuf_free(&b->data);
	xbuf_free(&b->trailers);
}

/************************** request **************************/

/* can go on a request line as it is */
static int target_ok(struct xstr v)
{
	size_t i;

	for (i = 0; i < v.n; i++)
		if ((uint8_t)v.p[i] <= 0x20 || v.p[i] == 0x7f || v.p[i] == '#')
			return 0;
	return 1;
}

/* Applies req-uri, or else req-args. One that cannot be sent is ignored, like
 * in nginx; 0 when the new target does not fit.
 */
static int edit_target(const struct xngin_conf *conf, struct htx *htx, const struct xnap_verdict *v)
{
	struct ist uri = htx_sl_req_uri(http_get_stline(htx)), path, args;
	struct http_uri_parser parser = http_uri_parser_init(uri);
	struct xbuf b = { 0 };
	const char *q;
	int ret;

	if (!v->req_uri.p && !v->req_args.p)
		return 1;
	path = http_parse_path(&parser);
	if (!istlen(path) || (v->req_uri.p ? !target_ok(v->req_uri) || !v->req_uri.n || *v->req_uri.p != '/'
	                                   : !target_ok(v->req_args))) {
		send_log(conf->px, LOG_WARNING, "xngin: unusable %s ignored\n",
		         v->req_uri.p ? "req-uri" : "req-args");
		return 1;
	}
	q = memchr(path.ptr, '?', path.len);
	args = q ? ist2(q + 1, path.ptr + path.len - q - 1) : IST_NULL;
	if (q)
		path.len = q - path.ptr;
	if (!v->req_uri.p)
		args = x2ist(v->req_args);
	else {
		path = x2ist(v->req_uri);
		q = memchr(path.ptr, '?', path.len);
		if (q) {                        /* without one the client's stay */
			args = ist2(q + 1, path.ptr + path.len - q - 1);
			path.len = q - path.ptr;
		}
	}
	xbuf_put(&b, path.ptr, path.len);
	if (args.len) {
		xbuf_put(&b, "?", 1);
		xbuf_put(&b, args.ptr, args.len);
	}
	ret = !b.err && http_replace_req_path(htx, ist2(b.p, b.n), 1);
	xbuf_free(&b);
	return ret;
}

/* A verdict that may answer the next request with the same key: what it changes
 * in this one would be lost.
 */
static int cacheable(const struct xnap_verdict *v)
{
	return v->cache_ttl && (v->action == XNAP_ACT_DENY || (v->action == XNAP_ACT_ALLOW && !v->body_stream)) &&
	       !v->hdr_set.p && !v->hdr_unset.p && !v->req_body.p && !v->req_uri.p && !v->req_args.p &&
	       !v->res_body.p && !v->location.p && !v->vars.p;
}

static int request_verdict(const struct xngin_conf *conf, const struct xngin_step *st, struct xngin_ctx *ctx,
                           struct stream *s, struct channel *chn)
{
	struct xnap_verdict verdict, *v = &verdict;
	struct body *body = &ctx->req_body;
	struct htx *htx = htxbuf(&s->req.buf);
	const struct xbuf *page = &ctx->req.page;

	if (xnap_verdict_get(xstr2(ctx->req.verdict.p, ctx->req.verdict.n), v) < 0)
		return fail_policy(conf, st, s, "proto", "undecodable request verdict");

	if (v->action == XNAP_ACT_ALLOW && (v->req_body.p || v->body_stream)) {
		if (body->hold != HOLD_NONE) {
			if (body->hold != HOLD_DISCARD)
				discard(body, chn);
		}
		else if (v->body_stream) {
			set_var_txt(s, V_ERROR, "repl");
			send_log(conf->px, LOG_ERR, "xngin: no held request body to replace, answering 503\n");
			return reply_status(s, 503);
		}
		else
			send_log(conf->px, LOG_WARNING, "xngin: req-body ignored, the body is not held\n");
	}
	if (v->body_stream && v->action == XNAP_ACT_DENY) {
		if (body->hold != HOLD_NONE)
			discard(body, chn);
		v->body = xstr2(page->p, page->n);
	}
	if (ctx->req.state == XS_STREAM) {
		if (stream_due(st, &ctx->req, chn))
			return DO_WAIT;
		GRP_INC(st->grp, timeouts);
		return failed(conf, st, ctx, &ctx->req, s, "timeout", "agent took too long to stream a body");
	}
	if (v->action == XNAP_ACT_ALLOW && body->hold == HOLD_DISCARD && !body->eom) {
		chn->analyse_exp = TICK_ETERNITY;
		return DO_WAIT;
	}

	note_verdict(s, ctx->cached ? NULL : &ctx->req, v);
	if (!ctx->cached) {
		count_verdict(st->grp, v);
		if (ctx->cache_key.n && cacheable(v))
			xngin_cache_put(st->grp, xstr2(ctx->cache_key.p, ctx->cache_key.n),
			                xstr2(ctx->req.verdict.p, ctx->req.verdict.n),
			                v->body_stream ? xstr2(page->p, page->n) : xstr2(NULL, 0), v->cache_ttl);
	}
	if (v->action == XNAP_ACT_NONE) {
		send_log(conf->px, LOG_WARNING, "xngin: request verdict without a known action, answering 500\n");
		return reply_status(s, 500);
	}
	if (v->action != XNAP_ACT_ALLOW)
		return reply_verdict(ctx, s, v);

	if (!make_room(body, chn, v->hdr_set.n + v->req_uri.n + v->req_args.n))
		return reply_status(s, 500);
	if (!edit_headers(htx, v->hdr_set, v->hdr_unset, EDIT_REQ) || !edit_target(conf, htx, v)) {
		send_log(conf->px, LOG_ERR, "xngin: request head does not fit after the agent's edits, answering 500\n");
		return reply_status(s, 500);
	}
	if (body->hold == HOLD_DISCARD) {
		if (v->body_stream)
			v->req_body = xstr2(page->p, page->n);
		body->trailers.n = 0;
		xbuf_put(&body->data, v->req_body.p, v->req_body.n);
		if (body->data.err || !set_length(&s->txn.http->req, htx, body->data.n, 1))
			return reply_status(s, 500);
		body->len = body->data.n;
		body->hold = HOLD_WAIT;         /* it is what the next agent sees */
		body->cut = 0;
		ctx->replaced = 1;
	}
	if (v->res_hdr_set.p || v->res_hdr_unset.p || v->res_body.p) {
		if (v->res_body.p)
			ctx->res_replace = 1;
		ctx->kept[ctx->nb_kept++] = ctx->req.verdict;
		memset(&ctx->req.verdict, 0, sizeof(ctx->req.verdict));
	}
	return DO_PASS;
}

/* the client's side ended before the body did: 0, or the status to send */
static int client_failed(const struct body *b, struct stream *s, const struct channel *chn)
{
	const struct htx *htx = htxbuf(&chn->buf);
	int err;

	if (htx->flags & HTX_FL_PARSING_ERROR)
		return 400;
	if (htx->flags & HTX_FL_PROCESSING_ERROR)
		return 500;
	if (b->eom)
		return 0;
	if (chn->flags & CF_READ_TIMEOUT)
		err = SF_ERR_CLITO;
	else if (s->scf->flags & (SC_FL_ERROR | SC_FL_EOS | SC_FL_ABRT_DONE))
		err = SF_ERR_CLICL;
	else
		return 0;
	if (!(s->flags & SF_ERR_MASK))
		s->flags |= err;
	return err == SF_ERR_CLITO ? 408 : 400;
}

/* A client that sent "Expect: 100-continue" keeps its body back until told to
 * go on. HAProxy leaves that to the server, which knows nothing yet.
 */
static int send_continue(struct xngin_ctx *ctx, struct stream *s)
{
	struct http_hdr_ctx hdr = { .blk = NULL };
	struct channel *res = &s->res;
	struct htx *htx;
	struct htx_sl *sl;
	int ok;

	if (ctx->continued || ctx->req_body.hold == HOLD_NONE ||
	    !http_find_header(htxbuf(&s->req.buf), ist("expect"), &hdr, 0) ||
	    !isteqi(hdr.value, ist("100-continue")) ||
	    (s->txn.http->req.flags & HTTP_MSGF_EXPECT_CHECKED))
		return 1;
	htx = htx_from_buf(&res->buf);
	sl = htx_add_stline(htx, HTX_BLK_RES_SL,
	                    HTX_SL_F_IS_RESP | HTX_SL_F_VER_11 | HTX_SL_F_XFER_LEN |
	                    HTX_SL_F_BODYLESS,
	                    ist("HTTP/1.1"), ist("100"), ist("Continue"));
	if (sl)
		sl->info.res.status = 100;
	ok = sl && htx_add_endof(htx, HTX_BLK_EOH);
	if (!ok)
		channel_htx_truncate(res, htx);
	htx_to_buf(htx, &res->buf);
	if (!ok || !http_forward_proxy_resp(s, 0))
		return 0;
	s->txn.http->req.flags |= HTTP_MSGF_EXPECT_CHECKED;
	ctx->continued = 1;
	return 1;
}

/* an asynchronous stream has ended: all it leaves is variables */
static void bg_landed(struct xngin_xstream *xs)
{
	struct xngin_group *grp = xs->owner;
	struct xnap_verdict v;

	if (xs->state == XS_VERDICT && xnap_verdict_get(xstr2(xs->verdict.p, xs->verdict.n), &v) >= 0) {
		note_verdict(xs->strm, xs, &v);
		count_verdict(grp, &v);
		return;
	}
	if (xs->state == XS_VERDICT)
		xs->error = "proto";
	if (!xs->error)
		xs->error = "down";
	set_var_txt(xs->strm, V_ERROR, xs->error);
	if (strcmp(xs->error, "timeout") == 0)
		GRP_INC(grp, timeouts);
	else
		GRP_INC(grp, lost);
}

/* Tells an agent and goes on. Its verdict counts until the next one is asked;
 * the agent may finish what it does after that.
 */
static int async_step(const struct xngin_conf *conf, const struct xngin_step *st, struct xngin_ctx *ctx,
                      struct stream *s, struct channel *chn)
{
	struct body *body = &ctx->req_body;
	struct xbuf *b = scratch(&notify_buf);
	int held = body->hold == HOLD_WAIT;

	if (held && !body->eom && !body->cut) {
		if (!send_continue(ctx, s))
			return reply_status(s, 500);
		chn->analyse_exp = TICK_ETERNITY;
		return DO_WAIT;
	}
	xngin_xs_done(&ctx->bg);
	xngin_xs_reset(&ctx->bg);
	if (!xngin_xs_async(st->grp, &ctx->bg, s, bg_landed, st->grp)) {
		GRP_INC(st->grp, shed);
		set_var_txt(s, V_ERROR, "down");
		return DO_PASS;
	}
	if (!build_notify(b, conf, st, s, ctx, &ctx->bg)) {
		GRP_INC(st->grp, shed);
		xngin_xs_close(&ctx->bg);
	}
	else {
		GRP_INC(st->grp, async);
		if (held)
			xngin_batch(&ctx->bg);  /* ends with the body */
		xngin_xs_send(&ctx->bg, XNAP_NOTIFY, XNAP_F_ASYNC | (held ? XNAP_F_HAS_BODY : 0), xstr2(b->p, b->n));
		if (held)
			send_body(&ctx->bg, body, chn, conf->req_max);
		if (!xngin_xs_expire(&ctx->bg, st->timeout))
			xngin_xs_close(&ctx->bg);
	}
	return DO_PASS;
}

/* an agent that cannot be told of the request because its head is too large */
static int head_oversize(const struct xngin_conf *conf, const struct xngin_step *st, struct stream *s)
{
	send_log(conf->px, LOG_WARNING, "xngin: request head too large to inspect (%s), %s\n", st->grp->name,
	         conf->head == HEAD_PASS ? "passing" : "answering 400");
	return conf->head == HEAD_PASS ? DO_PASS : reply_status(s, 400);
}

static int sync_step(const struct xngin_conf *conf, const struct xngin_step *st, struct xngin_ctx *ctx,
                     struct stream *s, struct channel *chn)
{
	struct body *body = &ctx->req_body;
	struct xngin_xstream *xs = &ctx->req;
	struct xbuf *b;

	resume(body, chn);
	if (xs->state == XS_IDLE) {
		xngin_xs_done(&ctx->bg);
		chn->analyse_exp = tick_add(now_ms, st->timeout);
		xs->page_max = conf->req_max;
		if (!xngin_xs_connect(st->grp, xs, s, 0)) {
			GRP_INC(st->grp, lost);
			return fail_policy(conf, st, s, "down", "no agent connection for a request");
		}
		if (!send_continue(ctx, s))
			return reply_status(s, 500);
	}
 again:
	if ((xs->state == XS_OPEN || (xs->state == XS_CONN && xngin_xs_ready(xs))) && burst(body, chn))
		return DO_WAIT;
	if (xs->state == XS_CONN && xngin_xs_ready(xs)) {
		b = scratch(&notify_buf);
		if (!build_notify(b, conf, st, s, ctx, xs))
			return head_oversize(conf, st, s);
		if (body->hold == HOLD_WAIT)
			xngin_batch(xs);        /* ends with the body, below */
		xngin_xs_send(xs, XNAP_NOTIFY, body->hold == HOLD_WAIT ? XNAP_F_HAS_BODY : 0, xstr2(b->p, b->n));
		if (!ctx->retried)
			GRP_INC(st->grp, requests);
		/* an upload takes the time it takes, "timeout client" bounds it */
		if (body->hold == HOLD_WAIT)
			chn->analyse_exp = TICK_ETERNITY;
	}

	switch (xs->state) {
	case XS_OPEN:
		if (body->hold != HOLD_WAIT)
			break;
		send_body(xs, body, chn, conf->req_max);
		if (body->last_sent && !tick_isset(chn->analyse_exp))
			chn->analyse_exp = tick_add(now_ms, st->timeout);
		break;
	case XS_STREAM:
	case XS_VERDICT:
		return request_verdict(conf, st, ctx, s, chn);
	case XS_FAILED:
		GRP_INC(st->grp, lost);
		if (retry(st, xs, body, &ctx->retried, s, chn))
			goto again;
		return failed(conf, st, ctx, xs, s, "down", "agent connection lost during a request");
	default:
		break;
	}

	if (tick_is_expired(chn->analyse_exp, now_ms)) {
		GRP_INC(st->grp, timeouts);
		if (retry(st, xs, body, &ctx->retried, s, chn))
			goto again;
		return fail_policy(conf, st, s, "timeout", "request verdict timed out");
	}
	if (body->cut && body->hold == HOLD_WAIT)
		channel_dont_read(chn);         /* nobody inspects the rest */
	return DO_WAIT;
}

/* the verdict an earlier request with the same key got; 0 for a refusal */
static int look_up(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s)
{
	struct xngin_group *grp = conf->steps[0].grp;
	struct buffer *txt = alloc_trash_chunk();
	struct xnap_verdict v;
	int ret = 0;

	if (txt)
		txt->data = sess_build_logline(s->sess, s, txt->area, txt->size, &conf->cache_key);
	if (txt && txt->data) {
		ret = xngin_cache_get(grp, xstr2(txt->area, txt->data), &ctx->req.verdict, &ctx->req.page);
		if (ret <= 0)                   /* for what the agent says */
			xbuf_put(&ctx->cache_key, txt->area, txt->data);
	}
	free_trash_chunk(txt);
	if (!ret && !ctx->cache_key.n) {
		set_var_txt(s, V_CACHE, "bypass");
		return 1;
	}
	set_var_txt(s, V_CACHE, ret > 0 ? "hit" : "miss");
	if (ret <= 0) {
		GRP_INC(grp, cache_misses);
		return ret == 0;
	}
	GRP_INC(grp, cache_hits);
	ctx->req.state = XS_VERDICT;
	ctx->cached = 1;
	/* its size was not looked at yet: the limit applies all the same */
	ctx->drain = ctx->req_body.hold == HOLD_WAIT && !conf->req_pass &&
	             content_length(htxbuf(&s->req.buf)) < 0 &&
	             xnap_verdict_get(xstr2(ctx->req.verdict.p, ctx->req.verdict.n), &v) >= 0 &&
	             v.action == XNAP_ACT_ALLOW;
	return 1;
}

/* what comes before the first agent is asked: DO_PASS to go on */
static int request_begin(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                         struct channel *chn)
{
	const struct sockaddr_storage *src = sc_get_src(s->scf) ? sc_src(s->scf) : NULL;
	int i;

	for (i = 0; i < conf->nb_steps; i++)
		if (xngin_ip_banned(conf->steps[i].grp, src))
			return reply_status(s, 403);
	if (ctx->clash) {
		send_log(conf->px, LOG_ERR, "xngin: the frontend's xngin filter holds the same bodies, answering 500\n");
		return reply_status(s, 500);
	}
	if (!save_request(ctx, conf, s))
		return reply_status(s, 500);
	if (conf->req_hold && has_body(s)) {
		if (!conf->req_pass && content_length(htxbuf(&chn->buf)) > conf->req_max)
			return reply_status(s, 413);
		ctx->req_body.hold = HOLD_WAIT;
	}
	if (conf->has_cache_key && !look_up(conf, ctx, s))
		return reply_status(s, 500);
	if (ctx->drain && !send_continue(ctx, s))
		return reply_status(s, 500);
	ctx->begun = 1;
	return DO_PASS;
}

static int request_step(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                        struct channel *chn)
{
	struct body *body = &ctx->req_body;
	const struct xngin_step *st;
	int status, ret;

	if (!ctx->begun && (ret = request_begin(conf, ctx, s, chn)) != DO_PASS)
		return ret;

	if (body->hold == HOLD_WAIT || body->hold == HOLD_DISCARD) {
		if (!collect(body, chn))
			return reply_status(s, 500);
		status = client_failed(body, s, chn);
		if (status)
			return reply_status(s, status);
		if (body->len > conf->req_max && !ctx->replaced &&
		    (ctx->drain || (ctx->req.state != XS_VERDICT && ctx->req.state != XS_STREAM))) {
			if (!conf->req_pass)
				return reply_status(s, 413);
			body->cut = 1;
		}
		if (ctx->drain && !body->eom)
			return DO_WAIT;
	}

	while (ctx->step < conf->nb_steps) {
		st = &conf->steps[ctx->step];
		ret = st->async ? async_step(conf, st, ctx, s, chn) : sync_step(conf, st, ctx, s, chn);
		if (ret != DO_PASS)
			return ret;
		xngin_xs_close(&ctx->req);
		xngin_xs_reset(&ctx->req);
		ctx->retried = 0;
		body->sent = body->last_sent = 0;
		ctx->step++;
	}
	return DO_PASS;
}

/* Lets the request go. A stored body goes back at once as far as it fits, so that
 * the rules that follow see what they would see without us.
 */
static void release_request(struct xngin_ctx *ctx, struct stream *s, struct filter *f,
                            struct channel *chn)
{
	struct body *b = &ctx->req_body;
	struct htx *htx = htx_from_buf(&chn->buf);
	uint32_t before;

	if (ctx->continued)
		remove_header(htx, ist("expect"));
	before = htx->data;
	b->hold = b->stored ? HOLD_REPLAY : HOLD_NONE;
	if (b->stored)
		refill(b, htx);
	if (b->hold == HOLD_REPLAY) {
		b->ahead = htx->data - before;
		register_data_filter(s, chn, f);
	}
	htx_to_buf(htx, &chn->buf);
}

static int xngin_pre_analyze(struct stream *s, struct filter *f, struct channel *chn,
                             unsigned int an_bit)
{
	struct http_hdr_ctx hdr = { .blk = NULL };
	struct xngin_conf *conf = FLT_CONF(f);
	struct xngin_ctx *ctx = f->ctx;
	int ret;

	if (an_bit != AN_REQ_HTTP_PROCESS_FE && an_bit != AN_REQ_HTTP_PROCESS_BE)
		return 1;
	if (ctx->passed)
		return 1;
	ret = request_step(conf, ctx, s, chn);
	if (ret == DO_PASS && conf->res_hold && conf->range == RANGE_STRIP) {
		/* A response is inspected whole or not at all: a client that
		 * picks the range could fetch in pieces what it is denied.
		 */
		remove_header(htxbuf(&chn->buf), ist("range"));
		remove_header(htxbuf(&chn->buf), ist("if-range"));
	}
	else if (ret == DO_PASS)
		ctx->ranged = http_find_header(htxbuf(&chn->buf), ist("range"), &hdr, 1);
	ctx->passed = ret == DO_PASS;
	if ((ctx->req_body.hold == HOLD_WAIT || ctx->req_body.hold == HOLD_DISCARD) && ret == DO_PASS)
		release_request(ctx, s, f, chn);
	if (ret == DO_REPLIED) {
		ctx->req_body.hold = HOLD_NONE;
		xbuf_free(&ctx->req_body.data);
	}
	if (ret != DO_WAIT) {
		xngin_xs_close(&ctx->req);
		chn->analyse_exp = TICK_ETERNITY;
	}
	return ret;
}

/************************** response **************************/

/* lets the response go: the headers now, the stored body from http_payload */
static int release(struct xngin_ctx *ctx, struct stream *s, struct filter *f, struct channel *chn)
{
	struct htx *htx;

	if (ctx->res_body.eom && !(s->txn.http->rsp.flags & HTTP_MSGF_XFER_LEN)) {
		/* it was delimited by the server's close, which is behind us */
		if (!set_length(&s->txn.http->rsp, htxbuf(&chn->buf), ctx->res_body.len, 0))
			return reply_status(s, 500);
	}
	ctx->res_body.hold = HOLD_REPLAY;
	if (!ctx->res_body.stored || (!ctx->res_body.data.n && !ctx->res_body.trailers.n)) {
		if (ctx->res_body.eom) {
			htx = htx_from_buf(&chn->buf);
			htx_set_eom(htx);
			htx_to_buf(htx, &chn->buf);
		}
		ctx->res_body.hold = HOLD_NONE;
		return DO_PASS;
	}
	register_data_filter(s, chn, f);
	chn->flags |= CF_WAKE_ONCE;
	return DO_PASS;
}

/* The original body is complete and dropped: send the replacement instead. <v>:
 * the verdict on the response, or NULL for what those on the request ask for.
 */
static int release_replaced(struct xngin_ctx *ctx, struct stream *s, struct filter *f,
                            struct channel *chn, struct xstr body, const struct xnap_verdict *v)
{
	struct htx *htx;
	size_t i;

	if (ctx->res_body.hold != HOLD_DISCARD)
		discard(&ctx->res_body, chn);
	htx = htxbuf(&chn->buf);
	for (i = 0; i < sizeof(entity_hdrs) / sizeof(entity_hdrs[0]); i++)
		remove_header(htx, ist(entity_hdrs[i]));
	if (s->txn.http->status == 206) {
		if (!http_replace_res_status(htx, ist("200"), ist("OK")))
			return reply_status(s, 500);
		s->txn.http->status = 200;
	}
	if (!(v ? edit_headers(htx, v->res_hdr_set, v->res_hdr_unset, EDIT_RES) :
	          edit_response(ctx, htx, EDIT_RES)) ||
	    !set_length(&s->txn.http->rsp, htx, body.n, 0))
		return reply_status(s, 500);
	ctx->res_body.trailers.n = 0;
	ctx->res_body.data.n = ctx->res_body.pos = 0;
	xbuf_put(&ctx->res_body.data, body.p, body.n);
	ctx->res_body.len = body.n;
	if (ctx->res_body.data.err)
		return reply_status(s, 500);
	return release(ctx, s, f, chn);
}

static int response_verdict(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                            struct filter *f, struct channel *chn)
{
	const struct xbuf *page = &ctx->res.page;
	struct body *body = &ctx->res_body;
	struct xnap_verdict v;
	int nobody = s->txn.http->meth == HTTP_METH_HEAD || s->txn.http->status == 204 ||
	             s->txn.http->status == 304;
	int replace;

	if (xnap_verdict_get(xstr2(ctx->res.verdict.p, ctx->res.verdict.n), &v) < 0 ||
	    v.action == XNAP_ACT_NONE) {
		if (fail_policy(conf, &conf->res, s, "proto", "unusable response verdict") != DO_PASS)
			return DO_REPLIED;
		return release(ctx, s, f, chn);
	}
	if (ctx->res.state == XS_VERDICT && !ctx->res_counted) {
		note_verdict(s, &ctx->res, &v);
		count_verdict(conf->res.grp, &v);
		ctx->res_counted = 1;
	}
	if (v.body_stream && v.action == XNAP_ACT_ALLOW)
		v.res_body = xstr2(page->p, page->n);
	if (v.body_stream && v.action == XNAP_ACT_DENY)
		v.body = xstr2(page->p, page->n);
	replace = v.action == XNAP_ACT_ALLOW && !nobody && (v.res_body.p || v.body_stream);

	if (ctx->res.state == XS_STREAM) {
		if (!nobody && body->hold != HOLD_DISCARD)
			discard(body, chn);
		if (stream_due(&conf->res, &ctx->res, chn))
			return DO_WAIT;
		GRP_INC(conf->res.grp, timeouts);
		return failed(conf, &conf->res, ctx, &ctx->res, s, "timeout", "agent took too long to stream a body");
	}
	if (v.action != XNAP_ACT_ALLOW)
		return reply_verdict(ctx, s, &v);
	if (replace) {
		if (!body->eom) {
			if (body->hold != HOLD_DISCARD)
				discard(body, chn);
			chn->analyse_exp = TICK_ETERNITY;
			return DO_WAIT;
		}
		return release_replaced(ctx, s, f, chn, v.res_body, &v);
	}
	if (!make_room(body, chn, v.res_hdr_set.n) ||
	    !edit_headers(htxbuf(&chn->buf), v.res_hdr_set, v.res_hdr_unset, EDIT_RES))
		return reply_status(s, 500);
	return release(ctx, s, f, chn);
}

static int pass_uninspected(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                            struct filter *f, struct channel *chn, const char *err, const char *why)
{
	if (fail_policy(conf, &conf->res, s, err, why) != DO_PASS)
		return DO_REPLIED;
	return release(ctx, s, f, chn);
}

static int oversize(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                    struct filter *f, struct channel *chn)
{
	if (conf->oversize_fail)
		return pass_uninspected(conf, ctx, s, f, chn, "oversize", "response over response-body-max");
	return release(ctx, s, f, chn);
}

/* the server's side ended before the message did: 0, or the status to send */
static int server_failed(struct xngin_ctx *ctx, struct stream *s, struct channel *chn)
{
	struct htx *htx = htxbuf(&chn->buf);
	int err = !!(s->scb->flags & SC_FL_ERROR);

	if (htx->flags & (HTX_FL_PARSING_ERROR | HTX_FL_PROCESSING_ERROR))
		return 502;
	if (ctx->res_body.eom)
		return 0;
	if (chn->flags & CF_READ_TIMEOUT) {
		if (!(s->flags & SF_ERR_MASK))
			s->flags |= SF_ERR_SRVTO;
		return 504;
	}
	if (!err && !(s->scb->flags & (SC_FL_EOS | SC_FL_ABRT_DONE)))
		return 0;
	if (!err && !(s->txn.http->rsp.flags & HTTP_MSGF_XFER_LEN)) {
		ctx->res_body.eom = 1;           /* that is how such a body ends */
		return 0;
	}
	if (!(s->flags & SF_ERR_MASK))
		s->flags |= SF_ERR_SRVCL;
	return 502;
}

/* SSE and gRPC never end, or not before the client answered: holding one
 * would only stall it. The type is the server's word, not the client's.
 */
static int is_stream_type(const struct htx *htx)
{
	struct http_hdr_ctx hdr = { .blk = NULL };
	const struct ist grpc = ist("application/grpc");
	struct ist type;

	if (!http_find_header(htx, ist("content-type"), &hdr, 1))
		return 0;
	type = iststop(hdr.value, ';');
	while (type.len && (type.ptr[type.len - 1] == ' ' || type.ptr[type.len - 1] == '\t'))
		type.len--;
	if (isteqi(type, ist("text/event-stream")) || isteqi(type, grpc))
		return 1;
	return type.len > grpc.len && isteqi(ist2(type.ptr, grpc.len), grpc) &&
	       (type.ptr[grpc.len] == '+' || type.ptr[grpc.len] == '-');
}

/* "response-types": the media type without its parameters. One that is not given
 * is in no list.
 */
static int is_wanted_type(const struct xngin_conf *conf, const struct htx *htx)
{
	struct http_hdr_ctx hdr = { .blk = NULL };
	struct ist type;

	if (!conf->types)
		return 1;
	if (!http_find_header(htx, ist("content-type"), &hdr, 1))
		return 0;
	type = iststop(hdr.value, ';');
	while (type.len && (type.ptr[type.len - 1] == ' ' || type.ptr[type.len - 1] == '\t'))
		type.len--;
	return xstr_in_list(xstr2(conf->types, strlen(conf->types)), ist2x(type));
}

/************************** tap **************************/

/* <how>: "done", or why the copy is cut */
static void tap_end(struct xngin_ctx *ctx, struct stream *s, const char *how)
{
	const uint32_t flags = strcmp(how, "done") ? XNAP_F_TRUNCATED : 0;

	set_var_txt(s, V_TAP, ctx->tap.state == XS_FAILED ? "aborted" :
	                      ctx->tap.state == XS_VERDICT ? "done" : how);
	if (ctx->tap.state == XS_OPEN)
		xngin_xs_send(&ctx->tap, XNAP_BODY, XNAP_F_LAST | flags, xstr2(NULL, 0));
	xngin_xs_done(&ctx->tap);
	ctx->tap_exp = TICK_ETERNITY;
	s->res.analyse_exp = TICK_ETERNITY;
}

/* Announces the response to the agent. Whatever stands in the way, the
 * response passes: a tap is best effort.
 */
static void tap_start(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                      struct filter *f, struct channel *chn)
{
	const struct http_txn *txn = s->txn.http;
	int64_t clen = content_length(htxbuf(&chn->buf));
	struct xbuf *b = scratch(&notify_buf);
	size_t max;

	if (txn->meth == HTTP_METH_HEAD || txn->status < 200 || txn->status == 204 ||
	    txn->status == 304 || (txn->meth == HTTP_METH_CONNECT && txn->status < 300) ||
	    ctx->tap.state != XS_IDLE)
		return;
	if (!xngin_xs_tap(conf->res.grp, &ctx->tap, s)) {
		GRP_INC(conf->res.grp, tap_dropped);
		set_var_txt(s, V_TAP, "dropped");
		xngin_xs_close(&ctx->tap);
		return;
	}
	max = xngin_xs_max_payload(&ctx->tap);
	notify_response(b, conf, s, ctx, clen, max);
	if (b->err || b->n > max) {
		GRP_INC(conf->res.grp, tap_dropped);
		set_var_txt(s, V_TAP, "dropped");
		xngin_xs_close(&ctx->tap);
	}
	else {
		GRP_INC(conf->res.grp, tap_sent);
		xngin_xs_send(&ctx->tap, XNAP_NOTIFY, XNAP_F_ASYNC | (clen ? XNAP_F_HAS_BODY : 0),
		              xstr2(b->p, b->n));
		if (clen) {
			ctx->tap_exp = tick_add(now_ms, TAP_TIME);
			register_data_filter(s, chn, f);
		}
		else {
			set_var_txt(s, V_TAP, "done");
			xngin_xs_done(&ctx->tap);
		}
	}
}

/* copies what passes; the client never waits for it */
static void tap_data(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                     struct channel *chn, unsigned int offset, unsigned int len)
{
	struct htx *htx = htxbuf(&chn->buf);
	struct htx_ret at = htx_find_offset(htx, offset);
	uint32_t skip = at.ret, n;
	struct htx_blk *blk;
	struct ist v;

	if (ctx->tap.state == XS_OPEN)
		xngin_batch(&ctx->tap);
	for (blk = at.blk; blk && len && ctx->tap.state == XS_OPEN; blk = htx_get_next_blk(htx, blk), skip = 0) {
		n = MIN(htx_get_blksz(blk) - skip, len);
		len -= n;
		if (htx_get_blk_type(blk) != HTX_BLK_DATA)
			continue;
		v = ist2(htx_get_blk_value(htx, blk).ptr + skip, n);
		while (v.len) {
			n = MIN(MIN(v.len, conf->res_max - ctx->tap_sent), xngin_xs_max_payload(&ctx->tap));
			if (!n) {
				GRP_INC(conf->res.grp, tap_trunc_cap);
				tap_end(ctx, s, "trunc_cap");
				goto out;
			}
			if (xngin_xs_congested(&ctx->tap)) {
				GRP_INC(conf->res.grp, tap_trunc_queue);
				tap_end(ctx, s, "trunc_queue");
				goto out;
			}
			xngin_xs_send(&ctx->tap, XNAP_BODY, 0, xstr2(v.ptr, n));
			ctx->tap_sent += n;
			v = istadv(v, n);
		}
	}
	/* a response that stalls still ends its copy in time */
	chn->analyse_exp = ctx->tap.state == XS_OPEN ? ctx->tap_exp : TICK_ETERNITY;
 out:
	xngin_batch_end();
}

/* A verdict on the request gave the body of the response: the server's is read
 * and dropped.
 */
static int replace_response(struct xngin_ctx *ctx, struct stream *s, struct filter *f, struct channel *chn)
{
	struct xnap_verdict v;
	int i, status;

	if (!collect(&ctx->res_body, chn))
		return reply_status(s, 500);
	status = server_failed(ctx, s, chn);
	if (status)
		return reply_status(s, status);
	if (!ctx->res_body.eom)
		return DO_WAIT;
	for (i = ctx->nb_kept - 1; i >= 0; i--)
		if (xnap_verdict_get(xstr2(ctx->kept[i].p, ctx->kept[i].n), &v) >= 0 && v.res_body.p)
			return release_replaced(ctx, s, f, chn, v.res_body, NULL);
	return reply_status(s, 500);
}

static int response_step(const struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                         struct filter *f, struct channel *chn)
{
	const struct xngin_step *st = &conf->res;
	struct http_txn *txn = s->txn.http;
	struct xbuf *b;
	int64_t clen;
	int status;

	if (ctx->res_body.hold == HOLD_NONE) {
		if (ctx->res_replace && txn->meth != HTTP_METH_HEAD && txn->status >= 200 &&
		    txn->status != 204 && txn->status != 304 &&
		    !(txn->meth == HTTP_METH_CONNECT && txn->status < 300)) {
			ctx->res_body.hold = HOLD_DISCARD;
			chn->analyse_exp = TICK_ETERNITY;
		}
		else
			ctx->res_replace = 0;
	}
	if (ctx->res_replace)
		return replace_response(ctx, s, f, chn);

	if (ctx->res_body.hold == HOLD_NONE) {
		/* the request's verdicts may carry edits for the response */
		if (!edit_response(ctx, htxbuf(&chn->buf), EDIT_RES))
			return reply_status(s, 500);
		if (!is_wanted_type(conf, htxbuf(&chn->buf)))
			return DO_PASS;
		if (conf->res_tap)
			tap_start(conf, ctx, s, f, chn);
		if (!conf->res_hold || txn->status == 101 || is_stream_type(htxbuf(&chn->buf)) ||
		    (txn->meth == HTTP_METH_CONNECT && txn->status < 300))
			return DO_PASS;
		if (txn->status == 206 && ctx->ranged)
			return conf->range == RANGE_PASS ? DO_PASS :
			       fail_policy(conf, st, s, "range", "part of a response, as the client asked for");
	}

	clen = content_length(htxbuf(&chn->buf));
	if (ctx->res_body.hold == HOLD_NONE) {
		if (clen > conf->res_max && txn->meth != HTTP_METH_HEAD && txn->status != 304) {
			if (conf->oversize_fail)
				return fail_policy(conf, st, s, "oversize", "response over response-body-max");
			return DO_PASS;
		}
		ctx->res_body.hold = HOLD_WAIT;
		chn->analyse_exp = tick_add(now_ms, st->timeout);
		ctx->res.page_max = conf->res_max;
		xngin_xs_connect(st->grp, &ctx->res, s, 0);
	}

	resume(&ctx->res_body, chn);
	if (!collect(&ctx->res_body, chn))
		return reply_status(s, 500);
	status = server_failed(ctx, s, chn);
	/* the agent's page does not need the server any more */
	if (status && ctx->res.committed != XNAP_ACT_DENY)
		return reply_status(s, ctx->res.committed ? 503 : status);
	if (ctx->res_body.hold == HOLD_WAIT && !ctx->res.committed &&
	    ctx->res_body.len > conf->res_max)
		return oversize(conf, ctx, s, f, chn);

 again:
	if ((ctx->res.state == XS_OPEN || (ctx->res.state == XS_CONN && xngin_xs_ready(&ctx->res))) &&
	    burst(&ctx->res_body, chn))
		return DO_WAIT;
	if (ctx->res.state == XS_CONN && xngin_xs_ready(&ctx->res)) {
		int empty = ctx->res_body.eom && !ctx->res_body.len;

		if (!xngin_xs_can(&ctx->res, XNAP_CAP_RESP))
			return release(ctx, s, f, chn);  /* it wants no responses */
		b = scratch(&notify_buf);
		notify_response(b, conf, s, ctx, clen, xngin_xs_max_payload(&ctx->res));
		if (b->err || b->n > xngin_xs_max_payload(&ctx->res))
			return pass_uninspected(conf, ctx, s, f, chn, "head-oversize", "response head too large to inspect");
		xngin_batch(&ctx->res);         /* ends with the body, below */
		xngin_xs_send(&ctx->res, XNAP_NOTIFY, empty ? 0 : XNAP_F_HAS_BODY, xstr2(b->p, b->n));
		if (empty)
			ctx->res_body.last_sent = 1;
		if (!ctx->res_retried)
			GRP_INC(st->grp, responses);
		chn->analyse_exp = TICK_ETERNITY;
	}

	switch (ctx->res.state) {
	case XS_OPEN:
		send_body(&ctx->res, &ctx->res_body, chn, 0);
		if (ctx->res_body.last_sent && !tick_isset(chn->analyse_exp))
			chn->analyse_exp = tick_add(now_ms, st->timeout);
		break;
	case XS_STREAM:
	case XS_VERDICT:
		return response_verdict(conf, ctx, s, f, chn);
	case XS_FAILED:
		GRP_INC(st->grp, lost);
		if (retry(st, &ctx->res, &ctx->res_body, &ctx->res_retried, s, chn))
			goto again;
		if (ctx->res.committed)
			return failed(conf, st, ctx, &ctx->res, s, "down", "agent connection lost during a response");
		return pass_uninspected(conf, ctx, s, f, chn, "down", "agent connection lost during a response");
	default:
		break;
	}

	if (tick_is_expired(chn->analyse_exp, now_ms)) {
		GRP_INC(st->grp, timeouts);
		if (retry(st, &ctx->res, &ctx->res_body, &ctx->res_retried, s, chn))
			goto again;
		return pass_uninspected(conf, ctx, s, f, chn, "timeout", "response verdict timed out");
	}
	return DO_WAIT;
}

/* Also called ahead of an interim response (103 and such), which HAProxy
 * forwards at once. The agent never sees those, so under a hold they go out
 * without the server's headers.
 */
static void xngin_http_reset(struct stream *s, struct filter *f, struct http_msg *msg)
{
	struct xngin_conf *conf = FLT_CONF(f);
	struct htx *htx;
	struct htx_blk *blk;

	if (!(msg->chn->flags & CF_ISRESP) || !conf->res_hold || s->txn.http->status >= 200)
		return;
	htx = htxbuf(&msg->chn->buf);
	blk = htx_get_first_blk(htx);
	while (blk && htx_get_blk_type(blk) != HTX_BLK_EOH)
		blk = htx_get_blk_type(blk) == HTX_BLK_HDR ? htx_remove_blk(htx, blk)
		                                          : htx_get_next_blk(htx, blk);
}

static int xngin_http_headers(struct stream *s, struct filter *f, struct http_msg *msg)
{
	struct xngin_ctx *ctx = f->ctx;
	int ret;

	if (!(msg->chn->flags & CF_ISRESP))
		return 1;
	ret = response_step(FLT_CONF(f), ctx, s, f, msg->chn);
	if (ret != DO_WAIT) {
		xngin_xs_close(&ctx->res);
		msg->chn->analyse_exp = TICK_ETERNITY;
		if (ret == DO_REPLIED)
			ctx->res_body.hold = HOLD_NONE;
	}
	return ret;
}

/* A client may close as soon as it has sent everything. HAProxy takes a close
 * ahead of the end of the message for an abort, but the rest is here: keep the
 * close from it for as long.
 */
static void hide_close(struct body *b, struct stconn *sc)
{
	if (b->hold == HOLD_REPLAY && b->eom && (sc->flags & SC_FL_EOS)) {
		sc->flags &= ~SC_FL_EOS;
		b->eos = 1;
	}
	else if (b->hold == HOLD_NONE && b->eos) {
		sc->flags |= SC_FL_EOS;
		b->eos = 0;
	}
}

/* puts the stored body back, as much as fits, ahead of what still arrives */
static int xngin_http_payload(struct stream *s, struct filter *f, struct http_msg *msg,
                              unsigned int offset, unsigned int len)
{
	struct xngin_ctx *ctx = f->ctx;
	struct channel *chn = msg->chn;
	struct body *b = (chn->flags & CF_ISRESP) ? &ctx->res_body : &ctx->req_body;
	struct htx_blk *tail;
	struct htx_ret at;
	struct htx *htx;
	uint32_t before;
	unsigned int ours;
	int diff;

	if ((chn->flags & CF_ISRESP) && ctx->tap.state == XS_OPEN)
		tap_data(FLT_CONF(f), ctx, s, chn, offset, len);
	if (b->hold != HOLD_REPLAY)
		return len;
	if (!(chn->flags & CF_ISRESP))
		hide_close(b, s->scf);
	if (!b_size(&chn->buf) && !b_alloc(&chn->buf, DB_CHANNEL)) {
		chn->analyse_exp = tick_add(now_ms, 10);
		return 0;
	}
	chn->analyse_exp = TICK_ETERNITY;

	htx = htx_from_buf(&chn->buf);
	before = htx->data;

	/* what arrived since the release goes behind the stored data; nothing
	 * can arrive behind the end of the message
	 */
	ours = b->eom ? len : MIN(len, b->ahead);
	b->ahead -= MIN(b->ahead, ours);
	if (len > ours) {
		at = htx_find_offset(htx, offset + ours);
		if (at.blk && !take_blocks(b, htx, at.blk, at.ret))
			return -1;
		sc_have_room(chn_prod(chn));
	}
	/* the end alone may have come, and sits on a block of ours */
	tail = htx_get_tail_blk(htx);
	if (!b->eom && tail && (tail->flags & HTX_BLK_FL_EOM)) {
		tail->flags &= ~HTX_BLK_FL_EOM;
		b->eom = 1;
	}

	refill(b, htx);
	if (b->hold == HOLD_REPLAY) {
		/* come back when the other side took some; until the store is
		 * empty the sender has to wait, or the store would grow
		 */
		chn->flags |= CF_WAKE_WRITE;
		channel_dont_read(chn);
	}
	if (!(chn->flags & CF_ISRESP))
		hide_close(b, s->scf);

	diff = (int)(htx->data - before);
	htx_to_buf(htx, &chn->buf);
	if (diff)
		flt_update_offsets(f, chn, diff);
	return len + diff;
}

/* The server's close may end the message while a part of it is still ours. */
static int xngin_http_end(struct stream *s, struct filter *f, struct http_msg *msg)
{
	struct xngin_ctx *ctx = f->ctx;

	if ((msg->chn->flags & CF_ISRESP) && ctx->tap.state == XS_OPEN)
		tap_end(ctx, s, "done");
	if (!(msg->chn->flags & CF_ISRESP) || ctx->res_body.hold != HOLD_REPLAY)
		return 1;
	msg->msg_state = HTTP_MSG_DATA;
	msg->chn->flags |= CF_WAKE_WRITE;
	return 0;
}

/************************** stream lifecycle **************************/

/* The first of two filters puts a body back piece by piece, the second would
 * wait for the whole of it first: that never ends.
 */
int xngin_same_hold(const struct xngin_conf *a, const struct xngin_conf *b)
{
	return (a->req_hold && b->req_hold) || (a->res_hold && b->res_hold);
}

static int xngin_attach(struct stream *s, struct filter *f)
{
	struct xngin_ctx *ctx = pool_zalloc(pool_head_ctx);
	struct filter *o;

	if (!ctx)
		return -1;
	f->ctx = ctx;
	LIST_INIT(&ctx->req.wait);
	LIST_INIT(&ctx->res.wait);
	LIST_INIT(&ctx->tap.wait);
	LIST_INIT(&ctx->bg.wait);
	if (f->flags & FLT_FL_IS_BACKEND_FILTER)
		for (o = flt_list_start(s, &s->req); o; o = flt_list_next(s, &s->req, o))
			if (o != f && FLT_ID(o) == xngin_id &&
			    xngin_same_hold(FLT_CONF(o), FLT_CONF(f)))
				ctx->clash = 1;
	return 1;
}

static int xngin_start_analyze(struct stream *s, struct filter *f, struct channel *chn)
{
	if (!(chn->flags & CF_ISRESP))
		f->pre_analyzers |= (f->flags & FLT_FL_IS_BACKEND_FILTER) ?
		                    AN_REQ_HTTP_PROCESS_BE : AN_REQ_HTTP_PROCESS_FE;
	return 1;
}

/* Safety net: once the analysers are gone HAProxy forwards what is left in the
 * channel. When something ended the analysis of a response still held, that
 * must be nothing.
 */
static int xngin_end_analyze(struct stream *s, struct filter *f, struct channel *chn)
{
	struct xngin_ctx *ctx = f->ctx;
	struct htx *htx;

	if ((chn->flags & CF_ISRESP) && (ctx->res_body.hold == HOLD_WAIT || ctx->res_body.hold == HOLD_DISCARD)) {
		htx = htx_from_buf(&chn->buf);
		channel_htx_truncate(chn, htx);
		htx_to_buf(htx, &chn->buf);
		channel_auto_close(chn);
		sc_schedule_abort(s->scb);
		sc_schedule_shutdown(s->scf);
		ctx->res_body.hold = HOLD_NONE;
	}
	if (!ctx->page.n)
		return 1;
	if (chn->flags & CF_ISRESP)
		return send_page(ctx, s);
	/* a reply given during the request: no analysis of the response began */
	s->res.flags |= CF_FLT_ANALYZE;
	s->res.analysers |= AN_RES_FLT_END;
	channel_dont_close(&s->res);
	return 1;
}

static void xngin_check_timeouts(struct stream *s, struct filter *f)
{
	struct xngin_ctx *ctx = f->ctx;

	/* whatever became of the copy: a timer left in the past never sleeps */
	if (tick_is_expired(ctx->tap_exp, now_ms)) {
		if (ctx->tap.state == XS_OPEN)
			GRP_INC(((struct xngin_conf *)FLT_CONF(f))->res.grp, tap_trunc_timeout);
		tap_end(ctx, s, "trunc_timeout");
		ctx->tap_exp = TICK_ETERNITY;
	}
	if (tick_is_expired(s->req.analyse_exp, now_ms) ||
	    tick_is_expired(s->res.analyse_exp, now_ms))
		s->pending_events |= STRM_EVT_MSG;
}

static void xngin_detach(struct stream *s, struct filter *f)
{
	struct xngin_ctx *ctx = f->ctx;
	int i;

	if (!ctx)
		return;
	xngin_xs_free(&ctx->req);
	xngin_xs_free(&ctx->res);
	xngin_xs_free(&ctx->tap);
	xngin_xs_free(&ctx->bg);
	for (i = 0; i < ctx->nb_kept; i++)
		xbuf_free(&ctx->kept[i]);
	xbuf_free(&ctx->cache_key);
	xbuf_free(&ctx->ja4h_hdrs);
	xbuf_free(&ctx->vars);
	xbuf_free(&ctx->page);
	xbuf_free(&ctx->req_body.data);
	xbuf_free(&ctx->req_body.trailers);
	xbuf_free(&ctx->res_body.data);
	xbuf_free(&ctx->res_body.trailers);
	xbuf_free(&ctx->uri);
	xbuf_free(&ctx->req_hdrs);
	pool_free(pool_head_ctx, ctx);
	f->ctx = NULL;
}

struct flt_ops xngin_ops = {
	.init = xngin_conf_init,
	.deinit = xngin_conf_deinit,
	.check = xngin_conf_check,
	.attach = xngin_attach,
	.detach = xngin_detach,
	.check_timeouts = xngin_check_timeouts,
	.channel_start_analyze = xngin_start_analyze,
	.channel_pre_analyze = xngin_pre_analyze,
	.channel_end_analyze = xngin_end_analyze,
	.http_headers = xngin_http_headers,
	.http_reset   = xngin_http_reset,
	.http_payload = xngin_http_payload,
	.http_end = xngin_http_end,
};
