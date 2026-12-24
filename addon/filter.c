/* "filter xngin": asks an XNAP agent about each request and response.
 *
 * Request: the NOTIFY goes out before the frontend's http-request rules run
 * (so they can use the variables the agent sets) and the stream waits there.
 *
 * Response: the wait happens in the http_headers callback. Until it returns,
 * HAProxy has marked no byte of the response for sending, so the body can be
 * moved out of the channel into our own memory while it arrives, whatever its
 * size, and the client gets nothing before the verdict. After an "allow" the
 * body is put back piece by piece from the http_payload callback.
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
#include <haproxy/log.h>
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

static const char *xngin_id = "xngin filter";

enum hold {
	HOLD_NONE = 0,  /* not looked at yet, or not ours to touch */
	HOLD_WAIT,      /* collecting the body and waiting for the verdict */
	HOLD_DISCARD,   /* replaced: waiting for the end of the original body */
	HOLD_REPLAY,    /* released: putting the stored body back */
};

struct xngin_ctx {
	struct xngin_xstream req, res;
	struct xnap_verdict req_v;      /* points into req.verdict */
	char id[33];                    /* request-id */
	struct xbuf uri;                /* as the client sent it */
	enum hold hold;
	int eom;                        /* the end of the response was seen */
	int last_sent;                  /* BODY LAST was sent */
	struct xbuf body;               /* collected response body */
	size_t sent;                    /* part of <body> the agent has */
	size_t pos;                     /* part of <body> put back */
	struct xbuf trailers;           /* as KV entries */
};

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

/* applies hdr-unset and hdr-set; 0 when the headers do not fit */
static int edit_headers(struct htx *htx, struct xstr set, struct xstr unset, int is_req)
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
		remove_header(htx, ist(lower));
		if (!http_add_header(htx, ist(lower), x2ist(v.s), is_req))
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

/************************** answers **************************/

static int reply_htx(struct stream *s, int status, struct xstr body, struct xstr ctype,
                     struct xstr location, const struct xnap_verdict *v)
{
	struct channel *res = &s->res;
	struct htx *htx = htx_from_buf(&res->buf);
	struct htx_sl *sl;
	char code[4], len[24];
	int ok;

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
	if (v)
		ok = ok && edit_headers(htx, v->res_hdr_set, v->res_hdr_unset, 0);
	if (body.n)
		ok = ok && htx_add_data_atonce(htx, x2ist(body));
	ok = ok && htx_set_eom(htx);
	if (!ok)
		channel_htx_truncate(res, htx);
	htx_to_buf(htx, &res->buf);
	return ok;
}

/* Answers the client in place of the server and ends the transaction. Returns
 * DO_REPLIED, which the callbacks hand to HAProxy as an error: that stops the
 * analysis, and keeps the reply since it is already marked for sending.
 */
static int reply(struct stream *s, int status, struct xstr body, struct xstr ctype,
                 struct xstr location, const struct xnap_verdict *v)
{
	static const struct xstr none = { 0 };

	s->txn.http->status = status;
	if (!(s->flags & SF_ERR_MASK))
		s->flags |= SF_ERR_PRXCOND;

	if (!reply_htx(s, status, body, ctype, location, v)) {
		send_log(s->sess->fe, LOG_WARNING,
		         "xngin: %d reply does not fit in a buffer, sent without its body\n", status);
		if (!reply_htx(s, status, none, none, location, NULL))
			return DO_REPLIED;
	}
	http_forward_proxy_resp(s, 1);
	return DO_REPLIED;
}

static int reply_status(struct stream *s, int status)
{
	static const struct xstr none = { 0 };

	return reply(s, status, none, none, none, NULL);
}

static int fail_policy(struct xngin_conf *conf, struct stream *s, const char *why)
{
	send_log(conf->px, LOG_WARNING, "xngin: %s, %s\n", why,
	         conf->fail_open ? "passing" : "answering 503");
	return conf->fail_open ? DO_PASS : reply_status(s, 503);
}

/* deny and redirect, for both directions */
static int reply_verdict(struct stream *s, const struct xnap_verdict *v)
{
	static const struct xstr none = { 0 };
	int64_t st = v->status;

	if (v->action == XNAP_ACT_REDIRECT) {
		if (!v->has_status || (st != 301 && st != 302 && st != 303 && st != 307 && st != 308))
			st = 302;
		return reply(s, st, none, none, v->location, v);
	}
	if (!v->has_status || st < 400 || st > 599)
		st = 403;
	if (v->body_stream)
		send_log(s->sess->fe, LOG_WARNING, "xngin: streamed deny page not supported, sent without a body\n");
	return reply(s, st, v->body, v->content_type, none, v);
}

/* the name of a field we cannot honour, or NULL */
static const char *unsupported(const struct xnap_verdict *v, int is_req)
{
	if (v->action != XNAP_ACT_ALLOW)
		return NULL;
	return v->body_stream ? "body-stream" :
	       is_req && v->req_body.p ? "req-body" :
	       is_req && v->req_uri.p ? "req-uri" :
	       is_req && v->req_args.p ? "req-args" :
	       is_req && v->res_body.p ? "res-body" : NULL;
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

static void put_headers(struct xbuf *b, const char *name, const struct htx *htx)
{
	struct xbuf kvl = { 0 };
	struct htx_blk *blk;

	for (blk = htx_get_first_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		if (htx_get_blk_type(blk) == HTX_BLK_EOH)
			break;
		if (htx_get_blk_type(blk) == HTX_BLK_HDR)
			xnap_ent_str(&kvl, ist2x(htx_get_blk_name(htx, blk)),
			             ist2x(htx_get_blk_value(htx, blk)));
	}
	xnap_kv_kvl(b, name, &kvl);
	xbuf_free(&kvl);
}

static void put_version(struct xbuf *b, const struct http_msg *msg)
{
	char vsn[8];

	snprintf(vsn, sizeof(vsn), "%d.%d", msg->vsn >> 4, msg->vsn & 15);
	xnap_kv_str(b, "http-version", xstr2(vsn, strlen(vsn)));
}

/* Kept for the response: the request is gone by then, and http-request rules
 * may have rewritten it.
 */
static void save_uri(struct xngin_ctx *ctx, const struct stream *s)
{
	struct ist uri = htx_sl_req_uri(http_get_stline(htxbuf(&s->req.buf)));
	struct http_uri_parser parser = http_uri_parser_init(uri);
	struct ist path = http_parse_path(&parser);

	if (isttest(path))
		uri = path;
	ctx->uri.n = 0;
	xbuf_put(&ctx->uri, uri.ptr, uri.len);
}

static void put_msg_name(struct xbuf *b, const char *name)
{
	xbuf_varint(b, strlen(name));
	xbuf_put(b, name, strlen(name));
}

static void notify_request(struct xbuf *b, struct stream *s, struct xngin_ctx *ctx, int with_hello)
{
	struct connection *conn = objt_conn(s->sess->origin);
	struct http_msg *msg = &s->txn.http->req;
	struct htx *htx = htxbuf(&s->req.buf);
	struct htx_sl *sl = http_get_stline(htx);
	struct http_hdr_ctx hdr = { .blk = NULL };
	int tls = conn && conn_is_ssl(conn);
	const char *str;
	int len;

	put_msg_name(b, "http-request");
	xnap_kv_str(b, "method", ist2x(htx_sl_req_meth(sl)));
	xnap_kv_str(b, "scheme", tls ? xstr2("https", 5) : xstr2("http", 4));
	if (http_find_header(htx, ist("host"), &hdr, 1))
		xnap_kv_str(b, "host", ist2x(hdr.value));
	xnap_kv_str(b, "uri", xstr2(ctx->uri.p, ctx->uri.n));
	put_version(b, msg);
	put_headers(b, "headers", htx);
	put_addr(b, "src-ip", "src-port", sc_get_src(s->scf) ? sc_src(s->scf) : NULL);
	put_addr(b, "dst-ip", "dst-port", sc_get_dst(s->scf) ? sc_dst(s->scf) : NULL);
	xnap_kv_str(b, "request-id", xstr2(ctx->id, strlen(ctx->id)));
	xnap_kv_bool(b, "tls", tls);
	if (tls) {
		if ((str = ssl_sock_get_proto_version(conn)))
			xnap_kv_str(b, "tls-version", xstr2(str, strlen(str)));
		if ((str = ssl_sock_get_sni(conn)))
			xnap_kv_str(b, "sni", xstr2(str, strlen(str)));
		if (conn_get_alpn(conn, &str, &len) && len)
			xnap_kv_str(b, "alpn", xstr2(str, len));
		if ((str = xngin_tls_ja4(conn)))
			xnap_kv_str(b, "ja4", xstr2(str, strlen(str)));
		if (with_hello && xngin_tls_hello(conn).p) {
			struct xstr raw = xngin_tls_hello(conn);

			xbuf_varint(b, 6);
			xbuf_put(b, "ch-raw", 6);
			xbuf_put(b, &(uint8_t){ XNAP_T_BIN }, 1);
			xbuf_varint(b, raw.n);
			xbuf_put(b, raw.p, raw.n);
		}
	}

	/* the prototype does not capture request bodies, and says so */
	if (!(msg->flags & HTTP_MSGF_BODYLESS)) {
		if (content_length(htx) >= 0)
			xnap_kv_uint(b, "body-len", XNAP_T_UINT64, content_length(htx));
		xnap_kv_bool(b, "body-truncated", 1);
	}
}

static void notify_response(struct xbuf *b, struct stream *s, struct xngin_ctx *ctx, int64_t clen)
{
	struct connection *conn = objt_conn(s->sess->origin);
	struct http_txn *txn = s->txn.http;
	struct htx *htx = htxbuf(&s->res.buf);
	struct http_hdr_ctx hdr = { .blk = NULL };
	struct ist meth = http_known_methods[txn->meth];
	const char *ja4;

	put_msg_name(b, "http-response");
	xnap_kv_uint(b, "status", XNAP_T_UINT32, txn->status);
	put_version(b, &txn->rsp);
	if (txn->meth != HTTP_METH_OTHER)
		xnap_kv_str(b, "method", ist2x(meth));
	xnap_kv_str(b, "uri", xstr2(ctx->uri.p, ctx->uri.n));
	xnap_kv_str(b, "request-id", xstr2(ctx->id, strlen(ctx->id)));
	put_addr(b, "src-ip", NULL, sc_get_src(s->scf) ? sc_src(s->scf) : NULL);
	put_headers(b, "headers", htx);
	if (http_find_header(htx, ist("content-type"), &hdr, 1))
		xnap_kv_str(b, "content-type", ist2x(hdr.value));
	if (clen >= 0) {
		xnap_kv_uint(b, "content-length", XNAP_T_UINT64, clen);
		xnap_kv_uint(b, "body-len", XNAP_T_UINT64, clen);
	}
	if (conn && (ja4 = xngin_tls_ja4(conn)))
		xnap_kv_str(b, "ja4", xstr2(ja4, strlen(ja4)));
}

/************************** request **************************/

static int request_verdict(struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s)
{
	struct xnap_verdict *v = &ctx->req_v;
	struct htx *htx = htxbuf(&s->req.buf);
	const char *field;

	if (xnap_verdict_get(xstr2(ctx->req.verdict.p, ctx->req.verdict.n), v) < 0) {
		memset(v, 0, sizeof(*v));
		return fail_policy(conf, s, "undecodable request verdict");
	}
	set_vars(s, v->vars);

	if (v->action == XNAP_ACT_NONE) {
		send_log(conf->px, LOG_WARNING, "xngin: request verdict without a known action, answering 500\n");
		return reply_status(s, 500);
	}
	if (v->action != XNAP_ACT_ALLOW)
		return reply_verdict(s, v);

	/* an edit the agent relies on and we cannot make: never pass without it */
	if ((field = unsupported(v, 1))) {
		send_log(conf->px, LOG_ERR, "xngin: verdict field %s is not supported, answering 503\n", field);
		return reply_status(s, 503);
	}
	if (!edit_headers(htx, v->hdr_set, v->hdr_unset, 1)) {
		send_log(conf->px, LOG_ERR, "xngin: request headers do not fit after hdr-set, answering 500\n");
		return reply_status(s, 500);
	}
	return DO_PASS;
}

static int request_step(struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                        struct channel *chn)
{
	struct xbuf b = { 0 };
	size_t max;

	switch (ctx->req.state) {
	case XS_IDLE:
		snprintf(ctx->id, sizeof(ctx->id), "%016llx%016llx",
		         (ullong)ha_random64(), (ullong)ha_random64());
		save_uri(ctx, s);
		if (ctx->uri.err)
			return reply_status(s, 500);
		chn->analyse_exp = tick_add(now_ms, conf->timeout);
		if (!xngin_xs_connect(conf, &ctx->req, s))
			return fail_policy(conf, s, "no agent connection for a request");
		__fallthrough;

	case XS_CONN:
		if (!xngin_xs_ready(&ctx->req))
			break;
		max = xngin_xs_max_payload(&ctx->req);
		notify_request(&b, s, ctx, 1);
		if (b.n > max) {
			b.n = 0;
			notify_request(&b, s, ctx, 0);
		}
		if (b.err || b.n > max) {
			xbuf_free(&b);
			send_log(conf->px, LOG_WARNING, "xngin: request head too large to inspect, answering 400\n");
			return reply_status(s, 400);
		}
		xngin_xs_send(&ctx->req, XNAP_NOTIFY, 0, xstr2(b.p, b.n));
		xbuf_free(&b);
		return DO_WAIT;

	case XS_OPEN:
		break;

	case XS_VERDICT:
		return request_verdict(conf, ctx, s);

	case XS_FAILED:
		return fail_policy(conf, s, "agent connection lost during a request");

	case XS_CLOSED:
		return DO_PASS;
	}

	if (tick_is_expired(chn->analyse_exp, now_ms))
		return fail_policy(conf, s, "request verdict timed out");
	return DO_WAIT;
}

static int xngin_pre_analyze(struct stream *s, struct filter *f, struct channel *chn,
                             unsigned int an_bit)
{
	struct xngin_ctx *ctx = f->ctx;
	int ret;

	if (an_bit != AN_REQ_HTTP_PROCESS_FE && an_bit != AN_REQ_HTTP_PROCESS_BE)
		return 1;
	ret = request_step(FLT_CONF(f), ctx, s, chn);
	if (ret != DO_WAIT) {
		xngin_xs_close(&ctx->req);
		chn->analyse_exp = TICK_ETERNITY;
	}
	return ret;
}

/************************** response **************************/

static void take_trailer(struct xngin_ctx *ctx, const struct htx *htx, const struct htx_blk *blk)
{
	xnap_ent_str(&ctx->trailers, ist2x(htx_get_blk_name(htx, blk)),
	             ist2x(htx_get_blk_value(htx, blk)));
}

/* Moves everything from <blk> on, <skip> bytes into it, out of <htx>. Returns
 * 0 when out of memory.
 */
static int take_blocks(struct xngin_ctx *ctx, struct htx *htx, struct htx_blk *blk, uint32_t skip)
{
	struct ist v;

	while (blk) {
		if (blk->flags & HTX_BLK_FL_EOM)
			ctx->eom = 1;
		switch (htx_get_blk_type(blk)) {
		case HTX_BLK_DATA:
			v = htx_get_blk_value(htx, blk);
			if (ctx->hold != HOLD_DISCARD)
				xbuf_put(&ctx->body, v.ptr + skip, v.len - skip);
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
			if (ctx->hold != HOLD_DISCARD)
				take_trailer(ctx, htx, blk);
			break;
		default:
			break;
		}
		blk = htx_remove_blk(htx, blk);
	}
	return !ctx->body.err && !ctx->trailers.err;
}

/* the end-of-headers block of the message being analysed */
static struct htx_blk *eoh_blk(const struct htx *htx)
{
	struct htx_blk *blk = htx_get_first_blk(htx);

	while (blk && htx_get_blk_type(blk) != HTX_BLK_EOH)
		blk = htx_get_next_blk(htx, blk);
	return blk;
}

/* moves the body received so far out of the channel */
static int collect(struct xngin_ctx *ctx, struct channel *chn)
{
	struct htx *htx = htx_from_buf(&chn->buf);
	struct htx_blk *blk = eoh_blk(htx);
	int ret = 1;

	if (blk) {
		if (blk->flags & HTX_BLK_FL_EOM) {
			ctx->eom = 1;
			blk->flags &= ~HTX_BLK_FL_EOM;
		}
		blk = htx_get_next_blk(htx, blk);
		if (blk) {
			ret = take_blocks(ctx, htx, blk, 0);
			sc_have_room(chn_prod(chn));
		}
	}
	htx_to_buf(htx, &chn->buf);
	return ret;
}

/* sends the agent the part of the body it does not have yet */
static void send_body(struct xngin_ctx *ctx)
{
	size_t max = xngin_xs_max_payload(&ctx->res), n;

	while (ctx->sent < ctx->body.n || (ctx->eom && !ctx->last_sent)) {
		n = MIN(max, ctx->body.n - ctx->sent);
		ctx->last_sent = ctx->eom && ctx->sent + n == ctx->body.n;
		if (!xngin_xs_send(&ctx->res, XNAP_BODY, ctx->last_sent ? XNAP_F_LAST : 0,
		                   xstr2(ctx->body.p + ctx->sent, n)))
			return;
		ctx->sent += n;
	}
}

/* gives the response the length of <body> as its Content-Length */
static int set_length(struct stream *s, struct htx *htx, size_t len)
{
	struct htx_sl *sl = http_get_stline(htx);
	struct http_msg *msg = &s->txn.http->rsp;
	char txt[24];

	remove_header(htx, ist("transfer-encoding"));
	remove_header(htx, ist("content-length"));
	snprintf(txt, sizeof(txt), "%zu", len);
	if (!http_add_header(htx, ist("content-length"), ist(txt), 0))
		return 0;
	sl = http_get_stline(htx);
	sl->flags &= ~(HTX_SL_F_CHNK | HTX_SL_F_XFER_ENC | HTX_SL_F_BODYLESS);
	sl->flags |= HTX_SL_F_XFER_LEN | HTX_SL_F_CLEN;
	msg->flags &= ~(HTTP_MSGF_TE_CHNK | HTTP_MSGF_BODYLESS);
	msg->flags |= HTTP_MSGF_XFER_LEN | HTTP_MSGF_CNT_LEN;
	return 1;
}

/* lets the response go: the headers now, the stored body from http_payload */
static int release(struct xngin_ctx *ctx, struct stream *s, struct filter *f, struct channel *chn)
{
	struct htx *htx;

	if (ctx->eom && !(s->txn.http->rsp.flags & HTTP_MSGF_XFER_LEN)) {
		/* it was delimited by the server's close, which is behind us */
		if (!set_length(s, htxbuf(&chn->buf), ctx->body.n))
			return reply_status(s, 500);
	}
	ctx->hold = HOLD_REPLAY;
	if (!ctx->body.n && !ctx->trailers.n) {
		if (ctx->eom) {
			htx = htx_from_buf(&chn->buf);
			htx_set_eom(htx);
			htx_to_buf(htx, &chn->buf);
		}
		ctx->hold = HOLD_NONE;
		return DO_PASS;
	}
	register_data_filter(s, chn, f);
	chn->flags |= CF_WAKE_ONCE;
	return DO_PASS;
}

/* the original body is complete and dropped: send the replacement instead */
static int release_replaced(struct xngin_ctx *ctx, struct stream *s, struct filter *f,
                            struct channel *chn, const struct xnap_verdict *v)
{
	struct htx *htx = htxbuf(&chn->buf);
	size_t i;

	for (i = 0; i < sizeof(entity_hdrs) / sizeof(entity_hdrs[0]); i++)
		remove_header(htx, ist(entity_hdrs[i]));
	if (s->txn.http->status == 206) {
		if (!http_replace_res_status(htx, ist("200"), ist("OK")))
			return reply_status(s, 500);
		s->txn.http->status = 200;
	}
	if (!edit_headers(htx, v->res_hdr_set, v->res_hdr_unset, 0) ||
	    !set_length(s, htx, v->res_body.n))
		return reply_status(s, 500);
	ctx->body.n = ctx->pos = 0;
	xbuf_put(&ctx->body, v->res_body.p, v->res_body.n);
	if (ctx->body.err)
		return reply_status(s, 500);
	return release(ctx, s, f, chn);
}

static int response_verdict(struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                            struct filter *f, struct channel *chn)
{
	const char *field;
	struct xnap_verdict v;
	int nobody = s->txn.http->meth == HTTP_METH_HEAD || s->txn.http->status == 204 ||
	             s->txn.http->status == 304;

	if (xnap_verdict_get(xstr2(ctx->res.verdict.p, ctx->res.verdict.n), &v) < 0 ||
	    v.action == XNAP_ACT_NONE) {
		if (fail_policy(conf, s, "unusable response verdict") != DO_PASS)
			return DO_REPLIED;
		return release(ctx, s, f, chn);
	}
	if (ctx->hold == HOLD_WAIT)
		set_vars(s, v.vars);
	if (v.action != XNAP_ACT_ALLOW)
		return reply_verdict(s, &v);
	if ((field = unsupported(&v, 0))) {
		send_log(conf->px, LOG_ERR, "xngin: verdict field %s is not supported, answering 503\n", field);
		return reply_status(s, 503);
	}

	if (v.res_body.p && !nobody) {
		if (!ctx->eom) {
			ctx->hold = HOLD_DISCARD;
			chn->analyse_exp = TICK_ETERNITY;
			ctx->body.n = ctx->trailers.n = 0;
			return DO_WAIT;
		}
		ctx->trailers.n = 0;
		return release_replaced(ctx, s, f, chn, &v);
	}
	if (!edit_headers(htxbuf(&chn->buf), v.res_hdr_set, v.res_hdr_unset, 0))
		return reply_status(s, 500);
	return release(ctx, s, f, chn);
}

static int pass_uninspected(struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                            struct filter *f, struct channel *chn, const char *why)
{
	if (fail_policy(conf, s, why) != DO_PASS)
		return DO_REPLIED;
	return release(ctx, s, f, chn);
}

static int oversize(struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                    struct filter *f, struct channel *chn)
{
	if (conf->oversize_fail)
		return pass_uninspected(conf, ctx, s, f, chn, "response over response-body-max");
	return release(ctx, s, f, chn);
}

/* the server's side ended before the message did: 0, or the status to send */
static int server_failed(struct xngin_ctx *ctx, struct stream *s, struct channel *chn)
{
	struct htx *htx = htxbuf(&chn->buf);
	int err = !!(s->scb->flags & SC_FL_ERROR);

	if (htx->flags & (HTX_FL_PARSING_ERROR | HTX_FL_PROCESSING_ERROR))
		return 502;
	if (ctx->eom)
		return 0;
	if (chn->flags & CF_READ_TIMEOUT) {
		if (!(s->flags & SF_ERR_MASK))
			s->flags |= SF_ERR_SRVTO;
		return 504;
	}
	if (!err && !(s->scb->flags & (SC_FL_EOS | SC_FL_ABRT_DONE)))
		return 0;
	if (!err && !(s->txn.http->rsp.flags & HTTP_MSGF_XFER_LEN)) {
		ctx->eom = 1;           /* that is how such a body ends */
		return 0;
	}
	if (!(s->flags & SF_ERR_MASK))
		s->flags |= SF_ERR_SRVCL;
	return 502;
}

static int response_step(struct xngin_conf *conf, struct xngin_ctx *ctx, struct stream *s,
                         struct filter *f, struct channel *chn)
{
	struct http_txn *txn = s->txn.http;
	struct xbuf b = { 0 };
	int64_t clen;
	int status;

	if (ctx->hold == HOLD_NONE) {
		/* the request's verdict may carry edits for the response */
		if (!edit_headers(htxbuf(&chn->buf), ctx->req_v.res_hdr_set,
		                  ctx->req_v.res_hdr_unset, 0))
			return reply_status(s, 500);
		if (!conf->hold || txn->status == 101 ||
		    (txn->meth == HTTP_METH_CONNECT && txn->status < 300))
			return DO_PASS;
	}

	clen = content_length(htxbuf(&chn->buf));
	if (ctx->hold == HOLD_NONE) {
		if (clen > conf->res_max && txn->meth != HTTP_METH_HEAD && txn->status != 304) {
			if (conf->oversize_fail)
				return fail_policy(conf, s, "response over response-body-max");
			return DO_PASS;
		}
		ctx->hold = HOLD_WAIT;
		chn->analyse_exp = tick_add(now_ms, conf->timeout);
		xngin_xs_connect(conf, &ctx->res, s);
	}

	if (!collect(ctx, chn))
		return reply_status(s, 500);
	status = server_failed(ctx, s, chn);
	if (status)
		return reply_status(s, status);
	if (ctx->hold == HOLD_WAIT && ctx->body.n > conf->res_max)
		return oversize(conf, ctx, s, f, chn);

	if (ctx->res.state == XS_CONN && xngin_xs_ready(&ctx->res)) {
		int empty = ctx->eom && !ctx->body.n;

		notify_response(&b, s, ctx, clen);
		if (b.err || b.n > xngin_xs_max_payload(&ctx->res)) {
			xbuf_free(&b);
			return pass_uninspected(conf, ctx, s, f, chn, "response head too large to inspect");
		}
		xngin_xs_send(&ctx->res, XNAP_NOTIFY, empty ? 0 : XNAP_F_HAS_BODY, xstr2(b.p, b.n));
		xbuf_free(&b);
		if (empty)
			ctx->last_sent = 1;
		chn->analyse_exp = TICK_ETERNITY;
	}

	switch (ctx->res.state) {
	case XS_OPEN:
		send_body(ctx);
		if (ctx->last_sent && !tick_isset(chn->analyse_exp))
			chn->analyse_exp = tick_add(now_ms, conf->timeout);
		break;
	case XS_VERDICT:
		return response_verdict(conf, ctx, s, f, chn);
	case XS_FAILED:
		return pass_uninspected(conf, ctx, s, f, chn, "agent connection lost during a response");
	default:
		break;
	}

	if (tick_is_expired(chn->analyse_exp, now_ms))
		return pass_uninspected(conf, ctx, s, f, chn, "response verdict timed out");
	return DO_WAIT;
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
			ctx->hold = HOLD_NONE;
	}
	return ret;
}

/* puts the stored body back, as much as fits, ahead of what still arrives */
static int xngin_http_payload(struct stream *s, struct filter *f, struct http_msg *msg,
                              unsigned int offset, unsigned int len)
{
	struct xngin_ctx *ctx = f->ctx;
	struct channel *chn = msg->chn;
	struct htx_ret at;
	struct htx *htx;
	uint32_t before;
	size_t n;
	int diff, room;

	if (!(chn->flags & CF_ISRESP) || ctx->hold != HOLD_REPLAY)
		return len;
	if (!b_size(&chn->buf) && !b_alloc(&chn->buf, DB_CHANNEL)) {
		chn->analyse_exp = tick_add(now_ms, 10);
		return 0;
	}
	chn->analyse_exp = TICK_ETERNITY;

	htx = htx_from_buf(&chn->buf);
	before = htx->data;

	/* what arrived since the release goes behind the stored data */
	if (len) {
		at = htx_find_offset(htx, offset);
		if (at.blk && !take_blocks(ctx, htx, at.blk, at.ret))
			return -1;
		sc_have_room(chn_prod(chn));
	}

	/* leave the usual reserve free: later filters, such as compression, need
	 * room to work in
	 */
	while (ctx->pos < ctx->body.n) {
		room = (int)htx_free_data_space(htx) - global.tune.maxrewrite;
		if (room <= 0)
			break;
		n = htx_add_data(htx, ist2(ctx->body.p + ctx->pos, MIN(ctx->body.n - ctx->pos, room)));
		if (!n)
			break;
		ctx->pos += n;
	}

	if (ctx->pos == ctx->body.n) {
		struct xstr in = xstr2(ctx->trailers.p, ctx->trailers.n), name;
		struct xval v;

		room = 1;
		ctx->pos = ctx->body.n = 0;
		if (ctx->eom && in.n) {
			/* all of them or none: they are added in one go */
			n = 2 * sizeof(struct htx_blk) + 1;
			while (xnap_kv_next(&in, &name, &v) > 0)
				n += name.n + v.s.n + sizeof(struct htx_blk);
			room = htx_free_space(htx) >= n;
			in = xstr2(ctx->trailers.p, ctx->trailers.n);
			while (room && xnap_kv_next(&in, &name, &v) > 0)
				room = !!htx_add_trailer(htx, x2ist(name), x2ist(v.s));
			if (room)
				room = !!htx_add_endof(htx, HTX_BLK_EOT);
		}
		if (room) {
			if (ctx->eom)
				room = htx_set_eom(htx);
			if (room)
				ctx->hold = HOLD_NONE;
		}
	}
	else if (ctx->pos > ctx->body.n / 2) {
		memmove(ctx->body.p, ctx->body.p + ctx->pos, ctx->body.n - ctx->pos);
		ctx->body.n -= ctx->pos;
		ctx->pos = 0;
	}

	if (ctx->hold == HOLD_REPLAY) {
		/* come back when the client took some; until the store is
		 * empty the server has to wait, or the store would grow
		 */
		chn->flags |= CF_WAKE_WRITE;
		channel_dont_read(chn);
	}
	else
		xbuf_free(&ctx->body);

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

	if (!(msg->chn->flags & CF_ISRESP) || ctx->hold != HOLD_REPLAY)
		return 1;
	msg->msg_state = HTTP_MSG_DATA;
	msg->chn->flags |= CF_WAKE_WRITE;
	return 0;
}

/************************** stream lifecycle **************************/

static int xngin_attach(struct stream *s, struct filter *f)
{
	struct xngin_ctx *ctx = calloc(1, sizeof(*ctx));

	if (!ctx)
		return -1;
	f->ctx = ctx;
	LIST_INIT(&ctx->req.wait);
	LIST_INIT(&ctx->res.wait);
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

	if ((chn->flags & CF_ISRESP) && (ctx->hold == HOLD_WAIT || ctx->hold == HOLD_DISCARD)) {
		htx = htx_from_buf(&chn->buf);
		channel_htx_truncate(chn, htx);
		htx_to_buf(htx, &chn->buf);
		channel_auto_close(chn);
		sc_schedule_abort(s->scb);
		sc_schedule_shutdown(s->scf);
		ctx->hold = HOLD_NONE;
	}
	return 1;
}

static void xngin_check_timeouts(struct stream *s, struct filter *f)
{
	if (tick_is_expired(s->req.analyse_exp, now_ms) ||
	    tick_is_expired(s->res.analyse_exp, now_ms))
		s->pending_events |= STRM_EVT_MSG;
}

static void xngin_detach(struct stream *s, struct filter *f)
{
	struct xngin_ctx *ctx = f->ctx;

	if (!ctx)
		return;
	xngin_xs_close(&ctx->req);
	xngin_xs_close(&ctx->res);
	xbuf_free(&ctx->req.verdict);
	xbuf_free(&ctx->res.verdict);
	xbuf_free(&ctx->body);
	xbuf_free(&ctx->trailers);
	xbuf_free(&ctx->uri);
	free(ctx);
	f->ctx = NULL;
}

/************************** configuration **************************/

static int xngin_init(struct proxy *px, struct flt_conf *fconf)
{
	struct xngin_conf *conf = fconf->conf;
	char *err = NULL;

	conf->fe = xngin_conn_proxy("<XNGIN>", &err);
	if (!conf->fe) {
		ha_alert("proxy '%s': xngin: %s\n", px->id, err);
		ha_free(&err);
		return -1;
	}
	fconf->flags |= FLT_CFG_FL_HTX;
	return 0;
}

static void xngin_deinit(struct proxy *px, struct flt_conf *fconf)
{
	struct xngin_conf *conf = fconf->conf;

	if (!conf)
		return;
	if (conf->fe)
		proxy_drop(conf->fe);
	free(conf->be_name);
	free(conf);
	fconf->conf = NULL;
}

static int xngin_check(struct proxy *px, struct flt_conf *fconf)
{
	struct xngin_conf *conf = fconf->conf;
	char *err = NULL;

	if (px->mode != PR_MODE_HTTP) {
		ha_alert("proxy '%s': the xngin filter needs 'mode http'.\n", px->id);
		return 1;
	}
	conf->be = proxy_be_by_name(conf->be_name);
	if (!conf->be) {
		ha_alert("proxy '%s': xngin: no backend named '%s'.\n", px->id, conf->be_name);
		return 1;
	}
	if (conf->be->mode != PR_MODE_TCP) {
		ha_alert("proxy '%s': xngin: backend '%s' must use 'mode tcp'.\n", px->id, conf->be_name);
		return 1;
	}
	if (conf->tls_inspect && !xngin_tls_check(conf, &err)) {
		ha_alert("proxy '%s': xngin: %s.\n", px->id, err);
		ha_free(&err);
		return 1;
	}
	return 0;
}

static struct flt_ops xngin_ops = {
	.init = xngin_init,
	.deinit = xngin_deinit,
	.check = xngin_check,
	.attach = xngin_attach,
	.detach = xngin_detach,
	.check_timeouts = xngin_check_timeouts,
	.channel_start_analyze = xngin_start_analyze,
	.channel_pre_analyze = xngin_pre_analyze,
	.channel_end_analyze = xngin_end_analyze,
	.http_headers = xngin_http_headers,
	.http_payload = xngin_http_payload,
	.http_end = xngin_http_end,
};

/* filter xngin agent <backend> [timeout <time>] [fail open|close]
 *              [response hold|off] [response-body-max <size>]
 *              [response-oversize pass|fail] [tls-inspect]
 */
static int xngin_parse(char **args, int *cur_arg, struct proxy *px, struct flt_conf *fconf,
                       char **err, void *private)
{
	struct xngin_conf *conf = calloc(1, sizeof(*conf));
	int i = *cur_arg + 1;
	const char *res;

	if (!conf) {
		memprintf(err, "out of memory");
		return -1;
	}
	conf->px = px;
	conf->timeout = 1000;
	conf->res_max = 1024 * 1024;

	for (; *args[i]; i++) {
		const char *key = args[i], *val = args[i + 1];

		if (strcmp(key, "tls-inspect") == 0) {
			conf->tls_inspect = 1;
			continue;
		}
		if (!*val) {
			memprintf(err, "'%s' expects a value", key);
			goto fail;
		}
		i++;
		if (strcmp(key, "agent") == 0) {
			free(conf->be_name);
			conf->be_name = strdup(val);
			if (!conf->be_name) {
				memprintf(err, "out of memory");
				goto fail;
			}
		}
		else if (strcmp(key, "timeout") == 0) {
			res = parse_time_err(val, &conf->timeout, TIME_UNIT_MS);
			if (res || !conf->timeout) {
				memprintf(err, "invalid timeout '%s'", val);
				goto fail;
			}
		}
		else if (strcmp(key, "fail") == 0 && strcmp(val, "open") == 0)
			conf->fail_open = 1;
		else if (strcmp(key, "fail") == 0 && strcmp(val, "close") == 0)
			conf->fail_open = 0;
		else if (strcmp(key, "response") == 0 && strcmp(val, "hold") == 0)
			conf->hold = 1;
		else if (strcmp(key, "response") == 0 && strcmp(val, "off") == 0)
			conf->hold = 0;
		else if (strcmp(key, "response-oversize") == 0 && strcmp(val, "fail") == 0)
			conf->oversize_fail = 1;
		else if (strcmp(key, "response-oversize") == 0 && strcmp(val, "pass") == 0)
			conf->oversize_fail = 0;
		else if (strcmp(key, "response-body-max") == 0) {
			res = parse_size_err(val, &conf->res_max);
			if (res || conf->res_max > 1024 * 1024 * 1024) {
				memprintf(err, "invalid size '%s'", val);
				goto fail;
			}
		}
		else {
			memprintf(err, "unexpected '%s %s'", key, val);
			goto fail;
		}
	}
	if (!conf->be_name) {
		memprintf(err, "'agent <backend>' is missing");
		goto fail;
	}

	*cur_arg = i;
	fconf->id = xngin_id;
	fconf->ops = &xngin_ops;
	fconf->conf = conf;
	return 0;

 fail:
	free(conf->be_name);
	free(conf);
	return -1;
}

/* the bind lines have their SSL contexts only by now */
static int xngin_post_check(void)
{
	struct flt_conf *fconf;
	struct xngin_conf *conf;
	struct proxy *px;
	char *err = NULL;
	int ret = ERR_NONE;

	list_for_each_entry(px, &main_proxies, el) {
		list_for_each_entry(fconf, &px->filter_configs, list) {
			conf = fconf->conf;
			if (fconf->id != xngin_id || !conf->tls_inspect)
				continue;
			if (!xngin_tls_enable(conf, &err)) {
				ha_alert("proxy '%s': xngin: %s.\n", px->id, err);
				ha_free(&err);
				ret |= ERR_ALERT | ERR_FATAL;
			}
		}
	}
	return ret;
}

REGISTER_POST_CHECK(xngin_post_check);

static struct flt_kw_list xngin_kws = { "XNGIN", { }, {
	{ "xngin", xngin_parse, NULL },
	{ NULL, NULL, NULL },
}};

INITCALL1(STG_REGISTER, flt_register_keywords, &xngin_kws);
REGISTER_BUILD_OPTS("Built with the xngin filter (XNAP v2)");
