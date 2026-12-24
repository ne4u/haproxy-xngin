/* What the connection and the request tell about the client itself: the
 * fingerprints of its TCP stack, of its HTTP/2 or HTTP/3 stack and of its
 * request headers, and the JA4 family from what tls.c keeps.
 *
 * Those of the connection are made once and kept as session variables, which
 * the configuration may use as well: sess.xngin.ja4t, .h2fp and .h3fp.
 */
#include <netinet/tcp.h>
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/connection.h>
#include <haproxy/http_ana.h>
#include <haproxy/http_htx.h>
#include <haproxy/htx.h>
#include <haproxy/listener.h>
#include <haproxy/protocol.h>
#include <haproxy/proxy.h>
#include <haproxy/sample.h>
#include <haproxy/session.h>
#include <haproxy/stream.h>
#include <haproxy/tools.h>
#include <haproxy/vars.h>
#if __has_include(<haproxy/mux_fp.h>)
#include <haproxy/mux_fp.h>
#define HAVE_MUX_FP
#endif

#include "fp.h"
#include "xngin.h"

#define MAX_SYN 1024    /* IP and TCP headers with their options */

/* 1 when the session has <name>, which may be empty: not available */
static int known(struct stream *s, const char *name, struct xstr *v)
{
	struct sample smp;

	memset(&smp, 0, sizeof(smp));
	smp_set_owner(&smp, s->be, s->sess, s, SMP_OPT_FINAL);
	if (!vars_get_by_name(name, strlen(name), &smp, NULL) || smp.data.type != SMP_T_STR)
		return 0;
	*v = xstr2(smp.data.u.str.area, smp.data.u.str.data);
	return 1;
}

static void remember(struct stream *s, const char *name, struct xstr v)
{
	struct sample smp;

	memset(&smp, 0, sizeof(smp));
	smp_set_owner(&smp, s->be, s->sess, s, SMP_OPT_FINAL);
	smp.flags = SMP_F_CONST;
	smp.data.type = SMP_T_STR;
	smp.data.u.str = b_make((char *)v.p, v.n, 0, v.n);
	vars_set_by_name(name, strlen(name), &smp);
}

/* The kernel hands the SYN out once: the JA4T and the time to live are both
 * made then. <ttl> gets the latter, empty when it is not known.
 */
static struct xstr get_ja4t(struct stream *s, const struct connection *conn, struct xstr *ttl)
{
	char txt[XNGIN_JA4T_MAX] = "", num[12] = "";
	struct xstr v;

	if (!known(s, "sess.xngin.ja4t", &v)) {
#ifdef TCP_SAVED_SYN
		uint8_t syn[MAX_SYN];
		int len = -1;

		if (conn->ctrl && conn->ctrl->get_opt && !conn_is_quic(conn))
			len = conn->ctrl->get_opt(conn, IPPROTO_TCP, TCP_SAVED_SYN, syn, sizeof(syn));
		if (len <= 0 || !xngin_ja4t(syn, len, txt))
			txt[0] = 0;
		if (len > 0 && xngin_syn_ttl(syn, len) >= 0)
			snprintf(num, sizeof(num), "%d", xngin_syn_ttl(syn, len));
#endif
		remember(s, "sess.xngin.ja4t", xstr2(txt, strlen(txt)));
		remember(s, "sess.xngin.ttl", xstr2(num, strlen(num)));
		if (!known(s, "sess.xngin.ja4t", &v))
			v = xstr2(NULL, 0);
	}
	if (!known(s, "sess.xngin.ttl", ttl))
		*ttl = xstr2(NULL, 0);
	return v;
}

static void skipped(struct xbuf *skips, const char *name)
{
	if (skips->n)
		xbuf_put(skips, ",", 1);
	xbuf_put(skips, name, strlen(name));
}

/* what the ClientHello and the handshake tell */
static void put_tls(struct xbuf *b, const struct xngin_hello *h, struct xstr ttl, int slim,
                    struct xbuf *skips)
{
	char ja4l[48], ids[XNGIN_QUIC_TPS_MAX + 1];
	struct xstr raw = xstr2(h->raw, h->len), tp;
	int gir;

	if (h->ja4[0]) {
		xnap_kv_str(b, "ja4", xstr2(h->ja4, strlen(h->ja4)));
		xnap_kv_str(b, "ja4one", xstr2(h->ja4one, strlen(h->ja4one)));
	}
	else
		skipped(skips, "ja4");
	if (h->rtt >= 0) {
		snprintf(ja4l, sizeof(ja4l), "%llu_%.*s", (ullong)h->rtt / 2,
		         ttl.n ? (int)ttl.n : 2, ttl.n ? ttl.p : "00");
		xnap_kv_str(b, "ja4l", xstr2(ja4l, strlen(ja4l)));
	}
	else
		skipped(skips, "ja4l");         /* a request in 0-RTT data */
	if (!slim)
		xnap_kv_bin(b, "ch-raw", raw);
	if (!h->quic)
		return;
	if (!xngin_quic_tp(raw, &tp, ids, &gir)) {
		skipped(skips, "quic-tp");
		return;
	}
	if (ids[0])
		xnap_kv_str(b, "quic-tps", xstr2(ids, strlen(ids)));
	if (gir)
		xnap_kv_bool(b, "quic-gir", 1);
	if (!slim && tp.n)
		xnap_kv_bin(b, "quic-tp", tp);
}

#ifdef HAVE_MUX_FP

_Static_assert(FP_H2_SETTINGS == (int)MUX_FP_H2_SETTINGS && FP_H2_WU == (int)MUX_FP_H2_WU &&
               FP_H2_PRIORITY == (int)MUX_FP_H2_PRIORITY && FP_H2_PSEUDO == (int)MUX_FP_H2_PSEUDO &&
               FP_H3_SETTINGS == (int)MUX_FP_H3_SETTINGS && FP_H3_CTRL == (int)MUX_FP_H3_CTRL &&
               FP_H3_UNI == (int)MUX_FP_H3_UNI && FP_H3_HEADERS == (int)MUX_FP_H3_HEADERS,
               "fp.h and mux_fp.h number the items differently");
_Static_assert(XNGIN_H3_SHAPE_MAX == MUX_FP_SHAPE_MAX, "fp.h and mux_fp.h differ in a size");

/* An HTTP/3 client's SETTINGS may arrive after its first request, which then
 * goes without; the next one has them.
 */
static void put_h2fp(struct xbuf *b, struct stream *s, struct connection *conn, int slim,
                     struct xbuf *skips)
{
	const int major = s->txn.http->req.vsn >> 4;
	const struct mux_fp *fp = NULL;
	struct xbuf txt = { 0 };
	struct xstr v, kept;
	int h3, ok, drop;

	if (known(s, "sess.xngin.h2fp", &v)) {
		xnap_kv_str(b, "h2-fp", v);
		return;
	}
	if (known(s, "sess.xngin.h3fp", &v)) {
		if (slim < 2)
			xnap_kv_str(b, "h3-fp", v);
		else
			skipped(skips, "h3-fp");
		return;
	}
	if (!conn->mux || !conn->mux->ctl || conn->mux->ctl(conn, MUX_CTL_GET_FP, &fp) != 1 || !fp->done) {
		if (major >= 2)
			skipped(skips, major == 3 ? "h3-fp" : "h2-fp");
		return;
	}
	h3 = !(fp->seen & (1U << MUX_FP_H2_PSEUDO));
	v = xstr2(fp->data, fp->len);
	ok = h3 ? xngin_h3fp(v, fp->gaps, &txt) : xngin_h2fp(v, &txt);
	/* the record has served its purpose, unless memory was short */
	drop = !ok && !txt.err;
	if (ok) {
		v = xstr2(txt.p, txt.n);
		remember(s, h3 ? "sess.xngin.h3fp" : "sess.xngin.h2fp", v);
		drop = known(s, h3 ? "sess.xngin.h3fp" : "sess.xngin.h2fp", &kept);
		if (!h3 || slim < 2)
			xnap_kv_str(b, h3 ? "h3-fp" : "h2-fp", v);
	}
	if (!ok || (h3 && slim >= 2))
		skipped(skips, h3 ? "h3-fp" : "h2-fp");
	if (drop)
		conn->mux->ctl(conn, MUX_CTL_DROP_FP, NULL);
	xbuf_free(&txt);
}

#endif

/* <headers>: all that the client sent, whatever the agent gets to see */
static void put_ja4h(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                     struct xstr headers, int slim)
{
	const struct http_msg *msg = &s->txn.http->req;
	struct ist meth = htx_sl_req_meth(http_get_stline(htxbuf(&s->req.buf)));
	char ja4h[XNGIN_JA4H_LEN + 1];
	struct xbuf raw = { 0 };

	if (xngin_ja4h(xstr2(meth.ptr, meth.len), msg->vsn >> 4, msg->vsn & 15, headers,
	               conf->ja4h_h3_host, ja4h, slim ? NULL : &raw, &conf->hdrs)) {
		xnap_kv_str(b, "ja4h", xstr2(ja4h, strlen(ja4h)));
		if (raw.n && !raw.err)
			xnap_kv_str(b, "ja4h-raw", xstr2(raw.p, raw.n));
	}
	xbuf_free(&raw);
}

/* <slim>: 0: all of it; 1: without the large fields; 2: nor the HTTP/3
 * fingerprint. "fp-skipped" names what was asked for and cannot be given.
 */
void xngin_client_put(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                      struct xstr headers, int slim)
{
	struct connection *conn = objt_conn(s->sess->origin);
	const struct xngin_hello *h;
	struct xstr ja4t = { 0 }, ttl = { 0 };
	struct xbuf skips = { 0 };

	if (conf->ja4h_inspect)
		put_ja4h(b, conf, s, headers, slim);
	if (!conn)
		return;
	if (conf->tcp_inspect) {
		ja4t = get_ja4t(s, conn, &ttl);
		if (ja4t.n)
			xnap_kv_str(b, "ja4t", ja4t);
	}
	if (conn_is_ssl(conn)) {
		h = xngin_tls_hello(conn);
		if (h && h->shown)
			put_tls(b, h, ttl, slim, &skips);
		else if (!h && conf->tls_inspect) {
			skipped(&skips, "ch-raw");
			skipped(&skips, "ja4");
			skipped(&skips, "ja4l");
		}
	}
#ifdef HAVE_MUX_FP
	if (conf->h2_inspect)
		put_h2fp(b, s, conn, slim, &skips);
#endif
	if (skips.n && !skips.err)
		xnap_kv_str(b, "fp-skipped", xstr2(skips.p, skips.n));
	xbuf_free(&skips);
}

/* Turns on what HAProxy and the kernel have to record. */
int xngin_client_check(struct xngin_conf *conf, char **err)
{
	struct bind_conf *bc;
	int found = 0;

	if (conf->h2_inspect) {
#ifdef HAVE_MUX_FP
		mux_fp_on = 1;
		mux_fp_h3_shape = xngin_h3_shape;
#else
		memprintf(err, "'h2-inspect' needs an HAProxy built with patches/0001-*.patch");
		return 0;
#endif
	}
	if (!conf->tcp_inspect)
		return 1;
#ifndef TCP_SAVED_SYN
	memprintf(err, "'tcp-inspect' is not supported on this system");
	return 0;
#endif
	list_for_each_entry(bc, &conf->px->conf.bind, by_fe) {
		if (bc->tcp_ss > 1) {
			memprintf(err, "'tcp-inspect' cannot read the SYN of a 'bind' line with 'tcp-ss 2'");
			return 0;
		}
		bc->tcp_ss = 1;
		found = 1;
	}
	if (!found)
		memprintf(err, "'tcp-inspect' has no effect: no 'bind' line in this proxy");
	return found;
}
