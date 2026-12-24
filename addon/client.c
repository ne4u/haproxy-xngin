/* What the connection and the request tell about the client itself: the
 * fingerprints of its TCP stack, of its HTTP/2 or HTTP/3 stack and of its
 * request headers, on top of the JA4 in tls.c.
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

/* the kernel hands the SYN out once */
static void put_ja4t(struct xbuf *b, struct stream *s, const struct connection *conn)
{
	char txt[XNGIN_JA4T_MAX] = "";
	struct xstr v;

	if (!known(s, "sess.xngin.ja4t", &v)) {
#ifdef TCP_SAVED_SYN
		uint8_t syn[MAX_SYN];
		int len = -1;

		if (conn->ctrl && conn->ctrl->get_opt && !conn_is_quic(conn))
			len = conn->ctrl->get_opt(conn, IPPROTO_TCP, TCP_SAVED_SYN, syn, sizeof(syn));
		if (len <= 0 || !xngin_ja4t(syn, len, txt))
			txt[0] = 0;
#endif
		v = xstr2(txt, strlen(txt));
		remember(s, "sess.xngin.ja4t", v);
	}
	if (v.n)
		xnap_kv_str(b, "ja4t", v);
}

#ifdef HAVE_MUX_FP

_Static_assert(FP_H2_SETTINGS == (int)MUX_FP_H2_SETTINGS && FP_H2_WU == (int)MUX_FP_H2_WU &&
               FP_H2_PRIORITY == (int)MUX_FP_H2_PRIORITY && FP_H2_PSEUDO == (int)MUX_FP_H2_PSEUDO &&
               FP_H3_SETTINGS == (int)MUX_FP_H3_SETTINGS && FP_H3_CTRL == (int)MUX_FP_H3_CTRL &&
               FP_H3_UNI == (int)MUX_FP_H3_UNI && FP_H3_HEADERS == (int)MUX_FP_H3_HEADERS,
               "fp.h and mux_fp.h number the items differently");

/* An HTTP/3 client's SETTINGS may arrive after its first request, which then
 * goes without; the next one has them.
 */
static void put_h2fp(struct xbuf *b, struct stream *s, struct connection *conn)
{
	const struct mux_fp *fp = NULL;
	struct xbuf txt = { 0 };
	struct xstr v;
	int h3, ok;

	if (known(s, "sess.xngin.h2fp", &v)) {
		xnap_kv_str(b, "h2-fp", v);
		return;
	}
	if (known(s, "sess.xngin.h3fp", &v)) {
		xnap_kv_str(b, "h3-fp", v);
		return;
	}
	if (!conn->mux || !conn->mux->ctl || conn->mux->ctl(conn, MUX_CTL_GET_FP, &fp) != 1 || !fp->done)
		return;
	h3 = !(fp->seen & (1U << MUX_FP_H2_PSEUDO));
	v = xstr2(fp->data, fp->len);
	ok = h3 ? xngin_h3fp(v, &txt) : xngin_h2fp(v, &txt);
	if (ok) {
		v = xstr2(txt.p, txt.n);
		remember(s, h3 ? "sess.xngin.h3fp" : "sess.xngin.h2fp", v);
		xnap_kv_str(b, h3 ? "h3-fp" : "h2-fp", v);
	}
	xbuf_free(&txt);
}

#endif

/* <headers>: what the agent gets as "headers" */
void xngin_client_put(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                      struct xstr headers)
{
	struct connection *conn = objt_conn(s->sess->origin);
	const struct http_msg *msg = &s->txn.http->req;
	char ja4h[XNGIN_JA4H_LEN + 1];
	struct ist meth;

	if (conf->ja4h_inspect) {
		meth = htx_sl_req_meth(http_get_stline(htxbuf(&s->req.buf)));
		if (xngin_ja4h(xstr2(meth.ptr, meth.len), msg->vsn >> 4, msg->vsn & 15, headers, ja4h))
			xnap_kv_str(b, "ja4h", xstr2(ja4h, strlen(ja4h)));
	}
	if (!conn)
		return;
	if (conf->tcp_inspect)
		put_ja4t(b, s, conn);
#ifdef HAVE_MUX_FP
	if (conf->h2_inspect)
		put_h2fp(b, s, conn);
#endif
}

/* Turns on what HAProxy and the kernel have to record. */
int xngin_client_check(struct xngin_conf *conf, char **err)
{
	struct bind_conf *bc;
	int found = 0;

	if (conf->h2_inspect) {
#ifdef HAVE_MUX_FP
		mux_fp_on = 1;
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
