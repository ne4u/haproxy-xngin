/* Shared between the filter, the agent connection and the TLS part. */
#ifndef XNGIN_XNGIN_H
#define XNGIN_XNGIN_H

#include <haproxy/api.h>
#include <haproxy/list-t.h>
#include <haproxy/log-t.h>
#include <haproxy/proxy-t.h>
#include <haproxy/stream-t.h>
#include <haproxy/connection-t.h>
#include <import/eb64tree.h>

#include "xnap.h"

struct xngin_conn;

/* "var <name> <format>": sent to the agent with every NOTIFY */
struct xngin_var {
	struct list list;
	char *name;
	struct lf_expr fmt;
};

struct xngin_conf {
	char *be_name;                  /* "agent <backend>" */
	struct proxy *px;               /* proxy the filter is declared in */
	struct proxy *be;               /* agent backend */
	struct proxy *fe;               /* internal frontend of our applets */
	unsigned int timeout;           /* longest wait for a verdict, in ms */
	unsigned int req_max;           /* most body bytes held, per request */
	unsigned int res_max;           /* same, per response */
	int fail_open;                  /* no verdict: pass instead of 503 */
	int req_hold;                   /* inspect request bodies */
	int req_pass;                   /* one over req_max: prefix, not 413 */
	int res_hold;                   /* inspect responses */
	int res_tap;                    /* copy them to the agent instead */
	int oversize_fail;              /* response over res_max: fail policy */
	int tls_inspect;                /* JA4 and its bans */
	int tcp_inspect;                /* JA4T */
	int ja4h_inspect;               /* JA4H */
	int h2_inspect;                 /* HTTP/2 and HTTP/3 fingerprints */
	struct list vars;               /* struct xngin_var */
	struct xngin_conn *conns[MAX_THREADS];
};

enum xngin_xs {
	XS_IDLE = 0,
	XS_CONN,        /* waiting for the agent connection to be ready */
	XS_OPEN,        /* NOTIFY sent, waiting for the verdict */
	XS_STREAM,      /* <verdict> is there, its body-stream not yet complete */
	XS_VERDICT,     /* <verdict> holds the payload, <page> what was streamed */
	XS_FAILED,      /* connection lost, ABORT, nothing to connect to */
	XS_CLOSED,      /* dealt with */
};

/* One XNAP stream. Lives on the thread of its HAProxy stream, as does the
 * connection it uses: nothing here is shared between threads.
 */
struct xngin_xstream {
	enum xngin_xs state;
	struct stream *strm;
	struct xngin_conn *conn;        /* set in XS_CONN, XS_OPEN, XS_STREAM */
	struct list wait;               /* XS_CONN: in conn->waiters */
	struct eb64_node node;          /* XS_OPEN, XS_STREAM: in conn->streams, by sid */
	uint64_t fid;                   /* next frame id */
	struct xbuf verdict;
	struct xbuf page;               /* BODY frames from the agent */
	size_t page_max;                /* most bytes accepted into it */
	int committed;                  /* XNAP_ACT_* of a body-stream verdict, or 0 */
	int progress;                   /* something arrived; for the timeout */
	int tap;                        /* nobody waits for the verdict */
};

/* conn.c */
struct proxy *xngin_conn_proxy(const char *id, char **err);
int  xngin_xs_connect(struct xngin_conf *conf, struct xngin_xstream *xs, struct stream *s);
int  xngin_xs_tap(struct xngin_conf *conf, struct xngin_xstream *xs, struct stream *s);
int  xngin_xs_ready(const struct xngin_xstream *xs);
int  xngin_xs_can(const struct xngin_xstream *xs, unsigned int caps);
int  xngin_xs_congested(const struct xngin_xstream *xs);
size_t xngin_xs_max_payload(const struct xngin_xstream *xs);
int  xngin_xs_send(struct xngin_xstream *xs, uint8_t type, uint32_t flags, struct xstr payload);
void xngin_xs_close(struct xngin_xstream *xs);
void xngin_xs_done(struct xngin_xstream *xs);

/* ban.c */
enum xngin_ban_kind { XNGIN_BAN_IP, XNGIN_BAN_JA4 };

void xngin_ban(enum xngin_ban_kind kind, struct xstr key, unsigned int ttl);
void xngin_ban_ip(const void *addr, int v6, unsigned int ttl);
int  xngin_banned(enum xngin_ban_kind kind, const char *key);
int  xngin_ip_banned(const struct sockaddr_storage *ss);

/* client.c */
int  xngin_client_check(struct xngin_conf *conf, char **err);
void xngin_client_put(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                      struct xstr headers);

/* tls.c */
int  xngin_tls_check(struct xngin_conf *conf, char **err);
int  xngin_tls_enable(struct xngin_conf *conf, char **err);
const char *xngin_tls_ja4(struct connection *conn);
struct xstr xngin_tls_hello(struct connection *conn);

#endif
