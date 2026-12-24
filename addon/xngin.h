/* Shared between the filter, the agent connection and the TLS part. */
#ifndef XNGIN_XNGIN_H
#define XNGIN_XNGIN_H

#include <haproxy/api.h>
#include <haproxy/list-t.h>
#include <haproxy/proxy-t.h>
#include <haproxy/stream-t.h>
#include <haproxy/connection-t.h>
#include <import/eb64tree.h>

#include "xnap.h"

struct xngin_conn;

struct xngin_conf {
	char *be_name;                  /* "agent <backend>" */
	struct proxy *px;               /* proxy the filter is declared in */
	struct proxy *be;               /* agent backend */
	struct proxy *fe;               /* internal frontend of our applets */
	unsigned int timeout;           /* longest wait for a verdict, in ms */
	unsigned int res_max;           /* most body bytes held, per response */
	int fail_open;                  /* no verdict: pass instead of 503 */
	int hold;                       /* inspect responses */
	int oversize_fail;              /* response over res_max: fail policy */
	int tls_inspect;                /* JA4 and its bans */
	struct xngin_conn *conns[MAX_THREADS];
};

enum xngin_xs {
	XS_IDLE = 0,
	XS_CONN,        /* waiting for the agent connection to be ready */
	XS_OPEN,        /* NOTIFY sent, waiting for the verdict */
	XS_VERDICT,     /* <verdict> holds the payload */
	XS_FAILED,      /* connection lost, ABORT, nothing to connect to */
	XS_CLOSED,      /* dealt with */
};

/* One XNAP stream. Lives on the thread of its HAProxy stream, as does the
 * connection it uses: nothing here is shared between threads.
 */
struct xngin_xstream {
	enum xngin_xs state;
	struct stream *strm;
	struct xngin_conn *conn;        /* set in XS_CONN and XS_OPEN */
	struct list wait;               /* XS_CONN: in conn->waiters */
	struct eb64_node node;          /* XS_OPEN: in conn->streams, by sid */
	uint64_t fid;                   /* next frame id */
	struct xbuf verdict;
};

/* conn.c */
struct proxy *xngin_conn_proxy(const char *id, char **err);
int  xngin_xs_connect(struct xngin_conf *conf, struct xngin_xstream *xs, struct stream *s);
int  xngin_xs_ready(const struct xngin_xstream *xs);
size_t xngin_xs_max_payload(const struct xngin_xstream *xs);
int  xngin_xs_send(struct xngin_xstream *xs, uint8_t type, uint32_t flags, struct xstr payload);
void xngin_xs_close(struct xngin_xstream *xs);

/* tls.c */
int  xngin_tls_check(struct xngin_conf *conf, char **err);
int  xngin_tls_enable(struct xngin_conf *conf, char **err);
const char *xngin_tls_ja4(struct connection *conn);
struct xstr xngin_tls_hello(struct connection *conn);
void xngin_ja4_ban(struct xstr ja4, unsigned int ttl);

#endif
