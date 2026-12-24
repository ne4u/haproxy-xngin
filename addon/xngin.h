/* Shared between the parts of the filter. */
#ifndef XNGIN_XNGIN_H
#define XNGIN_XNGIN_H

#include <haproxy/api.h>
#include <haproxy/counters.h>
#include <haproxy/list-t.h>
#include <haproxy/log-t.h>
#include <haproxy/proxy-t.h>
#include <haproxy/stats-t.h>
#include <haproxy/stream-t.h>
#include <haproxy/task-t.h>
#include <haproxy/connection-t.h>
#include <import/eb64tree.h>

#include "xnap.h"

#define XNGIN_MAX_STEPS 16

struct xngin_conn;

/* what "show stat" and the Prometheus exporter say of a backend of agents */
struct xngin_counters {
	long long conns;                /* open and ready now */
	long long requests, responses;  /* NOTIFYs sent, but for async steps and taps */
	long long async;                /* those of async steps */
	long long allowed, denied, redirected;
	long long timeouts, lost, retries;
	long long shed;                 /* async steps that found no room */
	long long head_oversize;
	long long tap_sent, tap_dropped, tap_trunc_cap, tap_trunc_queue, tap_trunc_timeout;
	long long cache_hits, cache_misses;
	long long control, control_dropped;
};

/* The agents of one backend. Shared by all filters that name it, as is what
 * the agents push: bans, and servers taken down.
 */
struct xngin_group {
	struct list list;
	char *name;
	struct proxy *be;
	struct proxy *fe;               /* internal frontend of our applets */
	struct proxy *log;              /* where to log: the first proxy that names it */
	int refs;
	char *peers;                    /* backends it may take servers down in: "a,b" */
	unsigned int control_rate;      /* CONTROL frames a second and connection; 0: any */
	unsigned int last_drop;         /* when a dropped CONTROL was last logged */
	struct {
		struct xngin_conn *main;
		struct xngin_conn *alt; /* to another server, opened for a retry */
	} conns[MAX_THREADS];
};

extern struct list xngin_groups;
extern struct stats_module xngin_stats_module;

#define GRP_COUNTERS(grp) \
	((struct xngin_counters *)EXTRA_COUNTERS_GET((grp)->be->extra_counters_be, &xngin_stats_module))
#define GRP_INC(grp, what) _HA_ATOMIC_INC(&GRP_COUNTERS(grp)->what)
#define GRP_DEC(grp, what) _HA_ATOMIC_DEC(&GRP_COUNTERS(grp)->what)

/* one agent asked, and what to do when it does not answer */
struct xngin_step {
	struct xngin_group *grp;
	unsigned int timeout;           /* longest wait for a verdict, in ms */
	int fail_open;                  /* no verdict: pass instead of 503 */
	int async;                      /* do not wait */
	int own_timeout, own_fail;      /* not those of the filter */
};

/* "var <name> <format>": sent to the agent with every NOTIFY */
struct xngin_var {
	struct list list;
	char *name;
	struct lf_expr fmt;
};

enum xngin_oversize_head { HEAD_DENY = 0, HEAD_PASS, HEAD_TRIM };
enum xngin_range { RANGE_STRIP = 0, RANGE_PASS, RANGE_FAIL };

struct xngin_conf {
	struct proxy *px;               /* proxy the filter is declared in */
	struct xngin_step steps[XNGIN_MAX_STEPS];
	int nb_steps;
	struct xngin_step res;          /* asked about responses */
	unsigned int timeout;           /* default of the steps */
	int fail_open;                  /* likewise */
	unsigned int req_max;           /* most body bytes held, per request */
	unsigned int res_max;           /* same, per response */
	int req_hold;                   /* inspect request bodies */
	int req_pass;                   /* one over req_max: prefix, not 413 */
	int res_hold;                   /* inspect responses */
	int res_tap;                    /* copy them to the agent instead */
	int oversize_fail;              /* response over res_max: fail policy */
	enum xngin_oversize_head head;
	enum xngin_range range;
	char *types;                    /* media types of the responses inspected */
	struct xnap_filter hdrs;        /* headers the agents may see */
	int tls_inspect;                /* JA4 and its bans */
	int tcp_inspect;                /* JA4T */
	int ja4h_inspect;               /* JA4H */
	int ja4h_h3_host;               /* over HTTP/3 as Angie makes it */
	int h2_inspect;                 /* HTTP/2 and HTTP/3 fingerprints */
	char *tls_deny;                 /* JA4s refused in the handshake: "a,b" */
	int has_cache_key;
	struct lf_expr cache_key;
	struct list vars;               /* struct xngin_var */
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
	int detached;                   /* nobody waits for the verdict */
	void (*landed)(struct xngin_xstream *xs); /* of a detached one: it ended */
	struct task *timer;             /* likewise: ends it */
	void *owner;
	const void *srv;                /* the agent it was sent to; only to compare */
	char agent[128];                /* its name */
	uint64_t sent_at;               /* the NOTIFY, in ns */
	unsigned int rtt_us;            /* from there to the verdict */
	const char *error;              /* of a detached one: why it has no verdict */
};

/* conn.c */
struct proxy *xngin_conn_proxy(const char *id, char **err);
int  xngin_xs_connect(struct xngin_group *grp, struct xngin_xstream *xs, struct stream *s, int retry);
int  xngin_xs_tap(struct xngin_group *grp, struct xngin_xstream *xs, struct stream *s);
int  xngin_xs_async(struct xngin_group *grp, struct xngin_xstream *xs, struct stream *s,
                    void (*landed)(struct xngin_xstream *), void *owner);
int  xngin_xs_expire(struct xngin_xstream *xs, unsigned int ms);
int  xngin_xs_ready(const struct xngin_xstream *xs);
int  xngin_xs_can(const struct xngin_xstream *xs, unsigned int caps);
int  xngin_xs_congested(const struct xngin_xstream *xs);
size_t xngin_xs_max_payload(const struct xngin_xstream *xs);
int  xngin_xs_send(struct xngin_xstream *xs, uint8_t type, uint32_t flags, struct xstr payload);
void xngin_batch(const struct xngin_xstream *xs);
void xngin_batch_end(void);
void xngin_xs_close(struct xngin_xstream *xs);
void xngin_xs_done(struct xngin_xstream *xs);
void xngin_xs_reset(struct xngin_xstream *xs);
void xngin_xs_free(struct xngin_xstream *xs);

/* group.c */
struct xngin_group *xngin_group_get(const char *name, struct proxy *px);
void xngin_group_put(struct xngin_group *grp);
int  xngin_group_add_peers(struct xngin_group *grp, const char *names);
int  xngin_group_check(struct xngin_group *grp, char **err);
int  xngin_group_init(struct xngin_group *grp, char **err);
void xngin_group_control(struct xngin_group *grp, struct xstr payload);
void xngin_group_drop(struct xngin_group *grp, const char *why);

/* ban.c */
enum xngin_ban_kind { XNGIN_BAN_IP, XNGIN_BAN_JA4 };

void xngin_ban(const struct xngin_group *grp, enum xngin_ban_kind kind, struct xstr key, unsigned int ttl);
void xngin_ban_ip(const struct xngin_group *grp, const void *addr, int v6, unsigned int ttl);
int  xngin_banned(const struct xngin_group *grp, enum xngin_ban_kind kind, const char *key);
int  xngin_ip_banned(const struct xngin_group *grp, const struct sockaddr_storage *ss);

/* cache.c */
void xngin_cache_room(unsigned int size);
void xngin_cache_put(const struct xngin_group *grp, struct xstr key, struct xstr verdict,
                     struct xstr page, uint64_t ttl);
int  xngin_cache_get(const struct xngin_group *grp, struct xstr key, struct xbuf *verdict,
                     struct xbuf *page);
void xngin_cache_drop(const struct xngin_group *grp, struct xstr key);

/* client.c */
int  xngin_client_check(struct xngin_conf *conf, char **err);
void xngin_client_put(struct xbuf *b, const struct xngin_conf *conf, struct stream *s,
                      struct xstr headers, int slim);

/* tls.c */
struct xngin_hello {
	char ja4[XNGIN_JA4_LEN + 1];    /* empty: it did not parse */
	char ja4one[XNGIN_JA4_LEN + 1];
	int quic;
	int shown;                      /* the agents get it: not only for "tls-deny" */
	int64_t since;                  /* when it came, in us */
	int64_t rtt;                    /* in us, once the handshake is done; or -1 */
	size_t len;
	uint8_t raw[VAR_ARRAY];
};

int  xngin_tls_check(struct xngin_conf *conf, char **err);
int  xngin_tls_enable(struct xngin_conf *conf, char **err);
const struct xngin_hello *xngin_tls_hello(struct connection *conn);

/* filter.c */
int  xngin_vars_init(char **err);

/* config.c */
extern const char *xngin_id;
extern struct flt_ops xngin_ops;
int  xngin_conf_init(struct proxy *px, struct flt_conf *fconf);
int  xngin_conf_check(struct proxy *px, struct flt_conf *fconf);
void xngin_conf_deinit(struct proxy *px, struct flt_conf *fconf);
int  xngin_same_hold(const struct xngin_conf *a, const struct xngin_conf *b);

#endif
