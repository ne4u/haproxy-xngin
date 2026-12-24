/* The connection to the agent.
 *
 * One applet per thread and filter declaration keeps one connection open and
 * multiplexes all of that thread's XNAP streams over it. The applet's stream
 * uses the configured backend, so connecting, TLS, health checks, name
 * resolution and load balancing are HAProxy's own.
 */
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/applet.h>
#include <haproxy/frontend.h>
#include <haproxy/global.h>
#include <haproxy/log.h>
#include <haproxy/proxy.h>
#include <haproxy/sc_strm.h>
#include <haproxy/stconn.h>
#include <haproxy/stream.h>
#include <haproxy/task.h>
#include <haproxy/tools.h>
#include <haproxy/version.h>

#include "xngin.h"

#define HELLO_TIMEOUT   5000    /* ms for the agent to answer our hello */
#define HOUSEKEEPING    1000    /* ms between looks at an idle connection */
#define MAX_STREAMS     4096

struct xngin_conn {
	struct xngin_conf *conf;
	struct appctx *appctx;
	struct eb_root streams;         /* XS_OPEN */
	struct list waiters;            /* XS_CONN */
	struct xbuf out, in;
	size_t out_pos;                 /* sent part of <out> */
	uint64_t next_sid;
	uint64_t max_streams;
	unsigned int nb_streams;
	size_t max_frame;
	int hello_exp;
	unsigned int ready:1;           /* AGENT_HELLO received */
	unsigned int closing:1;         /* takes no new stream */
	unsigned int broken:1;          /* protocol error or no memory */
};

static struct applet xngin_applet;

static void xs_wake(struct xngin_xstream *xs, enum xngin_xs state)
{
	xs->state = state;
	xs->conn = NULL;
	task_wakeup(xs->strm->task, TASK_WOKEN_MSG);
}

/* no new stream may use <c> from now on */
static void conn_detach(struct xngin_conn *c)
{
	c->closing = 1;
	if (c->conf->conns[tid] == c)
		c->conf->conns[tid] = NULL;
}

static void conn_fail_streams(struct xngin_conn *c)
{
	struct xngin_xstream *xs, *back;
	struct eb64_node *node;

	list_for_each_entry_safe(xs, back, &c->waiters, wait) {
		LIST_DEL_INIT(&xs->wait);
		xs_wake(xs, XS_FAILED);
	}
	while ((node = eb64_first(&c->streams))) {
		xs = container_of(node, struct xngin_xstream, node);
		eb64_delete(node);
		xs_wake(xs, XS_FAILED);
	}
	c->nb_streams = 0;
}

static void conn_put(struct xngin_conn *c, uint8_t type, uint32_t flags,
                     uint64_t sid, uint64_t fid, struct xstr payload)
{
	/* reclaim the sent part once it is worth the copy */
	if (c->out_pos && c->out_pos >= c->out.n / 2) {
		memmove(c->out.p, c->out.p + c->out_pos, c->out.n - c->out_pos);
		c->out.n -= c->out_pos;
		c->out_pos = 0;
	}
	xnap_frame_put(&c->out, type, flags, sid, fid, payload);
	if (c->out.err)
		c->broken = 1;
	appctx_wakeup(c->appctx);
}

static void conn_hello(struct xngin_conn *c)
{
	char engine_id[64];
	struct xbuf kv = { 0 };

	snprintf(engine_id, sizeof(engine_id), "haproxy/%s", haproxy_version);
	xnap_kv_uint(&kv, "version", XNAP_T_UINT64, XNAP_VERSION);
	xnap_kv_uint(&kv, "max-frame-size", XNAP_T_UINT64, XNAP_MAX_FRAME);
	xnap_kv_uint(&kv, "max-streams", XNAP_T_UINT64, MAX_STREAMS);
	xnap_kv_str(&kv, "engine-id", xstr2(engine_id, strlen(engine_id)));
	xnap_kv_uint(&kv, "capabilities", XNAP_T_UINT64,
	             XNAP_CAP_BODY | XNAP_CAP_RESP | XNAP_CAP_PUSH);
	if (kv.err)
		c->broken = 1;
	else
		conn_put(c, XNAP_ENGINE_HELLO, 0, 0, 0, xstr2(kv.p, kv.n));
	xbuf_free(&kv);
}

static int conn_agent_hello(struct xngin_conn *c, struct xstr in)
{
	struct xngin_xstream *xs, *back;
	struct xstr name;
	struct xval v;
	int ret;

	if (c->ready)
		return 0;
	while ((ret = xnap_kv_next(&in, &name, &v)) > 0) {
		if (v.type != XNAP_T_UINT64 && v.type != XNAP_T_UINT32)
			continue;
		if (xstr_eq(name, "version") && v.u != XNAP_VERSION)
			return 0;
		if (xstr_eq(name, "max-frame-size")) {
			if (v.u < XNAP_MIN_FRAME)
				return 0;
			c->max_frame = MIN(v.u, XNAP_MAX_FRAME);
		}
		if (xstr_eq(name, "max-streams"))
			c->max_streams = MIN(v.u, MAX_STREAMS);
	}
	if (ret < 0)
		return 0;

	c->ready = 1;
	list_for_each_entry_safe(xs, back, &c->waiters, wait)
		task_wakeup(xs->strm->task, TASK_WOKEN_MSG);
	return 1;
}

static void conn_control(struct xstr in)
{
	struct xstr name, op = { 0 }, ja4 = { 0 };
	uint64_t ttl = 300;
	struct xval v;
	int ret;

	while ((ret = xnap_kv_next(&in, &name, &v)) > 0) {
		if (v.type == XNAP_T_STR && xstr_eq(name, "op"))
			op = v.s;
		else if (v.type == XNAP_T_STR && xstr_eq(name, "ja4"))
			ja4 = v.s;
		else if ((v.type == XNAP_T_UINT32 || v.type == XNAP_T_UINT64) &&
		         xstr_eq(name, "ttl"))
			ttl = v.u;
	}
	if (ret == 0 && xstr_eq(op, "ban-ja4") && ja4.n)
		xngin_ja4_ban(ja4, MIN(ttl, 86400));
}

/* returns 0 when the connection must be closed */
static int conn_frame(struct xngin_conn *c, const struct xnap_frame *f)
{
	struct xngin_xstream *xs;
	struct eb64_node *node;

	if (!c->ready && f->type != XNAP_AGENT_HELLO)
		return 0;

	switch (f->type) {
	case XNAP_AGENT_HELLO:
		return conn_agent_hello(c, f->payload);

	case XNAP_VERDICT:
	case XNAP_ABORT:
		node = eb64_lookup(&c->streams, f->sid);
		if (!node)
			return 1;       /* crossed our own ABORT */
		xs = container_of(node, struct xngin_xstream, node);
		eb64_delete(node);
		c->nb_streams--;
		if (f->type == XNAP_VERDICT)
			xbuf_put(&xs->verdict, f->payload.p, f->payload.n);
		xs_wake(xs, f->type == XNAP_VERDICT && !xs->verdict.err ?
		        XS_VERDICT : XS_FAILED);
		return 1;

	case XNAP_PING:
		conn_put(c, XNAP_PONG, 0, f->sid, f->fid, f->payload);
		return 1;

	case XNAP_CONTROL:
		conn_control(f->payload);
		return 1;

	case XNAP_DISCON:
		conn_detach(c);
		return 1;

	default:
		return 1;
	}
}

static void conn_parse(struct xngin_conn *c)
{
	struct xnap_frame f;
	size_t pos = 0, used;
	int ret = 0;

	while (!c->broken && pos < c->in.n) {
		ret = xnap_frame_get(c->in.p + pos, c->in.n - pos, XNAP_MAX_FRAME, &f, &used);
		if (ret == 0)
			break;
		if (ret < 0 || !conn_frame(c, &f)) {
			send_log(c->conf->px, LOG_ERR, "xngin: protocol error from agent %s, closing\n",
			         c->conf->be->id);
			c->broken = 1;
			break;
		}
		pos += used;
	}
	memmove(c->in.p, c->in.p + pos, c->in.n - pos);
	c->in.n -= pos;
}

static void xngin_applet_fct(struct appctx *appctx)
{
	struct xngin_conn *c = appctx->svcctx;
	struct buffer *buf;
	size_t n;

	if (applet_fl_test(appctx, APPCTX_FL_EOS | APPCTX_FL_ERROR)) {
		applet_reset_input(appctx);
		return;
	}

	buf = applet_get_inbuf(appctx);
	if (buf && b_data(buf)) {
		n = b_data(buf);
		if (xbuf_room(&c->in, n)) {
			b_getblk(buf, c->in.p + c->in.n, n, 0);
			c->in.n += n;
			applet_skip_input(appctx, n);
			conn_parse(c);
		}
		else
			c->broken = 1;
	}

	/* the frames received before the close were handled above */
	if (appctx_sc(appctx)->flags & SC_FL_SHUT_DONE)
		c->broken = 1;

	if (!c->broken && !c->ready && tick_is_expired(c->hello_exp, now_ms)) {
		send_log(c->conf->px, LOG_ERR, "xngin: no hello from agent %s\n", c->conf->be->id);
		c->broken = 1;
	}

	n = c->out.n - c->out_pos;
	if (!c->broken && n) {
		buf = applet_get_outbuf(appctx);
		if (buf) {
			n = MIN(n, b_room(buf));
			c->out_pos += b_putblk(buf, c->out.p + c->out_pos, n);
			if (c->out_pos == c->out.n)
				c->out_pos = c->out.n = 0;
		}
		if (c->out.n)
			applet_have_more_data(appctx);
	}

	if (stopping && !c->nb_streams && LIST_ISEMPTY(&c->waiters))
		conn_detach(c);
	if (c->broken ||
	    (c->closing && !c->nb_streams && !c->out.n && LIST_ISEMPTY(&c->waiters))) {
		conn_detach(c);
		conn_fail_streams(c);
		if (c->broken)
			applet_set_error(appctx);
		applet_set_eos(appctx);
		return;
	}

	/* an idle connection is fine: only a due verdict may time out */
	if (c->nb_streams || !c->ready)
		applet_expect_data(appctx);
	else
		applet_expect_no_data(appctx);
	appctx->t->expire = tick_add(now_ms, HOUSEKEEPING);
}

static int xngin_applet_init(struct appctx *appctx)
{
	struct xngin_conn *c = appctx->svcctx;
	struct stream *s;

	if (appctx_finalize_startup(appctx, c->conf->fe, &BUF_NULL) == -1)
		return -1;
	s = appctx_strm(appctx);
	if (!stream_set_backend(s, c->conf->be))
		return -1;
	s->do_log = NULL;
	s->uniq_id = 0;
	/* an agent that closes is gone: there is no half-closed state */
	s->scb->flags |= SC_FL_RCV_ONCE | SC_FL_NOHALF;
	s->scf->flags |= SC_FL_NOHALF;
	applet_need_more_data(appctx);
	return 0;
}

/* the connection is gone, or going */
static void xngin_applet_release(struct appctx *appctx)
{
	struct xngin_conn *c = appctx->svcctx;

	conn_detach(c);
	conn_fail_streams(c);
}

static void xngin_applet_destroy(struct appctx *appctx)
{
	struct xngin_conn *c = appctx->svcctx;

	if (!c)
		return;
	conn_detach(c);
	conn_fail_streams(c);
	xbuf_free(&c->in);
	xbuf_free(&c->out);
	free(c);
}

static struct applet xngin_applet = {
	.obj_type = OBJ_TYPE_APPLET,
	.flags = APPLET_FL_NEW_API,
	.name = "<XNGIN>",
	.fct = xngin_applet_fct,
	.init = xngin_applet_init,
	.rcv_buf = appctx_raw_rcv_buf,
	.snd_buf = appctx_raw_snd_buf,
	.release = xngin_applet_release,
	.destroy = xngin_applet_destroy,
};

static struct xngin_conn *agent_conn_new(struct xngin_conf *conf)
{
	struct xngin_conn *c = calloc(1, sizeof(*c));
	struct appctx *appctx;

	if (!c)
		return NULL;
	c->conf = conf;
	c->streams = EB_ROOT;
	c->next_sid = 1;
	c->max_frame = XNAP_MAX_FRAME;
	c->max_streams = MAX_STREAMS;
	c->hello_exp = tick_add(now_ms, HELLO_TIMEOUT);
	LIST_INIT(&c->waiters);

	appctx = appctx_new_here(&xngin_applet, NULL);
	if (!appctx) {
		free(c);
		return NULL;
	}
	appctx->svcctx = c;
	c->appctx = appctx;
	if (appctx_init(appctx) == -1) {
		appctx_free_on_early_error(appctx);     /* frees <c> */
		return NULL;
	}
	conf->conns[tid] = c;
	conn_hello(c);
	return c;
}

/* The internal frontend our applets' sessions belong to. */
struct proxy *xngin_conn_proxy(const char *id, char **err)
{
	struct proxy *fe = alloc_new_proxy(id, PR_CAP_FE | PR_CAP_INT, err);

	if (!fe)
		return NULL;
	fe->mode = PR_MODE_TCP;
	fe->maxconn = 0;
	fe->options2 |= PR_O2_INDEPSTR;
	fe->conn_retries = CONN_RETRIES;
	fe->accept = frontend_accept;
	fe->timeout.client = TICK_ETERNITY;
	fe->fe_req_ana = AN_REQ_SWITCHING_RULES;
	LIST_INIT(&fe->servers);
	if (proxy_init_per_thr(fe)) {
		memprintf(err, "out of memory");
		proxy_drop(fe);
		return NULL;
	}
	return fe;
}

/* Attaches <xs> to this thread's agent connection, opened when there is none.
 * The stream's task is woken when the connection becomes ready or fails.
 */
int xngin_xs_connect(struct xngin_conf *conf, struct xngin_xstream *xs, struct stream *s)
{
	struct xngin_conn *c = conf->conns[tid];

	xs->strm = s;
	if (!c)
		c = agent_conn_new(conf);
	if (!c || (c->ready && c->nb_streams >= c->max_streams)) {
		xs->state = XS_FAILED;
		return 0;
	}
	xs->conn = c;
	xs->state = XS_CONN;
	LIST_APPEND(&c->waiters, &xs->wait);
	return 1;
}

int xngin_xs_ready(const struct xngin_xstream *xs)
{
	return xs->conn && xs->conn->ready;
}

size_t xngin_xs_max_payload(const struct xngin_xstream *xs)
{
	return xs->conn->max_frame - XNAP_FRAME_HDR_MAX;
}

int xngin_xs_send(struct xngin_xstream *xs, uint8_t type, uint32_t flags, struct xstr payload)
{
	struct xngin_conn *c = xs->conn;

	if (xs->state == XS_CONN) {
		LIST_DEL_INIT(&xs->wait);
		xs->node.key = c->next_sid;
		c->next_sid += 2;
		eb64_insert(&c->streams, &xs->node);
		c->nb_streams++;
		xs->fid = 0;
		xs->state = XS_OPEN;
	}
	conn_put(c, type, flags, xs->node.key, xs->fid++, payload);
	return !c->broken;
}

/* Done with <xs>, whatever its state; an open stream gets an ABORT. */
void xngin_xs_close(struct xngin_xstream *xs)
{
	struct xngin_conn *c = xs->conn;

	if (xs->state == XS_CONN)
		LIST_DEL_INIT(&xs->wait);
	else if (xs->state == XS_OPEN) {
		eb64_delete(&xs->node);
		c->nb_streams--;
		conn_put(c, XNAP_ABORT, 0, xs->node.key, xs->fid++, xstr2(NULL, 0));
	}
	xs->conn = NULL;
	xs->state = XS_CLOSED;
}
