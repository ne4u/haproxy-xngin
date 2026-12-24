/* The connection to the agent.
 *
 * One applet per thread and group of agents keeps one connection open and
 * multiplexes all of that thread's XNAP streams over it. The applet's stream
 * uses the group's backend, so connecting, TLS, health checks, name resolution
 * and load balancing are HAProxy's own. When an agent fails a stream, a second
 * connection goes to another one for the retry, and closes when unused.
 */
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <haproxy/api.h>
#include <haproxy/applet.h>
#include <haproxy/backend.h>
#include <haproxy/clock.h>
#include <haproxy/connection.h>
#include <haproxy/dynbuf.h>
#include <haproxy/fd.h>
#include <haproxy/filters.h>
#include <haproxy/frontend.h>
#include <haproxy/global.h>
#include <haproxy/log.h>
#include <haproxy/proxy.h>
#include <haproxy/sc_strm.h>
#include <haproxy/server.h>
#include <haproxy/stconn.h>
#include <haproxy/stream.h>
#include <haproxy/task.h>
#include <haproxy/tools.h>
#include <haproxy/version.h>

#include "xngin.h"

#define HELLO_TIMEOUT   5000    /* ms for the agent to answer our hello */
#define HOUSEKEEPING    1000    /* ms between looks at an idle connection */
#define MAX_STREAMS     4096
#define ALT_IDLE        10000   /* ms after which an unused second connection closes */
#define TAP_QUEUE       (4U << 20) /* unsent bytes at which copies stop */
#define BATCH           32      /* frames kept back to go out together */
#define DIRECT_MIN      8192    /* bytes from which they skip the buffers */

struct xngin_conn {
	struct xngin_group *grp;
	struct appctx *appctx;
	struct eb_root streams;         /* XS_OPEN, XS_STREAM */
	struct list waiters;            /* XS_CONN */
	struct xbuf out, in;
	size_t out_pos;                 /* sent part of <out> */
	uint64_t next_sid;
	uint64_t max_streams;
	uint64_t caps;                  /* what both sides can do */
	unsigned int nb_streams;
	size_t max_frame;
	int hello_exp;
	int seen;                       /* when the agent was last heard of */
	struct server *want;            /* connect to this one; only until it does */
	char agent[128];                /* "<backend>/<server>", once a stream went there */
	int used;                       /* when a stream last came or went */
	unsigned int ctl_sec, ctl_nb;   /* CONTROL frames in the current second */
	unsigned int ready:1;           /* AGENT_HELLO received */
	unsigned int closing:1;         /* takes no new stream */
	unsigned int broken:1;          /* protocol error or no memory */
	unsigned int alt:1;             /* the second one */
};

static struct applet xngin_applet;

#define CAPS_DEFAULT 0          /* of an agent that does not say */
#define OUR_CAPS (XNAP_CAP_BODY | XNAP_CAP_ASYNC | XNAP_CAP_VCACHE | XNAP_CAP_RESP | XNAP_CAP_PUSH)

static void xs_wake(struct xngin_xstream *xs, enum xngin_xs state)
{
	xs->state = state;
	if (state != XS_STREAM)
		xs->conn = NULL;
	if (!xs->detached)
		task_wakeup(xs->strm->task, TASK_WOKEN_MSG);
	else if (xs->landed)
		xs->landed(xs);
}

/* the agent of <c>, once HAProxy has chosen it */
static struct server *conn_srv(const struct xngin_conn *c)
{
	return objt_server(appctx_strm(c->appctx)->target);
}

/* no new stream may use <c> from now on */
static void conn_detach(struct xngin_conn *c)
{
	if (c->ready && !c->closing)
		GRP_DEC(c->grp, conns);
	c->closing = 1;
	if (c->grp->conns[tid].main == c)
		c->grp->conns[tid].main = NULL;
	if (c->grp->conns[tid].alt == c)
		c->grp->conns[tid].alt = NULL;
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

/* What one message sends in one go, see xngin_batch(). The payloads are still
 * where they came from.
 */
static THREAD_LOCAL struct {
	struct xngin_conn *conn;        /* NULL: every frame goes on at once */
	unsigned int nb;
	size_t bytes;
	struct {
		uint8_t head[XNAP_FRAME_HEAD_MAX];
		size_t n;
		struct xstr payload;
	} frames[BATCH];
} batch;

/* The agent's connection, if what is written to its socket now comes right
 * behind all that was sent before: nothing encrypts or shapes it, and nothing
 * waits in HAProxy but in the applet's own buffers. Nor may HAProxy be waiting to
 * take more out of those: it would go on trying when it finds them empty.
 */
static struct connection *direct_conn(const struct xngin_conn *c)
{
	const struct stream *s = appctx_strm(c->appctx);
	struct stconn *sc = s->scb;
	struct connection *conn = sc_conn(sc);

	if (!c->ready || c->broken || !conn || sc->state != SC_ST_EST || HAS_FILTERS(s) ||
	    (sc->flags & (SC_FL_ERROR | SC_FL_SHUT_WANTED | SC_FL_SHUT_DONE)) ||
	    (sc->wait_event.events & SUB_RETRY_SEND) || c_data(&s->req) || sc_ep_have_ff_data(sc) ||
	    sc_ep_test(sc, SE_FL_ERROR | SE_FL_ERR_PENDING | SE_FL_EOS) ||
	    (s->scf->flags & (SC_FL_WONT_READ | SC_FL_NEED_BUFF | SC_FL_NEED_ROOM)) ||
	    sc_ep_test(s->scf, SE_FL_RCV_MORE | SE_FL_WANT_ROOM))
		return NULL;
	if (conn->xprt != xprt_get(XPRT_RAW) || !conn->mux || strcmp(conn->mux->name, "PASS") != 0 ||
	    (conn->flags & (CO_FL_ERROR | CO_FL_SOCK_WR_SH | CO_FL_WAIT_XPRT | CO_FL_FDLESS)) ||
	    !conn_ctrl_ready(conn) || !fd_send_ready(conn->handle.fd))
		return NULL;
	return conn;
}

/* takes up to <n> bytes off <len>; returns how many */
static size_t take(size_t *n, size_t len)
{
	len = MIN(*n, len);
	*n -= len;
	return len;
}

/* Writes the batch to the socket from where it is, behind what the applet still
 * has. What the socket does not take is queued. Returns 0 when it cannot be
 * done that way, and nothing was.
 */
static int batch_direct(struct xngin_conn *c)
{
	struct connection *conn = direct_conn(c);
	struct buffer *buf = &c->appctx->outbuf;
	struct stream *s = appctx_strm(c->appctx);
	struct iovec iov[3 + 2 * BATCH];
	struct msghdr msg = { .msg_iov = iov };
	size_t first, n, len;
	unsigned int i;
	ssize_t ret;

	if (!conn)
		return 0;
	if (b_data(buf)) {
		first = b_contig_data(buf, 0);
		iov[msg.msg_iovlen++] = (struct iovec){ b_head(buf), first };
		if (first < b_data(buf))
			iov[msg.msg_iovlen++] = (struct iovec){ b_orig(buf), b_data(buf) - first };
	}
	if (c->out.n > c->out_pos)
		iov[msg.msg_iovlen++] = (struct iovec){ c->out.p + c->out_pos, c->out.n - c->out_pos };
	for (i = 0; i < batch.nb; i++) {
		iov[msg.msg_iovlen++] = (struct iovec){ batch.frames[i].head, batch.frames[i].n };
		if (batch.frames[i].payload.n)
			iov[msg.msg_iovlen++] = (struct iovec){ (char *)batch.frames[i].payload.p,
			                                        batch.frames[i].payload.n };
	}

	do
		ret = sendmsg(conn->handle.fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
	while (ret < 0 && errno == EINTR);
	if (ret <= 0) {
		if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			fd_cant_send(conn->handle.fd);
		return 0;                       /* an error shows again on the usual way */
	}
	n = ret;
	increment_send_rate(n, 0);
	s->scf->bytes_in += n;
	s->scb->bytes_out += n;
	sc_ep_report_send_activity(s->scb);

	b_del(buf, take(&n, b_data(buf)));
	c->out_pos += take(&n, c->out.n - c->out_pos);
	if (c->out_pos == c->out.n)
		c->out_pos = c->out.n = 0;
	for (i = 0; i < batch.nb; i++) {
		len = take(&n, batch.frames[i].n);
		xbuf_put(&c->out, batch.frames[i].head + len, batch.frames[i].n - len);
		len = take(&n, batch.frames[i].payload.n);
		xbuf_put(&c->out, batch.frames[i].payload.p + len, batch.frames[i].payload.n - len);
	}
	if (c->out.err)
		c->broken = 1;
	if (c->out.n)
		fd_cant_send(conn->handle.fd);
	/* the applet has nothing to do, unless its timeout has to start */
	if (b_data(buf) || c->out.n || c->broken || se_fl_test(c->appctx->sedesc, SE_FL_EXP_NO_DATA))
		appctx_wakeup(c->appctx);
	return 1;
}

/* a frame on its usual way, through the applet */
static void conn_queue(struct xngin_conn *c, const uint8_t *head, size_t n, struct xstr payload)
{
	/* with nothing queued ahead of it, a frame goes where the applet would put it */
	struct buffer *buf = c->out.n ? NULL : applet_get_outbuf(c->appctx);

	if (buf && b_room(buf) >= n + payload.n) {
		b_putblk(buf, (const char *)head, n);
		if (payload.n)
			b_putblk(buf, payload.p, payload.n);
	}
	else {
		/* reclaim the sent part when its room is needed and worth the copy */
		if (c->out.size - c->out.n < n + payload.n && c->out_pos && c->out_pos >= c->out.n / 2) {
			memmove(c->out.p, c->out.p + c->out_pos, c->out.n - c->out_pos);
			c->out.n -= c->out_pos;
			c->out_pos = 0;
		}
		/* all or nothing: a part of a frame would desync the connection */
		if (xbuf_room(&c->out, n + payload.n)) {
			xbuf_put(&c->out, head, n);
			xbuf_put(&c->out, payload.p, payload.n);
		}
		else
			c->broken = 1;
	}
	appctx_wakeup(c->appctx);
}

static void batch_flush(void)
{
	unsigned int i;

	if (batch.nb && (batch.bytes < DIRECT_MIN || !batch_direct(batch.conn)))
		for (i = 0; i < batch.nb; i++)
			conn_queue(batch.conn, batch.frames[i].head, batch.frames[i].n, batch.frames[i].payload);
	batch.nb = 0;
	batch.bytes = 0;
}

static void conn_put(struct xngin_conn *c, uint8_t type, uint32_t flags,
                     uint64_t sid, uint64_t fid, struct xstr payload)
{
	uint8_t head[XNAP_FRAME_HEAD_MAX];

	if (c != batch.conn) {
		conn_queue(c, head, xnap_frame_head(head, type, flags, sid, fid, payload.n), payload);
		return;
	}
	if (batch.nb == BATCH)
		batch_flush();
	batch.frames[batch.nb].n = xnap_frame_head(batch.frames[batch.nb].head, type, flags, sid, fid, payload.n);
	batch.frames[batch.nb].payload = payload;
	batch.bytes += payload.n;
	batch.nb++;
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
	             OUR_CAPS);
	if (kv.err)
		c->broken = 1;
	else
		conn_put(c, XNAP_ENGINE_HELLO, 0, 0, 0, xstr2(kv.p, kv.n));
	xbuf_free(&kv);
}

static int conn_agent_hello(struct xngin_conn *c, struct xstr in)
{
	struct xngin_xstream *xs, *back;
	uint64_t nb = 0;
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
		if (xstr_eq(name, "capabilities"))
			c->caps = v.u & OUR_CAPS;
	}
	if (ret < 0)
		return 0;

	c->ready = 1;
	if (!c->closing)
		GRP_INC(c->grp, conns);
	list_for_each_entry_safe(xs, back, &c->waiters, wait) {
		if (nb++ < c->max_streams) {
			task_wakeup(xs->strm->task, TASK_WOKEN_MSG);
			continue;
		}
		LIST_DEL_INIT(&xs->wait);
		xs_wake(xs, XS_FAILED);
	}
	return 1;
}

/* the agent is done with <xs>, or we are with the agent */
static void stream_end(struct xngin_conn *c, struct xngin_xstream *xs, enum xngin_xs state)
{
	eb64_delete(&xs->node);
	c->nb_streams--;
	c->used = now_ms;
	xs_wake(xs, state);
}

static void stream_drop(struct xngin_conn *c, struct xngin_xstream *xs)
{
	conn_put(c, XNAP_ABORT, 0, xs->node.key, xs->fid++, xstr2(NULL, 0));
	stream_end(c, xs, XS_FAILED);
}

static void stream_verdict(struct xngin_conn *c, struct xngin_xstream *xs, struct xstr payload)
{
	struct xnap_verdict v;

	if (xs->state == XS_STREAM) {
		stream_drop(c, xs);            /* one is all it may send */
		return;
	}
	xs->rtt_us = (now_mono_time() - xs->sent_at) / 1000;
	xbuf_put(&xs->verdict, payload.p, payload.n);
	if (xs->verdict.err)
		stream_end(c, xs, XS_FAILED);
	else if (!xs->detached && xnap_verdict_get(payload, &v) >= 0 && v.body_stream &&
	         (v.action == XNAP_ACT_ALLOW || v.action == XNAP_ACT_DENY)) {
		xs->committed = v.action;
		xs->progress = 1;
		xs_wake(xs, XS_STREAM);
	}
	else
		stream_end(c, xs, XS_VERDICT);
}

static void stream_body(struct xngin_conn *c, struct xngin_xstream *xs, const struct xnap_frame *f)
{
	if (xs->state != XS_STREAM)
		return;
	if (f->payload.n > xs->page_max - xs->page.n) {
		send_log(c->grp->log, LOG_WARNING, "xngin: body streamed by agent %s is over its limit\n",
		         c->grp->name);
		stream_drop(c, xs);
		return;
	}
	xbuf_put(&xs->page, f->payload.p, f->payload.n);
	if (xs->page.err)
		stream_drop(c, xs);
	else if (f->flags & XNAP_F_LAST)
		stream_end(c, xs, XS_VERDICT);
	else {
		xs->progress = 1;
		xs_wake(xs, XS_STREAM);
	}
}

/* returns 0 when the connection must be closed */
static int conn_frame(struct xngin_conn *c, const struct xnap_frame *f)
{
	struct xngin_xstream *xs;
	struct eb64_node *node;

	if (!c->ready && f->type == XNAP_CONTROL)
		return 1;
	if (!c->ready && f->type != XNAP_AGENT_HELLO)
		return 0;

	switch (f->type) {
	case XNAP_AGENT_HELLO:
		return conn_agent_hello(c, f->payload);

	case XNAP_VERDICT:
	case XNAP_BODY:
	case XNAP_ABORT:
		node = eb64_lookup(&c->streams, f->sid);
		if (!node)
			return 1;       /* crossed our own ABORT */
		xs = container_of(node, struct xngin_xstream, node);
		if (f->type == XNAP_VERDICT)
			stream_verdict(c, xs, f->payload);
		else if (f->type == XNAP_BODY)
			stream_body(c, xs, f);
		else
			stream_end(c, xs, XS_FAILED);
		return 1;

	case XNAP_PING:
		conn_put(c, XNAP_PONG, 0, f->sid, f->fid, f->payload);
		return 1;

	case XNAP_CONTROL:
		if (c->ctl_sec != now_ms / 1000) {
			c->ctl_sec = now_ms / 1000;
			c->ctl_nb = 0;
		}
		if (c->grp->control_rate && c->ctl_nb++ >= c->grp->control_rate)
			xngin_group_drop(c->grp, "over 'control-rate='");
		else
			xngin_group_control(c->grp, f->payload);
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
			send_log(c->grp->log, LOG_ERR, "xngin: protocol error from agent %s, closing\n",
			         c->grp->name);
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
	struct buffer *buf, large = BUF_NULL;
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
			c->seen = now_ms;
			conn_parse(c);
		}
		else
			c->broken = 1;
	}

	/* the frames received before the close were handled above */
	if (appctx_sc(appctx)->flags & SC_FL_SHUT_DONE)
		c->broken = 1;

	if (!c->broken && !c->ready && tick_is_expired(c->hello_exp, now_ms)) {
		send_log(c->grp->log, LOG_ERR, "xngin: no hello from agent %s\n", c->grp->name);
		c->broken = 1;
	}

	/* Streams can be open and silent for good reasons: a slow upload, a
	 * copied response that takes its time. An agent that lives answers this,
	 * so that the backend's "timeout server" only finds the others.
	 */
	if (!c->broken && c->ready && c->nb_streams &&
	    tick_is_expired(tick_add(c->seen, HOUSEKEEPING), now_ms)) {
		conn_put(c, XNAP_PING, 0, 0, 0, xstr2(NULL, 0));
		c->seen = now_ms;
	}

	n = c->out.n - c->out_pos;
	if (!c->broken && n) {
		buf = applet_get_outbuf(appctx);
		if (buf) {
			/* a long queue goes out in larger steps, when there are large buffers */
			if (n > b_size(buf) && !b_data(buf) && global.tune.bufsize_large && b_alloc_large(&large)) {
				b_free(buf);
				*buf = large;
			}
			n = MIN(n, b_room(buf));
			c->out_pos += b_putblk(buf, c->out.p + c->out_pos, n);
			if (c->out_pos == c->out.n)
				c->out_pos = c->out.n = 0;
		}
		if (c->out.n)
			applet_have_more_data(appctx);
	}

	if (!c->nb_streams && LIST_ISEMPTY(&c->waiters) &&
	    (stopping || (c->alt && tick_is_expired(tick_add(c->used, ALT_IDLE), now_ms))))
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

	if (appctx_finalize_startup(appctx, c->grp->fe, &BUF_NULL) == -1)
		return -1;
	s = appctx_strm(appctx);
	if (!stream_set_backend(s, c->grp->be))
		return -1;
	if (c->want) {
		s->flags |= SF_DIRECT | SF_ASSIGNED;
		stream_set_srv_target(s, c->want);
		c->want = NULL;
	}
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

/* the default, but for a large buffer, which goes as it is */
static size_t xngin_rcv_buf(struct appctx *appctx, struct buffer *buf, size_t count, unsigned int flags)
{
	struct buffer tmp = *buf;

	if (!b_is_large(&appctx->outbuf) || b_data(buf))
		return appctx_raw_rcv_buf(appctx, buf, count, flags);
	*buf = appctx->outbuf;
	appctx->outbuf = tmp;
	return b_data(buf);
}

static struct applet xngin_applet = {
	.obj_type = OBJ_TYPE_APPLET,
	.flags = APPLET_FL_NEW_API,
	.name = "<XNGIN>",
	.fct = xngin_applet_fct,
	.init = xngin_applet_init,
	.rcv_buf = xngin_rcv_buf,
	.snd_buf = appctx_raw_snd_buf,
	.release = xngin_applet_release,
	.destroy = xngin_applet_destroy,
};

/* <want>: a server, for a second connection; NULL: the backend chooses */
static struct xngin_conn *agent_conn_new(struct xngin_group *grp, struct server *want)
{
	struct xngin_conn *c = calloc(1, sizeof(*c));
	struct appctx *appctx;

	if (!c)
		return NULL;
	c->grp = grp;
	c->want = want;
	c->alt = want != NULL;
	c->used = now_ms;
	c->streams = EB_ROOT;
	c->next_sid = 1;
	c->max_frame = XNAP_MAX_FRAME;
	c->max_streams = MAX_STREAMS;
	c->caps = CAPS_DEFAULT;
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
	if (c->alt)
		grp->conns[tid].alt = c;
	else
		grp->conns[tid].main = c;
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

/* an agent other than <bad> that takes connections, or NULL */
static struct server *other_server(struct xngin_group *grp, const void *bad)
{
	struct server *srv, *best = NULL;
	int backup, seen = 0;

	for (backup = 0; backup < 2 && !best; backup++)
		list_for_each_entry(srv, &grp->be->servers, el_px)
			if (srv != bad && srv_currently_usable(srv) &&
			    !!(srv->flags & SRV_F_BACKUP) == backup && ha_random32() % ++seen == 0)
				best = srv;
	return best;
}

/* where to send a stream that <bad> failed: elsewhere, if there is another */
static struct xngin_conn *retry_conn(struct xngin_group *grp, const void *bad)
{
	struct xngin_conn *c = grp->conns[tid].alt;
	struct server *srv;

	if (c && conn_srv(c) != bad)
		return c;
	if (c)
		conn_detach(c);
	c = grp->conns[tid].main;
	if (c && conn_srv(c) && conn_srv(c) != bad)
		return c;
	srv = other_server(grp, bad);
	return srv ? agent_conn_new(grp, srv) : c ? c : agent_conn_new(grp, NULL);
}

static void xs_attach(struct xngin_xstream *xs, struct xngin_conn *c, struct stream *s)
{
	xs->strm = s;
	xs->conn = c;
	xs->state = XS_CONN;
	LIST_APPEND(&c->waiters, &xs->wait);
	c->used = now_ms;
}

/* Attaches <xs> to this thread's agent connection, opened when there is none.
 * The stream's task is woken when the connection becomes ready or fails.
 * <retry>: preferably not to the agent it was sent to before.
 */
int xngin_xs_connect(struct xngin_group *grp, struct xngin_xstream *xs, struct stream *s, int retry)
{
	struct xngin_conn *c = grp->conns[tid].main;

	if (retry)
		c = retry_conn(grp, xs->srv);
	else if (!c)
		c = agent_conn_new(grp, NULL);
	if (!c || (c->ready && c->nb_streams >= c->max_streams)) {
		xs->state = XS_FAILED;
		return 0;
	}
	xs_attach(xs, c, s);
	return 1;
}

/* For a copy nobody waits for: only over a connection that is there and has
 * room, and never so many that requests go without.
 */
int xngin_xs_tap(struct xngin_group *grp, struct xngin_xstream *xs, struct stream *s)
{
	const uint64_t need = XNAP_CAP_RESP | XNAP_CAP_ASYNC | XNAP_CAP_BODY;
	struct xngin_conn *c = grp->conns[tid].main;

	if (!c)
		agent_conn_new(grp, NULL);
	if (!c || !c->ready || (c->caps & need) != need || c->nb_streams >= c->max_streams / 2)
		return 0;
	xs->detached = 1;
	xs_attach(xs, c, s);
	return !xngin_xs_congested(xs);
}

/* For a request that does not wait: over a connection that is there. Without
 * one it opens one, for the next. <landed> is called when the stream has ended.
 */
int xngin_xs_async(struct xngin_group *grp, struct xngin_xstream *xs, struct stream *s,
                   void (*landed)(struct xngin_xstream *), void *owner)
{
	struct xngin_conn *c = grp->conns[tid].main;

	if (!c)
		agent_conn_new(grp, NULL);
	if (!c || !c->ready || !(c->caps & XNAP_CAP_ASYNC) || c->nb_streams >= c->max_streams ||
	    c->out.n - c->out_pos > TAP_QUEUE)
		return 0;
	xs->detached = 1;
	xs->landed = landed;
	xs->owner = owner;
	xs_attach(xs, c, s);
	return 1;
}

static struct task *xs_expired(struct task *t, void *context, unsigned int state)
{
	struct xngin_xstream *xs = context;

	if (!tick_is_expired(t->expire, now_ms))
		return t;
	xs->timer = NULL;
	task_destroy(t);
	if (xs->state == XS_OPEN) {
		xs->error = "timeout";
		xngin_xs_close(xs);
		if (xs->landed)
			xs->landed(xs);
	}
	return NULL;
}

/* gives the agent <ms> for the verdict of an asynchronous stream */
int xngin_xs_expire(struct xngin_xstream *xs, unsigned int ms)
{
	xs->timer = task_new_here();
	if (!xs->timer)
		return 0;
	xs->timer->process = xs_expired;
	xs->timer->context = xs;
	xs->timer->expire = tick_add(now_ms, ms);
	task_queue(xs->timer);
	return 1;
}

int xngin_xs_ready(const struct xngin_xstream *xs)
{
	return xs->conn && xs->conn->ready;
}

/* only once the connection is ready */
int xngin_xs_can(const struct xngin_xstream *xs, unsigned int caps)
{
	return (xs->conn->caps & caps) == caps;
}

/* the agent reads slower than we send */
int xngin_xs_congested(const struct xngin_xstream *xs)
{
	return xs->conn->out.n - xs->conn->out_pos > TAP_QUEUE;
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
		xs->srv = conn_srv(c);
		xs->sent_at = now_mono_time();
		if (!c->agent[0])
			snprintf(c->agent, sizeof(c->agent), "%s/%s", c->grp->name,
			         xs->srv ? ((const struct server *)xs->srv)->id : "-");
		memcpy(xs->agent, c->agent, sizeof(xs->agent));
	}
	conn_put(c, type, flags, xs->node.key, xs->fid++, payload);
	return !c->broken;
}

/* The frames sent from here to xngin_batch_end() go out together, large ones
 * without a copy: their payloads have to stay until then.
 */
void xngin_batch(const struct xngin_xstream *xs)
{
	if (batch.conn != xs->conn)
		xngin_batch_end();
	batch.conn = xs->conn;
}

void xngin_batch_end(void)
{
	batch_flush();
	batch.conn = NULL;
}

static void xs_close(struct xngin_xstream *xs, int abort)
{
	struct xngin_conn *c = xs->conn;

	if (xs->state == XS_CONN)
		LIST_DEL_INIT(&xs->wait);
	else if (xs->state == XS_OPEN || xs->state == XS_STREAM) {
		eb64_delete(&xs->node);
		c->nb_streams--;
		c->used = now_ms;
		if (abort)
			conn_put(c, XNAP_ABORT, 0, xs->node.key, xs->fid++, xstr2(NULL, 0));
	}
	xs->conn = NULL;
	xs->state = XS_CLOSED;
}

/* Done with <xs>, whatever its state; an open stream gets an ABORT. */
void xngin_xs_close(struct xngin_xstream *xs)
{
	xs_close(xs, 1);
}

/* Same after LAST, when the verdict does not matter: the agent may go on. */
void xngin_xs_done(struct xngin_xstream *xs)
{
	xs_close(xs, 0);
}

/* a closed <xs> becomes one that was never used; it still knows its agent */
void xngin_xs_reset(struct xngin_xstream *xs)
{
	if (xs->timer) {
		task_destroy(xs->timer);
		xs->timer = NULL;
	}
	xs->state = XS_IDLE;
	xs->fid = 0;
	xs->verdict.n = xs->page.n = 0;
	xs->committed = xs->progress = xs->detached = 0;
	xs->landed = NULL;
	xs->error = NULL;
}

void xngin_xs_free(struct xngin_xstream *xs)
{
	xngin_xs_close(xs);
	xngin_xs_reset(xs);
	xbuf_free(&xs->verdict);
	xbuf_free(&xs->page);
}
