/* The groups of agents, one per backend of agents: their counters, and what an
 * agent may tell HAProxy unasked (CONTROL): ban a client, forget a verdict,
 * take a server out of rotation and put it back.
 */
#include <arpa/inet.h>
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/log.h>
#include <haproxy/proxy.h>
#include <haproxy/server.h>
#include <haproxy/stats.h>
#include <haproxy/task.h>
#include <haproxy/thread.h>
#include <haproxy/ticks.h>
#include <haproxy/tools.h>

#include "xngin.h"

#define MAX_TTL         86400   /* s, of bans and marks */
#define BAN_TTL         300     /* when the agent does not say */
#define MARK_TTL        30
#define MAX_MARKS       1024

struct list xngin_groups = LIST_HEAD_INIT(xngin_groups);

/************************** counters **************************/

static const struct {
	struct stat_col col;
	size_t off;
	int gauge;
} columns[] = {
#define COL(field, text, is_gauge) \
	{ { .name = "xngin_" #field, .desc = text }, offsetof(struct xngin_counters, field), is_gauge }
	COL(conns,             "Current number of connections to agents that are ready", 1),
	COL(requests,          "Total number of requests sent to an agent for a verdict", 0),
	COL(responses,         "Total number of responses sent to an agent for a verdict", 0),
	COL(async,             "Total number of requests sent to an agent without waiting for it", 0),
	COL(allowed,           "Total number of allow verdicts", 0),
	COL(denied,            "Total number of deny verdicts", 0),
	COL(redirected,        "Total number of redirect verdicts", 0),
	COL(timeouts,          "Total number of verdicts that did not come in time", 0),
	COL(lost,              "Total number of verdicts lost with their connection, or given up by the agent", 0),
	COL(retries,           "Total number of requests and responses sent a second time", 0),
	COL(shed,              "Total number of asynchronous requests not sent for lack of room", 0),
	COL(head_oversize,     "Total number of request heads over the agent's frame size", 0),
	COL(tap_sent,          "Total number of responses copied to an agent", 0),
	COL(tap_dropped,       "Total number of responses not copied for lack of room", 0),
	COL(tap_trunc_cap,     "Total number of copies cut at response-body-max", 0),
	COL(tap_trunc_queue,   "Total number of copies cut because the agent read too slowly", 0),
	COL(tap_trunc_timeout, "Total number of copies cut because the response took too long", 0),
	COL(cache_hits,        "Total number of verdicts taken from the cache", 0),
	COL(cache_misses,      "Total number of verdicts not found in the cache", 0),
	COL(control,           "Total number of operations pushed by agents and applied", 0),
	COL(control_dropped,   "Total number of operations pushed by agents and dropped", 0),
#undef COL
};
#define NB_COLUMNS (sizeof(columns) / sizeof(columns[0]))

static struct stat_col cols[NB_COLUMNS];
static struct xngin_counters no_counts;

static int fill_stats(struct stats_module *mod, struct extra_counters *ctr,
                      struct field *stats, unsigned int *selected)
{
	unsigned int i = selected ? *selected : 0;
	struct xngin_counters *c;
	long long *v, sum;

	for (; i < NB_COLUMNS; i++) {
		sum = 0;
		if (ctr) {
			c = EXTRA_COUNTERS_BASE(ctr, mod);
			v = (long long *)((char *)c + columns[i].off);
			sum = EXTRA_COUNTERS_AGGR(ctr, *v);
		}
		stats[i] = mkf_u64(columns[i].gauge ? FN_GAUGE : FN_COUNTER, sum);
		if (selected)
			break;
	}
	return 1;
}

struct stats_module xngin_stats_module = {
	.name          = "xngin",
	.fill_stats    = fill_stats,
	.stats         = cols,
	.stats_count   = NB_COLUMNS,
	.counters      = &no_counts,
	.counters_size = sizeof(no_counts),
	.domain_flags  = MK_STATS_PROXY_DOMAIN(STATS_PX_CAP_BE),
	.clearable     = 0,             /* one of them says how many there are now */
};

static void register_stats(void)
{
	size_t i;

	for (i = 0; i < NB_COLUMNS; i++)
		cols[i] = columns[i].col;
	stats_register_module(&xngin_stats_module);
}

INITCALL0(STG_REGISTER, register_stats);

/************************** groups **************************/

struct xngin_group *xngin_group_get(const char *name, struct proxy *px)
{
	struct xngin_group *grp;

	list_for_each_entry(grp, &xngin_groups, list) {
		if (strcmp(grp->name, name) == 0) {
			grp->refs++;
			return grp;
		}
	}
	grp = calloc(1, sizeof(*grp));
	if (!grp || !(grp->name = strdup(name))) {
		free(grp);
		return NULL;
	}
	grp->refs = 1;
	grp->log = px;
	LIST_APPEND(&xngin_groups, &grp->list);
	return grp;
}

void xngin_group_put(struct xngin_group *grp)
{
	if (!grp || --grp->refs)
		return;
	LIST_DELETE(&grp->list);
	if (grp->fe)
		proxy_drop(grp->fe);
	free(grp->peers);
	free(grp->name);
	free(grp);
}

/* <names>: "be1+be2" */
int xngin_group_add_peers(struct xngin_group *grp, const char *names)
{
	char *p, *all = NULL;

	memprintf(&all, "%s%s%s", grp->peers ? grp->peers : "", grp->peers ? "+" : "", names);
	if (!all)
		return 0;
	for (p = all; *p; p++)
		if (*p == ',')
			*p = '+';
	free(grp->peers);
	grp->peers = all;
	return 1;
}

/* finds <name> in the group's peers; names of proxies are case sensitive */
static int is_peer(const struct xngin_group *grp, struct xstr name)
{
	const char *p = grp->peers, *e;

	while (p && *p) {
		e = p + strcspn(p, "+");
		if ((size_t)(e - p) == name.n && memcmp(p, name.p, name.n) == 0)
			return 1;
		p = *e ? e + 1 : e;
	}
	return 0;
}

int xngin_group_check(struct xngin_group *grp, char **err)
{
	const char *p, *e;
	char name[256];

	grp->be = proxy_be_by_name(grp->name);
	if (!grp->be) {
		memprintf(err, "no backend named '%s'", grp->name);
		return 0;
	}
	if (grp->be->mode != PR_MODE_TCP) {
		memprintf(err, "backend '%s' must use 'mode tcp'", grp->name);
		return 0;
	}
	for (p = grp->peers; p && *p; p = *e ? e + 1 : e) {
		e = p + strcspn(p, "+");
		snprintf(name, sizeof(name), "%.*s", (int)(e - p), p);
		if (!proxy_be_by_name(name)) {
			memprintf(err, "no backend named '%s' for 'peers='", name);
			return 0;
		}
	}
	return 1;
}

/* An operation that is not applied: counted, and logged once a second. */
void xngin_group_drop(struct xngin_group *grp, const char *why)
{
	unsigned int last = _HA_ATOMIC_LOAD(&grp->last_drop), now_s = MAX(now_ms / 1000, 1);

	GRP_INC(grp, control_dropped);
	if (last != now_s && _HA_ATOMIC_CAS(&grp->last_drop, &last, now_s))
		send_log(grp->log, LOG_WARNING, "xngin: operation pushed by agent %s dropped: %s\n",
		         grp->name, why);
}

/************************** servers taken down **************************/

/* One (backend, server) pair as the agent named it, and the servers that this
 * took down. Kept by name: servers and backends may be deleted meanwhile.
 */
struct mark {
	struct list list;
	int expire;
	char *be;
	char *srv;                      /* the agent's spelling */
	char **ids;
	int nb_ids;
};

static struct list marks = LIST_HEAD_INIT(marks);
static int nb_marks;
static struct task *marks_task;
__decl_spinlock(marks_lock);

/* the server's name, or its address or host name with the port */
static int srv_is(const struct server *srv, const char *name)
{
	char addr[INET6_ADDRSTRLEN], txt[INET6_ADDRSTRLEN + 16];
	const char *colon;
	int family;

	if (strcmp(srv->id, name) == 0)
		return 1;
	colon = strrchr(name, ':');
	if (!colon || atoi(colon + 1) != (int)srv->svc_port)
		return 0;
	if (srv->hostname && strlen(srv->hostname) == (size_t)(colon - name) &&
	    strncasecmp(srv->hostname, name, colon - name) == 0)
		return 1;
	family = addr_to_str(&srv->addr, addr, sizeof(addr));
	if (family != AF_INET && family != AF_INET6)
		return 0;
	snprintf(txt, sizeof(txt), family == AF_INET6 ? "[%s]:%u" : "%s:%u", addr, srv->svc_port);
	return strcmp(txt, name) == 0;
}

static int mark_has(const struct mark *m, const char *id)
{
	int i;

	for (i = 0; i < m->nb_ids; i++)
		if (strcmp(m->ids[i], id) == 0)
			return 1;
	return 0;
}

static int is_marked(const char *be, const char *id)
{
	struct mark *m;

	list_for_each_entry(m, &marks, list)
		if (strcmp(m->be, be) == 0 && mark_has(m, id))
			return 1;
	return 0;
}

static void mark_free(struct mark *m)
{
	int i;

	for (i = 0; i < m->nb_ids; i++)
		free(m->ids[i]);
	free(m->ids);
	free(m->be);
	free(m->srv);
	free(m);
}

static int mark_add_id(struct mark *m, const char *id)
{
	char **ids;

	if (mark_has(m, id))
		return 1;
	ids = realloc(m->ids, (m->nb_ids + 1) * sizeof(*ids));
	if (!ids)
		return 0;
	m->ids = ids;
	ids[m->nb_ids] = strdup(id);
	if (!ids[m->nb_ids])
		return 0;
	m->nb_ids++;
	return 1;
}

/* forgets <m>; its servers come back unless another mark names them */
static void mark_lift(struct mark *m)
{
	struct proxy *px = proxy_be_by_name(m->be);
	struct server *srv;
	int i;

	LIST_DELETE(&m->list);
	nb_marks--;
	for (i = 0; px && i < m->nb_ids; i++) {
		srv = server_find_by_name(px, m->ids[i]);
		if (!srv || is_marked(m->be, m->ids[i]))
			continue;
		HA_SPIN_LOCK(SERVER_LOCK, &srv->lock);
		srv_clr_admin_flag(srv, SRV_ADMF_FMAINT);
		HA_SPIN_UNLOCK(SERVER_LOCK, &srv->lock);
	}
	mark_free(m);
}

static struct task *marks_expire(struct task *t, void *context, unsigned int state)
{
	struct mark *m, *back;

	HA_SPIN_LOCK(OTHER_LOCK, &marks_lock);
	list_for_each_entry_safe(m, back, &marks, list)
		if (tick_is_expired(m->expire, now_ms))
			mark_lift(m);
	t->expire = LIST_ISEMPTY(&marks) ? TICK_ETERNITY : tick_add(now_ms, 1000);
	HA_SPIN_UNLOCK(OTHER_LOCK, &marks_lock);
	return t;
}

/* Returns why it was dropped, or NULL. */
static const char *peer_down(struct proxy *px, const char *name, unsigned int ttl)
{
	const char *why = "no such server in that backend";
	struct mark *m, *new = NULL, *o;
	struct server *srv;
	int expire = tick_add(now_ms, ttl * 1000), ok, isnew = 0;

	new = calloc(1, sizeof(*new));
	if (!new || !(new->be = strdup(px->id)) || !(new->srv = strdup(name))) {
		if (new)
			mark_free(new);
		return "out of memory";
	}
	HA_SPIN_LOCK(OTHER_LOCK, &marks_lock);
	m = new;
	list_for_each_entry(o, &marks, list)
		if (strcmp(o->be, px->id) == 0 && strcmp(o->srv, name) == 0)
			m = o;
	isnew = m == new;
	if (isnew && nb_marks >= MAX_MARKS) {
		why = "too many servers are down already";
		goto out;
	}
	list_for_each_entry(srv, &px->servers, el_px) {
		HA_SPIN_LOCK(SERVER_LOCK, &srv->lock);
		ok = srv_is(srv, name);
		if (ok && (srv->next_admin & SRV_ADMF_MAINT) && !is_marked(px->id, srv->id)) {
			/* not ours to bring back later */
			ok = 0;
			why = "the server is down in the configuration, or by hand";
		}
		if (ok && !ttl)
			why = NULL;
		else if (ok && mark_add_id(m, srv->id)) {
			srv_set_admin_flag(srv, SRV_ADMF_FMAINT, SRV_ADM_STCHGC_NONE);
			why = NULL;
		}
		HA_SPIN_UNLOCK(SERVER_LOCK, &srv->lock);
		if (!why && !ttl)
			break;
	}
	if (m->nb_ids && ttl) {
		why = NULL;
		if (isnew) {
			m->expire = expire;
			LIST_APPEND(&marks, &m->list);
			nb_marks++;
			new = NULL;
			task_schedule(marks_task, tick_add(now_ms, 1000));
		}
		else if (tick_is_lt(m->expire, expire))
			m->expire = expire;
	}
 out:
	HA_SPIN_UNLOCK(OTHER_LOCK, &marks_lock);
	if (new)
		mark_free(new);
	return why;
}

static void peer_up(struct proxy *px, const char *name)
{
	struct mark *m, *back;
	struct server *srv;
	int named;

	HA_SPIN_LOCK(OTHER_LOCK, &marks_lock);
	list_for_each_entry(srv, &px->servers, el_px) {
		HA_SPIN_LOCK(SERVER_LOCK, &srv->lock);
		named = srv_is(srv, name);
		HA_SPIN_UNLOCK(SERVER_LOCK, &srv->lock);
		if (!named)
			continue;
		list_for_each_entry_safe(m, back, &marks, list)
			if (strcmp(m->be, px->id) == 0 && mark_has(m, srv->id))
				mark_lift(m);
	}
	HA_SPIN_UNLOCK(OTHER_LOCK, &marks_lock);
}

/* what the running process needs */
int xngin_group_init(struct xngin_group *grp, char **err)
{
	if (grp->peers && !marks_task) {
		marks_task = task_new_anywhere();
		if (!marks_task) {
			memprintf(err, "out of memory");
			return 0;
		}
		marks_task->process = marks_expire;
		marks_task->expire = TICK_ETERNITY;
	}
	if (!grp->fe)
		grp->fe = xngin_conn_proxy("<XNGIN>", err);
	return grp->fe != NULL;
}

/************************** CONTROL **************************/

/* the address of a ban: binary, or as text */
static int ban_ip(const struct xngin_group *grp, struct xval v, unsigned int ttl)
{
	char txt[INET6_ADDRSTRLEN];
	uint8_t ip[16];

	if (v.type == XNAP_T_IPV4 || v.type == XNAP_T_IPV6) {
		xngin_ban_ip(grp, v.s.p, v.type == XNAP_T_IPV6, ttl);
		return 1;
	}
	if (v.type != XNAP_T_STR || !v.s.n || v.s.n >= sizeof(txt))
		return 0;
	memcpy(txt, v.s.p, v.s.n);
	txt[v.s.n] = 0;
	if (strlen(txt) != v.s.n)
		return 0;
	if (inet_pton(AF_INET, txt, ip) == 1)
		xngin_ban_ip(grp, ip, 0, ttl);
	else if (inet_pton(AF_INET6, txt, ip) == 1)
		xngin_ban_ip(grp, ip, 1, ttl);
	else
		return 0;
	return 1;
}

static const char *peer_op(struct xngin_group *grp, int down, struct xstr be, struct xstr srv,
                           unsigned int ttl)
{
	char name[256], id[256];
	struct proxy *px;

	if (!be.n || be.n >= sizeof(id) || !srv.n || srv.n >= sizeof(name) ||
	    memchr(be.p, 0, be.n) || memchr(srv.p, 0, srv.n))
		return "malformed peer operation";
	if (!is_peer(grp, be))
		return "peer operation on a backend that 'peers=' does not list";
	memcpy(id, be.p, be.n);
	id[be.n] = 0;
	memcpy(name, srv.p, srv.n);
	name[srv.n] = 0;
	px = proxy_be_by_name(id);
	if (!px)
		return "no such backend";
	if (down)
		return peer_down(px, name, ttl);
	peer_up(px, name);
	return NULL;
}

void xngin_group_control(struct xngin_group *grp, struct xstr in)
{
	struct xstr name, op = { 0 }, ja4 = { 0 }, key = { 0 }, be = { 0 }, srv = { 0 };
	const char *why = NULL;
	struct xval v, ip = { 0 };
	int64_t ttl = -1;
	int ret, str;

	while ((ret = xnap_kv_next(&in, &name, &v)) > 0) {
		if (v.type > XNAP_T_STRLIST)
			continue;               /* of a later version */
		str = v.type == XNAP_T_STR || v.type == XNAP_T_BIN;
		if (v.type == XNAP_T_STR && xstr_eq(name, "op"))
			op = v.s;
		else if (v.type == XNAP_T_STR && xstr_eq(name, "ja4"))
			ja4 = v.s;
		else if (str && xstr_eq(name, "key"))
			key = v.s;
		else if (str && xstr_eq(name, "upstream"))
			be = v.s;
		else if (str && xstr_eq(name, "server"))
			srv = v.s;
		else if (xstr_eq(name, "ip"))
			ip = v;
		else if (xstr_eq(name, "ttl")) {
			if (v.type != XNAP_T_UINT32 && v.type != XNAP_T_UINT64)
				why = "malformed ttl";
			else
				ttl = MIN(v.u, MAX_TTL);
		}
	}
	if (ret < 0)
		why = "malformed operation";
	else if (xstr_eq(op, "peer-up"))
		why = peer_op(grp, 0, be, srv, 0);
	else if (xstr_eq(op, "cache-drop")) {
		why = NULL;
		xngin_cache_drop(grp, key);
	}
	else if (why)
		;
	else if (xstr_eq(op, "ban-ja4")) {
		if (!ja4.n || ja4.n > 256)
			why = "malformed ja4";
		else
			xngin_ban(grp, XNGIN_BAN_JA4, ja4, ttl < 0 ? BAN_TTL : ttl);
	}
	else if (xstr_eq(op, "ban-ip")) {
		if (!ban_ip(grp, ip, ttl < 0 ? BAN_TTL : ttl))
			why = "malformed ip";
	}
	else if (xstr_eq(op, "peer-down"))
		why = peer_op(grp, 1, be, srv, ttl < 0 ? MARK_TTL : ttl);
	else
		why = "unknown operation";

	if (why)
		xngin_group_drop(grp, why);
	else
		GRP_INC(grp, control);
}
