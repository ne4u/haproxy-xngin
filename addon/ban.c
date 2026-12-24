/* Client addresses and JA4s the agents banned. Kept per process, but a ban
 * only counts where the group of agents that sent it is asked.
 */
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/task.h>
#include <haproxy/thread.h>
#include <haproxy/ticks.h>
#include <haproxy/tools.h>
#include <import/eb32tree.h>
#include <import/ebsttree.h>

#include "xngin.h"

#define MAX_BANS        10000   /* of each kind */
#define MAX_KEY         256

struct ban {
	struct eb32_node exp;           /* by the tick it ends at */
	struct ebmb_node node;          /* must be last: the key follows */
};

static struct {
	struct eb_root root, exp;
	unsigned int nb;
} stores[] = {
	[XNGIN_BAN_IP]  = { EB_ROOT_UNIQUE, EB_ROOT, 0 },
	[XNGIN_BAN_JA4] = { EB_ROOT_UNIQUE, EB_ROOT, 0 },
};
__decl_rwlock(bans_lock);

static void ban_del(enum xngin_ban_kind kind, struct ban *b)
{
	eb32_delete(&b->exp);
	ebmb_delete(&b->node);
	free(b);
	_HA_ATOMIC_DEC(&stores[kind].nb);
}

/* the one that ends first; ticks wrap */
static struct ban *ban_first(enum xngin_ban_kind kind)
{
	struct eb32_node *node = eb32_lookup_ge(&stores[kind].exp, now_ms - TIMER_LOOK_BACK);

	if (!node)
		node = eb32_first(&stores[kind].exp);
	return node ? container_of(node, struct ban, exp) : NULL;
}

/* the group's name cannot contain the separator */
static int make_key(const struct xngin_group *grp, struct xstr key, struct xbuf *out)
{
	xbuf_put(out, grp->name, strlen(grp->name));
	xbuf_put(out, "\n", 1);
	xbuf_put(out, key.p, key.n);
	xbuf_put(out, "", 1);
	return !out->err;
}

/* Bans <key> for <ttl> seconds. A ban there is gets longer, never shorter; 0
 * changes nothing.
 */
void xngin_ban(const struct xngin_group *grp, enum xngin_ban_kind kind, struct xstr key, unsigned int ttl)
{
	struct xbuf full = { 0 };
	struct ebmb_node *node;
	struct ban *b = NULL, *old;
	int expire = tick_add(now_ms, ttl * 1000);

	if (!ttl || !key.n || key.n > MAX_KEY || memchr(key.p, 0, key.n))
		return;
	if (!make_key(grp, key, &full) || !(b = calloc(1, sizeof(*b) + full.n)))
		goto out;
	memcpy(b->node.key, full.p, full.n);
	b->exp.key = expire;

	HA_RWLOCK_WRLOCK(OTHER_LOCK, &bans_lock);
	node = ebst_lookup(&stores[kind].root, full.p);
	if (node) {
		old = container_of(node, struct ban, node);
		if (tick_is_lt(old->exp.key, expire)) {
			eb32_delete(&old->exp);
			old->exp.key = expire;
			eb32_insert(&stores[kind].exp, &old->exp);
		}
	}
	else {
		while ((old = ban_first(kind)) &&
		       (stores[kind].nb >= MAX_BANS || tick_is_expired(old->exp.key, now_ms)))
			ban_del(kind, old);
		ebst_insert(&stores[kind].root, &b->node);
		eb32_insert(&stores[kind].exp, &b->exp);
		_HA_ATOMIC_INC(&stores[kind].nb);
		b = NULL;
	}
	HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &bans_lock);
 out:
	free(b);
	xbuf_free(&full);
}

int xngin_banned(const struct xngin_group *grp, enum xngin_ban_kind kind, const char *key)
{
	struct xbuf full = { 0 };
	struct ebmb_node *node;
	int ret = 0;

	if (!*key || !_HA_ATOMIC_LOAD(&stores[kind].nb))
		return 0;
	if (make_key(grp, xstr2(key, strlen(key)), &full)) {
		HA_RWLOCK_RDLOCK(OTHER_LOCK, &bans_lock);
		node = ebst_lookup(&stores[kind].root, full.p);
		ret = node && !tick_is_expired(container_of(node, struct ban, node)->exp.key, now_ms);
		HA_RWLOCK_RDUNLOCK(OTHER_LOCK, &bans_lock);
	}
	xbuf_free(&full);
	return ret;
}

/* the 16 bytes of an address in hex; an IPv4 one and its IPv6-mapped form are
 * the same client
 */
static void ip_key(const void *addr, int v6, char out[33])
{
	static const uint8_t mapped[12] = { [10] = 0xff, [11] = 0xff };
	uint8_t ip[16];
	int i;

	if (v6)
		memcpy(ip, addr, 16);
	else {
		memcpy(ip, mapped, 12);
		memcpy(ip + 12, addr, 4);
	}
	for (i = 0; i < 16; i++)
		snprintf(out + 2 * i, 3, "%02x", ip[i]);
}

void xngin_ban_ip(const struct xngin_group *grp, const void *addr, int v6, unsigned int ttl)
{
	char key[33];

	ip_key(addr, v6, key);
	xngin_ban(grp, XNGIN_BAN_IP, xstr2(key, 32), ttl);
}

int xngin_ip_banned(const struct xngin_group *grp, const struct sockaddr_storage *ss)
{
	char key[33];

	if (!ss || !_HA_ATOMIC_LOAD(&stores[XNGIN_BAN_IP].nb))
		return 0;
	if (ss->ss_family == AF_INET)
		ip_key(&((const struct sockaddr_in *)ss)->sin_addr, 0, key);
	else if (ss->ss_family == AF_INET6)
		ip_key(&((const struct sockaddr_in6 *)ss)->sin6_addr, 1, key);
	else
		return 0;
	return xngin_banned(grp, XNGIN_BAN_IP, key);
}
