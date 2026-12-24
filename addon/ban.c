/* Client addresses and JA4s the agents banned. Kept per process: every filter
 * sees them, whichever agent sent them.
 */
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/thread.h>
#include <haproxy/ticks.h>
#include <haproxy/tools.h>
#include <import/ebsttree.h>

#include "xngin.h"

#define MAX_BANS        10000   /* of each kind */
#define MAX_KEY         256

struct ban {
	int expire;
	struct ebmb_node node;          /* must be last: the key follows */
};

static struct {
	struct eb_root root;
	unsigned int nb;
} stores[] = {
	[XNGIN_BAN_IP]  = { EB_ROOT_UNIQUE, 0 },
	[XNGIN_BAN_JA4] = { EB_ROOT_UNIQUE, 0 },
};
__decl_rwlock(bans_lock);

static void ban_del(enum xngin_ban_kind kind, struct ebmb_node *node)
{
	ebmb_delete(node);
	free(container_of(node, struct ban, node));
	_HA_ATOMIC_DEC(&stores[kind].nb);
}

/* bans <key> for <ttl> seconds; 0 lifts the ban */
void xngin_ban(enum xngin_ban_kind kind, struct xstr key, unsigned int ttl)
{
	struct ebmb_node *node, *next;
	struct ban *b;

	if (!key.n || key.n > MAX_KEY || memchr(key.p, 0, key.n))
		return;
	b = calloc(1, sizeof(*b) + key.n + 1);
	if (!b)
		return;
	memcpy(b->node.key, key.p, key.n);
	b->expire = tick_add(now_ms, ttl * 1000);

	HA_RWLOCK_WRLOCK(OTHER_LOCK, &bans_lock);
	node = ebst_lookup(&stores[kind].root, (const char *)b->node.key);
	if (node)
		ban_del(kind, node);
	if (ttl && stores[kind].nb >= MAX_BANS) {
		for (node = ebmb_first(&stores[kind].root); node; node = next) {
			next = ebmb_next(node);
			if (tick_is_expired(container_of(node, struct ban, node)->expire, now_ms))
				ban_del(kind, node);
		}
	}
	if (ttl && stores[kind].nb < MAX_BANS) {
		ebst_insert(&stores[kind].root, &b->node);
		_HA_ATOMIC_INC(&stores[kind].nb);
		b = NULL;
	}
	HA_RWLOCK_WRUNLOCK(OTHER_LOCK, &bans_lock);
	free(b);
}

int xngin_banned(enum xngin_ban_kind kind, const char *key)
{
	struct ebmb_node *node;
	int ret;

	if (!*key || !_HA_ATOMIC_LOAD(&stores[kind].nb))
		return 0;
	HA_RWLOCK_RDLOCK(OTHER_LOCK, &bans_lock);
	node = ebst_lookup(&stores[kind].root, key);
	ret = node && !tick_is_expired(container_of(node, struct ban, node)->expire, now_ms);
	HA_RWLOCK_RDUNLOCK(OTHER_LOCK, &bans_lock);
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

void xngin_ban_ip(const void *addr, int v6, unsigned int ttl)
{
	char key[33];

	ip_key(addr, v6, key);
	xngin_ban(XNGIN_BAN_IP, xstr2(key, 32), ttl);
}

int xngin_ip_banned(const struct sockaddr_storage *ss)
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
	return xngin_banned(XNGIN_BAN_IP, key);
}
