/* Verdicts kept for "cache-ttl" seconds under the key of the configuration, so
 * that the agent is not asked again. An entry is the verdict as it came, with
 * the page that was streamed after it. Kept per process; the entry used least
 * recently goes first.
 */
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/thread.h>
#include <haproxy/ticks.h>
#include <haproxy/tools.h>
#include <haproxy/xxhash.h>
#include <import/eb64tree.h>

#include "xngin.h"

#define MAX_TTL         2000000         /* s; ticks go up to 24 days */
#define MAX_KEY         4096
#define MAX_PAGE        65536

struct entry {
	struct list lru;
	int expire;
	size_t size;                    /* of all of it */
	size_t klen, vlen, plen;
	struct eb64_node node;          /* by the hash of the key */
	char data[VAR_ARRAY];           /* the key, the verdict, the page */
};

static struct eb_root entries = EB_ROOT_UNIQUE;
static struct list lru = LIST_HEAD_INIT(lru);  /* the oldest first */
static size_t used, room;
__decl_spinlock(cache_lock);

/* filters may ask for different sizes: the largest counts */
void xngin_cache_room(unsigned int size)
{
	room = MAX(room, size);
}

static void entry_del(struct entry *e)
{
	eb64_delete(&e->node);
	LIST_DELETE(&e->lru);
	used -= e->size;
	free(e);
}

/* the group's name cannot contain the separator */
static int make_key(const struct xngin_group *grp, struct xstr key, struct xbuf *out)
{
	if (!key.n || key.n > MAX_KEY)
		return 0;
	xbuf_put(out, grp->name, strlen(grp->name));
	xbuf_put(out, "\n", 1);
	xbuf_put(out, key.p, key.n);
	return !out->err;
}

/* Two keys with one hash share a place: the later one takes it. */
static struct entry *lookup(const struct xbuf *key)
{
	struct eb64_node *node = eb64_lookup(&entries, XXH3(key->p, key->n, 0));
	struct entry *e = node ? container_of(node, struct entry, node) : NULL;

	return e && e->klen == key->n && memcmp(e->data, key->p, key->n) == 0 ? e : NULL;
}

void xngin_cache_put(const struct xngin_group *grp, struct xstr key, struct xstr verdict,
                     struct xstr page, uint64_t ttl)
{
	struct eb64_node *node;
	struct xbuf k = { 0 };
	struct entry *e;
	size_t size;

	if (!ttl || page.n > MAX_PAGE || !make_key(grp, key, &k))
		goto out;
	size = sizeof(*e) + k.n + verdict.n + page.n;
	if (size > room || !(e = calloc(1, size)))
		goto out;
	e->klen = k.n;
	e->vlen = verdict.n;
	e->plen = page.n;
	e->size = size;
	e->expire = tick_add(now_ms, MIN(ttl, MAX_TTL) * 1000);
	e->node.key = XXH3(k.p, k.n, 0);
	memcpy(e->data, k.p, k.n);
	memcpy(e->data + k.n, verdict.p, verdict.n);
	if (page.n)
		memcpy(e->data + k.n + verdict.n, page.p, page.n);

	HA_SPIN_LOCK(OTHER_LOCK, &cache_lock);
	node = eb64_lookup(&entries, e->node.key);
	if (node)
		entry_del(container_of(node, struct entry, node));
	while (used + size > room && !LIST_ISEMPTY(&lru))
		entry_del(LIST_NEXT(&lru, struct entry *, lru));
	eb64_insert(&entries, &e->node);
	LIST_APPEND(&lru, &e->lru);
	used += size;
	HA_SPIN_UNLOCK(OTHER_LOCK, &cache_lock);
 out:
	xbuf_free(&k);
}

/* 1 with a copy of what was kept, 0 without, -1 when it could not be copied */
int xngin_cache_get(const struct xngin_group *grp, struct xstr key, struct xbuf *verdict,
                    struct xbuf *page)
{
	struct xbuf k = { 0 };
	struct entry *e;
	int ret = 0;

	if (!make_key(grp, key, &k))
		goto out;
	HA_SPIN_LOCK(OTHER_LOCK, &cache_lock);
	e = lookup(&k);
	if (e && tick_is_expired(e->expire, now_ms)) {
		entry_del(e);
		e = NULL;
	}
	if (e) {
		LIST_DELETE(&e->lru);
		LIST_APPEND(&lru, &e->lru);
		xbuf_put(verdict, e->data + e->klen, e->vlen);
		xbuf_put(page, e->data + e->klen + e->vlen, e->plen);
		ret = verdict->err || page->err ? -1 : 1;
	}
	HA_SPIN_UNLOCK(OTHER_LOCK, &cache_lock);
 out:
	xbuf_free(&k);
	return ret;
}

void xngin_cache_drop(const struct xngin_group *grp, struct xstr key)
{
	struct xbuf k = { 0 };
	struct entry *e;

	if (make_key(grp, key, &k)) {
		HA_SPIN_LOCK(OTHER_LOCK, &cache_lock);
		e = lookup(&k);
		if (e)
			entry_del(e);
		HA_SPIN_UNLOCK(OTHER_LOCK, &cache_lock);
	}
	xbuf_free(&k);
}
