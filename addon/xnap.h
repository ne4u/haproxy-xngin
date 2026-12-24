/* XNAP v2 codec: varints, typed values, frames and verdicts.
 *
 * No HAProxy dependency, so it can be unit tested and fuzzed on its own.
 * Wire format: SPEC.md in the nginx-xngin repository.
 */
#ifndef XNGIN_XNAP_H
#define XNGIN_XNAP_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define XNAP_VERSION        2
#define XNAP_MAX_FRAME      16384   /* what we offer, and the default */
#define XNAP_MIN_FRAME      1024    /* the least an agent may negotiate */
#define XNAP_MAX_DEPTH      32      /* deepest KVL nesting accepted */
#define XNAP_FRAME_HDR_MAX  25      /* type, flags, and two 10-byte varints */
#define XNAP_FRAME_HEAD_MAX (10 + XNAP_FRAME_HDR_MAX) /* with the length ahead of them */

enum {
	XNAP_ENGINE_HELLO = 0x01, XNAP_AGENT_HELLO, XNAP_DISCON, XNAP_NOTIFY,
	XNAP_VERDICT, XNAP_BODY, XNAP_ABORT, XNAP_PING, XNAP_PONG, XNAP_CONTROL,
};

enum {
	XNAP_T_NULL = 0, XNAP_T_TRUE, XNAP_T_FALSE, XNAP_T_INT32, XNAP_T_INT64,
	XNAP_T_UINT32, XNAP_T_UINT64, XNAP_T_IPV4, XNAP_T_IPV6, XNAP_T_STR,
	XNAP_T_BIN, XNAP_T_KVL, XNAP_T_STRLIST,
};

#define XNAP_F_HAS_BODY     (1U << 8)   /* NOTIFY */
#define XNAP_F_ASYNC        (1U << 9)   /* NOTIFY */
#define XNAP_F_LAST         (1U << 8)   /* BODY */
#define XNAP_F_TRUNCATED    (1U << 9)   /* BODY */

#define XNAP_CAP_BODY       0x01
#define XNAP_CAP_ASYNC      0x02
#define XNAP_CAP_VCACHE     0x04
#define XNAP_CAP_RESP       0x08
#define XNAP_CAP_PUSH       0x10

/* a byte range that belongs to someone else */
struct xstr {
	const char *p;
	size_t n;
};

/* growable output buffer; <err> sticks once an allocation failed */
struct xbuf {
	char *p;
	size_t n, size;
	int err;
};

struct xval {
	uint8_t type;
	uint64_t u;      /* UINT32/64, TRUE/FALSE as 1/0, item count of a STRLIST */
	int64_t i;       /* INT32/64 */
	struct xstr s;   /* STR, BIN, IPV4, IPV6; the raw content of KVL, STRLIST */
};

struct xnap_frame {
	uint8_t type;
	uint32_t flags;
	uint64_t sid, fid;
	struct xstr payload;
};

enum { XNAP_ACT_NONE = 0, XNAP_ACT_ALLOW, XNAP_ACT_DENY, XNAP_ACT_REDIRECT };

/* fields point into the payload the verdict was parsed from; an absent
 * string field has a NULL <p>
 */
struct xnap_verdict {
	int action;
	int has_status, has_score, body_stream;
	int64_t status, score;
	struct xstr body, content_type, location, reason;
	struct xstr hdr_set, hdr_unset, res_hdr_set, res_hdr_unset, vars;
	struct xstr res_body, req_body, req_uri, req_args;
	uint64_t cache_ttl;     /* s; 0: not to be kept */
};

static inline struct xstr xstr2(const void *p, size_t n)
{
	struct xstr s = { (const char *)p, n };
	return s;
}

/* which headers the agent may see: comma separated lower case names; a NULL
 * <p> is no list
 */
struct xnap_filter {
	struct xstr include, exclude;
};

int xstr_eq(struct xstr a, const char *b);
int xstr_in_list(struct xstr list, struct xstr name);
int xnap_hdr_pass(const struct xnap_filter *f, struct xstr name);

int xbuf_room(struct xbuf *b, size_t n);
void xbuf_put(struct xbuf *b, const void *p, size_t n);
void xbuf_free(struct xbuf *b);
void xbuf_varint(struct xbuf *b, uint64_t v);

void xnap_ent_blob(struct xbuf *b, struct xstr name, uint8_t type, struct xstr v);
void xnap_ent_uint(struct xbuf *b, struct xstr name, uint8_t type, uint64_t v);
void xnap_ent_raw(struct xbuf *b, struct xstr name, uint8_t type, const void *v, size_t n);

/* The same by a name that is a constant: inline, so that its length is one too. */
static inline struct xstr xstr_lit(const char *s)
{
	return xstr2(s, strlen(s));
}

static inline void xnap_ent_str(struct xbuf *b, struct xstr name, struct xstr v)
{
	xnap_ent_blob(b, name, XNAP_T_STR, v);
}

static inline void xnap_kv_str(struct xbuf *b, const char *name, struct xstr v)
{
	xnap_ent_blob(b, xstr_lit(name), XNAP_T_STR, v);
}

static inline void xnap_kv_bin(struct xbuf *b, const char *name, struct xstr v)
{
	xnap_ent_blob(b, xstr_lit(name), XNAP_T_BIN, v);
}

static inline void xnap_kv_uint(struct xbuf *b, const char *name, uint8_t type, uint64_t v)
{
	xnap_ent_uint(b, xstr_lit(name), type, v);
}

static inline void xnap_kv_bool(struct xbuf *b, const char *name, int v)
{
	xnap_ent_raw(b, xstr_lit(name), v ? XNAP_T_TRUE : XNAP_T_FALSE, NULL, 0);
}

static inline void xnap_kv_ip(struct xbuf *b, const char *name, const void *addr, int v6)
{
	xnap_ent_raw(b, xstr_lit(name), v6 ? XNAP_T_IPV6 : XNAP_T_IPV4, addr, v6 ? 16 : 4);
}

static inline void xnap_kv_kvl(struct xbuf *b, const char *name, const struct xbuf *kvl)
{
	if (kvl->err)
		b->err = 1;
	xnap_ent_blob(b, xstr_lit(name), XNAP_T_KVL, xstr2(kvl->p, kvl->n));
}

size_t xnap_frame_head(uint8_t *out, uint8_t type, uint32_t flags, uint64_t sid, uint64_t fid, size_t len);
int xnap_frame_get(const char *p, size_t n, size_t max,
                   struct xnap_frame *f, size_t *used);

int xnap_kv_next(struct xstr *in, struct xstr *name, struct xval *v);
int xnap_str_next(struct xstr *in, struct xstr *s);
int xnap_verdict_get(struct xstr payload, struct xnap_verdict *v);

/* writes the JA4 of a raw ClientHello handshake message (4-byte header
 * included) to <out>; returns its length, or 0 when it does not parse. <one>,
 * unless NULL, gets the JA4one: without the extensions that come and go with a
 * resumption, and without the signature algorithms.
 */
#define XNGIN_JA4_LEN 36
size_t xngin_ja4(const uint8_t *ch, size_t n, char transport,
                 char out[XNGIN_JA4_LEN + 1], char *one);
int xngin_hash12(const void *p, size_t n, char out[13]);
void xngin_hash_free(void);     /* of the calling thread */

#endif
