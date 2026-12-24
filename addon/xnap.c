#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "xnap.h"

int xstr_eq(struct xstr a, const char *b)
{
	size_t n = strlen(b);

	return a.p && a.n == n && memcmp(a.p, b, n) == 0;
}

/* <list> is lower case; <name> need not be */
int xstr_in_list(struct xstr list, struct xstr name)
{
	const char *p = list.p, *end = list.p + list.n, *e;

	while (p && p < end) {
		e = memchr(p, ',', end - p);
		if (!e)
			e = end;
		if ((size_t)(e - p) == name.n && name.n && !strncasecmp(p, name.p, name.n))
			return 1;
		p = e + 1;
	}
	return 0;
}

int xnap_hdr_pass(const struct xnap_filter *f, struct xstr name)
{
	return (!f->include.p || xstr_in_list(f->include, name)) && !xstr_in_list(f->exclude, name);
}

/************************** encoding **************************/

int xbuf_room(struct xbuf *b, size_t n)
{
	size_t size = b->size ? b->size : 512;
	char *p;

	if (b->err)
		return 0;
	if (n <= b->size - b->n)
		return 1;
	if (n > SIZE_MAX / 4 || b->n > SIZE_MAX / 4)
		goto fail;
	while (size - b->n < n)
		size *= 2;
	p = realloc(b->p, size);
	if (!p)
		goto fail;
	b->p = p;
	b->size = size;
	return 1;
 fail:
	b->err = 1;
	return 0;
}

void xbuf_put(struct xbuf *b, const void *p, size_t n)
{
	if (n && xbuf_room(b, n)) {
		memcpy(b->p + b->n, p, n);
		b->n += n;
	}
}

void xbuf_free(struct xbuf *b)
{
	free(b->p);
	memset(b, 0, sizeof(*b));
}

static size_t varint_enc(uint8_t *out, uint64_t v)
{
	size_t n = 0;

	while (v >= 0x80) {
		out[n++] = (uint8_t)v | 0x80;
		v >>= 7;
	}
	out[n++] = v;
	return n;
}

void xbuf_varint(struct xbuf *b, uint64_t v)
{
	uint8_t tmp[10];

	xbuf_put(b, tmp, varint_enc(tmp, v));
}

/* Starts an entry whose value takes at most <n> bytes. Returns where that goes,
 * for ent_end(), or NULL without room: one check for all of the entry.
 */
static char *ent(struct xbuf *b, struct xstr name, uint8_t type, size_t n)
{
	char *p;

	if (!xbuf_room(b, 10 + name.n + 1 + n))
		return NULL;
	p = b->p + b->n;
	p += varint_enc((uint8_t *)p, name.n);
	if (name.n)
		memcpy(p, name.p, name.n);
	p += name.n;
	*p++ = type;
	return p;
}

static void ent_end(struct xbuf *b, const char *p)
{
	b->n = p - b->p;
}

void xnap_ent_blob(struct xbuf *b, struct xstr name, uint8_t type, struct xstr v)
{
	char *p = ent(b, name, type, 10 + v.n);

	if (!p)
		return;
	p += varint_enc((uint8_t *)p, v.n);
	if (v.n)
		memcpy(p, v.p, v.n);
	ent_end(b, p + v.n);
}

void xnap_ent_uint(struct xbuf *b, struct xstr name, uint8_t type, uint64_t v)
{
	char *p = ent(b, name, type, 10);

	if (p)
		ent_end(b, p + varint_enc((uint8_t *)p, v));
}

/* a value that says its own length: an address, or none for a boolean */
void xnap_ent_raw(struct xbuf *b, struct xstr name, uint8_t type, const void *v, size_t n)
{
	char *p = ent(b, name, type, n);

	if (!p)
		return;
	if (n)
		memcpy(p, v, n);
	ent_end(b, p + n);
}

/* what goes ahead of <len> bytes of payload; returns its length */
size_t xnap_frame_head(uint8_t *out, uint8_t type, uint32_t flags, uint64_t sid, uint64_t fid, size_t len)
{
	uint8_t hdr[XNAP_FRAME_HDR_MAX];
	size_t n = 5, at;

	hdr[0] = type;
	hdr[1] = flags >> 24;
	hdr[2] = flags >> 16;
	hdr[3] = flags >> 8;
	hdr[4] = flags;
	n += varint_enc(hdr + n, sid);
	n += varint_enc(hdr + n, fid);
	at = varint_enc(out, n + len);
	memcpy(out + at, hdr, n);
	return at + n;
}

/************************** decoding **************************/

/* 1: decoded, 0: more bytes needed, -1: malformed */
static int get_varint(struct xstr *in, uint64_t *v)
{
	unsigned int shift = 0;
	uint64_t r = 0;
	size_t i;

	if (in->n && !(*in->p & 0x80)) {        /* most are one byte */
		*v = *in->p++;
		in->n--;
		return 1;
	}
	for (i = 0; i < in->n; i++) {
		uint8_t c = in->p[i];

		if (shift == 63 && c > 1)
			return -1;
		r |= (uint64_t)(c & 0x7f) << shift;
		if (!(c & 0x80)) {
			in->p += i + 1;
			in->n -= i + 1;
			*v = r;
			return 1;
		}
		shift += 7;
		if (shift > 63)
			return -1;
	}
	return 0;
}

static int get_bytes(struct xstr *in, uint64_t n, struct xstr *s)
{
	if (n > in->n)
		return -1;
	*s = xstr2(in->p, n);
	in->p += n;
	in->n -= n;
	return 1;
}

int xnap_str_next(struct xstr *in, struct xstr *s)
{
	uint64_t n;

	if (!in->n)
		return 0;
	if (get_varint(in, &n) != 1)
		return -1;
	return get_bytes(in, n, s);
}

static int get_kv(struct xstr *in, struct xstr *name, struct xval *v, int depth);

static int get_val(struct xstr *in, struct xval *v, int depth)
{
	struct xstr start, sub, s;
	struct xval sv;
	uint64_t n;
	int ret;

	memset(v, 0, sizeof(*v));
	if (!in->n)
		return -1;
	v->type = *in->p;
	in->p++;
	in->n--;

	switch (v->type) {
	case XNAP_T_NULL:
	case XNAP_T_FALSE:
		return 1;
	case XNAP_T_TRUE:
		v->u = 1;
		return 1;
	case XNAP_T_INT32:
	case XNAP_T_INT64:
		if (get_varint(in, &n) != 1)
			return -1;
		v->i = (int64_t)(n >> 1) ^ -(int64_t)(n & 1);
		return 1;
	case XNAP_T_UINT32:
	case XNAP_T_UINT64:
		return get_varint(in, &v->u) == 1 ? 1 : -1;
	case XNAP_T_IPV4:
		return get_bytes(in, 4, &v->s);
	case XNAP_T_IPV6:
		return get_bytes(in, 16, &v->s);
	case XNAP_T_STRLIST:
		if (get_varint(in, &v->u) != 1)
			return -1;
		start = *in;
		for (n = 0; n < v->u; n++)
			if (xnap_str_next(in, &s) != 1)
				return -1;
		v->s = xstr2(start.p, start.n - in->n);
		return 1;
	case XNAP_T_KVL:
		if (depth >= XNAP_MAX_DEPTH)
			return -1;
		if (get_varint(in, &n) != 1 || get_bytes(in, n, &v->s) != 1)
			return -1;
		sub = v->s;
		while ((ret = get_kv(&sub, &s, &sv, depth + 1)) > 0)
			;
		return ret < 0 ? -1 : 1;
	default:
		/* STR and BIN; a reserved tag is encoded the same way */
		if (get_varint(in, &n) != 1)
			return -1;
		return get_bytes(in, n, &v->s);
	}
}

static int get_kv(struct xstr *in, struct xstr *name, struct xval *v, int depth)
{
	uint64_t n;

	if (!in->n)
		return 0;
	if (get_varint(in, &n) != 1 || get_bytes(in, n, name) != 1)
		return -1;
	return get_val(in, v, depth);
}

/* 1: next entry, 0: end, -1: malformed */
int xnap_kv_next(struct xstr *in, struct xstr *name, struct xval *v)
{
	return get_kv(in, name, v, 0);
}

/* 1: a frame, <used> bytes long; 0: more bytes needed; -1: malformed */
int xnap_frame_get(const char *p, size_t n, size_t max,
                   struct xnap_frame *f, size_t *used)
{
	struct xstr in = xstr2(p, n), body;
	uint64_t len;
	int ret;

	ret = get_varint(&in, &len);
	if (ret != 1)
		return ret;
	if (len < 6 + 1 || len > max) {
		/* 6 is the spec's floor; type, flags, sid and fid take 7 */
		return -1;
	}
	if (len > in.n)
		return 0;
	*used = n - in.n + len;

	body = xstr2(in.p, len);
	f->type = body.p[0];
	f->flags = (uint32_t)(uint8_t)body.p[1] << 24 |
	           (uint32_t)(uint8_t)body.p[2] << 16 |
	           (uint32_t)(uint8_t)body.p[3] << 8 | (uint8_t)body.p[4];
	body.p += 5;
	body.n -= 5;
	if (get_varint(&body, &f->sid) != 1 || get_varint(&body, &f->fid) != 1)
		return -1;
	f->payload = body;
	return 1;
}

/************************** verdicts **************************/

static int is_str(const struct xval *v)
{
	return v->type == XNAP_T_STR || v->type == XNAP_T_BIN;
}

static int is_line(const struct xval *v)
{
	size_t i;

	if (!is_str(v))
		return 0;
	for (i = 0; i < v->s.n; i++)
		if (v->s.p[i] == '\r' || v->s.p[i] == '\n' || !v->s.p[i])
			return 0;
	return 1;
}

enum field_kind {
	F_STR,          /* any string */
	F_LINE,         /* one that can go into a header */
	F_TARGET,       /* likewise, and not empty */
	F_KVL, F_LIST, F_ACTION, F_STATUS, F_SCORE, F_STREAM, F_TTL,
};

#define FIELD(name, kind, member) { sizeof(name) - 1, kind, offsetof(struct xnap_verdict, member), name }

static const struct field {
	uint8_t n, kind;
	uint16_t at;
	char name[14];
} fields[] = {
	FIELD("action",        F_ACTION, action),
	FIELD("reason",        F_LINE,   reason),
	FIELD("score",         F_SCORE,  score),
	FIELD("status",        F_STATUS, status),
	FIELD("body",          F_STR,    body),
	FIELD("vars",          F_KVL,    vars),
	FIELD("hdr-set",       F_KVL,    hdr_set),
	FIELD("hdr-unset",     F_LIST,   hdr_unset),
	FIELD("res-hdr-set",   F_KVL,    res_hdr_set),
	FIELD("res-hdr-unset", F_LIST,   res_hdr_unset),
	FIELD("location",      F_TARGET, location),
	FIELD("content-type",  F_LINE,   content_type),
	FIELD("body-stream",   F_STREAM, body_stream),
	FIELD("cache-ttl",     F_TTL,    cache_ttl),
	FIELD("res-body",      F_STR,    res_body),
	FIELD("req-body",      F_STR,    req_body),
	FIELD("req-uri",       F_STR,    req_uri),
	FIELD("req-args",      F_STR,    req_args),
};

static const struct field *find_field(struct xstr name)
{
	size_t i;

	for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
		if (name.n == fields[i].n && memcmp(name.p, fields[i].name, name.n) == 0)
			return &fields[i];
	return NULL;
}

/* An entry of the wrong type is skipped as if absent, and neither sets nor
 * clears its field. Returns -1 when the payload does not decode.
 */
int xnap_verdict_get(struct xstr payload, struct xnap_verdict *v)
{
	const struct field *f;
	struct xstr name;
	struct xval val;
	int is_int, is_uint, ret, ok;

	memset(v, 0, sizeof(*v));
	while ((ret = xnap_kv_next(&payload, &name, &val)) > 0) {
		f = find_field(name);
		if (!f)
			continue;
		is_int = val.type == XNAP_T_INT32 || val.type == XNAP_T_INT64;
		is_uint = val.type == XNAP_T_UINT32 || val.type == XNAP_T_UINT64;
		ok = 0;
		switch ((enum field_kind)f->kind) {
		case F_STR:
			ok = is_str(&val);
			break;
		case F_LINE:
			ok = is_line(&val);
			break;
		case F_TARGET:
			ok = is_line(&val) && val.s.n;
			break;
		case F_KVL:
			ok = val.type == XNAP_T_KVL;
			break;
		case F_LIST:
			ok = val.type == XNAP_T_STRLIST;
			break;
		case F_ACTION:
			if (is_str(&val))
				v->action = xstr_eq(val.s, "allow") ? XNAP_ACT_ALLOW :
				            xstr_eq(val.s, "deny") ? XNAP_ACT_DENY :
				            xstr_eq(val.s, "redirect") ? XNAP_ACT_REDIRECT :
				            XNAP_ACT_NONE;
			break;
		case F_STATUS:
			if (is_int) {
				v->status = val.i;
				v->has_status = 1;
			}
			break;
		case F_SCORE:
			if (is_int) {
				v->score = val.i;
				v->has_score = 1;
			}
			break;
		case F_STREAM:
			if (is_uint || val.type == XNAP_T_TRUE || val.type == XNAP_T_FALSE)
				v->body_stream = val.u != 0;
			break;
		case F_TTL:
			if (is_uint)
				v->cache_ttl = val.u;
			break;
		}
		if (ok)
			*(struct xstr *)((char *)v + f->at) = val.s;
	}
	if (v->action == XNAP_ACT_REDIRECT && !v->location.p)
		v->action = XNAP_ACT_NONE;
	return ret;
}
