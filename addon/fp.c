/* Fingerprints of a client other than its JA4: JA4H of a request, JA4T of the
 * TCP SYN, and what the HTTP/2 and HTTP/3 muxes recorded of a connection.
 *
 * Only parsing and formatting, from bytes the client chose. The formats are
 * those of nginx-xngin's SPEC.md, section 4.1.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <haproxy/hpack-huff.h>

#include "fp.h"

/************************** text **************************/

/* a comma or semicolon separated list that stops growing at <cap> */
struct list_txt {
	char txt[512];
	size_t n, cap;
	char sep;
};

static void list_add(struct list_txt *l, const char *s)
{
	size_t n = strlen(s);

	if (l->n + (l->n ? 1 : 0) + n > l->cap)
		return;
	if (l->n)
		l->txt[l->n++] = l->sep;
	memcpy(l->txt + l->n, s, n);
	l->n += n;
}

static void put_str(struct xbuf *b, const char *s)
{
	xbuf_put(b, s, strlen(s));
}

static void put_list(struct xbuf *b, const struct list_txt *l)
{
	xbuf_put(b, l->txt, l->n);
}

static uint64_t be_num(const uint8_t *p, size_t n)
{
	uint64_t v = 0;

	while (n--)
		v = v << 8 | *p++;
	return v;
}

/************************** JA4H **************************/

static int hash12(const struct xbuf *b, char out[13])
{
	strcpy(out, "000000000000");
	return !b->n || xngin_hash12(b->p, b->n, out);
}

static const char *method_code(struct xstr m)
{
	static const char *const known[][2] = {
		{ "GET", "ge" }, { "POST", "po" }, { "HEAD", "he" }, { "PUT", "pu" },
		{ "DELETE", "de" }, { "OPTIONS", "op" }, { "PATCH", "pa" }, { "CONNECT", "co" },
		{ "TRACE", "tr" }, { "ACL", "ac" }, { "BASELINE-CONTROL", "ba" }, { "BIND", "bi" },
		{ "CHECKIN", "cn" }, { "CHECKOUT", "ct" }, { "COPY", "cy" }, { "LABEL", "la" },
		{ "LINK", "li" }, { "LOCK", "lo" }, { "MERGE", "me" }, { "MKACTIVITY", "ma" },
		{ "MKCALENDAR", "mc" }, { "MKCOL", "ml" }, { "MKREDIRECTREF", "mr" },
		{ "MKWORKSPACE", "mw" }, { "MOVE", "mo" }, { "M-SEARCH", "ms" }, { "NOTIFY", "no" },
		{ "PRI", "pr" }, { "PROPFIND", "pf" }, { "PROPPATCH", "pp" }, { "PURGE", "pr" },
		{ "REBIND", "rb" }, { "REPORT", "rp" }, { "SEARCH", "se" }, { "SUBSCRIBE", "su" },
		{ "UNBIND", "ub" }, { "UNCHECKOUT", "uc" }, { "UNLINK", "ui" }, { "UNLOCK", "uo" },
		{ "UNSUBSCRIBE", "un" }, { "UPDATE", "up" }, { "UPDATEREDIRECTREF", "ur" },
		{ "VERSION-CONTROL", "ve" },
	};
	size_t i;

	for (i = 0; i < sizeof(known) / sizeof(known[0]); i++)
		if (m.n == strlen(known[i][0]) && !strncasecmp(m.p, known[i][0], m.n))
			return known[i][1];
	return "00";
}

/* four characters of the first Accept-Language tag */
static void lang_code(struct xstr v, char out[5])
{
	static const char hex[] = "0123456789abcdef";
	size_t i, n = 0;

	for (i = 0; i < v.n && n < 4; i++) {
		uint8_t c = v.p[i];

		if (c == ',' || c == ';')
			break;
		if (c == '-' || c == ' ' || (c >= '\t' && c <= '\r'))
			continue;
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
			out[n++] = c | 0x20;
		else {
			out[n++] = hex[c >> 4];
			if (n < 4)
				out[n++] = hex[c & 15];
		}
	}
	while (n < 4)
		out[n++] = '0';
	out[4] = 0;
}

struct cookie {
	struct xstr pair;
	size_t name, pos;               /* length of the name; place in the header */
};

static int cmp_cookie(const void *pa, const void *pb)
{
	const struct cookie *a = pa, *b = pb;
	size_t n = a->name < b->name ? a->name : b->name;
	int ret = n ? memcmp(a->pair.p, b->pair.p, n) : 0;

	if (ret)
		return ret;
	if (a->name != b->name)
		return a->name < b->name ? -1 : 1;
	return a->pos < b->pos ? -1 : 1;
}

static size_t split_cookies(struct xstr v, struct cookie *c, size_t n, size_t max)
{
	const char *p = v.p, *end = v.p + v.n, *e, *eq;

	while (n < max) {
		e = memchr(p, ';', end - p);
		if (!e)
			e = end;
		while (p < e && isspace((uint8_t)*p))
			p++;
		eq = memchr(p, '=', e - p);
		c[n].pair = xstr2(p, e - p);
		c[n].name = (eq ? eq : e) - p;
		c[n].pos = n;
		n++;
		if (e == end)
			break;
		p = e + 1;
	}
	return n;
}

/* <headers> is the KVL sent to the agent: names in lower case, in the client's
 * order. HAProxy makes a "host" of an HTTP/2 or HTTP/3 client's :authority; it is
 * not a header the client sent. Returns 0 when out of memory.
 */
int xngin_ja4h(struct xstr method, int major, int minor, struct xstr headers, int h3_host,
               char out[XNGIN_JA4H_LEN + 1], struct xbuf *raw, const struct xnap_filter *f)
{
	struct xstr in = headers, name, lang = { 0 };
	struct xbuf names = { 0 }, shown = { 0 }, fields = { 0 }, pairs = { 0 };
	char h1[13], h2[13], h3[13], lc[5] = "0000";
	struct cookie *c = NULL;
	size_t n = 0, nc = 0, i;
	int referer = 0, cookie = 0, host = 0, ok;
	struct xval v;

	/* none of them can take more, but for a "host" */
	xbuf_room(&names, headers.n + 8);
	if (raw)
		xbuf_room(&shown, headers.n + 8);
	while (xnap_kv_next(&in, &name, &v) > 0) {
		if (major >= 2 && xstr_eq(name, "host")) {
			host = 1;
			continue;
		}
		if (xstr_eq(name, "cookie")) {
			cookie = 1;
			if (!c && !(c = malloc(MAX_COOKIES * sizeof(*c)))) {
				xbuf_free(&names);
				xbuf_free(&shown);
				return 0;
			}
			nc = split_cookies(v.s, c, nc, MAX_COOKIES);
			continue;
		}
		if (xstr_eq(name, "referer")) {
			referer = 1;
			continue;
		}
		if (xstr_eq(name, "accept-language") && !lang.p) {
			lang = v.s;
			lang_code(lang, lc);
		}
		if (n++)
			xbuf_put(&names, ",", 1);
		xbuf_put(&names, name.p, name.n);
		if (raw && xnap_hdr_pass(f, name)) {
			if (shown.n)
				xbuf_put(&shown, ",", 1);
			xbuf_put(&shown, name.p, name.n);
		}
	}
	/* HTTP/2 and 3 have :authority. nginx makes a header of it that comes
	 * last, HAProxy one that comes first. For HTTP/3 only Angie does.
	 */
	if (host && (major == 2 || h3_host)) {
		if (n++)
			xbuf_put(&names, ",", 1);
		xbuf_put(&names, "host", 4);
		if (raw && xnap_hdr_pass(f, xstr2("host", 4))) {
			if (shown.n)
				xbuf_put(&shown, ",", 1);
			xbuf_put(&shown, "host", 4);
		}
	}
	if (nc) {
		qsort(c, nc, sizeof(*c), cmp_cookie);
		xbuf_room(&fields, headers.n);
		xbuf_room(&pairs, headers.n);
	}
	for (i = 0; i < nc; i++) {
		if (i) {
			xbuf_put(&fields, ",", 1);
			xbuf_put(&pairs, ",", 1);
		}
		xbuf_put(&fields, c[i].pair.p, c[i].name);
		xbuf_put(&pairs, c[i].pair.p, c[i].pair.n);
	}
	ok = !names.err && !fields.err && !pairs.err &&
	     hash12(&names, h1) && hash12(&fields, h2) && hash12(&pairs, h3);
	if (ok)
		snprintf(out, XNGIN_JA4H_LEN + 1, "%.2s%u%u%c%c%02u%.4s_%.12s_%.12s_%.12s", method_code(method),
		         (unsigned int)major % 10, (unsigned int)minor % 10, cookie ? 'c' : 'n', referer ? 'r' : 'n',
		         (unsigned int)(n > 99 ? 99 : n) % 100, lc, h1, h2, h3);
	if (ok && raw && xnap_hdr_pass(f, xstr2("cookie", 6))) {
		xbuf_put(raw, out, 12);
		xbuf_put(raw, "_", 1);
		xbuf_put(raw, shown.p, shown.n);
		xbuf_put(raw, "_", 1);
		xbuf_put(raw, fields.p, fields.n);
		xbuf_put(raw, "_", 1);
		xbuf_put(raw, pairs.p, pairs.n);
		if (shown.err)
			raw->n = 0;
	}
	free(c);
	xbuf_free(&names);
	xbuf_free(&shown);
	xbuf_free(&fields);
	xbuf_free(&pairs);
	return ok;
}

/************************** JA4T **************************/

/* From the client's SYN, IP header included. Returns 0 when it is not one. */
int xngin_ja4t(const uint8_t *p, size_t n, char out[XNGIN_JA4T_MAX])
{
	struct list_txt kinds = { .cap = 200, .sep = '-' };
	unsigned int mss = 0, scale = 0, eol = 0, nb = 0;
	size_t off, len, adv, end;
	uint8_t next;
	char num[8];

	if (n < 20)
		return 0;
	if (p[0] >> 4 == 4) {
		off = (p[0] & 15) * 4;
		if (off < 20)
			return 0;
	}
	else if (p[0] >> 4 == 6 && n >= 40) {
		next = p[6];
		off = 40;
		while (next != 6) {             /* extension headers */
			if (off + 2 > n)
				return 0;
			if (next == 0 || next == 43 || next == 60)
				adv = (p[off + 1] + 1) * 8;
			else if (next == 44)
				adv = 8;
			else if (next == 51)
				adv = (p[off + 1] + 2) * 4;
			else
				return 0;
			next = p[off];
			off += adv;
		}
	}
	else
		return 0;
	if (off + 20 > n)
		return 0;
	p += off;
	n -= off;
	end = (p[12] >> 4) * 4;
	if (end < 20 || end > n)
		return 0;

	for (off = 20; off < end && nb < 40; off += len) {
		snprintf(num, sizeof(num), "%u", p[off]);
		list_add(&kinds, num);
		nb++;
		len = 1;
		if (p[off] == 0)
			eol = 1;
		if (p[off] <= 1)
			continue;
		if (off + 1 >= end)
			break;
		len = p[off + 1];
		if (len < 2 || len > end - off)
			break;
		if (!eol && p[off] == 2 && len == 4)
			mss = be_num(p + off + 2, 2);
		if (!eol && p[off] == 3 && len == 3)
			scale = p[off + 2];
	}
	if (!kinds.n)
		list_add(&kinds, "00");
	/* a scale of 0 reads like none */
	snprintf(out, XNGIN_JA4T_MAX, scale ? "%u_%.*s_%02u_%u" : "%u_%.*s_%02u_00",
	         (unsigned int)be_num(p + 14, 2), (int)kinds.n, kinds.txt, mss, scale);
	return 1;
}

int xngin_syn_ttl(const uint8_t *p, size_t n)
{
	if (n >= 20 && p[0] >> 4 == 4)
		return p[8];
	if (n >= 40 && p[0] >> 4 == 6)
		return p[7];
	return -1;
}

/************************** HTTP/2 and HTTP/3 **************************/

#define CAP_SETTINGS    512
#define CAP_PRIORITIES  256
#define CAP_TYPES       128
#define CAP_ORDER       128
#define MAX_SETTINGS    32
#define MAX_HEADERS     2048    /* looked at of an HTTP/3 request, as in nginx-xngin */

/* next item of a mux's record: 1, or 0 at the end */
static int rec_next(struct xstr *in, uint8_t *item, int *cut, const uint8_t **p, size_t *n)
{
	const uint8_t *r = (const uint8_t *)in->p;

	if (in->n < 3)
		return 0;
	*item = r[0] & 0x7f;
	*cut = r[0] >> 7;
	*n = r[1] << 8 | r[2];
	*p = r + 3;
	if (*n > in->n - 3)
		return 0;
	in->p += 3 + *n;
	in->n -= 3 + *n;
	return 1;
}

/* settings|window_update|priorities|pseudo_header_order; 0 without a request,
 * or without the SETTINGS that every client sends
 */
int xngin_h2fp(struct xstr rec, struct xbuf *out)
{
	static const char *const letters[] = { [1] = "a", [2] = "m", [3] = "p", [4] = "s" };
	struct list_txt set = { .cap = CAP_SETTINGS, .sep = ';' };
	struct list_txt prio = { .cap = CAP_PRIORITIES, .sep = ',' };
	struct list_txt order = { .cap = CAP_ORDER, .sep = ',' };
	uint32_t wu = 0, dep;
	int done = 0, settings = 0, cut;
	const uint8_t *p;
	char txt[48];
	uint8_t item;
	size_t n, i;

	while (rec_next(&rec, &item, &cut, &p, &n)) {
		switch (item) {
		case FP_H2_SETTINGS:
			for (i = 0; i + 6 <= n && i < MAX_SETTINGS * 6; i += 6) {
				unsigned int id = be_num(p + i, 2);

				snprintf(txt, sizeof(txt), "%u:%u", id, (unsigned int)be_num(p + i + 2, 4));
				list_add(&set, (id & 0x0f0f) == 0x0a0a ? "GREASE" : txt);
			}
			settings = 1;
			break;
		case FP_H2_WU:
			if (n >= 4)
				wu = be_num(p, 4) & 0x7fffffff;
			break;
		case FP_H2_PRIORITY:
			if (n < 9)
				break;
			dep = be_num(p + 4, 4);
			snprintf(txt, sizeof(txt), "%u:%u:%u:%u", (unsigned int)be_num(p, 4),
			         dep >> 31, dep & 0x7fffffff, p[8] + 1U);
			list_add(&prio, txt);
			break;
		case FP_H2_PSEUDO:
			for (i = 0; i < n; i++)
				if (p[i] < 5 && letters[p[i]])
					list_add(&order, letters[p[i]]);
			done = 1;
			break;
		}
	}
	if (!done || !settings)
		return 0;
	put_list(out, &set);
	snprintf(txt, sizeof(txt), "|%u|", wu);
	put_str(out, txt);
	if (prio.n)
		put_list(out, &prio);
	else
		put_str(out, "0");
	put_str(out, "|");
	put_list(out, &order);
	return !out->err;
}

/* QUIC variable-length integer */
static int quic_int(const uint8_t **p, const uint8_t *end, uint64_t *v)
{
	size_t n;

	if (*p >= end)
		return 0;
	n = (size_t)1 << (**p >> 6);
	if ((size_t)(end - *p) < n)
		return 0;
	*v = be_num(*p, n) & (((uint64_t)1 << (8 * n - 2)) - 1);
	*p += n;
	return 1;
}

/* skips a vector with a length of <bytes> bytes; 0 when it is cut */
static int skip_vec(const uint8_t **p, const uint8_t *end, size_t bytes)
{
	uint64_t n;

	if ((size_t)(end - *p) < bytes)
		return 0;
	n = be_num(*p, bytes);
	*p += bytes;
	if (n > (uint64_t)(end - *p))
		return 0;
	*p += n;
	return 1;
}

int xngin_quic_tp(struct xstr hello, struct xstr *tp, char ids[XNGIN_QUIC_TPS_MAX + 1], int *gir)
{
	const uint8_t *p = (const uint8_t *)hello.p, *end = p + hello.n, *next;
	struct list_txt l = { .cap = XNGIN_QUIC_TPS_MAX, .sep = ',' };
	int cut = 0, found = 0;
	uint64_t id, n;
	char txt[24];
	size_t was;

	*gir = 0;
	ids[0] = 0;
	*tp = xstr2(NULL, 0);
	if (hello.n < 4 + 2 + 32)
		return 0;
	p += 4 + 2 + 32;
	if (!skip_vec(&p, end, 1) || !skip_vec(&p, end, 2) || !skip_vec(&p, end, 1))
		return 0;
	next = p;
	if (!skip_vec(&next, end, 2))
		return 0;
	p += 2;
	end = next;
	while (end - p >= 4 && !found) {
		found = be_num(p, 2) == 0x0039;
		p += 2;
		next = p;
		if (!skip_vec(&next, end, 2))
			return 0;
		if (found) {
			p += 2;
			end = next;
			break;
		}
		p = next;
	}
	if (!found)
		return 0;
	*tp = xstr2(p, end - p);
	while (p < end && quic_int(&p, end, &id) && quic_int(&p, end, &n) && n <= (uint64_t)(end - p)) {
		p += n;
		if (id == 0x3127)
			*gir = 1;
		if (cut)
			continue;
		snprintf(txt, sizeof(txt), "%llu", (unsigned long long)id);
		was = l.n;
		list_add(&l, id >= 27 && (id - 27) % 31 == 0 ? "GREASE" : txt);
		cut = l.n == was;       /* a prefix of the list, not a selection */
	}
	memcpy(ids, l.txt, l.n);
	ids[l.n] = 0;
	return 1;
}

static int h3_grease(uint64_t id)
{
	return id >= 0x21 && (id - 0x21) % 0x1f == 0;
}

static void type_add(struct list_txt *l, uint64_t type)
{
	char txt[24];

	snprintf(txt, sizeof(txt), "%llu", (unsigned long long)type);
	list_add(l, h3_grease(type) ? "GREASE" : txt);
}

/* integer with a prefix of <bits> bits (RFC 7541, 5.1) */
static int pfx_int(const uint8_t **p, const uint8_t *end, int bits, uint64_t *v)
{
	uint64_t max = (1U << bits) - 1;
	unsigned int shift = 0;
	uint8_t c;

	if (*p >= end)
		return 0;
	*v = *(*p)++ & max;
	if (*v < max)
		return 1;
	do {
		if (*p >= end || shift > 56)
			return 0;
		c = *(*p)++;
		*v += (uint64_t)(c & 0x7f) << shift;
		shift += 7;
	} while (c & 0x80);
	return 1;
}

struct qpack {
	unsigned int huffman, raw, longer;      /* strings; not the shorter coding */
	int bad;                                /* one does not decode */
	struct list_txt order;
};

/* a string: skips it, and notes whether the client Huffman-coded it, and
 * whether that was the shorter way
 */
static int qpack_str(struct qpack *q, const uint8_t **p, const uint8_t *end, int bits,
                     struct xstr *plain)
{
	char tmp[MAX_HEADERS * 8 / 5 + 2];      /* the shortest code has 5 bits */
	uint64_t n;
	int coded, len;

	if (*p >= end)
		return 0;
	coded = (**p >> bits) & 1;
	if (!pfx_int(p, end, bits, &n) || n > (uint64_t)(end - *p))
		return 0;
	if (n > MAX_HEADERS)
		return 0;
	*plain = xstr2(coded ? NULL : *p, n);
	if (coded) {
		q->huffman++;
		len = huff_dec(*p, n, tmp, n * 8 / 5 + 1);
		if (len < 0)
			q->bad = 1;
		else if (n > (uint64_t)len)
			q->longer++;
	}
	else {
		q->raw++;
		if (n)
			memcpy(tmp, *p, n);
		tmp[n] = 0;
		if (!memchr(tmp, 0, n) && huff_enc(tmp, NULL) < (int)n)
			q->longer++;
	}
	*p += n;
	return 1;
}

static void qpack_pseudo(struct qpack *q, uint64_t idx)
{
	if (idx == 0)
		list_add(&q->order, "a");
	else if (idx == 1)
		list_add(&q->order, "p");
	else if (idx >= 15 && idx <= 21)
		list_add(&q->order, "m");
	else if (idx == 22 || idx == 23)
		list_add(&q->order, "s");
}

/* how the client coded the first request (RFC 9204, 4.5), not what it says */
static int qpack_shape(struct qpack *q, const uint8_t *p, const uint8_t *end, char *out, size_t size)
{
	unsigned int indexed = 0, name_ref = 0, literal = 0, post_idx = 0, post_ref = 0, dyn;
	uint64_t ric, delta, v;
	struct xstr s;
	int sign;

	if (!pfx_int(&p, end, 8, &ric) || p >= end)
		return 0;
	sign = *p >> 7;
	if (!pfx_int(&p, end, 7, &delta))
		return 0;
	dyn = ric != 0;

	while (p < end) {
		uint8_t c = *p;

		if (c & 0x80) {
			if (!pfx_int(&p, end, 6, &v))
				break;
			indexed++;
			if (c & 0x40)
				qpack_pseudo(q, v);
			else
				dyn = 1;
		}
		else if (c & 0x40) {
			if (!pfx_int(&p, end, 4, &v))
				break;
			name_ref++;
			if (c & 0x10)
				qpack_pseudo(q, v);
			else
				dyn = 1;
			if (!qpack_str(q, &p, end, 7, &s))
				break;
		}
		else if (c & 0x20) {
			literal++;
			if (!qpack_str(q, &p, end, 3, &s))
				break;
			if (xstr_eq(s, ":authority"))
				list_add(&q->order, "a");
			else if (xstr_eq(s, ":method"))
				list_add(&q->order, "m");
			else if (xstr_eq(s, ":path"))
				list_add(&q->order, "p");
			else if (xstr_eq(s, ":scheme"))
				list_add(&q->order, "s");
			if (!qpack_str(q, &p, end, 7, &s))
				break;
		}
		else if (c & 0x10) {
			if (!pfx_int(&p, end, 4, &v))
				break;
			post_idx++;
			dyn = 1;
		}
		else {
			if (!pfx_int(&p, end, 3, &v))
				break;
			post_ref++;
			dyn = 1;
			if (!qpack_str(q, &p, end, 7, &s))
				break;
		}
	}
	/* with the sign bit the base lies <delta> + 1 below */
	snprintf(out, size, "%llu:%s%llu:%u:%u:%u:%u:%u:%u", (unsigned long long)ric,
	         sign ? "-" : "", (unsigned long long)delta + sign, dyn, indexed, name_ref,
	         literal, post_idx, post_ref);
	return 1;
}

size_t xngin_h3_shape(const char *payload, size_t len, char *out, size_t size)
{
	const uint8_t *p = (const uint8_t *)payload;
	struct qpack q = { .order = { .cap = CAP_ORDER, .sep = ',' } };
	char txt[128];
	int known, n;

	known = qpack_shape(&q, p, p + (len < MAX_HEADERS ? len : MAX_HEADERS), txt, sizeof(txt)) &&
	        len <= MAX_HEADERS;
	n = snprintf(out, size, "%s|%.*s|%s", known ? txt : "u", (int)q.order.n, q.order.txt,
	             !known || q.bad || !(q.huffman + q.raw) ? "u" : !q.raw ? "all" :
	             !q.huffman ? "none" : !q.longer ? "if_shorter" : "mixed");
	return n > 0 && (size_t)n < size ? n : 0;
}

/* settings|ctrl_frames|uni_types|qpack|pseudo_header_order|huff; 0 until both
 * the SETTINGS and a request arrived
 */
int xngin_h3fp(struct xstr rec, int gaps, struct xbuf *out)
{
	struct list_txt set = { .cap = CAP_SETTINGS, .sep = ';' };
	struct list_txt ctrl = { .cap = CAP_TYPES, .sep = ',' };
	struct list_txt uni = { .cap = CAP_TYPES, .sep = ',' };
	struct xstr shape = { 0 };
	int settings = 0, cut, i;
	const uint8_t *p, *end;
	uint64_t id, v;
	uint8_t item;
	size_t n;

	while (rec_next(&rec, &item, &cut, &p, &n)) {
		end = p + n;
		switch (item) {
		case FP_H3_SETTINGS:
			for (i = 0; i < MAX_SETTINGS; i++) {
				char one[48];

				if (!quic_int(&p, end, &id) || !quic_int(&p, end, &v))
					break;
				snprintf(one, sizeof(one), "%llu:%llu", (unsigned long long)id,
				         (unsigned long long)v);
				list_add(&set, h3_grease(id) ? "GREASE" : one);
			}
			settings = !cut;
			break;
		case FP_H3_CTRL:
			type_add(&ctrl, be_num(p, n < 8 ? n : 8));
			break;
		case FP_H3_UNI:
			type_add(&uni, be_num(p, n < 8 ? n : 8));
			break;
		case FP_H3_HEADERS:
			shape = xstr2(p, n);
			break;
		}
	}
	if (!settings || !shape.n || shape.n > XNGIN_H3_SHAPE_MAX)
		return 0;
	put_list(out, &set);
	put_str(out, "|");
	if (gaps)
		put_str(out, "u|u");
	else {
		put_list(out, &ctrl);
		put_str(out, "|");
		put_list(out, &uni);
	}
	put_str(out, "|");
	xbuf_put(out, shape.p, shape.n);
	return !out->err;
}
