/* JA4 of a raw TLS ClientHello.
 *
 * Works on the raw bytes, not on OpenSSL's accessors: those hide the
 * extensions OpenSSL does not know, which would change the counts.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "xnap.h"

#define MAX_IDS 512

struct rd {
	const uint8_t *p, *end;
	int err;
};

static unsigned int rd_int(struct rd *r, int bytes)
{
	unsigned int v = 0;

	if (r->err || r->end - r->p < bytes) {
		r->err = 1;
		return 0;
	}
	while (bytes--)
		v = v << 8 | *r->p++;
	return v;
}

static struct rd rd_sub(struct rd *r, size_t n)
{
	struct rd s = { r->p, r->p, 1 };

	if (r->err || (size_t)(r->end - r->p) < n) {
		r->err = 1;
		return s;
	}
	s.end = r->p + n;
	s.err = 0;
	r->p += n;
	return s;
}

static int is_grease(unsigned int v)
{
	return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}

static int cmp_u16(const void *a, const void *b)
{
	return (int)*(const uint16_t *)a - (int)*(const uint16_t *)b;
}

static const char hex[] = "0123456789abcdef";

static size_t put_ids(char *out, const uint16_t *ids, size_t n)
{
	size_t i, len = 0;

	for (i = 0; i < n; i++) {
		if (i)
			out[len++] = ',';
		out[len++] = hex[ids[i] >> 12];
		out[len++] = hex[ids[i] >> 8 & 15];
		out[len++] = hex[ids[i] >> 4 & 15];
		out[len++] = hex[ids[i] & 15];
	}
	return len;
}

/* Looking the algorithm up takes OpenSSL longer than to hash what we have: each
 * thread does it once.
 */
static __thread EVP_MD_CTX *sha;

void xngin_hash_free(void)
{
	EVP_MD_CTX_free(sha);
	sha = NULL;
}

/* the first 12 digits of the SHA-256; 0 when it could not be made */
int xngin_hash12(const void *p, size_t n, char out[13])
{
	uint8_t md[EVP_MAX_MD_SIZE];
	int i, ok;

	if (sha)
		ok = EVP_DigestInit_ex(sha, NULL, NULL);
	else {
		sha = EVP_MD_CTX_new();
		ok = sha && EVP_DigestInit_ex(sha, EVP_sha256(), NULL);
	}
	if (ok != 1 || EVP_DigestUpdate(sha, p, n) != 1 || EVP_DigestFinal_ex(sha, md, NULL) != 1) {
		xngin_hash_free();
		return 0;
	}
	for (i = 0; i < 12; i++)
		out[i] = hex[i % 2 ? md[i / 2] & 15 : md[i / 2] >> 4];
	out[12] = 0;
	return 1;
}

static int is_alnum(uint8_t c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
	       (c >= 'A' && c <= 'Z');
}

/* first and last character of the first ALPN value */
static void alpn_chars(struct rd ext, char out[2])
{
	struct rd list, v;
	uint8_t a, z;

	out[0] = out[1] = '0';
	list = rd_sub(&ext, rd_int(&ext, 2));
	v = rd_sub(&list, rd_int(&list, 1));
	if (list.err || v.err || v.p == v.end)
		return;
	a = v.p[0];
	z = v.end[-1];
	if (is_alnum(a) && is_alnum(z)) {
		out[0] = a;
		out[1] = z;
	}
	else {
		out[0] = hex[a >> 4];
		out[1] = hex[z & 15];
	}
}

static const char *ver_str(unsigned int v)
{
	switch (v) {
	case 0x0304: return "13";
	case 0x0303: return "12";
	case 0x0302: return "11";
	case 0x0301: return "10";
	case 0x0300: return "s3";
	case 0x0002: return "s2";
	case 0xfeff: return "d1";
	case 0xfefd: return "d2";
	case 0xfefc: return "d3";
	}
	return "00";
}

size_t xngin_ja4(const uint8_t *ch, size_t n, char transport,
                 char out[XNGIN_JA4_LEN + 1], char *one)
{
	uint16_t ciphers[MAX_IDS], exts[MAX_IDS], sigs[MAX_IDS];
	size_t nc = 0, ne = 0, ns = 0, no = 0, total = 0, len, i;
	unsigned int ver, best = 0;
	char b_hash[13] = "000000000000", c_hash[13] = "000000000000",
	     o_hash[13] = "000000000000", alpn[2] = { '0', '0' };
	struct rd r = { ch, ch + n, 0 }, s, l;
	int sni = 0, ret;
	char *txt;

	if (rd_int(&r, 1) != 1)
		return 0;
	r = rd_sub(&r, rd_int(&r, 3));
	ver = rd_int(&r, 2);
	rd_sub(&r, 32);                         /* random */
	rd_sub(&r, rd_int(&r, 1));              /* session id */
	s = rd_sub(&r, rd_int(&r, 2));
	while (!s.err && s.p < s.end) {
		unsigned int c = rd_int(&s, 2);

		if (!s.err && !is_grease(c) && nc < MAX_IDS)
			ciphers[nc++] = c;
	}
	rd_sub(&r, rd_int(&r, 1));              /* compression methods */
	if (r.err)
		return 0;

	if (r.p < r.end)
		s = rd_sub(&r, rd_int(&r, 2));
	else
		s.p = s.end;
	while (!s.err && s.p < s.end) {
		unsigned int type = rd_int(&s, 2);
		struct rd e = rd_sub(&s, rd_int(&s, 2));

		if (s.err)
			break;
		if (is_grease(type))
			continue;
		total++;
		if (type == 0x0000) {
			sni = 1;
			continue;
		}
		if (type == 0x0010) {
			alpn_chars(e, alpn);
			continue;
		}
		if (type == 0x002b) {
			l = rd_sub(&e, rd_int(&e, 1));
			best = 0;
			while (!l.err && l.end - l.p >= 2) {
				unsigned int v = rd_int(&l, 2);

				if (!is_grease(v) && v > best)
					best = v;
			}
		}
		if (type == 0x000d) {
			l = rd_sub(&e, rd_int(&e, 2));
			ns = 0;
			while (!l.err && l.end - l.p >= 2 && ns < MAX_IDS) {
				unsigned int v = rd_int(&l, 2);

				if (!is_grease(v))
					sigs[ns++] = v;
			}
		}
		if (ne < MAX_IDS)
			exts[ne++] = type;
	}
	if (best)
		ver = best;

	qsort(ciphers, nc, sizeof(ciphers[0]), cmp_u16);
	qsort(exts, ne, sizeof(exts[0]), cmp_u16);

	txt = malloc(5 * 2 * MAX_IDS + 2);
	if (!txt)
		return 0;
	ret = !nc || xngin_hash12(txt, put_ids(txt, ciphers, nc), b_hash);
	if (ret && ne) {
		len = put_ids(txt, exts, ne);
		if (ns) {
			txt[len++] = '_';
			len += put_ids(txt + len, sigs, ns);
		}
		ret = xngin_hash12(txt, len, c_hash);
	}
	if (ret && one) {
		for (i = 0; i < ne; i++)
			if (exts[i] != 0x0029 && exts[i] != 0x0015)     /* pre_shared_key, padding */
				exts[no++] = exts[i];
		ret = !no || xngin_hash12(txt, put_ids(txt, exts, no), o_hash);
	}
	free(txt);
	if (!ret)
		return 0;

	if (one)
		snprintf(one, XNGIN_JA4_LEN + 1, "%c%s%c%02u%02u%c%c_%s_%s",
		         transport, ver_str(ver), sni ? 'd' : 'i',
		         (unsigned int)(nc > 99 ? 99 : nc),
		         (unsigned int)(no > 99 ? 99 : no),
		         alpn[0], alpn[1], b_hash, o_hash);
	len = snprintf(out, XNGIN_JA4_LEN + 1, "%c%s%c%02u%02u%c%c_%s_%s",
	               transport, ver_str(ver), sni ? 'd' : 'i',
	               (unsigned int)(nc > 99 ? 99 : nc),
	               (unsigned int)(total > 99 ? 99 : total),
	               alpn[0], alpn[1], b_hash, c_hash);
	return len == XNGIN_JA4_LEN ? len : 0;
}
