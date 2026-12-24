/* JA4 of the ClientHello and the bans on it.
 *
 * The hello is captured from OpenSSL's message callback, which runs before
 * the ClientHello callback: by the time HAProxy would pick a certificate the
 * JA4 is known, and a banned client gets an alert instead of a handshake.
 */
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/errors.h>
#include <haproxy/listener.h>
#include <haproxy/openssl-compat.h>
#include <haproxy/proxy.h>
#include <haproxy/ssl_sock.h>
#include <haproxy/tools.h>

#include "xngin.h"

#if !defined(HAVE_SSL_CLIENT_HELLO_CB) || defined(OPENSSL_IS_BORINGSSL) || defined(OPENSSL_IS_AWSLC)
#define XNGIN_NO_TLS_INSPECT
#endif

struct hello {
	char ja4[XNGIN_JA4_LEN + 1];    /* empty: it did not parse */
	size_t len;
	uint8_t raw[VAR_ARRAY];
};

static int hello_idx = -1;      /* struct hello of an SSL */
static int inspect_idx = -1;    /* set on the SSL_CTX of an inspected bind */

#ifndef XNGIN_NO_TLS_INSPECT

static void hello_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
                       long argl, void *argp)
{
	free(ptr);
}

/* sees every TLS message of the process; keeps the first ClientHello of the
 * connections accepted by an inspected bind line
 */
static void hello_capture(int write_p, int version, int content_type,
                          const void *buf, size_t len, SSL *ssl)
{
	const uint8_t *msg = buf;
	struct hello *h;

	if (write_p || content_type != SSL3_RT_HANDSHAKE || len < 4 ||
	    msg[0] != SSL3_MT_CLIENT_HELLO || !SSL_is_server(ssl))
		return;
	if (!SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), inspect_idx) ||
	    SSL_get_ex_data(ssl, hello_idx))
		return;

	h = malloc(sizeof(*h) + len);
	if (!h)
		return;
	h->len = len;
	memcpy(h->raw, msg, len);
	if (!xngin_ja4(h->raw, len, SSL_get_ex_data(ssl, ssl_app_data_index) ? 't' : 'q', h->ja4))
		h->ja4[0] = 0;
	if (!SSL_set_ex_data(ssl, hello_idx, h))
		free(h);
}

/* stands in front of HAProxy's own callback, which selects the certificate */
static int hello_check(SSL *ssl, int *al, void *arg)
{
	struct hello *h = SSL_get_ex_data(ssl, hello_idx);

	if (h && xngin_banned(XNGIN_BAN_JA4, h->ja4)) {
		*al = SSL_AD_ACCESS_DENIED;
		return SSL_CLIENT_HELLO_ERROR;
	}
	return ssl_sock_switchctx_cbk(ssl, al, arg);
}

/* Part of the configuration check, so that "haproxy -c" reports it too. */
int xngin_tls_check(struct xngin_conf *conf, char **err)
{
	struct bind_conf *bc;

	list_for_each_entry(bc, &conf->px->conf.bind, by_fe)
		if (bc->options & BC_O_USE_SSL)
			return 1;
	memprintf(err, "'tls-inspect' has no effect: no 'ssl' bind line in this proxy");
	return 0;
}

/* Called once the bind lines of <conf>'s proxy have their contexts. */
int xngin_tls_enable(struct xngin_conf *conf, char **err)
{
	struct bind_conf *bc;
	int found = 0;

	if (hello_idx < 0) {
		hello_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, hello_free);
		inspect_idx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
		if (hello_idx < 0 || inspect_idx < 0 ||
		    !ssl_sock_register_msg_callback(hello_capture)) {
			memprintf(err, "cannot hook into the TLS handshake");
			return 0;
		}
	}
	list_for_each_entry(bc, &conf->px->conf.bind, by_fe) {
		if (!bc->initial_ctx)
			continue;
		if (!SSL_CTX_set_ex_data(bc->initial_ctx, inspect_idx, conf)) {
			memprintf(err, "out of memory");
			return 0;
		}
		SSL_CTX_set_client_hello_cb(bc->initial_ctx, hello_check, NULL);
		found = 1;
	}
	if (!found)
		memprintf(err, "'tls-inspect' found no TLS context to hook into");
	return found;
}

static struct hello *conn_hello(struct connection *conn)
{
	SSL *ssl = conn && hello_idx >= 0 ? ssl_sock_get_ssl_object(conn) : NULL;

	return ssl ? SSL_get_ex_data(ssl, hello_idx) : NULL;
}

/* the client's JA4, or NULL */
const char *xngin_tls_ja4(struct connection *conn)
{
	struct hello *h = conn_hello(conn);

	return h && h->ja4[0] ? h->ja4 : NULL;
}

/* the raw ClientHello; its <p> is NULL when there is none */
struct xstr xngin_tls_hello(struct connection *conn)
{
	struct hello *h = conn_hello(conn);

	return h ? xstr2(h->raw, h->len) : xstr2(NULL, 0);
}

#else

int xngin_tls_check(struct xngin_conf *conf, char **err)
{
	memprintf(err, "'tls-inspect' needs OpenSSL's ClientHello callback, which this build has not");
	return 0;
}

int xngin_tls_enable(struct xngin_conf *conf, char **err)
{
	return xngin_tls_check(conf, err);
}

const char *xngin_tls_ja4(struct connection *conn)
{
	return NULL;
}

struct xstr xngin_tls_hello(struct connection *conn)
{
	return xstr2(NULL, 0);
}

#endif
