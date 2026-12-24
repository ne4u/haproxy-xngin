/* JA4 of the ClientHello, the bans on it and "tls-deny".
 *
 * The hello is captured from the library's message callback, which runs before
 * the ClientHello callback (AWS-LC: the certificate selection callback): by the
 * time HAProxy would pick a certificate the JA4 is known, and a banned client
 * gets an alert instead of a handshake.
 */
#include <netinet/tcp.h>
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/clock.h>
#include <haproxy/connection.h>
#include <haproxy/errors.h>
#include <haproxy/filters.h>
#include <haproxy/listener.h>
#include <haproxy/openssl-compat.h>
#include <haproxy/proxy.h>
#include <haproxy/ssl_sock.h>
#include <haproxy/tools.h>

#include "xngin.h"

#if !defined(HAVE_SSL_CLIENT_HELLO_CB) || defined(OPENSSL_IS_BORINGSSL)
#define XNGIN_NO_TLS_INSPECT
#endif

#ifndef XNGIN_NO_TLS_INSPECT

static int hello_idx = -1;      /* struct xngin_hello of an SSL */
static int inspect_idx = -1;    /* the proxy, on the SSL_CTX of an inspected bind */

static void hello_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
                       long argl, void *argp)
{
	free(ptr);
}

/* The filters of <px>, the frontend of a client. Those of the backends are not
 * known yet during the handshake.
 */
static int px_shows(const struct proxy *px)
{
	struct flt_conf *f;

	list_for_each_entry(f, &px->filter_configs, list)
		if (f->id == xngin_id && ((struct xngin_conf *)f->conf)->tls_inspect)
			return 1;
	return 0;
}

static int px_refuses(const struct proxy *px, const char *ja4)
{
	const struct xngin_conf *conf;
	struct flt_conf *f;
	int i;

	list_for_each_entry(f, &px->filter_configs, list) {
		if (f->id != xngin_id)
			continue;
		conf = f->conf;
		if (conf->tls_deny && xstr_in_list(xstr2(conf->tls_deny, strlen(conf->tls_deny)),
		                                   xstr2(ja4, strlen(ja4))))
			return 1;
		for (i = 0; i < conf->nb_steps; i++)
			if (xngin_banned(conf->steps[i].grp, XNGIN_BAN_JA4, ja4))
				return 1;
	}
	return 0;
}

/* The round trip as the kernel measured it; over QUIC, the time the client
 * took to complete the handshake.
 */
static int64_t round_trip(SSL *ssl, const struct xngin_hello *h)
{
#if defined(TCP_INFO) && defined(__linux__)
	struct connection *conn = SSL_get_ex_data(ssl, ssl_app_data_index);
	struct tcp_info info;
	socklen_t len = sizeof(info);

	if (!h->quic && conn_fd(conn) >= 0 &&
	    getsockopt(conn_fd(conn), IPPROTO_TCP, TCP_INFO, &info, &len) == 0)
		return info.tcpi_rtt;
#endif
	return now_mono_time() / 1000 - h->since;
}

/* sees every TLS message of the process; keeps the first ClientHello of the
 * connections accepted by an inspected bind line, and notes the end of their
 * handshake
 */
static void hello_capture(int write_p, int version, int content_type,
                          const void *buf, size_t len, SSL *ssl)
{
	const uint8_t *msg = buf;
	struct xngin_hello *h;
	const struct proxy *px;

	if (write_p || content_type != SSL3_RT_HANDSHAKE || len < 4 || !SSL_is_server(ssl) ||
	    (msg[0] != SSL3_MT_CLIENT_HELLO && msg[0] != SSL3_MT_FINISHED))
		return;
	h = SSL_get_ex_data(ssl, hello_idx);
	if (msg[0] == SSL3_MT_FINISHED) {
		if (h && h->rtt < 0)
			h->rtt = round_trip(ssl, h);
		return;
	}
	px = SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), inspect_idx);
	if (!px || h)
		return;

	h = calloc(1, sizeof(*h) + len);
	if (!h)
		return;
	h->len = len;
	h->rtt = -1;
	h->since = now_mono_time() / 1000;
	h->shown = px_shows(px);
	h->quic = SSL_get_ex_data(ssl, ssl_app_data_index) == NULL;
	memcpy(h->raw, msg, len);
	if (!xngin_ja4(h->raw, len, h->quic ? 'q' : 't', h->ja4, h->ja4one))
		h->ja4[0] = h->ja4one[0] = 0;
	if (!SSL_set_ex_data(ssl, hello_idx, h))
		free(h);
}

static int hello_refused(const SSL *ssl)
{
	const struct proxy *px = SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), inspect_idx);
	const struct xngin_hello *h = SSL_get_ex_data(ssl, hello_idx);

	return h && px && h->ja4[0] && px_refuses(px, h->ja4);
}

/* stands in front of HAProxy's own callback, which selects the certificate */
#ifdef OPENSSL_IS_AWSLC
static enum ssl_select_cert_result_t hello_check(const SSL_CLIENT_HELLO *hello)
{
	if (hello_refused(hello->ssl)) {
		/* AWS-LC sends "handshake failure" unless an alert is out already */
		SSL_send_fatal_alert(hello->ssl, SSL_AD_ACCESS_DENIED);
		return ssl_select_cert_error;
	}
	return ssl_sock_switchctx_cbk(hello);
}
#else
static int hello_check(SSL *ssl, int *al, void *arg)
{
	if (hello_refused(ssl)) {
		*al = SSL_AD_ACCESS_DENIED;
		return SSL_CLIENT_HELLO_ERROR;
	}
	return ssl_sock_switchctx_cbk(ssl, al, arg);
}
#endif

/* Part of the configuration check, so that "haproxy -c" reports it too. */
int xngin_tls_check(struct xngin_conf *conf, char **err)
{
	struct bind_conf *bc;

	list_for_each_entry(bc, &conf->px->conf.bind, by_fe)
		if (bc->options & BC_O_USE_SSL)
			return 1;
	memprintf(err, "'%s' has no effect: no 'ssl' bind line in this proxy",
	          conf->tls_inspect ? "tls-inspect" : "tls-deny");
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
		if (!SSL_CTX_set_ex_data(bc->initial_ctx, inspect_idx, conf->px)) {
			memprintf(err, "out of memory");
			return 0;
		}
#ifdef OPENSSL_IS_AWSLC
		SSL_CTX_set_select_certificate_cb(bc->initial_ctx, hello_check);
#else
		SSL_CTX_set_client_hello_cb(bc->initial_ctx, hello_check, NULL);
#endif
		found = 1;
	}
	if (!found)
		memprintf(err, "'tls-inspect' and 'tls-deny' found no TLS context to hook into");
	return found;
}

/* the client's ClientHello, or NULL */
const struct xngin_hello *xngin_tls_hello(struct connection *conn)
{
	SSL *ssl = conn && hello_idx >= 0 ? ssl_sock_get_ssl_object(conn) : NULL;

	return ssl ? SSL_get_ex_data(ssl, hello_idx) : NULL;
}

#else

int xngin_tls_check(struct xngin_conf *conf, char **err)
{
	memprintf(err, "'tls-inspect' and 'tls-deny' need OpenSSL or AWS-LC, which this build has not");
	return 0;
}

int xngin_tls_enable(struct xngin_conf *conf, char **err)
{
	return xngin_tls_check(conf, err);
}

const struct xngin_hello *xngin_tls_hello(struct connection *conn)
{
	return NULL;
}

#endif
