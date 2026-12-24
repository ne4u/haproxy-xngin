#ifndef XNGIN_FP_H
#define XNGIN_FP_H

#include "xnap.h"

#define XNGIN_JA4H_LEN  51      /* 12 + 3 times "_" and 12 */
#define XNGIN_JA4T_MAX  256
#define MAX_COOKIES     256     /* cookies hashed, at most */

/* the items of a mux's record: enum mux_fp_item in patches/ */
enum {
	FP_H2_SETTINGS = 1, FP_H2_WU, FP_H2_PRIORITY, FP_H2_PSEUDO,
	FP_H3_SETTINGS, FP_H3_CTRL, FP_H3_UNI, FP_H3_HEADERS,
};

/* <h3_host>: count an HTTP/3 client's :authority as Angie does. <raw>, unless
 * NULL, gets the unhashed form with only the names that pass <f>, or nothing
 * when that leaves out cookies.
 */
int xngin_ja4h(struct xstr method, int major, int minor, struct xstr headers, int h3_host,
               char out[XNGIN_JA4H_LEN + 1], struct xbuf *raw, const struct xnap_filter *f);
/* the time to live of a SYN, or -1 */
int xngin_syn_ttl(const uint8_t *p, size_t n);

#define XNGIN_QUIC_TPS_MAX 512

/* finds the QUIC transport parameters in a ClientHello: <tp> gets them as sent,
 * <ids> their numbers, <gir> whether Chrome's google_initial_rtt is there
 */
int xngin_quic_tp(struct xstr hello, struct xstr *tp, char ids[XNGIN_QUIC_TPS_MAX + 1], int *gir);
int xngin_ja4t(const uint8_t *p, size_t n, char out[XNGIN_JA4T_MAX]);
int xngin_h2fp(struct xstr rec, struct xbuf *out);
/* <gaps>: the lists of frames and streams may be wrong, "u" stands for them */
int xngin_h3fp(struct xstr rec, int gaps, struct xbuf *out);

#define XNGIN_H3_SHAPE_MAX 288

/* what the fingerprint tells of a HEADERS frame: qpack|pseudo_header_order|huff */
size_t xngin_h3_shape(const char *payload, size_t len, char *out, size_t size);

#endif
