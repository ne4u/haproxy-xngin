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

int xngin_ja4h(struct xstr method, int major, int minor, struct xstr headers,
               char out[XNGIN_JA4H_LEN + 1]);
int xngin_ja4t(const uint8_t *p, size_t n, char out[XNGIN_JA4T_MAX]);
int xngin_h2fp(struct xstr rec, struct xbuf *out);
int xngin_h3fp(struct xstr rec, struct xbuf *out);

#endif
