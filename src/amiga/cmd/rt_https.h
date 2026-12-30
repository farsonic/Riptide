/*
 * Riptide - HTTPS GET for rtupdate, through AmiSSL (6.x, or 5.1 and
 * later). The HTTP itself is src/apps/update/up_http.c.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_HTTPS_H
#define RT_HTTPS_H

#include "rt/rt_types.h"

/* open AmiSSL; 0, -1 when it isn't installed (nothing printed), -2 when
 * it is but TLS can't be set up (printed) */
int  https_open(void);
void https_close(void);
const char *https_which(void);     /* "AmiSSL 6" or "AmiSSL 5" */

/* GET url (https only), following up to 5 redirects (https only). The
 * body of the final 200 answer goes to out, at most max bytes. 0 on
 * success; -1 with the reason printed. */
int  https_get(const char *url, const char *accept, u32 max,
               int (*out)(void *ctx, const u8 *p, u32 n), void *ctx);

/* fn(arg) on a stack big enough for OpenSSL (gcc: StackSwap; vbcc:
 * rtupdate's __stack) */
#define HTTPS_STACK (128 * 1024)
LONG https_run(LONG (*fn)(LONG), LONG arg);

#endif
