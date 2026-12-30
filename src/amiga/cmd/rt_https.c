/*
 * Riptide - HTTPS GET for rtupdate, through AmiSSL.
 *
 * AmiSSL 6 (OpenSSL 4.1, API AMISSL_V41x) is tried first, then 5.1-5.27
 * (OpenSSL 3, AMISSL_V303); the two have different jump tables
 * (src/amiga/cmd/amissl_lvos.txt). Our own declarations: AmiSSL's headers
 * are Apache-2.0, which doesn't mix with GPL-2.0-only code.
 *
 * Every connection: TLS 1.2 or later, the server's certificate checked
 * against AmiSSL's root certificates (AmiSSL:Certs, plus AmiSSL:UserCerts
 * when there is one), the host name checked against the certificate, SNI
 * sent. A redirect is only followed to another https:// URL, and checked
 * the same way. Read and write time out after a minute; Ctrl-C stops.
 *
 * OpenSSL wants far more stack than a Shell's 4 KB: callers run this
 * through https_run().
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "cmdlib.h"
#include "gen/bsdsocket_calls.h"
#include "rt_https.h"
#include "../../apps/update/update.h"
#include "rt/rt_version.h"
#include "gen/amisslmaster_calls.h"
#include "gen/amissl5_calls.h"
#include "gen/amissl6_calls.h"

struct Library *AmiSSLMasterBase, *AmiSSL5Base, *AmiSSL6Base;

/* amisslmaster.library's interface (libraries/amisslmaster.h) */
#define AMISSLMASTER_VERSION 5
#define API_V41X 47              /* AmiSSL 6.1 and later */
#define API_V303 21              /* AmiSSL 5.1 and later */
#define AmiSSL_SocketBase         (TAG_USER + 0x01)
#define AmiSSL_ErrNoPtr           (TAG_USER + 0x0b)
#define AmiSSL_UsesOpenSSLStructs (TAG_USER + 0x0c)
#define AmiSSL_GetAmiSSLBase      (TAG_USER + 0x0d)

/* OpenSSL's (ssl.h, tls1.h, x509_vfy.h) */
#define SSL_VERIFY_PEER                 1
#define SSL_CTRL_SET_TLSEXT_HOSTNAME    55
#define TLSEXT_NAMETYPE_host_name       0
#define SSL_CTRL_SET_MIN_PROTO_VERSION  123
#define TLS1_2_VERSION                  0x0303
#define SSL_ERROR_ZERO_RETURN           6
#define X509_V_OK                       0
#define X509_V_ERR_CERT_NOT_YET_VALID   9
#define X509_V_ERR_CERT_HAS_EXPIRED     10

#define CONNECT_MS    30000
#define IO_SECS       60
#define MAX_REDIRECTS 5

static int v6;
static LONG ssl_errno;
static APTR ctx;

/* the same call in either version */
#define TLS(f, ...) (v6 ? S6_##f(__VA_ARGS__) : S5_##f(__VA_ARGS__))
#define TLS0(f)     (v6 ? S6_##f() : S5_##f())

static int try_open(LONG api, struct Library **base)
{
	struct TagItem t[5];

	AmiSSLMasterBase = OpenLibrary((CONST_STRPTR)"amisslmaster.library", AMISSLMASTER_VERSION);
	if (!AmiSSLMasterBase)
		return -1;
	t[0].ti_Tag = AmiSSL_UsesOpenSSLStructs;
	t[0].ti_Data = FALSE;
	t[1].ti_Tag = AmiSSL_GetAmiSSLBase;
	t[1].ti_Data = (ULONG)base;
	t[2].ti_Tag = AmiSSL_SocketBase;
	t[2].ti_Data = (ULONG)SocketBase;
	t[3].ti_Tag = AmiSSL_ErrNoPtr;
	t[3].ti_Data = (ULONG)&ssl_errno;
	t[4].ti_Tag = TAG_DONE;
	t[4].ti_Data = 0;
	*base = NULL;
	if (OpenAmiSSLTagList(api, t) == 0 && *base)
		return 0;
	CloseLibrary(AmiSSLMasterBase);
	AmiSSLMasterBase = NULL;
	*base = NULL;
	return -1;
}

static void tls_error(const char *what, const char *host)
{
	static char b[200];
	ULONG e = TLS0(ERR_get_error);
	LONG er;

	if (e) {
		TLS(ERR_error_string_n, e, (STRPTR)b, sizeof(b));
		cl_error("%s %s: %s", what, host, b);
		while (TLS0(ERR_get_error))
			;
		return;
	}
	er = Errno();
	if (er == RT_EINTR || cl_break())
		cl_error("%s %s: interrupted", what, host);
	else if (er == RT_EWOULDBLOCK || er == RT_EAGAIN)
		cl_error("%s %s: timed out", what, host);
	else if (er)
		cl_error("%s %s: %s", what, host, cl_strerror((int)er));
	else
		cl_error("%s %s: the connection closed", what, host);
}

int https_open(void)
{
	static struct {
		u64  us;
		LONG ds[3];
		APTR task;
		ULONG sig;
	} seed;
	BPTR l;

	if (ctx)
		return 0;
	if (cl_need_socket() < 0)
		return -2;
	if (try_open(API_V41X, &AmiSSL6Base) == 0)
		v6 = 1;
	else if (try_open(API_V303, &AmiSSL5Base) == 0)
		v6 = 0;
	else
		return -1;
	/* AmiSSL seeds itself; this only adds to it */
	if (cl_need_timer() == 0)
		seed.us = cl_now_us64();
	DateStamp((APTR)seed.ds);
	seed.task = FindTask(NULL);
	seed.sig = SetSignal(0, 0);
	TLS(RAND_seed, &seed, (LONG)sizeof(seed));

	ctx = TLS(SSL_CTX_new, TLS0(TLS_client_method));
	if (!ctx) {
		tls_error("cannot set up TLS for", "rtupdate");
		https_close();
		return -2;
	}
	TLS(SSL_CTX_ctrl, ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, NULL);
	TLS(SSL_CTX_set_default_verify_paths, ctx);
	l = Lock((CONST_STRPTR)"AmiSSL:UserCerts", ACCESS_READ);
	if (l) {
		UnLock(l);
		TLS(SSL_CTX_load_verify_locations, ctx, NULL, (CONST_STRPTR)"AmiSSL:UserCerts");
	}
	TLS(SSL_CTX_set_verify, ctx, SSL_VERIFY_PEER, NULL);
	while (TLS0(ERR_get_error))
		;
	return 0;
}

void https_close(void)
{
	if (ctx) {
		TLS(SSL_CTX_free, ctx);
		ctx = NULL;
	}
	if (AmiSSLMasterBase) {
		CloseAmiSSL();
		CloseLibrary(AmiSSLMasterBase);
		AmiSSLMasterBase = NULL;
	}
	AmiSSL5Base = AmiSSL6Base = NULL;
}

const char *https_which(void)
{
	return v6 ? "AmiSSL 6" : "AmiSSL 5";
}

static struct up_http h;

/* one request; h holds the answer. 0, or -1 (printed) */
static int fetch(const struct up_url *u, const char *accept, u32 max,
                 int (*out)(void *ctx, const u8 *p, u32 n), void *octx)
{
	static char req[1400], agent[40];
	static u8 buf[4096];
	struct rt_timeval tv;
	APTR ssl = NULL;
	LONG n, v;
	int fd, r = -1, done = 0;

	fd = cl_connect_name(u->host, u->port, 0, CONNECT_MS, NULL);
	if (fd < 0) {
		cl_error("cannot connect to %s: %s", u->host, cl_strerror(-fd));
		return -1;
	}
	tv.tv_secs = IO_SECS;
	tv.tv_micro = 0;
	setsockopt(fd, RT_SOL_SOCKET, RT_SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, RT_SOL_SOCKET, RT_SO_SNDTIMEO, &tv, sizeof(tv));
	ssl = TLS(SSL_new, ctx);
	if (!ssl) {
		tls_error("cannot set up TLS for", u->host);
		goto out;
	}
	TLS(SSL_set_fd, ssl, fd);
	TLS(SSL_ctrl, ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, (APTR)u->host);
	if (!TLS(X509_VERIFY_PARAM_set1_host, TLS(SSL_get0_param, ssl), (CONST_STRPTR)u->host, 0)) {
		tls_error("cannot check the name of", u->host);
		goto out;
	}
	if (TLS(SSL_connect, ssl) != 1) {
		v = TLS(SSL_get_verify_result, ssl);
		if (v != X509_V_OK) {
			cl_error("%s: the certificate is not trusted: %s", u->host,
			         (const char *)TLS(X509_verify_cert_error_string, v));
			if (v == X509_V_ERR_CERT_NOT_YET_VALID || v == X509_V_ERR_CERT_HAS_EXPIRED)
				cl_printf("Is the Amiga's clock right? \"Riptide NTP SYNC\" sets it from the network.\n");
			while (TLS0(ERR_get_error))
				;
		} else {
			tls_error("TLS failed with", u->host);
		}
		goto out;
	}
	if (TLS(SSL_get_verify_result, ssl) != X509_V_OK) {
		cl_error("%s: the certificate is not trusted", u->host);
		goto out;
	}
	rt_snprintf(agent, sizeof(agent), "Riptide-rtupdate/%s", RIPTIDE_VERSION_STRING);
	n = up_http_request(req, sizeof(req), u, accept, agent);
	if (n < 0 || TLS(SSL_write, ssl, req, n) != n) {
		tls_error("cannot send to", u->host);
		goto out;
	}
	up_http_init(&h, max, out, octx);
	while (!done) {
		n = TLS(SSL_read, ssl, buf, (LONG)sizeof(buf));
		if (n > 0) {
			r = up_http_feed(&h, buf, (u32)n);
			done = r != 0;
			continue;
		}
		if (TLS(SSL_get_error, ssl, n) == SSL_ERROR_ZERO_RETURN) {
			r = up_http_eof(&h);
		} else {
			tls_error("cannot read from", u->host);
			h.why = NULL;
			r = -1;
		}
		done = 1;
	}
	if (r < 0) {
		if (h.why)
			cl_error("%s: %s", u->host, h.why);
		r = -1;
	} else {
		TLS(SSL_shutdown, ssl);
		r = 0;
	}
out:
	if (ssl)
		TLS(SSL_free, ssl);
	CloseSocket(fd);
	return r;
}

int https_get(const char *url, const char *accept, u32 max,
              int (*out)(void *ctx, const u8 *p, u32 n), void *octx)
{
	static struct up_url u, nu;
	int hop;

	if (up_url_parse(url, &u) < 0) {
		cl_error("not an https:// URL: %s", url);
		return -1;
	}
	for (hop = 0;; hop++) {
		if (fetch(&u, accept, max, out, octx) < 0)
			return -1;
		if (h.status == 200)
			return 0;
		if (h.status < 300 || h.status > 308 || h.status == 304 || h.status == 305 || h.status == 306) {
			cl_error("%s: HTTP %d", u.host, h.status);
			return -1;
		}
		if (!h.location[0]) {
			cl_error("%s: a redirect (%d) without a Location", u.host, h.status);
			return -1;
		}
		if (hop == MAX_REDIRECTS) {
			cl_error("%s: too many redirects", u.host);
			return -1;
		}
		if (up_url_resolve(&u, h.location, &nu) < 0) {
			cl_error("%s: won't follow a redirect away from https", u.host);
			return -1;
		}
		u = nu;
	}
}

#if !defined(__VBCC__)
struct cl_stackswap {           /* exec's struct StackSwapStruct */
	APTR  stk_Lower;
	ULONG stk_Upper;
	APTR  stk_Pointer;
};
/* src/amiga/bigstack.S */
LONG rt_bigstack(LONG (*fn)(LONG), LONG arg, struct cl_stackswap *sss);
#endif

LONG https_run(LONG (*fn)(LONG), LONG arg)
{
#if defined(__VBCC__)
	return fn(arg);                  /* vbcc's start-up gave us __stack */
#else
	struct cl_stackswap sss;
	APTR stk = AllocVec(HTTPS_STACK, MEMF_ANY);
	LONG r;

	if (!stk) {
		cl_error("not enough memory for a %lu KB stack", (unsigned long)(HTTPS_STACK / 1024));
		return 20;
	}
	sss.stk_Lower = stk;
	sss.stk_Upper = (ULONG)stk + HTTPS_STACK;
	sss.stk_Pointer = (APTR)sss.stk_Upper;
	r = rt_bigstack(fn, arg, &sss);
	FreeVec(stk);
	return r;
#endif
}
