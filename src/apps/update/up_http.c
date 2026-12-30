/*
 * Riptide - the HTTP/1.1 parts of rtupdate (RFC 9110, RFC 9112): https
 * URLs, the request, and a response parser fed whatever the TLS layer
 * hands over. Portable; the TLS itself is AmiSSL's (src/amiga/cmd).
 *
 * Only what a GET from GitHub needs: a status line, headers (Location,
 * Content-Length, Transfer-Encoding: chunked), the body with its length,
 * its chunks or up to the end of the connection. Everything has a limit,
 * because the other end may be anyone: header lines, header count,
 * chunk sizes and the body.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "update.h"

static int lower(int c)
{
	return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

static char *colon(char *s, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		if (s[i] == ':')
			return s + i;
	return NULL;
}

static int casecmp_n(const char *a, const char *b, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		if (lower((u8)a[i]) != lower((u8)b[i]))
			return 1;
	return 0;
}

int up_url_parse(const char *url, struct up_url *u)
{
	const char *h, *p;
	u32 n, i;

	memset(u, 0, sizeof(*u));
	if (casecmp_n(url, "https://", 8))
		return -1;                       /* https only: never plain http */
	for (i = 0; url[i]; i++)
		if ((u8)url[i] <= ' ' || (u8)url[i] >= 127)
			return -1;                   /* no spaces, CR/LF or 8-bit */
	h = url + 8;
	for (p = h; *p && *p != '/' && *p != ':' && *p != '?' && *p != '#'; p++) {
		char c = *p;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'))
			return -1;                   /* no user@, no [IPv6] */
	}
	n = (u32)(p - h);
	if (!n || n >= sizeof(u->host))
		return -1;
	memcpy(u->host, h, n);
	u->host[n] = 0;
	u->port = 443;
	if (*p == ':') {
		u32 v = 0;
		p++;
		if (*p < '0' || *p > '9')
			return -1;
		while (*p >= '0' && *p <= '9') {
			v = v * 10 + (u32)(*p++ - '0');
			if (v > 65535)
				return -1;
		}
		if (!v)
			return -1;
		u->port = (u16)v;
	}
	if (*p == '#')
		p += strlen(p);                  /* a fragment isn't sent */
	if (!*p) {
		strcpy(u->path, "/");
		return 0;
	}
	if (*p != '/' && *p != '?')
		return -1;
	n = 0;
	if (*p == '?')
		u->path[n++] = '/';
	while (*p && *p != '#') {
		if (n + 1 >= sizeof(u->path))
			return -1;
		u->path[n++] = *p++;
	}
	u->path[n] = 0;
	return 0;
}

int up_url_resolve(const struct up_url *base, const char *loc, struct up_url *out)
{
	u32 i;

	if (!casecmp_n(loc, "https://", 8))
		return up_url_parse(loc, out);
	if (!casecmp_n(loc, "http://", 7))
		return -1;                       /* never downgrade */
	if (loc[0] != '/' || loc[1] == '/')
		return -1;                       /* only absolute paths */
	for (i = 0; loc[i]; i++)
		if ((u8)loc[i] <= ' ' || (u8)loc[i] >= 127)
			return -1;
	if (i >= sizeof(out->path))
		return -1;
	*out = *base;
	strcpy(out->path, loc);
	{
		char *f = strchr(out->path, '#');
		if (f)
			*f = 0;
	}
	return 0;
}

int up_http_request(char *buf, u32 n, const struct up_url *u, const char *accept, const char *agent)
{
	char port[8] = "";
	u32 need;

	if (u->port != 443)
		rt_snprintf(port, sizeof(port), ":%u", (unsigned)u->port);
	need = (u32)rt_snprintf(buf, n,
	                        "GET %s HTTP/1.1\r\n"
	                        "Host: %s%s\r\n"
	                        "User-Agent: %s\r\n"
	                        "Accept: %s\r\n"
	                        "Accept-Encoding: identity\r\n"
	                        "Connection: close\r\n"
	                        "\r\n",
	                        u->path, u->host, port, agent, accept);
	return need < n ? (int)need : -1;
}

/* ---- the response ---- */

enum { S_STATUS, S_HEADER, S_BODY, S_CSIZE, S_CDATA, S_CCRLF, S_TRAILER, S_DONE };

void up_http_init(struct up_http *h, u32 max_body, int (*out)(void *ctx, const u8 *p, u32 n), void *octx)
{
	memset(h, 0, sizeof(*h));
	h->state = S_STATUS;
	h->clen = -1;
	h->max_body = max_body;
	h->out = out;
	h->octx = octx;
}

static int fail(struct up_http *h, const char *why)
{
	h->why = why;
	h->state = S_DONE;
	return -1;
}

static int header_line(struct up_http *h)
{
	char *l = h->line, *v;
	u32 n = h->ll, nl;

	if (h->state == S_STATUS) {
		/* HTTP/1.x NNN reason */
		if (n < 12 || memcmp(l, "HTTP/1.", 7) || l[8] != ' ' ||
		    l[9] < '1' || l[9] > '5' || l[10] < '0' || l[10] > '9' || l[11] < '0' || l[11] > '9')
			return fail(h, "not an HTTP response");
		h->status = (l[9] - '0') * 100 + (l[10] - '0') * 10 + (l[11] - '0');
		if (h->status >= 100 && h->status < 200) {
			h->interim = 1;              /* 1xx: its headers end, then the real one */
		}
		h->state = S_HEADER;
		return 0;
	}
	if (!n) {
		/* the end of the headers */
		if (h->interim) {
			h->interim = 0;
			h->state = S_STATUS;
			return 0;
		}
		if (h->chunked) {
			h->clen = -1;                /* chunked wins (RFC 9112 6.3) */
			h->state = S_CSIZE;
		}
		else if (h->clen == 0 || h->status == 204 || h->status == 304)
			h->state = S_DONE;
		else
			h->state = S_BODY;
		if (h->clen > 0 && (u32)h->clen > h->max_body && h->status == 200)
			return fail(h, "too big");
		return h->state == S_DONE ? 1 : 0;
	}
	if (++h->nheaders > 100)
		return fail(h, "too many header lines");
	if (l[0] == ' ' || l[0] == '\t')
		return fail(h, "folded header line");
	v = colon(l, n);
	if (!v)
		return fail(h, "bad header line");
	nl = (u32)(v - l);
	v++;
	while (*v == ' ' || *v == '\t')
		v++;
	{
		/* trailing white space off */
		char *e = l + n;
		while (e > v && (e[-1] == ' ' || e[-1] == '\t'))
			*--e = 0;
	}
	if (nl == 14 && !casecmp_n(l, "content-length", 14)) {
		u32 x = 0;
		if (!*v)
			return fail(h, "bad Content-Length");
		for (; *v; v++) {
			if (*v < '0' || *v > '9' || x > 0x7fffffffu / 10 - 1)
				return fail(h, "bad Content-Length");
			x = x * 10 + (u32)(*v - '0');
		}
		if (h->clen >= 0 && (u32)h->clen != x)
			return fail(h, "two Content-Lengths");
		h->clen = (s32)x;
	} else if (nl == 17 && !casecmp_n(l, "transfer-encoding", 17)) {
		/* the last coding must be chunked (RFC 9112 6.1); nothing else is
		 * asked for (Accept-Encoding: identity) */
		u32 vl = (u32)strlen(v);
		if (vl < 7 || casecmp_n(v + vl - 7, "chunked", 7))
			return fail(h, "a transfer coding other than chunked");
		h->chunked = 1;
	} else if (nl == 8 && !casecmp_n(l, "location", 8)) {
		if (strlen(v) >= sizeof(h->location))
			return fail(h, "Location too long");
		strcpy(h->location, v);
	}
	return 0;
}

static int body(struct up_http *h, const u8 *p, u32 n)
{
	if (h->status != 200)
		return 0;                        /* a redirect's or error's body: dropped */
	if (n > h->max_body - h->got)
		return fail(h, "too big");
	h->got += n;
	if (h->out && h->out(h->octx, p, n) < 0)
		return fail(h, "cannot write");
	return 0;
}

int up_http_feed(struct up_http *h, const u8 *p, u32 n)
{
	u32 i = 0;

	while (i < n) {
		switch (h->state) {
		case S_STATUS:
		case S_HEADER:
		case S_CSIZE:
		case S_CCRLF:
		case S_TRAILER: {
			/* a line, up to CRLF (a bare LF is taken too) */
			u8 c = p[i++];
			int r = 0;
			if (c == '\r')
				break;
			if (c != '\n') {
				if (h->ll + 1 >= sizeof(h->line)) {
					if (h->state == S_HEADER && h->ll >= 8 && !casecmp_n(h->line, "location", 8))
						return fail(h, "Location too long");
					if (h->state != S_HEADER)
						return fail(h, "line too long");
					h->longline = 1;     /* a long header we don't use: cut */
					continue;
				}
				if (!c)
					return fail(h, "NUL in the headers");
				h->line[h->ll++] = (char)c;
				if (++h->hbytes > 65536)
					return fail(h, "headers too long");
				continue;
			}
			h->line[h->ll] = 0;
			if (h->state == S_STATUS || h->state == S_HEADER) {
				if (h->longline && h->ll) {
					/* cut long line: only a name we act on matters */
					char *v = colon(h->line, h->ll);
					u32 nl = v ? (u32)(v - h->line) : 0;
					if ((nl == 14 && !casecmp_n(h->line, "content-length", 14)) ||
					    (nl == 17 && !casecmp_n(h->line, "transfer-encoding", 17)))
						return fail(h, "header line too long");
					h->longline = 0;
					h->ll = 0;
					if (++h->nheaders > 100)
						return fail(h, "too many header lines");
					continue;
				}
				r = header_line(h);
			} else if (h->state == S_CSIZE) {
				u32 x = 0, k, digits = 0;
				for (k = 0; k < h->ll; k++) {
					int c2 = lower((u8)h->line[k]), d;
					if (c2 == ';' || c2 == ' ' || c2 == '\t')
						break;           /* chunk extensions ignored */
					d = c2 >= '0' && c2 <= '9' ? c2 - '0' : c2 >= 'a' && c2 <= 'f' ? c2 - 'a' + 10 : -1;
					if (d < 0 || x > 0x0fffffffu)
						return fail(h, "bad chunk size");
					x = x << 4 | (u32)d;
					digits++;
				}
				if (!digits)
					return fail(h, "bad chunk size");
				h->chunk_left = x;
				h->state = x ? S_CDATA : S_TRAILER;
			} else if (h->state == S_CCRLF) {
				if (h->ll)
					return fail(h, "chunk not followed by CRLF");
				h->state = S_CSIZE;
			} else {                       /* trailer lines, up to an empty one */
				if (!h->ll) {
					h->state = S_DONE;
					r = 1;
				} else if (++h->nheaders > 100)
					return fail(h, "too many trailer lines");
			}
			h->ll = 0;
			if (r)
				return r;
			break;
		}
		case S_BODY: {
			u32 k = n - i;
			if (h->clen >= 0 && k > (u32)h->clen - h->body_seen)
				k = (u32)h->clen - h->body_seen;
			if (body(h, p + i, k) < 0)
				return -1;
			h->body_seen += k;
			i += k;
			if (h->clen >= 0 && h->body_seen == (u32)h->clen) {
				h->state = S_DONE;
				return 1;
			}
			break;
		}
		case S_CDATA: {
			u32 k = n - i;
			if (k > h->chunk_left)
				k = h->chunk_left;
			if (body(h, p + i, k) < 0)
				return -1;
			h->chunk_left -= k;
			i += k;
			if (!h->chunk_left)
				h->state = S_CCRLF;
			break;
		}
		default:
			return 1;                    /* anything after the end: ignored */
		}
		if (h->state == S_DONE)
			return h->why ? -1 : 1;
	}
	return h->state == S_DONE ? 1 : 0;
}

int up_http_eof(struct up_http *h)
{
	if (h->state == S_DONE)
		return h->why ? -1 : 1;
	if (h->state == S_BODY && h->clen < 0)
		return 1;                        /* the body ran to the end */
	return fail(h, h->state == S_STATUS && !h->ll ? "no answer" : "connection closed early");
}
