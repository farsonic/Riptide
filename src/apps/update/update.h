/*
 * Riptide - rtupdate's portable parts: SHA-256/512, Ed25519 verification,
 * an LHA reader, the release checks (SHA256SUMS, its signature, versions,
 * the GitHub release JSON). The AmigaOS command is src/amiga/cmd/rtupdate.c.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_UPDATE_H
#define RT_UPDATE_H

#include "rt/rt_types.h"

struct up_sha256 { u32 h[8]; u64 len; u8 buf[64]; u32 n; };
struct up_sha512 { u64 h[8]; u64 len; u8 buf[128]; u32 n; };

void up_sha256_init(struct up_sha256 *s);
void up_sha256_update(struct up_sha256 *s, const void *data, u32 len);
void up_sha256_final(struct up_sha256 *s, u8 out[32]);
void up_sha256(const void *data, u32 len, u8 out[32]);
void up_sha512_init(struct up_sha512 *s);
void up_sha512_update(struct up_sha512 *s, const void *data, u32 len);
void up_sha512_final(struct up_sha512 *s, u8 out[64]);

/* 0 when sig is pk's Ed25519 signature of msg (RFC 8032), -1 if not */
int  up_ed25519_verify(const u8 sig[64], const void *msg, u32 len, const u8 pk[32]);

/* ---- LHA archives (lh0, lh5, lh6, lh7; header levels 0, 1, 2) ---- */

struct up_lha_entry {
	char name[256];      /* path with '/' between directories */
	char method[6];      /* "-lh5-" */
	u32  packed, size;   /* bytes in the archive, unpacked */
	u16  crc;            /* CRC-16 of the unpacked data */
	u8   dir;            /* a directory entry */
	u32  data_off;       /* where its packed data starts in the archive */
};

/* Reading the archive: the caller's callbacks (a file, or memory). */
struct up_io {
	void *ctx;
	/* read len bytes at off: bytes read, < len at the end, -1 error */
	s32 (*read)(void *ctx, u32 off, void *buf, u32 len);
};

/* The entry at *off (0 for the first): 1 and *off moved past it, 0 at
 * the end, -1 for a broken header. */
int  up_lha_next(const struct up_io *io, u32 *off, struct up_lha_entry *e);
/* Unpack an entry; out gets the bytes in pieces. 0, or -1 broken /
 * unsupported method / CRC wrong (*why says which). work: UP_LHA_WORK
 * bytes of scratch the caller provides (the 64 KB window and tables). */
#define UP_LHA_WORK 90112u
int  up_lha_extract(const struct up_io *io, const struct up_lha_entry *e, void *work,
                    int (*out)(void *ctx, const u8 *p, u32 n), void *octx, const char **why);
u16  up_crc16(u16 crc, const u8 *p, u32 n);

/* ---- releases ---- */

/* The SHA-256 SHA256SUMS lists for name ("hex  name" or "hex *name"
 * lines): 0, or -1 when it is not listed / malformed. */
int  up_sums_find(const char *sums, u32 len, const char *name, u8 hash[32]);
/* Is version a (e.g. "v0.44" or "0.44.1") newer than b? */
int  up_version_newer(const char *a, const char *b);
/* A string member of a JSON object at the top level (e.g. "tag_name"),
 * unescaped into out; its length, or -1 when not there. */
int  up_json_string(const char *json, u32 len, const char *key, char *out, u32 outlen);
/* ---- HTTPS (the TLS is the caller's) ---- */

struct up_url {
	char host[256];
	u16  port;
	char path[1024];     /* with the query */
};
/* https://host[:port][/path][?query]; anything else -1 (no http, no
 * user@, no spaces or control characters) */
int  up_url_parse(const char *url, struct up_url *u);
/* a redirect's Location against the URL it came from: https:// or an
 * absolute path only (never down to http) */
int  up_url_resolve(const struct up_url *base, const char *loc, struct up_url *out);
/* GET request into buf; its length, or -1 if it doesn't fit */
int  up_http_request(char *buf, u32 n, const struct up_url *u, const char *accept, const char *agent);

struct up_http {
	int  state, status, interim, chunked, longline;
	s32  clen;           /* -1: not given */
	u32  max_body, got, body_seen, chunk_left, nheaders, hbytes, ll;
	char line[2048];
	char location[2048];
	const char *why;     /* when it failed */
	int (*out)(void *ctx, const u8 *p, u32 n);
	void *octx;
};
/* out gets the body of a 200 answer, at most max_body bytes */
void up_http_init(struct up_http *h, u32 max_body, int (*out)(void *ctx, const u8 *p, u32 n), void *octx);
/* 0 more please, 1 complete, -1 broken (h->why) */
int  up_http_feed(struct up_http *h, const u8 *p, u32 n);
/* the connection closed: 1 if that ends the answer, -1 if it was cut */
int  up_http_eof(struct up_http *h);

/* the browser_download_url of the release asset NAME in GitHub's release
 * JSON ("assets": [{"name": ..., "browser_download_url": ...}, ...]) */
int  up_json_asset(const char *json, u32 len, const char *name, char *url, u32 urllen);
/* The release key (built in) */
extern const u8 up_release_key[32];

#endif
