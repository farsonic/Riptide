/*
 * Riptide - rtupdate's portable parts: SHA-256/512 (FIPS 180-4 vectors),
 * Ed25519 verification (RFC 8032 7.1 and generated signatures, tampered
 * ones refused), SHA256SUMS lines, versions, the release JSON, and the
 * LHA reader against archives jlha writes (header levels 0, 1, 2; lh0,
 * lh5), with corrupted archives fuzzed under ASan.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "update.h"
#include "t_update_vectors.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void hex(const u8 *p, int n, char *out)
{
	int i;

	for (i = 0; i < n; i++)
		sprintf(out + 2 * i, "%02x", p[i]);
}

static void test_sha(void)
{
	u8 h[64];
	char x[129];
	struct up_sha256 s;
	struct up_sha512 t;
	static char big[1001];
	int i;

	up_sha256("abc", 3, h);
	hex(h, 32, x);
	CHECK(!strcmp(x, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	up_sha256("", 0, h);
	hex(h, 32, x);
	CHECK(!strcmp(x, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
	up_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, h);
	hex(h, 32, x);
	CHECK(!strcmp(x, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
	/* a million 'a', in odd pieces */
	memset(big, 'a', sizeof(big));
	up_sha256_init(&s);
	for (i = 0; i < 1000; i++)
		up_sha256_update(&s, big, i % 2 ? 999 : 1001);
	up_sha256_final(&s, h);
	hex(h, 32, x);
	CHECK(!strcmp(x, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
	up_sha512_init(&t);
	up_sha512_update(&t, "abc", 3);
	up_sha512_final(&t, h);
	hex(h, 64, x);
	CHECK(!strcmp(x, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
	                 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
	up_sha512_init(&t);
	up_sha512_update(&t, "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
	                     "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112);
	up_sha512_final(&t, h);
	hex(h, 64, x);
	CHECK(!strcmp(x, "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
	                 "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"));
}

static void test_ed25519(void)
{
	u32 i;

	for (i = 0; i < sizeof(edv) / sizeof(edv[0]); i++) {
		const struct edv *v = &edv[i];
		u8 sig[64], pk[32], *msg = malloc(v->n + 1);
		memcpy(msg, v->msg, v->n);
		CHECK(up_ed25519_verify(v->sig, msg, v->n, v->pk) == 0);
		/* a changed message, signature (R and S) or key: refused */
		if (v->n) {
			msg[v->n / 2] ^= 1;
			CHECK(up_ed25519_verify(v->sig, msg, v->n, v->pk) < 0);
			msg[v->n / 2] ^= 1;
		}
		CHECK(up_ed25519_verify(v->sig, msg, v->n + (v->n ? -1 : 0), v->pk) < 0 || !v->n);
		memcpy(sig, v->sig, 64);
		sig[5] ^= 0x10;
		CHECK(up_ed25519_verify(sig, msg, v->n, v->pk) < 0);
		memcpy(sig, v->sig, 64);
		sig[40] ^= 0x01;
		CHECK(up_ed25519_verify(sig, msg, v->n, v->pk) < 0);
		/* S + L (not reduced): refused (RFC 8032 5.1.7) */
		memcpy(sig, v->sig, 64);
		{
			static const u8 L[32] = { 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
			                          0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			                          0, 0, 0, 0, 0x10 };
			int k, c = 0;
			for (k = 0; k < 32; k++) {
				int t = sig[32 + k] + L[k] + c;
				sig[32 + k] = (u8)t;
				c = t >> 8;
			}
			CHECK(up_ed25519_verify(sig, msg, v->n, v->pk) < 0);
		}
		memcpy(pk, v->pk, 32);
		pk[3] ^= 0x04;
		CHECK(up_ed25519_verify(v->sig, msg, v->n, pk) < 0);
		/* another vector's key */
		CHECK(up_ed25519_verify(v->sig, msg, v->n, edv[(i + 1) % (sizeof(edv) / sizeof(edv[0]))].pk) < 0);
		free(msg);
	}
	/* a key that is not a point (y >= p) */
	{
		u8 pk[32];
		memset(pk, 0xff, 32);
		pk[31] = 0x7f;
		CHECK(up_ed25519_verify(edv[0].sig, "", 0, pk) < 0);
	}
}

static void test_release(void)
{
	static const char sums[] =
		"0000000000000000000000000000000000000000000000000000000000000000  riptide-0.42.lha\n"
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *riptide-0.43.lha\r\n"
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85g  bad.lha\n";
	static const char json[] =
		"{\"url\":\"https://x\",\"assets\":[{\"name\":\"riptide-0.43.lha\",\"tag_name\":\"no\"}],"
		" \"draft\" : false, \"n\": 12.5, \"o\": {\"tag_name\": \"inner\"},\n"
		"  \"tag_name\": \"v0.43\", \"body\": \"Line one\\nquote \\\" \\u0041\\u00e9\"}";
	u8 h[32], abc[32];
	char out[64];

	up_sha256("abc", 3, abc);
	CHECK(up_sums_find(sums, sizeof(sums) - 1, "riptide-0.43.lha", h) == 0 && !memcmp(h, abc, 32));
	CHECK(up_sums_find(sums, sizeof(sums) - 1, "riptide-0.42.lh", h) < 0);
	CHECK(up_sums_find(sums, sizeof(sums) - 1, "riptide-0.44.lha", h) < 0);
	CHECK(up_sums_find(sums, sizeof(sums) - 1, "bad.lha", h) < 0);
	CHECK(up_version_newer("v0.43", "0.42"));
	CHECK(!up_version_newer("v0.42", "0.42"));
	CHECK(up_version_newer("0.42.1", "0.42"));
	CHECK(up_version_newer("1.0", "0.99"));
	CHECK(!up_version_newer("0.9", "0.10"));
	CHECK(up_json_string(json, sizeof(json) - 1, "tag_name", out, sizeof(out)) == 5 && !strcmp(out, "v0.43"));
	CHECK(up_json_string(json, sizeof(json) - 1, "body", out, sizeof(out)) > 0 &&
	      !strcmp(out, "Line one\nquote \" A?"));
	CHECK(up_json_string(json, sizeof(json) - 1, "draft", out, sizeof(out)) < 0);
	CHECK(up_json_string(json, sizeof(json) - 1, "missing", out, sizeof(out)) < 0);
	CHECK(up_json_string("[1]", 3, "a", out, sizeof(out)) < 0);
	CHECK(up_json_string("{\"a\":\"xyz", 9, "a", out, sizeof(out)) < 0);
	CHECK(up_json_string("{\"a\":\"long value\"}", 18, "a", out, 5) == 4 && !strcmp(out, "long"));
}

/* ---- LHA ---- */

struct mem { u8 *p; u32 n; };

static s32 mem_read(void *ctx, u32 off, void *buf, u32 len)
{
	struct mem *m = ctx;

	if (off > m->n)
		return 0;
	if (len > m->n - off)
		len = m->n - off;
	memcpy(buf, m->p + off, len);
	return (s32)len;
}

struct sink { u8 *p; u32 n, max; };

static int sink_out(void *ctx, const u8 *p, u32 n)
{
	struct sink *s = ctx;

	if (s->n + n > s->max)
		return -1;
	memcpy(s->p + s->n, p, n);
	s->n += n;
	return 0;
}

static u8 *slurp(const char *path, u32 *n)
{
	FILE *f = fopen(path, "rb");
	u8 *p;
	long l;

	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	l = ftell(f);
	fseek(f, 0, SEEK_SET);
	p = malloc((size_t)l + 1);
	*n = (u32)fread(p, 1, (size_t)l, f);
	fclose(f);
	return p;
}

/* every entry of the archive must match the file in dir */
static int check_archive(const char *arc, const char *dir, int *nfiles)
{
	struct mem m;
	struct up_io io;
	struct up_lha_entry e;
	u32 off = 0;
	void *work = malloc(UP_LHA_WORK);
	int r, bad = 0;

	*nfiles = 0;
	m.p = slurp(arc, &m.n);
	if (!m.p)
		return -1;
	io.ctx = &m;
	io.read = mem_read;
	while ((r = up_lha_next(&io, &off, &e)) == 1) {
		char path[1300];
		u32 want_n;
		u8 *want;
		struct sink s;
		const char *why;
		snprintf(path, sizeof(path), "%s/%s", dir, e.name);
		want = slurp(path, &want_n);
		s.max = e.size + 1;
		s.p = malloc(s.max);
		s.n = 0;
		if (!want || up_lha_extract(&io, &e, work, sink_out, &s, &why) < 0 || s.n != want_n ||
		    memcmp(s.p, want, want_n)) {
			fprintf(stderr, "  %s: %s %s: %s\n", arc, e.method, e.name, want ? (why ? why : "differs") : "no file");
			bad++;
		}
		(*nfiles)++;
		free(want);
		free(s.p);
	}
	if (r < 0) {
		fprintf(stderr, "  %s: broken header at %lu (after %d entries)\n", arc, (unsigned long)off, *nfiles);
		bad++;
	}
	free(work);
	free(m.p);
	return bad ? -1 : 0;
}

/* corrupted copies: errors, never a crash or a write past the buffers */
static void fuzz(const char *arc)
{
	struct mem m;
	struct up_io io;
	void *work = malloc(UP_LHA_WORK);
	u8 *orig;
	u32 n, round;

	orig = slurp(arc, &n);
	if (!orig)
		return;
	m.p = malloc(n);
	m.n = n;
	io.ctx = &m;
	io.read = mem_read;
	srand(11);
	for (round = 0; round < 400; round++) {
		struct up_lha_entry e;
		u32 off = 0, k, flips = 1 + (u32)rand() % 8;
		int r, guard = 0;
		memcpy(m.p, orig, n);
		for (k = 0; k < flips; k++)
			m.p[(u32)rand() % n] ^= (u8)(1 + rand() % 255);
		if (round % 50 == 0)
			m.n = (u32)rand() % n;      /* cut short */
		else
			m.n = n;
		while ((r = up_lha_next(&io, &off, &e)) == 1 && guard++ < 50) {
			struct sink s;
			const char *why;
			s.max = 1u << 20;
			s.p = malloc(s.max);
			s.n = 0;
			(void)up_lha_extract(&io, &e, work, sink_out, &s, &why);
			free(s.p);
		}
	}
	checks++;                            /* survived */
	free(m.p);
	free(orig);
	free(work);
}

static void test_lha(void)
{
	char dir[256], cmd[1024], arc[300];
	static const char *opts[] = { "0", "1", "2", "z0", "z1", "z2" };
	int i, nf;
	FILE *f;

	if (system("command -v jlha >/dev/null 2>&1") != 0) {
		printf("t_update: no jlha, LHA archives not tested\n");
		return;
	}
	snprintf(dir, sizeof(dir), "/tmp/t_update.%d", (int)getpid());
	snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s/src/Docs/Deep && cd %s/src && "
	         "head -c 70000 /dev/urandom > rand.bin && : > empty.txt && "
	         "printf 'short\\n' > Docs/Deep/s.txt", dir, dir, dir);
	CHECK(system(cmd) == 0);
	/* text that packs well, longer than the 8 KB window, with long matches */
	snprintf(arc, sizeof(arc), "%s/src/Docs/text.txt", dir);
	f = fopen(arc, "w");
	if (f) {
		static const char *w[] = { "riptide", "amiga", "network", "stack", "the", "packet", "firewall",
		                           "zone", "a", "of" };
		srand(3);
		for (i = 0; i < 60000; i++)
			fprintf(f, "%s%c", w[rand() % 10], i % 13 ? ' ' : '\n');
		for (i = 0; i < 3000; i++)
			fputc('z', f);           /* a long run */
		fclose(f);
	}
	for (i = 0; i < (int)(sizeof(opts) / sizeof(opts[0])); i++) {
		snprintf(arc, sizeof(arc), "%s/t%s.lha", dir, opts[i]);
		snprintf(cmd, sizeof(cmd), "cd %s/src && jlha a%s %s rand.bin empty.txt Docs/text.txt Docs/Deep/s.txt "
		         ">/dev/null 2>&1", dir, opts[i], arc);
		CHECK(system(cmd) == 0);
		snprintf(cmd, sizeof(cmd), "%s/src", dir);
		CHECK(check_archive(arc, cmd, &nf) == 0 && nf >= 4);
	}
	snprintf(arc, sizeof(arc), "%s/t2.lha", dir);
	fuzz(arc);
	snprintf(arc, sizeof(arc), "%s/t0.lha", dir);
	fuzz(arc);
	snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
	if (system(cmd) != 0)
		fprintf(stderr, "cannot remove %s\n", dir);
}

static void test_names(void)
{
	/* a level 0 header with a hostile name: no "..", no device, no leading / */
	u8 a[64];
	struct mem m;
	struct up_io io;
	struct up_lha_entry e;
	u32 off = 0;
	const char *name = "/../DH0:x\\..\\y";
	u32 nl = (u32)strlen(name), h = 22 + nl + 2 - 2;

	memset(a, 0, sizeof(a));
	a[0] = (u8)h;
	memcpy(a + 2, "-lh0-", 5);
	a[21] = (u8)nl;
	memcpy(a + 22, name, nl);
	m.p = a;
	m.n = 2 + h + 1;
	io.ctx = &m;
	io.read = mem_read;
	CHECK(up_lha_next(&io, &off, &e) == 1 && !strcmp(e.name, "__/DH0_x/__/y"));
	CHECK(up_lha_next(&io, &off, &e) == 0);
}

/* ---- HTTPS parts ---- */

static void test_url(void)
{
	struct up_url u, r;

	CHECK(up_url_parse("https://api.github.com/repos/farsonic/riptide/releases/latest", &u) == 0);
	CHECK(!strcmp(u.host, "api.github.com") && u.port == 443 && !strcmp(u.path, "/repos/farsonic/riptide/releases/latest"));
	CHECK(up_url_parse("HTTPS://Example.org:8443", &u) == 0 && u.port == 8443 && !strcmp(u.path, "/"));
	CHECK(up_url_parse("https://h.test?x=1#frag", &u) == 0 && !strcmp(u.path, "/?x=1"));
	CHECK(up_url_parse("https://h.test/a#frag", &u) == 0 && !strcmp(u.path, "/a"));
	CHECK(up_url_parse("http://h.test/", &u) < 0);              /* no plain http */
	CHECK(up_url_parse("https://user@h.test/", &u) < 0);
	CHECK(up_url_parse("https://h.test/a b", &u) < 0);
	CHECK(up_url_parse("https://h.test/a\r\nX: y", &u) < 0);    /* no header injection */
	CHECK(up_url_parse("https://h.test:0/", &u) < 0);
	CHECK(up_url_parse("https://h.test:65536/", &u) < 0);
	CHECK(up_url_parse("https://h.test:/", &u) < 0);
	CHECK(up_url_parse("https:///x", &u) < 0);
	CHECK(up_url_parse("https://[::1]/", &u) < 0);
	CHECK(up_url_parse("ftp://h.test/", &u) < 0);
	CHECK(up_url_parse("https://h.test/x", &u) == 0);
	CHECK(up_url_resolve(&u, "https://objects.example/b?sig=1", &r) == 0 && !strcmp(r.host, "objects.example") && !strcmp(r.path, "/b?sig=1"));
	CHECK(up_url_resolve(&u, "/other", &r) == 0 && !strcmp(r.host, "h.test") && !strcmp(r.path, "/other"));
	CHECK(up_url_resolve(&u, "http://h.test/down", &r) < 0);    /* never downgrade */
	CHECK(up_url_resolve(&u, "//evil.test/x", &r) < 0);
	CHECK(up_url_resolve(&u, "relative", &r) < 0);
	{
		char b[512];
		int n;
		up_url_parse("https://h.test:8443/p?q", &u);
		n = up_http_request(b, sizeof(b), &u, "*/*", "Riptide-rtupdate/9");
		CHECK(n > 0 && !strncmp(b, "GET /p?q HTTP/1.1\r\nHost: h.test:8443\r\n", 38));
		CHECK(strstr(b, "User-Agent: Riptide-rtupdate/9\r\n") && strstr(b, "Connection: close\r\n\r\n"));
		CHECK(up_http_request(b, 40, &u, "*/*", "x") < 0);
	}
}

struct hsink { u8 buf[4096]; u32 n; };
static int hsink_out(void *ctx, const u8 *p, u32 n)
{
	struct hsink *k = ctx;
	if (k->n + n > sizeof(k->buf))
		return -1;
	memcpy(k->buf + k->n, p, n);
	k->n += n;
	return 0;
}

/* feed a whole response (byte by byte when step is 1); the final result */
static int feed(const char *resp, u32 len, u32 step, u32 max, struct up_http *h, struct hsink *k, int eof)
{
	u32 i;
	int r = 0;

	k->n = 0;
	up_http_init(h, max, hsink_out, k);
	for (i = 0; i < len && r == 0; i += step) {
		u32 n = len - i < step ? len - i : step;
		r = up_http_feed(h, (const u8 *)resp + i, n);
	}
	if (r == 0 && eof)
		r = up_http_eof(h);
	return r;
}

#define FEED(s, st, mx, eof) feed(s, (u32)strlen(s), st, mx, &h, &k, eof)

static void test_http(void)
{
	static struct up_http h;
	static struct hsink k;
	u32 st;
	const char *cl = "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
	const char *ch = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	                 "4;ext=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Trailer: y\r\n\r\n";
	const char *eofb = "HTTP/1.0 200 OK\r\n\r\nall of it";

	for (st = 1; st <= 64; st = st * 2 + 1) {
		CHECK(FEED(cl, st, 1000, 0) == 1 && k.n == 5 && !memcmp(k.buf, "hello", 5));
		CHECK(FEED(ch, st, 1000, 0) == 1 && k.n == 23 && !memcmp(k.buf, "Wikipedia in\r\n\r\nchunks.", 23));
		CHECK(FEED(eofb, st, 1000, 1) == 1 && k.n == 9);
	}
	/* a redirect: its body dropped, Location kept */
	CHECK(FEED("HTTP/1.1 302 Found\r\nLocation: https://objects.test/f?a=b\r\nContent-Length: 3\r\n\r\nabc", 1, 1000, 0) == 1);
	CHECK(h.status == 302 && !strcmp(h.location, "https://objects.test/f?a=b") && k.n == 0);
	/* a 100 Continue before the answer */
	CHECK(FEED("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 1, 10, 0) == 1 && h.status == 200 && k.n == 2);
	/* bare LFs */
	CHECK(FEED("HTTP/1.1 200 OK\nContent-Length: 2\n\nok", 1, 10, 0) == 1 && k.n == 2);
	/* 404 with a body: no output */
	CHECK(FEED("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope", 1, 10, 0) == 1 && h.status == 404 && k.n == 0);
	/* a long header we don't use is cut, not an error */
	{
		static char big[6000];
		memcpy(big, "HTTP/1.1 200 OK\r\nContent-Security-Policy: ", 42);
		memset(big + 42, 'x', 4000);
		strcpy(big + 4042, "\r\nContent-Length: 2\r\n\r\nok");
		CHECK(FEED(big, 7, 10, 0) == 1 && k.n == 2);
		memcpy(big, "HTTP/1.1 302 Found\r\nLocation: https://", 38);
		memset(big + 38, 'a', 4000);
		strcpy(big + 4038, "\r\n\r\n");
		CHECK(FEED(big, 7, 10, 0) < 0);              /* a Location we can't hold */
	}
	/* limits and broken answers */
	CHECK(FEED("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n", 1, 10, 0) < 0);       /* too big, said */
	CHECK(FEED("HTTP/1.1 200 OK\r\n\r\n0123456789A", 1, 10, 1) < 0);                  /* too big, sent */
	CHECK(FEED("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nB\r\n0123456789A\r\n0\r\n\r\n", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", 1, 10, 1) < 0);    /* cut */
	CHECK(FEED("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel", 1, 10, 1) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokX\r\n0\r\n\r\n", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffff\r\n", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n", 1, 10, 0) < 0);
	CHECK(FEED("HTTP/1.1 200 OK\r\n folded\r\n\r\n", 1, 10, 0) < 0);
	CHECK(FEED("SSH-2.0-OpenSSH\r\n", 1, 10, 0) < 0);
	CHECK(FEED("", 1, 10, 1) < 0);
	/* chunked wins over Content-Length (RFC 9112 6.3) */
	CHECK(FEED("HTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", 1, 10, 0) == 1 && k.n == 2);
	{
		/* too many header lines */
		static char many[4000];
		int i;
		strcpy(many, "HTTP/1.1 200 OK\r\n");
		for (i = 0; i < 120; i++)
			strcat(many, "X-A: b\r\n");
		strcat(many, "\r\n");
		CHECK(FEED(many, 13, 10, 1) < 0);
	}
	{
		/* random input: never past a buffer, never more than max out */
		static u8 r[3000];
		u32 seed = 1, round, i;
		for (round = 0; round < 3000; round++) {
			u32 n = 1 + (seed % sizeof(r));
			for (i = 0; i < n; i++) {
				seed = seed * 1103515245u + 12345u;
				r[i] = (u8)(seed >> 16);
			}
			if (round & 1)
				memcpy(r, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", n < 47 ? n : 47);
			else if (round & 2)
				memcpy(r, "HTTP/1.1 200 OK\r\n", n < 17 ? n : 17);
			up_http_init(&h, 100, hsink_out, &k);
			k.n = 0;
			if (up_http_feed(&h, r, n) == 0)
				up_http_eof(&h);
			CHECK(k.n <= 100);
		}
	}
}

static void test_json_asset(void)
{
	const char *j = "{\"url\":\"x\",\"tag_name\":\"v0.44\",\"draft\":false,\"author\":{\"login\":\"a\",\"id\":1},"
	                "\"assets\":[{\"name\":\"riptide-0.44.hdf\",\"size\":1,\"uploader\":{\"name\":\"riptide-0.44.lha\"},"
	                "\"browser_download_url\":\"https://github.com/d/riptide-0.44.hdf\"},"
	                "{\"browser_download_url\":\"https://github.com/d/riptide-0.44.lha\",\"name\":\"riptide-0.44.lha\"},"
	                "{\"name\":\"SHA256SUMS\",\"browser_download_url\":\"https://github.com/d/SHA256SUMS\"}],"
	                "\"body\":\"notes \\\"quoted\\\" [x]\"}";
	char out[256];
	u32 n = (u32)strlen(j);

	CHECK(up_json_string(j, n, "tag_name", out, sizeof(out)) == 5 && !strcmp(out, "v0.44"));
	CHECK(up_json_asset(j, n, "riptide-0.44.lha", out, sizeof(out)) > 0 && !strcmp(out, "https://github.com/d/riptide-0.44.lha"));
	CHECK(up_json_asset(j, n, "SHA256SUMS", out, sizeof(out)) > 0 && !strcmp(out, "https://github.com/d/SHA256SUMS"));
	CHECK(up_json_asset(j, n, "SHA256SUMS.sig", out, sizeof(out)) < 0);
	CHECK(up_json_asset("{\"assets\":[]}", 13, "x", out, sizeof(out)) < 0);
	CHECK(up_json_asset("{\"assets\":{}}", 13, "x", out, sizeof(out)) < 0);
	CHECK(up_json_asset("{\"assets\":[{\"name\":\"x\"", 22, "x", out, sizeof(out)) < 0);
	CHECK(up_json_asset("{\"message\":\"Not Found\"}", 23, "x", out, sizeof(out)) < 0);
	{
		/* every prefix of it: no read past the end */
		u32 i;
		for (i = 0; i < n; i++) {
			char *c = malloc(i ? i : 1);
			memcpy(c, j, i);
			up_json_asset(c, i, "riptide-0.44.lha", out, sizeof(out));
			up_json_string(c, i, "tag_name", out, sizeof(out));
			free(c);
		}
		CHECK(1);
	}
}

int main(void)
{
	test_sha();
	test_ed25519();
	test_release();
	test_names();
	test_lha();
	test_url();
	test_http();
	test_json_asset();
	printf("t_update: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
