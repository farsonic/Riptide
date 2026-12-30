/*
 * Riptide - rtupdate's release checks: a SHA256SUMS line, version
 * comparison, a string from GitHub's release JSON.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <string.h>

#include "update.h"

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

int up_sums_find(const char *sums, u32 len, const char *name, u8 hash[32])
{
	u32 at = 0, nlen = (u32)strlen(name);

	while (at < len) {
		u32 end = at, i, n;
		const char *l = sums + at;
		while (end < len && sums[end] != '\n')
			end++;
		n = end - at;
		if (n > 0 && l[n - 1] == '\r')
			n--;
		/* 64 hex digits, a space, then ' ' or '*' (binary), then the name */
		if (n == 66 + nlen && (l[65] == ' ' || l[65] == '*') && l[64] == ' ' &&
		    !memcmp(l + 66, name, nlen)) {
			for (i = 0; i < 32; i++) {
				int h = hexval(l[2 * i]), lo = hexval(l[2 * i + 1]);
				if (h < 0 || lo < 0)
					return -1;
				hash[i] = (u8)(h << 4 | lo);
			}
			return 0;
		}
		at = end + 1;
	}
	return -1;
}

/* the next number of a version, *p moved past it and a '.' */
static u32 vpart(const char **p)
{
	u32 v = 0;

	while (**p >= '0' && **p <= '9')
		v = v * 10u + (u32)(*(*p)++ - '0');
	if (**p == '.')
		(*p)++;
	return v;
}

int up_version_newer(const char *a, const char *b)
{
	int i;

	if (*a == 'v' || *a == 'V')
		a++;
	if (*b == 'v' || *b == 'V')
		b++;
	for (i = 0; i < 4; i++) {
		u32 x = vpart(&a), y = vpart(&b);
		if (x != y)
			return x > y;
	}
	return 0;
}

/* skip a JSON value starting at p (string, number, literal, object or
 * array); the position after it, or len on an error */
static u32 skip_value(const char *s, u32 len, u32 p)
{
	int depth = 0;

	while (p < len) {
		char c = s[p];
		if (c == '"') {
			p++;
			while (p < len && s[p] != '"') {
				if (s[p] == '\\')
					p++;
				p++;
			}
			p++;
		} else if (c == '{' || c == '[') {
			depth++;
			p++;
		} else if (c == '}' || c == ']') {
			if (!depth)
				return p;           /* the end of the enclosing one */
			depth--;
			p++;
		} else if (c == ',' && !depth) {
			return p;
		} else {
			p++;
		}
		if (!depth && (c == '"' || c == '}' || c == ']'))
			return p;
	}
	return len;
}

static u32 ws(const char *s, u32 len, u32 p)
{
	while (p < len && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r'))
		p++;
	return p;
}

/* the value of KEY in the object at P (a position in S), or -1 */
static s32 json_find(const char *s, u32 len, u32 p, const char *key)
{
	u32 klen = (u32)strlen(key);

	p = ws(s, len, p);
	if (p >= len || s[p] != '{')
		return -1;
	p++;
	p = ws(s, len, p);
	if (p < len && s[p] == '}')
		return -1;
	for (;;) {
		u32 ks, ke;
		p = ws(s, len, p);
		if (p >= len || s[p] != '"')
			return -1;
		ks = ++p;
		while (p < len && s[p] != '"') {
			if (s[p] == '\\')
				p++;
			p++;
		}
		if (p >= len)
			return -1;
		ke = p++;
		p = ws(s, len, p);
		if (p >= len || s[p] != ':')
			return -1;
		p = ws(s, len, p + 1);
		if (ke - ks == klen && !memcmp(s + ks, key, klen))
			return p < len ? (s32)p : -1;
		p = skip_value(s, len, p);
		p = ws(s, len, p);
		if (p >= len || s[p] != ',')
			return -1;
		p++;
	}
}

/* the string at P into OUT (cut to fit); its length, or -1 */
static int json_get_string(const char *s, u32 len, u32 p, char *out, u32 outlen)
{
	u32 n = 0;

	if (p >= len || s[p] != '"' || !outlen)
		return -1;
	p++;
	while (p < len && s[p] != '"') {
		char c = s[p++];
		if (c == '\\' && p < len) {
			c = s[p++];
			if (c == 'n')
				c = '\n';
			else if (c == 't')
				c = '\t';
			else if (c == 'r')
				c = '\r';
			else if (c == 'u') {
				/* \uXXXX: ASCII kept, the rest as '?' */
				u32 v = 0, i;
				for (i = 0; i < 4 && p < len; i++) {
					int h = hexval(s[p++]);
					v = v << 4 | (u32)(h < 0 ? 0 : h);
				}
				c = v < 128 && v >= 32 ? (char)v : (v == 10 ? '\n' : '?');
			}
		}
		if (n + 1 < outlen)
			out[n++] = c;
	}
	out[n] = 0;
	return p < len ? (int)n : -1;
}

int up_json_string(const char *s, u32 len, const char *key, char *out, u32 outlen)
{
	s32 v = json_find(s, len, 0, key);

	return v < 0 ? -1 : json_get_string(s, len, (u32)v, out, outlen);
}

int up_json_asset(const char *s, u32 len, const char *name, char *url, u32 urllen)
{
	s32 v = json_find(s, len, 0, "assets");
	u32 p;
	char got[256];

	if (v < 0 || s[v] != '[')
		return -1;
	p = ws(s, len, (u32)v + 1);
	while (p < len && s[p] != ']') {
		s32 n = json_find(s, len, p, "name");
		if (n >= 0 && json_get_string(s, len, (u32)n, got, sizeof(got)) >= 0 && !strcmp(got, name)) {
			s32 u = json_find(s, len, p, "browser_download_url");
			return u < 0 ? -1 : json_get_string(s, len, (u32)u, url, urllen);
		}
		p = skip_value(s, len, p);
		p = ws(s, len, p);
		if (p < len && s[p] == ',')
			p = ws(s, len, p + 1);
		else if (p >= len || s[p] != ']')
			return -1;
	}
	return -1;
}
