/*
 * Riptide - SHA-256 and SHA-512 (FIPS 180-4), for rtupdate: the archive's
 * checksum and Ed25519 (which hashes with SHA-512). Portable C89, byte
 * order independent.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <string.h>

#include "update.h"

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static const u32 k256[64] = {
	0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL, 0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
	0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL, 0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
	0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL, 0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
	0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL, 0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
	0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL, 0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
	0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL, 0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
	0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL, 0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
	0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL, 0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};

static void s256_block(struct up_sha256 *s, const u8 *p)
{
	u32 w[64], a, b, c, d, e, f, g, h, t1, t2;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = (u32)p[4 * i] << 24 | (u32)p[4 * i + 1] << 16 | (u32)p[4 * i + 2] << 8 | p[4 * i + 3];
	for (i = 16; i < 64; i++) {
		u32 s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		u32 s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
	e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
	for (i = 0; i < 64; i++) {
		t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + k256[i] + w[i];
		t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
	s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

void up_sha256_init(struct up_sha256 *s)
{
	static const u32 iv[8] = { 0x6a09e667UL, 0xbb67ae85UL, 0x3c6ef372UL, 0xa54ff53aUL,
	                           0x510e527fUL, 0x9b05688cUL, 0x1f83d9abUL, 0x5be0cd19UL };
	memcpy(s->h, iv, sizeof(iv));
	s->len = 0;
	s->n = 0;
}

void up_sha256_update(struct up_sha256 *s, const void *data, u32 len)
{
	const u8 *p = (const u8 *)data;

	s->len += len;
	while (len) {
		u32 k = 64u - s->n;
		if (k > len)
			k = len;
		memcpy(s->buf + s->n, p, k);
		s->n += k;
		p += k;
		len -= k;
		if (s->n == 64) {
			s256_block(s, s->buf);
			s->n = 0;
		}
	}
}

void up_sha256_final(struct up_sha256 *s, u8 out[32])
{
	u64 bits = s->len * 8u;
	int i;

	s->buf[s->n++] = 0x80;
	if (s->n > 56) {
		memset(s->buf + s->n, 0, 64u - s->n);
		s256_block(s, s->buf);
		s->n = 0;
	}
	memset(s->buf + s->n, 0, 56u - s->n);
	for (i = 0; i < 8; i++)
		s->buf[56 + i] = (u8)(bits >> (56 - 8 * i));
	s256_block(s, s->buf);
	for (i = 0; i < 32; i++)
		out[i] = (u8)(s->h[i / 4] >> (24 - 8 * (i % 4)));
}

void up_sha256(const void *data, u32 len, u8 out[32])
{
	struct up_sha256 s;

	up_sha256_init(&s);
	up_sha256_update(&s, data, len);
	up_sha256_final(&s, out);
}

/* ---- SHA-512 ---- */

#define K(h, l) (((u64)(h) << 32) | (l))
static const u64 k512[80] = {
	K(0x428a2f98UL, 0xd728ae22UL), K(0x71374491UL, 0x23ef65cdUL), K(0xb5c0fbcfUL, 0xec4d3b2fUL), K(0xe9b5dba5UL, 0x8189dbbcUL),
	K(0x3956c25bUL, 0xf348b538UL), K(0x59f111f1UL, 0xb605d019UL), K(0x923f82a4UL, 0xaf194f9bUL), K(0xab1c5ed5UL, 0xda6d8118UL),
	K(0xd807aa98UL, 0xa3030242UL), K(0x12835b01UL, 0x45706fbeUL), K(0x243185beUL, 0x4ee4b28cUL), K(0x550c7dc3UL, 0xd5ffb4e2UL),
	K(0x72be5d74UL, 0xf27b896fUL), K(0x80deb1feUL, 0x3b1696b1UL), K(0x9bdc06a7UL, 0x25c71235UL), K(0xc19bf174UL, 0xcf692694UL),
	K(0xe49b69c1UL, 0x9ef14ad2UL), K(0xefbe4786UL, 0x384f25e3UL), K(0x0fc19dc6UL, 0x8b8cd5b5UL), K(0x240ca1ccUL, 0x77ac9c65UL),
	K(0x2de92c6fUL, 0x592b0275UL), K(0x4a7484aaUL, 0x6ea6e483UL), K(0x5cb0a9dcUL, 0xbd41fbd4UL), K(0x76f988daUL, 0x831153b5UL),
	K(0x983e5152UL, 0xee66dfabUL), K(0xa831c66dUL, 0x2db43210UL), K(0xb00327c8UL, 0x98fb213fUL), K(0xbf597fc7UL, 0xbeef0ee4UL),
	K(0xc6e00bf3UL, 0x3da88fc2UL), K(0xd5a79147UL, 0x930aa725UL), K(0x06ca6351UL, 0xe003826fUL), K(0x14292967UL, 0x0a0e6e70UL),
	K(0x27b70a85UL, 0x46d22ffcUL), K(0x2e1b2138UL, 0x5c26c926UL), K(0x4d2c6dfcUL, 0x5ac42aedUL), K(0x53380d13UL, 0x9d95b3dfUL),
	K(0x650a7354UL, 0x8baf63deUL), K(0x766a0abbUL, 0x3c77b2a8UL), K(0x81c2c92eUL, 0x47edaee6UL), K(0x92722c85UL, 0x1482353bUL),
	K(0xa2bfe8a1UL, 0x4cf10364UL), K(0xa81a664bUL, 0xbc423001UL), K(0xc24b8b70UL, 0xd0f89791UL), K(0xc76c51a3UL, 0x0654be30UL),
	K(0xd192e819UL, 0xd6ef5218UL), K(0xd6990624UL, 0x5565a910UL), K(0xf40e3585UL, 0x5771202aUL), K(0x106aa070UL, 0x32bbd1b8UL),
	K(0x19a4c116UL, 0xb8d2d0c8UL), K(0x1e376c08UL, 0x5141ab53UL), K(0x2748774cUL, 0xdf8eeb99UL), K(0x34b0bcb5UL, 0xe19b48a8UL),
	K(0x391c0cb3UL, 0xc5c95a63UL), K(0x4ed8aa4aUL, 0xe3418acbUL), K(0x5b9cca4fUL, 0x7763e373UL), K(0x682e6ff3UL, 0xd6b2b8a3UL),
	K(0x748f82eeUL, 0x5defb2fcUL), K(0x78a5636fUL, 0x43172f60UL), K(0x84c87814UL, 0xa1f0ab72UL), K(0x8cc70208UL, 0x1a6439ecUL),
	K(0x90befffaUL, 0x23631e28UL), K(0xa4506cebUL, 0xde82bde9UL), K(0xbef9a3f7UL, 0xb2c67915UL), K(0xc67178f2UL, 0xe372532bUL),
	K(0xca273eceUL, 0xea26619cUL), K(0xd186b8c7UL, 0x21c0c207UL), K(0xeada7dd6UL, 0xcde0eb1eUL), K(0xf57d4f7fUL, 0xee6ed178UL),
	K(0x06f067aaUL, 0x72176fbaUL), K(0x0a637dc5UL, 0xa2c898a6UL), K(0x113f9804UL, 0xbef90daeUL), K(0x1b710b35UL, 0x131c471bUL),
	K(0x28db77f5UL, 0x23047d84UL), K(0x32caab7bUL, 0x40c72493UL), K(0x3c9ebe0aUL, 0x15c9bebcUL), K(0x431d67c4UL, 0x9c100d4cUL),
	K(0x4cc5d4beUL, 0xcb3e42b6UL), K(0x597f299cUL, 0xfc657e2aUL), K(0x5fcb6fabUL, 0x3ad6faecUL), K(0x6c44198cUL, 0x4a475817UL)
};

static void s512_block(struct up_sha512 *s, const u8 *p)
{
	static u64 w[80];             /* static: 4 KB of stack on a 68k */
	u64 a, b, c, d, e, f, g, h, t1, t2;
	int i, j;

	for (i = 0; i < 16; i++) {
		w[i] = 0;
		for (j = 0; j < 8; j++)
			w[i] = w[i] << 8 | p[8 * i + j];
	}
	for (i = 16; i < 80; i++) {
		u64 s0 = ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
		u64 s1 = ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
	e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
	for (i = 0; i < 80; i++) {
		t1 = h + (ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41)) + ((e & f) ^ (~e & g)) + k512[i] + w[i];
		t2 = (ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
	s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

void up_sha512_init(struct up_sha512 *s)
{
	s->h[0] = K(0x6a09e667UL, 0xf3bcc908UL);
	s->h[1] = K(0xbb67ae85UL, 0x84caa73bUL);
	s->h[2] = K(0x3c6ef372UL, 0xfe94f82bUL);
	s->h[3] = K(0xa54ff53aUL, 0x5f1d36f1UL);
	s->h[4] = K(0x510e527fUL, 0xade682d1UL);
	s->h[5] = K(0x9b05688cUL, 0x2b3e6c1fUL);
	s->h[6] = K(0x1f83d9abUL, 0xfb41bd6bUL);
	s->h[7] = K(0x5be0cd19UL, 0x137e2179UL);
	s->len = 0;
	s->n = 0;
}

void up_sha512_update(struct up_sha512 *s, const void *data, u32 len)
{
	const u8 *p = (const u8 *)data;

	s->len += len;
	while (len) {
		u32 k = 128u - s->n;
		if (k > len)
			k = len;
		memcpy(s->buf + s->n, p, k);
		s->n += k;
		p += k;
		len -= k;
		if (s->n == 128) {
			s512_block(s, s->buf);
			s->n = 0;
		}
	}
}

void up_sha512_final(struct up_sha512 *s, u8 out[64])
{
	u64 bits = s->len * 8u;
	int i;

	s->buf[s->n++] = 0x80;
	if (s->n > 112) {
		memset(s->buf + s->n, 0, 128u - s->n);
		s512_block(s, s->buf);
		s->n = 0;
	}
	memset(s->buf + s->n, 0, 120u - s->n);   /* the high 64 bits of the length: 0 */
	for (i = 0; i < 8; i++)
		s->buf[120 + i] = (u8)(bits >> (56 - 8 * i));
	s512_block(s, s->buf);
	for (i = 0; i < 64; i++)
		out[i] = (u8)(s->h[i / 8] >> (56 - 8 * (i % 8)));
}
