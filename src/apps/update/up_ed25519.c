/*
 * Riptide - Ed25519 signature verification (RFC 8032 5.1.7), for rtupdate:
 * a release's SHA256SUMS is signed with a key kept off GitHub.
 *
 * Verification only, no secrets, so nothing here needs to be constant
 * time. Field elements are 16 limbs of 16 bits in 64-bit integers (the
 * products fit, and it is plain C a 68020 runs: a check takes seconds
 * there, once per update). Points in extended coordinates with the
 * complete addition of RFC 8032 5.1.4 (used for doubling too).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <string.h>

#include "update.h"

typedef s64 fe[16];

struct pt { fe x, y, z, t; };

static const u8 D_BYTES[32] = {
	0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
	0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52
};
static const u8 SQRTM1_BYTES[32] = {        /* 2^((p-1)/4) */
	0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
	0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b
};
static const u8 L_BYTES[32] = {             /* the group order */
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
};
static const u8 B_BYTES[32] = {             /* the base point: y = 4/5, x even */
	0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
	0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66
};

/* ---- the field, mod p = 2^255 - 19 ---- */

static void fe_set(fe r, s64 v)
{
	memset(r, 0, sizeof(fe));
	r[0] = v;
}

static void fe_copy(fe r, const fe a)
{
	memcpy(r, a, sizeof(fe));
}

/* limbs back to 16 bits; 2^256 = 38 (mod p) wraps the top carry round */
static void fe_carry(fe r)
{
	int i;

	for (i = 0; i < 16; i++) {
		s64 c = r[i] >> 16;          /* arithmetic: floor for negatives */
		r[i] -= c * 65536;
		if (i < 15)
			r[i + 1] += c;
		else
			r[0] += 38 * c;
	}
}

static void fe_add(fe r, const fe a, const fe b)
{
	int i;

	for (i = 0; i < 16; i++)
		r[i] = a[i] + b[i];
}

static void fe_sub(fe r, const fe a, const fe b)
{
	int i;

	for (i = 0; i < 16; i++)
		r[i] = a[i] - b[i];
}

/* the 31 limbs of a product back to 16: 2^256 = 38 (mod p) */
static void fe_fold(fe r, s64 t[31])
{
	int i;

	for (i = 0; i < 15; i++)
		t[i] += 38 * t[i + 16];
	for (i = 0; i < 16; i++)
		r[i] = t[i];
	fe_carry(r);
	fe_carry(r);
}

static void fe_mul(fe r, const fe a, const fe b)
{
	s64 t[31];
	int i, j;

	memset(t, 0, sizeof(t));
	/* Limbs are below 2^18 here (carried, or a sum or difference of two
	 * or three carried ones), so a 32x32->64 product is exact: one muls.l
	 * on a 68020 instead of a call for a 64x64 multiply. */
	for (i = 0; i < 16; i++) {
		s32 ai = (s32)a[i];
		for (j = 0; j < 16; j++)
			t[i + j] += (s64)ai * (s32)b[j];
	}
	fe_fold(r, t);
}

/* a^2: each cross product once, doubled (136 products, not 256) */
static void fe_sq(fe r, const fe a)
{
	s64 t[31];
	int i, j;

	memset(t, 0, sizeof(t));
	for (i = 0; i < 16; i++) {
		s32 ai = (s32)a[i], a2 = 2 * ai;
		t[2 * i] += (s64)ai * ai;
		for (j = i + 1; j < 16; j++)
			t[i + j] += (s64)a2 * (s32)a[j];
	}
	fe_fold(r, t);
}

/* a^(2^255 - 21) = 1/a */
static void fe_inv(fe r, const fe a)
{
	fe c;
	int i;

	fe_copy(c, a);
	for (i = 253; i >= 0; i--) {
		fe_sq(c, c);
		if (i != 2 && i != 4)
			fe_mul(c, c, a);
	}
	fe_copy(r, c);
}

/* a^((p - 5) / 8) = a^(2^252 - 3) */
static void fe_pow2523(fe r, const fe a)
{
	fe c;
	int i;

	fe_copy(c, a);
	for (i = 250; i >= 0; i--) {
		fe_sq(c, c);
		if (i != 1)
			fe_mul(c, c, a);
	}
	fe_copy(r, c);
}

/* the canonical 32 bytes (0 <= value < p) */
static void fe_pack(u8 out[32], const fe a)
{
	fe t, m;
	int i, k;

	fe_copy(t, a);
	fe_carry(t);
	fe_carry(t);
	fe_carry(t);
	for (k = 0; k < 2; k++) {                /* minus p while not negative */
		s64 borrow;
		m[0] = t[0] - 0xffed;
		for (i = 1; i < 15; i++) {
			m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
			m[i - 1] &= 0xffff;
		}
		m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
		borrow = (m[15] >> 16) & 1;
		m[14] &= 0xffff;
		if (!borrow) {
			m[15] &= 0xffff;
			fe_copy(t, m);
		}
	}
	for (i = 0; i < 16; i++) {
		out[2 * i] = (u8)t[i];
		out[2 * i + 1] = (u8)(t[i] >> 8);
	}
}

static void fe_unpack(fe r, const u8 in[32])
{
	int i;

	for (i = 0; i < 16; i++)
		r[i] = (s64)in[2 * i] | (s64)in[2 * i + 1] << 8;
	r[15] &= 0x7fff;
}

static int fe_eq(const fe a, const fe b)
{
	u8 x[32], y[32];

	fe_pack(x, a);
	fe_pack(y, b);
	return memcmp(x, y, 32) == 0;
}

static int fe_low_bit(const fe a)
{
	u8 x[32];

	fe_pack(x, a);
	return x[0] & 1;
}

/* ---- points ---- */

static fe D, D2, SQRTM1;

static void consts(void)
{
	static int done;

	if (done)
		return;
	fe_unpack(D, D_BYTES);
	fe_add(D2, D, D);
	fe_unpack(SQRTM1, SQRTM1_BYTES);
	done = 1;
}

static void pt_add(struct pt *r, const struct pt *p, const struct pt *q)
{
	/* static here and below: a 68k Shell gives commands 4 KB of stack, and
	 * a field element is 128 bytes (verification is not reentrant) */
	static fe a, b, c, d, e, f, g, h, t;

	fe_sub(a, p->y, p->x);
	fe_sub(t, q->y, q->x);
	fe_mul(a, a, t);
	fe_add(b, p->y, p->x);
	fe_add(t, q->y, q->x);
	fe_mul(b, b, t);
	fe_mul(c, p->t, q->t);
	fe_mul(c, c, D2);
	fe_mul(d, p->z, q->z);
	fe_add(d, d, d);
	fe_sub(e, b, a);
	fe_sub(f, d, c);
	fe_add(g, d, c);
	fe_add(h, b, a);
	fe_mul(r->x, e, f);
	fe_mul(r->y, g, h);
	fe_mul(r->t, e, h);
	fe_mul(r->z, f, g);
}

/* 2P, dbl-2008-hwcd for a = -1: 4 squarings and 4 products, not 9 */
static void pt_dbl(struct pt *r, const struct pt *p)
{
	static fe a, b, c, e, f, g, h, t;

	fe_sq(a, p->x);
	fe_sq(b, p->y);
	fe_sq(c, p->z);
	fe_add(c, c, c);
	fe_add(t, p->x, p->y);
	fe_sq(e, t);
	fe_sub(e, e, a);
	fe_sub(e, e, b);                         /* E = (X+Y)^2 - A - B */
	fe_sub(g, b, a);                         /* G = -A + B */
	fe_sub(f, g, c);                         /* F = G - C */
	fe_set(t, 0);
	fe_sub(h, t, a);
	fe_sub(h, h, b);                         /* H = -A - B */
	fe_mul(r->x, e, f);
	fe_mul(r->y, g, h);
	fe_mul(r->t, e, h);
	fe_mul(r->z, f, g);
}

static void pt_zero(struct pt *r)
{
	fe_set(r->x, 0);
	fe_set(r->y, 1);
	fe_set(r->z, 1);
	fe_set(r->t, 0);
}

/* [s]P + [k]Q in one pass (Shamir's trick): 256 doublings and about 192
 * additions. Not constant time, and needn't be: everything is public. */
static void pt_mul2(struct pt *r, const struct pt *p, const u8 s[32], const struct pt *q, const u8 k[32])
{
	static struct pt acc, pq;
	int i;

	pt_add(&pq, p, q);
	pt_zero(&acc);
	for (i = 255; i >= 0; i--) {
		int bs = (s[i >> 3] >> (i & 7)) & 1, bk = (k[i >> 3] >> (i & 7)) & 1;
		pt_dbl(&acc, &acc);
		if (bs && bk)
			pt_add(&acc, &acc, &pq);
		else if (bs)
			pt_add(&acc, &acc, p);
		else if (bk)
			pt_add(&acc, &acc, q);
	}
	*r = acc;
}

/* RFC 8032 5.1.3; -1 when it is not a point */
static int pt_decode(struct pt *r, const u8 in[32])
{
	static fe u, v, v3, x, chk, t;
	int sign = in[31] >> 7;

	fe_unpack(r->y, in);
	{
		/* y must be below p */
		u8 c[32];
		fe_pack(c, r->y);
		if (memcmp(c, in, 31) || (c[31] & 0x7f) != (in[31] & 0x7f))
			return -1;
	}
	fe_set(r->z, 1);
	fe_sq(u, r->y);
	fe_mul(v, u, D);
	fe_sub(u, u, r->z);                      /* y^2 - 1 */
	fe_add(v, v, r->z);                      /* d y^2 + 1 */
	fe_sq(v3, v);
	fe_mul(v3, v3, v);                       /* v^3 */
	fe_sq(x, v3);
	fe_mul(x, x, v);
	fe_mul(x, x, u);                         /* u v^7 */
	fe_pow2523(x, x);
	fe_mul(x, x, v3);
	fe_mul(x, x, u);                         /* u v^3 (u v^7)^((p-5)/8) */
	fe_sq(chk, x);
	fe_mul(chk, chk, v);
	if (!fe_eq(chk, u)) {
		fe_set(t, 0);
		fe_sub(t, t, u);
		if (!fe_eq(chk, t))
			return -1;
		fe_mul(x, x, SQRTM1);
	}
	{
		u8 z[32], zero[32];
		fe_pack(z, x);
		memset(zero, 0, sizeof(zero));
		if (!memcmp(z, zero, 32) && sign)
			return -1;
	}
	if (fe_low_bit(x) != sign) {
		fe_set(t, 0);
		fe_sub(x, t, x);
	}
	fe_copy(r->x, x);
	fe_mul(r->t, r->x, r->y);
	return 0;
}

static void pt_encode(u8 out[32], const struct pt *p)
{
	fe zi, x, y;

	fe_inv(zi, p->z);
	fe_mul(x, p->x, zi);
	fe_mul(y, p->y, zi);
	fe_pack(out, y);
	out[31] ^= (u8)(fe_low_bit(x) << 7);
}

/* ---- scalars, mod L ---- */

/* x (64 bytes, little-endian) mod L into r (32 bytes); the classic
 * byte-wise reduction: fold the top bytes down with L's low part */
static void mod_l(u8 r[32], const u8 in[64])
{
	s64 x[64], carry;
	int i, j;

	for (i = 0; i < 64; i++)
		x[i] = in[i];
	for (i = 63; i >= 32; i--) {
		carry = 0;
		for (j = i - 32; j < i - 12; j++) {
			s64 l = L_BYTES[j - (i - 32)];
			x[j] += carry - 16 * x[i] * l;
			carry = (x[j] + 128) >> 8;
			x[j] -= carry * 256;
		}
		x[j] += carry;
		x[i] = 0;
	}
	carry = 0;
	for (j = 0; j < 32; j++) {
		s64 l = L_BYTES[j];
		x[j] += carry - (x[31] >> 4) * l;
		carry = x[j] >> 8;
		x[j] &= 255;
	}
	for (j = 0; j < 32; j++) {
		s64 l = L_BYTES[j];
		x[j] -= carry * l;
	}
	/* plain temporaries here and above: vbcc 0.9 miscompiles
	 * "x[j] += carry - 16 * x[i] * L_BYTES[k]" and "x[i + 1] += x[i] >> 8;
	 * r[i] = (u8)(x[i] & 255);" on long longs (tests/amiga: rtupdate) */
	for (i = 0; i < 32; i++) {
		s64 v = x[i], c = v >> 8;
		x[i + 1] = x[i + 1] + c;
		r[i] = (u8)v;
	}
}

/* s < L? */
static int below_l(const u8 s[32])
{
	int i;

	for (i = 31; i >= 0; i--) {
		if (s[i] < L_BYTES[i])
			return 1;
		if (s[i] > L_BYTES[i])
			return 0;
	}
	return 0;
}

int up_ed25519_verify(const u8 sig[64], const void *msg, u32 len, const u8 pk[32])
{
	static struct up_sha512 h;
	static struct pt a, b, sb;
	static fe z;
	u8 dig[64], k[32], chk[32];

	consts();
	if (!below_l(sig + 32))
		return -1;
	if (pt_decode(&a, pk) < 0 || pt_decode(&b, B_BYTES) < 0)
		return -1;
	up_sha512_init(&h);
	up_sha512_update(&h, sig, 32);
	up_sha512_update(&h, pk, 32);
	up_sha512_update(&h, msg, len);
	up_sha512_final(&h, dig);
	mod_l(k, dig);
	/* [S]B + [k](-A) must encode to R */
	fe_set(z, 0);
	fe_sub(a.x, z, a.x);
	fe_sub(a.t, z, a.t);
	pt_mul2(&sb, &b, sig + 32, &a, k);
	pt_encode(chk, &sb);
	return memcmp(chk, sig, 32) == 0 ? 0 : -1;
}
