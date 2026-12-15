/*
 * Riptide - LisaTCP's native provider: the 64-bit arithmetic GCC calls for on a plain 68000.
 *
 * Backstory (15 December 2026): see lisa68.c. GCC's own library for m68k is built for the 68020, so
 * the image brings what it needs: 32-bit multiply and divide in lisa68s.S, and these, written with
 * 32-bit halves only so that none of them calls itself. A divisor under 65536, the stack's usual
 * case (microseconds to milliseconds, a number for printing), goes 16 bits at a time; the rest bit
 * by bit.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rt/rt_types.h"

typedef union { u64 v; struct { u32 hi, lo; } w; } dw;     /* the 68000 is big-endian */

u64 __ashldi3(u64 a, int b);
u64 __lshrdi3(u64 a, int b);
s64 __ashrdi3(s64 a, int b);
u64 __muldi3(u64 a, u64 b);
u64 __udivdi3(u64 n, u64 d);
u64 __umoddi3(u64 n, u64 d);
s64 __divdi3(s64 n, s64 d);
s64 __moddi3(s64 n, s64 d);

u64 __ashldi3(u64 a, int b)
{
	dw x = { a };
	if (b >= 32) {
		x.w.hi = x.w.lo << (b - 32);
		x.w.lo = 0;
	} else if (b > 0) {
		x.w.hi = x.w.hi << b | x.w.lo >> (32 - b);
		x.w.lo <<= b;
	}
	return x.v;
}

u64 __lshrdi3(u64 a, int b)
{
	dw x = { a };
	if (b >= 32) {
		x.w.lo = x.w.hi >> (b - 32);
		x.w.hi = 0;
	} else if (b > 0) {
		x.w.lo = x.w.lo >> b | x.w.hi << (32 - b);
		x.w.hi >>= b;
	}
	return x.v;
}

s64 __ashrdi3(s64 a, int b)
{
	dw x = { (u64)a };
	if (b >= 32) {
		x.w.lo = (u32)((s32)x.w.hi >> (b - 32));
		x.w.hi = (u32)((s32)x.w.hi >> 31);
	} else if (b > 0) {
		x.w.lo = x.w.lo >> b | x.w.hi << (32 - b);
		x.w.hi = (u32)((s32)x.w.hi >> b);
	}
	return (s64)x.v;
}

/* a * b, 32 by 32 to 64, from 16 by 16 products (MULU.W) */
static u64 mul32(u32 a, u32 b)
{
	u32 al = a & 0xffff, ah = a >> 16, bl = b & 0xffff, bh = b >> 16;
	u32 ll = (u16)al * (u32)(u16)bl, lh = (u16)al * (u32)(u16)bh;
	u32 hl = (u16)ah * (u32)(u16)bl, hh = (u16)ah * (u32)(u16)bh;
	u32 mid = lh + hl, carry = mid < lh ? 0x10000u : 0;
	dw r;
	r.w.lo = ll + (mid << 16);
	r.w.hi = hh + (mid >> 16) + carry + (r.w.lo < ll);
	return r.v;
}

u64 __muldi3(u64 a, u64 b)
{
	dw x = { a }, y = { b }, r;
	r.v = mul32(x.w.lo, y.w.lo);
	r.w.hi += x.w.lo * y.w.hi + x.w.hi * y.w.lo;
	return r.v;
}

static u64 udivmod(u64 n, u64 d, u64 *rem)
{
	dw x = { n }, y = { d }, q, r;
	if (y.w.hi == 0 && x.w.hi == 0) {
		q.w.hi = 0;
		q.w.lo = x.w.lo / y.w.lo;
		r.w.hi = 0;
		r.w.lo = x.w.lo - q.w.lo * y.w.lo;
	} else if (y.w.hi == 0 && y.w.lo < 0x10000u) {
		u32 dv = y.w.lo, t, rr;
		t = x.w.hi >> 16;              q.w.hi = (t / dv) << 16;  rr = t % dv;
		t = rr << 16 | (x.w.hi & 0xffff); q.w.hi |= t / dv;       rr = t % dv;
		t = rr << 16 | x.w.lo >> 16;   q.w.lo = (t / dv) << 16;  rr = t % dv;
		t = rr << 16 | (x.w.lo & 0xffff); q.w.lo |= t / dv;       rr = t % dv;
		r.w.hi = 0;
		r.w.lo = rr;
	} else {
		q.v = 0;
		r.v = 0;
		for (int i = 0; i < 64; i++) {
			/* r:x <<= 1 */
			r.w.hi = r.w.hi << 1 | r.w.lo >> 31;
			r.w.lo = r.w.lo << 1 | x.w.hi >> 31;
			x.w.hi = x.w.hi << 1 | x.w.lo >> 31;
			x.w.lo <<= 1;
			q.w.hi = q.w.hi << 1 | q.w.lo >> 31;
			q.w.lo <<= 1;
			if (r.w.hi > y.w.hi || (r.w.hi == y.w.hi && r.w.lo >= y.w.lo)) {
				u32 borrow = r.w.lo < y.w.lo;
				r.w.lo -= y.w.lo;
				r.w.hi -= y.w.hi + borrow;
				q.w.lo |= 1;
			}
		}
	}
	if (rem)
		*rem = r.v;
	return q.v;
}

u64 __udivdi3(u64 n, u64 d) { return udivmod(n, d, NULL); }
u64 __umoddi3(u64 n, u64 d) { u64 r; udivmod(n, d, &r); return r; }

s64 __divdi3(s64 n, s64 d)
{
	int neg = (n < 0) != (d < 0);
	u64 q = udivmod(n < 0 ? -(u64)n : (u64)n, d < 0 ? -(u64)d : (u64)d, NULL);
	return neg ? -(s64)q : (s64)q;
}

s64 __moddi3(s64 n, s64 d)
{
	u64 r;
	udivmod(n < 0 ? -(u64)n : (u64)n, d < 0 ? -(u64)d : (u64)d, &r);
	return n < 0 ? -(s64)r : (s64)r;
}
