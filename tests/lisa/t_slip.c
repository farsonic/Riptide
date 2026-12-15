/*
 * Riptide - tests of the SLIP framing (src/lisa/slip.c) that LisaTCP's native provider uses on a
 * Lisa's serial port.
 *
 * Backstory (15 December 2026): written with slip.c, when the owner asked for SLIP to a Linux machine.
 * Besides RFC 1055's cases, the frames are checked against what Linux's slip driver sends and takes
 * (an END before and after each frame), and a long run of random packets is framed, cut into the
 * odd pieces a serial driver hands over, and must come back the same.
 *
 *   cc -Iinclude -Iinclude/rt -Isrc/lisa tests/lisa/t_slip.c src/lisa/slip.c && ./a.out
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "slip.h"

static int checks, failed;
#define CHECK(c) do { checks++; if (!(c)) { failed++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static u32 rng = 0x4c495341u;
static u32 next(void)
{
	rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
	return rng;
}

int main(void)
{
	u8 out[64], buf[16], big[3100], pkt[40], got[1500];
	struct slip_rx s;
	u32 n, used;

	/* the escapes, and an END before and after */
	{
		static const u8 p[] = { 1, SLIP_END, 2, SLIP_ESC, 3 };
		static const u8 want[] = { SLIP_END, 1, SLIP_ESC, SLIP_ESC_END, 2, SLIP_ESC, SLIP_ESC_ESC, 3, SLIP_END };
		n = slip_encode(out, sizeof out, p, sizeof p);
		CHECK(n == sizeof want && !memcmp(out, want, n));
		CHECK(slip_encode(out, n - 1, p, sizeof p) == 0);       /* one byte short: nothing */
		CHECK(slip_encode(out, n, p, sizeof p) == n);
		CHECK(slip_encode(out, 2, p, 0) == 2);                   /* an empty packet: two ENDs */

		slip_rx_init(&s, buf, sizeof buf);
		CHECK(slip_rx(&s, want, sizeof want, &used) == sizeof p);
		CHECK(used == sizeof want && !memcmp(buf, p, sizeof p));
	}

	/* ENDs alone are nothing; a frame in pieces, cut inside an escape */
	{
		static const u8 a[] = { SLIP_END, SLIP_END, SLIP_END, 7, SLIP_ESC };
		static const u8 b[] = { SLIP_ESC_END, 8, SLIP_END, 9 };
		slip_rx_init(&s, buf, sizeof buf);
		CHECK(slip_rx(&s, a, sizeof a, &used) == 0 && used == sizeof a);
		CHECK(slip_rx(&s, b, sizeof b, &used) == 3 && used == 3);
		CHECK(buf[0] == 7 && buf[1] == SLIP_END && buf[2] == 8);
		CHECK(slip_rx(&s, b + 3, 1, &used) == 0 && used == 1);  /* the next frame has begun */
		CHECK(s.len == 1 && buf[0] == 9);
	}

	/* too long, and a bad escape: dropped at the END, and the next frame is whole */
	{
		u8 line[40];
		u32 k = 0, i;
		for (i = 0; i < 20; i++)
			line[k++] = (u8)i;
		line[k++] = SLIP_END;
		line[k++] = 5;
		line[k++] = SLIP_ESC;
		line[k++] = 0x41;                                   /* not an escape */
		line[k++] = SLIP_END;
		line[k++] = 6;
		line[k++] = SLIP_END;
		slip_rx_init(&s, buf, sizeof buf);
		n = slip_rx(&s, line, k, &used);
		CHECK(n == 1 && buf[0] == 6 && used == k);
		CHECK(s.dropped == 2);
		/* a packet exactly room long is kept */
		for (i = 0; i < sizeof buf; i++)
			pkt[i] = (u8)(i + 1);
		n = slip_encode(out, sizeof out, pkt, sizeof buf);
		CHECK(slip_rx(&s, out, n, &used) == sizeof buf && !memcmp(buf, pkt, sizeof buf));
	}

	/* many random packets, heavy in ENDs and ESCs, through pieces of odd sizes */
	{
		static u8 line[1000000], sent[300][1500];
		u32 lens[300], k = 0, i, j, at = 0, seen = 0;
		struct slip_rx r;
		for (i = 0; i < 300; i++) {
			u32 len = 1 + next() % 1500;
			lens[i] = len;
			for (j = 0; j < len; j++) {
				u32 x = next() & 7;
				sent[i][j] = x == 0 ? SLIP_END : x == 1 ? SLIP_ESC : (u8)(next() >> 8);
			}
			n = slip_encode(big, sizeof big, sent[i], len);
			CHECK(n >= len + 2 && n <= SLIP_FRAMED(len));
			memcpy(line + k, big, n);
			k += n;
		}
		slip_rx_init(&r, got, sizeof got);
		while (at < k) {
			u32 piece = 1 + next() % 37, len;
			if (piece > k - at)
				piece = k - at;
			len = slip_rx(&r, line + at, piece, &used);
			CHECK(used >= 1 && used <= piece);
			at += used;
			if (len) {
				CHECK(seen < 300 && len == lens[seen] && !memcmp(got, sent[seen], len));
				seen++;
			}
		}
		CHECK(seen == 300 && r.dropped == 0);
	}

	printf("t_slip: %d checks, %d failed\n", checks, failed);
	return failed != 0;
}
