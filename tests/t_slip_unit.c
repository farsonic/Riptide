/*
 * Riptide - SLIP framing and VJ header compression (src/core/slip.c):
 *   - framing: random packets full of END and ESC bytes come back the
 *     same, whatever chunks the line delivers them in; bad escapes and
 *     overlong frames are dropped and the next frame is good again;
 *   - compression: TCP streams (bulk data both ways, interactive echo,
 *     window changes, URG, retransmissions, options, 40 connections over
 *     16 slots, IP ID jumps) compress and decompress to the same bytes,
 *     with the special cases used where RFC 1144 says;
 *   - a lost frame: the receiver tosses compressed frames until it learns
 *     the connection again, and none comes out wrong;
 *   - the bytes on the line equal those of another implementation (the
 *     vectors at the end, made with Linux's slhc as a reference).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rt/riptide.h"
#include "rt/rt_slip.h"
#include "rt/rt_ip.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static u32 rng = 12345;
static u32 rnd(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

/* ---- packets ---- */
struct conn {
	u32 src, dst;
	u16 sport, dport;
	u32 seq, ack;
	u16 win, id;
	u8  topt;                 /* TCP option bytes (multiple of 4) */
};

/* build an IPv4/TCP packet; returns its length */
static u32 mk(u8 *p, struct conn *c, u8 flags, u32 dlen, u16 urp)
{
	u32 ihl = 20, thl = 20 + c->topt, len = ihl + thl + dlen, i;
	u8 *th = p + ihl;

	memset(p, 0, ihl + thl);
	p[0] = 0x45;
	rt_put_be16(p + 2, (u16)len);
	rt_put_be16(p + 4, c->id);
	p[6] = 0x40;              /* DF */
	p[8] = 64;
	p[9] = RT_IPPROTO_TCP;
	rt_put_be32(p + 12, c->src);
	rt_put_be32(p + 16, c->dst);
	{
		u16 s = rt_inet_csum(p, ihl);
		memcpy(p + 10, &s, 2);
	}
	rt_put_be16(th, c->sport);
	rt_put_be16(th + 2, c->dport);
	rt_put_be32(th + 4, c->seq);
	rt_put_be32(th + 8, c->ack);
	th[12] = (u8)((thl / 4) << 4);
	th[13] = flags;
	rt_put_be16(th + 14, c->win);
	rt_put_be16(th + 18, urp);
	for (i = 0; i < c->topt; i++)
		th[20 + i] = 1;                   /* NOPs: options that stay the same */
	for (i = 0; i < dlen; i++)
		p[ihl + thl + i] = (u8)rnd();
	{
		u16 s = rt_csum_fold(rt_csum_partial(th, thl + dlen,
		                     rt_csum_pseudo(rt_htonl(c->src), rt_htonl(c->dst), RT_IPPROTO_TCP, (u16)(thl + dlen))));
		memcpy(th + 16, &s, 2);
	}
	return len;
}

/* ---- framing ---- */
static u8 got[64][2048];
static u32 gotlen[64];
static int ngot;

static void cap_input(struct rt_netif *nif, struct rt_buf *b)
{
	(void)nif;
	CHECK(((uintptr_t)b->data & 3) == 0);       /* IPv4 input needs it */
	if (ngot < 64) {
		memcpy(got[ngot], b->data, b->len);
		gotlen[ngot] = b->len;
	}
	ngot++;
	rt_buf_free(b);
}

static struct rt_netif nif;

static void feed(struct rt_slip *s, const u8 *line, u32 n)
{
	u32 off = 0;

	while (off < n) {
		u32 k = 1 + rnd() % 200;
		if (k > n - off)
			k = n - off;
		rt_slip_input(s, line + off, k);
		off += k;
	}
}

static void test_framing(void)
{
	static u8 pkt[16][1006], line[40000];
	struct rt_slip s;
	u32 plen[16], n = 0, i, j;

	memset(&nif, 0, sizeof(nif));
	CHECK(rt_slip_init(&s, &nif, RT_SLIP_MODE_SLIP) == 0);
	s.input = cap_input;
	CHECK(nif.mtu == RT_SLIP_MTU && nif.type == RT_IFT_PTP && !nif.tcp_nots);
	for (i = 0; i < 16; i++) {
		struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 1006);
		plen[i] = 20 + rnd() % 986;
		for (j = 0; j < plen[i]; j++) {
			u32 r = rnd() % 8;
			pkt[i][j] = r == 0 ? RT_SLIP_END : r == 1 ? RT_SLIP_ESC : (u8)rnd();
		}
		pkt[i][0] = 0x45;       /* plain IPv4 to the framing */
		memcpy(b->data, pkt[i], plen[i]);
		b->len = plen[i];
		n += rt_slip_output(&s, b, line + n);
		rt_buf_free(b);
	}
	ngot = 0;
	feed(&s, line, n);
	CHECK(ngot == 16);
	for (i = 0; i < 16 && i < (u32)ngot; i++)
		CHECK(gotlen[i] == plen[i] && !memcmp(got[i], pkt[i], plen[i]));
	CHECK(s.rx_bad_esc == 0 && s.rx_overruns == 0);

	/* a bad escape kills its frame, not the next one */
	{
		static const u8 bad[] = { 0xC0, 0x45, 1, 2, 0xDB, 0x33, 4, 0xC0, 0x45, 9, 9, 9, 0xC0 };
		ngot = 0;
		rt_slip_input(&s, bad, sizeof(bad));
		CHECK(ngot == 1 && gotlen[0] == 4 && got[0][1] == 9);
		CHECK(s.rx_bad_esc == 1);
	}
	/* more than our MTU but no more than 1500: taken (the peer's MTU) */
	{
		static u8 mid[1302];
		memset(mid, 0x45, sizeof(mid));
		mid[0] = mid[sizeof(mid) - 1] = 0xC0;
		ngot = 0;
		rt_slip_input(&s, mid, sizeof(mid));
		CHECK(ngot == 1 && gotlen[0] == 1300 && s.rx_overruns == 0);
	}
	/* an overlong frame is dropped up to its END */
	{
		static u8 big[1600];
		memset(big, 0x45, sizeof(big));
		big[0] = 0xC0;
		ngot = 0;
		rt_slip_input(&s, big, sizeof(big));
		rt_slip_input(&s, (const u8 *)"\xC0\x45\x01\xC0", 4);
		CHECK(ngot == 1 && gotlen[0] == 2);
		CHECK(s.rx_overruns == 1);
	}
	/* the worst case fits */
	{
		struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 1006);
		static u8 out[RT_SLIP_ENCODED_MAX(1006)];
		memset(b->data, RT_SLIP_END, 1006);
		b->data[0] = 0x45;
		b->len = 1006;
		CHECK(rt_slip_output(&s, b, out) == 2 + 1 + 2 * 1005);
		b->data[0] = 0x60;       /* IPv6: not for SLIP */
		CHECK(rt_slip_output(&s, b, out) == 0);
		rt_buf_free(b);
	}
	rt_slip_free(&s);
}

/* ---- compression ---- */
static struct rt_vj tx, rx;
static u32 sent, line_bytes, ip_bytes, n_comp, n_unc, n_special;

/* the IPv4 and TCP checksums of a packet are right */
static int tcp_ok(const u8 *p, u32 len)
{
	u32 ihl = (u32)(p[0] & 15) * 4, saddr, daddr;

	if (len < ihl + 20 || rt_inet_csum(p, ihl) != 0 || rt_get_be16(p + 2) != len)
		return 0;
	memcpy(&saddr, p + 12, 4);
	memcpy(&daddr, p + 16, 4);
	return rt_csum_fold(rt_csum_partial(p + ihl, len - ihl,
	                    rt_csum_pseudo(saddr, daddr, RT_IPPROTO_TCP, (u16)(len - ihl)))) == 0;
}

/* compress p, carry it through the receiver, check it comes back */
static int carry(const u8 *p, u32 len, int lose)
{
	static u8 hdr[RT_VJ_HDRMAX], frame[RT_VJ_HDRMAX + 2048];
	u32 hl, skip, flen;
	u8 *f = frame + RT_VJ_HDRMAX;
	int type = rt_vj_compress(&tx, p, len, hdr, &hl, &skip);

	memcpy(f, hdr, hl);
	memcpy(f + hl, p + skip, len - skip);
	flen = hl + len - skip;
	sent++;
	line_bytes += flen;
	ip_bytes += len;
	if (type == RT_VJ_TYPE_COMPRESSED) {
		n_comp++;
		if ((hdr[0] & 0x0f) == 0x0b || (hdr[0] & 0x0f) == 0x0f)
			n_special++;
	} else if (type == RT_VJ_TYPE_UNCOMPRESSED)
		n_unc++;
	if (lose) {
		rt_vj_toss(&rx);
		return 0;
	}
	if (type == RT_VJ_TYPE_IP)
		return !memcmp(f, p, len) ? 1 : -1;
	if (rt_vj_uncompress(&rx, type, &f, &flen) < 0)
		return 0;                 /* dropped */
	if (flen == len && !memcmp(f, p, len))
		return 1;
	return tcp_ok(f, flen) ? -1 : 2;   /* 2: wrong, and TCP's checksum says so */
}

static void stream(struct conn *a, struct conn *b, int rounds, int interactive)
{
	static u8 p[2048];
	int i;

	for (i = 0; i < rounds; i++) {
		u32 d = interactive ? 1 + rnd() % 3 : 536 + rnd() % 400;
		u32 n = mk(p, a, 0x18, d, 0);
		CHECK(carry(p, n, 0) == 1);
		a->seq += d;
		a->id++;
		if (interactive) {        /* the echo: same length back, acks ours */
			b->ack += d;
			n = mk(p, b, 0x18, d, 0);
			CHECK(carry(p, n, 0) == 1);
			b->seq += d;
			a->ack += d;
			b->id++;
		} else if (i % 2) {       /* an ACK every other segment */
			b->ack = a->seq;
			if (rnd() % 4 == 0)
				b->win = (u16)(b->win - 512 + rnd() % 1024);
			n = mk(p, b, 0x10, 0, 0);
			CHECK(carry(p, n, 0) == 1);
			b->id += (u16)(rnd() % 3 == 0 ? 7 : 1);   /* other traffic in between */
		}
	}
}

static void conn_init(struct conn *a, struct conn *b, u32 n)
{
	memset(a, 0, sizeof(*a));
	a->src = 0x0a000001;
	a->dst = 0x0a000002;
	a->sport = (u16)(1024 + n);
	a->dport = 80;
	a->seq = rnd();
	a->ack = rnd();
	a->win = 32768;
	a->id = (u16)rnd();
	*b = *a;
	b->src = a->dst;
	b->dst = a->src;
	b->sport = a->dport;
	b->dport = a->sport;
	b->seq = a->ack;
	b->ack = a->seq;
	b->id = (u16)rnd();
}

static void test_vj(void)
{
	static u8 p[2048];
	struct conn a, b, c[40], d[40];
	u32 n, i;

	rt_vj_init(&tx, 1);
	rt_vj_init(&rx, 1);
	conn_init(&a, &b, 0);
	stream(&a, &b, 200, 0);
	CHECK(n_comp == 298 && n_unc == 2);         /* each direction learnt once */
	CHECK(line_bytes < ip_bytes - 200 * 33);    /* ~37 of 40 header bytes saved */
	stream(&a, &b, 100, 1);
	CHECK(n_special >= 150);                    /* echoes: SPECIAL_I / SPECIAL_D */

	/* urgent data, a moved urgent pointer without URG, a retransmission */
	n = mk(p, &a, 0x38, 10, 5);
	CHECK(carry(p, n, 0) == 1);
	a.seq += 10;
	a.id++;
	n = mk(p, &a, 0x10, 0, 9);
	CHECK(carry(p, n, 0) == 1);
	i = n_unc;
	a.seq -= 10;                                /* back: goes uncompressed */
	n = mk(p, &a, 0x18, 10, 0);
	CHECK(carry(p, n, 0) == 1 && n_unc == i + 1);
	a.seq += 10;
	/* SYN, FIN, RST, UDP go as they are */
	n = mk(p, &a, 0x02, 0, 0);
	CHECK(carry(p, n, 0) == 1);
	n = mk(p, &a, 0x11, 0, 0);
	CHECK(carry(p, n, 0) == 1);
	n = mk(p, &a, 0x10, 0, 0);
	p[9] = 17;
	CHECK(carry(p, n, 0) == 1);

	/* options that stay the same are compressed too */
	a.topt = 12;
	b.topt = 12;
	stream(&a, &b, 20, 0);

	/* 40 connections over 16 slots */
	for (i = 0; i < 40; i++)
		conn_init(&c[i], &d[i], 100 + i);
	for (n = 0; n < 400; n++) {
		i = rnd() % 40;
		stream(&c[i], &d[i], 1, rnd() % 2);
	}

	/* a frame lost on the line: nothing wrong comes out, it recovers */
	{
		int ok = 0, dropped = 0, wrong = 0, caught = 0, k;
		conn_init(&a, &b, 7);
		stream(&a, &b, 4, 0);
		for (k = 0; k < 60; k++) {
			u32 dl = 536;
			int r;
			n = mk(p, &a, 0x18, dl, 0);
			r = carry(p, n, k == 10 || k == 30);
			a.seq += dl;
			a.id++;
			if (k == 20 || k == 40) {             /* a new connection number comes */
				struct conn x, y;
				conn_init(&x, &y, 900 + (u32)k);
				stream(&x, &y, 1, 0);
			}
			if (r == 1)
				ok++;
			else if (r == 0)
				dropped++;
			else if (r == 2) {
				caught++;
				/* TCP drops it and resends: that goes uncompressed */
				a.seq -= dl;
				n = mk(p, &a, 0x18, dl, 0);
				CHECK(carry(p, n, 0) == 1);
				a.seq += dl;
			} else
				wrong++;
		}
		/* RFC 1144 4.1: the frame after a resynchronising number is
		 * built on old state; only TCP's checksum catches it */
		CHECK(wrong == 0);
		CHECK(dropped > 0 && ok > 30 && caught <= 2);
	}
	printf("vj: %u packets, %u compressed, %u uncompressed, line %u of %u bytes\n",
	       (unsigned)sent, (unsigned)n_comp, (unsigned)n_unc, (unsigned)line_bytes, (unsigned)ip_bytes);
}

/* garbage into the decompressor never crashes it or reads past the end */
static void test_vj_garbage(void)
{
	static u8 frame[RT_VJ_HDRMAX + 64];
	int i, j;

	for (i = 0; i < 20000; i++) {
		u32 len = 1 + rnd() % 60;
		u8 *f = frame + RT_VJ_HDRMAX;
		u8 *keep = malloc(len);
		for (j = 0; j < (int)len; j++)
			f[j] = (u8)rnd();
		memcpy(keep, f, len);
		if (rt_vj_uncompress(&rx, rnd() % 2 ? RT_VJ_TYPE_COMPRESSED : RT_VJ_TYPE_UNCOMPRESSED, &f, &len) == 0)
			CHECK(f >= frame && len <= RT_VJ_HDRMAX + 60);
		free(keep);
	}
}

/* A fixed mix of traffic (seed 1000): bulk data, ACKs with window
 * changes and IP ID jumps, echoes, URG, retransmissions, bare ACKs then
 * data, changing options, FIN/RST, sequence jumps past 64 KB, over 40
 * connections. Linux's slhc (drivers/net/slip/slhc.c, run separately as
 * a reference; not part of Riptide) put exactly these bytes on the line:
 * 3482 packets, FNV-1a 64 of each frame's 2-byte length and bytes. */
#define REF_PACKETS 3482
#define REF_FNV     0x8a9d6f0636d11e36ULL
static struct rt_vj ref_vj;
static u64 ref_fnv;
static long ref_n;

static void ref_one(const u8 *p, u32 len)
{
	static u8 hdr[RT_VJ_HDRMAX];
	u32 hl, sk, n, i;
	u8 l2[2];

	rt_vj_compress(&ref_vj, p, len, hdr, &hl, &sk);
	n = hl + len - sk;
	l2[0] = (u8)(n >> 8);
	l2[1] = (u8)n;
	for (i = 0; i < 2; i++)
		ref_fnv = (ref_fnv ^ l2[i]) * 1099511628211ULL;
	for (i = 0; i < hl; i++)
		ref_fnv = (ref_fnv ^ hdr[i]) * 1099511628211ULL;
	for (i = sk; i < len; i++)
		ref_fnv = (ref_fnv ^ p[i]) * 1099511628211ULL;
	ref_n++;
}

static void test_vj_reference(void)
{
	static u8 p[2048];
	static struct conn c[40], d[40];
	int i, k;

	rt_vj_init(&ref_vj, 1);
	ref_fnv = 1469598103934665603ULL;
	ref_n = 0;
	rng = 1000;
	for (i = 0; i < 40; i++)
		conn_init(&c[i], &d[i], 300 + (u32)i);
	for (k = 0; k < 3000; k++) {
		struct conn *a, *b;
		u32 r, n, dl;
		i = rnd() % 10 < 7 ? (int)(rnd() % 5) : (int)(rnd() % 40);
		a = &c[i];
		b = &d[i];
		r = rnd() % 12;
		switch (r) {
		case 0: case 1: case 2:
			dl = 536 + rnd() % 400;
			n = mk(p, a, 0x18, dl, 0); ref_one(p, n);
			a->seq += dl; a->id++;
			break;
		case 3: case 4:
			b->ack = a->seq;
			if (rnd() % 3 == 0)
				b->win = (u16)(b->win + rnd() % 2000 - 1000);
			n = mk(p, b, 0x10, 0, 0); ref_one(p, n);
			b->id += (u16)(rnd() % 4 == 0 ? 1 + rnd() % 300 : 1);
			break;
		case 5:
			dl = 1 + rnd() % 3;
			n = mk(p, a, 0x18, dl, 0); ref_one(p, n);
			a->seq += dl; a->id++; b->ack += dl;
			n = mk(p, b, 0x18, dl, 0); ref_one(p, n);
			b->seq += dl; a->ack += dl; b->id++;
			break;
		case 6:
			dl = 10;
			n = mk(p, a, 0x38, dl, (u16)(1 + rnd() % 9)); ref_one(p, n);
			a->seq += dl; a->id++;
			break;
		case 7:
			dl = 536;
			a->seq -= dl;
			n = mk(p, a, 0x18, dl, 0); ref_one(p, n);
			a->seq += dl; a->id++;
			break;
		case 8:
			n = mk(p, a, 0x10, 0, 0); ref_one(p, n);
			n = mk(p, a, 0x18, 100, 0); ref_one(p, n);
			a->seq += 100; a->id++;
			break;
		case 9:
			a->topt = (u8)(4 * (rnd() % 4));
			dl = 200;
			n = mk(p, a, 0x18, dl, 0); ref_one(p, n);
			a->seq += dl; a->id++;
			break;
		case 10:
			n = mk(p, a, (u8)(rnd() % 2 ? 0x11 : 0x14), 0, 0); ref_one(p, n);
			break;
		default:
			dl = 70000;
			a->seq += dl;
			n = mk(p, a, 0x18, 50, 0); ref_one(p, n);
			a->seq += 50; a->id++;
			break;
		}
	}
	CHECK(ref_n == REF_PACKETS);
	CHECK(ref_fnv == REF_FNV);
	if (ref_fnv != REF_FNV)
		fprintf(stderr, "reference: %ld packets, fnv %016llx\n", ref_n, (unsigned long long)ref_fnv);
}

/* CSLIP end to end: a download from a to b (b's ACKs go back b to a,
 * on the other line). Every packet comes out whole and with its IP
 * header aligned, and the frames rarely need moving to get there. */
static void test_cslip_link(void)
{
	static u8 p[2048], line[RT_SLIP_ENCODED_MAX(1100)];
	struct rt_netif na, nb;
	struct rt_slip a, b;
	struct conn x, y;
	int i, good = 0, acks = 0;

	memset(&na, 0, sizeof(na));
	memset(&nb, 0, sizeof(nb));
	CHECK(rt_slip_init(&a, &na, RT_SLIP_MODE_AUTO) == 0);
	CHECK(rt_slip_init(&b, &nb, RT_SLIP_MODE_CSLIP) == 0);
	CHECK(na.tcp_nots && nb.tcp_nots && na.ip6_disabled);
	a.input = cap_input;
	b.input = cap_input;
	conn_init(&x, &y, 55);
	rt_slip_input(&a, (const u8 *)"\xC0", 1);
	rt_slip_input(&b, (const u8 *)"\xC0", 1);
	for (i = 0; i < 300; i++) {
		struct rt_buf *pb = rt_buf_alloc(RT_BUF_HEADROOM, 1100);
		u32 dl = i % 9 == 4 ? 100 : 512 + (u32)(i % 7) * 50, n;
		n = mk(p, &x, 0x18, dl, 0);
		memcpy(pb->data, p, n);
		pb->len = n;
		ngot = 0;
		feed(&b, line, rt_slip_output(&a, pb, line));
		good += ngot == 1 && gotlen[0] == n && !memcmp(got[0], p, n);
		x.seq += dl;
		x.id++;
		if (i % 2) {              /* b's ACK, on the line back */
			y.ack = x.seq;
			n = mk(p, &y, 0x10, 0, 0);
			memcpy(pb->data, p, n);
			pb->len = n;
			ngot = 0;
			feed(&a, line, rt_slip_output(&b, pb, line));
			acks += ngot == 1 && gotlen[0] == n && !memcmp(got[0], p, n);
			y.id++;
		}
		rt_buf_free(pb);
	}
	CHECK(good == 300 && acks == 150);
	CHECK(a.vj_on);                           /* auto: b compresses, so a does */
	CHECK(b.vj.i_compressed > 290 && b.vj.i_errors == 0 && a.vj.i_compressed > 140);
	CHECK(b.rx_realigned < 70 && a.rx_realigned < 5);
	printf("cslip: %u+%u frames, %u+%u moved to align\n", (unsigned)b.rx_frames, (unsigned)a.rx_frames,
	       (unsigned)b.rx_realigned, (unsigned)a.rx_realigned);
	rt_slip_free(&a);
	rt_slip_free(&b);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	CHECK(rt_init() == 0);
	test_framing();
	test_vj();
	test_vj_garbage();
	test_cslip_link();
	test_vj_reference();
	printf("t_slip_unit: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
