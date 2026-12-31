/*
 * Riptide - the fuzzer: everything that reads bytes from outside, fed
 * made-up and broken input under AddressSanitizer and UBSan.
 *
 * Packets come in over fake Ethernet interfaces (eth0 with IPv4, IPv6
 * and a VLAN, eth1 running the DHCP client) while programs listen,
 * connect, read and write, and the clock moves, so the TCP state
 * machine, reassembly, ND, DHCP, mDNS and NTP all run on what arrives.
 * Each packet is built to be nearly right (checksums and lengths fixed
 * most of the time, sequence numbers taken from what the stack last
 * sent) and then broken a little, so it gets past the first checks.
 * The parsers that don't sit behind a socket are called directly: DNS
 * answers, the TLS ClientHello reader, rtupdate's HTTP, JSON, URL,
 * SHA256SUMS and LHA readers, config lines and ARexx commands.
 *
 * Halfway and at the end the sockets close and the clock runs on half
 * an hour: no buffer may be left behind, the second half must not leave
 * more memory in use than the first, and the stack must still answer a
 * ping.
 *
 *   FUZZ_ITERS=n    inputs (default 200000, about 2 s)
 *   FUZZ_SEED=n     seed (default 1); a run is the same each time
 *   FUZZ_TARGET=x   only target x (names in the table below)
 *   FUZZ_VERBOSE=1  every target's count at the end
 *
 * Built with -DT_FUZZ_LIBFUZZER (make fuzz) the same targets take their
 * choices from libFuzzer's input instead, for long coverage-guided runs.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "t_tcp_common.h"
#include <sys/stat.h>
#include "rt/rt_policy.h"
#include "rt/rt_rexx.h"
#include "rt/rt_slip.h"
#include "rt/rt_ppp.h"
#include "../src/core/infra.h"
#include "../src/core/resolv_internal.h"
#include "update.h"

/* stop on the first UBSan report, as on an ASan one */
const char *__ubsan_default_options(void);
const char *__ubsan_default_options(void)
{
	return "halt_on_error=1:print_stacktrace=1";
}

#define ME     0xc0a80702u    /* 192.168.7.2 on eth0 */
#define PEER   0xc0a80701u    /* 192.168.7.1 */
#define ME10   0xc0a80a02u    /* 192.168.10.2 on eth0.10 */
#define PEER10 0xc0a80a01u
#define MESL   0x0a630001u    /* 10.99.0.1 on sl0 (CSLIP, auto) */
#define PEERSL 0x0a630002u
#define MEPP   0x0a620001u    /* 10.98.0.1 on pp0 (PPP) */
#define PEERPP 0x0a620002u
#define DHCPS  0xc0a83201u    /* 192.168.50.1, eth1's DHCP server */

/* ---- randomness: from libFuzzer's input while it lasts, else xorshift ---- */
static u32 rs = 1;
static const u8 *fin;
static size_t fin_len, fin_pos;

static u32 rnd(void)
{
	if (fin_pos + 4 <= fin_len) {
		u32 v = (u32)fin[fin_pos] | (u32)fin[fin_pos + 1] << 8 | (u32)fin[fin_pos + 2] << 16 |
		        (u32)fin[fin_pos + 3] << 24;
		fin_pos += 4;
		return v;
	}
	rs ^= rs << 13;
	rs ^= rs >> 17;
	rs ^= rs << 5;
	return rs;
}
static u32 rn(u32 n) { return n ? rnd() % n : 0; }
static int chance(u32 in) { return rn(in) == 0; }   /* 1 in 'in' */

/* ---- checksums, our own ---- */
static u32 sum16(const u8 *p, u32 n, u32 s)
{
	while (n > 1) {
		s += (u32)p[0] << 8 | p[1];
		p += 2;
		n -= 2;
	}
	if (n)
		s += (u32)p[0] << 8;
	return s;
}
static u16 fold(u32 s)
{
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	return (u16)~s;
}
static void put16(u8 *p, u32 v) { p[0] = (u8)(v >> 8); p[1] = (u8)v; }
static void put32(u8 *p, u32 v) { put16(p, v >> 16); put16(p + 2, v); }
static u32 get16(const u8 *p) { return (u32)p[0] << 8 | p[1]; }
static u32 get32(const u8 *p) { return get16(p) << 16 | get16(p + 2); }

/* lengths and checksums of an IPv4 packet, most of the time */
static void fix4(u8 *d, u32 n)
{
	u32 ihl, s, off;
	u16 c;

	if (n < 20 || chance(16))
		return;
	ihl = (u32)(d[0] & 15) * 4;
	if (!chance(8))
		put16(d + 2, n);
	if (ihl < 20 || ihl > n)
		return;
	put16(d + 10, 0);
	put16(d + 10, fold(sum16(d, ihl, 0)));
	if (get16(d + 6) & 0x3fff)
		return;             /* a fragment: the sum covers the whole datagram */
	switch (d[9]) {
	case 6:  off = 16; break;
	case 17: off = 6; break;
	case 1: case 2: off = 2; break;
	default: return;
	}
	if (ihl + off + 2 > n)
		return;
	put16(d + ihl + off, 0);
	s = sum16(d + ihl, n - ihl, 0);
	if (d[9] == 6 || d[9] == 17)
		s = sum16(d + 12, 8, s + d[9] + (n - ihl));
	c = fold(s);
	if (d[9] == 17 && !c)
		c = 0xffff;
	put16(d + ihl + off, c);
}

/* the same for IPv6: the first transport header after the extension headers */
static void fix6(u8 *d, u32 n)
{
	u32 o = 40, s, off;
	u8 nxt;
	u16 c;

	if (n < 40 || chance(16))
		return;
	if (!chance(8))
		put16(d + 4, n - 40);
	nxt = d[6];
	while (o + 8 <= n && (nxt == 0 || nxt == 43 || nxt == 60 || nxt == 44)) {
		if (nxt == 44) {
			if (get16(d + o + 2) & 0xfff9)
				return;     /* a fragment */
			nxt = d[o];
			o += 8;
			continue;
		}
		nxt = d[o];
		o += ((u32)d[o + 1] + 1) * 8;
	}
	switch (nxt) {
	case 6:  off = 16; break;
	case 17: off = 6; break;
	case 58: off = 2; break;
	default: return;
	}
	if (o + off + 2 > n)
		return;
	put16(d + o + off, 0);
	s = sum16(d + o, n - o, 0);
	s = sum16(d + 8, 32, s + nxt + (n - o));
	c = fold(s);
	if (nxt == 17 && !c)
		c = 0xffff;
	put16(d + o + off, c);
}

/* ---- breaking things ---- */
static const u32 interesting[] = { 0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000,
	                           0x7fffffff, 0x80000000u, 0xffffffffu, 40, 64, 576, 1280, 1500 };

/* mutate d (n bytes, room for cap); the first 'keep' bytes left alone
 * most of the time (headers already fixed); returns the new length */
static u32 mutate(u8 *d, u32 n, u32 cap, u32 keep)
{
	u32 k, ops;

	if (chance(4))
		return n;           /* the well-formed one, too */
	ops = 1 + rn(4);
	if (chance(4))
		keep = 0;
	for (k = 0; k < ops; k++) {
		u32 lo = keep < n ? keep : 0, span = n - lo, at = lo + rn(span ? span : 1), len;
		switch (rn(10)) {
		case 0: case 1:     /* flip a bit */
			if (n)
				d[at % n] ^= (u8)(1u << rn(8));
			break;
		case 2:             /* an interesting byte */
			if (n)
				d[at % n] = (u8)interesting[rn(RT_ARRAY_SIZE(interesting))];
			break;
		case 3:             /* an interesting 16 or 32 bit value */
			if (at + 4 <= n) {
				u32 v = interesting[rn(RT_ARRAY_SIZE(interesting))];
				if (chance(2))
					put16(d + at, v);
				else
					put32(d + at, v);
			}
			break;
		case 4:             /* random bytes */
			len = 1 + rn(8);
			while (len-- && at < n)
				d[at++] = (u8)rnd();
			break;
		case 5:             /* cut short */
			if (n > lo)
				n = lo + rn(n - lo + 1);
			break;
		case 6:             /* longer: random tail */
			len = rn(64);
			while (len-- && n < cap)
				d[n++] = (u8)rnd();
			break;
		case 7:             /* delete a run */
			len = 1 + rn(16);
			if (at < n) {
				if (at + len > n)
					len = n - at;
				memmove(d + at, d + at + len, n - at - len);
				n -= len;
			}
			break;
		case 8:             /* duplicate a run */
			len = 1 + rn(32);
			if (at < n && n + len <= cap) {
				if (at + len > n)
					len = n - at;
				memmove(d + at + len, d + at, n - at);
				n += len;
			}
			break;
		default:            /* copy a run elsewhere */
			if (n > 2) {
				u32 from = rn(n), to = rn(n);
				len = 1 + rn(8);
				if (from + len > n)
					len = n - from;
				if (to + len > n)
					len = n - to;
				memmove(d + to, d + from, len);
			}
			break;
		}
	}
	return n;
}

/* ---- the fake links ---- */
static struct rt_netif eth0, eth1, *vlan10, sl0;
static struct rt_slip slip;
static struct rt_vj slip_tx;   /* the peer's compressor */
static struct rt_netif pp0, ppeer_if;
static struct rt_ppp ppp0, ppeer;  /* the stack's PPP, and a peer for it */
static struct rt_bufq outq;
static const u8 eth0_mac[6] = { 0x02, 0, 0, 0, 0, 0x10 };
static const u8 eth1_mac[6] = { 0x02, 0, 0, 0, 0, 0x11 };
static const u8 peer_mac[6] = { 0x02, 0, 0, 0, 0, 0x01 };
static struct rt_sockctx ctx;

struct outcb {
	struct rt_netif *nif;
	u16 et;
};

static int fake_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	struct outcb *cb = (struct outcb *)(void *)b->cb.b;

	(void)dsthw;
	cb->nif = nif;
	cb->et = et;
	rt_bufq_tail(&outq, b);
	return 0;
}

static int fake_mcast(struct rt_netif *nif, const u8 *hw, int join)
{
	return 0;
}

static void make_if(struct rt_netif *n, const char *name, const u8 *mac)
{
	memset(n, 0, sizeof(*n));
	rt_strlcpy(n->name, name, sizeof(n->name));
	n->type = RT_IFT_ETHER;
	n->hwlen = 6;
	memcpy(n->hwaddr, mac, 6);
	n->flags = RT_IFF_BROADCAST | RT_IFF_MULTICAST;
	n->mtu = 1500;
	n->link_output = fake_output;
	n->mcast = fake_mcast;
	CHECK(rt_netif_add(n) == 0);
}

/* ---- what the stack sent: the state the next inputs answer ---- */
#define NCONN 8
static struct conn {
	u16 lport, rport;       /* the Amiga's port, the peer's */
	u32 snd_next;           /* what the peer expects next from the Amiga */
	u32 rcv_next;           /* the peer's next sequence number */
	u32 ts;                 /* the Amiga's last timestamp */
	u8  used, synack;       /* the Amiga sent a SYN only: the peer answers SYN-ACK */
	u8  last[60];           /* its last segment's IP and TCP headers (for ICMP errors) */
} conns[NCONN];
static u32 dhcp_xid, ntp_orig_hi, ntp_orig_lo;
static u8 dhcp6_xid[3], dhcp6_cid[64];
static u32 dhcp6_cidlen;
static rt_in6_addr my_ll;
static int have_ll;
static u32 nsent;

static void inject(struct rt_netif *nif, const u8 *d, u32 n, u16 et, u16 flags);

static void note_tcp(const u8 *ip, u32 n)
{
	u32 ihl = (u32)(ip[0] & 15) * 4, doff, len, i, freei = NCONN;
	const u8 *th = ip + ihl;
	u8 fl;

	if (ihl < 20 || n < ihl + 20)
		return;
	doff = (u32)(th[12] >> 4) * 4;
	if (doff < 20 || ihl + doff > n)
		return;
	fl = th[13];
	len = n - ihl - doff + ((fl & 0x02) ? 1 : 0) + ((fl & 0x01) ? 1 : 0);
	for (i = 0; i < NCONN; i++) {
		if (conns[i].used && conns[i].lport == get16(th) && conns[i].rport == get16(th + 2))
			break;
		if (!conns[i].used && freei == NCONN)
			freei = i;
	}
	if (i == NCONN) {
		if (fl & 0x04)
			return;
		i = freei < NCONN ? freei : rn(NCONN);
	}
	if (fl & 0x04) {
		conns[i].used = 0;
		return;
	}
	conns[i].used = 1;
	conns[i].lport = (u16)get16(th);
	conns[i].rport = (u16)get16(th + 2);
	conns[i].snd_next = get32(th + 4) + len;
	if (fl & 0x10)
		conns[i].rcv_next = get32(th + 8);
	conns[i].synack = (fl & 0x12) == 0x02;
	if (conns[i].synack)
		conns[i].rcv_next = rnd();
	for (i = 20; i + 10 <= doff; ) {
		u8 k = th[i];
		if (k == 0)
			break;
		if (k == 1) {
			i++;
			continue;
		}
		if (th[i + 1] < 2)
			break;
		if (k == 8 && th[i + 1] == 10)
			conns[i < NCONN ? i : 0].ts = get32(th + i + 2);
		i += th[i + 1];
	}
	memcpy(conns[i < NCONN ? i : 0].last, ip, n < 60 ? n : 60);
}

/* answer ARP for the peers so the stack can send */
static void answer_arp(struct rt_netif *nif, const u8 *a, u32 n)
{
	u8 r[28];

	if (n < 28 || get16(a + 6) != 1)
		return;
	memcpy(r, a, 8);
	put16(r + 6, 2);
	memcpy(r + 8, peer_mac, 6);
	memcpy(r + 14, a + 24, 4);
	memcpy(r + 18, a + 8, 10);
	if (get32(a + 24) == ME || get32(a + 24) == ME10)
		return;
	inject(nif, r, 28, RT_ETH_P_ARP, 0);
}

static void scan_out(void)
{
	struct rt_buf *b;
	int guard = 0;

	while (guard++ < 256 && (b = rt_bufq_dequeue(&outq)) != NULL) {
		struct outcb cb = *(struct outcb *)(void *)b->cb.b;
		u8 d[1600];
		u32 n = b->len < sizeof(d) ? b->len : sizeof(d);

		memcpy(d, b->data, n);
		rt_buf_free(b);
		nsent++;
		if (cb.et == RT_ETH_P_ARP) {
			answer_arp(cb.nif, d, n);
		} else if (cb.et == RT_ETH_P_IP && n >= 28) {
			u32 ihl = (u32)(d[0] & 15) * 4;
			if (d[9] == 6 && cb.nif == &eth0)
				note_tcp(d, n);
			else if (d[9] == 17 && ihl + 8 <= n) {
				u32 dp = get16(d + ihl + 2);
				if (dp == 67 && n >= ihl + 8 + 8)
					dhcp_xid = get32(d + ihl + 8 + 4);
				if (dp == 123 && n >= ihl + 8 + 48) {
					ntp_orig_hi = get32(d + ihl + 8 + 40);
					ntp_orig_lo = get32(d + ihl + 8 + 44);
				}
			}
		} else if (cb.et == RT_ETH_P_IPV6 && n >= 48 && cb.nif == &eth0) {
			if (d[8] == 0xfe && d[9] == 0x80) {
				memcpy(&my_ll, d + 8, 16);
				have_ll = 1;
			}
			if (d[6] == 17 && get16(d + 42) == 547 && n >= 52) {
				u32 o = 52;
				memcpy(dhcp6_xid, d + 49, 3);
				while (o + 4 <= n) {
					u32 t = get16(d + o), l = get16(d + o + 2);
					if (o + 4 + l > n)
						break;
					if (t == 1 && l + 4 <= sizeof(dhcp6_cid)) {
						memcpy(dhcp6_cid, d + o, l + 4);
						dhcp6_cidlen = l + 4;
					}
					o += 4 + l;
				}
			}
		}
	}
	rt_bufq_purge(&outq);
}

static void poll_stack(u32 ms)
{
	rt_host_advance_clock(ms);
	rt_lock();
	rt_stack_poll();
	rt_unlock();
	scan_out();
}

static void inject(struct rt_netif *nif, const u8 *d, u32 n, u16 et, u16 flags)
{
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, n ? n : 1);

	if (!b)
		return;
	memcpy(rt_buf_put(b, n), d, n);
	if (et == RT_ETH_P_IPV6 && chance(32) && n > 1) {
		/* a misaligned start: IPv6 input reads headers byte by byte (the
		 * Amiga's drivers fill Riptide's own aligned buffers, so IPv4
		 * never sees one) */
		struct rt_buf *c = rt_buf_alloc(RT_BUF_HEADROOM + 1, n);
		if (c) {
			c->data++;
			memcpy(rt_buf_put(c, n), d, n);
			rt_buf_free(b);
			b = c;
		}
	}
	rt_lock();
	if (et == RT_ETH_P_8021Q)
		rt_vlan_input(nif, b, peer_mac, flags);
	else
		rt_netif_input(nif, b, et, peer_mac, flags);
	rt_unlock();
}

/* ---- building packets ---- */
static u32 ip4(u8 *d, u8 proto, u32 src, u32 dst)
{
	u32 ihl = 20;

	memset(d, 0, 60);
	d[1] = (u8)(chance(4) ? rnd() : 0);              /* TOS / ECN */
	put16(d + 4, rnd());
	if (chance(8))
		put16(d + 6, 0x4000);                    /* DF */
	d[8] = (u8)(chance(8) ? rn(3) : 64);
	d[9] = proto;
	put32(d + 12, src);
	put32(d + 16, dst);
	if (chance(10)) {
		/* options: record route, timestamp, source routes, router alert, junk */
		static const u8 kinds[] = { 7, 68, 131, 137, 148, 1, 0, 130, 25 };
		u32 o = 20;
		while (o < 56 && chance(2) == 0) {
			u8 k = kinds[rn(RT_ARRAY_SIZE(kinds))];
			d[o] = k;
			if (k <= 1) {
				o++;
				continue;
			}
			d[o + 1] = (u8)(chance(6) ? rnd() : 3 + rn(56 - o > 3 ? 56 - o - 3 : 1));
			d[o + 2] = (u8)(4 + 4 * rn(4));
			o += d[o + 1] >= 2 && d[o + 1] <= 60 - o ? d[o + 1] : 4;
		}
		ihl = (o + 3) & ~3u;
		if (ihl > 60)
			ihl = 60;
	}
	d[0] = (u8)(0x40 | ihl / 4);
	return ihl;
}

static u32 tcp_opts(u8 *o, u32 room, u32 seq, u32 ts)
{
	u32 n = 0;

	while (n + 2 < room && !chance(3)) {
		switch (rn(11)) {
		case 0: o[n] = 2; o[n + 1] = 4; put16(o + n + 2, chance(4) ? rnd() : 536 + rn(1000)); n += 4; break;
		case 1: o[n] = 3; o[n + 1] = 3; o[n + 2] = (u8)rn(20); n += 3; break;
		case 2: o[n] = 4; o[n + 1] = 2; n += 2; break;
		case 3: {
			u32 k = 1 + rn(4), j;
			if (n + 2 + 8 * k > room)
				break;
			o[n] = 5;
			o[n + 1] = (u8)(2 + 8 * k);
			for (j = 0; j < k; j++) {
				u32 l = seq + rn(20000) - 5000;
				put32(o + n + 2 + 8 * j, l);
				put32(o + n + 6 + 8 * j, l + rn(3000));
			}
			n += 2 + 8 * k;
			break;
		}
		case 4:
			if (n + 10 > room)
				break;
			o[n] = 8; o[n + 1] = 10;
			put32(o + n + 2, rnd());
			put32(o + n + 6, chance(4) ? rnd() : ts);
			n += 10;
			break;
		case 5: {               /* Fast Open cookie */
			u32 l = rn(18);
			if (n + 2 + l > room)
				break;
			o[n] = 34; o[n + 1] = (u8)(2 + l);
			memset(o + n + 2, (int)rnd(), l);
			n += 2 + l;
			break;
		}
		case 6: o[n++] = 1; break;
		case 7: o[n++] = 0; break;
		case 8:                 /* a broken length */
			o[n] = (u8)rnd();
			o[n + 1] = (u8)interesting[rn(5)];
			n += 2;
			break;
		default: {              /* something unknown */
			u32 l = 2 + rn(8);
			if (n + l > room)
				break;
			o[n] = (u8)(9 + rn(200));
			o[n + 1] = (u8)l;
			n += l;
			break;
		}
		}
	}
	return n;
}

static u32 tcp(u8 *d, u32 src, u32 dst, u16 sport, u16 dport, u32 seq, u32 ack, u8 fl, u32 ts, u32 plen)
{
	u32 ihl = ip4(d, 6, src, dst), ol, k;
	u8 *th = d + ihl;

	memset(th, 0, 20);
	put16(th, sport);
	put16(th + 2, dport);
	put32(th + 4, seq);
	put32(th + 8, ack);
	th[13] = fl;
	put16(th + 14, chance(10) ? rn(4) : 65535 - rn(30000));
	if (fl & 0x20)
		put16(th + 18, rn(2000));
	ol = (fl & 0x02) || chance(3) ? tcp_opts(th + 20, 40, ack, ts) : 0;
	ol = (ol + 3) & ~3u;
	th[12] = (u8)(((20 + ol) / 4) << 4);
	for (k = 0; k < plen && ihl + 20 + ol + k < 1500; k++)
		th[20 + ol + k] = (u8)(k * 7 + seq);
	return ihl + 20 + ol + k;
}

static u32 udp(u8 *d, u32 src, u32 dst, u16 sport, u16 dport, const u8 *p, u32 plen)
{
	u32 ihl = ip4(d, 17, src, dst);

	if (plen > 1400)
		plen = 1400;
	put16(d + ihl, sport);
	put16(d + ihl + 2, dport);
	put16(d + ihl + 4, 8 + plen);
	put16(d + ihl + 6, 0);
	memcpy(d + ihl + 8, p, plen);
	return ihl + 8 + plen;
}

/* a DNS name with labels, sometimes a compression pointer */
static u32 dns_name(u8 *d, u32 at, const char *name)
{
	u32 n = at;
	const char *s = name;

	while (*s) {
		const char *e = strchr(s, '.');
		u32 l = e ? (u32)(e - s) : (u32)strlen(s);
		d[n++] = (u8)l;
		memcpy(d + n, s, l);
		n += l;
		s += l + (e ? 1 : 0);
		if (chance(12)) {
			put16(d + n, 0xc000 | rn(n + 4));    /* a pointer, maybe forward or a loop */
			return n + 2;
		}
	}
	d[n++] = 0;
	return n;
}

static const char *const names[] = { "fuzz1200.local", "www.example.com", "a.b.c.d.e.f.example",
	                             "_http._tcp.local", "2.7.168.192.in-addr.arpa", "x", "" };

/* ---- the targets ---- */
struct target {
	const char *name;
	void (*fn)(void);
	u32 weight, count;
};

static u8 pkt[2048];

static void t_tcp_listen(void)
{
	u32 n;
	static const u16 ports[] = { 80, 80, 80, 21, 7000, 1, 65535 };

	n = tcp(pkt, chance(16) ? rnd() : PEER, ME, (u16)(1024 + rn(60000)), ports[rn(RT_ARRAY_SIZE(ports))],
	        rnd(), chance(4) ? rnd() : 0, (u8)(chance(6) ? rnd() : 0x02 | (chance(8) ? 0xc0 : 0)), 0,
	        chance(5) ? rn(200) : 0);
	n = mutate(pkt, n, sizeof(pkt), 40);
	fix4(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IP, 0);
}

/* answer one of the connections the stack has going */
static void t_tcp_reflect(void)
{
	struct conn *c = &conns[rn(NCONN)];
	u32 n, seq, ack, plen = 0;
	u8 fl;

	if (!c->used) {
		t_tcp_listen();
		return;
	}
	seq = c->rcv_next;
	ack = c->snd_next;
	if (c->synack) {
		fl = 0x12;
	} else {
		switch (rn(12)) {
		case 0:  fl = 0x11; break;                       /* FIN */
		case 1:  fl = (u8)(chance(2) ? 0x04 : 0x14); break; /* RST */
		case 2:  fl = 0x10 | 0x40 | 0x80; break;         /* ECE, CWR */
		case 3:  fl = 0x30; plen = 1 + rn(100); break;   /* URG */
		case 4:  fl = (u8)rnd(); break;
		default: fl = (u8)(chance(2) ? 0x18 : 0x10); plen = chance(2) ? rn(1460) : 0; break;
		}
		switch (rn(8)) {
		case 0: seq += rn(5000); break;                  /* out of order */
		case 1: seq -= rn(3000); break;                  /* old */
		case 2: ack -= rn(2000); break;                  /* duplicate ACK */
		case 3: ack += rn(70000); break;                 /* beyond what was sent */
		default: break;
		}
	}
	n = tcp(pkt, PEER, ME, c->rport, c->lport, seq, ack, fl, c->ts, plen);
	if (!(fl & 0x01) && plen && !c->synack)
		c->rcv_next = seq + plen;
	if (fl & 0x01)
		c->rcv_next++;
	if (c->synack) {
		c->rcv_next++;
		c->synack = 0;
	}
	if (chance(3))
		n = mutate(pkt, n, sizeof(pkt), 40);
	fix4(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IP, 0);
}

static void t_udp(void)
{
	u8 p[1500];
	u32 n, l = rn(chance(8) ? 1400 : 64), k;
	static const u16 ports[] = { 7000, 7000, 9, 137, 5353, 68, 546, 123, 53 };
	u32 dst = chance(6) ? 0xffffffffu : chance(8) ? 0xc0a807ffu : ME;

	for (k = 0; k < l; k++)
		p[k] = (u8)rnd();
	n = udp(pkt, chance(16) ? rnd() : PEER, dst, (u16)rnd(), ports[rn(RT_ARRAY_SIZE(ports))], p, l);
	n = mutate(pkt, n, sizeof(pkt), 28);
	fix4(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IP, dst == ME ? 0 : RT_BUFF_BCAST);
}

static void t_icmp4(void)
{
	u32 ihl = ip4(pkt, 1, PEER, chance(10) ? 0xffffffffu : ME), n = ihl + 8;
	u8 *ic = pkt + ihl;
	static const u8 types[] = { 8, 8, 3, 3, 3, 5, 4, 11, 12, 13, 15, 17, 9, 10, 0, 14, 40 };

	memset(ic, 0, 8);
	ic[0] = types[rn(RT_ARRAY_SIZE(types))];
	ic[1] = (u8)(ic[0] == 3 ? (chance(2) ? 4 : rn(16)) : chance(8) ? rnd() : 0);
	put32(ic + 4, rnd());
	if (ic[0] == 3 && ic[1] == 4)
		put16(ic + 6, chance(3) ? rnd() : 68 + rn(1500));
	if (ic[0] == 5)
		put32(ic + 4, chance(2) ? PEER + 5 : rnd());
	if (ic[0] == 3 || ic[0] == 4 || ic[0] == 5 || ic[0] == 11 || ic[0] == 12) {
		/* the start of a packet the Amiga sent, so it matches a connection */
		struct conn *c = &conns[rn(NCONN)];
		u32 l = 28 + rn(32);
		if (c->used)
			memcpy(ic + 8, c->last, l);
		else {
			n = tcp(ic + 8, ME, PEER, (u16)rnd(), 80, rnd(), 0, 0x10, 0, 0) ;
			l = n < l ? n : l;
		}
		n = ihl + 8 + l;
	} else {
		u32 l = rn(chance(10) ? 1400 : 56), k;
		for (k = 0; k < l; k++)
			ic[8 + k] = (u8)k;
		n = ihl + 8 + l;
	}
	n = mutate(pkt, n, sizeof(pkt), ihl + 2);
	fix4(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IP, 0);
}

static void t_igmp(void)
{
	u32 ihl = ip4(pkt, 2, PEER, chance(2) ? 0xe0000001u : 0xe00000fbu), n;
	u8 *g = pkt + ihl;
	u32 k, ns;

	pkt[8] = 1;
	memset(g, 0, 12);
	g[0] = (u8)(chance(4) ? (chance(2) ? 0x16 : 0x22) : 0x11);
	g[1] = (u8)rn(255);
	put32(g + 4, chance(2) ? 0 : 0xe00000fbu);
	n = ihl + 8;
	if (g[0] == 0x11 && chance(2)) {         /* IGMPv3 query */
		g[8] = (u8)rnd();
		g[9] = (u8)rnd();
		ns = rn(8);
		put16(g + 10, chance(6) ? rnd() : ns);
		for (k = 0; k < ns; k++)
			put32(g + 12 + 4 * k, rnd());
		n = ihl + 12 + 4 * ns;
	}
	n = mutate(pkt, n, sizeof(pkt), ihl);
	fix4(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IP, RT_BUFF_MCAST);
}

/* a datagram in fragments: overlapping, missing, repeated, reordered */
static void t_frag4(void)
{
	u8 dg[4000], f[1600];
	u32 total = 8 + rn(3000), k, off = 0, id = rnd() & 0xffff, nf = 0;
	u8 proto = (u8)(chance(3) ? 1 : 17);

	for (k = 0; k < total; k++)
		dg[k] = (u8)rnd();
	if (proto == 17) {
		put16(dg, 5000);
		put16(dg + 2, 7000);
		put16(dg + 4, total);
		put16(dg + 6, 0);
	} else {
		dg[0] = 8;
		dg[1] = 0;
	}
	while (off < total && nf++ < 40) {
		u32 len = 8 * (1 + rn(64)), ihl, fo = off;
		if (chance(6) && fo >= 8)
			fo -= 8 * rn(fo / 8 + 1);               /* overlap */
		if (chance(30))
			fo = 8190 * 8 - 8 * rn(4);              /* near 64 KB */
		if (fo + len > total)
			len = total - fo > 0 && fo < total ? total - fo : 8;
		ihl = ip4(f, proto, PEER, ME);
		put16(f + 4, id);
		put16(f + 6, (fo / 8) | (fo + len < total || chance(10) ? 0x2000 : 0));
		if (fo < total)
			memcpy(f + ihl, dg + fo, len <= total - fo ? len : total - fo);
		if (chance(12))
			len = mutate(f + ihl, len, sizeof(f) - ihl, 0);
		fix4(f, ihl + len);
		if (!chance(10))
			inject(&eth0, f, ihl + len, RT_ETH_P_IP, 0);
		if (chance(10))
			inject(&eth0, f, ihl + len, RT_ETH_P_IP, 0);
		off = fo + len > off ? fo + len : off + 8;
	}
}

static void t_arp(void)
{
	u8 a[64];
	u32 n = 28;

	put16(a, 1);
	put16(a + 2, 0x0800);
	a[4] = 6;
	a[5] = 4;
	put16(a + 6, 1 + rn(2));
	memcpy(a + 8, chance(4) ? eth0_mac : peer_mac, 6);
	put32(a + 14, chance(4) ? ME : chance(4) ? 0 : PEER + rn(10));
	memset(a + 18, chance(2) ? 0 : 0xff, 6);
	put32(a + 24, chance(2) ? ME : rnd());
	n = mutate(a, n, sizeof(a), 0);
	inject(chance(8) ? &eth1 : &eth0, a, n, RT_ETH_P_ARP, chance(2) ? RT_BUFF_BCAST : 0);
}

static void t_vlan(void)
{
	u8 f[1600];
	u32 n;

	put16(f, (chance(4) ? rnd() : 10) & (chance(8) ? 0xffff : 0xefff));
	put16(f + 2, chance(10) ? RT_ETH_P_8021Q : chance(6) ? RT_ETH_P_ARP : RT_ETH_P_IP);
	if (get16(f + 2) == RT_ETH_P_IP) {
		n = chance(2) ? tcp(f + 4, PEER10, ME10, (u16)rnd(), 80, rnd(), 0, 0x02, 0, 0)
		              : udp(f + 4, PEER10, ME10, (u16)rnd(), 7000, (const u8 *)"vlan", 4);
		fix4(f + 4, n);
	} else {
		n = 28;
		memset(f + 4, (int)rnd(), n);
	}
	n = mutate(f, n + 4, sizeof(f), 4);
	inject(&eth0, f, n, RT_ETH_P_8021Q, 0);
}

/* ---- IPv6 ---- */
static const u8 peer_ll[16] = { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 1 };
static const u8 all_nodes[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

static u32 ip6(u8 *d, u8 nxt, const u8 *src, const u8 *dst)
{
	u32 o = 40;
	u8 *nxtp = d + 6;

	memset(d, 0, 40);
	put32(d, 0x60000000u | (chance(4) ? rnd() & 0x0fffffffu : 0));
	d[7] = 255;
	memcpy(d + 8, src, 16);
	memcpy(d + 24, dst, 16);
	while (chance(5) && o < 200) {
		static const u8 ext[] = { 0, 60, 43, 44, 51, 135 };
		u8 t = ext[rn(RT_ARRAY_SIZE(ext))];
		u32 l = t == 44 ? 0 : rn(3), k;
		*nxtp = t;
		nxtp = d + o;
		d[o + 1] = (u8)l;
		for (k = 2; k < (l + 1) * 8; k++)
			d[o + k] = (u8)(chance(2) ? 0 : rnd());
		if (t == 44) {
			put16(d + o + 2, chance(2) ? 0 : rnd());
			put32(d + o + 4, rnd());
		}
		if (t == 43)
			d[o + 2] = (u8)rn(5);           /* routing type */
		o += (l + 1) * 8;
	}
	*nxtp = nxt;
	return o;
}

static const u8 *my6(void)
{
	static u8 a[16];
	memcpy(a, have_ll ? my_ll.b : peer_ll, 16);
	return a;
}

static u32 nd_opts(u8 *o, u32 room)
{
	u32 n = 0;

	while (n + 40 < room && !chance(3)) {
		u8 *p = o + n;
		switch (rn(9)) {
		case 0: p[0] = 1; p[1] = 1; memcpy(p + 2, peer_mac, 6); n += 8; break;
		case 1:             /* prefix information */
			memset(p, 0, 32);
			p[0] = 3; p[1] = 4; p[2] = (u8)(chance(6) ? rnd() : 64);
			p[3] = (u8)(chance(4) ? rnd() : 0xc0);
			put32(p + 4, chance(4) ? rnd() : 86400);
			put32(p + 8, chance(4) ? rnd() : 14400);
			p[16] = 0x20; p[17] = 0x01; p[18] = 0x0d; p[19] = 0xb8; p[21] = (u8)rn(4);
			n += 32;
			break;
		case 2: memset(p, 0, 8); p[0] = 5; p[1] = 1; put32(p + 4, chance(3) ? rnd() : 1280 + rn(300)); n += 8; break;
		case 3: {           /* RDNSS */
			u32 k = rn(3);
			memset(p, 0, 8 + 16 * k);
			p[0] = 25; p[1] = (u8)(1 + 2 * k);
			put32(p + 4, rnd());
			if (k)
				p[8] = 0x20, p[9] = 1;
			n += 8 + 16 * k;
			break;
		}
		case 4: {           /* DNSSL */
			u32 l;
			memset(p, 0, 32);
			p[0] = 31;
			put32(p + 4, rnd());
			l = dns_name(p, 8, names[rn(RT_ARRAY_SIZE(names))]);
			l = (l + 7) & ~7u;
			if (l > 32)
				l = 32;
			p[1] = (u8)(l / 8);
			n += l;
			break;
		}
		case 5: memset(p, 0, 16); p[0] = 38; p[1] = 2; put16(p + 2, rnd()); p[4] = 0, p[5] = 0x64, p[6] = 0xff, p[7] = 0x9b; n += 16; break;
		case 6: memset(p, 0, 24); p[0] = 24; p[1] = (u8)(1 + rn(3)); p[2] = (u8)rnd(); put32(p + 4, rnd()); n += 8u * p[1]; break;
		case 7: p[0] = (u8)rnd(); p[1] = 0; n += 8; break;    /* length 0: must be dropped */
		default: p[0] = (u8)(40 + rn(200)); p[1] = 1; n += 8; break;
		}
	}
	return n;
}

static void t_icmp6(void)
{
	static const u8 types[] = { 128, 134, 134, 134, 135, 136, 137, 130, 143, 1, 2, 3, 4, 129, 133, 131 };
	u8 t = types[rn(RT_ARRAY_SIZE(types))];
	int nd = t >= 133 && t <= 137;
	const u8 *dst = t == 134 || t == 130 || chance(6) ? all_nodes : my6();
	u32 o = nd ? 40 : ip6(pkt, 58, peer_ll, dst), n;
	u8 *ic = pkt + o;

	if (nd) {
		memset(pkt, 0, 40);
		put32(pkt, 0x60000000u);
		pkt[6] = 58;
		pkt[7] = (u8)(chance(10) ? 64 : 255);
		memcpy(pkt + 8, peer_ll, 16);
		memcpy(pkt + 24, dst, 16);
	}
	memset(ic, 0, 40);
	ic[0] = t;
	ic[1] = (u8)(chance(8) ? rnd() : 0);
	switch (t) {
	case 134:
		ic[4] = 64;
		ic[5] = (u8)rnd();                          /* M, O, prf, ... */
		put16(ic + 6, chance(4) ? 0 : 1800);
		put32(ic + 8, rnd());
		put32(ic + 12, rnd());
		n = o + 16 + nd_opts(ic + 16, 1200);
		break;
	case 135: case 136:
		ic[4] = (u8)(t == 136 ? rnd() & 0xe0 : 0);
		memcpy(ic + 8, chance(3) ? peer_ll : my6(), 16);
		n = o + 24 + nd_opts(ic + 24, 200);
		break;
	case 137:
		memcpy(ic + 8, peer_ll, 16);
		memcpy(ic + 24, dst, 16);
		n = o + 40 + nd_opts(ic + 40, 200);
		break;
	case 130: {                                     /* MLD query, v1 or v2 */
		u32 k, ns = rn(4);
		put16(ic + 4, rnd());
		if (chance(2)) {
			ic[24] = (u8)rnd();
			ic[25] = (u8)rnd();
			put16(ic + 26, ns);
			for (k = 0; k < ns; k++)
				memset(ic + 28 + 16 * k, (int)rnd(), 16);
			n = o + 28 + 16 * ns;
		} else {
			n = o + 24;
		}
		break;
	}
	case 1: case 2: case 3: case 4:                 /* an error with a packet in it */
		put32(ic + 4, t == 2 ? 1280 + rn(300) : rnd());
		memset(ic + 8, 0, 48);
		put32(ic + 8, 0x60000000u);
		ic[14] = (u8)(chance(2) ? 6 : 17);
		memcpy(ic + 16, my6(), 16);
		memcpy(ic + 32, peer_ll, 16);
		n = o + 8 + 40 + 8;
		break;
	default:
		put32(ic + 4, rnd());
		n = o + 8 + rn(64);
		break;
	}
	n = mutate(pkt, n, sizeof(pkt), o + 2);
	fix6(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IPV6, dst == all_nodes ? RT_BUFF_MCAST : 0);
}

static void t_ip6_l4(void)
{
	u32 o = ip6(pkt, (u8)(chance(2) ? 6 : 17), peer_ll, my6()), n, k;
	u8 *l = pkt + o;

	memset(l, 0, 60);
	put16(l, 1024 + rn(60000));
	if (pkt[6] == 6 || (o > 40 && chance(2))) {
		put16(l + 2, 80);
		put32(l + 4, rnd());
		l[12] = 0x50;
		l[13] = (u8)(chance(3) ? rnd() : 0x02);
		put16(l + 14, 65535);
		n = o + 20 + rn(100);
	} else {
		put16(l + 2, chance(2) ? 7000 : 546);
		put16(l + 4, 8 + 20);
		for (k = 8; k < 28; k++)
			l[k] = (u8)rnd();
		n = o + 28;
	}
	n = mutate(pkt, n, sizeof(pkt), o);
	fix6(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IPV6, 0);
}

/* an IPv6 datagram in fragments, the same tricks as IPv4 */
static void t_frag6(void)
{
	u8 dg[3000], f[1600];
	u32 total = 8 + rn(2500), k, off = 0, id = rnd(), nf = 0;
	u8 nxt = (u8)(chance(3) ? 58 : 17);

	for (k = 0; k < total; k++)
		dg[k] = (u8)rnd();
	if (nxt == 17) {
		put16(dg, 5000);
		put16(dg + 2, 7000);
		put16(dg + 4, total);
	} else {
		dg[0] = 128;
		dg[1] = 0;
	}
	while (off < total && nf++ < 40) {
		u32 len = 8 * (1 + rn(64)), fo = off, o;
		if (chance(6) && fo >= 8)
			fo -= 8 * rn(fo / 8 + 1);
		if (chance(30))
			fo = 8190 * 8 - 8 * rn(4);
		if (fo >= total)
			len = 8;
		else if (fo + len > total)
			len = total - fo;
		memset(f, 0, 48);
		put32(f, 0x60000000u);
		f[6] = 44;
		f[7] = 64;
		memcpy(f + 8, peer_ll, 16);
		memcpy(f + 24, my6(), 16);
		o = 40;
		f[o] = nxt;
		put16(f + o + 2, (fo & 0xfff8) | (fo + len < total || chance(10) ? 1 : 0));
		put32(f + o + 4, id);
		o += 8;
		if (fo < total)
			memcpy(f + o, dg + fo, len);
		if (chance(12))
			len = mutate(f + o, len, sizeof(f) - o, 0);
		put16(f + 4, 8 + len);
		if (!chance(10))
			inject(&eth0, f, o + len, RT_ETH_P_IPV6, 0);
		if (chance(10))
			inject(&eth0, f, o + len, RT_ETH_P_IPV6, 0);
		off = fo + len > off ? fo + len : off + 8;
	}
}

/* ---- services ---- */
static void t_dhcp(void)
{
	u8 b[1400];
	u32 n = 240, k, yi = 0xc0a83200u + 10 + rn(200);
	static const u8 kinds[] = { 2, 5, 5, 6, 2 };

	memset(b, 0, 240);
	b[0] = 2; b[1] = 1; b[2] = 6;
	put32(b + 4, chance(10) ? rnd() : dhcp_xid);
	put32(b + 16, chance(10) ? ME : yi);
	put32(b + 20, DHCPS);
	memcpy(b + 28, eth1_mac, 6);
	put32(b + 236, 0x63825363u);
	b[n++] = 53; b[n++] = 1; b[n++] = kinds[rn(RT_ARRAY_SIZE(kinds))];
	b[n++] = 54; b[n++] = 4; put32(b + n, DHCPS); n += 4;
	while (n < 1200 && !chance(4)) {
		u8 *p = b + n;
		switch (rn(14)) {
		case 0: p[0] = 1; p[1] = 4; put32(p + 2, chance(4) ? rnd() : 0xffffff00u); n += 6; break;
		case 1: p[0] = 3; p[1] = 4 * (u8)rn(3); for (k = 0; k < p[1]; k++) p[2 + k] = (u8)rnd(); n += 2 + p[1]; break;
		case 2: p[0] = 6; p[1] = 8; put32(p + 2, DHCPS); put32(p + 6, rnd()); n += 10; break;
		case 3: p[0] = 51; p[1] = 4; put32(p + 2, chance(4) ? rnd() : 3600); n += 6; break;
		case 4: p[0] = 15; p[1] = 11; memcpy(p + 2, "example.com", 11); n += 13; break;
		case 5: {                                   /* domain search, RFC 3397 */
			u32 l;
			p[0] = 119;
			l = dns_name(p, 2, names[rn(RT_ARRAY_SIZE(names))]) - 2;
			p[1] = (u8)l;
			n += 2 + l;
			break;
		}
		case 6: {                                   /* classless routes, RFC 3442 */
			u32 r = 1 + rn(3), j, at = 2;
			p[0] = 121;
			for (j = 0; j < r; j++) {
				u8 w = (u8)(chance(5) ? rnd() : rn(33));
				p[at++] = w;
				for (k = 0; k < (w + 7u) / 8 && k < 4; k++)
					p[at++] = (u8)rnd();
				put32(p + at, PEER);
				at += 4;
			}
			p[1] = (u8)(at - 2);
			n += at;
			break;
		}
		case 7: p[0] = 26; p[1] = 2; put16(p + 2, chance(3) ? rnd() : 1400); n += 4; break;
		case 8: p[0] = 52; p[1] = 1; p[2] = (u8)rn(4); n += 3;      /* overload */
			b[44] = 6; b[45] = 4; b[108] = 1; b[109] = 4;
			break;
		case 9: p[0] = 12; p[1] = (u8)rn(40); memset(p + 2, 'h', p[1]); n += 2 + p[1]; break;
		case 10: p[0] = 0; n++; break;
		case 11: p[0] = 58; p[1] = 4; put32(p + 2, rnd()); n += 6; break;
		case 12: p[0] = 42; p[1] = 4; put32(p + 2, PEER); n += 6; break;
		default: p[0] = (u8)rnd(); p[1] = (u8)rn(30); for (k = 0; k < p[1]; k++) p[2 + k] = (u8)rnd(); n += 2 + p[1]; break;
		}
	}
	b[n++] = 255;
	n = mutate(b, n, sizeof(b), 240);
	n = udp(pkt, DHCPS, chance(2) ? 0xffffffffu : yi, 67, 68, b, n);
	fix4(pkt, n);
	inject(&eth1, pkt, n, RT_ETH_P_IP, RT_BUFF_BCAST);
}

static void t_dhcp6(void)
{
	u8 *b, *p;
	u32 o, n, l;

	o = ip6(pkt, 17, peer_ll, my6());
	put16(pkt + o, 547);
	put16(pkt + o + 2, 546);
	b = pkt + o + 8;
	b[0] = (u8)(chance(3) ? 2 : 7);
	memcpy(b + 1, dhcp6_xid, 3);
	if (chance(10))
		put16(b + 1, rnd());
	n = 4;
	if (dhcp6_cidlen && !chance(8)) {
		memcpy(b + n, dhcp6_cid, dhcp6_cidlen);
		n += dhcp6_cidlen;
	}
	put16(b + n, 2); put16(b + n + 2, 10); put16(b + n + 4, 3); put16(b + n + 6, 1);
	memcpy(b + n + 8, peer_mac, 6);
	n += 14;
	while (n < 900 && !chance(3)) {
		p = b + n;
		switch (rn(9)) {
		case 0:                                     /* IA_NA with an address */
			put16(p, 3); put16(p + 2, 12 + 28);
			put32(p + 4, rnd()); put32(p + 8, rnd()); put32(p + 12, rnd());
			put16(p + 16, 5); put16(p + 18, 24);
			memset(p + 20, 0, 16); p[20] = 0x20; p[21] = 1; p[35] = (u8)rnd();
			put32(p + 36, rnd()); put32(p + 40, rnd());
			n += 44;
			break;
		case 1: put16(p, 23); put16(p + 2, 16); memset(p + 4, 0x20, 16); n += 20; break;
		case 2:
			l = dns_name(p, 4, names[rn(RT_ARRAY_SIZE(names))]) - 4;
			put16(p, 24); put16(p + 2, l);
			n += 4 + l;
			break;
		case 3: put16(p, 13); put16(p + 2, 2 + 4); put16(p + 4, rn(7)); memcpy(p + 6, "fuzz", 4); n += 10; break;
		case 4: put16(p, 32); put16(p + 2, 4); put32(p + 4, rnd()); n += 8; break;
		case 5: put16(p, 82); put16(p + 2, 4); put32(p + 4, rnd()); n += 8; break;
		case 6: put16(p, 56); put16(p + 2, 20); put16(p + 4, 1); put16(p + 6, 16); memset(p + 8, 1, 16); n += 24; break;
		case 7: put16(p, 14); put16(p + 2, 0); n += 4; break;
		default: put16(p, rnd()); l = rn(20); put16(p + 2, chance(5) ? rnd() : l); n += 4 + l; break;
		}
	}
	put16(pkt + o + 4, 8 + n);
	n = o + 8 + mutate(b, n, sizeof(pkt) - o - 8, 4);
	fix6(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IPV6, 0);
}

static void t_mdns(void)
{
	u8 b[600];
	u32 n = 12, k, qd = 1 + rn(3), an = rn(3);
	static const u16 types[] = { 1, 28, 255, 12, 33, 16, 47 };

	memset(b, 0, 12);
	put16(b, chance(2) ? 0 : rnd());
	b[2] = (u8)(an ? 0x84 : 0);
	put16(b + 4, qd);
	put16(b + 6, an);
	for (k = 0; k < qd && n < 400; k++) {
		n = dns_name(b, n, names[rn(3)]);
		put16(b + n, types[rn(RT_ARRAY_SIZE(types))]);
		put16(b + n + 2, chance(2) ? 0x8001 : 1);
		n += 4;
	}
	for (k = 0; k < an && n < 450; k++) {
		n = dns_name(b, n, names[rn(3)]);
		put16(b + n, chance(2) ? 1 : 28);
		put16(b + n + 2, 0x8001);
		put32(b + n + 4, rnd());
		put16(b + n + 8, b[n + 1] == 1 ? 4 : 16);
		memset(b + n + 10, (int)rnd(), 16);
		n += 10 + (b[n + 1] == 1 ? 4 : 16);
	}
	n = mutate(b, n, sizeof(b), 0);
	n = udp(pkt, PEER, 0xe00000fbu, 5353, chance(8) ? (u16)rnd() : 5353, b, n);
	pkt[8] = 255;
	fix4(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IP, RT_BUFF_MCAST);
}

static void t_ntp(void)
{
	u8 b[200];
	u32 n = 48, k;

	memset(b, 0, 48);
	b[0] = (u8)((rn(4) << 6) | (4 << 3) | (chance(8) ? rn(8) : 4));
	b[1] = (u8)(chance(8) ? 0 : 1 + rn(15));
	if (!b[1])
		memcpy(b + 12, chance(2) ? "RATE" : "DENY", 4);
	put32(b + 24, ntp_orig_hi);
	put32(b + 28, ntp_orig_lo);
	for (k = 32; k < 48; k += 4)
		put32(b + k, chance(4) ? rnd() : 0xec000000u + rn(1000));
	if (chance(6)) {                                /* extension fields */
		put16(b + 48, rnd());
		put16(b + 50, 16 + 4 * rn(4));
		n += 16 + rn(64);
	}
	n = mutate(b, n, sizeof(b), 0);
	n = udp(pkt, PEER, ME, 123, (u16)(chance(2) ? 123 : rnd()), b, n);
	fix4(pkt, n);
	inject(&eth0, pkt, n, RT_ETH_P_IP, 0);
}

/* the resolver's parsers, directly */
static void t_dns(void)
{
	u8 b[700];
	u32 n = 12, k, an = rn(6), ns = rn(2);
	static const u16 types[] = { 1, 28, 5, 6, 12, 41, 2 };
	static u32 a4[8];
	static rt_in6_addr a6[8];
	static struct dns_result r;
	const char *q = names[rn(3)];
	char nm[300];
	u32 ttl, next;

	memset(b, 0, 12);
	put16(b, 0x4242);
	b[2] = (u8)(0x81 | (chance(8) ? 2 : 0));        /* response, maybe truncated */
	b[3] = (u8)(chance(6) ? rn(6) : 0x80);          /* rcode */
	put16(b + 4, 1);
	put16(b + 6, an);
	put16(b + 8, ns);
	n = dns_name(b, n, q);
	put16(b + n, chance(2) ? 1 : 28);
	put16(b + n + 2, 1);
	n += 4;
	for (k = 0; k < an + ns && n < 600; k++) {
		u16 t = types[rn(RT_ARRAY_SIZE(types))];
		u32 rl;
		if (chance(2)) {
			put16(b + n, 0xc00c);
			n += 2;
		} else {
			n = dns_name(b, n, names[rn(RT_ARRAY_SIZE(names))]);
		}
		put16(b + n, k >= an ? 6 : t);
		put16(b + n + 2, 1);
		put32(b + n + 4, rnd());
		switch (k >= an ? 6 : t) {
		case 1:  rl = 4; put32(b + n + 10, rnd()); break;
		case 28: rl = 16; memset(b + n + 10, (int)rnd(), 16); break;
		case 6:
			rl = dns_name(b, n + 10, "ns.example") - (n + 10);
			rl = dns_name(b, n + 10 + rl, "h.example") - (n + 10);
			memset(b + n + 10 + rl, 0, 20);
			put32(b + n + 10 + rl + 16, rnd());
			rl += 20;
			break;
		default: rl = dns_name(b, n + 10, names[rn(RT_ARRAY_SIZE(names))]) - (n + 10); break;
		}
		put16(b + n + 8, chance(10) ? rnd() : rl);
		n += 10 + rl;
	}
	n = mutate(b, n, sizeof(b), 0);
	memset(&r, 0, sizeof(r));
	r.addrs = a4;
	r.addrs6 = a6;
	r.max = 1 + rn(8);
	(void)dns_parse_response(b, n, 0x4242, q, chance(2) ? DNS_TYPE_A : DNS_TYPE_AAAA, &r);
	(void)mdns_parse_answer(b, n, 0x4242, q, chance(2) ? DNS_TYPE_A : DNS_TYPE_AAAA, a4, a6, 8, &ttl);
	(void)dns_expand(b, n, rn(n + 2), nm, 1 + rn(sizeof(nm) - 1), &next);
	{
		u16 sz;
		(void)dns_find_opt(b, n, &sz);
	}
}

/* the firewall's ClientHello reader */
static void t_sni(void)
{
	u8 b[700];
	u32 n, k, ext = 0, at;
	char out[64];

	memset(b, 0, 60);
	b[0] = 22; b[1] = 3; b[2] = (u8)rn(5);
	b[5] = 1;
	b[9] = 3; b[10] = 3;
	at = 43;
	b[at] = (u8)rn(33); at += 1 + b[at];            /* session id */
	put16(b + at, 2 * rn(20)); at += 2 + get16(b + at);
	b[at] = 1; b[at + 1] = 0; at += 2;              /* compression */
	ext = at;
	at += 2;
	for (k = rn(6); k-- && at < 600; ) {
		if (chance(2)) {
			const char *h = names[rn(RT_ARRAY_SIZE(names))];
			u32 l = (u32)strlen(h);
			put16(b + at, 0);
			put16(b + at + 2, l + 5);
			put16(b + at + 4, l + 3);
			b[at + 6] = 0;
			put16(b + at + 7, l);
			memcpy(b + at + 9, h, l);
			at += 9 + l;
		} else {
			u32 l = rn(40);
			put16(b + at, rnd());
			put16(b + at + 2, l);
			at += 4 + l;
		}
	}
	put16(b + ext, at - ext - 2);
	put16(b + 3, at - 5);
	put16(b + 7, at - 9);
	n = mutate(b, at, sizeof(b), 0);
	(void)rt_tls_sni(b, n, out, 1 + rn(sizeof(out)));
}

/* rtupdate: what comes from GitHub */
static int sink(void *c, const u8 *p, u32 n) { (void)c; (void)p; (void)n; return 0; }

static void t_http(void)
{
	static struct up_http h;
	char b[3000];
	u32 n = 0, k, pos = 0;
	static const char *const hdrs[] = { "Content-Length: 12\r\n", "Content-Length: -1\r\n",
		"Content-Length: 99999999999\r\n", "Transfer-Encoding: chunked\r\n", "Location: https://x.example/a\r\n",
		"Location: /relative?q=1\r\n", "Location: http://down.grade/\r\n", "X: y\r\n", "Folded:\r\n continued\r\n",
		"Content-Type: application/json\r\n", "Connection: close\r\n", "\r\n" };
	static const int codes[] = { 200, 200, 301, 302, 100, 103, 404, 500, 999, 0 };

	n += (u32)snprintf(b + n, sizeof(b) - n, "HTTP/1.%d %d OK\r\n", (int)rn(2), codes[rn(RT_ARRAY_SIZE(codes))]);
	for (k = rn(6); k--; )
		n += (u32)snprintf(b + n, sizeof(b) - n, "%s", hdrs[rn(RT_ARRAY_SIZE(hdrs))]);
	n += (u32)snprintf(b + n, sizeof(b) - n, "\r\n");
	for (k = rn(5); k-- && n < 2500; ) {
		u32 l = rn(100);
		n += (u32)snprintf(b + n, sizeof(b) - n, "%x%s\r\n", chance(10) ? rnd() : l, chance(6) ? ";ext=1" : "");
		memset(b + n, 'z', l);
		n += l;
		n += (u32)snprintf(b + n, sizeof(b) - n, "\r\n");
	}
	if (chance(2))
		n += (u32)snprintf(b + n, sizeof(b) - n, "0\r\nTrailer: x\r\n\r\n");
	n = mutate((u8 *)b, n, sizeof(b), 0);
	up_http_init(&h, 1 + rn(4096), sink, NULL);
	while (pos < n) {
		u32 l = 1 + rn(n - pos);
		if (up_http_feed(&h, (const u8 *)b + pos, l) != 0)
			break;
		pos += l;
	}
	if (pos >= n)
		(void)up_http_eof(&h);
}

static void t_text(void)
{
	char b[1200], out[300];
	static struct up_url u, v;
	u8 hash[32];
	u32 n;
	static const char *const json[] = {
		"{\"tag_name\":\"v0.44\",\"assets\":[{\"name\":\"riptide-0.44.lha\",\"browser_download_url\":"
		"\"https://github.com/x/y/releases/download/v0.44/riptide-0.44.lha\"}]}",
		"{\"a\":{\"tag_name\":\"no\"},\"tag_name\":\"v\\u0030.4\\\"5\",\"assets\":[]}",
		"[{\"name\":1}]", "{\"assets\":[{\"browser_download_url\":\"https://a\",\"name\":\"riptide-0.44.lha\"}]}" };
	static const char *const urls[] = { "https://api.github.com/repos/farsonic/Riptide/releases/latest",
		"https://h:443/p?q", "https://[::1]/", "https://h:99999/", "http://h/", "https://u@h/", "https:///x" };

	switch (rn(4)) {
	case 0:
		n = (u32)snprintf(b, sizeof(b), "%s", json[rn(RT_ARRAY_SIZE(json))]);
		n = mutate((u8 *)b, n, sizeof(b) - 1, 0);
		b[n] = 0;
		(void)up_json_string(b, n, chance(2) ? "tag_name" : "name", out, 1 + rn(sizeof(out)));
		(void)up_json_asset(b, n, "riptide-0.44.lha", out, 1 + rn(sizeof(out)));
		break;
	case 1:
		n = (u32)snprintf(b, sizeof(b), "%s", urls[rn(RT_ARRAY_SIZE(urls))]);
		n = mutate((u8 *)b, n, sizeof(b) - 1, 0);
		b[n] = 0;
		if (up_url_parse(b, &u) == 0) {
			(void)up_url_resolve(&u, chance(2) ? "/other" : b, &v);
			(void)up_http_request(out, 1 + rn(sizeof(out)), &u, "*/*", "Riptide");
		}
		break;
	case 2:
		n = (u32)snprintf(b, sizeof(b),
		                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *riptide-0.44.lha\r\n"
		                  "0000  riptide-0.44.hdf\n");
		n = mutate((u8 *)b, n, sizeof(b) - 1, 0);
		(void)up_sums_find(b, n, "riptide-0.44.lha", hash);
		break;
	default:
		n = (u32)snprintf(b, sizeof(b), "v0.%u.%u", rn(100), rn(10));
		n = mutate((u8 *)b, n, 40, 0);
		b[n] = 0;
		(void)up_version_newer(b, chance(2) ? "0.43" : b);
		break;
	}
}

struct mem {
	const u8 *p;
	u32 n;
};
static s32 mem_read(void *c, u32 off, void *buf, u32 len)
{
	const struct mem *m = c;
	if (off >= m->n)
		return 0;
	if (len > m->n - off)
		len = m->n - off;
	memcpy(buf, m->p + off, len);
	return (s32)len;
}

/* LHA: made-up headers of levels 0, 1 and 2 with any method, so the
 * decoders get random bits too */
static void t_lha(void)
{
	static u8 a[4000];
	static void *work;
	static const char *const methods[] = { "-lh0-", "-lh5-", "-lh6-", "-lh7-", "-lhd-", "-lz5-" };
	struct mem m;
	struct up_io io;
	struct up_lha_entry e;
	u32 n = 0, f, off = 0, guard = 0;
	const char *why;

	if (!work)
		work = malloc(UP_LHA_WORK);
	for (f = 1 + rn(3); f-- && n < 3000; ) {
		u32 lvl = rn(3), data = rn(300), h = n, k;
		const char *nm = chance(4) ? "Riptide/../../x" : "Riptide/C/riptide";
		u32 nl = (u32)strlen(nm);
		memset(a + n, 0, 64);
		memcpy(a + n + 2, methods[rn(RT_ARRAY_SIZE(methods))], 5);
		a[n + 7] = (u8)data; a[n + 8] = (u8)(data >> 8);          /* packed, little endian */
		a[n + 11] = (u8)data; a[n + 12] = (u8)(data >> 8);        /* size */
		a[n + 20] = (u8)lvl;
		if (lvl < 2) {
			a[n + 21] = (u8)nl;
			memcpy(a + n + 22, nm, nl);
			k = 22 + nl + 2;                                  /* CRC */
			if (lvl == 1) {
				a[n + k++] = 'A';                         /* OS */
				a[n + k++] = (u8)(chance(2) ? 0 : 5);     /* next extended header size */
				a[n + k++] = 0;
				if (a[n + k - 2]) {
					a[n + k] = 2; memcpy(a + n + k + 1, "d/", 2); k += 3;
					a[n + k++] = 0; a[n + k++] = 0;
				}
			}
			a[n] = (u8)(k - 2);
		} else {
			k = 24;
			a[n + 24] = 'A';
			a[n + 25] = (u8)(3 + nl); a[n + 26] = 0;          /* filename extended header */
			a[n + 27] = 1;
			memcpy(a + n + 28, nm, nl);
			k = 28 + nl;
			a[n + k++] = 0; a[n + k++] = 0;                   /* no more */
			a[n] = (u8)k; a[n + 1] = (u8)(k >> 8);
		}
		n += k;
		for (k = 0; k < data && n < 3900; k++)
			a[n++] = (u8)rnd();
		if (chance(4))
			a[h + 2 + rn(5)] ^= 1;
	}
	a[n++] = 0;
	n = mutate(a, n, sizeof(a), 0);
	m.p = a;
	m.n = n;
	io.ctx = &m;
	io.read = mem_read;
	while (guard++ < 16 && up_lha_next(&io, &off, &e) == 1)
		if (!e.dir && e.size < 100000)
			(void)up_lha_extract(&io, &e, work, sink, NULL, &why);
}

/* config lines and ARexx commands: words shuffled and broken. Nothing
 * that writes a file or turns on debugging runs. */
static const char *const cfg_lines[] = {
	"policy ipv4 out allow name=\"Web\" program=IBrowse,AWeb* proto=tcp port=80,443",
	"policy ipv4 in deny name=\"Low\" proto=tcp sport=1-1023 port=22",
	"policy ipv4 out allow address=10.0.0.0/8 app=web,dns",
	"policy ipv6 in allow address=2001:db8::/32 proto=icmp6",
	"policy app Games tcp/27015 udp/27015-27030,3478",
	"policy ipv4 in default deny log=all",
	"zone Lab eth0 log=all", "zone Home 192.168.0.0/16 in=allow",
	"qos program=Quake* class=high", "qos port=5060 dscp=46",
	"route add 10.1.0.0/16 via 192.168.7.1", "route add default gw 192.168.7.1 metric 5",
	"ifconfig eth0 mtu 1400", "ifconfig eth0 inet6 2001:db8::5/64",
	"ipv6 on eth0", "nameserver add 192.168.7.1", "search example.com lab",
	"host games.example 10.10.0.2", "hostname fuzz1200", "mdns on",
	"ntp 192.168.7.1", "timezone +10:30", "sysctl net.inet.tcp.mssdflt=536",
	"tcpwindow 65535", "arp add 192.168.7.9 02:00:00:00:00:09", "happy_eyeballs 250",
	"arexx readonly", "dhcp eth1",
};
static const char *const rexx_cmds[] = { "STATUS", "POLICY TEST AWeb tcp 192.168.7.1 80", "POLICY SESSIONS",
	"POLICY REPORT", "SET hostname x", "IFCONFIG eth0", "NETSTAT", "QUIT", "POLICY LOG", "ROUTE" };
static const char *const deny_words[] = { "file", "capture", "lease", "save", "debug", "profile", "load", "log ", "write" };

static int harmless(const char *s)
{
	u32 i;
	char low[600];

	for (i = 0; s[i] && i + 1 < sizeof(low); i++)
		low[i] = (char)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]);
	low[i] = 0;
	for (i = 0; i < RT_ARRAY_SIZE(deny_words); i++)
		if (strstr(low, deny_words[i]))
			return 0;
	return 1;
}

static void t_config(void)
{
	char b[600], err[200], line[600], out[2000];
	u32 n;
	int rc;

	if (chance(3)) {
		n = (u32)snprintf(b, sizeof(b), "%s", rexx_cmds[rn(RT_ARRAY_SIZE(rexx_cmds))]);
		n = mutate((u8 *)b, n, sizeof(b) - 1, 0);
		b[n] = 0;
		if (!harmless(b))
			return;
		(void)rt_rexx_parse(b, line, sizeof(line), out, sizeof(out), &rc);
		return;
	}
	n = (u32)snprintf(b, sizeof(b), "%s", cfg_lines[rn(RT_ARRAY_SIZE(cfg_lines))]);
	if (chance(3)) {
		/* a word from another line */
		const char *o = cfg_lines[rn(RT_ARRAY_SIZE(cfg_lines))], *sp = strchr(o, ' ');
		if (sp && n + strlen(sp) < sizeof(b))
			n += (u32)snprintf(b + n, sizeof(b) - n, "%s", sp);
	}
	n = mutate((u8 *)b, n, sizeof(b) - 1, 0);
	b[n] = 0;
	if (memchr(b, 0, n) || !harmless(b))
		return;
	(void)rt_config_line(b, err, sizeof(err), NULL);
}

/* ---- what programs do between packets ---- */
static int lfd, ufd, afd[12], cfd[4];

static void apps(void)
{
	u8 buf[4096];
	u32 i;
	int fd;

	if ((fd = rt_api_accept(&ctx, lfd, NULL, NULL)) >= 0) {
		for (i = 0; i < RT_ARRAY_SIZE(afd) && afd[i] >= 0; i++)
			;
		if (i == RT_ARRAY_SIZE(afd)) {
			i = rn(RT_ARRAY_SIZE(afd));
			rt_api_close(&ctx, afd[i]);
		}
		afd[i] = fd;
		t_set_nbio(&ctx, fd, 1);
	}
	for (i = 0; i < RT_ARRAY_SIZE(afd); i++) {
		if (afd[i] < 0)
			continue;
		while (rt_api_recv(&ctx, afd[i], buf, sizeof(buf), 0) > 0)
			;
		if (chance(3)) {
			u32 l = rn(chance(4) ? 20000 : 2000);
			if (l > sizeof(buf))
				l = sizeof(buf);
			memset(buf, 'r', l);
			(void)rt_api_send(&ctx, afd[i], buf, l, 0);
		}
		if (chance(40)) {
			rt_api_close(&ctx, afd[i]);
			afd[i] = -1;
		}
	}
	for (i = 0; i < RT_ARRAY_SIZE(cfd); i++) {
		if (cfd[i] < 0 && chance(8)) {
			struct rt_sockaddr_in to = t_sa(chance(4) ? PEER10 : PEER, (u16)(8000 + rn(3)));
			static const char *const progs[] = { "AWeb retrieve", "NetSurf", "YAM", "" };
			rt_host_set_program(progs[rn(4)]);
			cfd[i] = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
			rt_host_set_program("");
			if (cfd[i] >= 0) {
				t_set_nbio(&ctx, cfd[i], 1);
				(void)rt_api_connect(&ctx, cfd[i], &to, sizeof(to));
			}
		} else if (cfd[i] >= 0) {
			while (rt_api_recv(&ctx, cfd[i], buf, sizeof(buf), 0) > 0)
				;
			if (chance(2)) {
				/* a ClientHello-looking start, for the firewall's session log */
				buf[0] = 22; buf[1] = 3; buf[2] = 1;
				(void)rt_api_send(&ctx, cfd[i], buf, 1 + rn(1400), 0);
			}
			if (chance(30)) {
				rt_api_close(&ctx, cfd[i]);
				cfd[i] = -1;
			}
		}
	}
	while (rt_api_recv(&ctx, ufd, buf, sizeof(buf), 0) > 0)
		;
	if (chance(8)) {
		struct rt_sockaddr_in to = t_sa(chance(2) ? PEER : 0xc0a807ffu, 9);
		(void)rt_api_sendto(&ctx, ufd, buf, rn(1400), 0, &to, sizeof(to));
	}
}

/* CSLIP on sl0: TCP to port 80 (and other packets) compressed by a peer
 * whose state may not match ours, framed, damaged now and then on the
 * line, delivered in pieces */
static void t_slip(void)
{
	static u8 line[RT_SLIP_ENCODED_MAX(2 * RT_VJ_HDRMAX + 1100)];
	static u16 sport = 40000;
	static u32 seq = 1, ack;
	u8 hdr[RT_VJ_HDRMAX];
	u32 ihl, thl, n, dl, hl, skip, ln, off, k;

	ihl = ip4(pkt, chance(6) ? (u8)(chance(2) ? 17 : 1) : 6, PEERSL, MESL);
	thl = 20 + (chance(6) ? 4 * rn(4) : 0);
	memset(pkt + ihl, 0, thl);
	put16(pkt + ihl, chance(8) ? 40000 + rn(40) : sport);
	put16(pkt + ihl + 2, chance(4) ? rn(2000) : 80);
	if (chance(30)) {
		sport++;
		seq = rnd();
	}
	put32(pkt + ihl + 4, chance(10) ? rnd() : seq);
	put32(pkt + ihl + 8, chance(10) ? rnd() : ack);
	pkt[ihl + 12] = (u8)((thl / 4) << 4);
	pkt[ihl + 13] = (u8)(chance(10) ? rnd() : chance(20) ? 0x02 : 0x18 | (chance(8) ? 0x20 : 0));
	put16(pkt + ihl + 14, chance(4) ? rnd() : 16384);
	put16(pkt + ihl + 18, chance(8) ? rn(20) : 0);
	dl = chance(3) ? rn(4) : rn(900);
	for (k = 0; k < dl; k++)
		pkt[ihl + thl + k] = (u8)rnd();
	n = ihl + (pkt[9] == 6 ? thl : 8) + dl;
	put16(pkt + 4, get16(pkt + 4) + (chance(6) ? rn(300) : 0));
	fix4(pkt, n);
	if (pkt[9] == 6 && !(pkt[ihl + 13] & 0x02))
		seq += dl;
	ack += rn(3) * 512u;

	rt_vj_compress(&slip_tx, pkt, n, hdr, &hl, &skip);
	if (chance(5) && hl)
		hdr[rn(hl)] ^= (u8)(1u << rn(8));       /* the compressed header, damaged */
	ln = rt_slip_encode2(line, hdr, hl, pkt + skip, n - skip);
	if (chance(6))
		line[rn(ln)] = (u8)(chance(3) ? RT_SLIP_END : chance(2) ? RT_SLIP_ESC : rnd());
	if (chance(20))
		ln -= rn(ln);                           /* cut short: the next END resynchronises */
	for (off = 0; off < ln; off += k) {
		k = chance(3) ? ln - off : 1 + rn(ln - off);
		rt_lock();
		rt_slip_input(&slip, line + off, k);
		rt_unlock();
	}
	if (chance(50))
		rt_vj_init(&slip_tx, 1);
                /* the peer restarts */
}

/* PPP on pp0 against a second PPP end: the line damages frames, and
 * the peer's side also throws in control frames of its own */
static u8 *pq[2];
static u32 pqn[2];
static u32 ppp_calls, ppp_running;   /* how often the link was up to carry TCP */

static void ppp_xmit(struct rt_ppp *p, const u8 *f, u32 n)
{
	int w = p == &ppeer;              /* the peer's frames go to pp0 */
	u8 *q;

	if (pqn[w] + n > 200000)
		return;
	q = realloc(pq[w], pqn[w] + n);
	if (!q)
		return;
	memcpy(q + pqn[w], f, n);
	if (w && chance(12))
		q[pqn[w] + rn(n)] ^= (u8)(1u << rn(8));
	pq[w] = q;
	pqn[w] += n;
}

static int ppp_link_out(struct rt_netif *n, struct rt_buf *b, const u8 *hw, u16 et)
{
	(void)hw;
	(void)et;
	rt_ppp_output(n->driver, b);
	rt_buf_free(b);
	return 0;
}

static void ppeer_input(struct rt_netif *n, struct rt_buf *b)
{
	(void)n;
	rt_buf_free(b);
}

static void ppp_pump(void)
{
	int w, k;

	for (k = 0; k < 4; k++)
		for (w = 0; w < 2; w++) {
			u8 *q = pq[w];
			u32 n = pqn[w], off, c;
			if (!n)
				continue;
			pq[w] = NULL;
			pqn[w] = 0;
			for (off = 0; off < n; off += c) {
				c = chance(3) ? n - off : 1 + rn(n - off);
				rt_lock();
				rt_ppp_input(w ? &ppp0 : &ppeer, q + off, c);
				rt_unlock();
			}
			free(q);
		}
}

static void t_ppp(void)
{
	static const u16 protos[] = { RT_PPP_LCP, RT_PPP_IPCP, RT_PPP_PAP, RT_PPP_IP, RT_PPP_VJC_COMP,
	                              RT_PPP_VJC_UNC, 0x8057, 0x80fd, 0xc223 };
	u8 f[600], line[RT_PPP_LINE_MAX];
	u32 n, k;

	if (chance(200)) {                /* either end starts over */
		rt_lock();
		rt_ppp_lower_down(chance(2) ? &ppp0 : &ppeer);
		rt_ppp_start(&ppp0);
		if (ppeer.phase == RT_PPP_DEAD)
			rt_ppp_start(&ppeer);
		rt_unlock();
	}
	if (chance(3)) {                  /* a control frame or junk from the peer's side */
		u16 pr = protos[rn(RT_ARRAY_SIZE(protos))];
		n = 0;
		if (!chance(4)) {
			f[n++] = 0xff;
			f[n++] = 0x03;
		}
		if (pr >= 0x100 || !chance(3))
			f[n++] = (u8)(pr >> 8);
		f[n++] = (u8)pr;
		f[n++] = (u8)(1 + rn(12));    /* code */
		f[n++] = (u8)rnd();
		k = rn(40);
		put16(f + n, chance(8) ? rnd() : 4 + k);
		n += 2;
		while (k--)
			f[n++] = (u8)(chance(3) ? rn(10) : rnd());
		{
			u16 c = (u16)~rt_ppp_fcs(0xffff, f, n);
			f[n++] = (u8)c;
			f[n++] = (u8)(c >> 8);
		}
		line[0] = 0x7e;
		for (k = 0, n = n; k < n; k++)
			line[k + 1] = f[k];     /* unescaped on purpose: control bytes raw */
		line[n + 1] = 0x7e;
		rt_lock();
		rt_ppp_input(&ppp0, line, n + 2);
		rt_unlock();
	}
	ppp_calls++;
	if (ppeer.phase == RT_PPP_RUNNING && ppp0.phase == RT_PPP_RUNNING)
		ppp_running++;
	if (ppeer.phase == RT_PPP_RUNNING) {  /* TCP to port 80 through the link */
		struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 1100);
		u32 ihl = ip4(pkt, 6, PEERPP, MEPP), dl = rn(900);
		memset(pkt + ihl, 0, 20);
		put16(pkt + ihl, 41000 + rn(4));
		put16(pkt + ihl + 2, 80);
		put32(pkt + ihl + 4, rnd());
		pkt[ihl + 12] = 0x50;
		pkt[ihl + 13] = (u8)(chance(4) ? 0x02 : 0x18);
		put16(pkt + ihl + 14, 8192);
		for (k = 0; k < dl; k++)
			pkt[ihl + 20 + k] = (u8)rnd();
		n = ihl + 20 + dl;
		fix4(pkt, n);
		if (b) {
			memcpy(rt_buf_put(b, n), pkt, n);
			rt_lock();
			rt_ppp_output(&ppeer, b);
			rt_unlock();
			rt_buf_free(b);
		}
	}
	ppp_pump();
	if (chance(4))
		poll_stack(rn(4000));
	ppp_pump();
}

static struct target targets[] = {
	{ "tcp-listen", t_tcp_listen, 6, 0 }, { "tcp", t_tcp_reflect, 14, 0 }, { "udp", t_udp, 4, 0 },
	{ "icmp", t_icmp4, 4, 0 }, { "igmp", t_igmp, 2, 0 }, { "frag", t_frag4, 2, 0 }, { "arp", t_arp, 3, 0 },
	{ "vlan", t_vlan, 2, 0 }, { "icmp6", t_icmp6, 8, 0 }, { "frag6", t_frag6, 2, 0 }, { "ip6", t_ip6_l4, 4, 0 }, { "dhcp", t_dhcp, 4, 0 },
	{ "dhcp6", t_dhcp6, 3, 0 }, { "mdns", t_mdns, 3, 0 }, { "ntp", t_ntp, 2, 0 }, { "dns", t_dns, 6, 0 },
	{ "sni", t_sni, 3, 0 }, { "http", t_http, 3, 0 }, { "text", t_text, 3, 0 }, { "lha", t_lha, 2, 0 }, { "slip", t_slip, 3, 0 }, { "ppp", t_ppp, 3, 0 },
	{ "config", t_config, 0, 0 },   /* last, after the checks: it may turn things off */
};

static void cfg(const char *line)
{
	char err[200];

	if (rt_config_line(line, err, sizeof(err), NULL) < 0)
		fprintf(stderr, "setup: %s: %s\n", line, err);
}

static void setup(void)
{
	struct rt_sockaddr_in a;
	u32 i;

#ifndef T_FUZZ_LIBFUZZER
	/* anything that does write a file lands here, not in the tree
	 * (libFuzzer: no config lines, and its corpus path is relative) */
	mkdir("build", 0755);
	mkdir("build/host", 0755);
	mkdir("build/host/fuzz.d", 0755);
	if (chdir("build/host/fuzz.d") != 0)
		perror("chdir");
#endif
	CHECK(rt_init() == 0);
	rt_bufq_init(&outq);
	rt_lock();
	make_if(&eth0, "eth0", eth0_mac);
	make_if(&eth1, "eth1", eth1_mac);
	rt_netif_set_addr(&eth0, rt_htonl(ME), rt_htonl(0xffffff00u), 0);
	rt_netif_up(&eth0);
	rt_netif_up(&eth1);
	CHECK(rt_vlan_add(&eth0, "eth0.10", 10, 5, 1500, &vlan10) == 0);
	memset(&sl0, 0, sizeof(sl0));
	rt_strlcpy(sl0.name, "sl0", sizeof(sl0.name));
	sl0.link_output = fake_output;
	CHECK(rt_slip_init(&slip, &sl0, RT_SLIP_MODE_AUTO) == 0);
	CHECK(rt_netif_add(&sl0) == 0);
	rt_netif_set_addr(&sl0, rt_htonl(MESL), rt_htonl(0xffffffffu), rt_htonl(PEERSL));
	rt_netif_up(&sl0);
	rt_vj_init(&slip_tx, 1);
	memset(&pp0, 0, sizeof(pp0));
	rt_strlcpy(pp0.name, "pp0", sizeof(pp0.name));
	pp0.link_output = ppp_link_out;
	pp0.driver = &ppp0;
	CHECK(rt_ppp_init(&ppp0, &pp0) == 0);
	ppp0.xmit = ppp_xmit;
	ppp0.want_addr = MEPP;
	ppp0.defroute = 0;
	CHECK(rt_netif_add(&pp0) == 0);
	memset(&ppeer_if, 0, sizeof(ppeer_if));
	rt_strlcpy(ppeer_if.name, "ppeer", sizeof(ppeer_if.name));
	CHECK(rt_ppp_init(&ppeer, &ppeer_if) == 0);   /* not in the stack: a line's far end */
	ppeer.xmit = ppp_xmit;
	ppeer.input = ppeer_input;
	ppeer.want_addr = PEERPP;
	ppeer.defroute = 0;
	ppeer.dns = 0;
	rt_ppp_start(&ppp0);
	rt_ppp_start(&ppeer);
	if (vlan10) {
		rt_netif_set_addr(vlan10, rt_htonl(ME10), rt_htonl(0xffffff00u), 0);
		rt_netif_up(vlan10);
	}
	rt_unlock();
	cfg("hostname fuzz1200");
	cfg("ipv6 on");
	cfg("mdns on");
	cfg("ntp 192.168.7.1");
	cfg("nameserver add 192.168.7.1");
	cfg("zone Lab eth0 log=all");
	cfg("policy ipv4 in allow name=\"Web\" proto=tcp port=80 log=all");
	cfg("policy ipv4 out allow name=\"Browsers\" program=AWeb,NetSurf* log=all");
	cfg("policy ipv4 out deny name=\"No YAM\" program=YAM");
	rt_lock();
	CHECK(rt_dhcp_start(&eth1, NULL) == 0);
	rt_unlock();
	rt_ctx_init(&ctx, 64, NULL);
	lfd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	a = t_sa(0, 80);
	CHECK(rt_api_bind(&ctx, lfd, &a, sizeof(a)) == 0 && rt_api_listen(&ctx, lfd, 8) == 0);
	t_set_nbio(&ctx, lfd, 1);
	ufd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_DGRAM, 0);
	a = t_sa(0, 7000);
	CHECK(rt_api_bind(&ctx, ufd, &a, sizeof(a)) == 0);
	t_set_nbio(&ctx, ufd, 1);
	for (i = 0; i < RT_ARRAY_SIZE(afd); i++)
		afd[i] = -1;
	for (i = 0; i < RT_ARRAY_SIZE(cfd); i++)
		cfd[i] = -1;
	poll_stack(100);
}

static u32 total_weight(void)
{
	u32 i, w = 0;
	for (i = 0; i < RT_ARRAY_SIZE(targets); i++)
		w += targets[i].weight;
	return w;
}

static void one(int only)
{
	u32 i, pick;

	if (only >= 0) {
		i = (u32)only;
	} else {
		pick = rn(total_weight());
		for (i = 0; i < RT_ARRAY_SIZE(targets) - 1 && pick >= targets[i].weight; i++)
			pick -= targets[i].weight;
	}
	targets[i].count++;
	targets[i].fn();
	poll_stack(chance(64) ? 1000 + rn(8000) : rn(30));
	if (chance(12))
		apps();
}

#ifdef T_FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const u8 *data, size_t size);
int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	static int ready;

	if (!ready) {
		setup();
		ready = 1;
	}
	if (size < 1)
		return 0;
	fin = data + 1;
	fin_len = size - 1;
	fin_pos = 0;
	rs = 2463534242u ^ (u32)size;
	/* not config: a line can turn an interface off for the rest of the run */
	one((int)(data[0] % (RT_ARRAY_SIZE(targets) - 1)));
	fin = NULL;
	fin_len = 0;
	return 0;
}
#else
/* the programs close, the clock runs on half an hour (a connection with
 * data the peer never ACKs keeps trying for about 15 minutes) */
static void settle(void)
{
	u32 i;

	for (i = 0; i < RT_ARRAY_SIZE(afd); i++)
		if (afd[i] >= 0) {
			rt_api_close(&ctx, afd[i]);
			afd[i] = -1;
		}
	for (i = 0; i < RT_ARRAY_SIZE(cfd); i++)
		if (cfd[i] >= 0) {
			rt_api_close(&ctx, cfd[i]);
			cfd[i] = -1;
		}
	for (i = 0; i < 1800; i++)
		poll_stack(1000);
}

static int answers_ping(void)
{
	u32 ihl = ip4(pkt, 1, PEER, ME), n = ihl + 16, before;
	u8 *ic = pkt + ihl;

	memset(ic, 0, 16);
	ic[0] = 8;
	put16(ic + 4, 0x4242);
	pkt[0] = 0x45;
	ihl = 20;
	ic = pkt + 20;
	memset(ic, 0, 16);
	ic[0] = 8;
	put16(ic + 4, 0x4242);
	n = 36;
	put16(pkt + 6, 0);
	put16(pkt + 2, n);
	put16(pkt + 10, 0);
	put16(pkt + 10, fold(sum16(pkt, 20, 0)));
	put16(ic + 2, fold(sum16(ic, 16, 0)));
	before = nsent;
	inject(&eth0, pkt, n, RT_ETH_P_IP, 0);
	poll_stack(1);
	return nsent > before;
}

int main(void)
{
	const char *e;
	u32 iters = 200000, seed = 1, i, half, blocks0 = 0, bytes0 = 0, blocks1 = 0, bytes1 = 0;
	int only = -1, verbose = 0;
	struct rt_buf_stats st0, st1;
	double t0 = t_now();

	setvbuf(stdout, NULL, _IOLBF, 0);
	if ((e = getenv("FUZZ_ITERS")) != NULL)
		iters = (u32)strtoul(e, NULL, 0);
	if ((e = getenv("FUZZ_SEED")) != NULL)
		seed = (u32)strtoul(e, NULL, 0);
	if ((e = getenv("FUZZ_VERBOSE")) != NULL)
		verbose = atoi(e);
	if ((e = getenv("FUZZ_TARGET")) != NULL) {
		for (i = 0; i < RT_ARRAY_SIZE(targets); i++)
			if (!strcmp(targets[i].name, e))
				only = (int)i;
		if (only < 0) {
			fprintf(stderr, "no target %s\n", e);
			return 2;
		}
	}
	rs = seed * 2654435761u ^ 0x5eed;
	if (!rs)
		rs = 1;
	setup();
	rt_buf_get_stats(&st0);
	/* two halves, each followed by every timer running out: tables that
	 * fill up to their cap (neighbours, routes, servers) are the same
	 * size after both, a leak is bigger after the second */
	for (half = 0; half < 2; half++) {
		for (i = 0; i < iters / 2 && (only < 0 || strcmp(targets[only].name, "config")); i++)
			one(only);
		settle();
		rt_buf_get_stats(&st1);
		rt_host_mem_stats(&blocks1, &bytes1);
		if (!half) {
			blocks0 = blocks1 - st1.cached;
			bytes0 = bytes1;
		}
	}
	CHECK(answers_ping());
	CHECKV(st1.allocated <= st0.allocated + 8, "buffers %u before, %u after", st0.allocated, st1.allocated);
	/* bytes, not blocks: small blocks come and go (names, cache entries) */
	CHECKV(bytes1 <= bytes0 + 32768, "memory %u bytes after the first half, %u after the second (%u -> %u blocks)",
	       bytes0, bytes1, blocks0, blocks1 - st1.cached);
	/* config lines and ARexx commands */
	if (only < 0 || !strcmp(targets[only].name, "config"))
		for (i = 0; i < iters / 10; i++)
			one((int)RT_ARRAY_SIZE(targets) - 1);
	if (verbose)
		printf("memory blocks %u after the first half, %u after the second (%u -> %u bytes)\n", blocks0,
		       blocks1 - st1.cached, bytes0, bytes1);
	if (verbose)
		for (i = 0; i < RT_ARRAY_SIZE(targets); i++)
			printf("  %-10s %u\n", targets[i].name, targets[i].count);
	if (ppp_calls)
		printf("t_fuzz: ppp: the link was up for %u of %u inputs\n", ppp_running, ppp_calls);
	printf("t_fuzz: seed %u, %u inputs, %u packets sent back, %.1fs, %d checks, %d failures\n", seed, iters, nsent,
	       t_now() - t0, checks, failures);
	return failures ? 1 : 0;
}
#endif
