/*
 * Riptide - what RiptidePrefs' settings do, not only that their lines
 * parse (t_prefs_wiring.c checks that): each setting is given as the
 * riptide.conf line the editor writes, through rt_config_line(), and the
 * stack's behaviour is checked on the wire:
 *   - Interface: MTU limits the MSS a SYN offers, the TCP segments and
 *     the IPv4 fragments of a big datagram
 *   - TCP: Delayed ACK limit (delack_ms) caps when a lone segment is ACKed;
 *     ECN "Accept only" answers a peer's ECN-setup SYN, "Off" does not
 *   - Connecting: Fast Open "defer all" asks every connect() for a cookie
 *   - Ports: Connect timeout (and 0: as long as TCP retries); local ports
 *     stay in the range; the time-wait limit
 *   - Keepalive: "Keepalive all", probe interval and count end a
 *     connection to a dead peer at the set time; Idle time for programs
 *     that ask for keepalive
 *   - Routes: the lower metric wins; reject and blackhole refuse
 *   - QoS: "Priority sets DSCP"
 *   - Neighbours: an "arp add" entry is used without asking (ARP)
 *   - Interface: the IPv4 and IPv6 switches for all cards
 *   - Time: the mDNS responder on and off
 * The peer is scripted: segments are captured on a fake point-to-point
 * interface and the answers injected with rt_tcp_input(), on the test
 * clock (as t_ecn_unit.c).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "t_tcp_common.h"
#include "../src/core/tcp.h"

#define ME   0x0a0a0001u    /* 10.10.0.1 */
#define PEER 0x0a0a0002u    /* 10.10.0.2 */
#define PEER_ISN 0x20000000u

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10
#define F_ECE 0x40
#define F_CWR 0x80

static struct rt_netif tun;
static struct rt_bufq capq;
static struct rt_sockctx ctx;

static int fake_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	(void)nif;
	(void)dsthw;
	(void)et;
	rt_bufq_tail(&capq, b);
	return 0;
}

static void advance(u32 ms)
{
	while (ms) {
		u32 step = ms > 10 ? 10 : ms;
		rt_host_advance_clock(step);
		rt_lock();
		rt_stack_poll();
		rt_unlock();
		ms -= step;
	}
	rt_lock();
	rt_stack_poll();
	rt_unlock();
}

static int cfg(const char *line)
{
	char err[200];
	int r;

	rt_lock();
	r = rt_config_line(line, err, sizeof(err), NULL);
	rt_unlock();
	if (r < 0)
		fprintf(stderr, "%s: %s\n", line, err);
	return r;
}

/* a captured IPv4 packet */
struct seg {
	u8 tos, flags, proto, frag;  /* frag: MF set or offset not 0 */
	u16 sport, dport, mss, iplen;
	u32 seq, ack, len;
	int tfo;                     /* a TCP Fast Open option */
};

static u16 want_port;            /* 0: any local port */

static int take(struct seg *s)
{
	struct rt_buf *b;

again:
	rt_lock();
	b = rt_bufq_dequeue(&capq);
	rt_unlock();
	if (!b)
		return 0;
	memset(s, 0, sizeof(*s));
	if (b->len >= 20 && (b->data[0] >> 4) == 4) {
		u32 ihl = (u32)(b->data[0] & 15) * 4;
		s->tos = b->data[1];
		s->proto = b->data[9];
		s->iplen = rt_get_be16(b->data + 2);
		s->frag = (rt_get_be16(b->data + 6) & 0x3fff) != 0;
		if (s->proto == RT_IPPROTO_TCP && !s->frag && b->len >= ihl + 20) {
			const u8 *th = b->data + ihl;
			u32 doff = (u32)(th[12] >> 4) * 4, i;
			s->sport = rt_get_be16(th);
			s->dport = rt_get_be16(th + 2);
			s->seq = rt_get_be32(th + 4);
			s->ack = rt_get_be32(th + 8);
			s->flags = th[13];
			s->len = s->iplen - ihl - doff;
			for (i = 20; i < doff && th[i] != 0;) {
				if (th[i] == 1) {
					i++;
					continue;
				}
				if (i + 1 >= doff || th[i + 1] < 2)
					break;
				if (th[i] == 2 && th[i + 1] == 4)
					s->mss = rt_get_be16(th + i + 2);
				if (th[i] == 34 || (th[i] == 254 && th[i + 1] >= 4 && rt_get_be16(th + i + 2) == 0xf989))
					s->tfo = 1;
				i += th[i + 1];
			}
		}
	}
	rt_buf_free(b);
	if (want_port && s->proto == RT_IPPROTO_TCP && s->sport != want_port)
		goto again;
	return 1;
}

static void drain(void)
{
	struct seg s;
	while (take(&s))
		;
}

/* a segment from the peer: flags, seq, ack, len bytes of payload */
static void inject(u16 sport, u16 dport, u8 flags, u32 seq, u32 ack, u32 len)
{
	struct rt_iphdr ip;
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 24 + len);
	u8 *th;

	if (!b)
		return;
	th = rt_buf_put(b, 20 + len + ((flags & F_SYN) ? 4 : 0));
	memset(th, 0, b->len);
	rt_put_be16(th, sport);
	rt_put_be16(th + 2, dport);
	rt_put_be32(th + 4, seq);
	rt_put_be32(th + 8, ack);
	th[13] = flags;
	rt_put_be16(th + 14, 65535);
	if (flags & F_SYN) {
		th[12] = 6 << 4;            /* MSS 1400 */
		th[20] = 2;
		th[21] = 4;
		rt_put_be16(th + 22, 1400);
	} else {
		th[12] = 5 << 4;
	}
	memset(&ip, 0, sizeof(ip));
	ip.ver_ihl = 0x45;
	ip.protocol = RT_IPPROTO_TCP;
	ip.ttl = 64;
	ip.saddr = rt_htonl(PEER);
	ip.daddr = rt_htonl(ME);
	b->flags = RT_BUFF_CSUM_OK;
	rt_lock();
	rt_tcp_input(b, &ip);
	rt_unlock();
}

/* a connection to PEER:port: its SYN in *syn; -errno if connect() failed */
static int start(u16 port, struct seg *syn)
{
	struct rt_sockaddr_in d = t_sa(PEER, port);
	int fd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0), r;

	CHECK(fd >= 0);
	t_set_nbio(&ctx, fd, 1);
	want_port = 0;
	drain();
	r = rt_api_connect(&ctx, fd, &d, sizeof(d));
	if (r != -RT_EINPROGRESS) {
		rt_api_close(&ctx, fd);
		return r < 0 ? r : -RT_EINVAL;
	}
	advance(1);
	memset(syn, 0, sizeof(*syn));
	while (take(syn) && !(syn->dport == port && (syn->flags & F_SYN)))
		;
	CHECK(syn->dport == port && (syn->flags & F_SYN));
	want_port = syn->sport;
	return fd;
}

/* start() and the peer's SYN-ACK: established */
static int open_conn(u16 port, struct seg *syn)
{
	int fd = start(port, syn);
	if (fd < 0)
		return fd;
	inject(port, syn->sport, F_SYN | F_ACK, PEER_ISN, syn->seq + 1, 0);
	advance(1);
	drain();
	return fd;
}

static void close_fd(int fd)
{
	rt_api_close(&ctx, fd);
	advance(1);
	drain();
}

/* ---- Interface: MTU ---- */
static void test_mtu(void)
{
	static u8 data[6000];
	struct seg syn, s;
	struct rt_sockaddr_in d = t_sa(PEER, 9);
	int fd, n, big, frags, u;

	CHECK(cfg("ifconfig tun0 mtu 1000") == 0 && tun.mtu == 1000);
	fd = open_conn(9101, &syn);
	CHECKV(syn.mss == 960, "SYN MSS %u at MTU 1000", syn.mss);
	memset(data, 'm', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, sizeof(data), 0) == (int)sizeof(data));
	advance(1);
	for (n = 0, big = 0; take(&s);)
		if (s.len) {
			n++;
			if (s.iplen > 1000)
				big++;
		}
	CHECKV(n >= 4 && big == 0, "%d segments, %d over 1000 bytes", n, big);
	close_fd(fd);
	/* a UDP datagram bigger than the MTU leaves in fragments that fit */
	u = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_DGRAM, 0);
	CHECK(rt_api_sendto(&ctx, u, data, 2500, 0, &d, sizeof(d)) == 2500);
	advance(1);
	for (frags = 0, big = 0; take(&s);)
		if (s.proto == RT_IPPROTO_UDP) {
			frags++;
			if (s.iplen > 1000)
				big++;
		}
	CHECKV(frags == 3 && big == 0, "%d fragments, %d over 1000 bytes", frags, big);
	rt_api_close(&ctx, u);
	CHECK(cfg("ifconfig tun0 mtu 1500") == 0);
	fd = open_conn(9102, &syn);
	CHECKV(syn.mss == 1460, "SYN MSS %u at MTU 1500", syn.mss);
	close_fd(fd);
}

/* ---- TCP: delayed ACKs ---- */

/* ms from a lone data segment to its ACK (-1: none within 1 s) */
static int ack_delay(int fd, u16 port, struct seg *syn, u32 *rseq)
{
	struct seg s;
	char buf[64];
	int t;

	(void)fd;
	drain();
	inject(port, syn->sport, F_ACK | F_PSH, *rseq, syn->seq + 1, 10);
	*rseq += 10;
	for (t = 0; t <= 1000; t++) {
		while (take(&s))
			if ((s.flags & F_ACK) && s.ack == *rseq) {
				while (rt_api_recv(&ctx, fd, buf, sizeof(buf), 0) > 0)
					;
				return t;
			}
		advance(1);
	}
	return -1;
}

static void test_delack(void)
{
	struct seg syn;
	u32 rseq = PEER_ISN + 1;
	int fd, i, t;

	CHECK(cfg("sysctl net.inet.tcp.delack_segs=2") == 0);
	CHECK(cfg("sysctl net.inet.tcp.quickack=0") == 0);
	fd = open_conn(9201, &syn);
	/* past the quick ACKs of a new connection */
	for (i = 0; i < 20; i++)
		ack_delay(fd, 9201, &syn, &rseq);
	/* the delay follows the RTT (here under 1 ms: TCP_DELACK_MIN) ... */
	t = ack_delay(fd, 9201, &syn, &rseq);
	CHECKV(t >= 35 && t <= 45, "delack_ms 200: ACK after %d ms", t);
	/* ... but never beyond the limit */
	CHECK(cfg("sysctl net.inet.tcp.delack_ms=15") == 0);
	t = ack_delay(fd, 9201, &syn, &rseq);
	CHECKV(t >= 13 && t <= 17, "delack_ms 15: ACK after %d ms", t);
	/* Quick ACK on: at once */
	CHECK(cfg("sysctl net.inet.tcp.quickack=1") == 0);
	t = ack_delay(fd, 9201, &syn, &rseq);
	CHECKV(t >= 0 && t <= 2, "quickack 1: ACK after %d ms", t);
	CHECK(cfg("sysctl net.inet.tcp.quickack=0") == 0);
	CHECK(cfg("sysctl net.inet.tcp.delack_ms=200") == 0);
	close_fd(fd);
}

/* ---- TCP: ECN accept only, as a server ---- */
static void test_ecn_server(void)
{
	struct rt_sockaddr_in a = t_sa(ME, 9301);
	struct seg s;
	int lfd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0), mode, got;

	CHECK(rt_api_bind(&ctx, lfd, &a, sizeof(a)) == 0 && rt_api_listen(&ctx, lfd, 4) == 0);
	for (mode = 0; mode <= 2; mode++) {
		char line[48];
		snprintf(line, sizeof(line), "sysctl net.inet.tcp.ecn=%d", mode);
		CHECK(cfg(line) == 0);
		want_port = 9301;
		drain();
		/* the peer's ECN-setup SYN */
		inject((u16)(40000 + mode), 9301, F_SYN | F_ECE | F_CWR, PEER_ISN, 0, 0);
		advance(1);
		got = 0;
		while (take(&s))
			if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK) && s.dport == 40000 + mode) {
				got = 1;
				/* Accept only and On answer with ECE, Off does not */
				CHECKV(!!(s.flags & F_ECE) == (mode != 0) && !(s.flags & F_CWR), "ecn=%d SYN-ACK flags %x",
				       mode, s.flags);
			}
		CHECKV(got, "ecn=%d: no SYN-ACK", mode);
		inject((u16)(40000 + mode), 9301, F_RST, PEER_ISN + 1, 0, 0);
		advance(1);
	}
	rt_api_close(&ctx, lfd);
	want_port = 0;
	CHECK(cfg("sysctl net.inet.tcp.ecn=1") == 0);
	advance(1);
	drain();
}

/* ---- Connecting: Fast Open defer all ---- */
static void test_fastopen_all(void)
{
	struct seg syn;
	int fd;

	/* off: a plain connect() sends a plain SYN */
	CHECK(cfg("sysctl net.inet.tcp.fastopen_all=0") == 0);
	fd = start(9401, &syn);
	CHECK(fd >= 0 && !syn.tfo);
	close_fd(fd);
	/* on: the same connect() asks for a cookie */
	CHECK(cfg("sysctl net.inet.tcp.fastopen_all=1") == 0);
	fd = start(9402, &syn);
	CHECK(fd >= 0 && syn.tfo);
	close_fd(fd);
	/* Fast Open off wins */
	CHECK(cfg("sysctl net.inet.tcp.fastopen=0") == 0);
	fd = start(9403, &syn);
	CHECK(fd >= 0 && !syn.tfo);
	close_fd(fd);
	CHECK(cfg("sysctl net.inet.tcp.fastopen=1") == 0);
	CHECK(cfg("sysctl net.inet.tcp.fastopen_all=0") == 0);
}

/* ---- Ports: Connect timeout ---- */
static int so_error(int fd)
{
	s32 v = -1;
	u32 l = sizeof(v);
	rt_api_getsockopt(&ctx, fd, RT_SOL_SOCKET, RT_SO_ERROR, &v, &l);
	return (int)v;
}

static void test_connect_timeout(void)
{
	struct seg syn;
	int fd, t, e = 0;

	/* 3 s: the attempt ends then (SYNs at 0, 1 and 3 s go unanswered);
	 * SO_ERROR is cleared by reading it */
	CHECK(cfg("sysctl net.inet.tcp.connect_timeout=3") == 0);
	fd = start(9451, &syn);
	for (t = 0; t < 10000 && (e = so_error(fd)) == 0; t += 10)
		advance(10);
	CHECKV(e == RT_ETIMEDOUT && t >= 2900 && t <= 3200, "connect_timeout 3: error %d after %d ms", e, t);
	close_fd(fd);
	/* 0: as long as TCP keeps retrying (syn_retries 6: about 23 s) */
	CHECK(cfg("sysctl net.inet.tcp.connect_timeout=0") == 0);
	fd = start(9452, &syn);
	advance(21000);
	e = so_error(fd);
	CHECKV(e == 0, "connect_timeout 0: error %d after 21 s", e);
	for (t = 21000; t < 60000 && (e = so_error(fd)) == 0; t += 100)
		advance(100);
	CHECKV(e == RT_ETIMEDOUT && t < 40000, "connect_timeout 0: error %d after %d ms", e, t);
	close_fd(fd);
	CHECK(cfg("sysctl net.inet.tcp.connect_timeout=20") == 0);
}

/* ---- Ports: the local port range, the time-wait limit ---- */
static void test_ports(void)
{
	struct seg syn;
	int fd[4], i, r;

	CHECK(cfg("sysctl net.inet.ip.portrange.first=40000") == 0);
	CHECK(cfg("sysctl net.inet.ip.portrange.last=40003") == 0);
	for (i = 0; i < 4; i++) {
		fd[i] = start(9501, &syn);
		CHECKV(fd[i] >= 0 && syn.sport >= 40000 && syn.sport <= 40003, "fd %d port %u", fd[i], syn.sport);
	}
	/* all four in use: no fifth */
	r = start(9501, &syn);
	CHECKV(r == -RT_EADDRNOTAVAIL, "fifth connect: %d", r);
	for (i = 0; i < 4; i++)
		if (fd[i] >= 0)
			close_fd(fd[i]);
	CHECK(cfg("sysctl net.inet.ip.portrange.first=49152") == 0);
	CHECK(cfg("sysctl net.inet.ip.portrange.last=65535") == 0);
}

/* we close first, the peer answers: TIME_WAIT (or not, past the limit) */
static void active_close(u16 port, u16 *lport, u32 *fin_seq)
{
	struct seg syn, s;
	int fd = open_conn(port, &syn), fin = 0;

	*lport = syn.sport;
	rt_api_close(&ctx, fd);
	advance(1);
	while (take(&s))
		if (s.flags & F_FIN) {
			fin = 1;
			*fin_seq = s.seq;
		}
	CHECK(fin);
	inject(port, syn.sport, F_ACK | F_FIN, PEER_ISN + 1, *fin_seq + 1, 0);
	advance(1);
	drain();
}

static void test_time_wait_limit(void)
{
	u16 lport[4];
	u32 fs[4], tw0;
	struct seg s;
	int i, rst;

	advance(61000);                 /* earlier records expire */
	CHECK(cfg("sysctl net.inet.tcp.max_tw_buckets=2") == 0);
	tw0 = tcp_tw_count;
	for (i = 0; i < 4; i++)
		active_close((u16)(9601 + i), &lport[i], &fs[i]);
	CHECKV(tcp_tw_count == tw0 + 2, "%u TIME_WAIT records, limit 2", tcp_tw_count - tw0);
	/* a retransmitted FIN: ACKed from a record, a RST without one */
	for (i = 0; i < 4; i++) {
		want_port = lport[i];
		drain();
		inject((u16)(9601 + i), lport[i], F_ACK | F_FIN, PEER_ISN + 1, fs[i] + 1, 0);
		advance(1);
		rst = -1;
		while (take(&s))
			rst = (s.flags & F_RST) != 0;
		CHECKV(rst == (i >= 2), "connection %d: rst %d", i, rst);
	}
	want_port = 0;
	CHECK(cfg("sysctl net.inet.tcp.max_tw_buckets=1024") == 0);
	advance(61000);
	drain();
}

/* ---- Keepalive ---- */

/* the times (ms after the last data) of keepalive probes until a RST or
 * limit ms; returns the number of probes, *rst_ms the RST's time or -1 */
static int probes(u32 limit, u32 *at, int max, int *rst_ms)
{
	struct seg s;
	u32 t;
	int n = 0;

	*rst_ms = -1;
	for (t = 0; t < limit; t += 10) {
		advance(10);
		while (take(&s)) {
			if (s.flags & F_RST) {
				*rst_ms = (int)t + 10;
				return n;
			}
			if ((s.flags & F_ACK) && s.len <= 1 && n < max)
				at[n++] = t + 10;
		}
	}
	return n;
}

static void test_keepalive(void)
{
	struct seg syn;
	u32 at[8];
	int fd, n, rst, r;
	char b[4];

	/* Keepalive all 5 s, interval 2 s, 3 probes: probes at 5, 7, 9 s,
	 * the end at 11 s */
	CHECK(cfg("sysctl net.inet.tcp.keepalive_all=5") == 0);
	CHECK(cfg("sysctl net.inet.tcp.keepintvl=2") == 0);
	CHECK(cfg("sysctl net.inet.tcp.keepcnt=3") == 0);
	fd = open_conn(9701, &syn);
	n = probes(15000, at, 8, &rst);
	CHECKV(n == 3 && at[0] >= 4900 && at[0] <= 5100 && at[1] - at[0] >= 1900 && at[1] - at[0] <= 2100 &&
	       at[2] - at[1] >= 1900 && at[2] - at[1] <= 2100, "%d probes at %u %u %u", n, at[0], at[1], at[2]);
	CHECKV(rst >= 10900 && rst <= 11100, "reset at %d ms", rst);
	r = rt_api_recv(&ctx, fd, b, sizeof(b), 0);
	CHECKV(r == -RT_ETIMEDOUT, "recv %d", r);
	close_fd(fd);
	/* Keepalive all off: nothing on an idle connection */
	CHECK(cfg("sysctl net.inet.tcp.keepalive_all=0") == 0);
	fd = open_conn(9702, &syn);
	n = probes(12000, at, 8, &rst);
	CHECKV(n == 0 && rst < 0, "%d probes, rst %d", n, rst);
	close_fd(fd);
	/* a program that asks (SO_KEEPALIVE): the Idle time, 8 s */
	CHECK(cfg("sysctl net.inet.tcp.keepidle=8") == 0);
	fd = open_conn(9703, &syn);
	CHECK(t_set_int(&ctx, fd, RT_SOL_SOCKET, RT_SO_KEEPALIVE, 1) == 0);
	n = probes(9000, at, 8, &rst);
	CHECKV(n == 1 && at[0] >= 7900 && at[0] <= 8100, "%d probes, first at %u", n, n ? at[0] : 0);
	close_fd(fd);
	CHECK(cfg("sysctl net.inet.tcp.keepidle=7200") == 0);
	CHECK(cfg("sysctl net.inet.tcp.keepintvl=75") == 0);
	CHECK(cfg("sysctl net.inet.tcp.keepcnt=9") == 0);
}

/* ---- Routes ---- */
static void test_routes(void)
{
	struct rt_sockaddr_in d = t_sa(0x0a630001u, 9);   /* 10.99.0.1 */
	struct rt_nexthop nh;
	int u = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_DGRAM, 0), r;

	/* two routes to one network: the lower metric is used */
	CHECK(cfg("route add 10.99.0.0/16 via 10.10.0.2 metric 20") == 0);
	CHECK(cfg("route add 10.99.0.0/16 metric 5 reject") == 0);
	rt_lock();
	CHECK(rt_ip_route(d.sin_addr, &nh) == -RT_EHOSTUNREACH);
	rt_unlock();
	CHECK(cfg("route del 10.99.0.0/16 metric 5") == 0);
	CHECK(cfg("route add 10.99.0.0/16 metric 30 reject") == 0);
	rt_lock();
	CHECK(rt_ip_route(d.sin_addr, &nh) == 0 && nh.nexthop == rt_htonl(PEER));
	rt_unlock();
	CHECK(cfg("route del 10.99.0.0/16 metric 30") == 0);
	/* a more specific reject (or blackhole) route: refused, nothing sent */
	CHECK(cfg("route add 10.99.0.0/24 reject") == 0);
	drain();
	r = rt_api_sendto(&ctx, u, "x", 1, 0, &d, sizeof(d));
	CHECKV(r == -RT_EHOSTUNREACH, "reject: sendto %d", r);
	CHECK(cfg("route del 10.99.0.0/24") == 0);
	CHECK(cfg("route add 10.99.0.0/24 blackhole") == 0);
	r = rt_api_sendto(&ctx, u, "x", 1, 0, &d, sizeof(d));
	CHECKV(r == -RT_EHOSTUNREACH, "blackhole: sendto %d", r);
	advance(1);
	{
		struct seg s;
		int udp = 0;
		while (take(&s))
			udp += s.proto == RT_IPPROTO_UDP;
		CHECK(udp == 0);
	}
	CHECK(cfg("route del 10.99.0.0/24") == 0);
	r = rt_api_sendto(&ctx, u, "x", 1, 0, &d, sizeof(d));
	CHECK(r == 1);
	CHECK(cfg("route del 10.99.0.0/16") == 0);
	rt_api_close(&ctx, u);
	advance(1);
	drain();
}

/* ---- an Ethernet card: neighbours, IPv6, mDNS ---- */
static struct rt_netif eth;
static struct rt_bufq ethq;
struct ethcb { u8 dst[6]; u16 et; };

static int eth_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	struct ethcb *cb = (struct ethcb *)(void *)b->cb.b;

	(void)nif;
	memset(cb, 0, sizeof(*cb));
	if (dsthw)
		memcpy(cb->dst, dsthw, 6);
	cb->et = et;
	rt_bufq_tail(&ethq, b);
	return 0;
}

/* captured frames: ARP requests for ip, IPv4 to mac, UDP to port */
static void eth_count(u32 arp_ip, const u8 *mac, u16 port, int *arp, int *to_mac, int *udp_port)
{
	struct rt_buf *b;

	*arp = *to_mac = *udp_port = 0;
	rt_lock();
	while ((b = rt_bufq_dequeue(&ethq)) != NULL) {
		struct ethcb *cb = (struct ethcb *)(void *)b->cb.b;
		if (cb->et == RT_ETH_P_ARP && b->len >= 28 && rt_get_be32(b->data + 24) == arp_ip)
			(*arp)++;
		if (cb->et == RT_ETH_P_IP && mac && !memcmp(cb->dst, mac, 6))
			(*to_mac)++;
		if (cb->et == RT_ETH_P_IP && b->len >= 28 && b->data[9] == RT_IPPROTO_UDP &&
		    rt_get_be16(b->data + (b->data[0] & 15) * 4 + 2) == port)
			(*udp_port)++;
		rt_buf_free(b);
	}
	rt_unlock();
}

static void test_ethernet(void)
{
	static const u8 mac[6] = { 0x02, 0, 0, 0, 0x20, 0x01 };
	static const u8 nmac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
	struct rt_sockaddr_in d9 = t_sa(0x0a140009u, 9), d8 = t_sa(0x0a140008u, 9);
	int u, arp, to, udp;

	/* IPv6 off for all cards: a card that comes up has none; on again */
	CHECK(cfg("ipv6 off") == 0);
	rt_bufq_init(&ethq);
	memset(&eth, 0, sizeof(eth));
	rt_strlcpy(eth.name, "eth9", sizeof(eth.name));
	eth.type = RT_IFT_ETHER;
	eth.hwlen = 6;
	memcpy(eth.hwaddr, mac, 6);
	eth.flags = RT_IFF_BROADCAST | RT_IFF_MULTICAST;
	eth.mtu = 1500;
	eth.link_output = eth_output;
	rt_lock();
	CHECK(rt_netif_add(&eth) == 0);
	rt_netif_set_addr(&eth, rt_htonl(0x0a140001u), rt_htonl(0xffffff00u), 0);
	rt_netif_up(&eth);
	CHECK(!rt_ip6_ifenabled(&eth));
	rt_unlock();
	CHECK(cfg("ipv6 on") == 0);
	rt_lock();
	CHECK(rt_ip6_ifenabled(&eth));
	rt_unlock();
	CHECK(cfg("ipv6 eth9 off") == 0);       /* only IPv4 below */
	advance(3000);

	/* a neighbour entry: the frame goes to its MAC at once, no ARP */
	CHECK(cfg("arp add 10.20.0.9 02:aa:bb:cc:dd:ee") == 0);
	eth_count(0, NULL, 0, &arp, &to, &udp);
	u = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_DGRAM, 0);
	CHECK(rt_api_sendto(&ctx, u, "n", 1, 0, &d9, sizeof(d9)) == 1);
	advance(1);
	eth_count(0x0a140009u, nmac, 9, &arp, &to, &udp);
	CHECKV(arp == 0 && to == 1 && udp == 1, "arp %d to the MAC %d", arp, to);
	/* without an entry: an ARP request first */
	CHECK(rt_api_sendto(&ctx, u, "n", 1, 0, &d8, sizeof(d8)) == 1);
	advance(1);
	eth_count(0x0a140008u, NULL, 9, &arp, &to, &udp);
	CHECKV(arp == 1 && udp == 0, "arp %d udp %d", arp, udp);
	rt_api_close(&ctx, u);
	CHECK(cfg("arp del 10.20.0.9") == 0);

	/* mDNS: on, a new host name is probed on the card; off: silence */
	CHECK(cfg("mdns on") == 0);
	CHECK(cfg("hostname amyfeat") == 0);
	advance(3000);
	eth_count(0, NULL, 5353, &arp, &to, &udp);
	CHECKV(udp >= 3, "mdns on: %d datagrams to 5353", udp);
	CHECK(cfg("mdns off") == 0);
	advance(1000);
	eth_count(0, NULL, 5353, &arp, &to, &udp);
	CHECKV(udp <= 1, "mdns off: %d datagrams (a goodbye)", udp);
	CHECK(cfg("hostname amyfeat2") == 0);
	advance(3000);
	eth_count(0, NULL, 5353, &arp, &to, &udp);
	CHECKV(udp == 0, "mdns off: %d datagrams to 5353", udp);
	CHECK(cfg("mdns on") == 0);

	/* IPv4 off for all cards (an IPv6-only network): the addresses go,
	 * nothing is sent; a card that appears later has none either */
	CHECK(cfg("ipv4 off") == 0);
	CHECK(eth.ip4_disabled && tun.ip4_disabled && !eth.addr);
	u = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_DGRAM, 0);
	CHECK(rt_api_sendto(&ctx, u, "n", 1, 0, &d8, sizeof(d8)) < 0);
	advance(1);
	eth_count(0x0a140008u, NULL, 9, &arp, &to, &udp);
	CHECKV(arp == 0 && udp == 0, "ipv4 off: arp %d udp %d", arp, udp);
	{
		static struct rt_netif late;
		memset(&late, 0, sizeof(late));
		rt_strlcpy(late.name, "eth8", sizeof(late.name));
		late.type = RT_IFT_ETHER;
		late.hwlen = 6;
		late.flags = RT_IFF_BROADCAST;
		late.mtu = 1500;
		late.link_output = eth_output;
		rt_lock();
		CHECK(rt_netif_add(&late) == 0 && late.ip4_disabled);
		rt_netif_remove(&late);
		rt_unlock();
	}
	CHECK(cfg("ipv4 on") == 0 && !eth.ip4_disabled && !tun.ip4_disabled);
	rt_lock();
	rt_netif_set_addr(&tun, rt_htonl(ME), rt_htonl(0xffffff00u), rt_htonl(PEER));
	rt_unlock();
	rt_api_close(&ctx, u);

	rt_lock();
	rt_netif_remove(&eth);
	rt_unlock();
	advance(1);
	rt_bufq_purge(&ethq);
}

/* ---- QoS: Priority sets DSCP ---- */
static void test_prio_dscp(void)
{
	struct rt_sockaddr_in d = t_sa(PEER, 9);
	struct seg s;
	s32 v = 6;
	int u = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_DGRAM, 0), on, tos;

	rt_api_setsockopt(&ctx, u, RT_SOL_SOCKET, RT_SO_PRIORITY, &v, sizeof(v));
	for (on = 1; on >= 0; on--) {
		CHECK(cfg(on ? "sysctl net.inet.ip.qos_prio_dscp=1" : "sysctl net.inet.ip.qos_prio_dscp=0") == 0);
		drain();
		CHECK(rt_api_sendto(&ctx, u, "q", 1, 0, &d, sizeof(d)) == 1);
		advance(1);
		tos = -1;
		while (take(&s))
			if (s.proto == RT_IPPROTO_UDP)
				tos = s.tos;
		/* priority 6: EF (0xb8) when on, unmarked when off */
		CHECKV(tos == (on ? 0xb8 : 0), "qos_prio_dscp %d: tos %#x", on, tos);
	}
	CHECK(cfg("sysctl net.inet.ip.qos_prio_dscp=1") == 0);
	rt_api_close(&ctx, u);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(300);
	CHECK(rt_init() == 0);
	rt_log_level = 0;
	rt_bufq_init(&capq);
	memset(&tun, 0, sizeof(tun));
	rt_strlcpy(tun.name, "tun0", sizeof(tun.name));
	tun.type = RT_IFT_PTP;
	tun.flags = RT_IFF_POINTOPOINT;
	tun.mtu = 1500;
	tun.link_output = fake_output;
	rt_lock();
	CHECK(rt_netif_add(&tun) == 0);
	rt_netif_set_addr(&tun, rt_htonl(ME), rt_htonl(0xffffff00u), rt_htonl(PEER));
	rt_netif_up(&tun);
	rt_unlock();
	rt_ctx_init(&ctx, 16, NULL);

	test_mtu();
	test_delack();
	test_ecn_server();
	test_fastopen_all();
	test_connect_timeout();
	test_ports();
	test_time_wait_limit();
	test_keepalive();
	test_routes();
	test_prio_dscp();
	test_ethernet();

	printf("t_prefs_features: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
