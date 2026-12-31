/*
 * Riptide - TCP edge cases from recent Linux fixes, against a scripted
 * peer (segments captured on a fake point-to-point interface, answers
 * injected with rt_tcp_input(), on the test clock):
 *   - a peer without SACK that also sends data: its pure ACKs with a
 *     newer SEG.SEQ are still duplicates, and the third one triggers fast
 *     retransmit (RFC 5681 2; Linux 11140c51df12);
 *   - an ACK of data never sent is dropped with a challenge ACK, its
 *     data not taken (RFC 9293 3.10.7.4, RFC 5961 5.2);
 *   - an in-order segment with a far too old ACK does not take the fast
 *     path: its data does not move rcv_nxt (Linux f81e6c3fb063);
 *   - an old (but acceptable) ACK carrying data refreshes TS.Recent
 *     (RFC 7323 4.3; Linux 1b92780ae4fc);
 *   - SYN-RECEIVED: an in-window RST that is not at RCV.NXT gets a
 *     challenge ACK and leaves the connection attempt alone; the exact
 *     one ends it (RFC 9293 3.10.7.4; Linux a28c4fcbf774);
 *   - the timestamp offset differs per connection, not per host pair
 *     (Linux 165573e41f2f);
 *   - RTT samples are clamped to 120 s before they can wrap the
 *     estimators, a TSecr older than that gives no sample, and the RTO
 *     is never 0 (Linux fa472d53d9b7, f22d5042faa6, 3d7d0b7b0471,
 *     1b91d9c09aa7, 5d2a5ad03677);
 *   - ACKs sent while the peer's scaled window ends just short of
 *     SND.NXT carry SND.NXT: the rounding allowed is the peer's scale,
 *     not ours (Linux 16b0459c5be9);
 *   - an old ACK is acceptable only as far back as data was ACKed: one
 *     of our ISS gets a challenge ACK (Linux 3d501dd326fb, a25df726c715);
 *   - an ICMP error for a SYN-ACK ends that passive open, soft errors
 *     too, but "fragmentation needed" does not (RFC 5461 4.1; Linux
 *     ad7facefcdf1);
 *   - on an interface that compresses TCP/IP headers (CSLIP) neither an
 *     active nor a passive open uses timestamps: they change in every
 *     segment and would stop RFC 1144 compression.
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

static struct rt_netif tun;
static struct rt_bufq capq;
static struct rt_sockctx ctx;
static int syn_wscale = -1;     /* window scale option in injected SYNs */
static u16 inj_win = 65535;     /* window field of injected segments */

static int misaligned_out;       /* IP headers sent at an address not 4-byte aligned */

static int fake_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	if ((uintptr_t)b->data & 3)
		misaligned_out++;
	(void)nif;
	(void)dsthw;
	(void)et;
	rt_bufq_tail(&capq, b);
	return 0;
}

static void advance(u32 ms)
{
	while (ms) {
		u32 step = ms > 20 ? 20 : ms;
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

struct seg {
	u8 flags;
	u16 sport, dport;
	u32 seq, ack, len;
	u32 tsval, tsecr;
	u8 ts;
};

static int take(struct seg *s)
{
	struct rt_buf *b;

	rt_lock();
	b = rt_bufq_dequeue(&capq);
	rt_unlock();
	if (!b)
		return 0;
	memset(s, 0, sizeof(*s));
	if (b->len >= 40 && (b->data[0] >> 4) == 4 && b->data[9] == RT_IPPROTO_TCP) {
		u32 ihl = (u32)(b->data[0] & 15) * 4, doff, i;
		const u8 *th = b->data + ihl;
		s->sport = rt_get_be16(th);
		s->dport = rt_get_be16(th + 2);
		s->seq = rt_get_be32(th + 4);
		s->ack = rt_get_be32(th + 8);
		doff = (u32)(th[12] >> 4) * 4;
		s->flags = th[13];
		s->len = rt_get_be16(b->data + 2) - ihl - doff;
		for (i = 20; i + 1 < doff;) {
			if (th[i] == 0)
				break;
			if (th[i] == 1) {
				i++;
				continue;
			}
			if (th[i] == 8 && th[i + 1] == 10 && i + 10 <= doff) {
				s->ts = 1;
				s->tsval = rt_get_be32(th + i + 2);
				s->tsecr = rt_get_be32(th + i + 6);
			}
			if (th[i + 1] < 2)
				break;
			i += th[i + 1];
		}
	}
	rt_buf_free(b);
	return 1;
}

static void drain(void)
{
	struct seg s;
	while (take(&s))
		;
}

/* a segment from the peer; ts: add a timestamp option tsval/tsecr;
 * a SYN also carries MSS 1400 (and nothing else: no SACK, no scaling) */
static void inject(u16 sport, u16 dport, u8 flags, u32 seq, u32 ack, u32 len,
                   int ts, u32 tsval, u32 tsecr)
{
	struct rt_iphdr ip;
	u32 opt = ((flags & F_SYN) ? (syn_wscale >= 0 ? 8 : 4) : 0) + (ts ? 12 : 0), o = 20;
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 20 + opt + len);
	u8 *th;

	if (!b)
		return;
	th = rt_buf_put(b, 20 + opt + len);
	memset(th, 0, b->len);
	rt_put_be16(th, sport);
	rt_put_be16(th + 2, dport);
	rt_put_be32(th + 4, seq);
	rt_put_be32(th + 8, ack);
	th[12] = (u8)(((20 + opt) / 4) << 4);
	th[13] = flags;
	rt_put_be16(th + 14, inj_win);
	if (flags & F_SYN) {
		th[o] = 2;
		th[o + 1] = 4;
		rt_put_be16(th + o + 2, 1400);
		o += 4;
		if (syn_wscale >= 0) {
			th[o] = 1;
			th[o + 1] = 3;
			th[o + 2] = 3;
			th[o + 3] = (u8)syn_wscale;
			o += 4;
		}
	}
	if (ts) {
		th[o] = 1;
		th[o + 1] = 1;
		th[o + 2] = 8;
		th[o + 3] = 10;
		rt_put_be32(th + o + 4, tsval);
		rt_put_be32(th + o + 8, tsecr);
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

static struct tcp_sock *lookup(u16 lport, u16 rport)
{
	rt_in6_addr l, r;
	struct tcp_sock *tp;

	rt_in6_set_v4mapped(&l, rt_htonl(ME));
	rt_in6_set_v4mapped(&r, rt_htonl(PEER));
	rt_lock();
	tp = tcp_lookup_established(&l, rt_htons(lport), &r, rt_htons(rport));
	rt_unlock();
	return tp;
}

/* an active open to PEER:port answered by a SYN-ACK (with timestamps
 * if ts); the SYN in *syn */
static int open_conn(u16 port, int ts, struct seg *syn)
{
	struct rt_sockaddr_in d = t_sa(PEER, port);
	int fd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);

	CHECK(fd >= 0);
	t_set_nbio(&ctx, fd, 1);
	drain();
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EINPROGRESS);
	advance(1);
	memset(syn, 0, sizeof(*syn));
	while (take(syn) && !(syn->dport == port && (syn->flags & F_SYN)))
		;
	CHECK(syn->dport == port && (syn->flags & F_SYN));
	inject(port, syn->sport, F_SYN | F_ACK, PEER_ISN, syn->seq + 1, 0, ts, 1000, syn->tsval);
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

/* segments with payload starting at seq among the captured ones */
static int count_data_at(u32 seq)
{
	struct seg s;
	int n = 0;

	while (take(&s))
		if (s.len && s.seq == seq)
			n++;
	return n;
}

static void test_nosack_dupacks(void)
{
	static u8 data[5 * 1400];
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 una, pseq = PEER_ISN + 1;
	int fd, i, acks;

	fd = open_conn(9101, 0, &syn);
	tp = lookup(syn.sport, 9101);
	CHECK(tp && !tcp_is_sack(tp));
	if (!tp)
		return;
	una = syn.seq + 1;
	memset(data, 'd', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, 1400, 0) == 1400);
	advance(1);
	drain();
	inject(9101, syn.sport, F_ACK, pseq, una + 1400, 0, 0, 0, 0);
	una += 1400;
	advance(1);
	CHECK(rt_api_send(&ctx, fd, data, 4 * 1400, 0) == 4 * 1400);
	advance(1);
	drain();
	/* segment una..una+1400 lost: three duplicate ACKs, each but the
	 * first after a little data from the peer (which we ACK) */
	for (i = 0; i < 3; i++) {
		if (i) {
			inject(9101, syn.sport, F_ACK | F_PSH, pseq, una, 10, 0, 0, 0);
			pseq += 10;
			advance(1);
			acks = 0;
			while (take(&s))
				acks += s.ack == pseq;
			CHECK(acks >= 1);
		}
		inject(9101, syn.sport, F_ACK, pseq, una, 0, 0, 0, 0);
		advance(1);
		if (i < 2)
			CHECKV(count_data_at(una) == 0, "dupack %d: early retransmit", i + 1);
	}
	CHECKV(count_data_at(una) == 1, "no fast retransmit after the third dupack (ca %u)", tp->ca_state);
	CHECK(tp->ca_state == TCP_CA_Recovery);
	close_fd(fd);
}

static void test_ack_beyond_snd_nxt(void)
{
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 rcv_nxt, ch0 = rt_tcpstat.TCPChallengeACK;
	int fd, acks = 0;

	fd = open_conn(9102, 0, &syn);
	tp = lookup(syn.sport, 9102);
	CHECK(tp != NULL);
	if (!tp)
		return;
	rcv_nxt = tp->rcv_nxt;
	/* data with an ACK of bytes we never sent */
	inject(9102, syn.sport, F_ACK | F_PSH, PEER_ISN + 1, syn.seq + 1 + 5000, 100, 0, 0, 0);
	advance(1);
	while (take(&s))
		if (!s.len && s.ack == rcv_nxt)
			acks++;
	CHECKV(acks == 1, "challenge ACKs %d", acks);
	CHECK(rt_tcpstat.TCPChallengeACK == ch0 + 1);
	CHECK(tp->rcv_nxt == rcv_nxt);
	close_fd(fd);
}

/* Linux 9ca48d616ed7 + 1e3bb184e941: a segment that ends beyond the
 * window is dropped while the receive queue holds data, taken when the
 * application has read everything */
static void test_beyond_window(void)
{
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 rcv_nxt, right;
	char buf[256];
	int fd, acks = 0;

	fd = open_conn(9108, 0, &syn);
	tp = lookup(syn.sport, 9108);
	CHECK(tp != NULL);
	if (!tp)
		return;
	/* 100 bytes in order, left unread */
	inject(9108, syn.sport, F_ACK | F_PSH, PEER_ISN + 1, syn.seq + 1, 100, 0, 0, 0);
	advance(1);
	drain();
	rcv_nxt = tp->rcv_nxt;
	CHECK(rcv_nxt == PEER_ISN + 101);
	CHECK(!rt_bufq_empty(&tp->rcvq));
	right = tp->rcv_nxt + tcp_receive_window(tp);
	/* starts inside the window, ends 50 bytes past it: dropped, ACKed */
	inject(9108, syn.sport, F_ACK, right - 50, syn.seq + 1, 100, 0, 0, 0);
	advance(1);
	while (take(&s))
		if (!s.len && s.ack == rcv_nxt)
			acks++;
	CHECKV(acks == 1, "dupacks %d", acks);
	CHECK(rt_bufq_empty(&tp->ofoq));
	/* ending exactly on the edge is fine */
	inject(9108, syn.sport, F_ACK, right - 100, syn.seq + 1, 100, 0, 0, 0);
	advance(1);
	CHECK(!rt_bufq_empty(&tp->ofoq));
	drain();
	/* the application reads everything: the same overrun gets in now */
	CHECK(rt_api_recv(&ctx, fd, buf, sizeof(buf), 0) == 100);
	CHECK(rt_bufq_empty(&tp->rcvq));
	right = tp->rcv_nxt + tcp_receive_window(tp);
	inject(9108, syn.sport, F_ACK | F_PSH, tp->rcv_nxt, syn.seq + 1, tcp_receive_window(tp) + 10, 0, 0, 0);
	advance(1);
	CHECKV(rt_seq_after(tp->rcv_nxt, right), "rcv_nxt %lu right %lu", (unsigned long)tp->rcv_nxt,
	       (unsigned long)right);
	drain();
	close_fd(fd);
}

static void test_old_ack_fast_path(void)
{
	struct seg syn;
	struct tcp_sock *tp;
	u32 rcv_nxt;
	int fd;

	fd = open_conn(9103, 0, &syn);
	tp = lookup(syn.sport, 9103);
	CHECK(tp != NULL);
	if (!tp)
		return;
	rcv_nxt = tp->rcv_nxt;
	CHECK(tp->pred_flags != 0);
	/* in order, header predicted, but the ACK is far behind snd_una
	 * (more than the peer's window): dropped with its data */
	inject(9103, syn.sport, F_ACK, PEER_ISN + 1, syn.seq + 1 - 0x100000u, 100, 0, 0, 0);
	advance(1);
	CHECKV(tp->rcv_nxt == rcv_nxt, "rcv_nxt moved by %d", (int)(tp->rcv_nxt - rcv_nxt));
	/* the same data with a proper ACK is taken */
	inject(9103, syn.sport, F_ACK, PEER_ISN + 1, syn.seq + 1, 100, 0, 0, 0);
	advance(1);
	CHECK(tp->rcv_nxt == rcv_nxt + 100);
	close_fd(fd);
}

static void test_old_ack_ts_recent(void)
{
	static u8 data[2 * 1400];
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 una, rcv_nxt, echo = 0;
	int fd;

	fd = open_conn(9104, 1, &syn);
	tp = lookup(syn.sport, 9104);
	CHECK(tp && tp->rx_opt.tstamp_ok);
	if (!tp || !tp->rx_opt.tstamp_ok)
		return;
	una = syn.seq + 1;
	memset(data, 't', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, sizeof(data), 0) == (int)sizeof(data));
	advance(1);
	drain();
	inject(9104, syn.sport, F_ACK, PEER_ISN + 1, una + sizeof(data), 0, 1, 2000, 0);
	advance(1);
	drain();
	CHECK(tp->snd_una == una + sizeof(data));
	rcv_nxt = tp->rcv_nxt;
	/* reordered: data whose ACK is older than one already taken */
	inject(9104, syn.sport, F_ACK | F_PSH, PEER_ISN + 1, una + 1400, 50, 1, 3000, 0);
	advance(1);
	CHECK(tp->rcv_nxt == rcv_nxt + 50);
	CHECKV(tp->ts_recent == 3000, "ts_recent %u", tp->ts_recent);
	advance(500);
	while (take(&s))
		if (s.ts && s.ack == rcv_nxt + 50)
			echo = s.tsecr;
	CHECKV(echo == 3000, "echoed %u", echo);
	close_fd(fd);
}

static void test_synrecv_rst(void)
{
	struct rt_sockaddr_in a = t_sa(ME, 9105);
	struct seg s, synack;
	u32 ch0;
	int lfd, fd, acks;

	lfd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	CHECK(lfd >= 0);
	t_set_nbio(&ctx, lfd, 1);
	CHECK(rt_api_bind(&ctx, lfd, &a, sizeof(a)) == 0);
	CHECK(rt_api_listen(&ctx, lfd, 4) == 0);
	drain();

	/* SYN, SYN-ACK, then an in-window RST off by 100: challenge ACK */
	inject(40001, 9105, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	CHECK(synack.ack == PEER_ISN + 1);
	ch0 = rt_tcpstat.TCPChallengeACK;
	inject(40001, 9105, F_RST, PEER_ISN + 1 + 100, 0, 0, 0, 0, 0);
	advance(1);
	acks = 0;
	while (take(&s))
		if (s.flags == F_ACK && s.ack == PEER_ISN + 1 && s.seq == synack.seq + 1)
			acks++;
	CHECKV(acks == 1, "challenge ACKs %d", acks);
	CHECK(rt_tcpstat.TCPChallengeACK == ch0 + 1);
	/* the attempt survives: the handshake completes */
	inject(40001, 9105, F_ACK, PEER_ISN + 1, synack.seq + 1, 0, 0, 0, 0);
	advance(1);
	fd = rt_api_accept(&ctx, lfd, NULL, NULL);
	CHECK(fd >= 0);
	if (fd >= 0)
		close_fd(fd);
	drain();

	/* in SYN-RECEIVED, 100 duplicate SYNs and 100 out-of-window ACKs in
	 * the same moment: one SYN-ACK and one ACK, not 100 of each (Linux
	 * rate limits a request sock like a connection) */
	inject(40003, 9105, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	{
		int i, synacks = 0;
		for (i = 0; i < 100; i++)
			inject(40003, 9105, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
		for (i = 0; i < 100; i++)
			inject(40003, 9105, F_ACK, PEER_ISN + 1 + 200000, synack.seq + 1, 0, 0, 0, 0);
		acks = 0;
		while (take(&s)) {
			if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
				synacks++;
			else if (s.flags == F_ACK)
				acks++;
		}
		CHECKV(synacks == 1 && acks == 0, "SYN-ACKs %d, ACKs %d", synacks, acks);
		/* later, a retransmitted SYN is answered again */
		advance(1000);
		drain();
		inject(40003, 9105, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
		synacks = 0;
		while (take(&s))
			if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
				synacks++;
		CHECK(synacks == 1);
	}
	inject(40003, 9105, F_RST, PEER_ISN + 1, 0, 0, 0, 0, 0);
	advance(1);
	drain();

	/* an exact RST ends the attempt without an answer */
	inject(40002, 9105, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	inject(40002, 9105, F_RST, PEER_ISN + 1, 0, 0, 0, 0, 0);
	advance(1);
	acks = 0;
	while (take(&s))
		acks++;
	CHECK(acks == 0);
	inject(40002, 9105, F_ACK, PEER_ISN + 1, synack.seq + 1, 0, 0, 0, 0);
	advance(1);
	CHECK(rt_api_accept(&ctx, lfd, NULL, NULL) < 0);
	rt_api_close(&ctx, lfd);
	advance(1);
	drain();
}

/* Linux 3ba075278c11: in SYN-RECEIVED an ACK must echo the TSval of one
 * of our SYN-ACKs; one that guessed the ISN but not the timestamp is
 * dropped with an ACK, the connection waits for the right one */
static void test_synrecv_tsecr(void)
{
	struct rt_sockaddr_in a = t_sa(ME, 9109);
	struct seg s, synack, synack2;
	u32 paws0 = rt_tcpstat.PAWSEstab;
	int lfd, fd, acks = 0;

	lfd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	CHECK(lfd >= 0);
	t_set_nbio(&ctx, lfd, 1);
	CHECK(rt_api_bind(&ctx, lfd, &a, sizeof(a)) == 0);
	CHECK(rt_api_listen(&ctx, lfd, 4) == 0);
	drain();
	inject(40009, 9109, F_SYN, PEER_ISN, 0, 0, 1, 1000, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	CHECK(synack.ts && synack.tsecr == 1000);
	/* right ISN, wrong TSecr: an ACK back, no connection */
	inject(40009, 9109, F_ACK, PEER_ISN + 1, synack.seq + 1, 0, 1, 1001, synack.tsval + 100000);
	advance(1);
	while (take(&s))
		if (s.flags == F_ACK && s.ack == PEER_ISN + 1)
			acks++;
	CHECKV(acks == 1, "ACKs %d", acks);
	CHECK(rt_tcpstat.PAWSEstab == paws0 + 1);
	CHECK(rt_api_accept(&ctx, lfd, NULL, NULL) < 0);
	/* the SYN-ACK goes again (a later TSval); the first one's still good */
	advance(1500);
	memset(&synack2, 0, sizeof(synack2));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack2 = s;
	CHECK(synack2.ts && synack2.tsval != synack.tsval);
	inject(40009, 9109, F_ACK, PEER_ISN + 1, synack.seq + 1, 0, 1, 1002, synack.tsval);
	advance(1);
	fd = rt_api_accept(&ctx, lfd, NULL, NULL);
	CHECK(fd >= 0);
	if (fd >= 0)
		close_fd(fd);
	drain();
	/* without timestamps nothing changes */
	inject(40010, 9109, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	inject(40010, 9109, F_ACK, PEER_ISN + 1, synack.seq + 1, 0, 0, 0, 0);
	advance(1);
	fd = rt_api_accept(&ctx, lfd, NULL, NULL);
	CHECK(fd >= 0);
	if (fd >= 0)
		close_fd(fd);
	close_fd(lfd);
	drain();
}

static void test_ts_offset(void)
{
	rt_in6_addr l, r;
	u32 a, b, c;

	rt_in6_set_v4mapped(&l, rt_htonl(ME));
	rt_in6_set_v4mapped(&r, rt_htonl(PEER));
	a = tcp_secure_ts_off(&l, &r, rt_htons(1024), rt_htons(80));
	b = tcp_secure_ts_off(&l, &r, rt_htons(1025), rt_htons(80));
	c = tcp_secure_ts_off(&l, &r, rt_htons(1024), rt_htons(80));
	CHECK(a == c);
	CHECK(a != b);
}

static void test_rtt_clamps(void)
{
	static struct tcp_sock t;
	static u8 data[1400];
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 rtt, now_ts = 0, pseq = PEER_ISN + 1;
	s32 rto_min = sysctl_tcp_rto_min_ms, probing;
	int fd;

	/* a 600 s sample: srtt_us (8 x RTT) would wrap; clamped to 120 s */
	memset(&t, 0, sizeof(t));
	tcp_rtt_estimator(&t, 600000000);
	CHECKV(t.srtt_us >> 3 == 120000000u, "srtt %u us", t.srtt_us >> 3);
	tcp_set_rto(&t);
	CHECK(t.icsk_rto == TCP_RTO_MAX);
	/* receive side: a 540 s window-fill time is not a small minimum */
	memset(&t, 0, sizeof(t));
	tcp_rcv_rtt_update(&t, 10000000, 1);
	tcp_rcv_rtt_update(&t, 540000000, 1);
	CHECKV(t.rcv_rtt_est.rtt_us == 80000000u, "rcv rtt %u", t.rcv_rtt_est.rtt_us);
	/* rto_min 0 and a first sample of 0: the RTO stays above 0 */
	sysctl_tcp_rto_min_ms = 0;
	memset(&t, 0, sizeof(t));
	tcp_rtt_estimator(&t, 0);
	tcp_set_rto(&t);
	CHECKV(t.icsk_rto >= 1, "rto %u", t.icsk_rto);
	sysctl_tcp_rto_min_ms = rto_min;

	/* a TSecr 200 s old gives no receive RTT sample, a fresh one does */
	fd = open_conn(9106, 1, &syn);
	tp = lookup(syn.sport, 9106);
	CHECK(tp && tp->rx_opt.tstamp_ok);
	if (!tp || !tp->rx_opt.tstamp_ok)
		return;
	memset(data, 'r', sizeof(data));
	/* the earlier tests' unanswered FINs time out meanwhile: not an MTU
	 * black hole for PEER, which would shrink the later tests' MSS */
	probing = sysctl_tcp_mtu_probing;
	sysctl_tcp_mtu_probing = 0;
	advance(200000);
	sysctl_tcp_mtu_probing = probing;
	drain();
	rtt = tp->rcv_rtt_est.rtt_us;
	inject(9106, syn.sport, F_ACK | F_PSH, pseq, syn.seq + 1, sizeof(data), 1, 2000, syn.tsval + 1);
	pseq += sizeof(data);
	advance(1);
	CHECK(tp->rcv_nxt == pseq);
	CHECKV(tp->rcv_rtt_est.rtt_us == rtt, "rcv rtt %u -> %u from an old TSecr", rtt, tp->rcv_rtt_est.rtt_us);
	advance(300);
	while (take(&s))
		if (s.ts)
			now_ts = s.tsval;
	CHECK(now_ts != 0);
	inject(9106, syn.sport, F_ACK | F_PSH, pseq, syn.seq + 1, sizeof(data), 1, 2100, now_ts);
	advance(1);
	CHECK(tp->rcv_rtt_est.rtt_us != rtt);
	close_fd(fd);
}

static void test_acceptable_seq_wscale(void)
{
	static u8 data[24576];
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 una, nxt, p, d, acks = 0, good = 0;
	int fd;

	/* the peer scales by more than we do: P = ours + 3 */
	syn_wscale = 3;
	fd = open_conn(9107, 0, &syn);
	syn_wscale = -1;
	tp = lookup(syn.sport, 9107);
	CHECK(tp && tp->rx_opt.wscale_ok);
	if (!tp || !tp->rx_opt.wscale_ok)
		return;
	p = tp->rx_opt.rcv_wscale + 3u;
	if (p > 14)
		p = 14;
	CHECK(tp->rx_opt.snd_wscale == 3);
	if (p != 3) {
		/* reopen with the scale wanted */
		close_fd(fd);
		syn_wscale = (int)p;
		fd = open_conn(9108, 0, &syn);
		syn_wscale = -1;
		tp = lookup(syn.sport, 9108);
		CHECK(tp && tp->rx_opt.snd_wscale == p);
		if (!tp)
			return;
	}
	una = syn.seq + 1;
	/* in flight: one and a half scale units; then the peer's window
	 * shrinks to one unit, ending half a unit before SND.NXT (more than
	 * our own scale unit) */
	d = (1u << p) + (1u << (p - 1));
	memset(data, 'w', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, (int)d, 0) == (int)d);
	advance(1);
	drain();
	nxt = tp->snd_nxt;
	CHECKV(nxt == una + d, "sent %u of %u", nxt - una, d);
	inj_win = 1;
	inject(syn.dport == 9107 ? 9107 : 9108, syn.sport, F_ACK | F_PSH, PEER_ISN + 1, una, 1, 0, 0, 0);
	inj_win = 65535;
	CHECK(tcp_wnd_end(tp) == una + (1u << p));
	advance(300);
	while (take(&s))
		if (!s.len && s.ack == PEER_ISN + 2) {
			acks++;
			good += s.seq == nxt;
		}
	CHECKV(acks >= 1 && good == acks, "%u ACKs, %u at SND.NXT (our ws %u, peer's %u)", acks, good,
	       tp->rx_opt.rcv_wscale, p);
	close_fd(fd);
}

static void test_ack_of_iss(void)
{
	static u8 data[1400];
	struct seg syn;
	struct tcp_sock *tp;
	u32 una, ch;
	int fd;

	fd = open_conn(9109, 0, &syn);
	tp = lookup(syn.sport, 9109);
	CHECK(tp != NULL);
	if (!tp)
		return;
	una = syn.seq + 1;
	/* right after the handshake: SEG.ACK == ISS */
	ch = rt_tcpstat.TCPChallengeACK;
	inject(9109, syn.sport, F_ACK, PEER_ISN + 1, syn.seq, 0, 0, 0, 0);
	advance(1);
	CHECKV(rt_tcpstat.TCPChallengeACK == ch + 1, "ACK of the ISS: %u challenge ACKs",
	       rt_tcpstat.TCPChallengeACK - ch);
	drain();
	/* 1400 bytes ACKed: an old ACK of snd_una - 1400 is a plain old
	 * duplicate, one further back (the ISS again) is not */
	memset(data, 'i', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, sizeof(data), 0) == (int)sizeof(data));
	advance(1);
	drain();
	inject(9109, syn.sport, F_ACK, PEER_ISN + 1, una + sizeof(data), 0, 0, 0, 0);
	advance(1);
	CHECK(tp->snd_una == una + sizeof(data));
	advance(1000);
	drain();
	ch = rt_tcpstat.TCPChallengeACK;
	inject(9109, syn.sport, F_ACK, PEER_ISN + 1, una, 0, 0, 0, 0);
	advance(1);
	CHECK(rt_tcpstat.TCPChallengeACK == ch);
	inject(9109, syn.sport, F_ACK, PEER_ISN + 1, syn.seq, 0, 0, 0, 0);
	advance(1);
	CHECK(rt_tcpstat.TCPChallengeACK == ch + 1);
	close_fd(fd);
}

/* SYN from rport to the listener on lport; returns our SYN-ACK's ISN */
static u32 synack_for(u16 rport, u16 lport)
{
	struct seg s;
	u32 isn = 0;

	inject(rport, lport, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
	advance(1);
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK) && s.dport == rport)
			isn = s.seq;
	return isn;
}

static void icmp_for(u8 type, u8 code, u32 info, u16 lport, u16 rport, u32 seq)
{
	u8 q[28];
	struct rt_iphdr *ip = (struct rt_iphdr *)q;

	memset(q, 0, sizeof(q));
	ip->ver_ihl = 0x45;
	ip->protocol = RT_IPPROTO_TCP;
	ip->ttl = 64;
	ip->saddr = rt_htonl(ME);
	ip->daddr = rt_htonl(PEER);
	rt_put_be16(q + 20, lport);
	rt_put_be16(q + 22, rport);
	rt_put_be32(q + 24, seq);
	rt_lock();
	rt_tcp_icmp_error(type, code, info, ip, sizeof(q));
	rt_unlock();
}

/* a peer MSS of 65535: the search range starts at the largest MTU, it
 * does not wrap to a few bytes */
static void test_mtup_big_mss(void)
{
	struct tcp_sock *tp = calloc(1, sizeof(*tp));
	s32 old = sysctl_tcp_mtu_probing;

	if (!tp)
		return;
	sysctl_tcp_mtu_probing = 2;
	tp->rx_opt.mss_clamp = 65535;
	tp->net_hlen = 20;
	rt_in6_set_v4mapped(&tp->daddr, rt_htonl(PEER));
	tcp_mtup_init(tp);
	CHECK(tp->mtup_search_high == 65535 && tp->mtup_search_low >= 512 &&
	      tp->mtup_search_low < tp->mtup_search_high);
	tp->rx_opt.mss_clamp = 1460;
	tcp_mtup_init(tp);
	CHECK(tp->mtup_search_high == 1500);
	sysctl_tcp_mtu_probing = old;
	free(tp);
}

static void test_synack_icmp(void)
{
	static const struct { u8 type, code; u32 info; int ends; } c[] = {
		{ RT_ICMP_UNREACH, RT_ICMP_UNREACH_HOST, 0, 1 },
		{ RT_ICMP_TIMXCEED, 0, 0, 1 },
		{ RT_ICMP_UNREACH, RT_ICMP_UNREACH_NEEDFRAG, 1280, 0 },
	};
	struct rt_sockaddr_in a = t_sa(ME, 9110);
	struct seg s;
	u32 i, isn;
	int lfd, fd, again;

	lfd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	CHECK(lfd >= 0);
	t_set_nbio(&ctx, lfd, 1);
	CHECK(rt_api_bind(&ctx, lfd, &a, sizeof(a)) == 0);
	CHECK(rt_api_listen(&ctx, lfd, 4) == 0);
	drain();
	for (i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
		u16 rport = (u16)(40010 + i);

		isn = synack_for(rport, 9110);
		CHECK(isn != 0);
		icmp_for(c[i].type, c[i].code, c[i].info, 9110, rport, isn);
		advance(1500);
		again = 0;
		while (take(&s))
			again += (s.flags & F_SYN) && s.dport == rport;
		CHECKV(again == !c[i].ends, "case %u: %d SYN-ACKs again", i, again);
		inject(rport, 9110, F_ACK, PEER_ISN + 1, isn + 1, 0, 0, 0, 0);
		advance(1);
		drain();
		fd = rt_api_accept(&ctx, lfd, NULL, NULL);
		CHECKV((fd >= 0) == !c[i].ends, "case %u: accept %d", i, fd);
		if (fd >= 0)
			close_fd(fd);
	}
	rt_api_close(&ctx, lfd);
	advance(1);
	drain();
}

/* the peer ACKs part of a segment (2 bytes: the rest starts 2 bytes
 * off a long boundary), then it is resent after the RTO: just the bytes
 * not ACKed, and the headers in front of them 4-byte aligned, not long
 * accesses a 68020/030 pays extra for (found by t_fuzz) */
static void test_partial_ack_aligned(void)
{
	static u8 data[1000];
	struct seg syn, s;
	u32 una;
	int fd, n = 0, ok = 0;

	fd = open_conn(9120, 0, &syn);
	una = syn.seq + 1;
	memset(data, 'p', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, sizeof(data), 0) == (int)sizeof(data));
	advance(1);
	drain();
	inject(9120, syn.sport, F_ACK, PEER_ISN + 1, una + 2, 0, 0, 0, 0);
	advance(1);
	drain();
	misaligned_out = 0;
	advance(5000);
	while (take(&s))
		if (s.len) {
			n++;
			ok |= s.seq == una + 2 && s.len == sizeof(data) - 2;
		}
	CHECKV(n >= 1 && ok, "%d retransmissions, none of the unACKed bytes", n);
	CHECKV(misaligned_out == 0, "%d segments sent from a misaligned address", misaligned_out);
	close_fd(fd);
}

static void test_cslip_no_timestamps(void)
{
	struct rt_sockaddr_in a = t_sa(ME, 9120);
	struct seg syn, s, synack;
	struct tcp_sock *tp;
	int fd, lfd;

	fd = open_conn(9119, 0, &syn);            /* the control: timestamps offered */
	CHECK(syn.ts);
	close_fd(fd);
	tun.tcp_nots = 1;
	fd = open_conn(9121, 1, &syn);
	CHECK(!syn.ts);
	tp = lookup(syn.sport, 9121);
	CHECK(tp && !tp->rx_opt.tstamp_ok);       /* the peer's TS in the SYN-ACK changes nothing */
	close_fd(fd);
	lfd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	t_set_nbio(&ctx, lfd, 1);
	CHECK(rt_api_bind(&ctx, lfd, &a, sizeof(a)) == 0 && rt_api_listen(&ctx, lfd, 4) == 0);
	drain();
	inject(40020, 9120, F_SYN, PEER_ISN, 0, 0, 1, 1000, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	CHECK(synack.flags && !synack.ts);
	close_fd(lfd);
	tun.tcp_nots = 0;
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(120);
	CHECK(rt_init() == 0);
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

	test_nosack_dupacks();
	test_cslip_no_timestamps();
	test_ack_beyond_snd_nxt();
	test_beyond_window();
	test_old_ack_fast_path();
	test_old_ack_ts_recent();
	test_synrecv_rst();
	test_synrecv_tsecr();
	test_ts_offset();
	test_rtt_clamps();
	test_acceptable_seq_wscale();
	test_ack_of_iss();
	test_synack_icmp();
	test_mtup_big_mss();
	test_partial_ack_aligned();

	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
