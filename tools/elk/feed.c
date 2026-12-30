/*
 * Riptide - feeds a local ELK with the firewall's own log: the stack runs
 * on the PC with two fake interfaces (tun0 in zone Home, ppp0 in zone
 * Internet) and a small fake peer that answers SYNs and ACKs data, so the
 * policy's sessions see real bytes. It makes SSH and web connections in,
 * web, DNS, NTP and game traffic out, and probes the policy blocks; the
 * syslog datagrams the stack sends go to Logstash on 127.0.0.1:5514.
 *
 *   make elk-check            (or: make build/host/elk_feed; build/host/elk_feed [seconds] [port])
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "t_tcp_common.h"
#include "rt/rt_policy.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

#define HOME_ME   0x0a0a0001u      /* 10.10.0.1 on tun0 */
#define HOME_GW   0x0a0a0002u
#define NET_ME    0x64400001u      /* 100.64.0.1 on ppp0 */
#define NET_GW    0x64400002u
#define LOGHOST   0x0a0a0002u      /* where the stack sends syslog */

static struct rt_netif tun, ppp;
static struct rt_bufq capq;
static struct rt_sockctx ctx;
static int fwd = -1;
static struct sockaddr_in logstash;

static int fake_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	rt_bufq_tail(&capq, b);
	return 0;
}

static void poll_stack(u32 ms)
{
	rt_host_advance_clock(ms);
	rt_lock();
	rt_stack_poll();
	rt_unlock();
}

/* the fake peers' side of each TCP connection */
struct conn { u32 raddr, rseq, lack; u16 rport, lport; u8 used, closing; };
static struct conn conns[64];

static struct conn *conn_find(u32 raddr, u16 rport, u16 lport)
{
	int i;
	for (i = 0; i < 64; i++)
		if (conns[i].used && conns[i].raddr == raddr && conns[i].rport == rport && conns[i].lport == lport)
			return &conns[i];
	return NULL;
}

static struct conn *conn_new(u32 raddr, u16 rport, u16 lport, u32 rseq)
{
	int i;
	for (i = 0; i < 64; i++)
		if (!conns[i].used) {
			memset(&conns[i], 0, sizeof(conns[i]));
			conns[i].used = 1;
			conns[i].raddr = raddr;
			conns[i].rport = rport;
			conns[i].lport = lport;
			conns[i].rseq = rseq;
			return &conns[i];
		}
	return NULL;
}

static struct rt_netif *nif_for(u32 raddr)
{
	return (raddr >> 8) == (HOME_ME >> 8) ? &tun : &ppp;
}

static void inject_tcp(u32 src, u16 sport, u16 dport, u32 seq, u32 ack, u8 flags, const void *data, u32 len)
{
	struct rt_iphdr ip;
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 20 + len);
	u8 *th = rt_buf_put(b, 20 + len);
	struct rt_netif *nif = nif_for(src);

	memset(th, 0, 20);
	rt_put_be16(th, sport);
	rt_put_be16(th + 2, dport);
	rt_put_be32(th + 4, seq);
	rt_put_be32(th + 8, ack);
	th[12] = 5 << 4;
	th[13] = flags;
	rt_put_be16(th + 14, 65535);
	if (len)
		memcpy(th + 20, data, len);
	memset(&ip, 0, sizeof(ip));
	ip.ver_ihl = 0x45;
	ip.protocol = RT_IPPROTO_TCP;
	ip.ttl = 64;
	ip.tot_len = rt_htons((u16)(40 + len));
	ip.saddr = rt_htonl(src);
	ip.daddr = rt_htonl(nif == &tun ? HOME_ME : NET_ME);
	b->flags = RT_BUFF_CSUM_OK;
	b->netif = nif;
	rt_lock();
	rt_tcp_input(b, &ip);
	rt_unlock();
}

static u32 rnd(u32 n);
static u32 somewhere(void);

static void inject_udp_data(u32 src, u16 sport, u16 dport, u32 len, const u8 *data)
{
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 28 + len);
	u8 *d = rt_buf_put(b, 28 + len), *uh = d + 20;
	struct rt_iphdr *ip = (struct rt_iphdr *)d;
	struct rt_netif *nif = nif_for(src);

	memset(d, 0, 28 + len);
	ip->ver_ihl = 0x45;
	ip->protocol = RT_IPPROTO_UDP;
	ip->ttl = 64;
	ip->tot_len = rt_htons((u16)(28 + len));
	ip->saddr = rt_htonl(src);
	ip->daddr = rt_htonl(nif == &tun ? HOME_ME : NET_ME);
	ip->check = rt_inet_csum(d, 20);
	rt_put_be16(uh, sport);
	rt_put_be16(uh + 2, dport);
	rt_put_be16(uh + 4, (u16)(8 + len));
	if (data)
		memcpy(uh + 8, data, len);
	rt_buf_pull(b, 20);
	b->netif = nif;
	if (sport == 27015)
		b->rx_tos = 0xb8;   /* game servers mark their traffic EF (DSCP 46) */
	rt_lock();
	rt_udp_input(b, ip);
	rt_unlock();
}

static void inject_udp(u32 src, u16 sport, u16 dport, u32 len)
{
	inject_udp_data(src, sport, dport, len, NULL);
}

/* a DNS server's answer to query q: one A record (a made-up address), or
 * NXDOMAIN for names under .invalid */
static void dns_reply(u32 src, u16 dport, const u8 *q, u32 n)
{
	u8 a[512];
	int nx;

	if (n < 17 || n + 16 > sizeof(a))
		return;
	memcpy(a, q, n);
	nx = n > 21 && !memcmp(q + n - 13, "\x07invalid\x00", 9);
	a[2] = 0x81;
	a[3] = nx ? 0x83 : 0x80;
	a[6] = 0;
	a[7] = nx ? 0 : 1;
	if (!nx) {
		static const u8 rr[] = { 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 };
		u32 ip = somewhere();
		memcpy(a + n, rr, sizeof(rr));
		rt_put_be32(a + n + sizeof(rr), ip);
		n += sizeof(rr) + 4;
	}
	inject_udp_data(src, 53, dport, n, a);
}

/* a TLS ClientHello for name: what a browser sends first on port 443 */
static u32 client_hello(const char *name, u8 *p)
{
	u32 nl = (u32)strlen(name), k = 0, i;

	p[k++] = 22, p[k++] = 3, p[k++] = 1, k += 2;          /* record, length later */
	p[k++] = 1, k += 3;                                     /* ClientHello, length later */
	p[k++] = 3, p[k++] = 3;
	for (i = 0; i < 32; i++)
		p[k++] = (u8)rnd(256);
	p[k++] = 0;                                             /* no session id */
	p[k++] = 0, p[k++] = 4, p[k++] = 0x13, p[k++] = 1, p[k++] = 0xc0, p[k++] = 0x2f;
	p[k++] = 1, p[k++] = 0;                                 /* null compression */
	rt_put_be16(p + k, (u16)(9 + nl));                      /* extensions */
	k += 2;
	rt_put_be16(p + k, 0), rt_put_be16(p + k + 2, (u16)(5 + nl)), rt_put_be16(p + k + 4, (u16)(3 + nl));
	p[k + 6] = 0;
	rt_put_be16(p + k + 7, (u16)nl);
	memcpy(p + k + 9, name, nl);
	k += 9 + nl;
	rt_put_be16(p + 3, (u16)(k - 5));
	p[6] = 0, rt_put_be16(p + 7, (u16)(k - 9));
	return k;
}

/* what the stack sent: syslog goes to Logstash, TCP is answered */
static void peer(void)
{
	struct rt_buf *b;

	for (;;) {
		u32 ihl, src, dst, tl;
		const u8 *t;
		rt_lock();
		b = rt_bufq_dequeue(&capq);
		rt_unlock();
		if (!b)
			return;
		if (b->len < 28 || (b->data[0] >> 4) != 4) {
			rt_buf_free(b);
			continue;
		}
		ihl = (u32)(b->data[0] & 15) * 4;
		tl = rt_get_be16(b->data + 2);
		if (tl > b->len)
			tl = b->len;
		src = rt_get_be32(b->data + 12);
		dst = rt_get_be32(b->data + 16);
		t = b->data + ihl;
		if (b->data[9] == RT_IPPROTO_UDP && dst == LOGHOST && rt_get_be16(t + 2) == 514) {
			u32 n = tl - ihl - 8;
			if (sendto(fwd, t + 8, n, 0, (struct sockaddr *)&logstash, sizeof(logstash)) < 0)
				perror("sendto");
		} else if (b->data[9] == RT_IPPROTO_UDP && rt_get_be16(t + 2) == 53) {
			dns_reply(dst, rt_get_be16(t), t + 8, tl - ihl - 8);
		} else if (b->data[9] == RT_IPPROTO_UDP && rt_get_be16(t + 2) == 123) {
			inject_udp(dst, 123, rt_get_be16(t), 48);
		} else if (b->data[9] == RT_IPPROTO_TCP) {
			u16 sport = rt_get_be16(t), dport = rt_get_be16(t + 2);
			u32 seq = rt_get_be32(t + 4), doff = (u32)(t[12] >> 4) * 4, dl = tl - ihl - doff;
			u8 fl = t[13];
			struct conn *c = conn_find(dst, dport, sport);
			(void)src;
			/* what the peer has had from us, to ACK */
			if (c && !(fl & F_RST))
				c->lack = seq + dl + ((fl & (F_SYN | F_FIN)) ? 1 : 0);
			if (fl & F_RST) {
				if (c)
					c->used = 0;
			} else if ((fl & F_SYN) && !(fl & F_ACK)) {
				/* our connect: the server answers */
				c = conn_new(dst, dport, sport, 70000);
				if (c) {
					inject_tcp(dst, dport, sport, c->rseq, seq + 1, F_SYN | F_ACK, NULL, 0);
					c->rseq++;
				}
			} else if ((fl & F_SYN) && (fl & F_ACK)) {
				if (c)
					inject_tcp(dst, dport, sport, c->rseq, seq + 1, F_ACK, NULL, 0);
			} else if (c && (dl || (fl & F_FIN))) {
				u32 ack = seq + dl + ((fl & F_FIN) ? 1 : 0);
				if (fl & F_FIN) {
					/* we closed: the peer closes too */
					inject_tcp(dst, dport, sport, c->rseq, ack, F_FIN | F_ACK, NULL, 0);
					c->used = 0;
				} else {
					/* the answer: a web page is bigger than the question */
					static u8 page[1400];
					u32 n = dport == 22 || sport == 22 ? 48 : 1400;
					inject_tcp(dst, dport, sport, c->rseq, ack, F_ACK | F_PSH, page, n);
					c->rseq += n;
				}
			}
		}
		rt_buf_free(b);
	}
}

static int sock(const char *prog, int type)
{
	int fd;

	rt_host_set_program(prog);
	fd = rt_api_socket(&ctx, RT_AF_INET, type, 0);
	rt_host_set_program("");
	t_set_nbio(&ctx, fd, 1);
	return fd;
}

static void cfg(const char *line)
{
	char out[512];

	rt_lock();
	if (rt_config_line(line, out, sizeof(out), NULL) < 0)
		fprintf(stderr, "config: %s: %s\n", line, out);
	rt_unlock();
}

/* a few hundred milliseconds of stack time with the peer answering */
static void run(int ms)
{
	int i;
	for (i = 0; i < ms; i += 20) {
		poll_stack(20);
		peer();
	}
}

static u32 rnd(u32 n)
{
	return (u32)rand() % n;
}

/* somewhere on the Internet, for the country and AS lookups: a random
 * address in one of these /8s (made up: none of it is real traffic) */
static u32 somewhere(void)
{
	static const u8 nets[] = { 5, 31, 36, 41, 46, 58, 77, 89, 101, 110, 112, 125, 151, 177, 181, 185, 189, 190, 196, 200, 203 };
	return ((u32)nets[rnd(sizeof(nets))] << 24) | (rnd(256) << 16) | (rnd(256) << 8) | (1 + rnd(254));
}

/* the connections and conversations going on */
struct act { int fd, kind, left; u32 raddr; u16 rport, lport; const char *name; };
enum { A_WEB_OUT, A_SSH_IN, A_HTTP_IN, A_GAME, A_IDLE };
static struct act acts[32];

static void act_start(int kind)
{
	static const u32 webs[] = { 0x5db8d822u, 0x8efa4364u, 0x68108401u, 0x97650001u };   /* example peers */
	int i;
	struct act *a = NULL;

	for (i = 0; i < 32; i++)
		if (!acts[i].fd) {
			a = &acts[i];
			break;
		}
	if (!a)
		return;
	memset(a, 0, sizeof(*a));
	a->kind = kind;
	switch (kind) {
	case A_WEB_OUT: {
		static const char *const names[] = { "www.example.com", "www.google.com", "eab.abime.net", "aminet.net" };
		int w = (int)rnd(4);
		const char *prog = rnd(2) ? "IBrowse" : "AWeb";
		struct rt_sockaddr_in d = t_sa(webs[w], rnd(3) ? 443 : 80);
		u32 addr;
		/* the browser looks the name up first (the resolver logs it) */
		rt_host_set_program(prog);
		rt_resolve_name(names[w], &addr, 1, NULL, 0);
		rt_host_set_program("");
		a->fd = sock(prog, RT_SOCK_STREAM);
		rt_api_connect(&ctx, a->fd, &d, sizeof(d));
		a->name = d.sin_port == rt_htons(443) ? names[w] : NULL;
		a->left = 2 + (int)rnd(20);
		break;
	}
	case A_SSH_IN:
	case A_HTTP_IN: {
		u32 r = kind == A_SSH_IN ? HOME_ME + 10 + rnd(5) : somewhere();
		u16 lp = kind == A_SSH_IN ? 22 : 80, rp = (u16)(40000 + rnd(20000));
		struct conn *c = conn_new(r, rp, lp, 9000);
		if (!c)
			return;
		/* the peer finishes the handshake when the SYN-ACK comes out */
		inject_tcp(r, rp, lp, 9000, 0, F_SYN, NULL, 0);
		c->rseq = 9001;
		run(40);
		a->fd = -1;               /* the listener accepts it */
		a->raddr = r;
		a->rport = rp;
		a->lport = lp;
		a->left = kind == A_SSH_IN ? 30 + (int)rnd(200) : 1 + (int)rnd(4);
		break;
	}
	case A_GAME: {
		static u32 game_servers[3];
		if (!game_servers[0])
			game_servers[0] = somewhere(), game_servers[1] = somewhere(), game_servers[2] = somewhere();
		struct rt_sockaddr_in d = t_sa(game_servers[rnd(3)], 27015);
		a->fd = sock("quake", RT_SOCK_DGRAM);
		{
			int tos = 0xb8;   /* and so does the game */
			rt_api_setsockopt(&ctx, a->fd, RT_IPPROTO_IP, RT_IP_TOS, &tos, sizeof(tos));
		}
		a->raddr = rt_ntohl(d.sin_addr);
		a->rport = 27015;
		rt_api_sendto(&ctx, a->fd, "connect", 7, 0, &d, sizeof(d));
		a->left = 60 + (int)rnd(240);
		break;
	}
	}
}

static int lfd_ssh, lfd_http;

static void act_step(struct act *a)
{
	char buf[1400];

	if (a->kind == A_IDLE) {
		/* quiet a while, then closed */
		if (++a->left > 120) {
			rt_api_close(&ctx, a->fd);
			a->fd = 0;
		}
		return;
	}
	if (a->fd < 0) {
		/* an inbound one waiting for its accept */
		int l = a->lport == 22 ? lfd_ssh : lfd_http;
		int nfd = rt_api_accept(&ctx, l, NULL, NULL);
		if (nfd < 0) {
			a->fd = 0;
			return;
		}
		t_set_nbio(&ctx, nfd, 1);
		a->fd = nfd;
	}
	if (a->kind == A_SSH_IN || a->kind == A_HTTP_IN) {
		struct conn *c = conn_find(a->raddr, a->rport, a->lport);
		u32 n = a->kind == A_SSH_IN ? 40 + rnd(200) : 300;
		if (!c) {
			rt_api_close(&ctx, a->fd);
			a->fd = 0;
			return;
		}
		memset(buf, 'k', n);
		inject_tcp(a->raddr, a->rport, a->lport, c->rseq, c->lack, F_ACK | F_PSH, buf, n);
		c->rseq += n;
		run(20);
		while (rt_api_recv(&ctx, a->fd, buf, sizeof(buf), 0) > 0)
			;
		rt_api_send(&ctx, a->fd, buf, a->kind == A_SSH_IN ? 64 + rnd(600) : 1200, 0);
		if (--a->left <= 0) {
			if (a->kind == A_SSH_IN && rnd(4) == 0) {
				/* the client resets it */
				inject_tcp(a->raddr, a->rport, a->lport, c->rseq, c->lack, F_RST | F_ACK, NULL, 0);
				c->used = 0;
			}
			rt_api_close(&ctx, a->fd);
			a->fd = 0;
		}
		return;
	}
	if (a->kind == A_WEB_OUT) {
		u32 n = 400;
		memset(buf, 'g', 400);
		if (a->name)
			n = client_hello(a->name, (u8 *)buf);
		if (rt_api_send(&ctx, a->fd, buf, n, 0) < 0 && --a->left < -5) {
			rt_api_close(&ctx, a->fd);
			a->fd = 0;
			return;
		}
		else
			a->name = NULL;   /* sent: the rest is "encrypted" */
		if (--a->left <= 0) {
			rt_api_close(&ctx, a->fd);
			a->fd = 0;
		}
		return;
	}
	if (a->kind == A_GAME) {
		struct rt_sockaddr_in d = t_sa(a->raddr, a->rport);
		u16 lp;
		struct rt_sockaddr_in me;
		u32 ml = sizeof(me);
		rt_api_sendto(&ctx, a->fd, buf, 60 + rnd(80), 0, &d, sizeof(d));
		if (rt_api_getsockname(&ctx, a->fd, &me, &ml) == 0) {
			lp = rt_ntohs(me.sin_port);
			inject_udp(a->raddr, a->rport, lp, 100 + rnd(300));
		}
		while (rt_api_recvfrom(&ctx, a->fd, buf, sizeof(buf), 0, NULL, NULL) > 0)
			;
		if (--a->left <= 0) {
			/* the game stops: the socket closes, or stays open and goes
			 * quiet until its conversation ages out */
			if (rnd(2)) {
				rt_api_close(&ctx, a->fd);
				a->fd = 0;
			} else {
				a->kind = A_IDLE;
			}
		}}
}

static void one_shot(int s)
{
	char buf[64];
	int fd;

	if (s < 3) {
		/* DNS or NTP: one question, one answer */
		struct rt_sockaddr_in d = t_sa(s == 0 ? 0x01010101u : s == 1 ? 0x08080808u : 0xd8ef2300u, s < 2 ? 53 : 123);
		u32 n = 48;
		fd = sock(s < 2 ? "AmiTCP-resolver" : "SNTP", RT_SOCK_DGRAM);
		memset(buf, 0, 48);
		if (s < 2) {
			/* a query of its own: a name, sometimes one that does not exist */
			static const char *const q[] = { "\5amiga\3org", "\6amitcp\7example",
			                                 "\4mail\7example\3com", "\3nas\4home\7invalid" };
			const char *nm = q[rnd(4)];
			rt_put_be16((u8 *)buf, (u16)rnd(65536));
			buf[2] = 1, buf[5] = 1;
			n = (u32)strlen(nm) + 1;
			memcpy(buf + 12, nm, n);
			n += 12;
			buf[n++] = 0, buf[n++] = 1, buf[n++] = 0, buf[n++] = 1;
		}
		rt_api_sendto(&ctx, fd, buf, n, 0, &d, sizeof(d));
		run(60);
		while (rt_api_recvfrom(&ctx, fd, buf, sizeof(buf), 0, NULL, NULL) > 0)
			;
		rt_api_close(&ctx, fd);
		return;
	}
	if (s == 3) {
		/* a probe from the Internet: telnet, SMB, RDP */
		static const u16 ports[] = { 23, 445, 3389, 21 };
		u32 r = somewhere();
		inject_tcp(r, (u16)(30000 + rnd(30000)), ports[rnd(4)], 1, 0, F_SYN, NULL, 0);
		return;
	}
	if (s == 4) {
		/* something on the Amiga trying to phone home, blocked */
		struct rt_sockaddr_in d = t_sa(0xc6336464u, 8443);   /* 198.51.100.100: a made-up tracker */
		fd = sock("Tracker", RT_SOCK_STREAM);
		rt_api_connect(&ctx, fd, &d, sizeof(d));
		rt_api_close(&ctx, fd);
	}
}

int main(int argc, char **argv)
{
	struct rt_sockaddr_in a;
	int secs = argc > 1 ? atoi(argv[1]) : 600, t, i;

	setvbuf(stdout, NULL, _IOLBF, 0);
	srand(5);
	fwd = socket(AF_INET, SOCK_DGRAM, 0);
	memset(&logstash, 0, sizeof(logstash));
	logstash.sin_family = AF_INET;
	logstash.sin_port = htons(argc > 2 ? (u16)atoi(argv[2]) : 5514);
	logstash.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (rt_init() != 0)
		return 1;
	rt_bufq_init(&capq);
	memset(&tun, 0, sizeof(tun));
	rt_strlcpy(tun.name, "tun0", sizeof(tun.name));
	tun.type = RT_IFT_PTP;
	tun.flags = RT_IFF_POINTOPOINT;
	tun.mtu = 1500;
	tun.link_output = fake_output;
	ppp = tun;
	tun.vlan_id = 10;   /* the home network is VLAN 10 (only the logs see it) */
	tun.vlan_pcp = 0;
	rt_strlcpy(ppp.name, "ppp0", sizeof(ppp.name));
	rt_lock();
	rt_netif_add(&tun);
	rt_netif_add(&ppp);
	rt_netif_set_addr(&tun, rt_htonl(HOME_ME), rt_htonl(0xffffff00u), rt_htonl(HOME_GW));
	rt_netif_set_addr(&ppp, rt_htonl(NET_ME), rt_htonl(0xffffff00u), rt_htonl(NET_GW));
	rt_route_add(rt_htonl(HOME_ME & 0xffffff00u), rt_htonl(0xffffff00u), 0, &tun, 0, 0);
	rt_route_add(0, 0, rt_htonl(NET_GW), &ppp, 0, 0);
	rt_netif_up(&tun);
	rt_netif_up(&ppp);
	rt_strlcpy(rt_hostname, "amiga1200", sizeof(rt_hostname));
	rt_unlock();
	rt_ctx_init(&ctx, 64, NULL);

	/* the names the web servers were looked up as */
	cfg("host www.example.com 93.184.216.34");
	cfg("host aminet.net 151.101.0.1");
	cfg("host www.google.com 142.250.67.100");
	cfg("host eab.abime.net 104.16.132.1");
	cfg("host tracker.example 198.51.100.100");
	cfg("zone Home tun0 in=allow log=all");
	cfg("zone Internet ppp0 in=drop log=denied");
	cfg("policy ipv4 in allow name=\"SSH from home\" zone=Home app=ssh log=all");
	cfg("policy ipv4 in allow name=\"Web server\" app=web log=all");
	cfg("policy ipv4 in deny name=\"No RDP\" proto=tcp port=3389");
	cfg("policy ipv4 out deny name=\"No trackers\" program=Tracker log=all");
	cfg("policy ipv4 out allow name=\"Browsers\" program=IBrowse,AWeb app=web log=all");
	cfg("policy app Games udp/27015-27030");
	cfg("policy ipv4 out allow name=\"Games\" program=quake app=Games log=all");
	cfg("policy ipv4 out allow name=\"Name and time\" app=dns,ntp log=all");
	cfg("policy ipv4 in default deny");
	cfg("policy ipv4 out default allow");
	cfg("policy sessions interim=60 udp-idle=30");
	cfg("policy syslog 10.10.0.2:514 facility=local0");

	lfd_ssh = sock("sshd", RT_SOCK_STREAM);
	a = t_sa(0, 22);
	rt_api_bind(&ctx, lfd_ssh, &a, sizeof(a));
	rt_api_listen(&ctx, lfd_ssh, 8);
	lfd_http = sock("httpd", RT_SOCK_STREAM);
	a = t_sa(0, 80);
	rt_api_bind(&ctx, lfd_http, &a, sizeof(a));
	rt_api_listen(&ctx, lfd_http, 8);

	/* one second of the Amiga's day per real second */
	for (t = 0; t < secs; t++) {
		if (rnd(3) == 0)
			act_start(A_WEB_OUT);
		if (rnd(20) == 0)
			act_start(A_SSH_IN);
		if (rnd(4) == 0)
			act_start(A_HTTP_IN);
		if (rnd(40) == 0)
			act_start(A_GAME);
		if (rnd(2) == 0)
			one_shot((int)rnd(3));
		if (rnd(5) == 0)
			one_shot(3);
		if (rnd(15) == 0)
			one_shot(4);
		for (i = 0; i < 32; i++)
			if (acts[i].fd)
				act_step(&acts[i]);
		run(1000);
		if (t % 30 == 0)
			printf("%d s\n", t);
		usleep(1000000 - 20000);
	}
	return 0;
}
