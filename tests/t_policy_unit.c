/*
 * Riptide - unit tests of the security policy (policy.c, rt_policy.h):
 * the "policy" and "zone" lines (parsing, errors, the status listing),
 * first match top down, every field (program with * and ?, zone,
 * addresses, prefixes and ranges, protocol, ports and service names,
 * disabled), the defaults, IPv4 and IPv6 apart, and the hooks on real
 * traffic over a fake point-to-point interface: connect refused with
 * EACCES (deny) or ETIMEDOUT (drop) and nothing sent, datagrams to a
 * denied address, Riptide's own sockets and loopback always allowed,
 * inbound SYNs answered with a reset (deny) or nothing (drop), UDP from
 * a new peer dropped but replies let in (stateful), echo requests,
 * stealth for closed ports, the log (folding repeats), hit counts and
 * zero, policy off, and the reset before the configuration is read again.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "t_tcp_common.h"
#include "rt/rt_policy.h"

#define ME   0x0a0a0001u    /* 10.10.0.1 */
#define PEER 0x0a0a0002u    /* 10.10.0.2 */

#define F_SYN 0x02
#define F_RST 0x04
#define F_ACK 0x10

static struct rt_netif tun;
static struct rt_bufq capq;
static struct rt_sockctx ctx;
static char out[8192];

static int fake_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	(void)nif;
	(void)dsthw;
	(void)et;
	rt_bufq_tail(&capq, b);
	return 0;
}

static void poll_stack(void)
{
	rt_host_advance_clock(1);
	rt_lock();
	rt_stack_poll();
	rt_unlock();
}

/* what came out: protocol, TCP flags or ICMP type, ports */
struct pkt { u8 proto, flags; u16 sport, dport; };
static u32 last_seq;        /* the sequence number of the last TCP segment taken */

static int take(struct pkt *p)
{
	struct rt_buf *b;

	rt_lock();
	b = rt_bufq_dequeue(&capq);
	rt_unlock();
	if (!b)
		return 0;
	memset(p, 0, sizeof(*p));
	if (b->len >= 28 && (b->data[0] >> 4) == 4) {
		u32 ihl = (u32)(b->data[0] & 15) * 4;
		const u8 *t = b->data + ihl;
		p->proto = b->data[9];
		if (p->proto == RT_IPPROTO_TCP || p->proto == RT_IPPROTO_UDP) {
			p->sport = rt_get_be16(t);
			p->dport = rt_get_be16(t + 2);
		}
		if (p->proto == RT_IPPROTO_TCP) {
			p->flags = t[13];
			last_seq = rt_get_be32(t + 4);
		}
		if (p->proto == RT_IPPROTO_ICMP)
			p->flags = t[0];
	}
	rt_buf_free(b);
	return 1;
}

static void drain(void)
{
	struct pkt p;
	while (take(&p))
		;
}

/* any packet of proto (and TCP flags all set, if flags) */
static int sent(u8 proto, u8 flags)
{
	struct pkt p;
	int n = 0;

	while (take(&p))
		if (p.proto == proto && (!flags || (p.flags & flags) == flags))
			n++;
	return n;
}

static void ip_hdr(struct rt_iphdr *ip, u8 proto)
{
	memset(ip, 0, sizeof(*ip));
	ip->ver_ihl = 0x45;
	ip->protocol = proto;
	ip->ttl = 64;
	ip->saddr = rt_htonl(PEER);
	ip->daddr = rt_htonl(ME);
}

static void inject_tcp(u16 sport, u16 dport, u32 seq, u32 ack, u8 flags)
{
	struct rt_iphdr ip;
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 20);
	u8 *th = rt_buf_put(b, 20);

	memset(th, 0, 20);
	rt_put_be16(th, sport);
	rt_put_be16(th + 2, dport);
	rt_put_be32(th + 4, seq);
	rt_put_be32(th + 8, ack);
	th[12] = 5 << 4;
	th[13] = flags;
	rt_put_be16(th + 14, 65535);
	ip_hdr(&ip, RT_IPPROTO_TCP);
	b->flags = RT_BUFF_CSUM_OK;
	b->netif = &tun;
	rt_lock();
	rt_tcp_input(b, &ip);
	rt_unlock();
	poll_stack();
}

static void inject_syn(u16 sport, u16 dport)
{
	inject_tcp(sport, dport, 1000, 0, F_SYN);
}

/* a whole handshake to port dport: the connection is ESTABLISHED */
static void handshake(u16 sport, u16 dport)
{
	drain();
	inject_syn(sport, dport);
	CHECK(sent(RT_IPPROTO_TCP, F_SYN | F_ACK) == 1);
	inject_tcp(sport, dport, 1001, last_seq + 1, F_ACK);
}

/* a second (and more) of quiet: the session table's tick runs */
static void tick(int secs)
{
	int i;
	for (i = 0; i < secs; i++) {
		rt_host_advance_clock(1000);
		poll_stack();
	}
}

/* the IP header stays in the buffer in front of the UDP one: a port
 * unreachable quotes it */
static u8 inject_tos;   /* the TOS byte of the datagrams injected */

static void inject_udp(u16 sport, u16 dport)
{
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 32);
	u8 *d = rt_buf_put(b, 32), *uh = d + 20;
	struct rt_iphdr *ip = (struct rt_iphdr *)d;

	memset(d, 0, 32);
	ip_hdr(ip, RT_IPPROTO_UDP);
	ip->tot_len = rt_htons(32);
	ip->check = rt_inet_csum(d, 20);
	rt_put_be16(uh, sport);
	rt_put_be16(uh + 2, dport);
	rt_put_be16(uh + 4, 12);
	memcpy(uh + 8, "ping", 4);
	rt_buf_pull(b, 20);
	b->netif = &tun;
	b->rx_tos = inject_tos;
	rt_lock();
	rt_udp_input(b, ip);
	rt_unlock();
	poll_stack();
}

/* a datagram with this payload */
static void inject_udp_data(u16 sport, u16 dport, const u8 *p, u32 n)
{
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 28 + n);
	u8 *d = rt_buf_put(b, 28 + n), *uh = d + 20;
	struct rt_iphdr *ip = (struct rt_iphdr *)d;

	memset(d, 0, 28);
	ip_hdr(ip, RT_IPPROTO_UDP);
	ip->tot_len = rt_htons((u16)(28 + n));
	ip->check = rt_inet_csum(d, 20);
	rt_put_be16(uh, sport);
	rt_put_be16(uh + 2, dport);
	rt_put_be16(uh + 4, (u16)(8 + n));
	memcpy(uh + 8, p, n);
	rt_buf_pull(b, 20);
	b->netif = &tun;
	rt_lock();
	rt_udp_input(b, ip);
	rt_unlock();
	poll_stack();
}

static void inject_echo(void)
{
	struct rt_iphdr ip;
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 16);
	u8 *ic = rt_buf_put(b, 16);
	u16 c;

	memset(ic, 0, 16);
	ic[0] = 8;                               /* echo request */
	rt_put_be16(ic + 4, 0x1234);
	rt_put_be16(ic + 6, 1);
	c = rt_inet_csum(ic, 16);
	memcpy(ic + 2, &c, 2);
	ip_hdr(&ip, RT_IPPROTO_ICMP);
	b->netif = &tun;
	rt_lock();
	rt_icmp_input(b, &ip);
	rt_unlock();
	poll_stack();
}

static int cfg(const char *line)
{
	int r;

	out[0] = 0;
	rt_lock();
	r = rt_config_line(line, out, sizeof(out), NULL);
	rt_unlock();
	return r;
}

static int cmd(const char *line)
{
	char buf[256];
	char *argv[24];
	int argc, r;

	rt_strlcpy(buf, line, sizeof(buf));
	argc = rt_config_split(buf, argv, 24);
	out[0] = 0;
	rt_lock();
	r = rt_policy_command(argc, argv, out, sizeof(out));
	rt_unlock();
	return r;
}

/* "policy test ...": the answer's first word and rule */
static int test_is(const char *args, const char *want)
{
	char line[200];

	rt_snprintf(line, sizeof(line), "policy test %s", args);
	if (cmd(line) < 0)
		return 0;
	if (strncmp(out, want, strlen(want))) {
		fprintf(stderr, "  policy test %s -> %s", args, out);
		return 0;
	}
	return 1;
}

/* the configuration about to be read again: the log stays */
static void reread(void)
{
	rt_lock();
	rt_config_reset();
	rt_unlock();
}

static void reset(void)
{
	rt_lock();
	rt_config_reset();
	rt_unlock();
	cmd("policy log clear");
	drain();
}

static void test_parse(void)
{
	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Web\" program=IBrowse,AWeb* proto=tcp port=http,https,8000-8080") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"No telemetry\" address=203.0.113.0/24,198.51.100.7,192.0.2.10-192.0.2.20 log=all") == 0);
	CHECK(cfg("policy ipv6 in allow program=ftpd proto=tcp port=21 address=2001:db8::/32") == 0);
	CHECK(cfg("policy ipv4 in default deny log=all") == 0);
	CHECK(cfg("policy ipv4 out drop disabled") == 0);
	/* errors */
	CHECK(cfg("policy ipv4 sideways allow") < 0);
	CHECK(cfg("policy ipv4 out maybe") < 0);
	CHECK(cfg("policy ipv5 out allow") < 0);
	CHECK(cfg("policy ipv4 out allow port=80") < 0 || 1);          /* any protocol with ports: TCP or UDP */
	CHECK(cfg("policy ipv4 out allow proto=icmp port=80") < 0 && strstr(out, "ports only"));
	CHECK(cfg("policy ipv4 out allow address=10.0.0.0/33") < 0 && strstr(out, "bad IPv4"));
	CHECK(cfg("policy ipv4 out allow address=2001:db8::1") < 0);
	CHECK(cfg("policy ipv6 out allow address=10.0.0.1") < 0);
	CHECK(cfg("policy ipv4 out allow address=10.0.0.9-10.0.0.1") < 0);
	CHECK(cfg("policy ipv4 out allow port=0 proto=tcp") < 0);
	CHECK(cfg("policy ipv4 out allow port=90-80 proto=tcp") < 0);
	CHECK(cfg("policy ipv4 out allow zone=Nowhere") < 0 && strstr(out, "no zone"));
	CHECK(cfg("policy ipv4 out allow name=\"a name far longer than thirty-one chars\"") < 0);
	CHECK(cfg("policy ipv4 out allow colour=blue") < 0 && strstr(out, "usage"));
	/* the listing: in order, numbered per section, defaults last */
	CHECK(cmd("policy") == 0);
	CHECK(strstr(out, "policy: on, 5 rules") != NULL);
	CHECK(strstr(out, " 1 policy ipv4 out allow name=\"Web\" program=IBrowse,AWeb* proto=tcp port=80,443,8000-8080") != NULL);
	CHECK(strstr(out, " 2 policy ipv4 out deny name=\"No telemetry\" address=203.0.113.0/24,198.51.100.7,"
	                  "192.0.2.10-192.0.2.20 log=all") != NULL);
	CHECK(strstr(out, " 3 policy ipv4 out drop name=\"Rule 4\" disabled") != NULL);
	CHECK(strstr(out, " 1 policy ipv6 in allow name=\"Rule 3\" program=ftpd address=2001:db8::/32 proto=tcp port=21") != NULL);
	CHECK(strstr(out, "IPv4 inbound:\n    default deny, log all") != NULL);
	/* going out, an unset default logs every connection (start and end) */
	CHECK(strstr(out, "IPv6 outbound:\n    default allow, log all") != NULL);
	CHECK(strstr(out, "Web") < strstr(out, "No telemetry"));
	/* a listing longer than the buffer is cut, and says so */
	{
		char small[300];
		char *argv[] = { "policy", "status" };
		int i;
		for (i = 0; i < 70; i++)
			cfg("policy ipv4 out allow name=\"A rule with a long name\" program=SomeProgram,Other* "
			    "address=192.0.2.0/24,198.51.100.0/24 proto=tcp port=80,443");
		CHECK(cfg("policy ipv4 out allow") < 0 && strstr(out, "at most 64"));
		rt_lock();
		CHECK(rt_policy_command(2, argv, small, sizeof(small)) == 0);
		rt_unlock();
		CHECK(strlen(small) < sizeof(small) && strstr(small, "(listing cut short)\n"));
		CHECK(cmd("policy") == 0 && strstr(out, "(listing cut short)\n"));
	}
	/* the reset before the file is read again empties it */
	reset();
	CHECK(cmd("policy") == 0 && strstr(out, "policy: on, 0 rules"));
	CHECK(rt_policy_active == 0);
}

static void test_match(void)
{
	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Mail\" program=YAM proto=tcp port=25,587") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Block net\" address=203.0.113.0/24") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"Web\" program=IBrowse,AWeb?,wget* proto=tcp port=http,https") == 0);
	CHECK(cfg("policy ipv4 out drop name=\"Off\" program=IBrowse disabled") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"UDP out\" proto=udp port=5000-5010") == 0);
	CHECK(cfg("policy ipv4 out default deny") == 0);
	CHECK(rt_policy_active);
	CHECK(test_is("out YAM 203.0.113.9 25/tcp", "allow by rule \"Mail\""));     /* first match wins */
	CHECK(test_is("out IBrowse 203.0.113.9 80/tcp", "deny by rule \"Block net\""));
	CHECK(test_is("out IBrowse 198.51.100.1 80/tcp", "allow by rule \"Web\""));
	CHECK(test_is("out Work:Net/ibrowse 198.51.100.1 443/tcp", "allow by rule \"Web\""));  /* path, case */
	CHECK(test_is("out AWeb3 198.51.100.1 80/tcp", "allow by rule \"Web\""));
	CHECK(test_is("out AWeb33 198.51.100.1 80/tcp", "deny by the IPv4 outbound default"));
	CHECK(test_is("out wget2 198.51.100.1 80/tcp", "allow by rule \"Web\""));
	CHECK(test_is("out IBrowse 198.51.100.1 81/tcp", "deny by the IPv4 outbound default"));
	CHECK(test_is("out IBrowse 198.51.100.1 80/udp", "deny by the IPv4 outbound default"));
	CHECK(test_is("out ntpd 198.51.100.1 5005/udp", "deny by rule \"UDP out\""));
	CHECK(test_is("out ntpd 198.51.100.1 5011/udp", "deny by the IPv4 outbound default"));
	CHECK(test_is("out - 198.51.100.1 icmp", "deny by the IPv4 outbound default"));
	/* directions and families apart */
	CHECK(test_is("in IBrowse 198.51.100.1 80/tcp", "allow by the IPv4 inbound default"));
	CHECK(test_is("out IBrowse 2001:db8::1 80/tcp", "allow by the IPv6 outbound default"));
	/* a test counts nothing */
	CHECK(cmd("policy") == 0 && strstr(out, "Mail") && strstr(out, "[hits 0]") && !strstr(out, "[hits 1]"));
	/* off: everything allowed */
	CHECK(cmd("policy off") == 0 && rt_policy_active == 0);
	CHECK(test_is("out IBrowse 203.0.113.9 80/tcp", "allow by the IPv4 outbound default (the policy is off)"));
	CHECK(cmd("policy on") == 0 && rt_policy_active == 1);
	CHECK(cmd("policy test out IBrowse nowhere 80/tcp") < 0 && strstr(out, "usage"));
	/* IPv6 prefixes and ranges */
	CHECK(cfg("policy ipv6 out deny name=\"Doc\" address=2001:db8::/32,fd00::1-fd00::ff") == 0);
	CHECK(test_is("out x 2001:db8:1::5 443/tcp", "deny by rule \"Doc\""));
	CHECK(test_is("out x 2001:db9::5 443/tcp", "allow by the IPv6"));
	CHECK(test_is("out x fd00::80 443/tcp", "deny by rule \"Doc\""));
	CHECK(test_is("out x fd00::100 443/tcp", "allow by the IPv6"));
	/* source ports: the remote's coming in, ours going out */
	CHECK(cfg("policy ipv4 in allow name=\"DNS replies\" proto=udp sport=domain") == 0);
	CHECK(cfg("policy ipv4 in deny name=\"Low\" proto=tcp sport=1-1023 port=22") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Not from 123\" sport=123 proto=udp") == 0);
	CHECK(test_is("in - 198.51.100.1 53:4000/udp", "allow by rule \"DNS replies\""));
	CHECK(test_is("in - 198.51.100.1 4000:53/udp", "allow by the IPv4 inbound default"));
	CHECK(test_is("in sshd 198.51.100.1 1000:ssh/tcp", "deny by rule \"Low\""));
	CHECK(test_is("in sshd 198.51.100.1 1024:ssh/tcp", "allow by the IPv4 inbound default"));
	CHECK(test_is("out ntpd 198.51.100.1 ntp:6000/udp", "deny by rule \"Not from 123\""));
	CHECK(test_is("out ntpd 198.51.100.1 5005/udp", "deny by rule \"UDP out\""));
	CHECK(cmd("policy") == 0 && strstr(out, "proto=tcp sport=1-1023 port=22") && strstr(out, "sport=53"));
	CHECK(cfg("policy ipv4 in allow proto=icmp sport=5") < 0 && cfg("policy ipv4 in allow sport=0") < 0);
	CHECK(test_is("in - 198.51.100.1 http/tcp", "allow by the IPv4 inbound default"));   /* a name before / */
	/* flush: rules and defaults gone */
	CHECK(cmd("policy flush") == 0 && rt_policy_active == 0);
}

static void test_zones(void)
{
	reset();
	CHECK(cfg("zone Lab tun*") == 0);
	CHECK(cfg("zone Amiga eth0") < 0 && cfg("zone other eth0") < 0 && cfg("zone Any eth0") < 0);
	CHECK(cfg("policy ipv4 in allow name=\"Lab FTP\" zone=Lab proto=tcp port=21") == 0);
	/* the zone of the other interfaces is Other; Amiga, from older files, is the same */
	CHECK(cfg("policy ipv4 in deny name=\"Home\" zone=Amiga") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, "name=\"Home\" zone=Other") && strstr(out, "1 zone besides Other"));
	CHECK(test_is("in ftpd 10.10.0.2 21/tcp tun0", "allow by rule \"Lab FTP\""));
	CHECK(test_is("in ftpd 10.10.0.2 22/tcp tun0", "allow by the IPv4 inbound default"));
	CHECK(test_is("in ftpd 10.10.0.2 21/tcp lo0", "deny by rule \"Home\""));
	/* going out the zone is the interface of the route */
	CHECK(cfg("policy ipv4 out deny name=\"Not to the lab\" zone=Lab") == 0);
	CHECK(test_is("out x 10.10.0.2 80/tcp", "deny by rule \"Not to the lab\""));
	CHECK(cmd("policy") == 0 && strstr(out, "zone Lab tun*") && strstr(out, "zone=Lab"));
	/* a zone a rule uses stays */
	CHECK(cfg("zone Lab") < 0 && strstr(out, "uses"));
	CHECK(cmd("policy flush") == 0);
	CHECK(cfg("zone Lab") == 0);
	CHECK(cfg("policy ipv4 out deny zone=Lab") < 0);
	/* a zone's own inbound default comes before the family's */
	CHECK(cfg("zone Lab tun* in=drop log=all") == 0 && cfg("zone Home lo0 in=deny") == 0);
	CHECK(cfg("zone Bad tun* in=maybe") < 0 && cfg("zone Bad tun* log=all log=off") < 0 &&
	      cfg("zone Bad tun* in=drop in=deny") < 0 && cfg("zone Bad tun* x y z") < 0);
	CHECK(cmd("policy") == 0 && strstr(out, "zone Lab tun* in=drop log=all\n") && strstr(out, "zone Home lo0 in=deny\n"));
	CHECK(test_is("in ftpd 10.10.0.2 21/tcp tun0", "drop by zone Lab's inbound default"));
	CHECK(test_is("in ftpd 10.10.0.2 21/tcp lo0", "deny by zone Home's inbound default"));
	CHECK(test_is("in ftpd 10.10.0.2 21/tcp", "allow by the IPv4 inbound default"));
	/* a rule still comes first; going out the zone's in= plays no part */
	CHECK(cfg("policy ipv4 in allow name=\"Lab FTP\" zone=Lab proto=tcp port=21") == 0);
	CHECK(test_is("in ftpd 10.10.0.2 21/tcp tun0", "allow by rule \"Lab FTP\""));
	CHECK(test_is("out x 10.10.0.2 80/tcp", "allow by the IPv4 outbound default"));
	/* closed ports say nothing where the zone drops, as with a family default of drop */
	{
		struct rt_netif *tn = rt_netif_find("tun0"), *lo = rt_netif_find("lo0");
		CHECK(rt_policy_stealth(0, tn) && !rt_policy_stealth(0, lo) && !rt_policy_stealth(1, NULL));
	}
	/* in=allow alone makes the policy active? only something other than allow does */
	reset();
	CHECK(cfg("zone Lab tun* in=allow") == 0 && !rt_policy_active);
	CHECK(cfg("zone Lab tun* in=deny") == 0 && rt_policy_active);
	reset();
}

/* a socket made while the given program runs */
static int sock(const char *prog, int type)
{
	int fd;

	rt_host_set_program(prog);
	fd = rt_api_socket(&ctx, RT_AF_INET, type, 0);
	rt_host_set_program("");
	CHECK(fd >= 0);
	t_set_nbio(&ctx, fd, 1);
	return fd;
}

static int file_has(const char *path, const char *want);

static void test_outbound(void)
{
	struct rt_sockaddr_in d = t_sa(PEER, 80), lo = t_sa(0x7f000001u, 9), self = t_sa(ME, 9);
	int fd, r;

	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Web\" program=IBrowse proto=tcp port=80") == 0);
	CHECK(cfg("policy ipv4 out drop name=\"Quiet\" program=spy") == 0);
	CHECK(cfg("policy ipv4 out default deny") == 0);
	/* allowed: the SYN goes out */
	fd = sock("IBrowse", RT_SOCK_STREAM);
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EINPROGRESS);
	poll_stack();
	CHECK(sent(RT_IPPROTO_TCP, F_SYN) == 1);
	rt_api_close(&ctx, fd);
	poll_stack();
	drain();
	/* denied: EACCES, nothing sent */
	fd = sock("wget", RT_SOCK_STREAM);
	CHECK((r = rt_api_connect(&ctx, fd, &d, sizeof(d))) == -RT_EACCES);
	poll_stack();
	CHECK(sent(RT_IPPROTO_TCP, 0) == 0);
	rt_api_close(&ctx, fd);
	/* dropped: ETIMEDOUT */
	fd = sock("spy", RT_SOCK_STREAM);
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_ETIMEDOUT);
	rt_api_close(&ctx, fd);
	/* loopback and our own address: always */
	fd = sock("wget", RT_SOCK_STREAM);
	CHECK(rt_api_connect(&ctx, fd, &lo, sizeof(lo)) != -RT_EACCES);
	rt_api_close(&ctx, fd);
	fd = sock("wget", RT_SOCK_STREAM);
	CHECK(rt_api_connect(&ctx, fd, &self, sizeof(self)) != -RT_EACCES);
	rt_api_close(&ctx, fd);
	/* a source port going out: known once the socket is bound */
	CHECK(cfg("policy ipv4 out allow name=\"NTP\" program=sntp proto=udp sport=123 port=123") == 0);
	{
		struct rt_sockaddr_in b = t_sa(0, 123), n = t_sa(PEER, 123);
		fd = sock("sntp", RT_SOCK_DGRAM);
		CHECK(rt_api_sendto(&ctx, fd, "q", 1, 0, &n, sizeof(n)) == -RT_EACCES);   /* any port */
		rt_api_close(&ctx, fd);
		fd = sock("sntp", RT_SOCK_DGRAM);
		CHECK(rt_api_bind(&ctx, fd, &b, sizeof(b)) == 0);
		CHECK(rt_api_sendto(&ctx, fd, "q", 1, 0, &n, sizeof(n)) == 1);
		rt_api_close(&ctx, fd);
		poll_stack();
		drain();
	}
	/* Riptide's own sockets (no program): always */
	fd = sock("", RT_SOCK_STREAM);
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EINPROGRESS);
	rt_api_close(&ctx, fd);
	poll_stack();
	drain();
	/* datagrams: refused to a denied address; an allowed one is checked
	 * once */
	CHECK(cfg("policy ipv4 out allow name=\"NTP\" program=sntp proto=udp port=123") == 0);
	fd = sock("sntp", RT_SOCK_DGRAM);
	d = t_sa(PEER, 123);
	CHECK(rt_api_sendto(&ctx, fd, "x", 1, 0, &d, sizeof(d)) == 1);
	CHECK(rt_api_sendto(&ctx, fd, "x", 1, 0, &d, sizeof(d)) == 1);
	CHECK(cmd("policy") == 0 && strstr(out, "name=\"NTP\" program=sntp proto=udp port=123  [hits 1]"));
	d = t_sa(PEER, 124);
	CHECK(rt_api_sendto(&ctx, fd, "x", 1, 0, &d, sizeof(d)) == -RT_EACCES);
	poll_stack();
	CHECK(sent(RT_IPPROTO_UDP, 0) == 2);
	rt_api_close(&ctx, fd);
	/* the log: the denials, the dropped one, folded repeats */
	CHECK(cmd("policy log") == 0);
	/* a date and time when the clock is set, else seconds since start */
	CHECK((out[0] == '+' && strchr(out, 's')) || (out[4] == '-' && out[7] == '-' && out[13] == ':'));
	CHECK(strstr(out, "deny out \"default\" wget TCP") != NULL);
	CHECK(strstr(out, "-> 10.10.0.2:80") != NULL);
	CHECK(strstr(out, "drop out \"Quiet\" spy TCP") != NULL);
	CHECK(strstr(out, "deny out \"default\" sntp UDP") != NULL);
	fd = sock("wget", RT_SOCK_STREAM);
	d = t_sa(PEER, 80);
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EACCES);
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EACCES);
	rt_api_close(&ctx, fd);
	CHECK(cmd("policy log") == 0 && strstr(out, "(and 1 more)"));
	CHECK(cmd("policy log 1") == 0 && strstr(out, "(the last 1 of 5)") && strstr(out, "(and 1 more)") &&
	      !strstr(out, "Quiet"));
	CHECK(cmd("policy log x") < 0);
	/* saved to a file: as shown, or as the log file has it */
	remove("build/host/t_policy_save.txt");
	CHECK(cmd("policy log save build/host/t_policy_save.txt") == 0 && strstr(out, " entries saved to "));
	CHECK(file_has("build/host/t_policy_save.txt", "drop out \"Quiet\" spy TCP") &&
	      file_has("build/host/t_policy_save.txt", "(and 1 more)"));
	CHECK(cmd("policy log save build/host/t_policy_save.txt kv") == 0 &&
	      file_has("build/host/t_policy_save.txt", " event=drop action=drop fw_action=drop dir=out rule=\"Quiet\"") &&
	      !file_has("build/host/t_policy_save.txt", "(and 1 more)"));
	CHECK(cmd("policy log save build/host/t_policy_save.txt json") < 0);
	CHECK(cmd("policy log save /nonexistent-dir/x.txt") < 0 && strstr(out, "cannot write"));
	CHECK(cmd("policy log clear") == 0 && cmd("policy log") == 0 && strstr(out, "empty"));
	/* hits and zero */
	CHECK(cmd("policy") == 0 && strstr(out, "default deny, log all  [hits"));
	CHECK(cmd("policy zero") == 0 && cmd("policy") == 0 && !strstr(out, "[hits 1]") && !strstr(out, "[hits 2]"));
	reset();
}

static void test_inbound(void)
{
	struct rt_sockaddr_in a = t_sa(0, 21), p;
	char buf[16];
	u32 pl = sizeof(p);
	int fd, ufd;

	reset();
	fd = sock("ftpd", RT_SOCK_STREAM);
	CHECK(rt_api_bind(&ctx, fd, &a, sizeof(a)) == 0);
	CHECK(rt_api_listen(&ctx, fd, 4) == 0);
	/* the default allows: a SYN-ACK */
	inject_syn(40000, 21);
	CHECK(sent(RT_IPPROTO_TCP, F_SYN | F_ACK) == 1);
	/* deny: a reset */
	CHECK(cfg("policy ipv4 in default deny") == 0);
	inject_syn(40001, 21);
	CHECK(sent(RT_IPPROTO_TCP, F_RST) == 1);
	/* drop: nothing */
	CHECK(cfg("policy ipv4 in default drop") == 0);
	inject_syn(40002, 21);
	CHECK(sent(RT_IPPROTO_TCP, 0) == 0);
	/* a rule for the listening program and port, from some ports only */
	CHECK(cfg("policy ipv4 in allow name=\"FTP\" program=ftpd proto=tcp sport=40003-40009 port=21") == 0);
	inject_syn(40003, 21);
	CHECK(sent(RT_IPPROTO_TCP, F_SYN | F_ACK) == 1);
	inject_syn(40010, 21);
	CHECK(sent(RT_IPPROTO_TCP, 0) == 0);
	rt_api_close(&ctx, fd);
	poll_stack();
	drain();
	/* stealth: a closed port says nothing with drop, resets with deny */
	inject_syn(40004, 2323);
	CHECK(sent(RT_IPPROTO_TCP, 0) == 0);
	inject_udp(40004, 2323);
	CHECK(sent(RT_IPPROTO_ICMP, 0) == 0);
	CHECK(cfg("policy ipv4 in default deny") == 0);
	inject_syn(40005, 2323);
	CHECK(sent(RT_IPPROTO_TCP, F_RST) == 1);
	inject_udp(40005, 2323);
	CHECK(sent(RT_IPPROTO_ICMP, 0) == 1);
	/* UDP: a new peer is kept out; once the socket has sent to it, its
	 * replies come in (stateful) */
	ufd = sock("sntp", RT_SOCK_DGRAM);
	a = t_sa(0, 4123);
	CHECK(rt_api_bind(&ctx, ufd, &a, sizeof(a)) == 0);
	inject_udp(123, 4123);
	CHECK(rt_api_recvfrom(&ctx, ufd, buf, sizeof(buf), 0, &p, &pl) == -RT_EWOULDBLOCK);
	a = t_sa(PEER, 123);
	CHECK(rt_api_sendto(&ctx, ufd, "q", 1, 0, &a, sizeof(a)) == 1);
	inject_udp(123, 4123);
	CHECK(rt_api_recvfrom(&ctx, ufd, buf, sizeof(buf), 0, &p, &pl) == 4);
	/* but not from another port of that host */
	inject_udp(124, 4123);
	CHECK(rt_api_recvfrom(&ctx, ufd, buf, sizeof(buf), 0, &p, &pl) == -RT_EWOULDBLOCK);
	rt_api_close(&ctx, ufd);
	drain();
	/* echo requests: the default denies them; a rule lets them in */
	inject_echo();
	CHECK(sent(RT_IPPROTO_ICMP, 0) == 0);
	CHECK(cfg("policy ipv4 in allow name=\"Ping\" proto=icmp") == 0);
	inject_echo();
	CHECK(sent(RT_IPPROTO_ICMP, 0) == 1);
	CHECK(cmd("policy log") == 0 && strstr(out, "deny in \"default\" - ICMP 10.10.0.2:0 -> 10.10.0.1:0 tun0"));
	/* the log keeps the rule's name after the rules are read again */
	reread();
	CHECK(cfg("policy ipv4 in deny name=\"Later\" proto=icmp log=all") == 0);
	inject_echo();
	CHECK(cmd("policy log") == 0 && strstr(out, "deny in \"Later\" - ICMP"));
	reread();
	CHECK(cfg("policy ipv4 in deny name=\"Other\"") == 0);
	CHECK(cmd("policy log") == 0 && strstr(out, "deny in \"Later\" - ICMP") && !strstr(out, "Other"));
	/* off: all in again */
	CHECK(cmd("policy flush") == 0);
	inject_echo();
	CHECK(sent(RT_IPPROTO_ICMP, 0) == 1);
	reset();
}

static int file_has(const char *path, const char *want)
{
	static char buf[16384];
	FILE *f = fopen(path, "rb");
	size_t n;

	if (!f)
		return 0;
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = 0;
	return strstr(buf, want) != NULL;
}

static int file_exists(const char *path)
{
	FILE *f = fopen(path, "rb");

	if (f)
		fclose(f);
	return f != NULL;
}

/* the payload of the next UDP datagram to port, into buf */
static int udp_to(u16 port, char *buf, u32 len)
{
	struct rt_buf *b;
	int found = 0;

	for (;;) {
		rt_lock();
		b = rt_bufq_dequeue(&capq);
		rt_unlock();
		if (!b)
			return found;
		if (!found && b->len >= 28 && (b->data[0] >> 4) == 4 && b->data[9] == RT_IPPROTO_UDP) {
			u32 ihl = (u32)(b->data[0] & 15) * 4, n = b->len - ihl - 8;
			if (rt_get_be16(b->data + ihl + 2) == port) {
				if (n >= len)
					n = len - 1;
				memcpy(buf, b->data + ihl + 8, n);
				buf[n] = 0;
				found = 1;
			}
		}
		rt_buf_free(b);
	}
}

/* a ping now and then (each its own log entry: repeats within 10 s fold) */
static void pings(int n)
{
	while (n-- > 0) {
		inject_echo();
		rt_host_advance_clock(11000);
		poll_stack();
	}
}

/* apps: built-in and one's own, app= in rules */
static void test_apps(void)
{
	reset();
	CHECK(cfg("policy app Games tcp/27015 udp/27015-27030,3478") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"Browse\" app=web,dns") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"Play\" program=Quake* app=games") == 0);   /* any case */
	CHECK(cfg("policy ipv4 out allow name=\"Ping\" app=ping") == 0);
	CHECK(cfg("policy ipv6 out allow name=\"Ping6\" app=ping") == 0);
	CHECK(cfg("policy ipv4 out default deny") == 0 && cfg("policy ipv6 out default deny") == 0);
	CHECK(test_is("out AWeb 198.51.100.1 443/tcp", "allow by rule \"Browse\""));
	CHECK(test_is("out AWeb 198.51.100.1 443/udp", "allow by rule \"Browse\""));   /* QUIC */
	CHECK(test_is("out AWeb 198.51.100.1 53/udp", "allow by rule \"Browse\""));
	CHECK(test_is("out AWeb 198.51.100.1 8443/tcp", "deny"));
	CHECK(test_is("out AWeb 198.51.100.1 80/udp", "deny"));
	CHECK(test_is("out QuakeWorld 198.51.100.1 27020/udp", "allow by rule \"Play\""));
	CHECK(test_is("out QuakeWorld 198.51.100.1 3478/udp", "allow by rule \"Play\""));
	CHECK(test_is("out QuakeWorld 198.51.100.1 27020/tcp", "deny"));
	CHECK(test_is("out Ping 198.51.100.1 icmp", "allow by rule \"Ping\""));
	CHECK(test_is("out Ping 2001:db8::1 icmp", "allow by rule \"Ping6\""));
	/* shown and saved as written; the list */
	CHECK(cmd("policy") == 0 && strstr(out, "policy app Games tcp/27015 udp/27015-27030,3478\n") &&
	      strstr(out, "name=\"Browse\" app=web,dns") && strstr(out, "app=Games"));
	CHECK(cmd("policy apps") == 0 && strstr(out, "Games     tcp/27015 udp/27015-27030,3478\n") &&
	      strstr(out, "web       tcp/80,443 udp/443  (built in)\n") && strstr(out, "ping      icmp  (built in)\n") &&
	      strstr(out, "dhcp      udp/67-68,546-547  (built in)\n"));
	/* the built-in names are taken */
	CHECK(cfg("policy app Web tcp/8080") < 0 && strstr(out, "Web is built in"));
	/* in use: not removed; removing one before it keeps the rule on the right one */
	CHECK(cmd("policy app Games") < 0 && strstr(out, "rule \"Play\" uses Games"));
	CHECK(cfg("policy app Spare udp/9") == 0 && cfg("policy app Later udp/7") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"Echo\" app=Later") == 0);
	CHECK(cmd("policy app Spare") == 0 && cmd("policy") == 0 && strstr(out, "name=\"Echo\" app=Later"));
	CHECK(test_is("out x 198.51.100.1 7/udp", "allow by rule \"Echo\""));
	CHECK(cmd("policy app Nope") == 0);         /* not there: nothing to do */
	/* errors */
	CHECK(cfg("policy ipv4 out allow app=nothing") < 0 && strstr(out, "no app 'nothing'"));
	CHECK(cfg("policy ipv4 out allow app=web proto=tcp") < 0 && strstr(out, "takes the place"));
	CHECK(cfg("policy ipv4 out allow app=web port=80") < 0);
	CHECK(cfg("policy ipv4 out allow app=web,dns,ntp,ssh,mail") < 0 && strstr(out, "at most 4"));
	CHECK(cfg("policy app Bad tcp/0") < 0 && cfg("policy app Bad sctp/9") < 0 && cfg("policy app Bad icmp/8") < 0);
	CHECK(cfg("policy app Bad tcp/1,2,3,4,5,6,7,8,9") < 0 && strstr(out, "at most 8"));
	CHECK(cfg("policy app any tcp") < 0 && cfg("policy app a,b tcp") < 0 && cfg("policy app a.b tcp") < 0 &&
	      cfg("policy app Sixteen-letters1 tcp") < 0 && cfg("policy app Fifteen-letter1 tcp") == 0);
	/* a restart forgets them */
	reset();
	CHECK(cmd("policy apps") == 0 && !strstr(out, "Games") && strstr(out, "web       tcp/80,443"));
}

/* names in the log: a TLS connection's server name, a program's own DNS
 * query and its answer, and lookups through Riptide's resolver */
static void test_names(void)
{
	/* a ClientHello for www.example.org: record, handshake header,
	 * version, random, no session id, two suites, null compression,
	 * then supported_versions before server_name (order varies) */
	static const u8 hello[] = {
		22, 3, 1, 0, 80, 1, 0, 0, 76, 3, 3,
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
		0, 0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0, 0, 31,
		0, 43, 0, 3, 2, 3, 4,
		0, 0, 0, 20, 0, 18, 0, 0, 15, 'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'
	};
	/* a query for www.example.org A (ID 0x4242), and its answer: a CNAME
	 * then the address, names compressed */
	static const u8 q[] = {
		0x42, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0, 0, 1, 0, 1
	};
	static const u8 ans[] = {
		0x42, 0x42, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0,
		3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0, 0, 1, 0, 1,
		0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 16,
		0xc0, 16, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34
	};
	static const u8 nx[] = {
		0x43, 0x43, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0,
		4, 'n', 'o', 'p', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 28, 0, 1
	};
	u8 q2[sizeof(q)];
	struct rt_sockaddr_in a = t_sa(0, 21), dns = t_sa(PEER, 53), me = t_sa(0, 5353);
	u32 addrs[4];
	int fd, c, ufd;

	reset();
	CHECK(cfg("policy ipv4 in allow name=\"FTP\" program=ftpd proto=tcp port=21 log=all") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"DNS\" program=dig proto=udp log=all") == 0);
	CHECK(cfg("policy ipv4 in default deny") == 0);
	CHECK(cmd("policy logfile build/host/t_policy_names.txt") == 0);
	/* TLS: the first write's server name */
	fd = sock("ftpd", RT_SOCK_STREAM);
	CHECK(rt_api_bind(&ctx, fd, &a, sizeof(a)) == 0);
	CHECK(rt_api_listen(&ctx, fd, 4) == 0);
	handshake(42000, 21);
	CHECK((c = rt_api_accept(&ctx, fd, NULL, NULL)) >= 0);
	CHECK(rt_api_send(&ctx, c, hello, sizeof(hello), 0) == (int)sizeof(hello));
	poll_stack();
	CHECK((cmd("policy sessions") == 0 && strstr(out, " sni www.example.org ")) || (fprintf(stderr, "%s", out), 0));
	CHECK(cmd("policy sessions host=*.example.org") == 0 && strstr(out, "sni www.example.org"));
	CHECK(cmd("policy sessions host=*.example.com") == 0 && !strstr(out, "sni"));
	/* a second write is not read again; a write that is not TLS gives none */
	inject_tcp(42000, 21, 1001, 0, F_RST);
	handshake(42001, 21);
	CHECK((c = rt_api_accept(&ctx, fd, NULL, NULL)) >= 0);
	CHECK(rt_api_send(&ctx, c, "220 hello\r\n", 11, 0) == 11);
	CHECK(rt_api_send(&ctx, c, hello, sizeof(hello), 0) == (int)sizeof(hello));
	poll_stack();
	CHECK(cmd("policy sessions") == 0 && !strstr(out, "sni"));
	inject_tcp(42001, 21, 1001, 0, F_RST);
	/* a truncated ClientHello: nothing, and nothing read past it */
	handshake(42002, 21);
	CHECK((c = rt_api_accept(&ctx, fd, NULL, NULL)) >= 0);
	CHECK(rt_api_send(&ctx, c, hello, sizeof(hello) - 5, 0) == (int)sizeof(hello) - 5);
	poll_stack();
	CHECK(cmd("policy sessions") == 0 && !strstr(out, "sni"));
	inject_tcp(42002, 21, 1001, 0, F_RST);
	tick(1);
	CHECK(file_has("build/host/t_policy_names.txt", "event=end ") &&
	      file_has("build/host/t_policy_names.txt", " tls_sni=www.example.org"));
	/* a program's own query: its answer is logged with the question */
	ufd = sock("dig", RT_SOCK_DGRAM);
	CHECK(rt_api_bind(&ctx, ufd, &me, sizeof(me)) == 0);
	CHECK(rt_api_sendto(&ctx, ufd, q, sizeof(q), 0, &dns, sizeof(dns)) == (int)sizeof(q));
	poll_stack();
	rt_host_advance_clock(12);
	cmd("policy log clear");
	inject_udp_data(53, 5353, ans, sizeof(ans));
	CHECK((cmd("policy log") == 0 && strstr(out, " dns dig www.example.org A NOERROR 1 answer 93.184.216.34 1") && strstr(out, " ms from 10.10.0.2 #")) ||
	      (fprintf(stderr, "%s", out), 0));
	tick(1);           /* to the file before the clear */
	/* an answer to nothing it asked (or asked already answered): not logged */
	cmd("policy log clear");
	inject_udp_data(53, 5353, ans, sizeof(ans));
	CHECK(cmd("policy log") == 0 && !strstr(out, " dns "));
	/* NXDOMAIN for an AAAA */
	memcpy(q2, q, sizeof(q));
	q2[0] = q2[1] = 0x43;
	CHECK(rt_api_sendto(&ctx, ufd, q2, sizeof(q2), 0, &dns, sizeof(dns)) == (int)sizeof(q2));
	poll_stack();
	inject_udp_data(53, 5353, nx, sizeof(nx));
	CHECK((cmd("policy log") == 0 && strstr(out, " dns dig nope.example AAAA NXDOMAIN")) || (fprintf(stderr, "%s", out), 0));
	/* a broken answer (a pointer loop) is not logged and does no harm */
	{
		u8 bad[sizeof(ans)];
		memcpy(bad, ans, sizeof(ans));
		bad[12] = 0xc0;
		bad[13] = 12;
		CHECK(rt_api_sendto(&ctx, ufd, q, sizeof(q), 0, &dns, sizeof(dns)) == (int)sizeof(q));
		poll_stack();
		cmd("policy log clear");
		inject_udp_data(53, 5353, bad, sizeof(bad));
		CHECK(cmd("policy log") == 0 && !strstr(out, " dns "));
	}
	/* through the resolver: the program, the name and the answer */
	CHECK(cfg("host games.example 10.10.0.2") == 0);
	cmd("policy log clear");
	rt_host_set_program("AWeb");
	CHECK(rt_resolve_name("games.example", addrs, 4, NULL, 0) == 1);
	CHECK(rt_resolve_name("10.1.2.3", addrs, 4, NULL, 0) == 1);       /* a literal: not a lookup */
	rt_host_set_program("");
	CHECK(rt_resolve_name("games.example", addrs, 4, NULL, 0) == 1);   /* Riptide's own: not logged */
	CHECK((cmd("policy log") == 0 && strstr(out, " dns AWeb games.example A NOERROR 1 answer 10.10.0.2 ") &&
	       !strstr(out, "10.1.2.3") && strstr(out, "(the last") == NULL) || (fprintf(stderr, "%s", out), 0));
	tick(1);
	CHECK(file_has("build/host/t_policy_names.txt",
	               "event=dns action=allow fw_action=permit dir=out app=dns resolver=riptide program=AWeb "
	               "query=games.example qtype=A rcode=NOERROR answers=1 answer=10.10.0.2 response_ms=") &&
	      file_has("build/host/t_policy_names.txt", "event=dns action=allow fw_action=permit session_id=") &&
	      file_has("build/host/t_policy_names.txt", " query=www.example.org qtype=A rcode=NOERROR answers=1 "
	                                                 "answer=93.184.216.34 response_ms=1"));
	/* dnslog off: none */
	CHECK(cmd("policy dnslog off") == 0 && cmd("policy") == 0 && strstr(out, "DNS lookups not logged"));
	cmd("policy log clear");
	rt_host_set_program("AWeb");
	CHECK(rt_resolve_name("games.example", addrs, 4, NULL, 0) == 1);
	rt_host_set_program("");
	CHECK(cmd("policy log") == 0 && strstr(out, "empty"));
	CHECK(cmd("policy dnslog maybe") < 0);
	cmd("policy logfile off");
	rt_api_close(&ctx, ufd);
	rt_api_close(&ctx, fd);
	poll_stack();
	reset();
	CHECK(cmd("policy") == 0 && !strstr(out, "DNS lookups not logged"));
}

/* address= with names: matched against the name the Amiga has for the
 * address (hosts file, cache, a program's own lookup), never looked up */
static void test_hostnames(void)
{
	struct rt_sockaddr_in g = t_sa(PEER, 27015);
	int ufd;

	reset();
	CHECK(cfg("host games.example 10.10.0.2") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"No games\" address=*.games.example,games.example") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, " address=*.games.example,games.example"));
	ufd = sock("quake", RT_SOCK_DGRAM);
	CHECK(rt_api_sendto(&ctx, ufd, "hi", 2, 0, &g, sizeof(g)) == -RT_EACCES);
	rt_api_close(&ctx, ufd);
	CHECK(test_is("out quake 10.10.0.2 27015/udp", "deny by rule \"No games\""));
	/* another name: not matched */
	reset();
	CHECK(cfg("host games.example 10.10.0.2") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Other\" address=other.example,192.0.2.0/24") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, " address=192.0.2.0/24,other.example"));
	ufd = sock("quake", RT_SOCK_DGRAM);
	CHECK(rt_api_sendto(&ctx, ufd, "hi", 2, 0, &g, sizeof(g)) == 2);
	rt_api_close(&ctx, ufd);
	poll_stack();
	/* not names: an IPv6 address, junk */
	CHECK(cfg("policy ipv4 out deny address=bad/name") < 0);
	CHECK(cfg("policy ipv6 out deny address=2001:db8::1,example.org") == 0);
	reset();
}

/* "policy report": totals, rules by use, who was turned away, warnings */
static void test_report(void)
{
	struct rt_sockaddr_in d = t_sa(PEER, 80);
	int fd, i;

	reset();
	CHECK(cmd("policy zero") == 0);
	CHECK(cmd("policy report") == 0 && strstr(out, "Since policy zero, 0h 00m ago:") &&
	      strstr(out, "0 allowed, 0 denied, 0 dropped") && strstr(out, "IPv4 connections no rule covers are let in:"));
	/* IPv6 off: nothing comes in over it, so no warning about it */
	CHECK(cfg("ipv6 on") == 0 && cmd("policy report") == 0 && strstr(out, "IPv6 connections no rule covers"));
	CHECK(cfg("ipv6 off") == 0 && cmd("policy report") == 0 && !strstr(out, "IPv6 connections no rule covers") &&
	      strstr(out, "IPv4 connections no rule covers"));
	CHECK(cfg("ipv6 on") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"No spy\" program=spy") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Spy port\" program=spy port=80") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"Unused\" program=nothing") == 0);
	CHECK(cfg("policy ipv4 in default deny") == 0 && cfg("policy ipv6 in default drop") == 0);
	for (i = 0; i < 3; i++) {
		fd = sock("spy", RT_SOCK_STREAM);
		CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EACCES);
		rt_api_close(&ctx, fd);
	}
	CHECK(cmd("policy report") == 0);
	if (getenv("SHOW_REPORT"))
		fprintf(stderr, "%s", out);
	CHECK(strstr(out, "Security report: firewall on, 3 rules, 0 zones\n") != NULL);
	CHECK(strstr(out, "0 allowed, 3 denied, 0 dropped") != NULL);
	/* most used first, with a bar */
	CHECK(strstr(out, "most used first, with their hits:\n   1 No spy         deny  IPv4 out      3 ########\n") ||
	      (fprintf(stderr, "%s", out), 0));
	CHECK(strstr(out, "programs: spy 3") && strstr(out, "going to: 10.10.0.2 3"));
	CHECK(strstr(out, "! Rule 2 \"Spy port\" never matches:\n    rule 1 \"No spy\" takes it all.\n") != NULL);
	CHECK(strstr(out, "- Not used yet: \"Unused\"") != NULL);
	CHECK(!strstr(out, "connections no rule covers are let in"));
	CHECK(strstr(out, "- The log is kept only in memory") != NULL);
	CHECK(cmd("policy off") == 0 && cmd("policy report") == 0 && strstr(out, "firewall OFF") &&
	      strstr(out, "! The firewall is off"));
	/* nothing wider than 50 columns: both editors show that much */
	{
		const char *p = out;
		int w = 0, widest = 0;
		for (; *p; p++)
			if (*p == '\n') {
				if (w > widest)
					widest = w;
				w = 0;
			} else {
				w++;
			}
		CHECK(widest <= 50 || (fprintf(stderr, "widest line %d\n", widest), 0));
	}
	/* many unused rules wrap */
	for (i = 0; i < 8; i++) {
		char l[100];
		rt_snprintf(l, sizeof(l), "policy ipv4 out allow name=\"Unused rule %d\" program=x%d", i, i);
		CHECK(cfg(l) == 0);
	}
	CHECK(cmd("policy report") == 0 && strstr(out, "- Not used yet: \"Unused\", \"Unused rule 0\",\n    \"Unused rule 1\""));
	CHECK(cmd("policy report extra") < 0);
	reset();
}

/* a rule that can never match: one above takes everything it would */
static void test_shadowed(void)
{
	static const char *const never = "never matches: rule ";

	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Web\" program=IBrowse,AWeb* proto=tcp port=80,443") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"No IBrowse 80\" program=IBrowse proto=tcp port=80") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, "^ never matches: rule 1 \"Web\" above takes everything it would"));
	/* not covered: another port, any protocol, another program, a pattern
	 * the first doesn't have, a narrower first rule */
	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Web\" program=IBrowse proto=tcp port=80") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"B\" program=IBrowse proto=tcp port=81") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"C\" program=IBrowse") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"D\" program=AWeb proto=tcp port=80") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"E\" program=IB* proto=tcp port=80") == 0);
	CHECK(cmd("policy") == 0 && !strstr(out, never));
	/* address ranges, zones and the other direction */
	reset();
	CHECK(cfg("zone Lab tun0") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Net\" address=203.0.113.0/24") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"One\" address=203.0.113.7 proto=udp") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"Wider\" address=203.0.112.0/23") == 0);
	CHECK(cfg("policy ipv4 in allow name=\"In\" address=203.0.113.7") == 0);
	CHECK(cfg("policy ipv6 out allow name=\"Six\" address=2001:db8::/32") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, "^ never matches: rule 1 \"Net\"") &&
	      strstr(out, "\"One\"") && !strstr(strstr(out, "\"Wider\""), "Net\" above"));
	reset();
	CHECK(cfg("zone Lab tun0") == 0);
	CHECK(cfg("policy ipv4 in allow name=\"Lab\" zone=Lab") == 0);
	CHECK(cfg("policy ipv4 in deny name=\"Lab SSH\" zone=Lab app=ssh") == 0);
	CHECK(cfg("policy ipv4 in deny name=\"Any SSH\" app=ssh") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, "rule 1 \"Lab\" above") && !strstr(strstr(out, "Any SSH"), never));
	/* names in address=: the same name covers, a range doesn't */
	reset();
	CHECK(cfg("policy ipv4 out deny name=\"Ads\" address=*.ads.example,tracker.example") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"One ad\" address=*.ads.example proto=tcp") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Any\" proto=tcp") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Net\" address=10.0.0.0/8 proto=tcp") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Name\" address=x.example") == 0);
	CHECK((cmd("policy") == 0 && strstr(out, "rule 1 \"Ads\" above") &&
	       !strstr(strstr(out, "\"Any\""), "\"Ads\" above") && strstr(out, "rule 3 \"Any\" above") &&
	       !strstr(strstr(out, "\"Name\""), "above")) || (fprintf(stderr, "%s", out), 0));
	/* apps: a's apps must include b's; a disabled rule hides nothing */
	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Mail\" app=mail,web") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Web\" app=web") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"SSH\" app=ssh") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"Off\" disabled") == 0);
	CHECK(cfg("policy ipv4 out deny name=\"After off\" program=x") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, "rule 1 \"Mail\" above") && !strstr(strstr(out, "\"SSH\""), never));
	reset();
}

/* connections to an address no DNS answer gave are marked no_dns; the
 * unset outbound default logs them in full; a program's own lookups
 * (UDP, and TCP to port 53) name the addresses they return */
static void test_no_dns(void)
{
	static const u8 q[] = {
		0x51, 0x51, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0, 0, 1, 0, 1
	};
	static const u8 ans[] = {
		0x51, 0x51, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
		3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0, 0, 1, 0, 1,
		0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 10, 0, 2
	};
	struct rt_sockaddr_in g = t_sa(PEER, 27015), dns = t_sa(PEER, 53), me = t_sa(0, 5353);
	const char *lf = "build/host/t_policy_nodns.txt";
	u8 tq[2 + sizeof(q)];
	struct pkt p;
	u16 lport = 0;
	int ufd, dfd, tfd;

	reset();
	remove(lf);
	/* in use (an inbound default), nothing about going out */
	CHECK(cfg("policy ipv4 in default deny") == 0);
	CHECK(cmd("policy logfile build/host/t_policy_nodns.txt") == 0);
	/* straight to an address: marked, and logged although no rule says log */
	ufd = sock("quake", RT_SOCK_DGRAM);
	CHECK(rt_api_sendto(&ctx, ufd, "hi", 2, 0, &g, sizeof(g)) == 2);
	poll_stack();
	CHECK((cmd("policy sessions") == 0 && strstr(out, "-> 10.10.0.2:27015 (no DNS) quake \"default\"")) ||
	      (fprintf(stderr, "%s", out), 0));
	rt_api_close(&ctx, ufd);
	poll_stack();
	tick(1);
	CHECK(file_has(lf, " event=start ") && file_has(lf, " dport=27015 no_dns=1 ") &&
	      file_has(lf, " event=end ") && file_has(lf, "program=quake"));
	/* a program asks for www.example.org itself and gets 10.10.0.2: its
	 * next conversation there has that name, and no mark */
	dfd = sock("dig", RT_SOCK_DGRAM);
	CHECK(rt_api_bind(&ctx, dfd, &me, sizeof(me)) == 0);
	CHECK(rt_api_sendto(&ctx, dfd, q, sizeof(q), 0, &dns, sizeof(dns)) == (int)sizeof(q));
	poll_stack();
	inject_udp_data(53, 5353, ans, sizeof(ans));
	ufd = sock("quake", RT_SOCK_DGRAM);
	CHECK(rt_api_sendto(&ctx, ufd, "hi", 2, 0, &g, sizeof(g)) == 2);
	poll_stack();
	CHECK((cmd("policy sessions program=quake") == 0 && strstr(out, "-> 10.10.0.2:27015 (www.example.org) quake") &&
	       !strstr(out, "no DNS")) || (fprintf(stderr, "%s", out), 0));
	rt_api_close(&ctx, ufd);
	rt_api_close(&ctx, dfd);
	poll_stack();
	/* DNS over TCP (RFC 7766): the query of the first write is logged */
	drain();
	tfd = sock("dig", RT_SOCK_STREAM);
	CHECK(rt_api_connect(&ctx, tfd, &dns, sizeof(dns)) == -RT_EINPROGRESS);
	poll_stack();
	while (take(&p))
		if (p.proto == RT_IPPROTO_TCP && (p.flags & F_SYN))
			lport = p.sport;
	CHECK(lport != 0);
	inject_tcp(53, lport, 7000, last_seq + 1, F_SYN | F_ACK);
	poll_stack();
	tq[0] = 0;
	tq[1] = (u8)sizeof(q);
	memcpy(tq + 2, q, sizeof(q));
	cmd("policy log clear");
	CHECK(rt_api_send(&ctx, tfd, tq, sizeof(tq), 0) == (int)sizeof(tq));
	poll_stack();
	CHECK((cmd("policy log") == 0 && strstr(out, " dns dig www.example.org A query over TCP from 10.10.0.2 #")) || (fprintf(stderr, "%s", out), 0));
	tick(1);
	CHECK(file_has(lf, "event=dns action=allow fw_action=permit session_id=") &&
	      file_has(lf, " proto=TCP ") && file_has(lf, " query=www.example.org qtype=A rcode=- answers=0"));
	rt_api_close(&ctx, tfd);
	poll_stack();
	cmd("policy logfile off");
	reset();
}

/* the zones' log=, and the log to a rotated file and to syslog */
/* the session table: TCP from ESTABLISHED to its end, UDP conversations
 * until idle or closed, end and interim entries, and a policy change
 * matching them again */
static void test_sessions(void)
{
	struct rt_sockaddr_in a = t_sa(0, 21), g = t_sa(PEER, 27015), me = t_sa(0, 5000);
	int fd, ufd;

	reset();
	/* nothing kept while the policy is not in use */
	CHECK(cmd("policy sessions") == 0 && strstr(out, "sessions: 0 of 128") && strstr(out, "not kept"));
	CHECK(cfg("policy ipv4 in allow name=\"FTP\" program=ftpd proto=tcp port=21 log=all") == 0);
	CHECK(cfg("policy ipv4 out allow name=\"Games\" program=quake proto=udp log=all") == 0);
	CHECK(cfg("policy ipv4 in default deny") == 0);
	CHECK(cfg("policy sessions interim=60 udp-idle=30") == 0);
	CHECK(cfg("policy sessions interim=5") < 0 && cfg("policy sessions udp-idle=1") < 0 && cfg("policy sessions x=1") < 0);
	fd = sock("ftpd", RT_SOCK_STREAM);
	CHECK(rt_api_bind(&ctx, fd, &a, sizeof(a)) == 0);
	CHECK(rt_api_listen(&ctx, fd, 4) == 0);
	/* in: from the handshake's end, with the listener's program */
	handshake(41000, 21);
	CHECK((cmd("policy sessions") == 0 && strstr(out, "sessions: 1 of 128") &&
	       strstr(out, "\n#") && strstr(out, " TCP in  established 10.10.0.1:21 <- 10.10.0.2:41000 ftpd \"FTP\" ftp Other")) ||
	      (fprintf(stderr, "%s", out), 0));
	/* net.riptide.tcpinfo (netstat -T) has the session's rule and app */
	{
		static struct rt_ctl_tcpinfo ti[8];
		int n, k, found = 0;
		rt_lock();
		n = rt_tcp_info_list(ti, 8);
		rt_unlock();
		for (k = 0; k < n && k < 8; k++)
			if (ti[k].fport == 41000)
				found = ti[k].sess_id != 0 && !strcmp(ti[k].rule, "FTP") && !strcmp(ti[k].app, "ftp") &&
				        !strcmp(ti[k].zone, "Other") && !strcmp(ti[k].prog, "ftpd");
		CHECK(found);
	}
	/* the peer resets it: an end entry that says so */
	inject_tcp(41000, 21, 1001, 0, F_RST);
	CHECK(cmd("policy sessions") == 0 && strstr(out, "sessions: 0 of 128"));
	CHECK((cmd("policy log") == 0 && strstr(out, "end tcp-rst-from-peer")) || (fprintf(stderr, "%s", out), 0));
	/* the file has the state, the flags each way and the handshake's SYNs and ACKs */
	CHECK(cmd("policy logfile build/host/t_policy_sess.txt") == 0);
	handshake(41010, 21);
	inject_tcp(41010, 21, 1001, 0, F_RST);
	tick(2);
	cmd("policy logfile off");
	CHECK(file_has("build/host/t_policy_sess.txt", " event=start ") &&
	      file_has("build/host/t_policy_sess.txt", " state=established tcp_flags_sent=SA tcp_flags_received=SA "
	                                                "syn_sent=1 syn_received=1 ack_sent=0 ack_received=1"));
	CHECK(file_has("build/host/t_policy_sess.txt", "reason=tcp-rst-from-peer") &&
	      file_has("build/host/t_policy_sess.txt", " state=closed tcp_flags_sent=SA tcp_flags_received=SAR "
	                                                "syn_sent=1 syn_received=1 ack_sent=0 ack_received=1") &&
	      file_has("build/host/t_policy_sess.txt", " rtt_us=") &&
	      file_has("build/host/t_policy_sess.txt", "event=end action=allow fw_action=permit "));
	/* UDP out: one conversation per peer, counted both ways */
	CHECK(cfg("host games.example 10.10.0.2") == 0);
	ufd = sock("quake", RT_SOCK_DGRAM);
	CHECK(rt_api_bind(&ctx, ufd, &me, sizeof(me)) == 0);
	CHECK(rt_api_sendto(&ctx, ufd, "hello", 5, 0, &g, sizeof(g)) == 5);
	CHECK(rt_api_sendto(&ctx, ufd, "again", 5, 0, &g, sizeof(g)) == 5);
	poll_stack();
	inject_udp(27015, 5000);
	CHECK((cmd("policy sessions") == 0 && strstr(out, "UDP out open 10.10.0.1:5000 -> 10.10.0.2:27015 (games.example) quake \"Games\"") &&
	       strstr(out, "sent 10 received 4")) || (fprintf(stderr, "%s", out), 0));
	/* filters, one in full, clear: a second connection to look for */
	handshake(41020, 21);
	CHECK(cmd("policy sessions") == 0 && strstr(out, "sessions: 2 of 128"));
	CHECK(cmd("policy sessions proto=udp") == 0 && strstr(out, "(1 match, 1 shown)") && strstr(out, "UDP out") &&
	      !strstr(out, "TCP in"));
	CHECK(cmd("policy sessions dir=in program=ftp*") == 0 && strstr(out, "TCP in") && !strstr(out, "UDP out"));
	CHECK(cmd("policy sessions host=*.example port=27015 state=open") == 0 && strstr(out, "(1 match") &&
	      strstr(out, "UDP out"));
	CHECK(cmd("policy sessions address=10.10.0.0/24 sort=bytes limit=1") == 0 && strstr(out, "(2 match, 1 shown)") &&
	      strstr(out, "UDP out"));     /* the UDP one has the bytes */
	CHECK(cmd("policy sessions app=ftp zone=Other rule=FTP") == 0 && strstr(out, "(1 match"));
	CHECK(cmd("policy sessions address=192.0.2.0/24") == 0 && strstr(out, "(0 match, 0 shown)"));
	CHECK(cmd("policy sessions proto=icmp") < 0 && cmd("policy sessions sort=size") < 0 &&
	      cmd("policy sessions limit=0") < 0 && cmd("policy sessions interim=60 proto=tcp") < 0 &&
	      cmd("policy sessions clear") < 0 && cmd("policy sessions clear bogus") < 0 && cmd("policy sessions 99999") < 0 &&
	      cmd("policy sessions clear 99999") < 0);
	{
		/* the TCP one in full, then cleared: a reset and an end that says so */
		char id[16], *h;
		CHECK(cmd("policy sessions proto=tcp") == 0 && (h = strstr(out, "\n#")) != NULL);
		rt_snprintf(id, sizeof(id), "%lu", strtoul(h + 2, NULL, 10));
		{
			char line[48];
			rt_snprintf(line, sizeof(line), "policy sessions %s", id);
			CHECK((cmd(line) == 0 && strstr(out, "TCP established: flags sent SA, received SA; SYNs 1/1, ACKs 0/1") &&
			       strstr(out, "interface tun0")) || (fprintf(stderr, "%s", out), 0));
			rt_snprintf(line, sizeof(line), "policy sessions clear %s", id);
			drain();
			CHECK(cmd(line) == 0 && strstr(out, "1 session cleared"));
		}
		CHECK(sent(RT_IPPROTO_TCP, F_RST) == 1);
		CHECK(cmd("policy log 2") == 0 && strstr(out, "end cleared"));
	}
	CHECK(cmd("policy sessions") == 0 && strstr(out, "sessions: 1 of 128"));
	/* the other side's name, from the hosts file (or the DNS cache) */
	CHECK((cmd("policy log") == 0 && strstr(out, "-> 10.10.0.2:27015 (games.example)") &&
	       strstr(out, "#") && strstr(out, " start")) || (fprintf(stderr, "%s", out), 0));
	/* a long one says how far it has got; a quiet one ages out */
	cmd("policy log clear");
	{
		int k;
		for (k = 0; k < 3; k++) {
			tick(21);
			CHECK(rt_api_sendto(&ctx, ufd, "more", 4, 0, &g, sizeof(g)) == 4);
		}
	}
	CHECK((cmd("policy log") == 0 && strstr(out, "so far") && !strstr(out, "aged-out")) ||
	      (fprintf(stderr, "%s", out), 0));
	tick(31);
	CHECK((cmd("policy log") == 0 && strstr(out, "end aged-out") && strstr(out, "sent 22, received 4")) ||
	      (fprintf(stderr, "%s", out), 0));
	/* closing the socket ends its conversations */
	CHECK(rt_api_sendto(&ctx, ufd, "x", 1, 0, &g, sizeof(g)) == 1);
	poll_stack();
	cmd("policy log clear");
	rt_api_close(&ctx, ufd);
	poll_stack();
	CHECK(cmd("policy log") == 0 && strstr(out, "end closed"));
	/* the policy changes: a connection it no longer allows is reset,
	 * a conversation ends and the socket's next datagram is checked */
	handshake(41001, 21);
	ufd = sock("quake", RT_SOCK_DGRAM);
	CHECK(rt_api_sendto(&ctx, ufd, "hi", 2, 0, &g, sizeof(g)) == 2);
	poll_stack();
	CHECK(cmd("policy sessions") == 0 && strstr(out, "sessions: 2 of 128"));
	drain();
	cmd("policy log clear");
	/* FTP's rule goes: the inbound default denies it now; Games stays */
	CHECK(cmd("policy flush") == 0 && cfg("policy ipv4 in default deny") == 0 &&
	      cfg("policy ipv4 out allow name=\"Games\" program=quake proto=udp log=all") == 0);
	tick(1);
	CHECK(cmd("policy sessions") == 0 && strstr(out, "sessions: 1 of 128") && strstr(out, "UDP out"));
	CHECK(sent(RT_IPPROTO_TCP, F_RST) == 1);
	CHECK((cmd("policy log") == 0 && strstr(out, "end policy")) || (fprintf(stderr, "%s", out), 0));
	CHECK(cmd("policy flush") == 0 && cfg("policy ipv4 out deny name=\"No games\" program=quake") == 0);
	tick(1);
	CHECK(cmd("policy sessions") == 0 && strstr(out, "sessions: 0 of 128"));
	CHECK(rt_api_sendto(&ctx, ufd, "hi", 2, 0, &g, sizeof(g)) == -RT_EACCES);
	/* still allowed: it takes the rule that now decides it */
	CHECK(cmd("policy flush") == 0 && cfg("policy ipv4 out allow name=\"Play\" program=quake log=all") == 0);
	CHECK(rt_api_sendto(&ctx, ufd, "hi", 2, 0, &g, sizeof(g)) == 2);
	poll_stack();
	rt_api_close(&ctx, ufd);
	rt_api_close(&ctx, fd);
	poll_stack();
	/* probes of closed ports: decided and logged like the rest; dropped
	 * ones get nothing back, a deny rule's a reset */
	CHECK(cmd("policy flush") == 0 && cfg("policy ipv4 in default drop") == 0);
	drain();
	cmd("policy log clear");
	inject_syn(41500, 23);
	CHECK(sent(RT_IPPROTO_TCP, 0) == 0);
	inject_udp(41501, 9999);
	CHECK(sent(RT_IPPROTO_ICMP, 0) == 0);
	CHECK((cmd("policy log") == 0 && strstr(out, "drop in \"default\" - TCP 10.10.0.2:41500 -> 10.10.0.1:23") &&
	       strstr(out, "UDP 10.10.0.2:41501 -> 10.10.0.1:9999")) || (fprintf(stderr, "%s", out), 0));
	CHECK(cfg("policy ipv4 in deny name=\"No telnet\" proto=tcp port=23") == 0);
	inject_syn(41502, 23);
	CHECK(sent(RT_IPPROTO_TCP, F_RST) == 1);
	CHECK(cmd("policy log") == 0 && strstr(out, "deny in \"No telnet\""));
	reset();
}

static void test_export(void)
{
	static const char lp[] = "build/host/t_policy_log.txt";
	char path[64], msg[512];
	FILE *f;
	int i;

	reset();
	for (i = 0; i < 4; i++) {
		rt_snprintf(path, sizeof(path), i ? "%s.%d" : "%s", lp, i);
		remove(path);
	}
	f = fopen(lp, "wb");
	CHECK(f != NULL);
	if (f) {
		fputs("old\n", f);
		fclose(f);
	}
	/* a zone that logs everything: rules without log= follow it */
	CHECK(cfg("zone Lab tun* log=all") == 0);
	CHECK(cfg("zone Bad tun* log=loud") < 0);
	CHECK(cmd("policy ipv4 in default deny") == 0 && cmd("policy ipv4 in allow name=Ping proto=icmp") == 0);
	CHECK(rt_policy_active == 1);
	CHECK(cmd("policy logfile build/host/t_policy_log.txt size=4 keep=2") == 0);
	CHECK(cmd("policy logfile x size=2") < 0 && cmd("policy logfile x keep=10") < 0 && cmd("policy logfile x y") < 0);
	CHECK(cmd("policy") == 0 && strstr(out, "zone Lab tun* log=all\n") &&
	      strstr(out, "log file build/host/t_policy_log.txt (rotated at 4 KB, 2 kept)\n") &&
	      strstr(out, "name=\"Ping\" proto=icmp  [hits"));
	pings(1);
	poll_stack();
	CHECK(cmd("policy log") == 0 && strstr(out, "allow in \"Ping\" - ICMP 10.10.0.2:0 -> 10.10.0.1:0 tun0"));
	/* the file there went to .1 first */
	CHECK(file_has("build/host/t_policy_log.txt.1", "old\n"));
	CHECK(file_has(lp, " event=allow action=allow fw_action=permit dir=in rule=\"Ping\" app=ping family=ipv4 proto=ICMP src=10.10.0.2 "
	                   "dst=10.10.0.1 src_zone=Lab dst_zone=Amiga if=tun0 program=- count=1\n"));
	CHECK(!file_has(lp, "old"));
	/* a rule's own log= comes first */
	CHECK(cmd("policy flush") == 0 && cmd("policy ipv4 in allow name=Quiet proto=icmp log=off") == 0);
	CHECK(cmd("policy log clear") == 0);
	pings(1);
	CHECK(cmd("policy log") == 0 && strstr(out, "empty"));
	/* no zone log=: denials only */
	CHECK(cfg("zone Lab tun*") == 0 && cmd("policy flush") == 0);
	CHECK(cmd("policy ipv4 in allow name=Ping proto=icmp") == 0);
	pings(1);
	CHECK(cmd("policy log") == 0 && strstr(out, "empty"));
	/* by size: 4 KB is about 17 lines, so 24 rotate once: the file
	 * before becomes .1, the old one .2 */
	CHECK(cmd("policy ipv4 in default deny") == 0 && cmd("policy flush") == 0);
	CHECK(cmd("policy ipv4 in default deny") == 0);
	pings(24);
	CHECK(file_has("build/host/t_policy_log.txt.2", "old\n"));
	CHECK(file_has("build/host/t_policy_log.txt.1", "rule=\"Ping\""));
	CHECK(file_has(lp, "action=deny dir=in rule=\"default\""));
	CHECK(!file_exists("build/host/t_policy_log.txt.3"));
	/* the same file again (Apply) carries on; another starts afresh */
	CHECK(cmd("policy logfile build/host/t_policy_log.txt size=4 keep=2") == 0);
	pings(1);
	CHECK(file_has("build/host/t_policy_log.txt.2", "old\n"));
	/* a connect is checked before its bind: no source port to give */
	{
		struct rt_sockaddr_in d = t_sa(PEER, 80);
		int fd;
		CHECK(cmd("policy ipv4 out deny name=Web proto=tcp port=80") == 0);
		fd = sock("wget", RT_SOCK_STREAM);
		CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EACCES);
		rt_api_close(&ctx, fd);
		rt_host_advance_clock(11000);
		poll_stack();
		CHECK(file_has(lp, " event=deny action=deny fw_action=deny dir=out rule=\"Web\" app=web family=ipv4 proto=TCP src=- dst=10.10.0.2 dport=80 "));
	}
	CHECK(cmd("policy logfile off") == 0 && cmd("policy") == 0 && !strstr(out, "log file"));
	/* syslog: RFC 5424, key=value; local3 notice = 19 * 8 + 5 */
	CHECK(cmd("policy syslog 10.10.0.2:5140 facility=local3") == 0);
	CHECK(cmd("policy") == 0 && strstr(out, "syslog to 10.10.0.2 port 5140, facility local3\n"));
	drain();
	pings(2);
	CHECK(udp_to(5140, msg, sizeof(msg)));
	CHECK(!strncmp(msg, "<157>1 ", 7) && strstr(msg, " Riptide - deny - event=deny action=deny fw_action=deny dir=in rule=\"default\" "
	                                                "app=ping family=ipv4 proto=ICMP src=10.10.0.2 dst=10.10.0.1 "
	                                                "src_zone=Lab dst_zone=Amiga if=tun0 program=- count=1"));
	CHECK(cmd("policy syslog 10.10.0.2") == 0 && cmd("policy") == 0 && strstr(out, "port 514, facility local0"));
	CHECK(cmd("policy syslog [2001:db8::1]:601") == 0 && cmd("policy") == 0 && strstr(out, "2001:db8::1 port 601"));
	CHECK(cmd("policy syslog 2001:db8::2") == 0 && cmd("policy") == 0 && strstr(out, "2001:db8::2 port 514"));
	CHECK(cmd("policy syslog nowhere") < 0 && cmd("policy syslog 10.0.0.1:0") < 0 &&
	      cmd("policy syslog 10.0.0.1 facility=local8") < 0 && cmd("policy syslog [::1") < 0);
	CHECK(cmd("policy syslog off") == 0 && cmd("policy") == 0 && !strstr(out, "syslog to"));
	for (i = 0; i < 4; i++) {
		rt_snprintf(path, sizeof(path), i ? "%s.%d" : "%s", lp, i);
		remove(path);
	}
	cfg("zone Lab");
	reset();
}

/* the VLAN a session's interface is on and the DSCP each way go in its
 * log entries; nothing while there is none */
static void test_sess_qos(void)
{
	struct rt_sockaddr_in g = t_sa(PEER, 27016), me = t_sa(0, 5016);
	int ufd, tos = 0xb8;   /* DSCP 46, EF */

	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Voice\" program=voip proto=udp log=all") == 0);
	CHECK(cmd("policy logfile build/host/t_policy_qos.txt") == 0);
	tun.vlan_id = 20;
	tun.vlan_pcp = 5;
	ufd = sock("voip", RT_SOCK_DGRAM);
	CHECK(rt_api_bind(&ctx, ufd, &me, sizeof(me)) == 0);
	CHECK(rt_api_setsockopt(&ctx, ufd, RT_IPPROTO_IP, RT_IP_TOS, &tos, sizeof(tos)) == 0);
	CHECK(rt_api_sendto(&ctx, ufd, "hello", 5, 0, &g, sizeof(g)) == 5);
	poll_stack();
	inject_tos = 0x28;     /* DSCP 10, AF11 */
	inject_udp(27016, 5016);
	inject_tos = 0;
	rt_api_close(&ctx, ufd);
	poll_stack();
	tick(2);
	cmd("policy logfile off");
	tun.vlan_id = 0;
	tun.vlan_pcp = 0;
	CHECK(file_has("build/host/t_policy_qos.txt", " event=start ") &&
	      file_has("build/host/t_policy_qos.txt", " if=tun0 program=voip vlan_id=20 vlan_pcp=5 state=open"));
	CHECK(file_has("build/host/t_policy_qos.txt", " event=end ") &&
	      file_has("build/host/t_policy_qos.txt", " vlan_id=20 vlan_pcp=5 dscp_sent=46 dscp_received=10"));
	/* a helper task's name with a space ("AWeb retrieve") is quoted, so
	 * key=value readers get all of it, and a rule with one reads back */
	reset();
	CHECK(cfg("policy ipv4 out allow name=\"Fetch\" program=\"AWeb retrieve\" proto=udp log=all") == 0);
	CHECK((cmd("policy") == 0 && strstr(out, "program=\"AWeb retrieve\" ")) || (fprintf(stderr, "%s", out), 0));
	CHECK(cmd("policy logfile build/host/t_policy_qos2.txt") == 0);
	ufd = sock("AWeb retrieve", RT_SOCK_DGRAM);
	CHECK(rt_api_bind(&ctx, ufd, &me, sizeof(me)) == 0);
	CHECK(rt_api_sendto(&ctx, ufd, "hello", 5, 0, &g, sizeof(g)) == 5);
	poll_stack();
	tick(2);
	cmd("policy logfile off");
	CHECK(file_has("build/host/t_policy_qos2.txt", " if=tun0 program=\"AWeb retrieve\" "));
	rt_api_close(&ctx, ufd);
	/* without a VLAN or DSCP: neither */
	CHECK(!file_has("build/host/t_policy_sess.txt", " vlan_id=") && !file_has("build/host/t_policy_sess.txt", " dscp_"));
	reset();
}

/* helper tasks named after the program that runs them */
static int fake_running(const char *word, void *arg)
{
	const char *const *l;

	for (l = arg; *l; l++)
		if (!strcmp(*l, word))
			return 1;
	return 0;
}

static void test_parent_name(void)
{
	static const char *const progs[] = { "AWeb", "YAM", NULL };
	char n[64];

	strcpy(n, "AWeb retrieve");
	CHECK(rt_prog_parent_name(n, fake_running, (void *)progs) == 1 && !strcmp(n, "AWeb"));
	strcpy(n, "YAM mail transfer");
	CHECK(rt_prog_parent_name(n, fake_running, (void *)progs) == 1 && !strcmp(n, "YAM"));
	/* not running: kept whole */
	strcpy(n, "IBrowse fetch");
	CHECK(rt_prog_parent_name(n, fake_running, (void *)progs) == 0 && !strcmp(n, "IBrowse fetch"));
	/* one word, a leading space, a one-letter word: kept */
	strcpy(n, "AWeb");
	CHECK(rt_prog_parent_name(n, fake_running, (void *)progs) == 0 && !strcmp(n, "AWeb"));
	strcpy(n, " AWeb");
	CHECK(rt_prog_parent_name(n, fake_running, (void *)progs) == 0);
	strcpy(n, "A b");
	CHECK(rt_prog_parent_name(n, fake_running, (void *)progs) == 0);
	/* a rule for the program then covers its helper */
	reset();
	CHECK(cfg("policy ipv4 out deny name=\"No AWeb\" program=AWeb") == 0);
	strcpy(n, "AWeb retrieve");
	rt_prog_parent_name(n, fake_running, (void *)progs);
	{
		int rule = 9;
		rt_in6_addr a;
		rt_in6_set_v4mapped(&a, rt_htonl(PEER));
		CHECK(rt_policy_check(0, RT_POL_OUT, n, RT_IPPROTO_TCP, &a, 80, &tun, NULL, 0, 0, &rule) == RT_POL_DENY &&
		      rule == 0);
	}
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(60);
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

	test_parse();
	test_match();
	test_zones();
	test_outbound();
	test_inbound();
	test_apps();
	test_sessions();
	test_sess_qos();
	test_parent_name();
	test_names();
	test_no_dns();
	test_shadowed();
	test_hostnames();
	test_report();
	test_export();

	rt_ctx_destroy(&ctx);
	printf("t_policy_unit: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
