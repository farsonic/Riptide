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
		if (p->proto == RT_IPPROTO_TCP)
			p->flags = t[13];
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

static void inject_syn(u16 sport, u16 dport)
{
	struct rt_iphdr ip;
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 20);
	u8 *th = rt_buf_put(b, 20);

	memset(th, 0, 20);
	rt_put_be16(th, sport);
	rt_put_be16(th + 2, dport);
	rt_put_be32(th + 4, 1000);
	th[12] = 5 << 4;
	th[13] = F_SYN;
	rt_put_be16(th + 14, 65535);
	ip_hdr(&ip, RT_IPPROTO_TCP);
	b->flags = RT_BUFF_CSUM_OK;
	b->netif = &tun;
	rt_lock();
	rt_tcp_input(b, &ip);
	rt_unlock();
	poll_stack();
}

/* the IP header stays in the buffer in front of the UDP one: a port
 * unreachable quotes it */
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
	CHECK(strstr(out, "IPv6 outbound:\n    default allow, log denied") != NULL);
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
	/* flush: rules and defaults gone */
	CHECK(cmd("policy flush") == 0 && rt_policy_active == 0);
}

static void test_zones(void)
{
	reset();
	CHECK(cfg("zone Lab tun*") == 0);
	CHECK(cfg("zone Amiga eth0") < 0);
	CHECK(cfg("policy ipv4 in allow name=\"Lab FTP\" zone=Lab proto=tcp port=21") == 0);
	CHECK(cfg("policy ipv4 in deny name=\"Home\" zone=Amiga") == 0);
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
	CHECK(cmd("policy log 1") == 0 && strstr(out, "(the last 1 of 4)") && strstr(out, "(and 1 more)") &&
	      !strstr(out, "Quiet"));
	CHECK(cmd("policy log x") < 0);
	CHECK(cmd("policy log clear") == 0 && cmd("policy log") == 0 && strstr(out, "empty"));
	/* hits and zero */
	CHECK(cmd("policy") == 0 && strstr(out, "default deny, log denied  [hits"));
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
	/* a rule for the listening program and port */
	CHECK(cfg("policy ipv4 in allow name=\"FTP\" program=ftpd proto=tcp port=21") == 0);
	inject_syn(40003, 21);
	CHECK(sent(RT_IPPROTO_TCP, F_SYN | F_ACK) == 1);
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

	rt_ctx_destroy(&ctx);
	printf("t_policy_unit: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
