/*
 * Riptide - the security policy, a host firewall (see include/rt/rt_policy.h
 * and docs/PLANS.md): rules, zones, the checks the socket layer, TCP, UDP
 * and ICMP call, the log ring and the "policy"/"zone" commands.
 *
 * Rules are kept as parsed: a flat array in file order, walked top down.
 * For a few dozen rules that is far below the cost of the packet, and it
 * only happens when a connection or a new peer starts, never per packet.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "infra.h"
#include "sock_internal.h"
#include "rt/rt_policy.h"
#include "rt/rt_netsvc.h"

#define POL_MAXADDRS 8
#define POL_MAXPORTS 8
#define POL_LOGN     512        /* log entries (about 56 KB, allocated on first use) */
#define POL_LOGRATE  50         /* new log entries a second at most */

struct pol_range { rt_in6_addr lo, hi; };
struct pol_ports { u16 lo, hi; };

struct pol_rule {
	char name[32];
	char program[48];           /* "a,b*,c?" ("" = any) */
	u8  v6;
	u8  dir;
	u8  action;
	u8  log;
	u8  proto;                  /* 0 any, RT_IPPROTO_TCP/UDP/ICMP (ICMPv6 for v6) */
	u8  disabled;
	s8  zone;                   /* -1 any */
	u8  naddr, nport;
	struct pol_range addr[POL_MAXADDRS];
	struct pol_ports port[POL_MAXPORTS];
	u32 hits, last;             /* last: wall clock seconds (0 = never) */
};

struct pol_default {
	u8  action, log;
	u32 hits, last;
};

struct pol_zone {
	char name[16];
	char ifs[64];               /* "eth0,eth0.20" */
};

struct pol_log {
	u32 time;                   /* wall clock seconds, or ms since start if the clock is unset */
	u8  wall;                   /* time is the wall clock */
	u16 repeat;                 /* how many more like it folded in */
	s8  rule;                   /* -1 default */
	u8  action, dir, v6, proto;
	char prog[16];
	char rule_name[24];         /* the rule as it was called then */
	char ifname[8];
	rt_in6_addr laddr, raddr;
	u16 lport, rport;
};

int rt_policy_active;
static int pol_on = 1;
static struct pol_rule rules[RT_POL_MAXRULES];
static int nrules;
static struct pol_default defs[2][2];       /* [v6][dir] */
static struct pol_zone zones[RT_POL_MAXZONES];
static int nzones;

static struct pol_log *plog;
static u32 plog_head, plog_count;           /* next slot, entries kept */
static u32 plog_rate_sec, plog_rate_n, plog_suppressed;

static void update_active(void)
{
	int v, d;

	rt_policy_active = 0;
	if (!pol_on)
		return;
	if (nrules) {
		rt_policy_active = 1;
		return;
	}
	for (v = 0; v < 2; v++)
		for (d = 0; d < 2; d++)
			if (defs[v][d].action != RT_POL_ALLOW || defs[v][d].log == RT_POL_LOG_ALL)
				rt_policy_active = 1;
}

static void defaults(void)
{
	memset(defs, 0, sizeof(defs));     /* everything allowed, denials logged */
	defs[0][0].log = defs[0][1].log = defs[1][0].log = defs[1][1].log = RT_POL_LOG_DENIED;
}

/* ---- matching ---- */

/* the file name part of a command ("Work:Net/AmiFTP" -> "AmiFTP") */
static const char *base_name(const char *s)
{
	const char *p = s;

	for (; *s; s++)
		if (*s == ':' || *s == '/')
			p = s + 1;
	return p;
}

/* * and ?, case-insensitive */
static int glob(const char *p, const char *s)
{
	for (; *p; p++, s++) {
		if (*p == '*') {
			while (p[1] == '*')
				p++;
			if (!p[1])
				return 1;
			for (; *s; s++)
				if (glob(p + 1, s))
					return 1;
			return 0;
		}
		if (!*s || (*p != '?' && (*p | 0x20) != (*s | 0x20)))
			return 0;
	}
	return !*s;
}

static int prog_match(const char *list, const char *prog)
{
	char item[48];
	const char *s = list;
	u32 n;

	if (!list[0])
		return 1;
	if (!prog || !prog[0])
		return 0;
	prog = base_name(prog);
	while (*s) {
		for (n = 0; *s && *s != ','; s++)
			if (n + 1 < sizeof(item))
				item[n++] = *s;
		item[n] = 0;
		if (*s == ',')
			s++;
		if (n && glob(item, prog))
			return 1;
	}
	return 0;
}

static int addr_match(const struct pol_rule *r, const rt_in6_addr *a)
{
	int i;

	if (!r->naddr)
		return 1;
	for (i = 0; i < r->naddr; i++)
		if (memcmp(a->b, r->addr[i].lo.b, 16) >= 0 && memcmp(a->b, r->addr[i].hi.b, 16) <= 0)
			return 1;
	return 0;
}

static int port_match(const struct pol_rule *r, u16 port)
{
	int i;

	if (!r->nport)
		return 1;
	for (i = 0; i < r->nport; i++)
		if (port >= r->port[i].lo && port <= r->port[i].hi)
			return 1;
	return 0;
}

static int zone_named(const char *name)
{
	int i;

	if (!rt_strcasecmp(name, "Amiga"))
		return 0;
	for (i = 0; i < nzones; i++)
		if (!rt_strcasecmp(zones[i].name, name))
			return i + 1;
	return -1;
}

int rt_policy_zone_of(const struct rt_netif *nif)
{
	char item[RT_IFNAMSIZ + 1];
	const char *s;
	u32 n;
	int i;

	if (!nif)
		return 0;
	for (i = 0; i < nzones; i++)
		for (s = zones[i].ifs; *s;) {
			for (n = 0; *s && *s != ','; s++)
				if (n + 1 < sizeof(item))
					item[n++] = *s;
			item[n] = 0;
			if (*s == ',')
				s++;
			if (n && glob(item, nif->name))
				return i + 1;
		}
	return 0;
}

/* the interface traffic to raddr leaves on (for zones going out) */
static const struct rt_netif *route_if(int v6, const rt_in6_addr *raddr)
{
	if (v6) {
		struct rt_nexthop6 nh;
		return rt_ip6_route(raddr, NULL, &nh) == 0 ? nh.netif : NULL;
	} else {
		struct rt_nexthop nh;
		return rt_ip_route(rt_in6_v4(raddr), &nh) == 0 ? nh.netif : NULL;
	}
}

static u32 now_s(void)
{
	u32 t = rt_wallclock();
	return t ? t : rt_now_ms() / 1000u;
}

/* ---- the log ---- */

static void log_add(int rule, int action, int dir, int v6, u8 proto, const char *prog,
                    const struct rt_netif *nif, const rt_in6_addr *laddr, u16 lport,
                    const rt_in6_addr *raddr, u16 rport)
{
	struct pol_log *e, *last;
	u32 t = now_s();

	if (!plog && !(plog = rt_zalloc(POL_LOGN * sizeof(*plog))))
		return;
	/* the same again within 10 s: counted on the last entry */
	if (plog_count) {
		last = &plog[(plog_head + POL_LOGN - 1) % POL_LOGN];
		if (last->rule == rule && last->action == action && last->dir == dir && last->proto == proto &&
		    rport == last->rport && lport == last->lport && rt_in6_eq(raddr, &last->raddr) &&
		    !strcmp(last->prog, prog ? base_name(prog) : "") && t - last->time < 10 &&
		    last->repeat < 0xffff) {
			last->repeat++;
			return;
		}
	}
	/* a flood cannot fill the machine with logging */
	if (t != plog_rate_sec) {
		plog_rate_sec = t;
		plog_rate_n = 0;
	}
	if (++plog_rate_n > POL_LOGRATE) {
		plog_suppressed++;
		return;
	}
	e = &plog[plog_head];
	memset(e, 0, sizeof(*e));
	e->time = t;
	e->wall = rt_wallclock() != 0;
	e->rule = (s8)rule;
	e->action = (u8)action;
	e->dir = (u8)dir;
	e->v6 = (u8)v6;
	e->proto = proto;
	rt_strlcpy(e->prog, prog ? base_name(prog) : "", sizeof(e->prog));
	rt_strlcpy(e->rule_name, rule >= 0 ? rules[rule].name : "default", sizeof(e->rule_name));
	if (nif)
		rt_strlcpy(e->ifname, nif->name, sizeof(e->ifname));
	if (laddr)
		e->laddr = *laddr;
	e->raddr = *raddr;
	e->lport = lport;
	e->rport = rport;
	plog_head = (plog_head + 1) % POL_LOGN;
	if (plog_count < POL_LOGN)
		plog_count++;
}

/* ---- the check ---- */

int rt_policy_check(int v6, int dir, const char *prog, u8 proto, const rt_in6_addr *raddr, u16 port,
                    const struct rt_netif *nif, const rt_in6_addr *laddr, u16 lport, u16 rport, int *rule)
{
	int i, zone = -1, action, log;
	u32 t;

	if (rule)
		*rule = -1;
	if (!pol_on)
		return RT_POL_ALLOW;
	v6 = v6 ? 1 : 0;
	t = now_s();
	for (i = 0; i < nrules; i++) {
		struct pol_rule *r = &rules[i];
		if (r->disabled || r->v6 != v6 || r->dir != dir)
			continue;
		if (r->proto && r->proto != proto)
			continue;
		if (r->nport && (proto != RT_IPPROTO_TCP && proto != RT_IPPROTO_UDP))
			continue;
		if (!port_match(r, port) || !addr_match(r, raddr) || !prog_match(r->program, prog))
			continue;
		if (r->zone >= 0) {
			if (zone < 0) {
				if (!nif && dir == RT_POL_OUT)
					nif = route_if(v6, raddr);
				zone = rt_policy_zone_of(nif);
			}
			if (r->zone != zone)
				continue;
		}
		r->hits++;
		r->last = t;
		if (rule)
			*rule = i;
		if (r->log == RT_POL_LOG_ALL || (r->log == RT_POL_LOG_DENIED && r->action != RT_POL_ALLOW))
			log_add(i, r->action, dir, v6, proto, prog, nif, laddr, lport, raddr, rport);
		return r->action;
	}
	action = defs[v6][dir].action;
	log = defs[v6][dir].log;
	defs[v6][dir].hits++;
	defs[v6][dir].last = t;
	if (log == RT_POL_LOG_ALL || (log == RT_POL_LOG_DENIED && action != RT_POL_ALLOW))
		log_add(-1, action, dir, v6, proto, prog, nif, laddr, lport, raddr, rport);
	return action;
}

/* traffic that is always allowed: loopback and the Amiga's own addresses */
static int always(int v6, const rt_in6_addr *raddr)
{
	if (v6)
		return rt_in6_is_loopback(raddr) || rt_ip6_is_local(raddr);
	return (rt_ntohl(rt_in6_v4(raddr)) >> 24) == 127 || rt_ip_is_local(rt_in6_v4(raddr));
}

static u8 sock_proto(const struct rt_socket *so, int v6)
{
	if (so->type == RT_SOCK_STREAM)
		return RT_IPPROTO_TCP;
	if (so->type == RT_SOCK_DGRAM)
		return RT_IPPROTO_UDP;
	return (u8)(so->protocol ? so->protocol : v6 ? RT_IPPROTO_ICMPV6 : RT_IPPROTO_ICMP);
}

int rt_policy_sock_out(struct rt_socket *so, const rt_in6_addr *raddr, u16 rport)
{
	int v6, a;

	if (!rt_policy_active || !so || !so->prog[0])
		return 0;
	v6 = !rt_in6_is_v4mapped(raddr);
	if (rt_in6_is_unspec(raddr) || always(v6, raddr))
		return 0;
	/* the destination last allowed: no second look */
	if (so->pol_out_ok && so->pol_port == rport && rt_in6_eq(&so->pol_peer, raddr))
		return 0;
	a = rt_policy_check(v6, RT_POL_OUT, so->prog, sock_proto(so, v6), raddr, rport, NULL, NULL, 0, rport,
	                    NULL);
	if (a == RT_POL_ALLOW) {
		so->pol_peer = *raddr;
		so->pol_port = rport;
		so->pol_out_ok = 1;
		return 0;
	}
	return a == RT_POL_DROP && so->type == RT_SOCK_STREAM ? -RT_ETIMEDOUT : -RT_EACCES;
}

int rt_policy_sock_in(struct rt_socket *so, const rt_in6_addr *raddr, u16 rport, const rt_in6_addr *laddr,
                      u16 lport, const struct rt_netif *nif)
{
	int v6, a;

	if (!rt_policy_active || (so && !so->prog[0]))
		return RT_POL_ALLOW;
	if (nif && (nif->flags & RT_IFF_LOOPBACK))
		return RT_POL_ALLOW;
	v6 = !rt_in6_is_v4mapped(raddr);
	if (always(v6, raddr))
		return RT_POL_ALLOW;
	if (so) {
		/* a reply to what this socket sent, or the peer let in last */
		if ((so->pol_out_ok && so->pol_port == rport && rt_in6_eq(&so->pol_peer, raddr)) ||
		    (so->pol_in_ok && so->pol_in_port == rport && rt_in6_eq(&so->pol_in_peer, raddr)))
			return RT_POL_ALLOW;
	}
	a = rt_policy_check(v6, RT_POL_IN, so ? so->prog : NULL,
	                    so ? sock_proto(so, v6) : (u8)(v6 ? RT_IPPROTO_ICMPV6 : RT_IPPROTO_ICMP),
	                    raddr, lport, nif, laddr, lport, rport, NULL);
	if (a == RT_POL_ALLOW && so && so->type != RT_SOCK_STREAM) {
		so->pol_in_peer = *raddr;
		so->pol_in_port = rport;
		so->pol_in_ok = 1;
	}
	return a;
}

int rt_policy_stealth(int v6)
{
	return rt_policy_active && defs[v6 ? 1 : 0][RT_POL_IN].action == RT_POL_DROP;
}

/* ---- parsing ---- */

static int parse_addr(int v6, const char *s, rt_in6_addr *a)
{
	u32 v4;

	if (v6)
		return rt_inet6_pton(s, a) == 0 && !rt_in6_is_v4mapped(a) ? 0 : -1;
	if (rt_parse_ipv4(s, &v4) < 0)
		return -1;
	rt_in6_set_v4mapped(a, v4);
	return 0;
}

static int parse_range(int v6, const char *item, struct pol_range *r)
{
	char buf[64];
	char *p;
	const char *e;
	unsigned long bits;
	int i, total;

	if (strlen(item) >= sizeof(buf))
		return -1;
	rt_strlcpy(buf, item, sizeof(buf));
	if ((p = strchr(buf, '/')) != NULL) {
		*p++ = 0;
		bits = rt_strtoul(p, &e, 10);
		if (*e || e == p || bits > (v6 ? 128u : 32u) || parse_addr(v6, buf, &r->lo) < 0)
			return -1;
		total = (int)bits + (v6 ? 0 : 96);
		r->hi = r->lo;
		for (i = 0; i < 16; i++) {
			int keep = total - i * 8;
			u8 m = keep >= 8 ? 0xff : keep <= 0 ? 0 : (u8)(0xff << (8 - keep));
			r->lo.b[i] &= m;
			r->hi.b[i] = (u8)(r->lo.b[i] | (u8)~m);
		}
		return 0;
	}
	/* a range: "A-B" (IPv6 has no '-' in its addresses) */
	if ((p = strchr(buf, '-')) != NULL) {
		*p++ = 0;
		if (parse_addr(v6, buf, &r->lo) < 0 || parse_addr(v6, p, &r->hi) < 0 ||
		    memcmp(r->lo.b, r->hi.b, 16) > 0)
			return -1;
		return 0;
	}
	if (parse_addr(v6, buf, &r->lo) < 0)
		return -1;
	r->hi = r->lo;
	return 0;
}

static const struct { const char *name; u16 port; } services[] = {
	{ "ftp", 21 }, { "ssh", 22 }, { "telnet", 23 }, { "smtp", 25 }, { "dns", 53 }, { "domain", 53 },
	{ "http", 80 }, { "pop3", 110 }, { "ntp", 123 }, { "imap", 143 }, { "https", 443 },
	{ "submission", 587 }, { "imaps", 993 }, { "pop3s", 995 }, { "irc", 6667 }, { "mdns", 5353 },
};

static int parse_port(const char *s, const char **end, u16 *out)
{
	const char *e;
	unsigned long v;
	u32 i, n;

	v = rt_strtoul(s, &e, 10);
	if (e != s) {
		if (v == 0 || v > 65535)
			return -1;
		*out = (u16)v;
		*end = e;
		return 0;
	}
	for (i = 0; i < RT_ARRAY_SIZE(services); i++) {
		n = (u32)strlen(services[i].name);
		if (!rt_strncasecmp(s, services[i].name, n) && (s[n] == 0 || s[n] == ',' || s[n] == '-')) {
			*out = services[i].port;
			*end = s + n;
			return 0;
		}
	}
	return -1;
}

static int parse_ports(const char *s, struct pol_rule *r)
{
	const char *e;

	while (*s) {
		struct pol_ports p;
		if (r->nport >= POL_MAXPORTS || parse_port(s, &e, &p.lo) < 0)
			return -1;
		p.hi = p.lo;
		if (*e == '-' && (parse_port(e + 1, &e, &p.hi) < 0 || p.hi < p.lo))
			return -1;
		if (*e && *e != ',')
			return -1;
		r->port[r->nport++] = p;
		s = *e ? e + 1 : e;
	}
	return r->nport ? 0 : -1;
}

static int parse_addrs(const char *s, struct pol_rule *r)
{
	char item[64];
	u32 n;

	while (*s) {
		for (n = 0; *s && *s != ','; s++) {
			if (n + 1 >= sizeof(item))
				return -1;
			item[n++] = *s;
		}
		item[n] = 0;
		if (*s == ',')
			s++;
		if (!n)
			continue;
		if (!rt_strcasecmp(item, "any")) {
			r->naddr = 0;
			continue;
		}
		if (r->naddr >= POL_MAXADDRS || parse_range(r->v6, item, &r->addr[r->naddr]) < 0)
			return -1;
		r->naddr++;
	}
	return 0;
}

static int parse_action(const char *s)
{
	if (!rt_strcasecmp(s, "allow"))
		return RT_POL_ALLOW;
	if (!rt_strcasecmp(s, "deny"))
		return RT_POL_DENY;
	if (!rt_strcasecmp(s, "drop"))
		return RT_POL_DROP;
	return -1;
}

static int parse_log(const char *s)
{
	if (!rt_strcasecmp(s, "off") || !rt_strcasecmp(s, "no"))
		return RT_POL_LOG_OFF;
	if (!rt_strcasecmp(s, "denied") || !rt_strcasecmp(s, "deny"))
		return RT_POL_LOG_DENIED;
	if (!rt_strcasecmp(s, "all") || !rt_strcasecmp(s, "on"))
		return RT_POL_LOG_ALL;
	return -1;
}

static const char *const action_names[] = { "allow", "deny", "drop" };
static const char *const log_names[] = { "off", "denied", "all" };

static const char rule_usage[] =
	"usage: policy ipv4|ipv6 out|in allow|deny|drop [name=TEXT] [program=A,B*] [zone=NAME] "
	"[address=A,P/N,X-Y] [proto=tcp|udp|icmp] [port=P,X-Y] [log=off|denied|all] [disabled]\n"
	"       policy ipv4|ipv6 out|in default allow|deny|drop [log=off|denied|all]";

/* argv[1] ipv4|ipv6, argv[2] out|in, argv[3] action or "default" */
static int rule_line(int argc, char **argv, char *out, u32 outlen)
{
	struct pol_rule r;
	int v6, dir, a, i;

	if (argc < 4)
		goto bad;
	if (!rt_strcasecmp(argv[1], "ipv4"))
		v6 = 0;
	else if (!rt_strcasecmp(argv[1], "ipv6"))
		v6 = 1;
	else
		goto bad;
	if (!rt_strcasecmp(argv[2], "out"))
		dir = RT_POL_OUT;
	else if (!rt_strcasecmp(argv[2], "in"))
		dir = RT_POL_IN;
	else
		goto bad;
	if (!rt_strcasecmp(argv[3], "default")) {
		int l = defs[v6][dir].log;
		if (argc < 5 || (a = parse_action(argv[4])) < 0)
			goto bad;
		for (i = 5; i < argc; i++) {
			if (rt_strncasecmp(argv[i], "log=", 4) || (l = parse_log(argv[i] + 4)) < 0)
				goto bad;
		}
		defs[v6][dir].action = (u8)a;
		defs[v6][dir].log = (u8)l;
		update_active();
		return 0;
	}
	if ((a = parse_action(argv[3])) < 0)
		goto bad;
	memset(&r, 0, sizeof(r));
	r.v6 = (u8)v6;
	r.dir = (u8)dir;
	r.action = (u8)a;
	r.log = RT_POL_LOG_DENIED;
	r.zone = -1;
	for (i = 4; i < argc; i++) {
		const char *k = argv[i], *v = strchr(k, '=');
		u32 kl;
		if (!rt_strcasecmp(k, "disabled")) {
			r.disabled = 1;
			continue;
		}
		if (!v)
			goto bad;
		kl = (u32)(v - k);
		v++;
		if (kl == 4 && !rt_strncasecmp(k, "name", 4)) {
			if (strlen(v) >= sizeof(r.name))
				goto bad;
			rt_strlcpy(r.name, v, sizeof(r.name));
		} else if (kl == 7 && !rt_strncasecmp(k, "program", 7)) {
			if (strlen(v) >= sizeof(r.program))
				goto bad;
			rt_strlcpy(r.program, rt_strcasecmp(v, "any") ? v : "", sizeof(r.program));
		} else if (kl == 4 && !rt_strncasecmp(k, "zone", 4)) {
			int z;
			if (!rt_strcasecmp(v, "any")) {
				r.zone = -1;
				continue;
			}
			if ((z = zone_named(v)) < 0) {
				rt_snprintf(out, outlen, "policy: no zone '%s' (zone NAME IF,... first)", v);
				return -RT_EINVAL;
			}
			r.zone = (s8)z;
		} else if ((kl == 7 && !rt_strncasecmp(k, "address", 7)) || (kl == 4 && !rt_strncasecmp(k, "addr", 4))) {
			if (parse_addrs(v, &r) < 0) {
				rt_snprintf(out, outlen, "policy: bad %s address list '%s'", v6 ? "IPv6" : "IPv4", v);
				return -RT_EINVAL;
			}
		} else if (kl == 5 && !rt_strncasecmp(k, "proto", 5)) {
			if (!rt_strcasecmp(v, "any"))
				r.proto = 0;
			else if (!rt_strcasecmp(v, "tcp"))
				r.proto = RT_IPPROTO_TCP;
			else if (!rt_strcasecmp(v, "udp"))
				r.proto = RT_IPPROTO_UDP;
			else if (!rt_strcasecmp(v, "icmp") || !rt_strcasecmp(v, "icmpv6") || !rt_strcasecmp(v, "ping"))
				r.proto = v6 ? RT_IPPROTO_ICMPV6 : RT_IPPROTO_ICMP;
			else
				goto bad;
		} else if (kl == 4 && !rt_strncasecmp(k, "port", 4)) {
			if (rt_strcasecmp(v, "any") && parse_ports(v, &r) < 0) {
				rt_snprintf(out, outlen, "policy: bad port list '%s'", v);
				return -RT_EINVAL;
			}
		} else if (kl == 3 && !rt_strncasecmp(k, "log", 3)) {
			int l = parse_log(v);
			if (l < 0)
				goto bad;
			r.log = (u8)l;
		} else {
			goto bad;
		}
	}
	if (r.nport && r.proto != RT_IPPROTO_TCP && r.proto != RT_IPPROTO_UDP && r.proto) {
		rt_snprintf(out, outlen, "policy: ports only go with proto=tcp or proto=udp");
		return -RT_EINVAL;
	}
	if (nrules >= RT_POL_MAXRULES) {
		rt_snprintf(out, outlen, "policy: at most %d rules", RT_POL_MAXRULES);
		return -RT_ENOSPC;
	}
	if (!r.name[0])
		rt_snprintf(r.name, sizeof(r.name), "Rule %d", nrules + 1);
	rules[nrules++] = r;
	update_active();
	return 0;
bad:
	rt_snprintf(out, outlen, "%s", rule_usage);
	return -RT_EINVAL;
}

/* ---- output ---- */

/* append to o (len bytes) at k; never past the end, whatever is cut */
static u32 cat(char *o, u32 len, u32 k, const char *fmt, ...) RT_PRINTF(4, 5);
static u32 cat(char *o, u32 len, u32 k, const char *fmt, ...)
{
	va_list ap;
	int r;

	if (!len || k + 1 >= len)
		return k;
	va_start(ap, fmt);
	r = rt_vsnprintf(o + k, len - k, fmt, ap);
	va_end(ap);
	if (r > 0)
		k += (u32)r;
	return k < len ? k : len - 1;
}

static u32 put_addr(char *o, u32 len, u32 k, const rt_in6_addr *a)
{
	char b[48];
	u32 v;

	if (rt_in6_is_v4mapped(a)) {
		v = rt_ntohl(rt_in6_v4(a));
		return cat(o, len, k, "%lu.%lu.%lu.%lu", (unsigned long)(v >> 24),
		                        (unsigned long)((v >> 16) & 255), (unsigned long)((v >> 8) & 255),
		                        (unsigned long)(v & 255));
	}
	rt_inet6_ntop(a, b, sizeof(b));
	return cat(o, len, k, "%s", b);
}

/* the prefix length if lo..hi is one, else -1 */
static int prefix_len(const struct pol_range *r, int v6)
{
	int i, bits = 0, done = 0;

	for (i = 0; i < 16; i++) {
		u8 x = (u8)(r->lo.b[i] ^ r->hi.b[i]), m = 0x80;
		if ((r->lo.b[i] & x) || ((r->hi.b[i] & x) != x))
			return -1;
		while (m) {
			if (!(x & m)) {
				if (done)
					return -1;
				bits++;
			} else {
				done = 1;
			}
			m >>= 1;
		}
	}
	return v6 ? bits : bits - 96;
}

static u32 rule_text(char *o, u32 len, u32 n, const struct pol_rule *r)
{
	int i;

	n = cat(o, len, n, "policy %s %s %s name=\"%s\"", r->v6 ? "ipv6" : "ipv4",
	                      r->dir ? "in" : "out", action_names[r->action], r->name);
	if (r->program[0])
		n = cat(o, len, n, " program=%s", r->program);
	if (r->zone >= 0)
		n = cat(o, len, n, " zone=%s", r->zone ? zones[r->zone - 1].name : "Amiga");
	for (i = 0; i < r->naddr && n < len; i++) {
		int pl = prefix_len(&r->addr[i], r->v6);
		n = cat(o, len, n, i ? "," : " address=");
		n = put_addr(o, len, n, &r->addr[i].lo);
		if (pl >= 0 && pl < (r->v6 ? 128 : 32))
			n = cat(o, len, n, "/%d", pl);
		else if (pl < 0) {
			n = cat(o, len, n, "-");
			n = put_addr(o, len, n, &r->addr[i].hi);
		}
	}
	if (r->proto)
		n = cat(o, len, n, " proto=%s", r->proto == RT_IPPROTO_TCP ? "tcp" :
		                      r->proto == RT_IPPROTO_UDP ? "udp" : "icmp");
	for (i = 0; i < r->nport && n < len; i++) {
		n = cat(o, len, n, "%s%u", i ? "," : " port=", (unsigned)r->port[i].lo);
		if (r->port[i].hi != r->port[i].lo)
			n = cat(o, len, n, "-%u", (unsigned)r->port[i].hi);
	}
	if (r->log != RT_POL_LOG_DENIED)
		n = cat(o, len, n, " log=%s", log_names[r->log]);
	if (r->disabled)
		n = cat(o, len, n, " disabled");
	return n;
}

static void status(char *o, u32 len)
{
	u32 k = 0;
	int i, v, d;

	k = cat(o, len, k, "policy: %s, %d rule%s, %d zone%s besides Amiga\n",
	                      pol_on ? "on" : "off (everything allowed)", nrules, nrules == 1 ? "" : "s",
	                      nzones, nzones == 1 ? "" : "s");
	for (i = 0; i < nzones && k < len; i++)
		k = cat(o, len, k, "zone %s %s\n", zones[i].name, zones[i].ifs);
	for (v = 0; v < 2; v++)
		for (d = 0; d < 2; d++) {
			int num = 0;
			k = cat(o, len, k, "%s %s:\n", v ? "IPv6" : "IPv4", d ? "inbound" : "outbound");
			for (i = 0; i < nrules && k < len; i++) {
				if (rules[i].v6 != v || rules[i].dir != d)
					continue;
				k = cat(o, len, k, " %2d ", ++num);
				k = rule_text(o, len, k, &rules[i]);
				k = cat(o, len, k, "  [hits %lu]\n", (unsigned long)rules[i].hits);
			}
			k = cat(o, len, k, "    default %s, log %s  [hits %lu]\n",
			                      action_names[defs[v][d].action], log_names[defs[v][d].log],
			                      (unsigned long)defs[v][d].hits);
		}
	if (len > 24 && k + 1 >= len)
		rt_strlcpy(o + len - 24, "\n(listing cut short)\n", 24);
}

static const char *proto_name(u8 p)
{
	return p == RT_IPPROTO_TCP ? "TCP" : p == RT_IPPROTO_UDP ? "UDP" : p == RT_IPPROTO_ICMP ? "ICMP" :
	       p == RT_IPPROTO_ICMPV6 ? "ICMPv6" : "IP";
}

/* local date and time ("2026-12-30 14:05:09"), or seconds since start */
static u32 put_time(char *o, u32 len, u32 k, const struct pol_log *e)
{
	s32 t;
	u32 days, sod, y, m, d, doe, yoe, doy, mp;

	if (!e->wall)
		return cat(o, len, k, "+%lus", (unsigned long)e->time);
	t = (s32)(e->time + (u32)rt_tz_offset);
	days = (u32)t / 86400u;
	sod = (u32)t % 86400u;
	/* days since 1970 to a civil date (H. Hinnant's days_from_civil, inverted) */
	days += 719468u;
	doe = days % 146097u;
	yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
	y = yoe + (days / 146097u) * 400u;
	doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
	mp = (5u * doy + 2u) / 153u;
	d = doy - (153u * mp + 2u) / 5u + 1u;
	m = mp < 10u ? mp + 3u : mp - 9u;
	if (m <= 2u)
		y++;
	return cat(o, len, k, "%04lu-%02lu-%02lu %02lu:%02lu:%02lu", (unsigned long)y, (unsigned long)m,
	           (unsigned long)d, (unsigned long)(sod / 3600u), (unsigned long)(sod / 60u % 60u),
	           (unsigned long)(sod % 60u));
}

/* the newest n entries, oldest first */
static void log_show(char *o, u32 len, u32 n)
{
	u32 k = 0, i;

	if (!plog_count) {
		rt_snprintf(o, len, "policy log: empty\n");
		return;
	}
	if (n > plog_count)
		n = plog_count;
	if (n < plog_count)
		k = cat(o, len, k, "(the last %lu of %lu)\n", (unsigned long)n, (unsigned long)plog_count);
	for (i = plog_count - n; i < plog_count && k + 1 < len; i++) {
		const struct pol_log *e = &plog[(plog_head + POL_LOGN - plog_count + i) % POL_LOGN];
		k = put_time(o, len, k, e);
		k = cat(o, len, k, " %s %s \"%s\" %s %s ", action_names[e->action], e->dir ? "in" : "out",
		        e->rule_name,
		        e->prog[0] ? e->prog : "-", proto_name(e->proto));
		if (e->dir == RT_POL_OUT) {
			k = cat(o, len, k, "-> ");
		} else {
			k = put_addr(o, len, k, &e->raddr);
			k = cat(o, len, k, ":%u -> ", (unsigned)e->rport);
		}
		k = put_addr(o, len, k, e->dir == RT_POL_OUT ? &e->raddr : &e->laddr);
		k = cat(o, len, k, ":%u", (unsigned)(e->dir == RT_POL_OUT ? e->rport : e->lport));
		if (e->ifname[0])
			k = cat(o, len, k, " %s", e->ifname);
		if (e->repeat)
			k = cat(o, len, k, " (and %u more)", (unsigned)e->repeat);
		k = cat(o, len, k, "\n");
	}
	if (plog_suppressed && k + 1 < len)
		rt_snprintf(o + k, len - k, "(%lu entries not logged: more than %d a second)\n",
		            (unsigned long)plog_suppressed, POL_LOGRATE);
}

/* "policy test out|in PROGRAM ADDRESS [PORT/]PROTO [IF]": which rule */
static int test_cmd(int argc, char **argv, char *out, u32 outlen)
{
	rt_in6_addr a;
	struct rt_netif *nif = NULL;
	const char *pp = argc > 5 ? argv[5] : "", *slash, *e;
	u16 port = 0;
	u8 proto;
	int dir, v6, act, rule, save_log[2][2], v, d;
	u32 save_hits[RT_POL_MAXRULES], dh[2][2];
	struct pol_log *save_plog;
	int i;

	if (argc < 6)
		goto bad;
	if (!rt_strcasecmp(argv[2], "out"))
		dir = RT_POL_OUT;
	else if (!rt_strcasecmp(argv[2], "in"))
		dir = RT_POL_IN;
	else
		goto bad;
	if (parse_addr(0, argv[4], &a) == 0)
		v6 = 0;
	else if (parse_addr(1, argv[4], &a) == 0)
		v6 = 1;
	else
		goto bad;
	slash = strchr(pp, '/');
	if (slash) {
		if (parse_port(pp, &e, &port) < 0 || e != slash)
			goto bad;
		pp = slash + 1;
	}
	if (!rt_strcasecmp(pp, "tcp"))
		proto = RT_IPPROTO_TCP;
	else if (!rt_strcasecmp(pp, "udp"))
		proto = RT_IPPROTO_UDP;
	else if (!rt_strcasecmp(pp, "icmp") || !rt_strcasecmp(pp, "ping"))
		proto = v6 ? RT_IPPROTO_ICMPV6 : RT_IPPROTO_ICMP;
	else
		goto bad;
	if (argc > 6 && !(nif = rt_netif_find(argv[6]))) {
		rt_snprintf(out, outlen, "policy test: no interface '%s'", argv[6]);
		return -RT_ENXIO;
	}
	/* a test changes no counters and logs nothing */
	for (i = 0; i < nrules; i++)
		save_hits[i] = rules[i].hits;
	for (v = 0; v < 2; v++)
		for (d = 0; d < 2; d++) {
			dh[v][d] = defs[v][d].hits;
			save_log[v][d] = defs[v][d].log;
			defs[v][d].log = RT_POL_LOG_OFF;
		}
	save_plog = plog;
	plog = NULL;
	{
		u8 rl[RT_POL_MAXRULES];
		for (i = 0; i < nrules; i++) {
			rl[i] = rules[i].log;
			rules[i].log = RT_POL_LOG_OFF;
		}
		act = rt_policy_check(v6, dir, rt_strcasecmp(argv[3], "-") ? argv[3] : NULL, proto, &a, port, nif,
		                      NULL, 0, port, &rule);
		for (i = 0; i < nrules; i++) {
			rules[i].log = rl[i];
			rules[i].hits = save_hits[i];
		}
	}
	plog = save_plog;
	for (v = 0; v < 2; v++)
		for (d = 0; d < 2; d++) {
			defs[v][d].hits = dh[v][d];
			defs[v][d].log = (u8)save_log[v][d];
		}
	if (rule >= 0)
		rt_snprintf(out, outlen, "%s by rule \"%s\"\n", action_names[act], rules[rule].name);
	else
		rt_snprintf(out, outlen, "%s by the %s %s default%s\n", action_names[act], v6 ? "IPv6" : "IPv4",
		            dir ? "inbound" : "outbound", pol_on ? "" : " (the policy is off)");
	return 0;
bad:
	rt_snprintf(out, outlen, "usage: policy test out|in PROGRAM|- ADDRESS [PORT/]tcp|udp|icmp [IF]");
	return -RT_EINVAL;
}

int rt_policy_command(int argc, char **argv, char *out, u32 outlen)
{
	static const char usage[] = "usage: policy ipv4|ipv6 out|in ... | on | off | flush | status | "
	                            "log [N|clear] | zero | test ...";
	int i;

	if (out && outlen)
		out[0] = 0;
	if (argc < 2 || !rt_strcasecmp(argv[1], "status")) {
		status(out, outlen);
		return 0;
	}
	if (!rt_strcasecmp(argv[1], "ipv4") || !rt_strcasecmp(argv[1], "ipv6"))
		return rule_line(argc, argv, out, outlen);
	if (argc == 2 && (!rt_strcasecmp(argv[1], "on") || !rt_strcasecmp(argv[1], "off"))) {
		pol_on = !rt_strcasecmp(argv[1], "on");
		update_active();
		return 0;
	}
	if (argc == 2 && !rt_strcasecmp(argv[1], "flush")) {
		nrules = 0;
		defaults();
		update_active();
		return 0;
	}
	if (argc == 2 && !rt_strcasecmp(argv[1], "zero")) {
		for (i = 0; i < nrules; i++)
			rules[i].hits = rules[i].last = 0;
		defs[0][0].hits = defs[0][1].hits = defs[1][0].hits = defs[1][1].hits = 0;
		defs[0][0].last = defs[0][1].last = defs[1][0].last = defs[1][1].last = 0;
		return 0;
	}
	if (!rt_strcasecmp(argv[1], "log")) {
		if (argc == 3 && !rt_strcasecmp(argv[2], "clear")) {
			plog_head = plog_count = plog_suppressed = 0;
			return 0;
		}
		if (argc <= 3) {
			const char *e;
			unsigned long n = argc == 3 ? rt_strtoul(argv[2], &e, 10) : 40;
			if (argc == 3 && (*e || !n))
				goto usage;
			log_show(out, outlen, (u32)n);
			return 0;
		}
	}
	if (!rt_strcasecmp(argv[1], "test"))
		return test_cmd(argc, argv, out, outlen);
usage:
	rt_snprintf(out, outlen, "%s", usage);
	return -RT_EINVAL;
}

/* "zone NAME IF[,IF...]" (names may end in *), "zone NAME" removes it if
 * no rule names it */
int rt_zone_command(int argc, char **argv, char *out, u32 outlen)
{
	int i, z;

	if (out && outlen)
		out[0] = 0;
	if (argc < 2 || argc > 3) {
		rt_snprintf(out, outlen, "usage: zone NAME IF[,IF...]");
		return -RT_EINVAL;
	}
	if (!rt_strcasecmp(argv[1], "Amiga") || !rt_strcasecmp(argv[1], "any") || !argv[1][0] ||
	    strlen(argv[1]) >= sizeof(zones[0].name)) {
		rt_snprintf(out, outlen, "zone: '%s' cannot be a zone name", argv[1]);
		return -RT_EINVAL;
	}
	z = zone_named(argv[1]);
	if (argc == 2) {
		if (z < 1)
			return 0;
		for (i = 0; i < nrules; i++)
			if (rules[i].zone == z) {
				rt_snprintf(out, outlen, "zone: rule \"%s\" uses %s", rules[i].name, argv[1]);
				return -RT_EBUSY;
			}
		for (i = 0; i < nrules; i++)
			if (rules[i].zone > z)
				rules[i].zone--;
		for (i = z - 1; i + 1 < nzones; i++)
			zones[i] = zones[i + 1];
		nzones--;
		return 0;
	}
	if (strlen(argv[2]) >= sizeof(zones[0].ifs)) {
		rt_snprintf(out, outlen, "zone: interface list too long");
		return -RT_EINVAL;
	}
	if (z < 1) {
		if (nzones >= RT_POL_MAXZONES) {
			rt_snprintf(out, outlen, "zone: at most %d zones", RT_POL_MAXZONES);
			return -RT_ENOSPC;
		}
		z = ++nzones;
		rt_strlcpy(zones[z - 1].name, argv[1], sizeof(zones[0].name));
	}
	rt_strlcpy(zones[z - 1].ifs, argv[2], sizeof(zones[0].ifs));
	return 0;
}

/* the configuration is read again (Riptide RESTART, Apply): the rules and
 * zones go, the log and the on/off switch stay */
void rt_policy_reset(void)
{
	nrules = 0;
	nzones = 0;
	defaults();
	update_active();
}

void rt_policy_init(void)
{
	pol_on = 1;
	rt_policy_reset();
}
