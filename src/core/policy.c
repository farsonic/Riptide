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
#define POL_RULEAPPS 4          /* app= names in one rule */
#define POL_APPSVCS  RT_POL_APPSVCS
#define POL_MAXAPPS  16         /* apps of one's own, besides the built-in ones */
#define POL_LOGN     320        /* log entries (about 68 KB, allocated on first use) */
#define POL_SESSN    128        /* sessions tracked (about 16 KB, allocated on first use) */
#define POL_SESSH    64         /* their hash buckets */
#define POL_EV_DECIDE  0        /* a log entry: the policy decided (allowed: a session starts) */
#define POL_EV_END     1        /* a session ended */
#define POL_EV_INTERIM 2        /* a long session, so far */
#define POL_EV_START   3        /* a session started */
#define POL_EV_DNS     4        /* a DNS lookup: the resolver's for a program, or a program's own query */
#define POL_LOGRATE  50         /* new log entries a second at most */
#define POL_FOLDMS   10000u     /* the same entry again within this: counted, not added */
#define POL_FLUSHBUF 8192       /* the log file is written in blocks of up to this */

struct pol_range { rt_in6_addr lo, hi; };
struct pol_ports { u16 lo, hi; };

#include "rt/rt_policy_apps.h"
#define NBUILTIN RT_POL_NBUILTIN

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
	u8  naddr, nport, nsport, napp;
	u8  app[POL_RULEAPPS];      /* 1..: built-in app i-1; 0x80|i: apps[i] */
	struct pol_range addr[POL_MAXADDRS];
	char hosts[64];             /* address= names, "a,*.b" ("" = none): the name the Amiga has for the address */
	struct pol_ports port[POL_MAXPORTS];        /* destination ports */
	struct pol_ports sport[POL_MAXPORTS];       /* source ports */
	u32 hits, last;             /* last: wall clock seconds (0 = never) */
};

struct pol_default {
	u8  action, log;
	u32 hits, last;
};

struct pol_zone {
	char name[16];
	char ifs[64];               /* "eth0,eth0.20" */
	u8  log;                    /* for its rules and defaults without log= */
	u8  in;                     /* its inbound default (RT_POL_*), or ZONE_IN_UNSET: the family's */
};
#define ZONE_IN_UNSET 0xff
/* the zone of interfaces in no zone; "Amiga" is still read (older files) */
#define ZONE_OTHER "Other"

struct pol_log {
	u32 time;                   /* wall clock seconds, or ms since start if the clock is unset */
	u8  wall;                   /* time is the wall clock */
	u16 repeat;                 /* how many more like it folded in */
	s8  rule;                   /* -1 default */
	u8  action, dir, v6, proto;
	char prog[16];
	char rule_name[24];         /* the rule as it was called then */
	char ifname[8];
	char zone[16];
	u16 vlan;                   /* the interface's 802.1Q VLAN ID (0: none) */
	u8  pcp;                    /* its tag's priority, 0-7 (0xff: from each packet's priority) */
	u8  tos_out, tos_in;        /* the TOS / traffic class byte sent and received (DSCP and ECN) */
	u8  ecn;                    /* TCP: ECN agreed */
	u32 ce_in;                  /* TCP: segments received marked CE */
	u32 ms;                     /* rt_now_ms() when made: repeats fold for 10 s */
	u8  event, why;             /* POL_EV_*; a session's end: RT_SESS_* */
	u32 dur;                    /* a session's seconds so far */
	u32 bout, bin, pout, pin;   /* its bytes and packets, sent and received */
	u32 dout, din;              /* bytes since its last entry */
	u32 sid;                    /* the session's number (0: none) */
	char app[16];               /* the app: the rule's, else the one its port is */
	char host[40];              /* the other side's name, if the Amiga looked it up */
	u8  no_dns;                 /* going out to an address no DNS answer gave */
	u32 rtt_us, retrans;        /* TCP: smoothed round trip, segments sent again */
	u32 acks_out, acks_in;      /* TCP: pure ACKs, SYNs and the flags seen, each way */
	u16 syns_out, syns_in;
	u8  flags_out, flags_in;
	const char *state;          /* "established", "open", "closed", ... (NULL: none) */
	rt_in6_addr laddr, raddr;
	u16 lport, rport;
	char name[64];              /* DNS: the name asked for; TCP: the TLS server name (SNI) */
	u16 qtype;                  /* DNS: 1 A, 28 AAAA, ...; 0x1c01 A and AAAA at once */
	u8  rcode, nans;            /* DNS: the answer's code (0xff: no answer), A/AAAA records */
	u8  has_answer;             /* DNS: answer holds the first address */
	u32 dns_ms;                 /* DNS: how long the answer took (0xffffffff: not known) */
	rt_in6_addr answer;
};

int rt_policy_active;
static int pol_on = 1;
static struct pol_rule rules[RT_POL_MAXRULES];
static int nrules;
static int out_sport;                       /* an outbound rule has sport= */
static struct pol_default defs[2][2];       /* [v6][dir] */
static struct pol_zone zones[RT_POL_MAXZONES];
static int nzones;
static struct rt_pol_app apps[POL_MAXAPPS];
static int napps;

static struct pol_log *plog;
static u32 plog_head, plog_count;           /* next slot, entries kept */
static u32 plog_rate_sec, plog_rate_n, plog_suppressed;
/* the export to the log file and syslog: entries are numbered from the
 * start (plog_seq: the next number); plog_out is the next to send */
static u32 plog_seq, plog_out, plog_lost;
static int zone_logs;                       /* a zone has log= */
static int dns_log_on = 1;                  /* policy dnslog on|off: DNS lookups logged */

/* the outputs: a file that rotates at size bytes keeping keep old ones,
 * and a syslog server (RFC 5424, key=value message) */
static struct {
	char path[128];
	u32 size, keep, written;
	u8 rotate;                  /* move the old file away before the first write */
	u8 failed;
} lf;
static struct {
	rt_in6_addr addr;
	u16 port;
	u8 on, facility;
	struct rt_socket *so;
} sl;
static u32 flush_ms;

/* The session table: every TCP connection from ESTABLISHED until it
 * closes, every UDP conversation (a socket and a peer) until it is idle
 * for udp-idle seconds or the socket closes, while the policy is in use.
 * The rule, zone and log level are the ones that decided its start. */
struct pol_sess {
	const void *key;            /* the tcp_sock (TCP) or rt_socket (UDP); NULL: free */
	s16 next;                   /* the next in its hash bucket, -1 */
	u8  proto, v6, dir, logall, why;
	char prog[16];
	char rule_name[24];
	char zone[16];
	char ifname[8];
	u16 vlan;
	u8  pcp, tos_out, tos_in;
	rt_in6_addr laddr, raddr;
	u16 lport, rport;
	u32 start, last, interim;   /* seconds (rt_now_ms() / 1000): started, last packet, last interim entry */
	u32 bout, bin, pout, pin;
	u32 lout, lin;              /* the bytes at its last entry */
	u32 sid;
	char app[16];
	char host[40];
	u8  no_dns;                 /* out, and no DNS answer gave its address */
	u32 rtt_us, retrans;
	struct rt_tcp_sess_info t;  /* TCP's, as last read */
	char sni[64];               /* TCP: the TLS server name of its ClientHello */
	u16 dns_id[2];              /* UDP to port 53: the last two queries sent, */
	u32 dns_t[2];               /* and when (rt_now_ms()), to time their answers */
	u8  dns_next, dns_wait;     /* the slot for the next query; bit j: dns_id[j] unanswered */
};
static struct pol_sess *sess;
static u32 sess_next_id = 1;

/* addresses from the answers to programs' own DNS queries (they don't go
 * through Riptide's resolver cache), so their connections have a name */
#define POL_SEENN 32
static struct { rt_in6_addr a; char name[40]; } seen[POL_SEENN];
static u8 seen_next;

static void seen_add(const char *name, const rt_in6_addr *a)
{
	int i;

	for (i = 0; i < POL_SEENN; i++)
		if (seen[i].name[0] && rt_in6_eq(&seen[i].a, a)) {
			rt_strlcpy(seen[i].name, name, sizeof(seen[i].name));
			return;
		}
	seen[seen_next].a = *a;
	rt_strlcpy(seen[seen_next].name, name, sizeof(seen[seen_next].name));
	seen_next = (u8)((seen_next + 1) % POL_SEENN);
}

static int seen_name(const rt_in6_addr *a, char *out, u32 len)
{
	int i;

	for (i = 0; i < POL_SEENN; i++)
		if (seen[i].name[0] && rt_in6_eq(&seen[i].a, a)) {
			rt_strlcpy(out, seen[i].name, len);
			return 0;
		}
	return -1;
}

/* the other side's name: the hosts file, the resolver's cache or a
 * program's own lookup. 0, or -1: no DNS answer gave this address */
static int name_of(const rt_in6_addr *a, char *out, u32 len)
{
	out[0] = 0;
	if (rt_dns_cached_name(a, out, len) == 0 && out[0])
		return 0;
	return seen_name(a, out, len);
}

/* an address people reach without a lookup as a matter of course: a DNS
 * or DHCP server (set by address), link-local, loopback, multicast */
static int no_dns_expected(const rt_in6_addr *a, u16 rport)
{
	if (rport == 53 || rport == 853 || rport == 67 || rport == 547)
		return 1;
	if (rt_in6_is_v4mapped(a)) {
		u32 h = rt_ntohl(rt_in6_v4(a));
		return (h >> 16) == 0xa9fe || (h >> 24) == 127 || (h >> 28) == 14 || h == 0xffffffffu;
	}
	return rt_in6_is_linklocal(a) || rt_in6_is_mcast(a) || rt_in6_is_loopback(a);
}
static s16 sess_hash[POL_SESSH];
static int sess_n;
static u32 sess_dropped;            /* not tracked: the table was full */
static u32 sess_total, sess_nodns;  /* sessions since start (or "policy zero"), those without a lookup */
static u32 stats_ms;                /* rt_now_ms() at "policy zero" */
static u8 stats_zeroed;             /* 0: since start */
static u32 sess_interim_s = 300;    /* 0: no interim entries */
static u32 sess_udpidle_s = 60;
static u32 sess_tick_ms;

/* the policy's version: a change makes sockets check their peers again
 * and the sessions be matched again (as a firewall's rematch) */
static u16 pol_gen;
static u8 sess_rematch;

static void update_active(void)
{
	int v, d;

	pol_gen++;
	sess_rematch = 1;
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
	for (v = 0; v < nzones; v++)
		if (zones[v].log == RT_POL_LOG_ALL || (zones[v].in != ZONE_IN_UNSET && zones[v].in != RT_POL_ALLOW))
			rt_policy_active = 1;
}

static void zones_changed(void)
{
	int i;

	zone_logs = 0;
	for (i = 0; i < nzones; i++)
		if (zones[i].log != RT_POL_LOG_UNSET)
			zone_logs = 1;
	update_active();
}

static void defaults(void)
{
	memset(defs, 0, sizeof(defs));     /* everything allowed, denials logged */
	defs[0][0].log = defs[0][1].log = defs[1][0].log = defs[1][1].log = RT_POL_LOG_UNSET;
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

	if (!r->naddr && !r->hosts[0])
		return 1;
	for (i = 0; i < r->naddr; i++)
		if (memcmp(a->b, r->addr[i].lo.b, 16) >= 0 && memcmp(a->b, r->addr[i].hi.b, 16) <= 0)
			return 1;
	/* a name: the one the hosts file, the resolver's cache or a program's
	 * own lookup gave this address (nothing is sent to find one) */
	if (r->hosts[0]) {
		char name[64];
		if (name_of(a, name, sizeof(name)) == 0 && name[0] && prog_match(r->hosts, name))
			return 1;
	}
	return 0;
}

static const struct rt_pol_app *app_at(u8 ref)
{
	return ref & 0x80 ? &apps[ref & 0x7f] : &rt_pol_builtin_apps[ref - 1];
}

/* an app by name: its reference, 0 none */
static u8 app_named(const char *name)
{
	int i;
	for (i = 0; i < NBUILTIN; i++)
		if (!rt_strcasecmp(rt_pol_builtin_apps[i].name, name))
			return (u8)(i + 1);
	for (i = 0; i < napps; i++)
		if (!rt_strcasecmp(apps[i].name, name))
			return (u8)(0x80 | i);
	return 0;
}

/* one of the rule's apps has this protocol and (service) port */
static int apps_match(const struct pol_rule *r, u8 proto, u16 port)
{
	int i, j;
	if (proto == RT_IPPROTO_ICMPV6)
		proto = RT_IPPROTO_ICMP;
	for (i = 0; i < r->napp; i++) {
		const struct rt_pol_app *a = app_at(r->app[i]);
		for (j = 0; j < a->n; j++)
			if (a->s[j].proto == proto && (!a->s[j].lo || (port >= a->s[j].lo && port <= a->s[j].hi)))
				return 1;
	}
	return 0;
}

static int ports_match(const struct pol_ports *p, int n, u16 port)
{
	int i;

	if (!n)
		return 1;
	for (i = 0; i < n; i++)
		if (port >= p[i].lo && port <= p[i].hi)
			return 1;
	return 0;
}

static int zone_named(const char *name)
{
	int i;

	if (!rt_strcasecmp(name, ZONE_OTHER) || !rt_strcasecmp(name, "Amiga"))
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

static const char *app_of(const struct pol_rule *r, u8 proto, u16 port);
static int shadowed_by(int n);
static int rule_number(int i);

static void log_add(int rule, int action, int dir, int v6, u8 proto, const char *prog,
                    const struct rt_netif *nif, const rt_in6_addr *laddr, u16 lport,
                    const rt_in6_addr *raddr, u16 rport, int zone)
{
	struct pol_log *e, *last;
	u32 t = now_s(), ms = rt_now_ms();

	/* going out: the interface the route takes */
	if (!nif && dir == RT_POL_OUT)
		nif = route_if(v6, raddr);
	if (zone < 0)
		zone = rt_policy_zone_of(nif);

	if (!plog && !(plog = rt_zalloc(POL_LOGN * sizeof(*plog))))
		return;
	/* the same again within 10 s: counted on the last entry */
	if (plog_count) {
		last = &plog[(plog_head + POL_LOGN - 1) % POL_LOGN];
		if (last->event == POL_EV_DECIDE && last->rule == rule && last->action == action && last->dir == dir && last->proto == proto &&
		    rport == last->rport && lport == last->lport && rt_in6_eq(raddr, &last->raddr) &&
		    !strcmp(last->prog, prog ? base_name(prog) : "") && ms - last->ms < POL_FOLDMS &&
		    last->repeat < 0xffff) {
			last->repeat++;
			return;
		}
	}
	/* a flood cannot fill the machine with logging */
	if (ms / 1000u != plog_rate_sec) {
		plog_rate_sec = ms / 1000u;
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
	rt_strlcpy(e->app, app_of(rule >= 0 ? &rules[rule] : NULL, proto, dir == RT_POL_IN ? lport : rport),
	           sizeof(e->app));
	if (nif) {
		rt_strlcpy(e->ifname, nif->name, sizeof(e->ifname));
		e->vlan = nif->vlan_id;
		e->pcp = nif->vlan_pcp_prio ? 0xff : nif->vlan_pcp;
	}
	rt_strlcpy(e->zone, zone > 0 && zone <= nzones ? zones[zone - 1].name : ZONE_OTHER, sizeof(e->zone));
	if (raddr)
		if (name_of(raddr, e->host, sizeof(e->host)) < 0 && dir == RT_POL_OUT && !no_dns_expected(raddr, rport))
			e->no_dns = 1;
	if (laddr)
		e->laddr = *laddr;
	e->raddr = *raddr;
	e->lport = lport;
	e->rport = rport;
	e->ms = ms;
	plog_head = (plog_head + 1) % POL_LOGN;
	plog_seq++;
	if (plog_count < POL_LOGN)
		plog_count++;
}

/* ---- the check ---- */

/* The decision: the rule (-1: a default), the zone (-1: not needed, so
 * not looked up), the log level; with count, the hits are counted. */
static int pol_decide(int v6, int dir, const char *prog, u8 proto, const rt_in6_addr *raddr, u16 port,
                      const struct rt_netif **nifp, u16 lport, u16 rport, int *rulep, int *zonep, int *logp,
                      int count)
{
	const struct rt_netif *nif = *nifp;
	int i, zone = -1, action = RT_POL_ALLOW, log = RT_POL_LOG_UNSET;
	u32 t = now_s();

	for (i = 0; i < nrules; i++) {
		struct pol_rule *r = &rules[i];
		if (r->disabled || r->v6 != v6 || r->dir != dir)
			continue;
		if (r->proto && r->proto != proto)
			continue;
		if (r->napp && !apps_match(r, proto, port))
			continue;
		if ((r->nport || r->nsport) && (proto != RT_IPPROTO_TCP && proto != RT_IPPROTO_UDP))
			continue;
		/* the source port: the remote's coming in, ours going out */
		if (!ports_match(r->port, r->nport, port) ||
		    !ports_match(r->sport, r->nsport, dir == RT_POL_IN ? rport : lport) ||
		    !addr_match(r, raddr) || !prog_match(r->program, prog))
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
		if (count) {
			r->hits++;
			r->last = t;
		}
		action = r->action;
		log = r->log;
		break;
	}
	if (i == nrules) {
		action = defs[v6][dir].action;
		log = defs[v6][dir].log;
		/* coming in, the zone's own default first */
		if (dir == RT_POL_IN && nzones) {
			if (zone < 0)
				zone = rt_policy_zone_of(nif);
			if (zone > 0 && zones[zone - 1].in != ZONE_IN_UNSET)
				action = zones[zone - 1].in;
		}
		if (count) {
			defs[v6][dir].hits++;
			defs[v6][dir].last = t;
		}
		i = -1;
	}
	/* no log= of its own: the zone's, else what it denies; going out, a
	 * connection no rule matched is logged in full (start and end), so
	 * one to a bare address can't slip by unseen */
	if (log == RT_POL_LOG_UNSET) {
		log = i < 0 && dir == RT_POL_OUT ? RT_POL_LOG_ALL : RT_POL_LOG_DENIED;
		if (zone_logs) {
			if (zone < 0) {
				if (!nif && dir == RT_POL_OUT)
					nif = route_if(v6, raddr);
				zone = rt_policy_zone_of(nif);
			}
			if (zone > 0 && zones[zone - 1].log != RT_POL_LOG_UNSET)
				log = zones[zone - 1].log;
		}
	}
	*nifp = nif;
	*rulep = i;
	*zonep = zone;
	*logp = log;
	return action;
}

int rt_policy_check(int v6, int dir, const char *prog, u8 proto, const rt_in6_addr *raddr, u16 port,
                    const struct rt_netif *nif, const rt_in6_addr *laddr, u16 lport, u16 rport, int *rule)
{
	int r, zone, log, action;

	if (rule)
		*rule = -1;
	if (!pol_on)
		return RT_POL_ALLOW;
	v6 = v6 ? 1 : 0;
	action = pol_decide(v6, dir, prog, proto, raddr, port, &nif, lport, rport, &r, &zone, &log, 1);
	if (rule)
		*rule = r;
	/* allowed TCP and UDP: its session logs the start, with its number */
	if (action == RT_POL_ALLOW && (proto == RT_IPPROTO_TCP || proto == RT_IPPROTO_UDP))
		return action;
	if (log == RT_POL_LOG_ALL || (log == RT_POL_LOG_DENIED && action != RT_POL_ALLOW))
		log_add(r, action, dir, v6, proto, prog, nif, laddr, lport, raddr, rport, zone);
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
	u16 lport = 0;

	if (!rt_policy_active || !so || !so->prog[0])
		return 0;
	v6 = !rt_in6_is_v4mapped(raddr);
	if (rt_in6_is_unspec(raddr) || always(v6, raddr))
		return 0;
	/* the destination last allowed: no second look */
	if (so->pol_gen != pol_gen)
		so->pol_out_ok = so->pol_in_ok = 0;
	if (so->pol_out_ok && so->pol_port == rport && rt_in6_eq(&so->pol_peer, raddr))
		return 0;
	if (out_sport && so->ops->getname) {
		struct rt_sockaddr_in6 la;
		memset(&la, 0, sizeof(la));
		if (so->ops->getname(so, &la, 0) == 0)
			lport = rt_ntohs(la.sin6_port);
	}
	a = rt_policy_check(v6, RT_POL_OUT, so->prog, sock_proto(so, v6), raddr, rport, NULL, NULL, lport, rport,
	                    NULL);
	if (a == RT_POL_ALLOW) {
		so->pol_peer = *raddr;
		so->pol_port = rport;
		so->pol_out_ok = 1;
		so->pol_gen = pol_gen;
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
		if (so->pol_gen != pol_gen)
			so->pol_out_ok = so->pol_in_ok = 0;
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
		so->pol_gen = pol_gen;
	}
	return a;
}

/* the app traffic to port is: one of one's own, else a built-in one
 * ("" for none); for a rule with app= the first of its that matches */
static const char *app_of(const struct pol_rule *r, u8 proto, u16 port)
{
	int i, j;

	if (proto == RT_IPPROTO_ICMPV6)
		proto = RT_IPPROTO_ICMP;
	for (i = 0; r && i < r->napp; i++) {
		const struct rt_pol_app *a = app_at(r->app[i]);
		for (j = 0; a && j < a->n; j++)
			if (a->s[j].proto == proto && (!a->s[j].lo || (port >= a->s[j].lo && port <= a->s[j].hi)))
				return a->name;
	}
	for (i = 0; i < napps + RT_POL_NBUILTIN; i++) {
		const struct rt_pol_app *a = i < napps ? &apps[i] : &rt_pol_builtin_apps[i - napps];
		/* an app of all ports says nothing about these */
		for (j = 0; j < a->n; j++)
			if (a->s[j].proto == proto && (a->s[j].lo ? port >= a->s[j].lo && port <= a->s[j].hi
			                                          : proto == RT_IPPROTO_ICMP))
				return a->name;
	}
	return "";
}

/* ---- the session table ---- */

static u32 sess_now(void)
{
	return rt_now_ms() / 1000u;
}

static int sess_bucket(const void *key, int proto, const rt_in6_addr *raddr, u16 rport)
{
	u32 h = (u32)((unsigned long)key >> 4);

	if (proto == RT_IPPROTO_UDP)
		h ^= (u32)rport * 31u ^ raddr->b[15] ^ ((u32)raddr->b[14] << 3);
	return (int)(h % POL_SESSH);
}

/* the session of key (and for UDP the peer), or -1 */
static int sess_find(const void *key, int proto, const rt_in6_addr *raddr, u16 rport)
{
	int i;

	if (!sess)
		return -1;
	for (i = sess_hash[sess_bucket(key, proto, raddr, rport)]; i >= 0; i = sess[i].next)
		if (sess[i].key == key && sess[i].proto == proto &&
		    (proto != RT_IPPROTO_UDP || (sess[i].rport == rport && rt_in6_eq(&sess[i].raddr, raddr))))
			return i;
	return -1;
}

/* the next log slot, cleared, or NULL (no memory, or too many a second) */
static struct pol_log *log_slot(void)
{
	struct pol_log *e;
	u32 ms = rt_now_ms();

	if (!plog && !(plog = rt_zalloc(POL_LOGN * sizeof(*plog))))
		return NULL;
	if (ms / 1000u != plog_rate_sec) {
		plog_rate_sec = ms / 1000u;
		plog_rate_n = 0;
	}
	if (++plog_rate_n > POL_LOGRATE) {
		plog_suppressed++;
		return NULL;
	}
	e = &plog[plog_head];
	memset(e, 0, sizeof(*e));
	e->ms = ms;
	e->time = now_s();
	e->wall = rt_wallclock() != 0;
	return e;
}

static void log_commit(void)
{
	plog_head = (plog_head + 1) % POL_LOGN;
	plog_seq++;
	if (plog_count < POL_LOGN)
		plog_count++;
}

/* a log entry for session s: its end or how far it has got */
static void sess_log(struct pol_sess *s, int event)
{
	struct pol_log *e;

	if (!(e = log_slot()))
		return;
	e->rule = -1;
	e->action = RT_POL_ALLOW;
	e->dir = s->dir;
	e->v6 = s->v6;
	e->proto = s->proto;
	rt_strlcpy(e->prog, s->prog, sizeof(e->prog));
	rt_strlcpy(e->rule_name, s->rule_name, sizeof(e->rule_name));
	rt_strlcpy(e->ifname, s->ifname, sizeof(e->ifname));
	rt_strlcpy(e->zone, s->zone, sizeof(e->zone));
	e->vlan = s->vlan;
	e->pcp = s->pcp;
	e->tos_out = s->tos_out;
	e->tos_in = s->tos_in;
	e->ecn = s->t.ecn;
	e->ce_in = s->t.ce_in;
	e->laddr = s->laddr;
	e->raddr = s->raddr;
	e->lport = s->lport;
	e->rport = s->rport;
	e->event = (u8)event;
	e->why = s->why;
	e->dur = sess_now() - s->start;
	e->bout = s->bout;
	e->bin = s->bin;
	e->pout = s->pout;
	e->pin = s->pin;
	e->dout = s->bout - s->lout;
	e->din = s->bin - s->lin;
	e->sid = s->sid;
	rt_strlcpy(e->app, s->app, sizeof(e->app));
	rt_strlcpy(e->host, s->host, sizeof(e->host));
	e->no_dns = s->no_dns;
	e->rtt_us = s->rtt_us;
	e->retrans = s->retrans;
	e->acks_out = s->t.acks_out;
	e->acks_in = s->t.acks_in;
	e->syns_out = s->t.syns_out;
	e->syns_in = s->t.syns_in;
	e->flags_out = s->t.flags_out;
	e->flags_in = s->t.flags_in;
	/* a session's state then: TCP's own, UDP open, and closed at the end */
	e->state = event == POL_EV_END ? "closed" : s->proto != RT_IPPROTO_TCP ? "open" :
	           event == POL_EV_START ? "established" : s->t.state;
	rt_strlcpy(e->name, s->sni, sizeof(e->name));
	log_commit();
	s->lout = s->bout;
	s->lin = s->bin;
}

/* TCP's counters, read when they are wanted */
static void sess_tcp_counts(struct pol_sess *s)
{
	if (s->proto != RT_IPPROTO_TCP)
		return;
	rt_tcp_sess_counts(s->key, &s->t);
	s->bout = s->t.bytes_out;
	s->bin = s->t.bytes_in;
	s->pout = s->t.segs_out;
	s->pin = s->t.segs_in;
	s->rtt_us = s->t.rtt_us;
	s->retrans = s->t.retrans;
	s->tos_out = s->t.tos_out;
	s->tos_in = s->t.tos_in;
}

static void sess_free(int i)
{
	s16 *pp = &sess_hash[sess_bucket(sess[i].key, sess[i].proto, &sess[i].raddr, sess[i].rport)];

	while (*pp >= 0 && *pp != i)
		pp = &sess[*pp].next;
	if (*pp == i)
		*pp = sess[i].next;
	sess[i].key = NULL;
	sess_n--;
}

static void sess_end(int i, int why)
{
	struct pol_sess *s = &sess[i];

	s->why = (u8)why;
	sess_tcp_counts(s);
	if (s->logall)
		sess_log(s, POL_EV_END);
	sess_free(i);
}

int rt_policy_sess_open(const void *key, int proto, int dir, const char *prog, const rt_in6_addr *laddr, u16 lport,
                        const rt_in6_addr *raddr, u16 rport, const struct rt_netif *nif)
{
	struct pol_sess *s;
	int i, v6, rule, zone, log, b;

	/* Riptide's own sockets (no program: syslog, DNS, DHCP) are not checked
	 * by the policy, so they are not its sessions either */
	if (!rt_policy_active || !key || !prog || !prog[0] || (nif && (nif->flags & RT_IFF_LOOPBACK)))
		return -1;
	v6 = !rt_in6_is_v4mapped(raddr);
	if (always(v6, raddr))
		return -1;
	if (!sess) {
		if (!(sess = rt_zalloc(POL_SESSN * sizeof(*sess))))
			return -1;
		for (i = 0; i < POL_SESSH; i++)
			sess_hash[i] = -1;
	}
	if ((i = sess_find(key, proto, raddr, rport)) >= 0)
		return i;
	for (i = 0; i < POL_SESSN && sess[i].key; i++)
		;
	if (i == POL_SESSN) {
		/* full: the UDP conversation idle longest makes way */
		u32 now = sess_now(), idle = 0;
		int j, old = -1;
		for (j = 0; j < POL_SESSN; j++)
			if (sess[j].proto == RT_IPPROTO_UDP && now - sess[j].last >= idle) {
				idle = now - sess[j].last;
				old = j;
			}
		if (old < 0) {
			sess_dropped++;
			return -1;
		}
		sess_end(old, RT_SESS_AGED);
		i = old;
	}
	/* the interface: the one it came in on, else the route's to the peer */
	if (!nif)
		nif = route_if(v6, raddr);
	s = &sess[i];
	memset(s, 0, sizeof(*s));
	s->key = key;
	s->proto = (u8)proto;
	s->v6 = (u8)v6;
	s->dir = (u8)dir;
	rt_strlcpy(s->prog, prog ? base_name(prog) : "", sizeof(s->prog));
	(void)pol_decide(v6, dir, prog && prog[0] ? prog : NULL, (u8)proto, raddr, dir == RT_POL_IN ? lport : rport, &nif,
	                 lport, rport, &rule, &zone, &log, 0);
	if (zone < 0)
		zone = rt_policy_zone_of(nif);
	rt_strlcpy(s->rule_name, rule >= 0 ? rules[rule].name : "default", sizeof(s->rule_name));
	rt_strlcpy(s->zone, zone > 0 && zone <= nzones ? zones[zone - 1].name : ZONE_OTHER, sizeof(s->zone));
	if (nif) {
		rt_strlcpy(s->ifname, nif->name, sizeof(s->ifname));
		s->vlan = nif->vlan_id;
		s->pcp = nif->vlan_pcp_prio ? 0xff : nif->vlan_pcp;
	}
	s->logall = log == RT_POL_LOG_ALL;
	rt_strlcpy(s->app, app_of(rule >= 0 ? &rules[rule] : NULL, (u8)proto, dir == RT_POL_IN ? lport : rport),
	           sizeof(s->app));
	s->no_dns = name_of(raddr, s->host, sizeof(s->host)) < 0 && dir == RT_POL_OUT && !no_dns_expected(raddr, rport);
	sess_total++;
	if (s->no_dns)
		sess_nodns++;
	s->sid = sess_next_id++;
	if (!sess_next_id)
		sess_next_id = 1;
	if (laddr)
		s->laddr = *laddr;
	s->raddr = *raddr;
	s->lport = lport;
	s->rport = rport;
	s->start = s->last = s->interim = sess_now();
	b = sess_bucket(key, proto, raddr, rport);
	s->next = sess_hash[b];
	sess_hash[b] = (s16)i;
	sess_n++;
	if (s->logall) {
		sess_tcp_counts(s);       /* the handshake's SYNs and ACKs */
		sess_log(s, POL_EV_START);
	}
	return i;
}

void rt_policy_sess_close(const void *key, int why)
{
	int i = sess_find(key, RT_IPPROTO_TCP, NULL, 0);

	if (i >= 0)
		sess_end(i, why);
}

/* ---- DNS and TLS names, read from what goes by (nothing is changed) ---- */

/* the name at m[*off] into out ("" if it does not fit; a.b.c, no dot at
 * the end), following compression pointers; *off moves past it. 0, or -1
 * if it runs off the message */
static int dns_name(const u8 *m, u32 n, u32 *off, char *out, u32 outlen)
{
	u32 o = *off, k = 0, hops = 0;
	int jumped = 0, fits = 1;

	for (;;) {
		u8 c;
		if (o >= n)
			return -1;
		c = m[o];
		if ((c & 0xc0) == 0xc0) {
			if (o + 1 >= n || ++hops > 16)
				return -1;
			if (!jumped)
				*off = o + 2;
			jumped = 1;
			o = ((u32)(c & 0x3f) << 8) | m[o + 1];
			continue;
		}
		if (c & 0xc0)
			return -1;
		o++;
		if (!c)
			break;
		if (o + c > n)
			return -1;
		if (k + c + 2 > outlen)
			fits = 0;
		if (fits) {
			if (k)
				out[k++] = '.';
			memcpy(out + k, m + o, c);
			k += c;
		}
		o += c;
	}
	if (!jumped)
		*off = o;
	if (outlen)
		out[fits ? k : 0] = 0;
	return 0;
}

/* a DNS answer (m, n bytes): its question, code, how many A/AAAA records
 * and the first address into e. 0, or -1 if it is not one */
static int dns_answer(const u8 *m, u32 n, struct pol_log *e)
{
	u32 off = 12, i, an;

	if (n < 12 || !(m[2] & 0x80) || rt_get_be16(m + 4) != 1)
		return -1;
	e->rcode = m[3] & 15;
	an = rt_get_be16(m + 6);
	if (dns_name(m, n, &off, e->name, sizeof(e->name)) < 0 || off + 4 > n)
		return -1;
	e->qtype = rt_get_be16(m + off);
	off += 4;
	for (i = 0; i < an; i++) {
		char skip[2];
		u16 type, rdlen;
		if (dns_name(m, n, &off, skip, 0) < 0 || off + 10 > n)
			break;
		type = rt_get_be16(m + off);
		rdlen = rt_get_be16(m + off + 8);
		off += 10;
		if (off + rdlen > n)
			break;
		if ((type == 1 && rdlen == 4) || (type == 28 && rdlen == 16)) {
			rt_in6_addr a;
			if (type == 1) {
				u32 v4;
				memcpy(&v4, m + off, 4);
				rt_in6_set_v4mapped(&a, v4);
			} else
				memcpy(a.b, m + off, 16);
			seen_add(e->name, &a);
			if (!e->nans++) {
				if (type == 1) {
					u32 v4;
					memcpy(&v4, m + off, 4);          /* network order, as the resolver keeps them */
					rt_in6_set_v4mapped(&e->answer, v4);
				} else
					memcpy(e->answer.b, m + off, 16);
				e->has_answer = 1;
			}
		}
		off += rdlen;
	}
	return 0;
}

/* the server name (SNI, RFC 6066 3) of a TLS ClientHello at the start of
 * what a TCP connection sends; only what the first write holds is read */
int rt_tls_sni(const u8 *d, u32 n, char *out, u32 outlen)
{
	u32 o, end, el;

	/* a handshake record (22), TLS 1.0 or later, holding a ClientHello (1) */
	if (n < 43 || d[0] != 22 || d[1] != 3 || d[5] != 1)
		return -1;
	end = 5 + rt_get_be16(d + 3);
	if (end > n)
		end = n;
	o = 5 + 4 + 2 + 32;                         /* headers, version, random */
	if (o >= end)
		return -1;
	o += 1 + d[o];                              /* session id */
	if (o + 2 > end)
		return -1;
	o += 2 + rt_get_be16(d + o);                /* cipher suites */
	if (o >= end)
		return -1;
	o += 1 + d[o];                              /* compression */
	if (o + 2 > end)
		return -1;
	el = o + 2 + rt_get_be16(d + o);
	o += 2;
	if (el > end)
		el = end;
	while (o + 4 <= el) {
		u16 type = rt_get_be16(d + o), len = rt_get_be16(d + o + 2);
		o += 4;
		if (type == 0) {
			/* server_name_list: length, then type 0 (host_name), length, name */
			u16 nl;
			if (o + 5 > el || d[o + 2] != 0)
				return -1;
			nl = rt_get_be16(d + o + 3);
			if (o + 5 + nl > el || !nl || nl + 1u > outlen)
				return -1;
			memcpy(out, d + o + 5, nl);
			out[nl] = 0;
			for (o = 0; o < nl; o++)
				if (out[o] <= ' ' || out[o] > '~')
					out[o] = '?';
			return 0;
		}
		o += len;
	}
	return -1;
}

u32 rt_policy_sess_names(const void *tp, char *rule, u32 rlen, char *app, u32 alen, char *zone, u32 zlen,
                         char *host, u32 hlen, char *prog, u32 plen)
{
	int i;

	if (!rt_policy_active || !sess || (i = sess_find(tp, RT_IPPROTO_TCP, NULL, 0)) < 0)
		return 0;
	rt_strlcpy(rule, sess[i].rule_name, rlen);
	rt_strlcpy(app, sess[i].app, alen);
	rt_strlcpy(zone, sess[i].zone, zlen);
	rt_strlcpy(host, sess[i].host, hlen);
	if (!prog[0])
		rt_strlcpy(prog, sess[i].prog, plen);
	return sess[i].sid;
}

/* a program's DNS query over TCP (RFC 7766: a 2-byte length, then the
 * message), from its first write: logged with its question; the answer
 * isn't followed (it comes later, in the receive queue) */
static void sess_dns_tcp(struct pol_sess *s, const u8 *d, u32 len)
{
	struct pol_log *e;
	const u8 *m = d + 2;           /* the message after its length */
	u32 off = 12, n;

	if (!dns_log_on || len < 14 || (m[2] & 0x80) || rt_get_be16(m + 4) != 1)
		return;
	n = rt_get_be16(d);
	if (n > len - 2)
		n = len - 2;           /* the rest of it comes in later writes */
	if (!(e = log_slot()))
		return;
	if (dns_name(m, n, &off, e->name, sizeof(e->name)) < 0 || off + 4 > n) {
		memset(e, 0, sizeof(*e));
		return;
	}
	e->qtype = rt_get_be16(m + off);
	e->rcode = 0xff;
	e->dns_ms = 0xffffffffu;
	e->event = POL_EV_DNS;
	e->rule = -1;
	e->action = RT_POL_ALLOW;
	e->dir = RT_POL_OUT;
	e->v6 = s->v6;
	e->proto = RT_IPPROTO_TCP;
	e->sid = s->sid;
	rt_strlcpy(e->prog, s->prog, sizeof(e->prog));
	rt_strlcpy(e->rule_name, s->rule_name, sizeof(e->rule_name));
	rt_strlcpy(e->ifname, s->ifname, sizeof(e->ifname));
	rt_strlcpy(e->zone, s->zone, sizeof(e->zone));
	rt_strlcpy(e->app, s->app, sizeof(e->app));
	e->laddr = s->laddr;
	e->raddr = s->raddr;
	e->lport = s->lport;
	e->rport = s->rport;
	log_commit();
}

void rt_policy_sess_tls(const void *key, const u8 *data, u32 len)
{
	int i;

	if (!rt_policy_active || (i = sess_find(key, RT_IPPROTO_TCP, NULL, 0)) < 0)
		return;
	if (sess[i].rport == 53 && sess[i].dir == RT_POL_OUT) {
		sess_dns_tcp(&sess[i], data, len);
		return;
	}
	(void)rt_tls_sni(data, len, sess[i].sni, sizeof(sess[i].sni));
}

/* a program's own DNS query (to port 53) and its answer: the query's ID
 * and time are kept, the answer is logged with its question */
static void sess_dns(struct pol_sess *s, int dir, const u8 *d, u32 len)
{
	struct pol_log *e;
	int j;

	if (!d || len < 12 || s->rport != 53 || !dns_log_on)
		return;
	if (dir == RT_POL_OUT) {
		if (d[2] & 0x80)
			return;
		s->dns_id[s->dns_next] = rt_get_be16(d);
		s->dns_t[s->dns_next] = rt_now_ms();
		s->dns_wait |= (u8)(1u << s->dns_next);
		s->dns_next ^= 1;
		return;
	}
	for (j = 0; j < 2 && !((s->dns_wait >> j & 1) && s->dns_id[j] == rt_get_be16(d)); j++)
		;
	if (j == 2 || !(e = log_slot()))
		return;           /* not an answer to a query it sent: not logged */
	if (dns_answer(d, len, e) < 0) {
		memset(e, 0, sizeof(*e));
		return;
	}
	e->dns_ms = rt_now_ms() - s->dns_t[j];
	s->dns_wait &= (u8)~(1u << j);
	e->event = POL_EV_DNS;
	e->rule = -1;
	e->action = RT_POL_ALLOW;
	e->dir = RT_POL_OUT;
	e->v6 = s->v6;
	e->proto = RT_IPPROTO_UDP;
	e->sid = s->sid;
	rt_strlcpy(e->prog, s->prog, sizeof(e->prog));
	rt_strlcpy(e->rule_name, s->rule_name, sizeof(e->rule_name));
	rt_strlcpy(e->ifname, s->ifname, sizeof(e->ifname));
	rt_strlcpy(e->zone, s->zone, sizeof(e->zone));
	rt_strlcpy(e->app, s->app, sizeof(e->app));
	e->laddr = s->laddr;
	e->raddr = s->raddr;
	e->lport = s->lport;
	e->rport = s->rport;
	log_commit();
}

/* a program's lookup through Riptide's resolver (gethostbyname,
 * getaddrinfo): its name, what was asked, the result and how long */
void rt_policy_dns_lookup(const char *name, u16 qtype, int r, const rt_in6_addr *first, u32 ms)
{
	char prog[16];
	struct pol_log *e;
	int locked;

	if (!rt_policy_active || !dns_log_on || !name)
		return;
	rt_os_program_name(prog, sizeof(prog));
	if (!prog[0])
		return;          /* Riptide's own (NTP, syslog): not a program's */
	if (!(locked = rt_lock_held()))
		rt_lock();
	if ((e = log_slot()) != NULL) {
		e->event = POL_EV_DNS;
		e->rule = -1;
		e->action = RT_POL_ALLOW;
		e->dir = RT_POL_OUT;
		e->proto = RT_IPPROTO_UDP;
		rt_strlcpy(e->prog, base_name(prog), sizeof(e->prog));
		rt_strlcpy(e->rule_name, "-", sizeof(e->rule_name));
		rt_strlcpy(e->app, "dns", sizeof(e->app));
		rt_strlcpy(e->name, name, sizeof(e->name));
		e->qtype = qtype;
		/* the resolver's answer, as the DNS codes it stands for */
		e->rcode = r >= 0 || r == -RT_NO_DATA ? 0 : r == -RT_HOST_NOT_FOUND ? 3 : 2;
		e->nans = r > 0 ? (u8)(r > 255 ? 255 : r) : 0;
		if (r > 0 && first) {
			e->answer = *first;
			e->has_answer = 1;
		}
		e->dns_ms = ms;
		e->v6 = e->has_answer && !rt_in6_is_v4mapped(&e->answer);
		log_commit();
	}
	if (!locked)
		rt_unlock();
}

void rt_policy_sess_udp(const void *so, int dir, const rt_in6_addr *laddr, u16 lport, const rt_in6_addr *raddr,
                        u16 rport, u32 len, u8 tos, const struct rt_netif *nif, const char *prog, const u8 *data)
{
	int i;

	if (!rt_policy_active)
		return;
	/* one datagram to many: not a conversation */
	if (rt_in6_is_v4mapped(raddr) ? (rt_ip_is_multicast(rt_in6_v4(raddr)) || rt_in6_v4(raddr) == 0xffffffffu)
	                              : rt_in6_is_mcast(raddr))
		return;
	i = sess_find(so, RT_IPPROTO_UDP, raddr, rport);
	if (i < 0 && (i = rt_policy_sess_open(so, RT_IPPROTO_UDP, dir, prog, laddr, lport, raddr, rport, nif)) < 0)
		return;
	sess[i].last = sess_now();
	if (dir == RT_POL_OUT) {
		sess[i].bout += len;
		sess[i].pout++;
		sess[i].tos_out = tos;
	} else {
		sess[i].bin += len;
		sess[i].pin++;
		sess[i].tos_in = tos;
		if (rt_in6_is_unspec(&sess[i].laddr) && laddr)
			sess[i].laddr = *laddr;
	}
	sess_dns(&sess[i], dir, data, len);
}

void rt_policy_sess_gone(const void *so)
{
	int i;

	for (i = 0; sess && i < POL_SESSN; i++)
		if (sess[i].key == so && sess[i].proto == RT_IPPROTO_UDP)
			sess_end(i, RT_SESS_CLOSED);
}

/* the policy changed: each session is decided again; one it no longer
 * allows ends (TCP with a reset; UDP's socket checks its next datagram),
 * the others take the rule and log level that now decide them */
static void sess_rematch_all(void)
{
	int i;

	sess_rematch = 0;
	for (i = 0; i < POL_SESSN; i++) {
		struct pol_sess *s = &sess[i];
		const struct rt_netif *nif = s->ifname[0] ? rt_netif_find(s->ifname) : NULL;
		int rule, zone, log, a;
		if (!s->key)
			continue;
		a = !rt_policy_active ? RT_POL_ALLOW :
		    pol_decide(s->v6, s->dir, s->prog[0] ? s->prog : NULL, s->proto, &s->raddr,
		               s->dir == RT_POL_IN ? s->lport : s->rport, &nif, s->lport, s->rport, &rule, &zone, &log, 0);
		if (a != RT_POL_ALLOW) {
			if (s->proto == RT_IPPROTO_TCP)
				rt_tcp_sess_abort(s->key, RT_SESS_POLICY);   /* its close ends the session */
			if (s->key)
				sess_end(i, RT_SESS_POLICY);
			continue;
		}
		if (rt_policy_active) {
			rt_strlcpy(s->rule_name, rule >= 0 ? rules[rule].name : "default", sizeof(s->rule_name));
			s->logall = log == RT_POL_LOG_ALL;
		}
	}
}

/* once a second while there are sessions: UDP that went quiet ends,
 * long ones log how far they have got */
static void sess_tick(void)
{
	u32 now = sess_now();
	int i;

	if (sess_rematch)
		sess_rematch_all();
	for (i = 0; i < POL_SESSN; i++) {
		struct pol_sess *s = &sess[i];
		if (!s->key)
			continue;
		/* DNS is a question and an answer: it goes sooner */
		if (s->proto == RT_IPPROTO_UDP &&
		    now - s->last >= (s->rport == 53 || s->lport == 53 ? (sess_udpidle_s < 10 ? sess_udpidle_s : 10)
		                                                       : sess_udpidle_s)) {
			sess_end(i, RT_SESS_AGED);
			continue;
		}
		if (s->logall && sess_interim_s && now - s->interim >= sess_interim_s) {
			s->interim = now;
			sess_tcp_counts(s);
			sess_log(s, POL_EV_INTERIM);
		}
	}
}

int rt_policy_stealth(int v6, const struct rt_netif *nif)
{
	int z;

	if (!rt_policy_active)
		return 0;
	z = nzones ? rt_policy_zone_of(nif) : 0;
	if (z > 0 && zones[z - 1].in != ZONE_IN_UNSET)
		return zones[z - 1].in == RT_POL_DROP;
	return defs[v6 ? 1 : 0][RT_POL_IN].action == RT_POL_DROP;
}

/* a SYN or datagram to a port nothing listens on: decided as any inbound
 * packet (the rule or zone default that matches it counts and logs it, as
 * a firewall's deny log has the probes), and 1 if it is dropped: no
 * reset or port unreachable goes back. Loopback is never checked. */
int rt_policy_closed(int v6, const struct rt_netif *nif, u8 proto, const rt_in6_addr *raddr, u16 rport,
                     const rt_in6_addr *laddr, u16 lport)
{
	if (!rt_policy_active || (nif && (nif->flags & RT_IFF_LOOPBACK)) || always(v6, raddr))
		return 0;
	return rt_policy_check(v6, RT_POL_IN, NULL, proto, raddr, lport, nif, laddr, lport, rport, NULL) == RT_POL_DROP;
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
		if (!rt_strncasecmp(s, services[i].name, n) && (s[n] == 0 || s[n] == ',' || s[n] == '-' || s[n] == ':' || s[n] == '/')) {
			*out = services[i].port;
			*end = s + n;
			return 0;
		}
	}
	return -1;
}

static int parse_ports(const char *s, struct pol_ports *ports, u8 *n)
{
	const char *e;

	while (*s) {
		struct pol_ports p;
		if (*n >= POL_MAXPORTS || parse_port(s, &e, &p.lo) < 0)
			return -1;
		p.hi = p.lo;
		if (*e == '-' && (parse_port(e + 1, &e, &p.hi) < 0 || p.hi < p.lo))
			return -1;
		if (*e && *e != ',')
			return -1;
		ports[(*n)++] = p;
		s = *e ? e + 1 : e;
	}
	return *n ? 0 : -1;
}

/* "www.example.com", "*.aminet.net": letters, digits, '-', '.', '*' and
 * '?', with at least one letter or wildcard and no ':' (IPv6) */
static int is_host_pattern(const char *s)
{
	int named = 0;

	for (; *s; s++) {
		char c = *s;
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '*' || c == '?' || c == '_')
			named = 1;
		else if (!(c >= '0' && c <= '9') && c != '-' && c != '.')
			return 0;
	}
	return named;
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
			r->hosts[0] = 0;
			continue;
		}
		if (is_host_pattern(item)) {
			u32 l = (u32)strlen(r->hosts);
			if (l + n + 2 > sizeof(r->hosts))
				return -1;
			rt_snprintf(r->hosts + l, sizeof(r->hosts) - l, "%s%s", l ? "," : "", item);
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
/* RT_SESS_*: why a session ended (as a firewall's session end reason) */
static const char *const sess_why_names[] = { "tcp-fin", "tcp-rst-from-peer", "tcp-rst-from-amiga", "aged-out",
                                              "closed", "timeout", "policy", "cleared" };
static const char *const log_names[] = { "off", "denied", "all", "as the zone" };

static const char rule_usage[] =
	"usage: policy ipv4|ipv6 out|in allow|deny|drop [name=TEXT] [program=A,B*] [zone=NAME] "
	"[address=A,P/N,X-Y,NAME,*.DOMAIN] [proto=tcp|udp|icmp] [sport=P,X-Y] [port=P,X-Y] [app=NAME,...]\n"
	"       [log=off|denied|all] [disabled]\n"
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
	r.log = RT_POL_LOG_UNSET;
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
			if (rt_strcasecmp(v, "any") && parse_ports(v, r.port, &r.nport) < 0) {
				rt_snprintf(out, outlen, "policy: bad port list '%s'", v);
				return -RT_EINVAL;
			}
		} else if (kl == 5 && !rt_strncasecmp(k, "sport", 5)) {
			if (rt_strcasecmp(v, "any") && parse_ports(v, r.sport, &r.nsport) < 0) {
				rt_snprintf(out, outlen, "policy: bad source port list '%s'", v);
				return -RT_EINVAL;
			}
		} else if (kl == 3 && !rt_strncasecmp(k, "app", 3)) {
			char nm[16];
			const char *q = v;
			r.napp = 0;
			while (*q && rt_strcasecmp(v, "any")) {
				u32 n = 0;
				while (*q && *q != ',' && n + 1 < sizeof(nm))
					nm[n++] = *q++;
				nm[n] = 0;
				if (*q && *q != ',')
					goto bad;
				if (*q == ',')
					q++;
				if (!n)
					continue;
				if (r.napp >= POL_RULEAPPS) {
					rt_snprintf(out, outlen, "policy: at most %d apps in a rule", POL_RULEAPPS);
					return -RT_EINVAL;
				}
				if (!(r.app[r.napp] = app_named(nm))) {
					rt_snprintf(out, outlen, "policy: no app '%s' (policy apps lists them)", nm);
					return -RT_EINVAL;
				}
				r.napp++;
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
	if (r.napp && (r.proto || r.nport)) {
		rt_snprintf(out, outlen, "policy: app= takes the place of proto= and port=");
		return -RT_EINVAL;
	}
	if ((r.nport || r.nsport) && r.proto != RT_IPPROTO_TCP && r.proto != RT_IPPROTO_UDP && r.proto) {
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
	if (r.nsport && r.dir == RT_POL_OUT)
		out_sport = 1;
	update_active();
	{
		int by = shadowed_by(nrules - 1);
		if (by >= 0)
			rt_log(RT_LOG_WARN, "policy: rule %d \"%s\" can never match: rule %d \"%s\" above it takes everything it would",
			       rule_number(nrules - 1), r.name, rule_number(by), rules[by].name);
	}
	return 0;
bad:
	rt_snprintf(out, outlen, "%s", rule_usage);
	return -RT_EINVAL;
}

/* ---- shadowed rules ---- */

/* does list a take every program list b names? Only when that's certain:
 * a is empty, or each of b's names is one of a's, or matches one of a's
 * patterns while having no wildcard of its own */
static int prog_covers(const char *a, const char *b)
{
	char item[48];
	const char *s = b;
	u32 n;

	if (!a[0])
		return 1;
	if (!b[0])
		return 0;
	while (*s) {
		for (n = 0; *s && *s != ','; s++)
			if (n + 1 < sizeof(item))
				item[n++] = *s;
		item[n] = 0;
		if (*s == ',')
			s++;
		if (!n)
			continue;
		if (strchr(item, '*') || strchr(item, '?')) {
			/* a pattern: only the same pattern, or "*", takes it */
			const char *t = a;
			int found = 0;
			char ai[48];
			u32 m;
			while (*t && !found) {
				for (m = 0; *t && *t != ','; t++)
					if (m + 1 < sizeof(ai))
						ai[m++] = *t;
				ai[m] = 0;
				if (*t == ',')
					t++;
				found = !strcmp(ai, "*") || !rt_strcasecmp(ai, item);
			}
			if (!found)
				return 0;
		} else if (!prog_match(a, item)) {
			return 0;
		}
	}
	return 1;
}

static int ranges_cover(const struct pol_range *a, int na, const struct pol_range *b, int nb)
{
	int i, j;

	if (!na)
		return 1;
	if (!nb)
		return 0;
	for (j = 0; j < nb; j++) {
		for (i = 0; i < na; i++)
			if (memcmp(b[j].lo.b, a[i].lo.b, 16) >= 0 && memcmp(b[j].hi.b, a[i].hi.b, 16) <= 0)
				break;
		if (i == na)
			return 0;
	}
	return 1;
}

static int ports_cover(const struct pol_ports *a, int na, const struct pol_ports *b, int nb)
{
	int i, j;

	if (!na)
		return 1;
	if (!nb)
		return 0;
	for (j = 0; j < nb; j++) {
		for (i = 0; i < na; i++)
			if (b[j].lo >= a[i].lo && b[j].hi <= a[i].hi)
				break;
		if (i == na)
			return 0;
	}
	return 1;
}

/* a's addresses and names take all of b's: a has none (any address), or
 * the same names and its ranges hold b's */
static int hosts_cover(const struct pol_rule *a, const struct pol_rule *b)
{
	if (!a->naddr && !a->hosts[0])
		return 1;               /* a: any address */
	if (!b->naddr && !b->hosts[0])
		return 0;               /* b: any address, a: some */
	if (b->hosts[0] && (!a->hosts[0] || !prog_covers(a->hosts, b->hosts)))
		return 0;
	if (b->naddr && (!a->naddr || !ranges_cover(a->addr, a->naddr, b->addr, b->naddr)))
		return 0;
	return 1;
}

/* does rule a (earlier) match every connection rule b would? */
static int rule_covers(const struct pol_rule *a, const struct pol_rule *b)
{
	int i, j;

	if (a->disabled || a->v6 != b->v6 || a->dir != b->dir)
		return 0;
	if (a->zone >= 0 && a->zone != b->zone)
		return 0;
	if (a->proto && a->proto != b->proto)
		return 0;
	if (a->napp) {
		/* each of b's apps is one of a's (b without apps matches more) */
		if (!b->napp)
			return 0;
		for (j = 0; j < b->napp; j++) {
			for (i = 0; i < a->napp && a->app[i] != b->app[j]; i++)
				;
			if (i == a->napp)
				return 0;
		}
	}
	return ports_cover(a->port, a->nport, b->port, b->nport) &&
	       ports_cover(a->sport, a->nsport, b->sport, b->nsport) &&
	       hosts_cover(a, b) && prog_covers(a->program, b->program);
}

/* the first rule before rules[n] that takes everything it would, or -1 */
static int shadowed_by(int n)
{
	int i;

	if (rules[n].disabled)
		return -1;
	for (i = 0; i < n; i++)
		if (rule_covers(&rules[i], &rules[n]))
			return i;
	return -1;
}

/* rules[i]'s number in its family and direction's list, from 1 */
static int rule_number(int i)
{
	int j, num = 0;

	for (j = 0; j <= i; j++)
		if (rules[j].v6 == rules[i].v6 && rules[j].dir == rules[i].dir)
			num++;
	return num;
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
		n = cat(o, len, n, strchr(r->program, ' ') ? " program=\"%s\"" : " program=%s", r->program);
	if (r->zone >= 0)
		n = cat(o, len, n, " zone=%s", r->zone ? zones[r->zone - 1].name : ZONE_OTHER);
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
	if (r->hosts[0])
		n = cat(o, len, n, "%s%s", r->naddr ? "," : " address=", r->hosts);
	if (r->proto)
		n = cat(o, len, n, " proto=%s", r->proto == RT_IPPROTO_TCP ? "tcp" :
		                      r->proto == RT_IPPROTO_UDP ? "udp" : "icmp");
	for (i = 0; i < r->nsport && n < len; i++) {
		n = cat(o, len, n, "%s%u", i ? "," : " sport=", (unsigned)r->sport[i].lo);
		if (r->sport[i].hi != r->sport[i].lo)
			n = cat(o, len, n, "-%u", (unsigned)r->sport[i].hi);
	}
	for (i = 0; i < r->nport && n < len; i++) {
		n = cat(o, len, n, "%s%u", i ? "," : " port=", (unsigned)r->port[i].lo);
		if (r->port[i].hi != r->port[i].lo)
			n = cat(o, len, n, "-%u", (unsigned)r->port[i].hi);
	}
	for (i = 0; i < r->napp && n < len; i++)
		n = cat(o, len, n, "%s%s", i ? "," : " app=", app_at(r->app[i])->name);
	if (r->log != RT_POL_LOG_UNSET)
		n = cat(o, len, n, " log=%s", log_names[r->log]);
	if (r->disabled)
		n = cat(o, len, n, " disabled");
	return n;
}

/* "tcp/80,443 udp/53 icmp": the app's ranges, one protocol after the other */
static u32 app_text(char *o, u32 len, u32 k, const struct rt_pol_app *a)
{
	int j;
	u8 last = 0;
	for (j = 0; j < a->n; j++) {
		const struct rt_pol_svc *s = &a->s[j];
		if (s->proto != last || !s->lo)
			k = cat(o, len, k, " %s", s->proto == RT_IPPROTO_TCP ? "tcp" : s->proto == RT_IPPROTO_UDP ? "udp" :
			                          "icmp");
		if (s->lo)
			k = cat(o, len, k, "%c%u", s->proto == last && j ? ',' : '/', (unsigned)s->lo);
		if (s->lo && s->hi != s->lo)
			k = cat(o, len, k, "-%u", (unsigned)s->hi);
		last = s->lo ? s->proto : 0;
	}
	return k;
}

static void status(char *o, u32 len)
{
	u32 k = 0;
	int i, v, d;

	k = cat(o, len, k, "policy: %s, %d rule%s, %d zone%s besides " ZONE_OTHER "\n",
	                      pol_on ? "on" : "off (everything allowed)", nrules, nrules == 1 ? "" : "s",
	                      nzones, nzones == 1 ? "" : "s");
	for (i = 0; i < nzones && k < len; i++)
		k = cat(o, len, k, "zone %s %s%s%s%s%s\n", zones[i].name, zones[i].ifs,
		        zones[i].in != ZONE_IN_UNSET ? " in=" : "",
		        zones[i].in != ZONE_IN_UNSET ? action_names[zones[i].in] : "",
		        zones[i].log != RT_POL_LOG_UNSET ? " log=" : "",
		        zones[i].log != RT_POL_LOG_UNSET ? log_names[zones[i].log] : "");
	for (i = 0; i < napps && k < len; i++) {
		k = cat(o, len, k, "policy app %s", apps[i].name);
		k = app_text(o, len, k, &apps[i]);
		k = cat(o, len, k, "\n");
	}
	if (lf.path[0] && k < len)
		k = cat(o, len, k, "log file %s (rotated at %lu KB, %lu kept)%s\n", lf.path,
		        (unsigned long)(lf.size / 1024u), (unsigned long)lf.keep,
		        lf.failed ? ": cannot write it" : "");
	if (sl.on && k < len) {
		k = cat(o, len, k, "syslog to ");
		k = put_addr(o, len, k, &sl.addr);
		k = cat(o, len, k, " port %u, facility local%u\n", (unsigned)sl.port, (unsigned)(sl.facility - 16));
	}
	if (!dns_log_on && k < len)
		k = cat(o, len, k, "DNS lookups not logged (policy dnslog off)\n");
	if (plog_lost && k < len)
		k = cat(o, len, k, "(%lu log entries not sent: they came faster than the outputs took them)\n",
		        (unsigned long)plog_lost);
	for (v = 0; v < 2; v++)
		for (d = 0; d < 2; d++) {
			int num = 0;
			k = cat(o, len, k, "%s %s:\n", v ? "IPv6" : "IPv4", d ? "inbound" : "outbound");
			for (i = 0; i < nrules && k < len; i++) {
				if (rules[i].v6 != v || rules[i].dir != d)
					continue;
				int by = shadowed_by(i);
				k = cat(o, len, k, " %2d ", ++num);
				k = rule_text(o, len, k, &rules[i]);
				k = cat(o, len, k, "  [hits %lu]\n", (unsigned long)rules[i].hits);
				if (by >= 0)
					k = cat(o, len, k, "      ^ never matches: rule %d \"%s\" above takes everything it would\n",
					        rule_number(by), rules[by].name);
			}
			k = cat(o, len, k, "    default %s, log %s  [hits %lu]\n",
			                      action_names[defs[v][d].action],
			                      defs[v][d].log == RT_POL_LOG_UNSET && !zone_logs ? (d ? "denied" : "all") :
			                      log_names[defs[v][d].log], (unsigned long)defs[v][d].hits);
		}
	if (len > 24 && k + 1 >= len)
		rt_strlcpy(o + len - 24, "\n(listing cut short)\n", 24);
}

/* ---- "policy report": the security report (RiptidePrefs' Report page) ---- */

#define REP_TOP 5
struct rep_top {
	char key[48];
	u32  n;
};

static void top_add(struct rep_top *t, const char *key, u32 n)
{
	int i, low = 0;

	for (i = 0; i < REP_TOP; i++)
		if (t[i].n && !strcmp(t[i].key, key)) {
			t[i].n += n;
			return;
		}
	for (i = 1; i < REP_TOP; i++)
		if (t[i].n < t[low].n)
			low = i;
	if (t[low].n < n || !t[low].n) {
		rt_strlcpy(t[low].key, key, sizeof(t[low].key));
		t[low].n = n;
	}
}

/* the report fits 50 columns (both editors show that much): an item
 * that would go past it starts a new line, indented */
#define REP_COLS 50
static u32 rep_item(char *o, u32 len, u32 k, u32 *line, const char *sep, const char *item)
{
	u32 w = (u32)strlen(sep) + (u32)strlen(item);

	if (k - *line + w > REP_COLS && k - *line > 6) {
		k = cat(o, len, k, "%s\n", sep[0] == ',' ? "," : "");
		*line = k;
		k = cat(o, len, k, "    %s", item);
		return k;
	}
	return cat(o, len, k, "%s%s", sep, item);
}

static u32 top_line(char *o, u32 len, u32 k, const char *what, struct rep_top *t)
{
	int i, j, any = 0;
	u32 line = k;
	char item[64];

	for (i = 0; i < REP_TOP; i++) {
		int best = -1;
		for (j = 0; j < REP_TOP; j++)
			if (t[j].n && (best < 0 || t[j].n > t[best].n))
				best = j;
		if (best < 0)
			break;
		rt_snprintf(item, sizeof(item), "%s %lu", t[best].key, (unsigned long)t[best].n);
		k = rep_item(o, len, k, &line, any ? ", " : what, item);
		t[best].n = 0;
		any = 1;
	}
	return any ? cat(o, len, k, "\n") : k;
}

static u32 bar(char *o, u32 len, u32 k, u32 n, u32 max)
{
	u32 w = max ? (u32)(((u64)n * 8u + max - 1u) / max) : 0;

	if (w)
		k = cat(o, len, k, " ");
	while (w-- && k < len)
		k = cat(o, len, k, "#");
	return k;
}

static u32 rep_rule(char *o, u32 len, u32 k, int num, const char *name, int action, int v6, int dir, u32 hits,
                    u32 max)
{
	static const char *const dirs[2] = { "out", "in" };

	if (num)
		k = cat(o, len, k, "  %2d %-14.14s", num, name);
	else
		k = cat(o, len, k, "     %-14.14s", name);
	k = cat(o, len, k, " %-5s %s %-3s %6lu", action_names[action], v6 ? "IPv6" : "IPv4", dirs[dir],
	        (unsigned long)hits);
	k = bar(o, len, k, hits, max);
	return cat(o, len, k, "\n");
}


/* IPv6 on an interface besides loopback ("ipv6 off": nothing comes in) */
static int ip6_in_use(void)
{
	const struct rt_netif *n;

	for (n = rt_netif_list(); n; n = n->next)
		if (n->type != RT_IFT_LOOP && rt_ip6_ifenabled(n))
			return 1;
	return 0;
}

static void report(char *o, u32 len)
{
	struct rep_top progs[REP_TOP], to[REP_TOP], from[REP_TOP];
	u32 k = 0, tot[3] = { 0, 0, 0 }, max = 0, n, i, line;
	int v, d, j, nshadow = 0, nunused = 0, warn = 0;
	char a[48];

	k = cat(o, len, k, "Security report: firewall %s, %d rule%s, %d zone%s\n", pol_on ? "on" : "OFF", nrules,
	        nrules == 1 ? "" : "s", nzones, nzones == 1 ? "" : "s");
	for (j = 0; j < nrules; j++) {
		tot[rules[j].action] += rules[j].hits;
		if (rules[j].hits > max)
			max = rules[j].hits;
	}
	for (v = 0; v < 2; v++)
		for (d = 0; d < 2; d++) {
			tot[defs[v][d].action] += defs[v][d].hits;
			if (defs[v][d].hits > max)
				max = defs[v][d].hits;
		}
	if (stats_zeroed) {
		u32 m = (rt_now_ms() - stats_ms) / 60000u;
		k = cat(o, len, k, "Since policy zero, %luh %02lum ago:\n", (unsigned long)(m / 60u), (unsigned long)(m % 60u));
	} else {
		k = cat(o, len, k, "Since Riptide started:\n");
	}
	k = cat(o, len, k, "  %lu allowed, %lu denied, %lu dropped\n", (unsigned long)tot[RT_POL_ALLOW],
	        (unsigned long)tot[RT_POL_DENY], (unsigned long)tot[RT_POL_DROP]);
	k = cat(o, len, k, "  %lu sessions, %d open now\n", (unsigned long)sess_total, sess_n);
	k = cat(o, len, k, "  %lu went to addresses no DNS lookup gave\n", (unsigned long)sess_nodns);
	if (sess_dropped)
		k = cat(o, len, k, "  %lu not tracked: the table (%d) was full\n", (unsigned long)sess_dropped, POL_SESSN);

	/* the rules by hits, then the defaults */
	k = cat(o, len, k, "\nRules, most used first, with their hits:\n");
	{
		u8 done[RT_POL_MAXRULES];
		memset(done, 0, sizeof(done));
		for (n = 0; n < (u32)nrules && k < len; n++) {
			int best = -1;
			for (j = 0; j < nrules; j++)
				if (!done[j] && (best < 0 || rules[j].hits > rules[best].hits))
					best = j;
			if (best < 0)
				break;
			done[best] = 1;
			k = rep_rule(o, len, k, rule_number(best), rules[best].name, rules[best].action, rules[best].v6,
			             rules[best].dir, rules[best].hits, max);
		}
	}
	for (v = 0; v < 2; v++)
		for (d = 0; d < 2; d++)
			k = rep_rule(o, len, k, 0, "default", defs[v][d].action, v, d, defs[v][d].hits, max);

	/* who was turned away most, from the log in memory */
	memset(progs, 0, sizeof(progs));
	memset(to, 0, sizeof(to));
	memset(from, 0, sizeof(from));
	for (i = 0; i < plog_count; i++) {
		const struct pol_log *e = &plog[(plog_head + POL_LOGN - plog_count + i) % POL_LOGN];
		u32 c = 1u + e->repeat;
		if (e->event != POL_EV_DECIDE || e->action == RT_POL_ALLOW)
			continue;
		put_addr(a, sizeof(a), 0, &e->raddr);
		if (e->dir == RT_POL_OUT) {
			top_add(progs, e->prog[0] ? e->prog : "-", c);
			top_add(to, e->host[0] ? e->host : a, c);
		} else {
			top_add(from, a, c);
		}
	}
	k = cat(o, len, k, "\nTurned away most (the log in memory, %lu entr%s):\n", (unsigned long)plog_count,
	        plog_count == 1 ? "y" : "ies");
	n = k;
	k = top_line(o, len, k, "  programs: ", progs);
	k = top_line(o, len, k, "  going to: ", to);
	k = top_line(o, len, k, "  coming from: ", from);
	if (k == n)
		k = cat(o, len, k, "  nothing\n");

	/* things worth a look */
	k = cat(o, len, k, "\nWorth a look:\n");
	if (!pol_on) {
		k = cat(o, len, k, "  ! The firewall is off: everything is allowed\n    (policy on turns it on).\n");
		warn++;
	}
	for (j = 0, n = 0; j < nzones; j++)
		if (zones[j].in != ZONE_IN_UNSET)
			n++;               /* zones with an inbound default of their own */
	for (v = 0; v < 2; v++)
		if (pol_on && defs[v][RT_POL_IN].action == RT_POL_ALLOW && !n && (!v || ip6_in_use())) {
			k = cat(o, len, k, "  ! %s connections no rule covers are let in:\n"
			                   "    fine behind a router; on an open network\n"
			                   "    set the inbound default to deny.\n", v ? "IPv6" : "IPv4");
			warn++;
		}
	for (j = 0; j < nrules && k < len; j++) {
		int by = shadowed_by(j);
		if (by >= 0) {
			k = cat(o, len, k, "  ! Rule %d \"%s\" never matches:\n    rule %d \"%s\" takes it all.\n",
			        rule_number(j), rules[j].name, rule_number(by), rules[by].name);
			nshadow++;
		} else if (!rules[j].hits && !rules[j].disabled) {
			nunused++;
		}
	}
	if (nunused) {
		int first = 1;
		line = k;
		k = cat(o, len, k, "  - Not used yet:");
		for (j = 0; j < nrules && k < len; j++)
			if (shadowed_by(j) < 0 && !rules[j].hits && !rules[j].disabled) {
				rt_snprintf(a, sizeof(a), "\"%s\"", rules[j].name);
				k = rep_item(o, len, k, &line, first ? " " : ", ", a);
				first = 0;
			}
		k = cat(o, len, k, "\n");
	}
	if (sess_nodns) {
		k = cat(o, len, k, "  ! %lu connection%s went to addresses no DNS\n"
		                   "    lookup gave: see policy sessions.\n", (unsigned long)sess_nodns,
		        sess_nodns == 1 ? "" : "s");
		warn++;
	}
	if (!lf.path[0] && !sl.on)
		k = cat(o, len, k, "  - The log is kept only in memory: a log file\n    or syslog keeps it.\n");
	if (lf.failed) {
		k = cat(o, len, k, "  ! The log file cannot be written:\n    %s\n", lf.path);
		warn++;
	}
	if (plog_lost) {
		k = cat(o, len, k, "  ! %lu log entries were lost: they came\n    faster than they could go out.\n",
		        (unsigned long)plog_lost);
		warn++;
	}
	if (!warn && !nshadow)
		k = cat(o, len, k, "  Nothing: all looks well.\n");
	if (len > 24 && k + 1 >= len)
		rt_strlcpy(o + len - 24, "\n(report cut short)\n", 24);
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

static const char *qtype_name(u16 t, char *b);
static const char *rcode_name(u8 r, char *b);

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
		if (e->event == POL_EV_DNS) {
			char b1[8], b2[8];
			k = cat(o, len, k, " dns %s %s %s %s", e->prog[0] ? e->prog : "-", e->name[0] ? e->name : "-",
			        qtype_name(e->qtype, b1), e->rcode == 0xff ? "query over TCP" : rcode_name(e->rcode, b2));
			if (e->nans)
				k = cat(o, len, k, " %u answer%s", (unsigned)e->nans, e->nans == 1 ? "" : "s");
			if (e->has_answer) {
				k = cat(o, len, k, " ");
				k = put_addr(o, len, k, &e->answer);
			}
			if (e->dns_ms != 0xffffffffu)
				k = cat(o, len, k, " %lu ms", (unsigned long)e->dns_ms);
			if (e->sid) {
				k = cat(o, len, k, " from ");
				k = put_addr(o, len, k, &e->raddr);
				k = cat(o, len, k, " #%lu", (unsigned long)e->sid);
			}
			k = cat(o, len, k, "\n");
			continue;
		}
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
		if (e->host[0])
			k = cat(o, len, k, " (%s)", e->host);
		if (e->name[0])
			k = cat(o, len, k, " sni %s", e->name);
		if (e->ifname[0])
			k = cat(o, len, k, " %s", e->ifname);
		if (e->repeat)
			k = cat(o, len, k, " (and %u more)", (unsigned)e->repeat);
		if (e->sid)
			k = cat(o, len, k, " #%lu", (unsigned long)e->sid);
		if (e->event == POL_EV_START)
			k = cat(o, len, k, " start");
		else if (e->event != POL_EV_DECIDE)
			k = cat(o, len, k, " %s%s %lus, sent %lu, received %lu", e->event == POL_EV_END ? "end " : "so far",
			        e->event == POL_EV_END ? sess_why_names[e->why] : "", (unsigned long)e->dur,
			        (unsigned long)e->bout, (unsigned long)e->bin);
		k = cat(o, len, k, "\n");
	}
	if (plog_suppressed && k + 1 < len)
		rt_snprintf(o + k, len - k, "(%lu entries not logged: more than %d a second)\n",
		            (unsigned long)plog_suppressed, POL_LOGRATE);
}

static const char *tcp_flag_letters(u8 f, char *b);

/* what "policy sessions" shows: the sessions that match all of these */
struct sess_filter {
	int proto, dir, port;                   /* -1: any */
	const char *prog, *rule, *app, *zone, *host, *state;   /* NULL: any; * and ? allowed */
	int naddr;
	struct pol_range addr;
	int sort;                               /* 0 number, 1 bytes, 2 age */
	u32 limit;
};

static const char *sess_state(const struct pol_sess *s)
{
	return s->proto == RT_IPPROTO_TCP ? (s->t.state ? s->t.state : "established") : "open";
}

static int sess_match(const struct pol_sess *s, const struct sess_filter *f)
{
	if ((f->proto >= 0 && s->proto != f->proto) || (f->dir >= 0 && s->dir != f->dir) ||
	    (f->port >= 0 && s->lport != f->port && s->rport != f->port))
		return 0;
	if ((f->prog && !glob(f->prog, s->prog)) || (f->rule && !glob(f->rule, s->rule_name)) ||
	    (f->app && !glob(f->app, s->app)) || (f->zone && !glob(f->zone, s->zone)) ||
	    (f->host && !glob(f->host, s->host) && !glob(f->host, s->sni)) || (f->state && !glob(f->state, sess_state(s))))
		return 0;
	if (f->naddr && !((memcmp(s->raddr.b, f->addr.lo.b, 16) >= 0 && memcmp(s->raddr.b, f->addr.hi.b, 16) <= 0) ||
	                  (memcmp(s->laddr.b, f->addr.lo.b, 16) >= 0 && memcmp(s->laddr.b, f->addr.hi.b, 16) <= 0)))
		return 0;
	return 1;
}

static int sess_before(const struct pol_sess *a, const struct pol_sess *b, int sort)
{
	if (sort == 1)
		return a->bout + a->bin > b->bout + b->bin;
	if (sort == 2)
		return (s32)(a->start - b->start) < 0;
	return (s32)(a->sid - b->sid) < 0;
}

static u32 sess_line(char *o, u32 len, u32 k, const struct pol_sess *s, u32 now)
{
	k = cat(o, len, k, "#%lu %s %s %s ", (unsigned long)s->sid, proto_name(s->proto), s->dir ? "in " : "out",
	        sess_state(s));
	k = put_addr(o, len, k, &s->laddr);
	k = cat(o, len, k, ":%u %s ", (unsigned)s->lport, s->dir ? "<-" : "->");
	k = put_addr(o, len, k, &s->raddr);
	k = cat(o, len, k, ":%u", (unsigned)s->rport);
	if (s->host[0])
		k = cat(o, len, k, " (%s)", s->host);
	else if (s->no_dns)
		k = cat(o, len, k, " (no DNS)");
	if (s->sni[0] && rt_strcasecmp(s->sni, s->host))
		k = cat(o, len, k, " sni %s", s->sni);
	return cat(o, len, k, " %s \"%s\" %s %s %lus sent %lu received %lu\n", s->prog[0] ? s->prog : "-", s->rule_name,
	           s->app[0] ? s->app : "-", s->zone, (unsigned long)(now - s->start), (unsigned long)s->bout,
	           (unsigned long)s->bin);
}

/* one session in full */
static void sess_detail(char *o, u32 len, const struct pol_sess *s)
{
	u32 k = 0, now = sess_now();
	char fo[9], fi[9];

	k = sess_line(o, len, k, s, now);
	k = cat(o, len, k, "  program %s, rule \"%s\", app %s, zone %s, interface %s\n", s->prog[0] ? s->prog : "-",
	        s->rule_name, s->app[0] ? s->app : "-", s->zone, s->ifname[0] ? s->ifname : "-");
	if (s->sni[0])
		k = cat(o, len, k, "  TLS server name %s\n", s->sni);
	k = cat(o, len, k, "  started %lus ago, last traffic %lus ago, logged %s\n", (unsigned long)(now - s->start),
	        (unsigned long)(now - s->last), s->logall ? "(start, interim, end)" : "no");
	k = cat(o, len, k, "  sent %lu bytes in %lu packets, received %lu bytes in %lu packets\n", (unsigned long)s->bout,
	        (unsigned long)s->pout, (unsigned long)s->bin, (unsigned long)s->pin);
	if (s->proto == RT_IPPROTO_TCP)
		k = cat(o, len, k, "  TCP %s: flags sent %s, received %s; SYNs %u/%u, ACKs %lu/%lu; RTT %lu us, %lu retransmits\n",
		        sess_state(s), tcp_flag_letters(s->t.flags_out, fo), tcp_flag_letters(s->t.flags_in, fi),
		        (unsigned)s->t.syns_out, (unsigned)s->t.syns_in, (unsigned long)s->t.acks_out,
		        (unsigned long)s->t.acks_in, (unsigned long)s->t.rtt_us, (unsigned long)s->t.retrans);
}

static void sess_list(char *o, u32 len, const struct sess_filter *f)
{
	static s16 idx[POL_SESSN];
	u32 k = 0, now = sess_now(), shown;
	int i, j, n = 0;

	for (i = 0; sess && i < POL_SESSN; i++) {
		struct pol_sess *s = &sess[i];
		if (!s->key)
			continue;
		sess_tcp_counts(s);
		if (!sess_match(s, f))
			continue;
		/* insertion sort: 128 at most */
		for (j = n; j > 0 && sess_before(s, &sess[idx[j - 1]], f->sort); j--)
			idx[j] = idx[j - 1];
		idx[j] = (s16)i;
		n++;
	}
	k = cat(o, len, k, "sessions: %d of %d (interim every %lu s, UDP idle %lu s)%s\n", sess_n, POL_SESSN,
	        (unsigned long)sess_interim_s, (unsigned long)sess_udpidle_s, rt_policy_active ? "" : ", not kept: the policy is not in use");
	if (sess_dropped)
		k = cat(o, len, k, "(%lu not tracked: the table was full)\n", (unsigned long)sess_dropped);
	shown = f->limit && (u32)n > f->limit ? f->limit : (u32)n;
	if ((u32)n != (u32)sess_n || shown != (u32)n)
		k = cat(o, len, k, "(%d match, %lu shown)\n", n, (unsigned long)shown);
	/* room for a whole line and the note after it, or say how many more */
	for (i = 0; (u32)i < shown; i++) {
		if (k + 300 > len) {
			k = cat(o, len, k, "(%lu more: narrow it with filters or limit=)\n", (unsigned long)(shown - (u32)i));
			break;
		}
		k = sess_line(o, len, k, &sess[idx[i]], now);
	}
}

static int sess_by_id(unsigned long id)
{
	int i;
	for (i = 0; sess && i < POL_SESSN; i++)
		if (sess[i].key && sess[i].sid == id)
			return i;
	return -1;
}

/* a filter word of "policy sessions": 1 taken, 0 not a filter, -1 bad */
static int sess_filter_word(struct sess_filter *f, char *a)
{
	char *val = strchr(a, '=');
	const char *e;
	unsigned long v;

	if (!val || !val[1])
		return 0;
	val++;
	if (!rt_strncasecmp(a, "proto=", 6)) {
		if (!rt_strcasecmp(val, "tcp"))
			f->proto = RT_IPPROTO_TCP;
		else if (!rt_strcasecmp(val, "udp"))
			f->proto = RT_IPPROTO_UDP;
		else
			return -1;
	} else if (!rt_strncasecmp(a, "dir=", 4)) {
		if (!rt_strcasecmp(val, "in"))
			f->dir = RT_POL_IN;
		else if (!rt_strcasecmp(val, "out"))
			f->dir = RT_POL_OUT;
		else
			return -1;
	} else if (!rt_strncasecmp(a, "port=", 5)) {
		v = rt_strtoul(val, &e, 10);
		if (*e || !v || v > 65535)
			return -1;
		f->port = (int)v;
	} else if (!rt_strncasecmp(a, "address=", 8)) {
		/* an address, a prefix or a range, IPv4 or IPv6 */
		if (parse_range(0, val, &f->addr) < 0 && parse_range(1, val, &f->addr) < 0)
			return -1;
		f->naddr = 1;
	} else if (!rt_strncasecmp(a, "program=", 8)) {
		f->prog = val;
	} else if (!rt_strncasecmp(a, "rule=", 5)) {
		f->rule = val;
	} else if (!rt_strncasecmp(a, "app=", 4)) {
		f->app = val;
	} else if (!rt_strncasecmp(a, "zone=", 5)) {
		f->zone = !rt_strcasecmp(val, "Amiga") ? ZONE_OTHER : val;
	} else if (!rt_strncasecmp(a, "host=", 5)) {
		f->host = val;
	} else if (!rt_strncasecmp(a, "state=", 6)) {
		f->state = val;
	} else {
		return 0;
	}
	return 1;
}

/* end session i by hand: TCP is reset (its close ends the entry); UDP's
 * entry ends, and its next datagram starts another */
static void sess_clear(int i)
{
	u32 sid = sess[i].sid;

	if (sess[i].proto == RT_IPPROTO_TCP)
		rt_tcp_sess_abort(sess[i].key, RT_SESS_CLEARED);
	if (sess[i].key && sess[i].sid == sid)
		sess_end(i, RT_SESS_CLEARED);
}

static int is_number(const char *s)
{
	if (*s == '#')
		s++;
	if (!*s)
		return 0;
	for (; *s; s++)
		if (*s < '0' || *s > '9')
			return 0;
	return 1;
}

/* "policy sessions [FILTER...] [sort=...] [limit=N]", "policy sessions ID",
 * "policy sessions clear ID|all|FILTER...", "policy sessions interim=N udp-idle=N" */
static int sess_cmd(int argc, char **argv, char *out, u32 outlen)
{
	struct sess_filter f;
	int i, r, set = 0, n = 0;
	u32 in = sess_interim_s, idle = sess_udpidle_s;
	const char *e;
	unsigned long v;

	memset(&f, 0, sizeof(f));
	f.proto = f.dir = f.port = -1;
	/* one session in full */
	if (argc == 3 && is_number(argv[2])) {
		if ((i = sess_by_id(rt_strtoul(argv[2] + (argv[2][0] == '#'), &e, 10))) < 0)
			goto none;
		sess_tcp_counts(&sess[i]);
		sess_detail(out, outlen, &sess[i]);
		return 0;
	}
	if (argc >= 3 && !rt_strcasecmp(argv[2], "clear")) {
		if (argc == 4 && is_number(argv[3])) {
			if ((i = sess_by_id(rt_strtoul(argv[3] + (argv[3][0] == '#'), &e, 10))) < 0)
				goto none;
			sess_clear(i);
			rt_snprintf(out, outlen, "1 session cleared");
			return 0;
		}
		/* all, or those the filters match (at least one: no slip clears everything) */
		if (argc == 3)
			goto bad;
		if (!(argc == 4 && !rt_strcasecmp(argv[3], "all")))
			for (i = 3; i < argc; i++)
				if (sess_filter_word(&f, argv[i]) != 1)
					goto bad;
		for (i = 0; sess && i < POL_SESSN; i++)
			if (sess[i].key) {
				sess_tcp_counts(&sess[i]);
				if (sess_match(&sess[i], &f)) {
					sess_clear(i);
					n++;
				}
			}
		rt_snprintf(out, outlen, "%d session%s cleared", n, n == 1 ? "" : "s");
		return 0;
	}
	for (i = 2; i < argc; i++) {
		char *a = argv[i];
		if ((r = sess_filter_word(&f, a)) < 0)
			goto bad;
		if (r) {
			set |= 2;
			continue;
		}
		if (!rt_strncasecmp(a, "interim=", 8)) {
			v = rt_strtoul(a + 8, &e, 10);
			if (*e || !a[8] || v > 86400ul || (v && v < 60))
				goto bad;
			in = (u32)v;
			set |= 1;
		} else if (!rt_strncasecmp(a, "udp-idle=", 9)) {
			v = rt_strtoul(a + 9, &e, 10);
			if (*e || v < 10 || v > 3600)
				goto bad;
			idle = (u32)v;
			set |= 1;
		} else if (!rt_strncasecmp(a, "sort=", 5)) {
			if (!rt_strcasecmp(a + 5, "bytes"))
				f.sort = 1;
			else if (!rt_strcasecmp(a + 5, "age"))
				f.sort = 2;
			else if (!rt_strcasecmp(a + 5, "id"))
				f.sort = 0;
			else
				goto bad;
			set |= 2;
		} else if (!rt_strncasecmp(a, "limit=", 6)) {
			v = rt_strtoul(a + 6, &e, 10);
			if (*e || !v || v > POL_SESSN)
				goto bad;
			f.limit = (u32)v;
			set |= 2;
		} else {
			goto bad;
		}
	}
	if (set & 1) {
		/* the timers alone, not mixed with a listing */
		if (set & 2)
			goto bad;
		sess_interim_s = in;
		sess_udpidle_s = idle;
		return 0;
	}
	sess_list(out, outlen, &f);
	return 0;
none:
	rt_snprintf(out, outlen, "policy sessions: no such session");
	return -RT_ENOENT;
bad:
	rt_snprintf(out, outlen,
	            "usage: policy sessions [FILTER...] [sort=id|bytes|age] [limit=N]\n"
	            "       policy sessions ID\n"
	            "       policy sessions clear ID|all|FILTER...\n"
	            "       policy sessions [interim=0|60-86400] [udp-idle=10-3600]\n"
	            "FILTER: proto=tcp|udp dir=in|out program=P rule=R app=A zone=Z host=H state=S\n"
	            "        address=A[/N]|A-B port=N (* and ? in names)");
	return -RT_EINVAL;
}

/* "policy test out|in PROGRAM ADDRESS [[SPORT:]PORT/]PROTO [IF]": which rule */
static int test_cmd(int argc, char **argv, char *out, u32 outlen)
{
	rt_in6_addr a;
	struct rt_netif *nif = NULL;
	const char *pp = argc > 5 ? argv[5] : "", *slash, *e;
	u16 port = 0, sport = 0;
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
		/* SPORT:PORT/ or PORT/ */
		if (parse_port(pp, &e, &port) < 0)
			goto bad;
		if (*e == ':') {
			sport = port;
			if (parse_port(e + 1, &e, &port) < 0)
				goto bad;
		}
		if (e != slash)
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
		                      NULL, dir == RT_POL_IN ? port : sport, dir == RT_POL_IN ? sport : port, &rule);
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
	else if (pol_on && dir == RT_POL_IN && (i = rt_policy_zone_of(nif)) > 0 && zones[i - 1].in != ZONE_IN_UNSET)
		rt_snprintf(out, outlen, "%s by zone %s's inbound default\n", action_names[act], zones[i - 1].name);
	else
		rt_snprintf(out, outlen, "%s by the %s %s default%s\n", action_names[act], v6 ? "IPv6" : "IPv4",
		            dir ? "inbound" : "outbound", pol_on ? "" : " (the policy is off)");
	return 0;
bad:
	rt_snprintf(out, outlen, "usage: policy test out|in PROGRAM|- ADDRESS [[SPORT:]PORT/]tcp|udp|icmp [IF]");
	return -RT_EINVAL;
}

/* ---- the outputs: a rotated log file and syslog ---- */

/* "2026-12-30T14:05:09+10:00" (RFC 3339), or "" before the clock is set */
static u32 put_stamp(char *o, u32 len, u32 k, const struct pol_log *e)
{
	s32 tz = rt_tz_offset;
	u32 a = (u32)(tz < 0 ? -tz : tz);

	if (!e->wall)
		return k;
	k = put_time(o, len, k, e);
	if (k < len && k >= 9)
		o[k - 9] = 'T';             /* put_time's space between date and time */
	return cat(o, len, k, "%c%02lu:%02lu", tz < 0 ? '-' : '+', (unsigned long)(a / 3600u),
	           (unsigned long)(a / 60u % 60u));
}

/* an entry as key=value pairs, the way firewalls send them to a SIEM */
/* what the firewall did, in the words firewalls log it with: permit;
 * reject (refused with an answer: a reset, a port unreachable); deny
 * (refused on the Amiga itself: EACCES, nothing sent); drop (nothing
 * at all); reset (an open session a policy change no longer allows) */
static const char *fw_action(const struct pol_log *e)
{
	if (e->event == POL_EV_END && (e->why == RT_SESS_POLICY || e->why == RT_SESS_CLEARED))
		return e->proto == RT_IPPROTO_TCP ? "reset" : "drop";
	if (e->action == RT_POL_ALLOW)
		return "permit";
	if (e->action == RT_POL_DROP)
		return "drop";
	return e->dir == RT_POL_IN && (e->proto == RT_IPPROTO_TCP || e->proto == RT_IPPROTO_UDP) ? "reject" : "deny";
}

/* TCP flags as NetFlow tools write them: S A P F R U E C ("-" for none) */
static const char *tcp_flag_letters(u8 f, char *b)
{
	static const struct { u8 bit; char c; } l[] = { { 0x02, 'S' }, { 0x10, 'A' }, { 0x08, 'P' }, { 0x01, 'F' },
	                                               { 0x04, 'R' }, { 0x20, 'U' }, { 0x40, 'E' }, { 0x80, 'C' } };
	int i, n = 0;

	for (i = 0; i < 8; i++)
		if (f & l[i].bit)
			b[n++] = l[i].c;
	if (!n)
		b[n++] = '-';
	b[n] = 0;
	return b;
}

/* the event of an entry: what a firewall's traffic log calls its subtype */
static const char *event_name(const struct pol_log *e)
{
	static const char *const ev[] = { "", "end", "interim", "start", "dns" };

	if (e->event != POL_EV_DECIDE)
		return ev[e->event];
	return e->action == RT_POL_ALLOW ? "allow" : action_names[e->action];
}

/* key=value, for a log server to split into fields (Logstash's kv, an
 * Elastic ingest pipeline): the 5-tuple, the zones on both sides (Amiga
 * is the machine itself), the session's number, app, rule and program,
 * and for a session's interim and end entries its bytes and packets
 * each way, the bytes since the last entry, its seconds and why it ended */
static const char *qtype_name(u16 t, char *b)
{
	switch (t) {
	case 1: return "A";
	case 28: return "AAAA";
	case 0x1c01: return "A+AAAA";
	case 5: return "CNAME";
	case 12: return "PTR";
	case 15: return "MX";
	case 16: return "TXT";
	case 33: return "SRV";
	case 65: return "HTTPS";
	}
	rt_snprintf(b, 8, "%u", (unsigned)t);
	return b;
}

static const char *rcode_name(u8 r, char *b)
{
	static const char *const n[] = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED" };

	if (r < 6)
		return n[r];
	if (r == 0xff)
		return "-";      /* a query whose answer wasn't followed */
	rt_snprintf(b, 8, "%u", (unsigned)r);
	return b;
}

/* a DNS entry's own fields */
static u32 put_dns(char *o, u32 len, u32 k, const struct pol_log *e)
{
	char b1[8], b2[8];

	k = cat(o, len, k, " query=%s qtype=%s rcode=%s answers=%u", e->name[0] ? e->name : "-",
	        qtype_name(e->qtype, b1), rcode_name(e->rcode, b2), (unsigned)e->nans);
	if (e->has_answer) {
		k = cat(o, len, k, " answer=");
		k = put_addr(o, len, k, &e->answer);
	}
	if (e->dns_ms != 0xffffffffu)
		k = cat(o, len, k, " response_ms=%lu", (unsigned long)e->dns_ms);
	return k;
}



int rt_prog_parent_name(char *name, int (*running)(const char *word, void *ctx), void *ctx)
{
	char word[32];
	u32 n;

	for (n = 0; name[n] && name[n] != ' '; n++)
		;
	/* one word only, or a word too short or too long to be a program */
	if (name[n] != ' ' || n < 2 || n >= sizeof(word))
		return 0;
	memcpy(word, name, n);
	word[n] = 0;
	if (!running || !running(word, ctx))
		return 0;
	name[n] = 0;
	return 1;
}

/* program=, quoted when the name has a space: helper tasks are often
 * called "AWeb retrieve" or "YAM mailer", and key=value readers stop at
 * the space */
static u32 put_prog(char *o, u32 len, u32 k, const char *prog)
{
	if (!prog[0])
		return cat(o, len, k, " program=-");
	return cat(o, len, k, strchr(prog, ' ') ? " program=\"%s\"" : " program=%s", prog);
}

static u32 put_kv(char *o, u32 len, u32 k, const struct pol_log *e)
{
	int ports = e->proto == RT_IPPROTO_TCP || e->proto == RT_IPPROTO_UDP, in = e->dir == RT_POL_IN;

	/* a lookup through the resolver: no packet of the program's own */
	if (e->event == POL_EV_DNS && !e->sid) {
		k = cat(o, len, k, "event=dns action=allow fw_action=permit dir=out app=dns resolver=riptide");
		k = put_prog(o, len, k, e->prog);
		return put_dns(o, len, k, e);
	}

	k = cat(o, len, k, "event=%s action=%s fw_action=%s", event_name(e), action_names[e->action], fw_action(e));
	if (e->sid)
		k = cat(o, len, k, " session_id=%lu", (unsigned long)e->sid);
	k = cat(o, len, k, " dir=%s rule=\"%s\" app=%s family=%s proto=%s src=", in ? "in" : "out", e->rule_name,
	        e->app[0] ? e->app : "-", e->v6 ? "ipv6" : "ipv4", proto_name(e->proto));
	if (in)
		k = put_addr(o, len, k, &e->raddr);
	else if (!rt_in6_is_unspec(&e->laddr))
		k = put_addr(o, len, k, &e->laddr);
	else
		k = cat(o, len, k, "-");
	if (ports && (in ? e->rport : e->lport))   /* none yet: a connect before its bind */
		k = cat(o, len, k, " sport=%u", (unsigned)(in ? e->rport : e->lport));
	k = cat(o, len, k, " dst=");
	if (in && !rt_in6_is_unspec(&e->laddr))
		k = put_addr(o, len, k, &e->laddr);
	else if (in)
		k = cat(o, len, k, "-");
	else
		k = put_addr(o, len, k, &e->raddr);
	if (ports)
		k = cat(o, len, k, " dport=%u", (unsigned)(in ? e->lport : e->rport));
	if (e->host[0])
		k = cat(o, len, k, " %s=%s", in ? "src_host" : "dst_host", e->host);
	else if (e->no_dns && e->event != POL_EV_DNS)
		k = cat(o, len, k, " no_dns=1");
	k = cat(o, len, k, " src_zone=%s dst_zone=%s if=%s", in ? e->zone : "Amiga", in ? "Amiga" : e->zone,
	        e->ifname[0] ? e->ifname : "-");
	k = put_prog(o, len, k, e->prog);
	if (e->vlan) {
		k = cat(o, len, k, " vlan_id=%u", (unsigned)e->vlan);
		if (e->pcp != 0xff)
			k = cat(o, len, k, " vlan_pcp=%u", (unsigned)e->pcp);
	}
	/* DSCP (RFC 2474) and ECN (RFC 3168), as the last packets each way had
	 * them: left out while both are 0 */
	if ((e->event == POL_EV_END || e->event == POL_EV_INTERIM) && (e->tos_out | e->tos_in))
		k = cat(o, len, k, " dscp_sent=%u dscp_received=%u", (unsigned)(e->tos_out >> 2), (unsigned)(e->tos_in >> 2));
	if ((e->event == POL_EV_END || e->event == POL_EV_INTERIM) && e->ecn)
		k = cat(o, len, k, " ecn=1 ecn_ce_received=%lu", (unsigned long)e->ce_in);
	if (e->event == POL_EV_DECIDE)
		k = cat(o, len, k, " count=%u", (unsigned)e->repeat + 1u);
	if (e->event == POL_EV_END)
		k = cat(o, len, k, " reason=%s", sess_why_names[e->why]);
	if (e->event == POL_EV_END || e->event == POL_EV_INTERIM)
		k = cat(o, len, k,
		        " duration=%lu bytes_sent=%lu bytes_received=%lu packets_sent=%lu packets_received=%lu"
		        " bytes_sent_delta=%lu bytes_received_delta=%lu",
		        (unsigned long)e->dur, (unsigned long)e->bout, (unsigned long)e->bin, (unsigned long)e->pout,
		        (unsigned long)e->pin, (unsigned long)e->dout, (unsigned long)e->din);
	if (e->state)
		k = cat(o, len, k, " state=%s", e->state);
	if (e->event != POL_EV_DECIDE && e->proto == RT_IPPROTO_TCP && e->flags_out | e->flags_in) {
		char fo[9], fi[9];
		k = cat(o, len, k,
		        " tcp_flags_sent=%s tcp_flags_received=%s syn_sent=%u syn_received=%u ack_sent=%lu ack_received=%lu",
		        tcp_flag_letters(e->flags_out, fo), tcp_flag_letters(e->flags_in, fi), (unsigned)e->syns_out,
		        (unsigned)e->syns_in, (unsigned long)e->acks_out, (unsigned long)e->acks_in);
	}
	if ((e->event == POL_EV_END || e->event == POL_EV_INTERIM) && e->proto == RT_IPPROTO_TCP)
		k = cat(o, len, k, " rtt_us=%lu retransmits=%lu", (unsigned long)e->rtt_us, (unsigned long)e->retrans);
	if (e->event == POL_EV_DNS)
		k = put_dns(o, len, k, e);
	else if (e->name[0])
		k = cat(o, len, k, " tls_sni=%s", e->name);
	return k;
}

static int syslog_socket(void)
{
	if (sl.so)
		return 0;
	return sock_kernel_create_af(RT_AF_INET6, RT_SOCK_DGRAM, RT_IPPROTO_UDP, NULL, &sl.so) < 0 ? -1 : 0;
}

/* RFC 5424: <PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG */
static void syslog_send(const struct pol_log *e)
{
	static char m[1024];       /* RFC 5424 receivers take 2048; a long end entry is about 600 */
	struct rt_sockaddr_in6 to;
	struct rt_iov v;
	u32 k;
	/* severity: notice for what is refused, informational for the rest */
	int pri = sl.facility * 8 + (e->action == RT_POL_ALLOW ? 6 : 5);

	if (syslog_socket() < 0)
		return;
	k = cat(m, sizeof(m), 0, "<%d>1 ", pri);
	if (e->wall)
		k = put_stamp(m, sizeof(m), k, e);
	else
		k = cat(m, sizeof(m), k, "-");
	/* MSGID: the event, for a filter on the server */
	k = cat(m, sizeof(m), k, " %s Riptide - %s - ", rt_hostname[0] ? rt_hostname : "-", event_name(e));
	k = put_kv(m, sizeof(m), k, e);
	if (k >= sizeof(m))
		k = sizeof(m) - 1;
	memset(&to, 0, sizeof(to));
	to.sin6_len = sizeof(to);
	to.sin6_family = RT_AF_INET6;
	to.sin6_port = rt_htons(sl.port);
	to.sin6_addr = sl.addr;
	v.base = m;
	v.len = k;
	sl.so->ops->send(sl.so, &v, 1, 0, &to);
}

/* the file and its old copies: PATH.1 is the newest */
static void lf_rotate(const char *path, u32 keep)
{
	char a[140], b[140];
	u32 i;

	if (keep) {
		rt_snprintf(a, sizeof(a), "%s.%lu", path, (unsigned long)keep);
		rt_file_delete(a);
		for (i = keep; i > 1; i--) {
			rt_snprintf(a, sizeof(a), "%s.%lu", path, (unsigned long)(i - 1));
			rt_snprintf(b, sizeof(b), "%s.%lu", path, (unsigned long)i);
			rt_file_rename(a, b);
		}
		rt_snprintf(b, sizeof(b), "%s.1", path);
		rt_file_rename(path, b);
	}
	rt_file_delete(path);
}

u32 rt_policy_flush(void)
{
	static char *buf;
	char path[sizeof(lf.path)];
	u32 n = 0, now = rt_now_ms(), keep, rotate, k;
	int held, wait = 0;
	void *f;

	u32 next = RT_TIMER_NONE;

	if (sess_n) {
		if (now - sess_tick_ms >= 1000u) {
			sess_tick_ms = now;
			sess_tick();
		}
		next = 1000u - (now - sess_tick_ms);
	}
	if (plog_out == plog_seq)
		return next;
	if (!lf.path[0] && !sl.on) {
		plog_out = plog_seq;
		return next;
	}
	/* at most once a second: the file is written in blocks */
	if (now - flush_ms < 1000u)
		return 1000u - (now - flush_ms) < next ? 1000u - (now - flush_ms) : next;
	flush_ms = now;
	if (plog_seq - plog_out > plog_count) {
		plog_lost += plog_seq - plog_out - plog_count;
		plog_out = plog_seq - plog_count;
	}
	if (lf.path[0] && !buf && !(buf = rt_malloc(POL_FLUSHBUF)))
		return 1000;
	while (plog_out != plog_seq) {
		const struct pol_log *e = &plog[(plog_head + POL_LOGN - (plog_seq - plog_out)) % POL_LOGN];
		/* the newest may still count repeats for 10 s (a session's never does) */
		if (plog_out + 1 == plog_seq && e->event == POL_EV_DECIDE && now - e->ms < POL_FOLDMS) {
			wait = 1;
			break;
		}
		if (lf.path[0]) {
			if (n + 300 > POL_FLUSHBUF)
				break;
			k = e->wall ? put_stamp(buf, POL_FLUSHBUF, n, e) : cat(buf, POL_FLUSHBUF, n, "+%lus",
			                                                     (unsigned long)e->time);
			k = cat(buf, POL_FLUSHBUF, k, " ");
			k = put_kv(buf, POL_FLUSHBUF, k, e);
			n = cat(buf, POL_FLUSHBUF, k, "\n");
		}
		if (sl.on)
			syslog_send(e);
		plog_out++;
	}
	if (n && lf.path[0]) {
		/* the file is written without the lock */
		rt_strlcpy(path, lf.path, sizeof(path));
		keep = lf.keep;
		rotate = lf.rotate || lf.written + n > lf.size;
		lf.rotate = 0;
		if (rotate)
			lf.written = 0;
		lf.written += n;
		held = rt_lock_held();
		if (held)
			rt_unlock();
		if (rotate)
			lf_rotate(path, keep);
		f = rt_file_append(path);
		k = f && rt_file_write(f, buf, n) == 0;
		if (f && rt_file_close(f) < 0)
			k = 0;
		if (held)
			rt_lock();
		if (!strcmp(path, lf.path))
			lf.failed = !k;
	}
	return plog_out != plog_seq || wait ? 1000 : next;
}

/* "policy log save FILE [kv]": the log in memory, oldest first, as
 * "policy log" shows it or (kv) as the log file has it; written without
 * the lock */
static int log_save(const char *path, int kv, char *out, u32 outlen)
{
	u32 len = POL_LOGN * 400u + 256u, k = 0, i, n = plog_count;
	char *buf = rt_malloc(len);
	void *f;
	int ok, held;

	if (!buf) {
		rt_snprintf(out, outlen, "policy: no memory to save the log\n");
		return -RT_ENOMEM;
	}
	if (!kv) {
		log_show(buf, len, POL_LOGN);
		k = (u32)strlen(buf);
	} else {
		for (i = 0; i < n; i++) {
			const struct pol_log *e = &plog[(plog_head + POL_LOGN - n + i) % POL_LOGN];
			k = e->wall ? put_stamp(buf, len, k, e) : cat(buf, len, k, "+%lus", (unsigned long)e->time);
			k = cat(buf, len, k, " ");
			k = put_kv(buf, len, k, e);
			k = cat(buf, len, k, "\n");
		}
	}
	held = rt_lock_held();
	if (held)
		rt_unlock();
	f = rt_file_create(path);
	ok = f && rt_file_write(f, buf, k) == 0;
	if (f && rt_file_close(f) < 0)
		ok = 0;
	if (held)
		rt_lock();
	rt_free(buf);
	if (!ok) {
		rt_snprintf(out, outlen, "policy: cannot write %s\n", path);
		return -RT_EIO;
	}
	rt_snprintf(out, outlen, "policy log: %lu entr%s saved to %s\n", (unsigned long)n, n == 1 ? "y" : "ies", path);
	return 0;
}

/* "policy logfile PATH|off [size=KB] [keep=N]" */
static int logfile_cmd(int argc, char **argv, char *out, u32 outlen)
{
	u32 size = 64, keep = 3;
	int i;
	const char *e;

	if (!rt_strcasecmp(argv[2], "off") && argc == 3) {
		lf.path[0] = 0;
		return 0;
	}
	for (i = 3; i < argc; i++) {
		if (!rt_strncasecmp(argv[i], "size=", 5)) {
			size = (u32)rt_strtoul(argv[i] + 5, &e, 10);
			if (*e || size < 4 || size > 65536)
				goto bad;
		} else if (!rt_strncasecmp(argv[i], "keep=", 5)) {
			keep = (u32)rt_strtoul(argv[i] + 5, &e, 10);
			if (*e || e == argv[i] + 5 || keep > 9)
				goto bad;
		} else {
			goto bad;
		}
	}
	if (!argv[2][0] || strlen(argv[2]) >= sizeof(lf.path) - 3)
		goto bad;
	/* a new file: the one there goes to PATH.1 first; the same one again
	 * (Apply) carries on */
	if (strcmp(lf.path, argv[2])) {
		rt_strlcpy(lf.path, argv[2], sizeof(lf.path));
		lf.rotate = 1;
		lf.written = 0;
		lf.failed = 0;
	}
	lf.size = size * 1024u;
	lf.keep = keep;
	return 0;
bad:
	rt_snprintf(out, outlen, "usage: policy logfile PATH|off [size=KB (4-65536)] [keep=N (0-9)]");
	return -RT_EINVAL;
}

/* "policy syslog HOST[:PORT]|off [facility=local0-7]": HOST an address,
 * an IPv6 one in brackets with a port ([2001:db8::1]:514) */
static int syslog_cmd(int argc, char **argv, char *out, u32 outlen)
{
	char host[64];
	const char *h = argv[2], *pp = NULL, *e;
	unsigned long port = 514, fac = 16;
	rt_in6_addr a;
	u32 n;

	if (!rt_strcasecmp(h, "off") && argc == 3) {
		sl.on = 0;
		return 0;
	}
	if (argc == 4) {
		if (rt_strncasecmp(argv[3], "facility=local", 14) || !argv[3][14] || argv[3][15] ||
		    argv[3][14] < '0' || argv[3][14] > '7')
			goto bad;
		fac = 16u + (unsigned long)(argv[3][14] - '0');
	} else if (argc != 3) {
		goto bad;
	}
	if (h[0] == '[') {
		e = strchr(h, ']');
		if (!e)
			goto bad;
		n = (u32)(e - h - 1);
		pp = e[1] == ':' ? e + 2 : e[1] ? "" : NULL;
		h++;
	} else {
		e = strchr(h, ':');
		/* one colon: a port; more: an IPv6 address without one */
		if (e && !strchr(e + 1, ':')) {
			n = (u32)(e - h);
			pp = e + 1;
		} else {
			n = (u32)strlen(h);
		}
	}
	if (n == 0 || n >= sizeof(host))
		goto bad;
	memcpy(host, h, n);
	host[n] = 0;
	if (pp) {
		port = rt_strtoul(pp, &e, 10);
		if (*e || !port || port > 65535)
			goto bad;
	}
	if (parse_addr(0, host, &a) < 0 && parse_addr(1, host, &a) < 0)
		goto bad;
	sl.addr = a;
	sl.port = (u16)port;
	sl.facility = (u8)fac;
	sl.on = 1;
	return 0;
bad:
	rt_snprintf(out, outlen, "usage: policy syslog ADDRESS[:PORT]|off [facility=local0-7]");
	return -RT_EINVAL;
}

/* "policy app NAME [tcp|udp[/P,X-Y]|icmp]...": define (or, with nothing
 * after the name, remove) an app of one's own */
static int app_cmd(int argc, char **argv, char *out, u32 outlen)
{
	struct rt_pol_app a;
	int i, j, x = -1;
	const char *nm = argv[2];

	for (i = 0; nm[i]; i++)
		if (!((nm[i] >= 'a' && nm[i] <= 'z') || (nm[i] >= 'A' && nm[i] <= 'Z') || (nm[i] >= '0' && nm[i] <= '9') ||
		      nm[i] == '-' || nm[i] == '_'))
			break;
	if (!nm[0] || nm[i] || i >= (int)sizeof(a.name) || !rt_strcasecmp(nm, "any")) {
		rt_snprintf(out, outlen, "policy app: '%s' cannot be an app name (letters, digits, - and _)", nm);
		return -RT_EINVAL;
	}
	if ((i = app_named(nm)) && !(i & 0x80)) {
		rt_snprintf(out, outlen, "policy app: %s is built in; give yours another name", nm);
		return -RT_EINVAL;
	}
	for (i = 0; i < napps; i++)
		if (!rt_strcasecmp(apps[i].name, nm))
			x = i;
	if (argc == 3) {
		if (x < 0)
			return 0;
		for (i = 0; i < nrules; i++)
			for (j = 0; j < rules[i].napp; j++)
				if (rules[i].app[j] == (u8)(0x80 | x)) {
					rt_snprintf(out, outlen, "policy app: rule \"%s\" uses %s", rules[i].name, nm);
					return -RT_EBUSY;
				}
		for (i = 0; i < nrules; i++)
			for (j = 0; j < rules[i].napp; j++)
				if ((rules[i].app[j] & 0x80) && (rules[i].app[j] & 0x7f) > x)
					rules[i].app[j]--;
		for (i = x; i + 1 < napps; i++)
			apps[i] = apps[i + 1];
		napps--;
		update_active();     /* the rules that use it match differently */
		return 0;
	}
	memset(&a, 0, sizeof(a));
	rt_strlcpy(a.name, nm, sizeof(a.name));
	for (i = 3; i < argc; i++) {
		const char *t = argv[i], *e;
		u8 proto;
		u32 pl;
		if (!rt_strncasecmp(t, "tcp", 3))
			proto = RT_IPPROTO_TCP, pl = 3;
		else if (!rt_strncasecmp(t, "udp", 3))
			proto = RT_IPPROTO_UDP, pl = 3;
		else if (!rt_strcasecmp(t, "icmp") || !rt_strcasecmp(t, "ping"))
			proto = RT_IPPROTO_ICMP, pl = (u32)strlen(t);
		else
			goto bad;
		t += pl;
		if (!*t) {
			if (a.n >= POL_APPSVCS)
				goto many;
			a.s[a.n].proto = proto;
			a.n++;
			continue;
		}
		if (*t != '/' || proto == RT_IPPROTO_ICMP)
			goto bad;
		t++;
		while (*t) {
			struct rt_pol_svc sv;
			if (a.n >= POL_APPSVCS)
				goto many;
			sv.proto = proto;
			if (parse_port(t, &e, &sv.lo) < 0)
				goto bad;
			sv.hi = sv.lo;
			if (*e == '-' && (parse_port(e + 1, &e, &sv.hi) < 0 || sv.hi < sv.lo))
				goto bad;
			if (*e && *e != ',')
				goto bad;
			a.s[a.n++] = sv;
			t = *e ? e + 1 : e;
		}
	}
	if (x < 0) {
		if (napps >= POL_MAXAPPS) {
			rt_snprintf(out, outlen, "policy app: at most %d apps of your own", POL_MAXAPPS);
			return -RT_ENOSPC;
		}
		x = napps++;
	}
	apps[x] = a;
	update_active();     /* the rules that use it match differently */
	return 0;
many:
	rt_snprintf(out, outlen, "policy app: at most %d protocol/port ranges in an app", POL_APPSVCS);
	return -RT_EINVAL;
bad:
	rt_snprintf(out, outlen, "usage: policy app NAME tcp[/P,X-Y] udp[/P,X-Y] icmp ...  (just NAME removes it)");
	return -RT_EINVAL;
}

/* "policy apps": yours, then the built-in ones */
static void apps_list(char *o, u32 len)
{
	u32 k = 0;
	int i;
	for (i = 0; i < napps && k < len; i++) {
		k = cat(o, len, k, "%-9s", apps[i].name);
		k = app_text(o, len, k, &apps[i]);
		k = cat(o, len, k, "\n");
	}
	for (i = 0; i < NBUILTIN && k < len; i++) {
		k = cat(o, len, k, "%-9s", rt_pol_builtin_apps[i].name);
		k = app_text(o, len, k, &rt_pol_builtin_apps[i]);
		k = cat(o, len, k, "  (built in)\n");
	}
}

int rt_policy_command(int argc, char **argv, char *out, u32 outlen)
{
	static const char usage[] = "usage: policy ipv4|ipv6 out|in ... | on | off | flush | status | "
	                            "log [N|clear|save FILE [kv]] | report | zero | test ... | app NAME ... | apps | "
	                            "logfile PATH|off [size=KB] [keep=N] | "
	                            "syslog HOST[:PORT]|off [facility=local0-7] | dnslog on|off";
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
		out_sport = 0;
		defaults();
		update_active();
		return 0;
	}
	if (argc == 2 && !rt_strcasecmp(argv[1], "zero")) {
		for (i = 0; i < nrules; i++)
			rules[i].hits = rules[i].last = 0;
		defs[0][0].hits = defs[0][1].hits = defs[1][0].hits = defs[1][1].hits = 0;
		defs[0][0].last = defs[0][1].last = defs[1][0].last = defs[1][1].last = 0;
		sess_total = sess_nodns = sess_dropped = 0;
		stats_ms = rt_now_ms();
		stats_zeroed = 1;
		return 0;
	}
	if (!rt_strcasecmp(argv[1], "log")) {
		if (argc == 3 && !rt_strcasecmp(argv[2], "clear")) {
			plog_head = plog_count = plog_suppressed = 0;
			plog_out = plog_seq;
			return 0;
		}
		if ((argc == 4 || argc == 5) && !rt_strcasecmp(argv[2], "save")) {
			if (argc == 5 && rt_strcasecmp(argv[4], "kv"))
				goto usage;
			return log_save(argv[3], argc == 5, out, outlen);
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
	if (!rt_strcasecmp(argv[1], "app") && argc >= 3)
		return app_cmd(argc, argv, out, outlen);
	if (!rt_strcasecmp(argv[1], "sessions"))
		return sess_cmd(argc, argv, out, outlen);
	if (argc == 2 && !rt_strcasecmp(argv[1], "report")) {
		report(out, outlen);
		return 0;
	}
	if (!rt_strcasecmp(argv[1], "dnslog") && argc == 3 &&
	    (!rt_strcasecmp(argv[2], "on") || !rt_strcasecmp(argv[2], "off"))) {
		dns_log_on = !rt_strcasecmp(argv[2], "on");
		return 0;
	}
	if (!rt_strcasecmp(argv[1], "apps") && argc == 2) {
		apps_list(out, outlen);
		return 0;
	}
	if (!rt_strcasecmp(argv[1], "logfile") && argc >= 3)
		return logfile_cmd(argc, argv, out, outlen);
	if (!rt_strcasecmp(argv[1], "syslog") && argc >= 3)
		return syslog_cmd(argc, argv, out, outlen);
usage:
	rt_snprintf(out, outlen, "%s", usage);
	return -RT_EINVAL;
}

/* "zone NAME IF[,IF...]" (names may end in *), "zone NAME" removes it if
 * no rule names it */
int rt_zone_command(int argc, char **argv, char *out, u32 outlen)
{
	int i, z, log = RT_POL_LOG_UNSET, in = ZONE_IN_UNSET;

	if (out && outlen)
		out[0] = 0;
	/* the options after the interfaces, in any order */
	for (i = 3; i < argc && i < 5; i++) {
		if (!rt_strncasecmp(argv[i], "log=", 4) && log == RT_POL_LOG_UNSET &&
		    (log = parse_log(argv[i] + 4)) >= 0)
			continue;
		if (!rt_strncasecmp(argv[i], "in=", 3) && in == ZONE_IN_UNSET) {
			int a;
			for (a = 0; a < 3 && rt_strcasecmp(argv[i] + 3, action_names[a]); a++)
				;
			if (a < 3) {
				in = a;
				continue;
			}
		}
		argc = 0;
	}
	if (argc < 2 || argc > 5) {
		rt_snprintf(out, outlen, "usage: zone NAME IF[,IF...] [in=allow|deny|drop] [log=off|denied|all]");
		return -RT_EINVAL;
	}
	if (!rt_strcasecmp(argv[1], ZONE_OTHER) || !rt_strcasecmp(argv[1], "Amiga") || !rt_strcasecmp(argv[1], "any") ||
	    !argv[1][0] ||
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
		zones_changed();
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
	zones[z - 1].log = (u8)log;
	zones[z - 1].in = (u8)in;
	zones_changed();
	return 0;
}

int rt_policy_nrules(void)
{
	return nrules;
}

int rt_policy_napps(void)
{
	return napps;
}

int rt_policy_nzones(void)
{
	return nzones;
}

int rt_policy_on(void)
{
	return pol_on;
}

/* the configuration is read again (Riptide RESTART): the rules, the
 * zones and "policy off" go, the log stays */
void rt_policy_reset(void)
{
	pol_on = 1;
	nrules = 0;
	out_sport = 0;
	nzones = 0;
	napps = 0;
	zone_logs = 0;
	lf.path[0] = 0;
	sl.on = 0;
	dns_log_on = 1;
	memset(seen, 0, sizeof(seen));
	seen_next = 0;
	defaults();
	update_active();
}

void rt_policy_init(void)
{
	rt_policy_reset();
}
