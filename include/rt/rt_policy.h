/*
 * Riptide - the security policy: a host firewall for the Amiga as a
 * workstation (docs/PLANS.md, part 1), modelled on Palo Alto's security
 * rulebase cut down to one machine.
 *
 * Rules per family (IPv4, IPv6) and direction (out: the Amiga starts it,
 * in: someone else does), checked top to bottom, first match wins, then
 * that section's default. A rule matches on program (the Amiga program
 * that owns the socket, names with * and ?), zone (a set of interfaces),
 * remote address (addresses, prefixes, ranges), protocol and port (the
 * remote port going out, the local port coming in). Actions: allow, deny
 * (a refusal the other end sees: EACCES to the program, a TCP reset or
 * ICMP prohibited to a remote), drop (nothing).
 *
 * Stateful through the sockets, with no connection table: outbound is
 * checked when a program connects or sends to a new address, inbound
 * when a SYN reaches a listener or a datagram from a new peer reaches a
 * socket. Replies to our own connections and datagrams are never
 * checked. Riptide's own sockets (DHCP, DNS, NTP, mDNS) and loopback
 * are always allowed.
 *
 * Configuration lines (riptide.conf; also "Riptide POLICY ..."):
 *
 *   zone NAME IF[,IF...] [in=allow|deny|drop] [log=off|denied|all]
 *          (interfaces in no zone are in the zone Other; in= is the
 *          zone's own inbound default, before the family's)
 *   policy ipv4|ipv6 out|in allow|deny|drop [name=TEXT] [program=A,B*]
 *          [zone=NAME] [address=A,P/N,X-Y] [proto=tcp|udp|icmp]
 *          [port=P,X-Y] [app=NAME,...] [log=off|denied|all] [disabled]
 *   policy ipv4|ipv6 out|in default allow|deny|drop [log=off|denied|all]
 *   policy app NAME tcp[/P,X-Y] udp[/P,X-Y] icmp ...   (a named set of
 *          protocols and ports, used as app=NAME; built-in ones too)
 *   policy apps
 *   policy on|off | flush | status | log [clear] | zero
 *   policy test out|in PROGRAM ADDRESS [PORT/]tcp|udp|icmp [IF]
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_POLICY_H
#define RT_POLICY_H

#include "rt_types.h"
#include "rt_ip6.h"

struct rt_netif;
struct rt_socket;

#define RT_POL_OUT   0
#define RT_POL_IN    1

#define RT_POL_ALLOW 0
#define RT_POL_DENY  1
#define RT_POL_DROP  2

#define RT_POL_LOG_OFF    0
#define RT_POL_LOG_DENIED 1
#define RT_POL_LOG_ALL    2
#define RT_POL_LOG_UNSET  3     /* a rule or default without log=: its zone's, else denied */

#define RT_POL_MAXRULES 64
#define RT_POL_MAXZONES 8

/* A helper task of a program: name "AWeb retrieve" and a program called
 * "AWeb" running (running(word, ctx) nonzero) -> name becomes "AWeb", so
 * rules, logs and the report see one program. Returns 1 when changed. */
int rt_prog_parent_name(char *name, int (*running)(const char *word, void *ctx), void *ctx);

/* nonzero when any check can fail: callers skip the hooks otherwise */
extern int rt_policy_active;

/* The check. v6: family; dir RT_POL_OUT/IN; prog the socket's program
 * (NULL: no program, e.g. an echo request the stack answers); proto
 * RT_IPPROTO_*; raddr the remote end (IPv4-mapped for IPv4); port the
 * remote port going out, the local port coming in (host order, 0 for
 * ICMP); nif the interface (NULL: look it up from the route going out);
 * laddr/lport/rport only for the log. Returns RT_POL_ALLOW/DENY/DROP;
 * *rule gets the rule's number (0-based, -1 for the default). */
int rt_policy_check(int v6, int dir, const char *prog, u8 proto, const rt_in6_addr *raddr, u16 port,
                    const struct rt_netif *nif, const rt_in6_addr *laddr, u16 lport, u16 rport, int *rule);

/* the hooks (policy.c), each 0 to go on or -RT_EACCES/-RT_ETIMEDOUT */
int  rt_policy_sock_out(struct rt_socket *so, const rt_in6_addr *raddr, u16 rport);
/* inbound to a socket: RT_POL_ALLOW/DENY/DROP */
int  rt_policy_sock_in(struct rt_socket *so, const rt_in6_addr *raddr, u16 rport, const rt_in6_addr *laddr,
                       u16 lport, const struct rt_netif *nif);
/* nothing listens: 1 if the stack must stay silent (inbound default drop) */
int  rt_policy_stealth(int v6, const struct rt_netif *nif);
int  rt_policy_closed(int v6, const struct rt_netif *nif, u8 proto, const rt_in6_addr *raddr, u16 rport,
                      const rt_in6_addr *laddr, u16 lport);   /* checked and logged; 1: silence */

/* The session table (policy sessions): while the policy is in use, every
 * TCP connection from ESTABLISHED to its close (key: its tcp_sock) and
 * every UDP conversation, a socket and a peer (key: the rt_socket), with
 * the rule and zone that let it start and its counters. A session whose
 * log level is all writes an end entry (and interim ones on the way). */
#define RT_SESS_FIN        0    /* closed with FIN both ways */
#define RT_SESS_RST_PEER   1    /* the other side reset it */
#define RT_SESS_RST_LOCAL  2    /* the Amiga reset it (the program aborted, or no answer) */
#define RT_SESS_AGED       3    /* UDP: quiet for udp-idle seconds */
#define RT_SESS_CLOSED     4    /* UDP: its socket was closed */
#define RT_SESS_TIMEOUT    5    /* TCP: the other side stopped answering */
#define RT_SESS_POLICY     6    /* the policy changed and no longer allows it */
#define RT_SESS_CLEARED    7    /* ended by hand: policy sessions clear */
int  rt_policy_sess_open(const void *key, int proto, int dir, const char *prog, const rt_in6_addr *laddr, u16 lport,
                         const rt_in6_addr *raddr, u16 rport, const struct rt_netif *nif);
void rt_policy_sess_close(const void *key, int why);                 /* TCP */
void rt_policy_sess_udp(const void *so, int dir, const rt_in6_addr *laddr, u16 lport, const rt_in6_addr *raddr,
                        u16 rport, u32 len, u8 tos, const struct rt_netif *nif, const char *prog,
                        const u8 *data);   /* the payload, for DNS (NULL: none) */
void rt_policy_sess_gone(const void *so);
/* names for the log: the TLS server name of a connection's first write
 * (ClientHello SNI), and a program's lookup through the resolver (qtype
 * 1 A, 28 AAAA, 0x1c01 both; r the resolver's count or -RT_* error) */
void rt_policy_sess_tls(const void *tp, const u8 *data, u32 len);
/* tp's session for net.riptide.tcpinfo: its number, rule, app, zone,
 * the other side's name, and its program when prog is empty (an accepted
 * socket: the listener's); 0 when it has none. Lock held. */
u32 rt_policy_sess_names(const void *tp, char *rule, u32 rlen, char *app, u32 alen, char *zone, u32 zlen,
                         char *host, u32 hlen, char *prog, u32 plen);
void rt_policy_dns_lookup(const char *name, u16 qtype, int r, const rt_in6_addr *first, u32 ms);                             /* a UDP socket closed */
/* TCP's counters for a session: bytes sent, received, segments sent, received (tcp_main.c) */
struct rt_tcp_sess_info {
	u32 bytes_out, bytes_in, segs_out, segs_in, rtt_us, retrans, acks_out, acks_in;
	u16 syns_out, syns_in;
	u8  flags_out, flags_in;      /* TCP flags seen, or'ed */
	u8  tos_out, tos_in;          /* the TOS byte sent, and of the last segment received */
	u8  ecn;                      /* ECN agreed (RFC 3168) */
	u32 ce_in;                    /* segments received marked CE (congestion) */
	const char *state;            /* "established", "fin-wait-1", ... */
};
void rt_tcp_sess_counts(const void *tp, struct rt_tcp_sess_info *i);
int  rt_dns_cached_name(const rt_in6_addr *a, char *name, u32 len);   /* hosts file or DNS cache; 0 found */
void rt_tcp_sess_abort(const void *tp, int why);   /* reset it (RT_SESS_POLICY, _CLEARED) */

int  rt_policy_command(int argc, char **argv, char *out, u32 outlen);
int  rt_zone_command(int argc, char **argv, char *out, u32 outlen);
/* the log entries to the log file and syslog (policy logfile, policy
 * syslog): from rt_stack_poll(), with the lock, which it drops while it
 * writes the file. Returns ms until it wants to run again
 * (RT_TIMER_NONE: nothing waiting). */
u32  rt_policy_flush(void);
/* how many rules and zones (besides Other) there are, and whether it is on */
int  rt_policy_nrules(void);
int  rt_policy_nzones(void);
int  rt_policy_napps(void);     /* apps of one's own (policy app) */
int  rt_policy_on(void);
/* the zone an interface is in (0 = "Other", the zone of interfaces in none) */
int  rt_policy_zone_of(const struct rt_netif *nif);
void rt_policy_reset(void);
void rt_policy_init(void);

#endif
