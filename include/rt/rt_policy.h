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
 *   zone NAME IF[,IF...]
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
int  rt_policy_stealth(int v6);

int  rt_policy_command(int argc, char **argv, char *out, u32 outlen);
int  rt_zone_command(int argc, char **argv, char *out, u32 outlen);
/* the log entries to the log file and syslog (policy logfile, policy
 * syslog): from rt_stack_poll(), with the lock, which it drops while it
 * writes the file. Returns ms until it wants to run again
 * (RT_TIMER_NONE: nothing waiting). */
u32  rt_policy_flush(void);
/* how many rules and zones (besides Amiga) there are, and whether it is on */
int  rt_policy_nrules(void);
int  rt_policy_nzones(void);
int  rt_policy_napps(void);     /* apps of one's own (policy app) */
int  rt_policy_on(void);
/* the zone an interface is in (0 = "Amiga", the default zone) */
int  rt_policy_zone_of(const struct rt_netif *nif);
void rt_policy_reset(void);
void rt_policy_init(void);

#endif
