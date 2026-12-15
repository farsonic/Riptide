/*
 * Riptide - LisaTCP's native provider: the parts of the stack a stock Lisa goes without.
 *
 * Backstory (15 December 2026): see lisa68.c. "Highly optimised for use on stock Lisa" meant first of
 * all small: a Lisa 2 has 1 MiB, most of it Lisa OS's and the Office System's. LisaTCP's provider
 * needs IPv4 and IPv6, ARP and neighbour discovery, ICMP, UDP, TCP, DHCP and DNS. It does not need
 * the configuration's console, the diagnostics, packet capture and BPF, queueing classes, VLANs, NTP
 * (the Lisa keeps its own time) or the mDNS responder, which together are about a third of the code.
 * The native build (Makefile.lisa) leaves those files out and links these instead: each answers as
 * the real one does when its feature is off, so the rest of the stack takes the paths it takes on
 * any machine where nobody switched them on. rt_init here starts only what is linked.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rt/riptide.h"
#include "rt/rt_netsvc.h"
#include "rt/rt_qos.h"
#include "rt/rt_bpf.h"
#include "rt/rt_capture.h"
#include "rt/rt_sysctl.h"
#include "rt/rt_arch.h"
#include "../core/infra.h"
#include "../core/resolv_internal.h"

/* ---- start and poll (init.c's, with only what this build has) ---- */
extern void rt_socket_init(void);
extern void rt_sysctl_init(void);
extern void rt_resolv_init(void);

static int initialised;

int rt_init(void)
{
	int r;
	if (initialised)
		return 0;
	rt_sysctl_init();
	rt_netif_init();
	rt_route_init();
	rt_arp_init();
	rt_ipv4ll_init();
	rt_ip_init();
	rt_ip6_init();
	rt_inet_init();
	rt_icmp_init();
	rt_udp_init();
	rt_igmp_init();
	rt_raw_init();
	rt_tcp_init();
	rt_socket_init();
	rt_he_init();
	rt_lock();
	r = rt_loopback_init();
	rt_unlock();
	if (r < 0)
		return r;
	rt_resolv_init();
	initialised = 1;
	return 0;
}

u32 rt_stack_poll(void)
{
	u32 now = rt_now_ms(), next;
	int more = rt_loopback_poll();
	next = rt_timers_run(now);
	if (more || rt_loopback_poll())
		return 0;
	return next;
}

/* ---- queueing classes (qos.c): never switched on ---- */
s32 rt_qos_default;
int rt_qos_enable(struct rt_netif *nif, int on) { (void)nif; return on ? -RT_EOPNOTSUPP : 0; }
int rt_qos_xmit(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 ethertype)
{
	return nif->link_output(nif, b, dsthw, ethertype);
}
void rt_qos_run(struct rt_netif *nif) { (void)nif; }
u8 rt_qos_sock_tos(const struct rt_socket *so, u8 tos) { (void)so; return tos; }
u8 rt_qos_sock_prio(const struct rt_socket *so) { (void)so; return 0; }
void rt_qos_sock_rules(struct rt_socket *so, const char *program, u16 lport, u16 rport)
{
	(void)so; (void)program; (void)lport; (void)rport;
}
int rt_qos_nrules(void) { return 0; }
int rt_netif_tx_room(struct rt_netif *nif, u8 prio) { (void)nif; (void)prio; return 1; }

/* ---- VLANs (vlan.c): none, so a tagged frame is nobody's ---- */
void rt_vlan_parent_changed(struct rt_netif *parent) { (void)parent; }
void rt_vlan_input(struct rt_netif *parent, struct rt_buf *b, const u8 *srchw, u16 flags)
{
	(void)srchw; (void)flags;
	parent->stats.noproto++;
	rt_buf_free(b);
}

/* ---- capture and BPF (capture.c, bpf.c): never on ---- */
u8 rt_capture_on;
void rt_capture_frame(struct rt_netif *nif, const struct rt_buf *b, int dir, u16 ethertype, const u8 *srchw, u16 flags)
{
	(void)nif; (void)b; (void)dir; (void)ethertype; (void)srchw; (void)flags;
}
u8 rt_bpf_on;
void rt_bpf_tap(struct rt_netif *nif, const struct rt_buf *b, int out, u16 ethertype, const u8 *srchw, const u8 *dsthw,
                u16 flags)
{
	(void)nif; (void)b; (void)out; (void)ethertype; (void)srchw; (void)dsthw; (void)flags;
}

/* ---- NTP (ntp.c): the Lisa keeps its own time; card_rt.c's clock may still be set ---- */
int (*rt_set_wallclock_hook)(u32 sec, u32 usec);
void rt_ntp_dhcp_servers(const struct rt_netif *nif, const u32 *addrs, int n) { (void)nif; (void)addrs; (void)n; }

/* ---- mDNS (mdns.c): no responder; a .local name is not found ---- */
const char *rt_mdns_hostname(void) { return ""; }
int mdns_parse_answer(const u8 *m, u32 len, u16 id, const char *name, u16 qtype, u32 *a4, rt_in6_addr *a6, int max,
                      u32 *ttl)
{
	(void)m; (void)len; (void)id; (void)name; (void)qtype; (void)a4; (void)a6; (void)max; (void)ttl;
	return -1;
}
