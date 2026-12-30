/*
 * Riptide - RiptidePrefs: the pages and settings, once for both editors
 * (see prefs_fields.h).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stddef.h>
#include <string.h>
#include "rt/rt_types.h"
#include "prefs_fields.h"
#include "rt/rt_policy_apps.h"
#include "../amiga_defaults.h"

#define RP_STR_(x) #x
#define RP_XSTR(x) RP_STR_(x)

const struct rp_page rp_pages[RP_NPAGES] = {
	{ "Interface", "Interface", "Apply restarts Riptide's network (no reboot)",
	  "The network cards Riptide uses: each one's SANA-II driver and unit, and how big its packets may be." },
	{ "IPv4", "IPv4", "Apply restarts Riptide's network (no reboot)",
	  "How each card gets its IPv4 address: from a DHCP server, or typed in here." },
	{ "IPv4 addresses", "IPv4 addresses", "[IF|]A.B.C.D/BITS or A.B.C.D netmask M (up to 8)",
	  "IPv4 addresses beside the card's own: more on a card or VLAN, for example to reach a second network on the same cable." },
	{ "VLANs", "VLANs", "[CARD|]ID dhcp|A.B.C.D/BITS|up [pcp= mtu= ipv4= ipv6= qos=]",
	  "Tagged networks (802.1Q) on a card. Each VLAN is an interface of its own." },
	{ "Routes", "Routes", "DEST [via GW] [dev IF] [metric N] [reject] (up to 12)",
	  "Where packets for other networks go: through which router or card. The cards' own routers are on "
	  "the IPv4 page." },
	{ "IPv6", "IPv6", "Empty or Default: Riptide's built-in value",
	  "How the cards get their IPv6 addresses by themselves, and which kind." },
	{ "IPv6 addresses", "IPv6 addresses", "[IF|]ADDR/PLEN [nodad] (up to 8)",
	  "IPv6 addresses typed in here, beside the ones the routers hand out." },
	{ "Names", "Names", "Empty fields are left out of the file",
	  "The Amiga's name, its domain and the name servers that turn names into addresses." },
	{ "Hosts", "Hosts", "NAME ADDRESS (up to 16)",
	  "Names and their addresses that need no name server: the hosts file." },
	{ "Time", "Time", "Zone: auto or +10:00. No servers: from DHCP",
	  "Setting the clock from the network, the time zone, and answering to amiga.local." },
	{ "TCP", "TCP", "Empty or Default: Riptide's built-in value",
	  "How quickly Riptide acknowledges data, and whether it uses ECN." },
	{ "Firewall: Policy", "Policy", "Rules come first; these take the rest",
	  "The firewall's defaults: what happens to a connection no rule "
	  "decides, going out and coming in, for IPv4 and IPv6." },
	{ "Firewall: Rules", "Rules", "From the top: the first match decides",
	  "Which programs may connect where, and who may connect to the Amiga. Riptide reads the rules from "
	  "the top and the first one that matches decides; the defaults take the rest." },
	{ "Firewall: Zones", "Zones", "NAME IF,IF... e.g. Lab eth0.20",
	  "Interfaces grouped under a name, for rules that are only for one network. Every interface not in "
	  "a zone is in the zone Other. A zone can have its own inbound default: trust Home, drop Public." },
	{ "Firewall: Apps", "Apps", "NAME tcp/80,443 udp/53 icmp",
	  "Your own apps for the rules: a name for a set of protocols and ports, e.g. a game's. "
	  "web, dns, mail and the other common ones are built in." },
	{ "Firewall: Log", "Log", "Empty: the log stays in Riptide POLICY LOG",
	  "Where the security policy's log goes besides memory: a file that starts afresh when it gets big, "
	  "and a syslog server." },
	{ "Firewall: Report", "Report", "The running Riptide's: Riptide POLICY REPORT",
	  "What the firewall has done since Riptide started: how much it let through and turned away, the "
	  "rules by use, who was turned away most, and what is worth a look." },
	{ "Advanced: Connecting", "Connecting", "Empty or Default: Riptide's built-in value",
	  "Fast Open, and how long and how often Riptide tries to reach a server." },
	{ "Advanced: Ports", "Ports", "Empty or Default: Riptide's built-in value",
	  "Giving up on connections, closed connections and the local port numbers." },
	{ "Advanced: Keepalive", "Keepalive", "Keepalive all: idle seconds, 0 = off",
	  "Probes that keep idle connections alive through routers and notice dead ones." },
	{ "Advanced: Background", "Background", "Programs a,b*  Ports 20,21,6881-6889",
	  "Background transfers give way to everything else, so big downloads do not slow down browsing." },
	{ "Advanced: Memory", "Memory", "Empty: from the free memory at start",
	  "How much memory connections may use for their buffers before Riptide holds back." },
	{ "Advanced: Happy Eyeballs", "Happy Eyeballs", "Empty or Default: Riptide's built-in value",
	  "Trying IPv6 and IPv4 side by side when a name has both, and caching failed lookups." },
	{ "Advanced: QoS", "QoS", "QoS bands: for slow links (off by default)",
	  "Priority queues: interactive traffic goes out before bulk transfers." },
	{ "Advanced: QoS rules", "QoS rules", "port=22,23 priority=interactive dscp=EF",
	  "Rules that give connections a priority by port or program." },
	{ "Advanced: Neighbours", "Neighbours", "ADDR MAC [dev IF] (up to 8)",
	  "Hardware addresses of computers on the cable that Riptide should not have to ask for." },
	{ "Other lines", "Other lines", "Lines RiptidePrefs does not edit itself",
	  "Lines of riptide.conf that have no setting here. They are kept as they are." },
	{ "Advanced: Counters", "Counters", "Counters: in the MUI editor, or netstat -s",
	  "Every count Riptide keeps: packets, errors and drops of each card and protocol, as they change." },
	{ "Status", "Status", "Updated every second while shown",
	  "What Riptide is doing now: its interfaces, connections, names, time and counters, with graphs." },
	{ "About Riptide", "About Riptide", "Riptide is free software (GPL-2.0)",
	  "Which Riptide this is, where its source lives, and how to support its author." },
};

int rp_page_list(int page)
{
	switch (page) {
	case P_ALIAS: return RP_LIST_ALIAS;
	case P_QRULE: return RP_LIST_QRULE;
	case P_VLAN:  return RP_LIST_VLAN;
	case P_ROUTE: return RP_LIST_ROUTE;
	case P_HOST:  return RP_LIST_HOST;
	case P_NEIGH: return RP_LIST_NEIGH;
	case P_ADDR6: return RP_LIST_ADDR6;
	case P_PRULE: return RP_LIST_POLICY;
	case P_ZONE:  return RP_LIST_ZONE;
	case P_APP:   return RP_LIST_APP;
	case P_OTHER: return RP_LIST_OTHER;
	}
	return -1;
}

int rp_page_ordered(int page)
{
	return page == P_PRULE;
}

int rp_page_window(int page)
{
	return page == P_PRULE;
}

#define M(f) offsetof(struct rp_model, f)
#define MS(f) M(f), sizeof(((struct rp_model *)0)->f)
#define SC(i) M(sc) + (i) * sizeof(long), sizeof(long)
#define MI(f) offsetof(struct rp_iface, f), sizeof(((struct rp_iface *)0)->f)

int rp_ifsel, rp_vpage = -1;
#define SS(i) M(ss) + (i) * RP_SSLEN, RP_SSLEN

static const char *const cy_dhcp[] = { "DHCP", "Static", NULL };
static const char *const cy_polon[] = { "On", "Off", NULL };
static const long cyv_polon[] = { -1, 0 };
static const char *const cy_poldef[] = { "Default (allow)", "Allow", "Deny", "Drop", NULL };
static const char *const cy_slfac[] = { "Default (local0)", "local1", "local2", "local3", "local4", "local5",
                                        "local6", "local7", NULL };
static const long cyv_slfac[] = { RP_UNSET, 1, 2, 3, 4, 5, 6, 7 };
static const long cyv_poldef[] = { -1, 0, 1, 2 };
static const long cyv_dhcp[] = { 1, 0 };
static const char *const cy_tri[] = { "Default", "On", "Off", NULL };
static const long cyv_tri[] = { -1, 1, 0 };
static const char *const cy_ack[] = { "Default", "Off", "On", NULL };
static const long cyv_ack[] = { RP_UNSET, 0, 1 };
static const char *const cy_sw[] = { "Default", "On", "Off", NULL };
static const long cyv_sw[] = { RP_UNSET, 1, 0 };
static const char *const cy_backoff[] = { "Default", "Linear", "Doubling", NULL };
static const long cyv_backoff[] = { RP_UNSET, 0, 1 };
static const char *const cy_icmp[] = { "Default", "Keep trying", "2nd report", "At once", NULL };
static const long cyv_icmp[] = { RP_UNSET, 0, 1, 2 };
static const char *const cy_mtup[] = { "Default", "Off", "On black hole", "Always", NULL };
static const long cyv_mtup[] = { RP_UNSET, 0, 1, 2 };
static const char *const cy_ecn[] = { "Default", "Off", "On", "Accept only", NULL };
static const long cyv_ecn[] = { RP_UNSET, 0, 1, 2 };
static const char *const cy_tw[] = { "Default", "Off", "On", "Loopback only", NULL };
static const long cyv_tw[] = { RP_UNSET, 0, 1, 2 };
static const char *const cy_cc[] = { "Default", "CUBIC", "Reno", "LEDBAT", NULL };
static const long cyv_cc[] = { RP_UNSET, 0, 1, 2 };   /* rp_cc_names */
static const char *const cy_bg[] = { "Default", "Off", "Receive", "Send", "Both", NULL };
static const long cyv_bg[] = { RP_UNSET, 0, 1, 2, 3 };
static const char *const cy_prefer[] = { "Default", "RFC 6724", "IPv6", "IPv4", NULL };
static const long cyv_prefer[] = { RP_UNSET, 0, 6, 4 };
static const char *const cy_temp[] = { "Default", "Off", "Create", "Prefer", NULL };
static const long cyv_temp[] = { RP_UNSET, 0, 1, 2 };
static const char *const cy_gen[] = { "Default", "Stable (RFC 7217)", "From the MAC (EUI-64)", NULL };
static const long cyv_gen[] = { RP_UNSET, 1, 0 };

const struct rp_field rp_fields[] = {
	{ P_IFACE, F_STR,   FL_IF, MI(ifname), 0, 0,       "_Interface name", NULL, NULL,
	  "The name Riptide gives the card, such as eth0. Commands and the other pages use it." },
	{ P_IFACE, F_STR,   FL_IF, MI(device), 0, 0,       "_Device", NULL, NULL,
	  "The network card's driver: SANA-II, such as a2065.device or uaenet.device, or netdev, such as "
	  "Emu68's genet.device 4.x." },
	{ P_IFACE, F_NUM,   FL_IF, MI(unit), 0, 255,       "U_nit", NULL, NULL,
	  "Which card the driver should use when it handles several. Usually 0." },
	{ P_IFACE, F_NUM,   FL_IF, MI(mtu), 68, 65535,     "_MTU", NULL, NULL,
	  "The largest packet in bytes." },
	{ P_IFACE, F_NUM,   FL_IF | FL_ZERO, MI(tcpwindow), 536, 16777216, "TCP _window", NULL, NULL,
	  "Caps TCP's receive window on this card. Leave it empty: a limit such as 1440 makes every "
	  "download crawl. Only for old FS-UAE builds that drop frames." },
	{ P_IFACE, F_NUM,   FL_IF, MI(reads), 4, 128,      "_Reads", NULL, NULL,
	  "How many receive requests Riptide keeps waiting at the driver. More can help fast cards." },
	{ P_IFACE, F_CHECK, FL_IF | FL_RIGHT, MI(disabled), 0, 0, "Card o_ff", NULL, NULL,
	  "Keep the card's settings but don't use it: Apply removes it with its routes, addresses and DHCP. "
	  "On again: at the next start." },
	{ P_IFACE, F_CHECK, 0, MS(ipv4),      0, 0,        "IPv_4", NULL, NULL,
	  "Use IPv4 on all cards. Turn it off for an IPv6-only network." },
	{ P_IFACE, F_CHECK, FL_RIGHT, MS(ipv6), 0, 0,      "IP_v6", NULL, NULL,
	  "Use IPv6 on all cards. Riptide then configures their addresses by itself." },
	{ P_ADDR,  F_CYCLE, FL_IF, MI(dhcp), 0, 0,         "_Mode", cy_dhcp, cyv_dhcp,
	  "DHCP asks the network for an address, router and name servers. Static uses the fields below." },
	{ P_ADDR,  F_STR,   FL_IF | FL_STATIC, MI(addr), 0, 0, "Add_ress", NULL, NULL,
	  "The card's IPv4 address, such as 192.168.1.20, or 192.168.1.20/24 with the network size." },
	{ P_ADDR,  F_STR,   FL_IF | FL_STATIC, MI(netmask), 0, 0, "_Netmask", NULL, NULL,
	  "The size of the local network, such as 255.255.255.0. Not needed when the address ends in /24." },
	{ P_ADDR,  F_STR,   FL_IF | FL_STATIC, MI(gateway), 0, 0, "_Gateway", NULL, NULL,
	  "The router that leads to the Internet, such as 192.168.1.1. With routers on several cards, the "
	  "first card's is used first." },
	{ P_ADDR,  F_CHECK, FL_IF | FL_DHCP, MI(linklocal), 0, 0, "_Link-local if no DHCP", NULL, NULL,
	  "When no DHCP server answers, take a 169.254.x.y address so a direct cable still works." },
	{ P_ADDR,  F_NUM,   FL_IF | FL_DHCP, MI(dhcp_wait), 1, 3600, "Link-local a_fter (s)", NULL, NULL,
	  "How many seconds to wait for a DHCP server before taking the link-local address." },
	{ P_ADDR,  F_CYCLE, FL_IF, MI(ipv6), 0, 0,         "IPv_6 on this card", cy_tri, cyv_tri,
	  "IPv6 on this card alone, or as for all cards." },
	{ P_IP6,   F_CYCLE, 0, SC(RP_SC_RTADV), 0, 0,      "Router ad_vertisements", cy_sw, cyv_sw,
	  "Take addresses, routes and name servers from the routers' advertisements (SLAAC). Off: only "
	  "addresses typed in." },
	{ P_IP6,   F_CYCLE, 0, SC(RP_SC_TEMPADDR), 0, 0,   "_Temporary addresses", cy_temp, cyv_temp,
	  "Privacy addresses that change every day (RFC 8981): make them, or make and prefer them for "
	  "outgoing connections." },
	{ P_IP6,   F_CYCLE, 0, SC(RP_SC_ADDRGEN), 0, 0,    "Address _identifiers", cy_gen, cyv_gen,
	  "The second half of each address: stable but not derived from the card's MAC (RFC 7217), or "
	  "the MAC itself (EUI-64)." },
	{ P_IP6,   F_NUM,   FL_ZERO, SC(RP_SC_DAD), 1, 9,  "_Duplicate checks", NULL, NULL,
	  "How often a new address is checked against the cable before use. 0 skips the check." },
	{ P_IP6,   F_CYCLE, 0, SC(RP_SC_GNA), 0, 0,        "Announce _new addresses", cy_sw, cyv_sw,
	  "Tell the routers about each new address at once (RFC 9131), so the first replies are not lost." },
	{ P_NAMES, F_STR,   0, MS(hostname),  0, 0,        "_Host name", NULL, NULL,
	  "The Amiga's name on the network, such as amy." },
	{ P_NAMES, F_STR,   0, MS(domain),    0, 0,        "_Domain", NULL, NULL,
	  "Added to short names when looking them up, such as home.lan." },
	{ P_NAMES, F_STR,   0, M(dns), RP_ADDR, 0, 0,      "DNS server _1", NULL, NULL,
	  "A name server's IPv4 or IPv6 address." },
	{ P_NAMES, F_STR,   0, M(dns) + RP_ADDR, RP_ADDR, 0, 0, "DNS server _2", NULL, NULL,
	  "A second name server, asked when the first one does not answer." },
	{ P_NAMES, F_STR,   0, M(dns) + 2 * RP_ADDR, RP_ADDR, 0, 0, "DNS server _3", NULL, NULL,
	  "A third name server, asked when the first two do not answer." },
	{ P_NAMES, F_NUM,   FL_ZERO, SC(RP_SC_DNS_EDNS), 512, 4096, "_EDNS size (0 = off)", NULL, NULL,
	  "The largest name server answer asked for over UDP, in bytes. 0 turns EDNS off for old servers." },
	{ P_NAMES, F_CYCLE, 0, SC(RP_SC_DNS_TCP), 0, 0,    "DNS over _TCP", cy_sw, cyv_sw,
	  "Ask again over TCP when an answer is too big for UDP." },
	{ P_TIME,  F_CHECK, 0, MS(ntp),       0, 0,        "_NTP time sync", NULL, NULL,
	  "Set the Amiga's clock from time servers on the network." },
	{ P_TIME,  F_STR,   FL_NTP, MS(ntp_servers), 0, 0, "NTP ser_vers", NULL, NULL,
	  "Time servers separated by spaces, such as pool.ntp.org." },
	{ P_TIME,  F_STR,   0, MS(timezone),  0, 0,        "_Time zone", NULL, NULL,
	  "auto takes it from the Locale preferences. Or the offset from UTC, such as +10:00." },
	{ P_TIME,  F_CYCLE, 0, MS(mdns),      0, 0,        "_mDNS responder", cy_tri, cyv_tri,
	  "Answer to the host name with .local added, so other computers find the Amiga by name." },
	{ P_SEC,   F_CYCLE, 0, MS(pol_on),    0, 0,        "Polic_y", cy_polon, cyv_polon,
	  "Off lets everything through without looking at the rules." },
	{ P_SEC,   F_CYCLE, 0, M(pol_def) + 1 * sizeof(int), sizeof(int), 0, 0, "IPv4 _inbound", cy_poldef, cyv_poldef,
	  "What no rule decides coming in. Deny protects the Amiga: it is refused. Drop: no answer at all, "
	  "closed ports included." },
	{ P_SEC,   F_CYCLE, 0, M(pol_def) + 0 * sizeof(int), sizeof(int), 0, 0, "IPv4 _outbound", cy_poldef, cyv_poldef,
	  "What no rule decides going out, from the Amiga's programs. Deny makes them fail at once." },
	{ P_SEC,   F_CYCLE, 0, M(pol_def) + 3 * sizeof(int), sizeof(int), 0, 0, "IPv6 i_nbound", cy_poldef, cyv_poldef,
	  "The same for IPv6: what no rule decides coming in." },
	{ P_SEC,   F_CYCLE, 0, M(pol_def) + 2 * sizeof(int), sizeof(int), 0, 0, "IPv6 ou_tbound", cy_poldef, cyv_poldef,
	  "The same for IPv6: what no rule decides going out." },
	{ P_PLOG,  F_STR,   0, MS(pol_lfpath), 0, 0,     "Log fil_e", NULL, NULL,
	  "A file the policy log is written to as well, such as RAM:policy.log or Work:Logs/policy.log. "
	  "Writing it costs some time on a slow disk." },
	{ P_PLOG,  F_NUM,   0, MS(pol_lfsize), 4, 65536,  "File si_ze (KB)", NULL, NULL,
	  "When the file gets this big it starts afresh, the old one renamed with .1 added." },
	{ P_PLOG,  F_NUM,   FL_ZERO, MS(pol_lfkeep), 1, 9, "Old files _kept", NULL, NULL,
	  "How many old files stay (.1 the newest). Riptide starts a new file each time it starts too." },
	{ P_PLOG,  F_STR,   0, MS(pol_slhost), 0, 0,     "Sys_log server", NULL, NULL,
	  "A syslog server's address, and :port if not 514, such as 192.168.1.10. Each entry goes there as "
	  "it happens, as key=value pairs a log tool can read." },
	{ P_PLOG,  F_CYCLE, 0, MS(pol_slfac), 0, 0,      "_Facility", cy_slfac, cyv_slfac,
	  "The syslog facility, so the server can file Riptide's entries apart." },
	{ P_TCP,   F_CYCLE, 0, MS(quickack),  0, 0,        "_Quick ACK", cy_ack, cyv_ack,
	  "Acknowledge every packet at once instead of waiting. Costs a little speed." },
	{ P_TCP,   F_NUM,   0, MS(delack_segs), 1, 64,     "Delayed ACK se_gments", NULL, NULL,
	  "How many packets may arrive before Riptide acknowledges them." },
	{ P_TCP,   F_NUM,   0, MS(delack_ms), 1, 500,      "Delayed ACK _limit (ms)", NULL, NULL,
	  "The longest Riptide waits before acknowledging data." },
	{ P_TCP,   F_CYCLE, 0, SC(RP_SC_ECN), 0, 0,        "_ECN", cy_ecn, cyv_ecn,
	  "Lets routers mark packets instead of dropping them, so fewer have to be sent again." },
	{ P_CONN,  F_CYCLE, 0, SC(RP_SC_FASTOPEN), 0, 0,   "_Fast Open", cy_sw, cyv_sw,
	  "Send the first request together with the connection setup to servers that allow it." },
	{ P_CONN,  F_CYCLE, 0, SC(RP_SC_FASTOPEN_ALL), 0, 0, "Fast Open _defer all", cy_sw, cyv_sw,
	  "Use Fast Open for every program, not only those that ask for it." },
	{ P_CONN,  F_NUM,   0, SC(RP_SC_FO_BLACKHOLE), 0, 86400, "Fast Open _backoff (s)", NULL, NULL,
	  "How long Fast Open stays off after a network dropped it (doubling each time). 0: it is never "
	  "turned off." },
	{ P_CONN,  F_NUM,   0, SC(RP_SC_SYN_RTO_INIT), 200, 3000, "SYN first _RTO (ms)", NULL, NULL,
	  "How long Riptide waits for a server before it tries to connect again." },
	{ P_CONN,  F_NUM,   0, SC(RP_SC_SYN_RTO_MAX), 200, 120000, "SYN _max RTO (ms)", NULL, NULL,
	  "The longest wait between two tries to connect." },
	{ P_CONN,  F_CYCLE, 0, SC(RP_SC_SYN_BACKOFF), 0, 0, "SYN back_off", cy_backoff, cyv_backoff,
	  "Whether the wait between tries grows steadily or doubles each time." },
	{ P_CONN,  F_CYCLE, 0, SC(RP_SC_MTU_PROBING), 0, 0, "M_TU probing", cy_mtup, cyv_mtup,
	  "Find a smaller packet size when big packets vanish on the way, as behind some VPNs." },
	{ P_PORTS, F_NUM,   0, SC(RP_SC_CONNECT_TIMEOUT), 0, 600, "Connect ti_meout (s)", NULL, NULL,
	  "Give up connecting after this many seconds. 0: keep trying as long as TCP does." },
	{ P_PORTS, F_CYCLE, 0, SC(RP_SC_SYN_ICMP_ABORT), 0, 0, "_ICMP unreachable", cy_icmp, cyv_icmp,
	  "What a router's \"unreachable\" message does to a connection that is being set up." },
	{ P_PORTS, F_CYCLE, 0, SC(RP_SC_TW_REUSE), 0, 0,   "Time-wait _reuse", cy_tw, cyv_tw,
	  "Reuse the port of a recently closed connection for a new one to the same server." },
	{ P_PORTS, F_NUM,   0, SC(RP_SC_MAX_TW), 0, 65536, "Time-wait _limit", NULL, NULL,
	  "The most recently closed connections Riptide remembers." },
	{ P_PORTS, F_NUM,   0, SC(RP_SC_PORT_FIRST), 1024, 65535, "Local ports _from", NULL, NULL,
	  "The first port number Riptide picks for outgoing connections." },
	{ P_PORTS, F_NUM,   0, SC(RP_SC_PORT_LAST), 1024, 65535, "Local ports _to", NULL, NULL,
	  "The last port number Riptide picks for outgoing connections." },
	{ P_KA,    F_NUM,   0, SC(RP_SC_KA_ALL), 0, 32767, "_Keepalive all (s)", NULL, NULL,
	  "Send keepalive probes on every connection idle this many seconds. 0: only when a program asks." },
	{ P_KA,    F_NUM,   0, SC(RP_SC_KEEPIDLE), 1, 32767, "_Idle time (s)", NULL, NULL,
	  "How long a connection is idle before the first probe." },
	{ P_KA,    F_NUM,   0, SC(RP_SC_KEEPINTVL), 1, 32767, "Probe int_erval (s)", NULL, NULL,
	  "The time between two probes that get no answer." },
	{ P_KA,    F_NUM,   0, SC(RP_SC_KEEPCNT), 1, 127,  "Probe c_ount", NULL, NULL,
	  "How many unanswered probes end the connection." },
	{ P_BG,    F_CYCLE, 0, SC(RP_SC_CC), 0, 0,         "Default _TCP algorithm", cy_cc, cyv_cc,
	  "How connections share the line. LEDBAT makes every connection a background one." },
	{ P_BG,    F_CYCLE, 0, SC(RP_SC_BG_MODE), 0, 0,    "Background _mode", cy_bg, cyv_bg,
	  "Which directions of the listed programs and ports are treated as background." },
	{ P_BG,    F_STR,   0, SS(RP_SS_BG_PROGRAMS), 0, 0, "Background p_rograms", NULL, NULL,
	  "Programs whose transfers are background ones, separated by commas. * matches any ending." },
	{ P_BG,    F_STR,   0, SS(RP_SS_BG_PORTS), 0, 0,   "Remote p_orts", NULL, NULL,
	  "Server ports whose connections are background ones, such as 20,21,6881-6889." },
	{ P_BG,    F_STR,   0, SS(RP_SS_BG_LPORTS), 0, 0,  "_Local ports", NULL, NULL,
	  "Local ports whose connections are background ones." },
	{ P_BG,    F_NUM,   0, SC(RP_SC_LEDBAT_TARGET), 5, 1000, "LEDBAT tar_get (ms)", NULL, NULL,
	  "How much delay a background transfer may add before it slows down." },
	{ P_BG,    F_CYCLE, 0, SC(RP_SC_LEDBAT_SLOWDOWN), 0, 0, "LEDBAT slow_downs", cy_sw, cyv_sw,
	  "Pause background transfers now and then to measure the line without them." },
	{ P_MEM,   F_NUM,   0, SC(RP_SC_MEM_LOW), 16, 4194304, "_Low water (KB)", NULL, NULL,
	  "Below this much buffer memory Riptide does not limit connections." },
	{ P_MEM,   F_NUM,   0, SC(RP_SC_MEM_PRESSURE), 16, 4194304, "Pr_essure (KB)", NULL, NULL,
	  "Above this much buffer memory Riptide shrinks the buffers of busy connections." },
	{ P_MEM,   F_NUM,   0, SC(RP_SC_MEM_HIGH), 16, 4194304, "_High water (KB)", NULL, NULL,
	  "The most buffer memory all connections together may use." },
	{ P_HE,    F_CYCLE, 0, SC(RP_SC_HE_ENABLE), 0, 0,  "_Happy Eyeballs", cy_sw, cyv_sw,
	  "Try a name's IPv6 and IPv4 addresses side by side and keep the first that connects." },
	{ P_HE,    F_NUM,   0, SC(RP_SC_HE_DELAY), 10, 2000, "Attempt _delay (ms)", NULL, NULL,
	  "How long one address may take before the next one is tried as well." },
	{ P_HE,    F_NUM,   0, SC(RP_SC_HE_RESDELAY), 0, 1000, "_Resolution delay (ms)", NULL, NULL,
	  "How long to wait for the IPv6 answer when the IPv4 one came first." },
	{ P_HE,    F_CYCLE, 0, SC(RP_SC_HE_PREFER), 0, 0,  "Pre_fer", cy_prefer, cyv_prefer,
	  "Which kind of address is tried first." },
	{ P_HE,    F_CYCLE, 0, SC(RP_SC_HE_AAAA), 0, 0,    "_IPv6 lookup filter", cy_sw, cyv_sw,
	  "Do not ask for IPv6 addresses while the Amiga has no IPv6 route to the Internet." },
	{ P_HE,    F_NUM,   0, SC(RP_SC_DNS_NEGTTL), 0, 86400, "DNS _negative cache (s)", NULL, NULL,
	  "How long a name that does not exist is remembered. 0 asks again every time." },
	{ P_QOS,   F_CYCLE, 0, MS(qos),       0, 0,        "_QoS bands", cy_tri, cyv_tri,
	  "Send interactive packets before bulk ones. Helps on slow lines." },
	{ P_QOS,   F_NUM,   0, SC(RP_SC_QOS_INFLIGHT), 1, 32, "Frames in _flight", NULL, NULL,
	  "How many packets may wait at the driver. Fewer keeps priorities sharp." },
	{ P_QOS,   F_NUM,   0, SC(RP_SC_QOS_LIMIT), 8, 1024, "Band _limit (frames)", NULL, NULL,
	  "The most packets each priority band holds." },
	{ P_QOS,   F_CYCLE, 0, SC(RP_SC_QOS_PRIODSCP), 0, 0, "Priority sets _DSCP", cy_sw, cyv_sw,
	  "Mark packets for routers according to their priority." },
};
const int rp_nfields = (int)(sizeof(rp_fields) / sizeof(rp_fields[0]));

/* The defaults the editors show in the help of each setting. */
const long rp_sc_def[RP_NSC] = {
	1, 0, 3600,             /* fastopen, fastopen_all, fastopen_blackhole */
	1000, 4000, 1,          /* syn_rto_initial_ms, syn_rto_max_ms, syn_backoff */
	20, 1, 1,               /* connect_timeout, syn_icmp_abort, tw_reuse */
	1024, 49152, 65535,     /* max_tw_buckets, portrange.first, portrange.last */
	0, 7200, 75, 9,         /* keepalive_all, keepidle, keepintvl, keepcnt */
	0, 60, 1, 3,            /* cc (rp_cc_names: cubic), ledbat_target, ledbat_slowdown, bg_mode */
	RP_UNSET, RP_UNSET, RP_UNSET,   /* mem_low, mem_pressure, mem_high: from the free memory */
	1, 250, 50, 0, 1,       /* he.enable, attempt_delay, resolution_delay, prefer, aaaa_filter */
	4, 128, 1,              /* qos_inflight, qos_limit, qos_prio_dscp */
	1232, 1, 1, 3600, 1,    /* edns_size, tcp_fallback, mtu_probing, neg_maxttl, ecn */
	1, 0, 1, 1, 1           /* accept_rtadv, use_tempaddr, addr_gen_mode, dad_count, gratuitous_na */
};

/* the settings that are not in sc[] or ss[], by where they are in the
 * model or the card (FL_IF); the host test checks the ones the core has
 * a value for (Quick ACK, Delayed ACK, link-local wait, mDNS, QoS ...) */
#define D(f) offsetof(struct rp_model, f), 0
#define DI(f) offsetof(struct rp_iface, f), FL_IF
static const struct mdef { unsigned short off; unsigned char ifc; const char *text; } mdefs[] = {
	{ DI(ifname), "eth0 (the first card)" },
	{ DI(device), "uaenet.device (a new file)" },
	{ DI(unit), "0" },
	{ DI(disabled), "not ticked (the card is used)" },
	{ DI(mtu), "the driver's (1500 on Ethernet)" },
	{ DI(tcpwindow), "none (no limit)" },
	{ DI(reads), RP_XSTR(RT_AMIGA_READS_DEF) },
	{ DI(dhcp), "DHCP" },
	{ DI(addr), "none" },
	{ DI(netmask), "from the address" },
	{ DI(gateway), "none" },
	{ DI(linklocal), "On" },
	{ DI(dhcp_wait), "10 s" },
	{ DI(ipv6), "as the IPv6 check box on the Interface page" },
	{ D(ipv4), "On" },
	{ D(ipv6), "On" },
	{ D(hostname), "from DHCP, if it gives one" },
	{ D(domain), "from DHCP, if it gives one" },
	{ D(dns), "from DHCP" },
	{ offsetof(struct rp_model, dns) + RP_ADDR, 0, "none" },
	{ offsetof(struct rp_model, dns) + 2 * RP_ADDR, 0, "none" },
	{ D(ntp), "Off" },
	{ D(ntp_servers), "from DHCP, else pool.ntp.org" },
	{ D(timezone), "auto (the Locale preferences)" },
	{ D(pol_lfpath), "none" },
	{ D(pol_lfsize), "64 KB" },
	{ D(pol_lfkeep), "3" },
	{ D(pol_slhost), "none" },
	{ D(mdns), "On" },
	{ D(quickack), "Off" },
	{ D(delack_segs), "2" },
	{ D(delack_ms), "200 ms" },
	{ D(qos), "Off" },
};
#undef D
#undef DI

const char *rp_fdefault(int fi, char *buf, int len)
{
	const struct rp_field *f = &rp_fields[fi];
	const char *u;
	char unit[10];
	long v;
	int i, n;

	if (!(f->flags & FL_IF) && f->off >= offsetof(struct rp_model, ss))
		return "none";
	if ((f->flags & FL_IF) || f->off < offsetof(struct rp_model, sc) || f->off >= offsetof(struct rp_model, ss)) {
		for (i = 0; i < (int)(sizeof(mdefs) / sizeof(mdefs[0])); i++)
			if (mdefs[i].off == f->off && mdefs[i].ifc == (f->flags & FL_IF))
				return mdefs[i].text;
		return NULL;
	}
	i = (int)((f->off - offsetof(struct rp_model, sc)) / sizeof(long));
	v = rp_sc_def[i];
	switch (i) {
	case RP_SC_MEM_LOW:      return "an eighth of the free memory at start";
	case RP_SC_MEM_PRESSURE: return "a sixth of the free memory at start";
	case RP_SC_MEM_HIGH:     return "a quarter of the free memory at start";
	case RP_SC_KA_ALL:       return "0 (only when a program asks)";
	}
	if (f->type == F_CYCLE) {
		for (n = 1; f->cy[n]; n++)
			if (f->cyv[n] == v)
				return f->cy[n];
		return NULL;
	}
	/* a number, with the unit of its label: "Delayed ACK _limit (ms)" */
	u = strchr(f->label, '(');
	unit[0] = 0;
	for (n = 0; u && u[n + 1] && u[n + 1] != ')' && u[n + 1] != '=' && n < (int)sizeof(unit) - 2; n++) {
		unit[n + 1] = u[n + 1];
		unit[0] = ' ';
		unit[n + 2] = 0;
	}
	if (u && u[n + 1] != ')')
		unit[0] = 0;        /* "(0 = off)" is no unit */
	rt_snprintf(buf, (size_t)len, "%ld%s", v, unit);
	return buf;
}

int rp_ifcur(const struct rp_model *m)
{
	return rp_ifsel > 0 && rp_ifsel < RP_NIF && m->ifc[rp_ifsel].ifname[0] ? rp_ifsel : 0;
}

/* where field fi's struct starts: the model, or the card shown */
static const char *fbase(const struct rp_model *m, int fi)
{
	return rp_fields[fi].flags & FL_IF ? (const char *)&m->ifc[rp_ifcur(m)] : (const char *)m;
}

long rp_fget(const struct rp_model *m, int fi)
{
	const void *p = fbase(m, fi) + rp_fields[fi].off;
	return rp_fields[fi].size == sizeof(long) ? *(const long *)p : (long)*(const int *)p;
}

void rp_fset(struct rp_model *m, int fi, long v)
{
	void *p = (char *)fbase(m, fi) + rp_fields[fi].off;
	if (rp_fields[fi].size == sizeof(long))
		*(long *)p = v;
	else
		*(int *)p = (int)v;
}

char *rp_fstr(struct rp_model *m, int fi)
{
	return (char *)fbase(m, fi) + rp_fields[fi].off;
}

int rp_fcycle(const struct rp_model *m, int fi)
{
	const struct rp_field *f = &rp_fields[fi];
	long v = rp_fget(m, fi);
	int a;

	for (a = 0; f->cy[a]; a++)
		if (f->cyv[a] == v)
			return a;
	return 0;
}

int rp_fdisabled(const struct rp_model *m, int fi)
{
	int fl = rp_fields[fi].flags, dhcp = m->ifc[rp_ifcur(m)].dhcp;
	return ((fl & FL_STATIC) && dhcp) || ((fl & FL_DHCP) && !dhcp) || ((fl & FL_NTP) && !m->ntp);
}

void rp_flabel(int fi, char *buf, int len)
{
	const char *s = rp_fields[fi].label;
	int i = 0;

	for (; *s && i < len - 1; s++)
		if (*s != '_')
			buf[i++] = *s;
	buf[i] = 0;
}

char rp_fkey(int fi)
{
	const char *u = strchr(rp_fields[fi].label, '_');
	char ch = u ? u[1] : 0;
	return ch >= 'A' && ch <= 'Z' ? (char)(ch + 32) : ch;
}

int rp_find(const struct rp_model *m, const void *addr)
{
	int i;
	for (i = 0; i < rp_nfields; i++)
		if (fbase(m, i) + rp_fields[i].off == (const char *)addr)
			return i;
	return -1;
}

int rp_fparse(struct rp_model *m, int fi, const char *text, char *err, int errlen)
{
	const struct rp_field *f = &rp_fields[fi];
	const char *s = text, *end;
	unsigned long v;

	while (*s == ' ')
		s++;
	if (f->type == F_STR && (f->flags & FL_IF) && f->off == offsetof(struct rp_iface, ifname)) {
		/* a card's new name: its address and VLAN entries follow */
		char name[RP_IFNAME];
		size_t n;
		rt_strlcpy(name, s, sizeof(name));
		n = strlen(name);
		while (n > 0 && name[n - 1] == ' ')
			name[--n] = 0;
		if (!name[0] || strchr(name, ' ') || strchr(name, RP_IFSEP) || strchr(name, '.')) {
			rt_strlcpy(err, "enter a name without spaces, dots or '|', e.g. eth0", (size_t)errlen);
			return -1;
		}
		rp_iface_rename(m, rp_ifcur(m), name);
		return 0;
	}
	if (f->type == F_STR) {
		char *d = rp_fstr(m, fi);
		size_t n;
		rt_strlcpy(d, s, f->size);
		n = strlen(d);
		while (n > 0 && d[n - 1] == ' ')
			d[--n] = 0;
		return 0;
	}
	if (f->type != F_NUM)
		return 0;
	if (!*s) {
		rp_fset(m, fi, RP_UNSET);
		return 0;
	}
	v = rt_strtoul(s, &end, 10);
	while (*end == ' ')
		end++;
	if (end == s || *end || (((long)v < f->min || (long)v > f->max) && !(v == 0 && (f->flags & FL_ZERO)))) {
		if (f->flags & FL_ZERO)
			rt_snprintf(err, (size_t)errlen, "enter 0 or %ld..%ld, or leave it empty", f->min, f->max);
		else
			rt_snprintf(err, (size_t)errlen, "enter %ld..%ld, or leave it empty", f->min, f->max);
		return -1;
	}
	rp_fset(m, fi, (long)v);
	return 0;
}

/* each word of s is a host name or an address */
static int all_names(const char *s)
{
	char tok[RP_STR];
	int n;

	while (*s) {
		while (*s == ' ')
			s++;
		for (n = 0; *s && *s != ' '; s++)
			if (n < (int)sizeof(tok) - 1)
				tok[n++] = *s;
		tok[n] = 0;
		if (n && !rp_valid_name(tok) && !rp_valid_ip(tok))
			return 0;
	}
	return 1;
}

/* the failing field and its reason */
static int bad(const struct rp_model *m, const void *addr, const char *why, int *fi, char *err, int errlen)
{
	*fi = rp_find(m, addr);
	if (*fi < 0)
		*fi = 0;
	rt_strlcpy(err, why, (size_t)errlen);
	return -1;
}

int rp_validate(const struct rp_model *m, int *fi, char *err, int errlen)
{
	char names[RP_NIF + RP_NVLAN][RP_IFNAMELEN], ifn[RP_IFNAMELEN];
	int i, k, j, nn;

	rp_vpage = -1;
	for (k = 0; k < RP_NIF; k++) {
		const struct rp_iface *f = &m->ifc[k];
		if (!f->ifname[0])
			continue;
		rp_ifsel = k;
		if (strchr(f->ifname, ' ') || strchr(f->ifname, RP_IFSEP) || strchr(f->ifname, '.'))
			return bad(m, f->ifname, "enter a name without spaces, dots or '|', e.g. eth0", fi, err, errlen);
		for (j = 0; j < k; j++)
			if (m->ifc[j].ifname[0] && !rt_strcasecmp(m->ifc[j].ifname, f->ifname))
				return bad(m, f->ifname, "another card has this name already", fi, err, errlen);
		if (!f->device[0])
			return bad(m, f->device, "enter the SANA-II device, e.g. uaenet.device", fi, err, errlen);
		for (j = 0; j < k; j++)
			if (m->ifc[j].ifname[0] && !rt_strcasecmp(m->ifc[j].device, f->device) &&
			    (m->ifc[j].unit < 0 ? 0 : m->ifc[j].unit) == (f->unit < 0 ? 0 : f->unit))
				return bad(m, &f->unit, "another card uses this device and unit already", fi, err, errlen);
		if (!f->dhcp) {
			if (!rp_valid_ip4(f->addr, 1))
				return bad(m, f->addr, "enter an IPv4 address, e.g. 192.168.1.20 or 192.168.1.20/24", fi, err,
				           errlen);
			if (f->netmask[0] && !rp_valid_ip4(f->netmask, 0))
				return bad(m, f->netmask, "enter a mask, e.g. 255.255.255.0", fi, err, errlen);
			if (f->gateway[0] && !rp_valid_ip4(f->gateway, 0))
				return bad(m, f->gateway, "enter the router's IPv4 address", fi, err, errlen);
		}
	}
	rp_ifsel = 0;
	/* VLANs on cards that are there, addresses on cards or VLANs that are */
	for (i = 0; i < RP_NVLAN && m->vlan[i][0]; i++) {
		rp_entry_if(m, m->vlan[i], ifn, sizeof(ifn));
		if (rp_iface_find(m, ifn) < 0) {
			*fi = 0;
			rp_vpage = P_VLAN;
			rt_snprintf(err, (size_t)errlen, "VLAN %s: there is no card %s (VLANs page)",
			            rp_entry_body(m->vlan[i]), ifn);
			return -1;
		}
		{
			/* the stack refuses a VLAN bigger than its card */
			const char *x = rp_entry_body(m->vlan[i]);
			long cm = m->ifc[rp_iface_find(m, ifn)].mtu;
			while (*x && strncmp(x, " mtu=", 5))
				x++;
			if (*x && cm > 0 && (long)rt_strtoul(x + 5, NULL, 10) > cm) {
				*fi = 0;
				rp_vpage = P_VLAN;
				rt_snprintf(err, (size_t)errlen, "VLAN %lu: its MTU is above %ld, the MTU of %s (VLANs page)",
				            rt_strtoul(rp_entry_body(m->vlan[i]), NULL, 10), cm, ifn);
				return -1;
			}
		}
		for (j = 0; j < i; j++) {
			char ifn2[RP_IFNAMELEN];
			rp_entry_if(m, m->vlan[j], ifn2, sizeof(ifn2));
			if (!rt_strcasecmp(ifn, ifn2) && rt_strtoul(rp_entry_body(m->vlan[i]), NULL, 10) ==
			                                     rt_strtoul(rp_entry_body(m->vlan[j]), NULL, 10)) {
				*fi = 0;
				rp_vpage = P_VLAN;
				rt_snprintf(err, (size_t)errlen, "VLAN %lu is on %s twice (VLANs page)",
				            rt_strtoul(rp_entry_body(m->vlan[i]), NULL, 10), ifn);
				return -1;
			}
		}
	}
	nn = rp_iface_names(m, names, RP_NIF + RP_NVLAN, 1);
	for (i = 0; i < RP_NALIAS && m->alias[i][0]; i++) {
		rp_entry_if(m, m->alias[i], ifn, sizeof(ifn));
		for (j = 0; j < nn && rt_strcasecmp(names[j], ifn); j++)
			;
		if (j == nn) {
			*fi = 0;
			rp_vpage = P_ALIAS;
			rt_snprintf(err, (size_t)errlen, "Extra address %s: there is no card or VLAN %s",
			            rp_entry_body(m->alias[i]), ifn);
			return -1;
		}
	}
	for (i = 0; i < RP_NADDR6 && m->addr6[i][0]; i++) {
		rp_entry_if(m, m->addr6[i], ifn, sizeof(ifn));
		for (j = 0; j < nn && rt_strcasecmp(names[j], ifn); j++)
			;
		if (j == nn) {
			*fi = 0;
			rp_vpage = P_ADDR6;
			rt_snprintf(err, (size_t)errlen, "IPv6 address %s: there is no card or VLAN %s",
			            rp_entry_body(m->addr6[i]), ifn);
			return -1;
		}
	}
	for (k = 0; k < 2; k++) {
		const char *base = k ? m->neigh[0] : m->route[0];
		int cnt = k ? RP_NNEIGH : RP_NROUTE;
		size_t len = k ? RP_NEIGHLEN : RP_ROUTELEN;
		for (i = 0; i < cnt && base[(size_t)i * len]; i++) {
			rp_entry_dev(base + (size_t)i * len, ifn, sizeof(ifn));
			if (!ifn[0])
				continue;
			for (j = 0; j < nn && rt_strcasecmp(names[j], ifn); j++)
				;
			if (j == nn) {
				*fi = 0;
				rp_vpage = k ? P_NEIGH : P_ROUTE;
				rt_snprintf(err, (size_t)errlen, "%s %s: there is no card or VLAN %s", k ? "Neighbour" : "Route",
				            base + (size_t)i * len, ifn);
				return -1;
			}
		}
	}
	if (m->hostname[0] && !rp_valid_name(m->hostname))
		return bad(m, m->hostname, "letters, digits, '-' and '.' only", fi, err, errlen);
	if (m->domain[0] && !rp_valid_name(m->domain))
		return bad(m, m->domain, "letters, digits, '-' and '.' only", fi, err, errlen);
	for (i = 0; i < RP_NDNS; i++)
		if (m->dns[i][0] && !rp_valid_ip(m->dns[i]))
			return bad(m, m->dns[i], "enter an IPv4 or IPv6 address", fi, err, errlen);
	if (m->ntp && m->ntp_servers[0] && !all_names(m->ntp_servers))
		return bad(m, m->ntp_servers, "host names or addresses, separated by spaces", fi, err, errlen);
	if (m->timezone[0] && !rp_valid_tz(m->timezone))
		return bad(m, m->timezone, "auto, or the offset from UTC: +10:00, -5, +5:30", fi, err, errlen);
	if (m->pol_lfpath[0] && !rp_valid_logpath(m->pol_lfpath))
		return bad(m, m->pol_lfpath, "a file name, such as RAM:policy.log (no spaces or quotes)", fi, err, errlen);
	if (m->pol_slhost[0] && !rp_valid_sysloghost(m->pol_slhost))
		return bad(m, m->pol_slhost, "an IPv4 or IPv6 address, and :port if not 514", fi, err, errlen);
	if (!rp_valid_programs(m->ss[RP_SS_BG_PROGRAMS]))
		return bad(m, m->ss[RP_SS_BG_PROGRAMS], "names separated by commas, e.g. AmiFTP,wget*", fi, err,
		           errlen);
	for (i = RP_SS_BG_PORTS; i <= RP_SS_BG_LPORTS; i++)
		if (!rp_valid_ports(m->ss[i]))
			return bad(m, m->ss[i], "ports or ranges separated by commas, e.g. 20,21,6881-6889", fi, err,
			           errlen);
	if (m->sc[RP_SC_PORT_FIRST] != RP_UNSET && m->sc[RP_SC_PORT_LAST] != RP_UNSET &&
	    m->sc[RP_SC_PORT_FIRST] > m->sc[RP_SC_PORT_LAST])
		return bad(m, &m->sc[RP_SC_PORT_LAST], "the last port must not be below the first", fi, err, errlen);
	if (m->sc[RP_SC_SYN_RTO_INIT] != RP_UNSET && m->sc[RP_SC_SYN_RTO_MAX] != RP_UNSET &&
	    m->sc[RP_SC_SYN_RTO_INIT] > m->sc[RP_SC_SYN_RTO_MAX])
		return bad(m, &m->sc[RP_SC_SYN_RTO_MAX], "must not be below the first RTO", fi, err, errlen);
	if ((m->sc[RP_SC_MEM_LOW] != RP_UNSET && m->sc[RP_SC_MEM_PRESSURE] != RP_UNSET &&
	     m->sc[RP_SC_MEM_LOW] > m->sc[RP_SC_MEM_PRESSURE]) ||
	    (m->sc[RP_SC_MEM_PRESSURE] != RP_UNSET && m->sc[RP_SC_MEM_HIGH] != RP_UNSET &&
	     m->sc[RP_SC_MEM_PRESSURE] > m->sc[RP_SC_MEM_HIGH]))
		return bad(m, &m->sc[RP_SC_MEM_PRESSURE], "low <= pressure <= high water", fi, err, errlen);
	return 0;
}

int rp_list_entry_valid(int page, const char *s, char *err, int errlen)
{
	/* an address or VLAN of another card: "IF|" first */
	if (page == P_ALIAS || page == P_VLAN || page == P_ADDR6) {
		const char *sep = strchr(s, RP_IFSEP), *sp = strchr(s, ' ');
		if (sep && (sep == s || (size_t)(sep - s) >= RP_IFNAMELEN || strchr(sep + 1, RP_IFSEP) || (sp && sp < sep))) {
			rt_strlcpy(err, "The interface before '|' must be a name without spaces", (size_t)errlen);
			return 0;
		}
		s = rp_entry_body(s);
	}
	if (page == P_ALIAS && !rp_valid_alias(s)) {
		rt_strlcpy(err, "Extra address: enter A.B.C.D/BITS, e.g. 10.0.0.5/24,\nor A.B.C.D netmask M",
		           (size_t)errlen);
		return 0;
	}
	if (page == P_VLAN && !rp_valid_vlan(s)) {
		rt_strlcpy(err, "VLAN: the id (1-4094), then dhcp, an address\nA.B.C.D/BITS or up, and if needed "
		           "pcp=0-7|priority,\nmtu=68-65535, ipv4=, ipv6=, qos=on|off, tcpwindow=N\n(with ipv4=off only up);"
		           "\ne.g. 10 dhcp pcp=4",
		           (size_t)errlen);
		return 0;
	}
	if (page == P_QRULE && !rp_valid_qrule(s)) {
		rt_strlcpy(err, "QoS rule: port=, lport=, rport= or program=, and\npriority=interactive|default|bulk|0-7 "
		           "or dscp=EF|CS1|AF41|0-63\n(proto=tcp|udp optional; at most 8 ports)", (size_t)errlen);
		return 0;
	}
	if (page == P_ROUTE && !rp_valid_route(s)) {
		rt_strlcpy(err, "Route: the destination (default, A.B.C.D/BITS or an IPv6\nprefix), then via GATEWAY, "
		           "dev IF, metric N and reject,\nprohibit, unreachable or blackhole as needed;\ne.g. "
		           "10.0.0.0/8 via 192.168.1.2", (size_t)errlen);
		return 0;
	}
	if (page == P_HOST && !rp_valid_host(s)) {
		rt_strlcpy(err, "Host: a name and its IPv4 or IPv6 address,\ne.g. printer 192.168.1.9", (size_t)errlen);
		return 0;
	}
	if (page == P_NEIGH && !rp_valid_neigh(s)) {
		rt_strlcpy(err, "Neighbour: an address, its hardware address and if needed\ndev IF, e.g. 192.168.1.9 "
		           "00:11:22:33:44:55 dev eth0", (size_t)errlen);
		return 0;
	}
	if (page == P_PRULE && !rp_valid_policy(s)) {
		rt_strlcpy(err, "Rule: ipv4 or ipv6, out or in, allow, deny or drop, then\nname=, program=, zone=, "
		           "address=, proto=, port=, log=\nas needed; e.g. ipv4 out allow program=IBrowse proto=tcp port=http",
		           (size_t)errlen);
		return 0;
	}
	if (page == P_APP && !rp_valid_app(s)) {
		rt_strlcpy(err, "App: a name (not a built-in one) and its protocols and ports,\n"
		           "e.g. Games tcp/27015 udp/27015-27030 icmp", (size_t)errlen);
		return 0;
	}
	if (page == P_ZONE && !rp_valid_zone(s)) {
		rt_strlcpy(err, "Zone: a name (letters, digits, - and _) and its interfaces\nseparated by commas, "
		           "e.g. Lab eth0.20,eth0.30", (size_t)errlen);
		return 0;
	}
	if (page == P_ADDR6 && !rp_valid_addr6(s)) {
		rt_strlcpy(err, "IPv6 address: the address and the size of its network, and\nnodad to skip the "
		           "duplicate check, e.g. 2001:db8::5/64", (size_t)errlen);
		return 0;
	}
	return 1;
}

const char *rp_list_full_msg(int page)
{
	switch (page) {
	case P_ALIAS: return "At most 8 extra addresses";
	case P_VLAN:  return "At most 8 VLANs";
	case P_ROUTE: return "At most 12 routes";
	case P_HOST:  return "At most 16 hosts";
	case P_NEIGH: return "At most 8 neighbours";
	case P_ADDR6: return "At most 8 IPv6 addresses";
	case P_PRULE: return "RiptidePrefs keeps up to 32 rules";
	case P_ZONE:  return "At most 8 zones";
	case P_APP:   return "At most 16 apps of your own";
	}
	return "At most 16 QoS rules";
}

/* ======================================================================
 * The forms of the list pages
 * ====================================================================== */
static const char *const cy_vmode[] = { "DHCP", "Static address", "Up, no IPv4 address", "Not started", NULL };
static const char *const cy_pcp[] = { "Default (0)", "0 Best effort", "1 Background", "2 Excellent effort",
	"3 Critical", "4 Video", "5 Voice", "6 Internetwork", "7 Network control", "From traffic priority",
	NULL };
static const char *const cy_onoff[] = { "Default", "On", "Off", NULL };
static const char *const cy_proto[] = { "TCP and UDP", "TCP", "UDP", NULL };
static const char *const cy_side[] = { "Either end", "This Amiga", "The other end", NULL };
static const char *const cy_prio[] = { "Not set", "Interactive", "Default", "Bulk", "0", "1", "2", "3", "4",
	"5", "6", "7", NULL };
static const char *const qprio_word[] = { "", "interactive", "default", "bulk" };
static const char *const vkeys[3] = { "ipv4", "ipv6", "qos" };
static const char *const cy_rtype[] = { "Normal", "Reject", "Prohibit", "Unreachable", "Blackhole", NULL };
static const char *const rtype_word[] = { "", "reject", "prohibit", "unreachable", "blackhole" };
static const char *const cy_dad[] = { "On", "Off", NULL };
static const char *const cy_pfam[] = { "IPv4", "IPv6", NULL };
static const char *const cy_pdir[] = { "Outbound", "Inbound", NULL };
static const char *const cy_pact[] = { "Allow", "Deny", "Drop", NULL };
static const char *const cy_pproto[] = { "Any", "TCP", "UDP", "ICMP", NULL };
static const char *const cy_plog[] = { "As zone", "Denied", "Off", "All", NULL };
static const char *const cy_zlog[] = { "Denied", "Off", "All", NULL };
static const char *const cy_zin[] = { "As policy", "Allow", "Deny", "Drop", NULL };
static const char *const zin_word[] = { "", "allow", "deny", "drop" };
static const char *const cy_pstate[] = { "Yes", "No", NULL };
static const char *const pfam_word[] = { "ipv4", "ipv6" };
static const char *const pdir_word[] = { "out", "in" };
static const char *const pact_word[] = { "allow", "deny", "drop" };
static const char *const pproto_word[] = { "", "tcp", "udp", "icmp" };
static const char *const plog_word[] = { "", "denied", "off", "all" };

const struct rp_lfield rp_lfields[] = {
	{ P_ALIAS, LF_CYCLE, LF_NAMES, 0, 0, 0, "In_terface", NULL,
	  "The card or VLAN the address is on." },
	{ P_ALIAS, LF_STR, 0, RP_ADDR, 0, 0, "_IPv4 address", NULL,
	  "The extra address, with the size of its network: 10.0.1.2/24, or 10.0.1.2 and a netmask below." },
	{ P_ALIAS, LF_STR, 0, RP_ADDR, 0, 0, "_Netmask", NULL,
	  "The network's mask, e.g. 255.255.255.0, when the address has no /BITS." },
	{ P_ALIAS, LF_STR, 0, RP_ADDR, 0, 0, "_Broadcast", NULL,
	  "The broadcast address of that network, when it is not the usual one." },

	{ P_VLAN, LF_CYCLE, LF_NAMES, 0, 0, 0, "_Network card", NULL,
	  "The network card the VLAN runs on. Its switch port must carry the VLAN's tag." },
	{ P_VLAN, LF_NUM, 0, 0, 1, 4094, "VLAN _ID", NULL,
	  "The VLAN number (1-4094) the switch uses for this network." },
	{ P_VLAN, LF_INFO, LF_SAMEROW, 0, 0, 0, "Name", NULL,
	  "The interface this VLAN becomes: the card's name, a dot and the VLAN number." },
	{ P_VLAN, LF_CYCLE, 0, 0, 0, 0, "Address _mode", cy_vmode,
	  "How the VLAN gets its IPv4 address: from a DHCP server, typed in below, none (it only comes up, "
	  "e.g. for IPv6), or not started at all." },
	{ P_VLAN, LF_STR, 0, RP_ADDR, 0, 0, "IP_v4 address", NULL,
	  "With a static address: the address and the size of its network, e.g. 192.168.10.2/24." },
	{ P_VLAN, LF_CYCLE, 0, 0, 0, 0, "Priorit_y (PCP)", cy_pcp,
	  "The priority in the VLAN tag of every frame sent (802.1p). From traffic priority uses each "
	  "connection's priority (QoS)." },
	{ P_VLAN, LF_NUM, 0, 0, 68, 65535, "M_TU", NULL,
	  "The largest packet on this VLAN, in bytes." },
	{ P_VLAN, LF_NUM, LF_SAMEROW, 0, 0, 16777216, "TCP _window", NULL,
	  "A limit for TCP's receive window on this VLAN, like the card's." },
	{ P_VLAN, LF_CYCLE, 0, 0, 0, 0, "IPv_4", cy_onoff,
	  "Whether this VLAN uses IPv4." },
	{ P_VLAN, LF_CYCLE, LF_SAMEROW, 0, 0, 0, "IPv_6", cy_onoff,
	  "Whether this VLAN uses IPv6." },
	{ P_VLAN, LF_CYCLE, 0, 0, 0, 0, "_QoS", cy_onoff,
	  "Priority queues (QoS) on this VLAN." },

	{ P_QRULE, LF_CYCLE, 0, 0, 0, 0, "Pro_tocol", cy_proto,
	  "Which connections the rule is for: TCP, UDP or both." },
	{ P_QRULE, LF_STR, 0, 48, 0, 0, "P_orts", NULL,
	  "Up to 8 port numbers separated by commas, e.g. 22,23." },
	{ P_QRULE, LF_CYCLE, 0, 0, 0, 0, "_Which end", cy_side,
	  "Whose port it is: either end of the connection, this Amiga's, or the other computer's." },
	{ P_QRULE, LF_STR, 0, 32, 0, 0, "Pro_gram", NULL,
	  "The name of a program, e.g. AmiFTP or wget* (* matches the rest)." },
	{ P_QRULE, LF_CYCLE, 0, 0, 0, 0, "Priorit_y", cy_prio,
	  "How urgent the matching connections are: interactive ones go out first, bulk ones last." },
	{ P_QRULE, LF_STR, 0, 8, 0, 0, "DSCP _mark", NULL,
	  "A DSCP value for the routers on the way, e.g. EF, CS1, AF41 or 0-63." },

	{ P_ROUTE, LF_STR, 0, RP_ADDR, 0, 0, "Destinati_on", NULL,
	  "The network the route is for: default (everything else), 10.0.0.0/8, 192.168.5.7/32 or an IPv6 "
	  "prefix such as 2001:db8::/32." },
	{ P_ROUTE, LF_STR, 0, RP_ADDR, 0, 0, "_Gateway", NULL,
	  "The router that leads there, on a network the Amiga is on. Empty: the destination is on the "
	  "interface's cable, or the route rejects." },
	{ P_ROUTE, LF_CYCLE, LF_NAMES, 0, 0, 0, "_Interface", NULL,
	  "The card or VLAN the route goes through. Any: Riptide works it out from the gateway." },
	{ P_ROUTE, LF_NUM, 0, 0, 0, 2147483647L, "_Metric", NULL,
	  "The cost of the route: the lower, the sooner it is tried against another route for the same "
	  "network." },
	{ P_ROUTE, LF_CYCLE, 0, 0, 0, 0, "_Type", cy_rtype,
	  "Normal sends the packets on. Reject, prohibit, unreachable and blackhole alike: programs are "
	  "told the network cannot be reached." },

	{ P_HOST, LF_STR, 0, RP_STR, 0, 0, "_Name", NULL,
	  "The name, such as printer or nas.home.lan. For another name of the same address, add another "
	  "entry." },
	{ P_HOST, LF_STR, 0, RP_ADDR, 0, 0, "_IP address", NULL,
	  "Its IPv4 or IPv6 address, such as 192.168.1.9 or 2001:db8::9." },

	{ P_NEIGH, LF_STR, 0, RP_ADDR, 0, 0, "_IP address", NULL,
	  "The IPv4 or IPv6 address of a computer on the cable." },
	{ P_NEIGH, LF_STR, 0, 24, 0, 0, "_Hardware address", NULL,
	  "Its Ethernet (MAC) address, six pairs of hex digits: 00:11:22:33:44:55." },
	{ P_NEIGH, LF_CYCLE, LF_NAMES, 0, 0, 0, "In_terface", NULL,
	  "The card or VLAN it is on. Any: Riptide finds the one with that network (an IPv6 address may "
	  "need it named)." },

	{ P_ADDR6, LF_CYCLE, LF_NAMES, 0, 0, 0, "In_terface", NULL,
	  "The card or VLAN the address is on." },
	{ P_ADDR6, LF_STR, 0, RP_ADDR, 0, 0, "_IPv6 address", NULL,
	  "The address and the size of its network, e.g. 2001:db8::5/64. The network's route comes with it." },
	{ P_ADDR6, LF_CYCLE, 0, 0, 0, 0, "Chec_k for duplicates", cy_dad,
	  "Ask the cable whether another computer has the address before using it. Off: use it at once." },

	/* the rule window: General, Source, Destination, Service and action
	 * (its keys are its own: the main window's do not apply there) */
	{ P_PRULE, LF_STR, 0, 31, 0, 0, "_Name", NULL,
	  "What the list and the log call the rule, e.g. Web or No telemetry." },
	{ P_PRULE, LF_CYCLE, 0, 0, 0, 0, "_Family", cy_pfam,
	  "IPv4 or IPv6: each has its own rules." },
	{ P_PRULE, LF_CYCLE, LF_SAMEROW, 0, 0, 0, "_Direction", cy_pdir,
	  "Outbound: what the Amiga's programs start. Inbound: connections and pings from other computers." },
	{ P_PRULE, LF_CYCLE, LF_SAMEROW, 0, 0, 0, "_Enabled", cy_pstate,
	  "A rule that is not enabled stays in the list but is skipped." },
	{ P_PRULE, LF_STR, 0, 15, 0, 0, "_Zone", NULL,
	  "Inbound: only from the interfaces of this zone (Zones page); Amiga: those in none. Empty: any." },
	{ P_PRULE, LF_STR, 0, 63, 0, 0, "_Address", NULL,
	  "Inbound: who may connect: addresses, networks (192.168.1.0/24), ranges (A-B), names (*.example.com), commas. Empty: any." },
	{ P_PRULE, LF_STR, 0, 47, 0, 0, "Progra_m", NULL,
	  "Outbound: the program, without its path: IBrowse, AWeb* (* matches the rest), commas. Empty: any." },
	{ P_PRULE, LF_STR, LF_SAMEROW, 47, 0, 0, "Por_ts", NULL,
	  "The source ports: 1024-65535, domain... Rarely needed: going out only for programs that bind one." },
	{ P_PRULE, LF_STR, 0, 15, 0, 0, "Z_one", NULL,
	  "Outbound: only through the interfaces of this zone (Zones page); Amiga: those in none. Empty: any." },
	{ P_PRULE, LF_STR, 0, 63, 0, 0, "Add_ress", NULL,
	  "Outbound: where to: addresses, networks (192.168.1.0/24), ranges (A-B), names (*.example.com), commas. Empty: any." },
	{ P_PRULE, LF_STR, 0, 47, 0, 0, "Ser_ver", NULL,
	  "Inbound: the program that answers, e.g. ftpd or a web server; commas between. Empty: any." },
	{ P_PRULE, LF_STR, LF_SAMEROW, 47, 0, 0, "Port_s", NULL,
	  "The destination ports: 80, 8000-8080, http, ssh... commas between. Empty: any." },
	{ P_PRULE, LF_STR, 0, 63, 0, 0, "A_pps", NULL,
	  "What it is for: web, dns, mail or your own (Apps page), commas between. An app gives the protocol "
	  "and ports. Empty: any." },
	{ P_PRULE, LF_CYCLE, 0, 0, 0, 0, "Proto_col", cy_pproto,
	  "TCP, UDP or ICMP (pings). Ports need TCP or UDP." },
	{ P_PRULE, LF_CYCLE, LF_SAMEROW, 0, 0, 0, "Act_ion", cy_pact,
	  "Allow lets it through. Deny refuses it at once. Drop says nothing, as if the Amiga were not there." },
	{ P_PRULE, LF_CYCLE, LF_SAMEROW, 0, 0, 0, "Lo_g", cy_plog,
	  "What the rule writes to the policy log. As zone: what its zone says, else what it denies or drops." },

	{ P_ZONE, LF_STR, 0, 15, 0, 0, "_Name", NULL,
	  "The zone's name for the rules, e.g. Lab or Home: letters, digits, - and _." },
	{ P_ZONE, LF_STR, 0, 63, 0, 0, "_Interfaces", NULL,
	  "Its interfaces, commas between: eth0.20,eth0.30; eth1* takes eth1 and its VLANs." },
	{ P_ZONE, LF_CYCLE, 0, 0, 0, 0, "In_bound", cy_zin,
	  "What comes in from its interfaces that no rule decides. As policy: the Policy page's inbound default." },
	{ P_ZONE, LF_CYCLE, LF_SAMEROW, 0, 0, 0, "_Log", cy_zlog,
	  "What its rules and the defaults log when they say nothing themselves: denials, nothing, or everything." },

	{ P_APP, LF_STR, 0, 15, 0, 0, "_Name", NULL,
	  "The app's name for the rules, e.g. Games: letters, digits, - and _, not one of the built-in names." },
	{ P_APP, LF_STR, 0, 79, 0, 0, "Pro_tocols and ports", NULL,
	  "tcp, udp or icmp, ports after a /: tcp/27015 udp/27015-27030,3478. Up to 8 ports or ranges." },
};
const int rp_nlfields = (int)(sizeof(rp_lfields) / sizeof(rp_lfields[0]));

const char *rp_lfdefault(int k)
{
	switch (k) {
	case LA_MASK:   return "from the address";
	case LA_BCAST:  return "from the address and the netmask";
	case LV_MODE:   return "DHCP";
	case LV_PCP:    return "0 Best effort";
	case LV_MTU:    return "the card's less 4 bytes (1496)";
	case LV_TCPWIN: return "none (no limit)";
	case LV_IP4:
	case LV_IP6:    return "as for the whole stack";
	case LV_QOS:    return "as the QoS page says";
	case LQ_PROTO:  return "TCP and UDP";
	case LQ_PORTS:  return "none (by program only)";
	case LQ_SIDE:   return "Either end";
	case LQ_PROG:   return "none (by port only)";
	case LQ_DSCP:   return "none";
	case LR_GW:     return "none";
	case LR_IF:
	case LN_IF:     return RP_LNAME_ANY;
	case LR_METRIC: return "0";
	case LR_TYPE:   return "Normal";
	case L6_DAD:    return "On";
	case LP_SAPP:
	case LP_DAPP:   return "any program";
	case LP_SZONE:
	case LP_DZONE:  return "any zone";
	case LP_SADDR:
	case LP_DADDR:  return "any address";
	case LP_PROTO:  return "Any";
	case LP_SPORT:
	case LP_DPORT:  return "any port";
	case LP_LOG:    return "As zone (else Denied)";
	case LP_APP:    return "any app";
	case LP_NAME:   return "Rule N";
	}
	return NULL;
}

void rp_lflabel(int fi, char *buf, int len)
{
	const char *s = rp_lfields[fi].label;
	int i = 0;

	for (; *s && i < len - 1; s++)
		if (*s != '_')
			buf[i++] = *s;
	buf[i] = 0;
}

char rp_lfkey(int fi)
{
	const char *u = strchr(rp_lfields[fi].label, '_');
	char ch = u ? u[1] : 0;
	return ch >= 'A' && ch <= 'Z' ? (char)(ch + 32) : ch;
}

static int lf_eq(const char *a, const char *b)
{
	return rt_strcasecmp(a, b) == 0;
}

/* "key=value": the value, or NULL */
static const char *lf_kv(const char *w, const char *key)
{
	size_t l = strlen(key);
	return !rt_strncasecmp(w, key, l) && w[l] == '=' ? w + l + 1 : NULL;
}

/* the next word of *s into w (len bytes); 0 at the end */
static int lf_word(const char **s, char *w, size_t len)
{
	size_t k = 0;

	while (**s == ' ')
		(*s)++;
	if (!**s)
		return 0;
	for (; **s && **s != ' '; (*s)++)
		if (k < len - 1)
			w[k++] = **s;
	w[k] = 0;
	return 1;
}

static void lf_set(struct rp_lvals *v, int fi, const char *t)
{
	rt_strlcpy(v->tx[fi], t, RP_LFTEXT);
}

void rp_lform_names(const struct rp_model *m, int page, struct rp_lnames *nm)
{
	nm->m = m;
	if (page == P_ROUTE || page == P_NEIGH) {
		/* "Any" first: no "dev IF" */
		rt_strlcpy(nm->name[0], RP_LNAME_ANY, RP_IFNAMELEN);
		nm->n = 1 + rp_iface_names(m, nm->name + 1, RP_NIF + RP_NVLAN, 1);
		return;
	}
	nm->n = rp_iface_names(m, nm->name, RP_NIF + RP_NVLAN, page == P_ALIAS || page == P_ADDR6);
}

/* the index of name in nm (0 when it is not there) */
static int lf_name_index(const struct rp_lnames *nm, const char *name, size_t len)
{
	int ci;

	for (ci = 0; ci < nm->n; ci++)
		if (strlen(nm->name[ci]) == len && !rt_strncasecmp(nm->name[ci], name, len))
			return ci;
	return 0;
}

/* the name chosen in a LF_NAMES cycle */
static const char *lf_name(const struct rp_lnames *nm, int cy)
{
	return nm->n ? nm->name[cy >= 0 && cy < nm->n ? cy : 0] : "eth0";
}

/* a rule's sides follow its direction: going out the source is this
 * Amiga (its program), coming in the destination is. What was typed on
 * the side that became the Amiga's moves to the other one. */
static void pol_sides(struct rp_lvals *v)
{
	int out = v->cy[LP_DIR] != 1;
	int rz = out ? LP_DZONE : LP_SZONE, ra = out ? LP_DADDR : LP_SADDR;
	int lz = out ? LP_SZONE : LP_DZONE, la = out ? LP_SADDR : LP_DADDR;
	int lp = out ? LP_SAPP : LP_DAPP, rp = out ? LP_DAPP : LP_SAPP;

	if (!strcmp(v->tx[la], RP_THIS_AMIGA))
		v->tx[la][0] = 0;
	if (!strcmp(v->tx[ra], RP_THIS_AMIGA))
		v->tx[ra][0] = 0;
	if (!v->tx[rz][0])
		rt_strlcpy(v->tx[rz], v->tx[lz], RP_LFTEXT);
	if (!v->tx[ra][0])
		rt_strlcpy(v->tx[ra], v->tx[la], RP_LFTEXT);
	if (!v->tx[lp][0])
		rt_strlcpy(v->tx[lp], v->tx[rp], RP_LFTEXT);
	v->tx[lz][0] = 0;
	rt_strlcpy(v->tx[la], RP_THIS_AMIGA, RP_LFTEXT);
	v->tx[rp][0] = 0;
}

void rp_lform_update(int page, struct rp_lvals *v, const struct rp_lnames *nm)
{
	if (page == P_PRULE)
		pol_sides(v);
	if (page == P_VLAN)
		rt_snprintf(v->tx[LV_NAME], RP_LFTEXT, "%s.%s", lf_name(nm, v->cy[LV_PARENT]),
		            v->tx[LV_ID][0] ? v->tx[LV_ID] : "?");
}

/* a rule or zone entry into its form */
static void pol_get(int page, const char *s, struct rp_lvals *v)
{
	static char w[24][RP_POLLEN];
	int n = rp_pol_words(s, w, 24), i, k, out = !(n >= 2 && lf_eq(w[1], "in"));
	const char *x;

	if (page == P_ZONE) {
		if (n >= 1)
			lf_set(v, LZ_NAME, w[0]);
		if (n >= 2)
			lf_set(v, LZ_IFS, w[1]);
		v->cy[LZ_LOG] = v->cy[LZ_IN] = 0;
		for (i = 2; i < n; i++) {
			if (!rt_strncasecmp(w[i], "log=", 4))
				v->cy[LZ_LOG] = lf_eq(w[i] + 4, "off") || lf_eq(w[i] + 4, "no") ? 1 :
				                lf_eq(w[i] + 4, "all") || lf_eq(w[i] + 4, "on") ? 2 : 0;
			else if (!rt_strncasecmp(w[i], "in=", 3))
				for (k = 1; k < 4; k++)
					if (lf_eq(w[i] + 3, zin_word[k]))
						v->cy[LZ_IN] = k;
		}
		return;
	}
	for (i = 0; i < n; i++) {
		if (i == 0)
			v->cy[LP_FAM] = lf_eq(w[i], "ipv6");
		else if (i == 1)
			v->cy[LP_DIR] = lf_eq(w[i], "in");
		else if (i == 2) {
			for (k = 0; k < 3; k++)
				if (lf_eq(w[i], pact_word[k]))
					v->cy[LP_ACT] = k;
		} else if (lf_eq(w[i], "disabled"))
			v->cy[LP_STATE] = 1;
		else if ((x = lf_kv(w[i], "name")) != NULL)
			lf_set(v, LP_NAME, x);
		else if ((x = lf_kv(w[i], "program")) != NULL)
			lf_set(v, out ? LP_SAPP : LP_DAPP, lf_eq(x, "any") ? "" : x);
		else if ((x = lf_kv(w[i], "zone")) != NULL)
			lf_set(v, out ? LP_DZONE : LP_SZONE, lf_eq(x, "any") ? "" : x);
		else if ((x = lf_kv(w[i], "address")) != NULL || (x = lf_kv(w[i], "addr")) != NULL)
			lf_set(v, out ? LP_DADDR : LP_SADDR, lf_eq(x, "any") ? "" : x);
		else if ((x = lf_kv(w[i], "sport")) != NULL)
			lf_set(v, LP_SPORT, lf_eq(x, "any") ? "" : x);
		else if ((x = lf_kv(w[i], "port")) != NULL)
			lf_set(v, LP_DPORT, lf_eq(x, "any") ? "" : x);
		else if ((x = lf_kv(w[i], "proto")) != NULL)
			v->cy[LP_PROTO] = lf_eq(x, "tcp") ? 1 : lf_eq(x, "udp") ? 2 :
			                  lf_eq(x, "icmp") || lf_eq(x, "icmpv6") || lf_eq(x, "ping") ? 3 : 0;
		else if ((x = lf_kv(w[i], "app")) != NULL)
			lf_set(v, LP_APP, lf_eq(x, "any") ? "" : x);
		else if ((x = lf_kv(w[i], "log")) != NULL)
			v->cy[LP_LOG] = lf_eq(x, "off") || lf_eq(x, "no") ? 2 : lf_eq(x, "all") || lf_eq(x, "on") ? 3 : 1;
	}
}

void rp_lform_get(int page, const char *entry, const struct rp_lnames *nm, struct rp_lvals *v)
{
	char w[RP_LONG];
	const char *s = entry ? entry : "", *x, *sep = strchr(s, RP_IFSEP);
	int i, first = 1, mode = 0, ci = 0;

	for (i = 0; i < rp_nlfields; i++)
		if (rp_lfields[i].page == page) {
			v->cy[i] = 0;
			v->tx[i][0] = 0;
		}
	/* "IF|...": the interface chosen */
	if (sep && (page == P_ALIAS || page == P_VLAN || page == P_ADDR6)) {
		ci = lf_name_index(nm, s, (size_t)(sep - s));
		s = sep + 1;
	}
	if (page == P_ALIAS)
		v->cy[LA_IF] = ci;
	if (page == P_VLAN)
		v->cy[LV_PARENT] = ci;
	if (page == P_ADDR6)
		v->cy[L6_IF] = ci;
	if (page == P_APP) {
		/* "NAME the rest" */
		while (*s == ' ')
			s++;
		for (i = 0; s[i] && s[i] != ' ' && i + 1 < RP_LFTEXT; i++)
			v->tx[LAP_NAME][i] = s[i];
		v->tx[LAP_NAME][i] = 0;
		s += i;
		while (*s == ' ')
			s++;
		lf_set(v, LAP_PORTS, s);
		return;
	}
	if (page == P_PRULE || page == P_ZONE) {
		pol_get(page, s, v);
		rp_lform_update(page, v, nm);
		return;
	}
	while (lf_word(&s, w, sizeof(w))) {
		if (page == P_ALIAS) {
			if (first)
				lf_set(v, LA_ADDR, w);
			else if ((lf_eq(w, "netmask") || lf_eq(w, "broadcast")) && lf_word(&s, w + 16, sizeof(w) - 16))
				lf_set(v, lf_eq(w, "netmask") ? LA_MASK : LA_BCAST, w + 16);
		} else if (page == P_VLAN) {
			if (first)
				lf_set(v, LV_ID, w);
			else if (lf_eq(w, "dhcp"))
				mode = 1;
			else if (lf_eq(w, "up"))
				mode = 3;
			else if ((x = lf_kv(w, "pcp")) != NULL)
				v->cy[LV_PCP] = lf_eq(x, "priority") ? 9 : 1 + (int)rt_strtoul(x, NULL, 10);
			else if ((x = lf_kv(w, "mtu")) != NULL)
				lf_set(v, LV_MTU, x);
			else if ((x = lf_kv(w, "tcpwindow")) != NULL)
				lf_set(v, LV_TCPWIN, x);
			else if (!strchr(w, '=')) {
				mode = 2;
				lf_set(v, LV_ADDR, w);
			} else
				for (i = 0; i < 3; i++)
					if ((x = lf_kv(w, vkeys[i])) != NULL)
						v->cy[LV_IP4 + i] = lf_eq(x, "on") ? 1 : 2;
		} else if (page == P_ROUTE) {
			if (first)
				lf_set(v, LR_DEST, w);
			else if (lf_eq(w, "via") && lf_word(&s, w, sizeof(w)))
				lf_set(v, LR_GW, w);
			else if (lf_eq(w, "dev") && lf_word(&s, w, sizeof(w)))
				v->cy[LR_IF] = lf_name_index(nm, w, strlen(w));
			else if (lf_eq(w, "metric") && lf_word(&s, w, sizeof(w)))
				lf_set(v, LR_METRIC, w);
			else
				for (i = 1; i < 5; i++)
					if (lf_eq(w, rtype_word[i]))
						v->cy[LR_TYPE] = i;
		} else if (page == P_HOST) {
			lf_set(v, first ? LH_NAME : LH_ADDR, w);
		} else if (page == P_NEIGH) {
			if (first)
				lf_set(v, LN_ADDR, w);
			else if (lf_eq(w, "dev") && lf_word(&s, w, sizeof(w)))
				v->cy[LN_IF] = lf_name_index(nm, w, strlen(w));
			else
				lf_set(v, LN_MAC, w);
		} else if (page == P_ADDR6) {
			if (first)
				lf_set(v, L6_ADDR, w);
			else if (lf_eq(w, "nodad"))
				v->cy[L6_DAD] = 1;
		} else if (page == P_QRULE) {
			if ((x = lf_kv(w, "proto")) != NULL)
				v->cy[LQ_PROTO] = lf_eq(x, "tcp") ? 1 : 2;
			else if ((x = lf_kv(w, "port")) != NULL || (x = lf_kv(w, "lport")) != NULL ||
			         (x = lf_kv(w, "rport")) != NULL) {
				v->cy[LQ_SIDE] = w[0] == 'l' || w[0] == 'L' ? 1 : w[0] == 'r' || w[0] == 'R' ? 2 : 0;
				lf_set(v, LQ_PORTS, x);
			} else if ((x = lf_kv(w, "program")) != NULL)
				lf_set(v, LQ_PROG, x);
			else if ((x = lf_kv(w, "priority")) != NULL || (x = lf_kv(w, "prio")) != NULL)
				v->cy[LQ_PRIO] = lf_eq(x, "interactive") ? 1 : lf_eq(x, "default") || lf_eq(x, "normal") ? 2 :
				                 lf_eq(x, "bulk") || lf_eq(x, "background") ? 3 :
				                 4 + (int)rt_strtoul(x, NULL, 10);
			else if ((x = lf_kv(w, "dscp")) != NULL)
				lf_set(v, LQ_DSCP, x);
		}
		first = 0;
	}
	if (page == P_VLAN) {
		/* a new VLAN: DHCP; an entry without a mode: not started */
		v->cy[LV_MODE] = mode ? mode - 1 : entry && entry[0] ? 3 : 0;
		if (v->cy[LV_PCP] < 0 || v->cy[LV_PCP] > 9)
			v->cy[LV_PCP] = 0;
	}
	if (page == P_QRULE && (v->cy[LQ_PRIO] < 0 || v->cy[LQ_PRIO] > 11))
		v->cy[LQ_PRIO] = 0;
	rp_lform_update(page, v, nm);
}

int rp_lform_disabled(int fi, const struct rp_lvals *v)
{
	if (fi == LV_ADDR)
		return v->cy[LV_MODE] != 1;
	if (fi == LP_PROTO)
		return v->tx[LP_APP][0] != 0;     /* the app says */
	if (fi == LP_DPORT)
		return v->cy[LP_PROTO] == 3 || v->tx[LP_APP][0];
	if (fi == LP_SPORT)
		return v->cy[LP_PROTO] == 3;
	/* this Amiga's side has no zone or address, the other no program */
	if (fi == LP_SZONE || fi == LP_SADDR || fi == LP_DAPP)
		return v->cy[LP_DIR] != 1;
	if (fi == LP_DZONE || fi == LP_DADDR || fi == LP_SAPP)
		return v->cy[LP_DIR] == 1;
	return 0;
}

/* a field's text without surrounding spaces */
static void lf_trim(const struct rp_lvals *v, int fi, char *buf, size_t len)
{
	const char *s = v->tx[fi];
	size_t n;

	while (*s == ' ')
		s++;
	rt_strlcpy(buf, s, len);
	n = strlen(buf);
	while (n && buf[n - 1] == ' ')
		buf[--n] = 0;
}

static int lf_bad(int fi, const char *why, int *pfi, char *err, int errlen)
{
	*pfi = fi;
	rt_strlcpy(err, why, (size_t)errlen);
	return -1;
}

/* a number field: 0 when empty or in lo..hi (or 0 with zero_ok), else -1 */
static int lf_num(const char *t, long lo, long hi, int zero_ok)
{
	const char *e;
	unsigned long x;

	if (!*t)
		return 0;
	x = rt_strtoul(t, &e, 10);
	if (*e || e == t || x > 0x7fffffffUL || ((long)x < lo && !(zero_ok && x == 0)) || (long)x > hi)
		return -1;
	return 0;
}

/* append to the entry being built */
static void lf_add(char *entry, int len, size_t *n, const char *fmt, const char *a, const char *b)
{
	if (*n < (size_t)len)
		*n += (size_t)rt_snprintf(entry + *n, (size_t)len - *n, fmt, a, b);
}

/* the zone or an app of the form the model does not have: the zone's
 * field (fz) or t (the app's name copied there), NULL when all are */
static const char *pol_unknown(const struct rp_model *m, const struct rp_lvals *v, int fz, char *t, size_t tl)
{
	const char *s = v->tx[LP_APP];
	char nmb[20];

	lf_trim(v, fz, t, tl);
	if (t[0] && !lf_eq(t, "any") && !lf_eq(t, "Other") && !lf_eq(t, "Amiga") && !rp_model_named(m, RP_LIST_ZONE, t, strlen(t)))
		return "";
	while (*s) {
		size_t k = 0;
		while (*s == ' ' || *s == ',')
			s++;
		while (s[k] && s[k] != ',' && s[k] != ' ')
			k++;
		if (k && k < sizeof(nmb)) {
			memcpy(nmb, s, k);
			nmb[k] = 0;
			if (!rp_builtin_app(nmb) && !rp_model_named(m, RP_LIST_APP, nmb, k)) {
				rt_strlcpy(t, nmb, tl);
				return t;
			}
		}
		s += k;
	}
	return NULL;
}

/* the rule form into an entry: each field checked on its own first, so
 * the message can name it */
static int pol_put(const struct rp_lvals *v, const struct rp_lnames *nm, char *entry, int len, int *fi, char *err,
                   int errlen)
{
	char t[RP_LFTEXT], probe[RP_POLLEN];
	size_t n = 0;
	int fam = v->cy[LP_FAM] == 1, dir = v->cy[LP_DIR] == 1, act = v->cy[LP_ACT], pr = v->cy[LP_PROTO], lg = v->cy[LP_LOG];
	int fz = dir ? LP_SZONE : LP_DZONE, fa = dir ? LP_SADDR : LP_DADDR, fp = dir ? LP_DAPP : LP_SAPP;

	if (act < 0 || act > 2)
		act = 0;
	if (pr < 0 || pr > 3)
		pr = 0;
	if (lg < 0 || lg > 3)
		lg = 0;
	/* a field alone in a rule of this family, to check it */
#define PROBE(field, key, msg) \
	do { \
		lf_trim(v, field, t, sizeof(t)); \
		if (t[0]) { \
			rt_snprintf(probe, sizeof(probe), "%s out allow %s=%s%s%s", pfam_word[fam], key, \
			            field == LP_NAME ? "\"" : "", t, field == LP_NAME ? "\"" : ""); \
			if ((field == LP_NAME && strchr(t, '"')) || !rp_valid_policy(probe)) \
				return lf_bad(field, msg, fi, err, errlen); \
		} \
	} while (0)
	PROBE(LP_NAME, "name", "enter up to 31 letters, without quotes");
	PROBE(fp, "program", "enter program names with commas between them, e.g. IBrowse,AWeb*");
	PROBE(fz, "zone", "enter a zone of the Zones page, or Amiga, or leave it empty");
	PROBE(fa, "address", fam ? "enter IPv6 addresses, prefixes such as 2001:db8::/32 or ranges A-B, with commas"
	                          : "enter addresses, networks such as 192.168.1.0/24, ranges A-B or names, with commas");
	PROBE(LP_SPORT, "sport", "enter ports, ranges such as 1024-65535 or names such as domain, with commas");
	PROBE(LP_DPORT, "port", "enter ports, ranges such as 8000-8080 or names such as http, with commas");
	PROBE(LP_APP, "app", "enter up to 4 app names with commas between them, e.g. web,dns");
#undef PROBE
	lf_trim(v, LP_APP, t, sizeof(t));
	if (t[0] && pr)
		return lf_bad(LP_PROTO, "an app gives the protocol: set Protocol to Any", fi, err, errlen);
	lf_trim(v, LP_DPORT, probe, sizeof(probe));
	if (t[0] && probe[0])
		return lf_bad(LP_DPORT, "an app gives the ports: leave Ports empty", fi, err, errlen);
	/* the zone and apps named must be there */
	if (nm && nm->m) {
		const char *bad = pol_unknown(nm->m, v, fz, t, sizeof(t));
		if (bad)
			return lf_bad(bad == t ? LP_APP : fz, bad == t ? "there is no such app (built in or on the Apps page)"
			                                               : "there is no such zone on the Zones page",
			              fi, err, errlen);
	}
	lf_trim(v, LP_DPORT, t, sizeof(t));
	lf_trim(v, LP_SPORT, probe, sizeof(probe));
	if ((t[0] || probe[0]) && pr == 3)
		return lf_bad(LP_PROTO, "ports need TCP or UDP (or Any)", fi, err, errlen);
	*fi = -1;
	lf_add(entry, len, &n, "%s %s", pfam_word[fam], pdir_word[dir]);
	lf_add(entry, len, &n, " %s%s", pact_word[act], "");
	lf_trim(v, LP_NAME, t, sizeof(t));
	if (t[0])
		lf_add(entry, len, &n, " name=\"%s\"%s", t, "");
	lf_trim(v, fp, t, sizeof(t));
	if (t[0])
		lf_add(entry, len, &n, " program=%s%s", t, "");
	lf_trim(v, fz, t, sizeof(t));
	if (t[0])
		lf_add(entry, len, &n, " zone=%s%s", t, "");
	lf_trim(v, fa, t, sizeof(t));
	if (t[0])
		lf_add(entry, len, &n, " address=%s%s", t, "");
	if (pr)
		lf_add(entry, len, &n, " proto=%s%s", pproto_word[pr], "");
	lf_trim(v, LP_APP, t, sizeof(t));
	if (t[0])
		lf_add(entry, len, &n, " app=%s%s", t, "");
	lf_trim(v, LP_SPORT, t, sizeof(t));
	if (t[0] && pr != 3)
		lf_add(entry, len, &n, " sport=%s%s", t, "");
	lf_trim(v, LP_DPORT, t, sizeof(t));
	if (t[0] && pr != 3)
		lf_add(entry, len, &n, " port=%s%s", t, "");
	if (lg)
		lf_add(entry, len, &n, " log=%s%s", plog_word[lg], "");
	if (v->cy[LP_STATE] == 1)
		lf_add(entry, len, &n, " disabled%s%s", "", "");
	return n + 1 < (size_t)len && rp_valid_policy(entry) ? 0 : lf_bad(LP_NAME, "this rule cannot be written", fi, err,
	                                                                  errlen);
}

int rp_lform_put(int page, const struct rp_lvals *v, const struct rp_lnames *nm, char *entry, int len, int *fi,
                 char *err, int errlen)
{
	char a[RP_LFTEXT], b[RP_LFTEXT], c[RP_LFTEXT], d[8];
	size_t n = 0;
	int i, ci = page == P_ALIAS ? v->cy[LA_IF] : page == P_VLAN ? v->cy[LV_PARENT] : 0;

	*fi = -1;
	entry[0] = 0;
	if (page == P_ADDR6)
		ci = v->cy[L6_IF];
	/* not on the first card: "IF|" first */
	if ((page == P_ALIAS || page == P_VLAN || page == P_ADDR6) && ci > 0 && ci < nm->n)
		lf_add(entry, len, &n, "%s%s", nm->name[ci], "|");   /* RP_IFSEP */
	if (page == P_ROUTE) {
		int t = v->cy[LR_TYPE] >= 0 && v->cy[LR_TYPE] < 5 ? v->cy[LR_TYPE] : 0;
		lf_trim(v, LR_DEST, a, sizeof(a));
		lf_trim(v, LR_GW, b, sizeof(b));
		lf_trim(v, LR_METRIC, c, sizeof(c));
		if (lf_eq(a, "0/0") || lf_eq(a, "0.0.0.0/0"))
			rt_strlcpy(a, "default", sizeof(a));
		if (!a[0] || !(lf_eq(a, "default") || rp_valid_ip4(a, 1) || (rp_valid_ip6(a, 1) && !strchr(a, '%'))))
			return lf_bad(LR_DEST, "enter default, a network such as 10.0.0.0/8, or an IPv6 prefix", fi, err,
			              errlen);
		if (b[0] && !rp_valid_ip(b))
			return lf_bad(LR_GW, "enter the router's IPv4 or IPv6 address, or leave it empty", fi, err, errlen);
		if (b[0] && !lf_eq(a, "default") && (rp_valid_ip4(a, 1) != rp_valid_ip4(b, 0)))
			return lf_bad(LR_GW, "the router must have an address of the destination's kind", fi, err, errlen);
		if (lf_num(c, 0, 2147483647L, 1) < 0)
			return lf_bad(LR_METRIC, "enter a number from 0 up, or leave it empty", fi, err, errlen);
		if (!b[0] && (v->cy[LR_IF] <= 0 || v->cy[LR_IF] >= nm->n) && !t)
			return lf_bad(LR_GW, "give a gateway, an interface or a type other than Normal", fi, err, errlen);
		lf_add(entry, len, &n, "%s%s", a, "");
		if (b[0])
			lf_add(entry, len, &n, " via %s%s", b, "");
		if (v->cy[LR_IF] > 0 && v->cy[LR_IF] < nm->n)
			lf_add(entry, len, &n, " dev %s%s", nm->name[v->cy[LR_IF]], "");
		if (c[0])
			lf_add(entry, len, &n, " metric %s%s", c, "");
		if (t)
			lf_add(entry, len, &n, " %s%s", rtype_word[t], "");
		return n + 1 < (size_t)len && rp_valid_route(entry) ? 0 :
		       lf_bad(LR_DEST, "this route cannot be written", fi, err, errlen);
	}
	if (page == P_HOST) {
		lf_trim(v, LH_NAME, a, sizeof(a));
		lf_trim(v, LH_ADDR, b, sizeof(b));
		if (!a[0] || !rp_valid_name(a) || rp_valid_ip4(a, 0) || strlen(a) >= RP_STR)
			return lf_bad(LH_NAME, "enter a name: letters, digits, '-' and '.'", fi, err, errlen);
		if (!rp_valid_ip(b) || strchr(b, '%'))
			return lf_bad(LH_ADDR, "enter an IPv4 or IPv6 address, e.g. 192.168.1.9", fi, err, errlen);
		lf_add(entry, len, &n, "%s %s", a, b);
		return n + 1 < (size_t)len && rp_valid_host(entry) ? 0 :
		       lf_bad(LH_NAME, "this host cannot be written", fi, err, errlen);
	}
	if (page == P_NEIGH) {
		lf_trim(v, LN_ADDR, a, sizeof(a));
		lf_trim(v, LN_MAC, b, sizeof(b));
		if (!rp_valid_ip(a) || strchr(a, '%'))
			return lf_bad(LN_ADDR, "enter an IPv4 or IPv6 address, e.g. 192.168.1.9", fi, err, errlen);
		if (!rp_valid_mac(b))
			return lf_bad(LN_MAC, "enter six pairs of hex digits, e.g. 00:11:22:33:44:55", fi, err, errlen);
		lf_add(entry, len, &n, "%s %s", a, b);
		if (v->cy[LN_IF] > 0 && v->cy[LN_IF] < nm->n)
			lf_add(entry, len, &n, " dev %s%s", nm->name[v->cy[LN_IF]], "");
		return n + 1 < (size_t)len && rp_valid_neigh(entry) ? 0 :
		       lf_bad(LN_ADDR, "this neighbour cannot be written", fi, err, errlen);
	}
	if (page == P_ADDR6) {
		lf_trim(v, L6_ADDR, a, sizeof(a));
		if (!strchr(a, '/') || strchr(a, '%') || !rp_valid_ip6(a, 1))
			return lf_bad(L6_ADDR, "enter the address and its network size, e.g. 2001:db8::5/64", fi, err,
			              errlen);
		lf_add(entry, len, &n, "%s%s", a, v->cy[L6_DAD] == 1 ? " nodad" : "");
		return n + 1 < (size_t)len && rp_valid_addr6(rp_entry_body(entry)) ? 0 :
		       lf_bad(L6_ADDR, "this address cannot be written", fi, err, errlen);
	}
	if (page == P_ALIAS) {
		lf_trim(v, LA_ADDR, a, sizeof(a));
		lf_trim(v, LA_MASK, b, sizeof(b));
		lf_trim(v, LA_BCAST, c, sizeof(c));
		if (!rp_valid_ip4(a, 1))
			return lf_bad(LA_ADDR, "enter an IPv4 address, e.g. 10.0.1.2/24", fi, err, errlen);
		if (b[0] && !rp_valid_ip4(b, 0))
			return lf_bad(LA_MASK, "enter a mask such as 255.255.255.0, or leave it empty", fi, err, errlen);
		if (c[0] && !rp_valid_ip4(c, 0))
			return lf_bad(LA_BCAST, "enter an IPv4 address, or leave it empty", fi, err, errlen);
		lf_add(entry, len, &n, "%s%s", a, "");
		if (b[0])
			lf_add(entry, len, &n, " netmask %s%s", b, "");
		if (c[0])
			lf_add(entry, len, &n, " broadcast %s%s", c, "");
		return n + 1 < (size_t)len && rp_valid_alias(rp_entry_body(entry)) ? 0 :
		       lf_bad(LA_ADDR, "this address cannot be written", fi, err, errlen);
	}
	if (page == P_VLAN) {
		static const char *const modes[4] = { " dhcp", "", " up", "" };
		static const char *const onoff[3] = { "", "on", "off" };
		lf_trim(v, LV_ID, a, sizeof(a));
		if (!a[0] || lf_num(a, 1, 4094, 0) < 0)
			return lf_bad(LV_ID, "enter the VLAN number, 1..4094", fi, err, errlen);
		rt_snprintf(d, sizeof(d), "%lu", rt_strtoul(a, NULL, 10));
		lf_add(entry, len, &n, "%s%s", d, "");
		if (v->cy[LV_IP4] == 2 && (v->cy[LV_MODE] == 0 || v->cy[LV_MODE] == 1))
			return lf_bad(LV_IP4, "IPv4 is off: choose the address mode Up or Not started, or turn IPv4 on", fi,
			              err, errlen);
		if (v->cy[LV_MODE] == 1) {
			lf_trim(v, LV_ADDR, b, sizeof(b));
			if (!strchr(b, '/') || !rp_valid_ip4(b, 1))
				return lf_bad(LV_ADDR, "enter the address and its network size, e.g. 192.168.10.2/24", fi, err,
				              errlen);
			lf_add(entry, len, &n, " %s%s", b, "");
		} else {
			lf_add(entry, len, &n, "%s%s", modes[v->cy[LV_MODE] & 3], "");
		}
		if (v->cy[LV_PCP] == 9) {
			lf_add(entry, len, &n, " pcp=priority%s%s", "", "");
		} else if (v->cy[LV_PCP] > 0) {
			rt_snprintf(d, sizeof(d), "%d", v->cy[LV_PCP] - 1);
			lf_add(entry, len, &n, " pcp=%s%s", d, "");
		}
		lf_trim(v, LV_MTU, a, sizeof(a));
		if (lf_num(a, 68, 65535, 0) < 0)
			return lf_bad(LV_MTU, "enter 68..65535, or leave it empty", fi, err, errlen);
		if (a[0])
			lf_add(entry, len, &n, " mtu=%s%s", a, "");
		for (i = 0; i < 3; i++)
			if (v->cy[LV_IP4 + i] == 1 || v->cy[LV_IP4 + i] == 2)
				lf_add(entry, len, &n, " %s=%s", vkeys[i], onoff[v->cy[LV_IP4 + i]]);
		lf_trim(v, LV_TCPWIN, a, sizeof(a));
		if (lf_num(a, 536, 16777216, 1) < 0)
			return lf_bad(LV_TCPWIN, "enter 0 or 536..16777216, or leave it empty", fi, err, errlen);
		if (a[0])
			lf_add(entry, len, &n, " tcpwindow=%s%s", a, "");
		return n + 1 < (size_t)len && rp_valid_vlan(rp_entry_body(entry)) ? 0 :
		       lf_bad(LV_ID, "this VLAN cannot be written", fi, err, errlen);
	}
	if (page == P_QRULE) {
		static const char *const side[3] = { "port", "lport", "rport" };
		static const char *const proto[3] = { "", "tcp", "udp" };
		const char *p;
		int ports = 1;
		lf_trim(v, LQ_PORTS, a, sizeof(a));
		lf_trim(v, LQ_PROG, b, sizeof(b));
		lf_trim(v, LQ_DSCP, c, sizeof(c));
		for (p = a; *p; p++)
			ports += *p == ',';
		if (a[0] && (strchr(a, '-') || strchr(a, ' ') || !rp_valid_ports(a) || ports > 8))
			return lf_bad(LQ_PORTS, "enter up to 8 port numbers separated by commas, e.g. 22,23", fi, err,
			              errlen);
		if (b[0] && (strlen(b) >= 32 || strchr(b, ',') || strchr(b, ' ') || !rp_valid_programs(b)))
			return lf_bad(LQ_PROG, "enter one program name, e.g. AmiFTP or wget*", fi, err, errlen);
		if (!a[0] && !b[0])
			return lf_bad(LQ_PORTS, "give ports or a program (or both)", fi, err, errlen);
		if (c[0]) {
			rt_snprintf(entry, (size_t)len, "port=1 dscp=%s", c);   /* the mark alone */
			if (strchr(c, ' ') || !rp_valid_qrule(entry))
				return lf_bad(LQ_DSCP, "enter EF, CS0-CS7, AF11-AF43 or 0..63, or leave it empty", fi, err,
				              errlen);
			entry[0] = 0;
		} else if (v->cy[LQ_PRIO] <= 0) {
			return lf_bad(LQ_PRIO, "choose a priority, or give a DSCP mark", fi, err, errlen);
		}
		if (v->cy[LQ_PROTO] == 1 || v->cy[LQ_PROTO] == 2)
			lf_add(entry, len, &n, "proto=%s%s ", proto[v->cy[LQ_PROTO]], "");
		if (a[0])
			lf_add(entry, len, &n, "%s=%s ", side[v->cy[LQ_SIDE] >= 0 && v->cy[LQ_SIDE] < 3 ? v->cy[LQ_SIDE] : 0], a);
		if (b[0])
			lf_add(entry, len, &n, "program=%s%s ", b, "");
		if (v->cy[LQ_PRIO] >= 1 && v->cy[LQ_PRIO] <= 3) {
			lf_add(entry, len, &n, "priority=%s%s ", qprio_word[v->cy[LQ_PRIO]], "");
		} else if (v->cy[LQ_PRIO] >= 4 && v->cy[LQ_PRIO] <= 11) {
			rt_snprintf(d, sizeof(d), "%d", v->cy[LQ_PRIO] - 4);
			lf_add(entry, len, &n, "priority=%s%s ", d, "");
		}
		if (c[0])
			lf_add(entry, len, &n, "dscp=%s%s", c, "");
		while (n && n < (size_t)len && entry[n - 1] == ' ')
			entry[--n] = 0;
		return n + 1 < (size_t)len && rp_valid_qrule(entry) ? 0 :
		       lf_bad(LQ_PORTS, "this rule cannot be written", fi, err, errlen);
	}
	if (page == P_ZONE) {
		lf_trim(v, LZ_NAME, a, sizeof(a));
		lf_trim(v, LZ_IFS, b, sizeof(b));
		for (i = 0; b[i]; i++)
			if (b[i] == ' ')
				b[i] = ',';
		rt_snprintf(entry, (size_t)len, "%s x", a);
		if (!a[0] || !rp_valid_zone(entry))
			return lf_bad(LZ_NAME, "enter a name of letters, digits, - and _ (not Other), up to 15", fi, err,
			              errlen);
		rt_snprintf(entry, (size_t)len, "%s %s%s%s%s", a, b, v->cy[LZ_IN] ? " in=" : "", zin_word[v->cy[LZ_IN]],
		            v->cy[LZ_LOG] == 1 ? " log=off" : v->cy[LZ_LOG] == 2 ? " log=all" : "");
		if (!b[0] || !rp_valid_zone(entry))
			return lf_bad(LZ_IFS, "enter interface names with commas between them, e.g. eth0.20,eth1", fi, err,
			              errlen);
		return 0;
	}
	if (page == P_APP) {
		lf_trim(v, LAP_NAME, a, sizeof(a));
		if (!a[0] || strchr(a, ' ') || (rt_snprintf(entry, (size_t)len, "%s tcp", a), !rp_valid_app(entry)))
			return lf_bad(LAP_NAME, rp_builtin_app(a) ? "that name is built in: choose another"
			                                          : "enter a name of letters, digits, - and _, up to 15",
			              fi, err, errlen);
		lf_trim(v, LAP_PORTS, b, sizeof(b));
		rt_snprintf(entry, (size_t)len, "%s %s", a, b);
		if (!b[0] || !rp_valid_app(entry))
			return lf_bad(LAP_PORTS, "enter tcp, udp or icmp, ports after a /, e.g. tcp/80,443 udp/53", fi, err,
			              errlen);
		return 0;
	}
	if (page == P_PRULE)
		return pol_put(v, nm, entry, len, fi, err, errlen);
	return lf_bad(0, "this page has no form", fi, err, errlen);
}

/* ---- a rule's columns, as a firewall's policy table shows them ---- */
const char *const rp_pol_coltitles[RP_PCOLS] = {
	"#", "Name", "Type", "Source", "Source port/app", "Destination", "Dest. port/app", "Action", "Options",
};

/* "TCP 80,443", "UDP", "ICMP", "any" (ports: the field's text) */
static void pol_service(char *c, int pr, const char *ports)
{
	static const char *const proto[4] = { "", "TCP", "UDP", "ICMP" };

	if (pr && ports[0])
		rt_snprintf(c, RP_PCOLW, "%s %s", proto[pr], ports);
	else if (pr)
		rt_snprintf(c, RP_PCOLW, "%s", proto[pr]);
	else
		rt_snprintf(c, RP_PCOLW, "%s", ports[0] ? ports : "any");
}

/* "Lab: 10.0.0.0/8", "Lab", "10.0.0.0/8", "any" */
static void pol_where(char *c, const char *zone, const char *addr)
{
	if (zone[0] && addr[0])
		rt_snprintf(c, RP_PCOLW, "%s: %s", zone, addr);
	else
		rt_snprintf(c, RP_PCOLW, "%s", zone[0] ? zone : addr[0] ? addr : "any");
}

/* a program and a service in one cell: "IBrowse, TCP 80" */
static void pol_app(char *c, const char *prog, const char *svc)
{
	if (prog[0] && strcmp(svc, "any"))
		rt_snprintf(c, RP_PCOLW, "%s, %s", prog, svc);
	else
		rt_snprintf(c, RP_PCOLW, "%s", prog[0] ? prog : svc);
}

void rp_pol_cols(int i, const char *entry, char (*col)[RP_PCOLW])
{
	static const char *const act[3] = { "Allow", "Deny", "Drop" };
	static const char *const logs[4] = { "", "log denied", "no log", "log all" };
	static struct rp_lvals v;
	static const struct rp_lnames none;
	char sp[RP_PCOLW], dp[RP_PCOLW];
	int in, pr, a, lg;

	rp_lform_get(P_PRULE, entry, &none, &v);
	in = v.cy[LP_DIR] == 1;
	pr = v.cy[LP_PROTO] >= 0 && v.cy[LP_PROTO] < 4 ? v.cy[LP_PROTO] : 0;
	a = v.cy[LP_ACT] >= 0 && v.cy[LP_ACT] < 3 ? v.cy[LP_ACT] : 0;
	lg = v.cy[LP_LOG] >= 0 && v.cy[LP_LOG] < 4 ? v.cy[LP_LOG] : 0;
	rt_snprintf(col[0], RP_PCOLW, "%d", i + 1);
	if (v.tx[LP_NAME][0])
		rt_snprintf(col[1], RP_PCOLW, "%s", v.tx[LP_NAME]);
	else
		rt_snprintf(col[1], RP_PCOLW, "Rule %d", i + 1);
	rt_snprintf(col[2], RP_PCOLW, "%s %s", v.cy[LP_FAM] == 1 ? "IPv6" : "IPv4", in ? "in" : "out");
	/* the source port goes with the protocol too: "TCP 1024-65535" */
	pol_service(sp, v.tx[LP_SPORT][0] ? pr : 0, v.tx[LP_SPORT]);
	pol_service(dp, pr, v.tx[LP_DPORT]);
	if (v.tx[LP_APP][0])
		rt_snprintf(dp, RP_PCOLW, "%s", v.tx[LP_APP]);     /* the app is the service */
	if (in) {
		pol_where(col[3], v.tx[LP_SZONE], v.tx[LP_SADDR]);
		rt_snprintf(col[4], RP_PCOLW, "%s", sp);
		rt_snprintf(col[5], RP_PCOLW, "This Amiga");
		pol_app(col[6], v.tx[LP_DAPP], dp);
	} else {
		rt_snprintf(col[3], RP_PCOLW, "This Amiga");
		pol_app(col[4], v.tx[LP_SAPP], v.tx[LP_SPORT][0] ? sp : "any");
		pol_where(col[5], v.tx[LP_DZONE], v.tx[LP_DADDR]);
		rt_snprintf(col[6], RP_PCOLW, "%s", dp);
	}
	rt_snprintf(col[7], RP_PCOLW, "%s", act[a]);
	rt_snprintf(col[8], RP_PCOLW, "%s%s%s", v.cy[LP_STATE] == 1 ? "disabled" : "",
	            v.cy[LP_STATE] == 1 && lg ? ", " : "", logs[lg]);
}

void rp_list_row(int page, const char *entry, const struct rp_lnames *nm, char *buf, int len)
{
	static struct rp_lvals v;     /* 4 KB: not on the stack */
	size_t n = 0;
	int i;

	buf[0] = 0;
	rp_lform_get(page, entry, nm, &v);
	if (page == P_ALIAS) {
		lf_add(buf, len, &n, "%s: %s", lf_name(nm, v.cy[LA_IF]), v.tx[LA_ADDR]);
		if (v.tx[LA_MASK][0])
			lf_add(buf, len, &n, ", netmask %s%s", v.tx[LA_MASK], "");
		if (v.tx[LA_BCAST][0])
			lf_add(buf, len, &n, ", broadcast %s%s", v.tx[LA_BCAST], "");
	} else if (page == P_VLAN) {
		static const char *const mode[4] = { "DHCP", "", "up, no IPv4 address", "not started" };
		static const char *const onoff[3] = { "", "on", "off" };
		static const char *const what[3] = { "IPv4", "IPv6", "QoS" };
		char d[8];
		lf_add(buf, len, &n, "%s: %s", v.tx[LV_NAME], v.cy[LV_MODE] == 1 ? v.tx[LV_ADDR] : mode[v.cy[LV_MODE] & 3]);
		if (v.cy[LV_PCP] == 9) {
			lf_add(buf, len, &n, ", PCP from traffic%s%s", "", "");
		} else if (v.cy[LV_PCP] > 0) {
			rt_snprintf(d, sizeof(d), "%d", v.cy[LV_PCP] - 1);
			lf_add(buf, len, &n, ", PCP %s%s", d, "");
		}
		if (v.tx[LV_MTU][0])
			lf_add(buf, len, &n, ", MTU %s%s", v.tx[LV_MTU], "");
		for (i = 0; i < 3; i++)
			if (v.cy[LV_IP4 + i] == 1 || v.cy[LV_IP4 + i] == 2)
				lf_add(buf, len, &n, ", %s %s", what[i], onoff[v.cy[LV_IP4 + i]]);
		if (v.tx[LV_TCPWIN][0])
			lf_add(buf, len, &n, ", TCP window %s%s", v.tx[LV_TCPWIN], "");
	} else if (page == P_ROUTE) {
		static const char *const words[5] = { "", "reject", "prohibit", "unreachable", "blackhole" };
		lf_add(buf, len, &n, "%s%s", v.tx[LR_DEST], "");
		if (v.tx[LR_GW][0])
			lf_add(buf, len, &n, " via %s%s", v.tx[LR_GW], "");
		if (v.cy[LR_IF] > 0)
			lf_add(buf, len, &n, " on %s%s", lf_name(nm, v.cy[LR_IF]), "");
		if (v.tx[LR_METRIC][0])
			lf_add(buf, len, &n, ", metric %s%s", v.tx[LR_METRIC], "");
		if (v.cy[LR_TYPE] > 0 && v.cy[LR_TYPE] < 5)
			lf_add(buf, len, &n, ", %s%s", words[v.cy[LR_TYPE]], "");
	} else if (page == P_HOST) {
		lf_add(buf, len, &n, "%s = %s", v.tx[LH_NAME], v.tx[LH_ADDR]);
	} else if (page == P_NEIGH) {
		lf_add(buf, len, &n, "%s is %s", v.tx[LN_ADDR], v.tx[LN_MAC]);
		if (v.cy[LN_IF] > 0)
			lf_add(buf, len, &n, " on %s%s", lf_name(nm, v.cy[LN_IF]), "");
	} else if (page == P_ADDR6) {
		lf_add(buf, len, &n, "%s: %s", lf_name(nm, v.cy[L6_IF]), v.tx[L6_ADDR]);
		if (v.cy[L6_DAD] == 1)
			lf_add(buf, len, &n, ", no duplicate check%s%s", "", "");
	} else if (page == P_QRULE) {
		static const char *const proto[3] = { "", "TCP ", "UDP " };
		static const char *const side[3] = { "ports", "local ports", "remote ports" };
		const char *pr = proto[v.cy[LQ_PROTO] >= 0 && v.cy[LQ_PROTO] < 3 ? v.cy[LQ_PROTO] : 0];
		char d[24];
		if (v.tx[LQ_PORTS][0]) {
			rt_snprintf(d, sizeof(d), "%s%s", pr, side[v.cy[LQ_SIDE] >= 0 && v.cy[LQ_SIDE] < 3 ? v.cy[LQ_SIDE] : 0]);
			lf_add(buf, len, &n, "%s %s", d, v.tx[LQ_PORTS]);
		}
		if (v.tx[LQ_PROG][0])
			lf_add(buf, len, &n, n ? ", program %s%s" : "%sprogram %s", n ? v.tx[LQ_PROG] : pr,
			       n ? "" : v.tx[LQ_PROG]);
		if (v.cy[LQ_PRIO] >= 1 && v.cy[LQ_PRIO] <= 3) {
			lf_add(buf, len, &n, ": %s%s", qprio_word[v.cy[LQ_PRIO]], "");
		} else if (v.cy[LQ_PRIO] >= 4) {
			rt_snprintf(d, sizeof(d), "%d", v.cy[LQ_PRIO] - 4);
			lf_add(buf, len, &n, ": priority %s%s", d, "");
		}
		if (v.tx[LQ_DSCP][0])
			lf_add(buf, len, &n, v.cy[LQ_PRIO] ? ", DSCP %s%s" : ": DSCP %s%s", v.tx[LQ_DSCP], "");
	} else if (page == P_PRULE) {
		static const char *const act[3] = { "Allow", "Deny", "Drop" };
		static const char *const proto[4] = { "", "TCP", "UDP", "ICMP" };
		int a = v.cy[LP_ACT] >= 0 && v.cy[LP_ACT] < 3 ? v.cy[LP_ACT] : 0;
		int pr = v.cy[LP_PROTO] >= 0 && v.cy[LP_PROTO] < 4 ? v.cy[LP_PROTO] : 0, in = v.cy[LP_DIR] == 1;
		const char *prog = v.tx[in ? LP_DAPP : LP_SAPP], *addr = v.tx[in ? LP_SADDR : LP_DADDR];
		const char *zone = v.tx[in ? LP_SZONE : LP_DZONE];
		lf_add(buf, len, &n, "%s %s", v.cy[LP_FAM] == 1 ? "IPv6" : "IPv4", in ? "in: " : "out:");
		lf_add(buf, len, &n, " %s%s", act[a], v.cy[LP_STATE] == 1 ? " (disabled)" : "");
		if (v.tx[LP_NAME][0])
			lf_add(buf, len, &n, " \"%s\"%s", v.tx[LP_NAME], "");
		lf_add(buf, len, &n, " %s%s", prog[0] ? prog : "any program", "");
		if (pr || v.tx[LP_DPORT][0])
			lf_add(buf, len, &n, ", %s%s", proto[pr], pr && v.tx[LP_DPORT][0] ? " " : "");
		if (v.tx[LP_DPORT][0])
			lf_add(buf, len, &n, "port %s%s", v.tx[LP_DPORT], "");
		if (v.tx[LP_APP][0])
			lf_add(buf, len, &n, ", %s%s", v.tx[LP_APP], "");
		if (v.tx[LP_SPORT][0])
			lf_add(buf, len, &n, ", from port %s%s", v.tx[LP_SPORT], "");
		if (addr[0])
			lf_add(buf, len, &n, in ? ", from %s%s" : ", to %s%s", addr, "");
		if (zone[0])
			lf_add(buf, len, &n, ", zone %s%s", zone, "");
	} else if (page == P_APP) {
		lf_add(buf, len, &n, "%s: %s", v.tx[LAP_NAME], v.tx[LAP_PORTS]);
	} else if (page == P_ZONE) {
		lf_add(buf, len, &n, "%s: %s", v.tx[LZ_NAME], v.tx[LZ_IFS]);
		if (v.cy[LZ_IN])
			lf_add(buf, len, &n, ", inbound %s%s", zin_word[v.cy[LZ_IN]], "");
		if (v.cy[LZ_LOG])
			lf_add(buf, len, &n, v.cy[LZ_LOG] == 1 ? ", no log%s%s" : ", log all%s%s", "", "");
	} else {
		rt_strlcpy(buf, entry, (size_t)len);
	}
}

/* "tcp/80,443 udp/443 icmp": an app's protocols and ports */
static void app_ports(const struct rt_pol_app *a, char *buf, size_t len)
{
	size_t n = 0;
	int j, last = 0;

	buf[0] = 0;
	for (j = 0; j < a->n && n + 16 < len; j++) {
		const struct rt_pol_svc *s = &a->s[j];
		if (s->proto != last || !s->lo)
			n += (size_t)rt_snprintf(buf + n, len - n, "%s%s", n ? " " : "",
			                         s->proto == 6 ? "tcp" : s->proto == 17 ? "udp" : "icmp");
		if (s->lo)
			n += (size_t)rt_snprintf(buf + n, len - n, "%c%u", s->proto == last && j ? ',' : '/', (unsigned)s->lo);
		if (s->lo && s->hi != s->lo)
			n += (size_t)rt_snprintf(buf + n, len - n, "-%u", (unsigned)s->hi);
		last = s->lo ? s->proto : 0;
	}
}

/* "NAME the rest" of a list entry as "NAME (the rest)" */
static void pick_entry(char *row, const char *e)
{
	size_t k = 0;

	while (e[k] && e[k] != ' ')
		k++;
	if (e[k])
		rt_snprintf(row, RP_PICKLEN, "%.*s (%s)", (int)k, e, e + k + 1);
	else
		rt_snprintf(row, RP_PICKLEN, "%s", e);
}

int rp_pick_rows(const struct rp_model *m, int field, char (*rows)[RP_PICKLEN], int max)
{
	int n = 0, i;

	if (field == LP_SZONE || field == LP_DZONE) {
		if (n < max)
			rt_strlcpy(rows[n++], "Any (every interface)", RP_PICKLEN);
		if (n < max)
			rt_strlcpy(rows[n++], "Other (the interfaces in no zone)", RP_PICKLEN);
		for (i = 0; i < RP_NZONE && m->zone[i][0] && n < max; i++)
			pick_entry(rows[n++], m->zone[i]);
		return n;
	}
	if (field != LP_APP)
		return 0;
	/* yours first, then the built-in ones */
	for (i = 0; i < RP_NAPP && m->app[i][0] && n < max; i++)
		pick_entry(rows[n++], m->app[i]);
	for (i = 0; i < RT_POL_NBUILTIN && n < max; i++) {
		char ports[RP_PICKLEN - 20];
		app_ports(&rt_pol_builtin_apps[i], ports, sizeof(ports));
		rt_snprintf(rows[n++], RP_PICKLEN, "%s (%s)", rt_pol_builtin_apps[i].name, ports);
	}
	return n;
}

void rp_pick_apply(int field, const char *row, char *text, size_t len)
{
	char name[20];
	size_t k = 0, tl, i;

	while (row[k] && row[k] != ' ' && k + 1 < sizeof(name)) {
		name[k] = row[k];
		k++;
	}
	name[k] = 0;
	if (field != LP_APP) {
		rt_strlcpy(text, lf_eq(name, "Any") ? "" : name, len);
		return;
	}
	/* the Apps field: added, unless it is there already */
	tl = strlen(text);
	for (i = 0; i <= tl; i++) {
		size_t s = i;
		while (i < tl && text[i] != ',')
			i++;
		while (s < i && text[s] == ' ')
			s++;
		if (i - s == k && !rt_strncasecmp(text + s, name, k))
			return;
	}
	while (tl && (text[tl - 1] == ' ' || text[tl - 1] == ','))
		text[--tl] = 0;
	if (tl + k + 2 < len)
		rt_snprintf(text + tl, len - tl, "%s%s", tl ? "," : "", name);
}

const char *rp_lform_note(int page)
{
	switch (page) {
	case P_ALIAS: return "Up to 8 extra addresses";
	case P_VLAN:  return "Up to 8 VLANs";
	case P_QRULE: return "Up to 16 rules";
	case P_ROUTE: return "Up to 12 routes; the cards' default routes: IPv4 page";
	case P_HOST:  return "Up to 16 hosts";
	case P_NEIGH: return "Up to 8 neighbours";
	case P_ADDR6: return "Up to 8 addresses; the routers' ones come by themselves";
	case P_PRULE: return "Up to 32 rules; drag them into order";
	case P_ZONE:  return "Up to 8 zones; interfaces in none are in the zone Other";
	case P_APP:   return "Up to 16 apps; web, dns, mail and others are built in";
	}
	return rp_pages[page].note;
}

void rp_iface_row(const struct rp_iface *f, char *buf, int len)
{
	char u[16];
	size_t n = 0;

	buf[0] = 0;
	rt_snprintf(u, sizeof(u), "%ld", f->unit < 0 ? 0L : f->unit);
	lf_add(buf, len, &n, "%s: %s", f->ifname, f->device[0] ? f->device : "(no device)");
	lf_add(buf, len, &n, " unit %s%s", u, "");
	if (f->dhcp)
		lf_add(buf, len, &n, ", DHCP%s%s", "", "");
	else
		lf_add(buf, len, &n, ", %s%s", f->addr[0] ? f->addr : "no address", "");
	if (f->disabled)
		lf_add(buf, len, &n, ", off%s%s", "", "");
}
