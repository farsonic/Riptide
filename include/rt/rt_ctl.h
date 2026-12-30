/*
 * Riptide - control and monitoring interface for network tools (ip,
 * ifconfig, route, arp, netstat, ...).
 *
 * Table dumps are read-only OPAQUE sysctls. Each one is reachable by name
 * ("net.riptide.ifaces") and by the numeric MIB {CTL_NET, RT_CTL_MIB_RIPTIDE,
 * RT_CTL_*}, so AmigaOS programs can fetch them with RiptideSysCtl()
 * (riptide.library, LVO -30) using BSD sysctl(3) semantics:
 *
 *   1. call with old == NULL: *oldlen is set to the current size;
 *   2. allocate a little more (tables can grow meanwhile) and call again;
 *   3. -1 with errno ENOMEM means the table grew past the buffer: the
 *      buffer holds a valid, shorter dump (whole records only, header
 *      count adjusted) and *oldlen the size needed; retry with more.
 *
 * Every dump starts with struct rt_ctl_hdr followed by hdr.count records
 * of hdr.recsize bytes each. Readers must step by hdr.recsize (records may
 * grow at the end in later versions) and check hdr.version.
 *
 * Records contain only u8/u16/u32 fields and char arrays, no pointers and
 * no padding. Byte order: IPv4 addresses and netmasks are in NETWORK
 * order, everything else (counters, flags, ports, times) in HOST order.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_CTL_H
#define RT_CTL_H

#include "rt_types.h"

#define RT_CTL_MIB_RIPTIDE 255    /* {4, 255, n}: Riptide private subtree */
#define RT_CTL_VERSION     1

/* third MIB component and sysctl names */
#define RT_CTL_IFACES    1        /* net.riptide.ifaces    struct rt_ctl_iface[]  */
#define RT_CTL_ROUTES    2        /* net.riptide.routes    struct rt_ctl_route[]  */
#define RT_CTL_NEIGH     3        /* net.riptide.neigh     struct rt_ctl_neigh[]  */
#define RT_CTL_SOCKETS   4        /* net.riptide.sockets   struct rt_ctl_sock[]   */
#define RT_CTL_DNS       5        /* net.riptide.dns       one struct rt_ctl_dns  */
#define RT_CTL_IPSTAT    6        /* net.riptide.ipstat    one struct rt_ip_stats   */
#define RT_CTL_ICMPSTAT  7        /* net.riptide.icmpstat  one struct rt_icmp_stats */
#define RT_CTL_UDPSTAT   8        /* net.riptide.udpstat   one struct rt_udp_stats  */
#define RT_CTL_TCPSTAT   9        /* net.riptide.tcpstat   one struct rt_tcp_stats  */
/* IPv6 (new record types; the IPv4 tables above are unchanged and list
 * AF_INET sockets only) */
#define RT_CTL_ADDRS6    10       /* net.riptide.addrs6    struct rt_ctl_addr6[]  */
#define RT_CTL_ROUTES6   11       /* net.riptide.routes6   struct rt_ctl_route6[] */
#define RT_CTL_NEIGH6    12       /* net.riptide.neigh6    struct rt_ctl_neigh6[] */
#define RT_CTL_SOCKETS6  13       /* net.riptide.sockets6  struct rt_ctl_sock6[] (AF_INET6 sockets) */
#define RT_CTL_DNS6      14       /* net.riptide.dns6      one struct rt_ctl_dns6 */
#define RT_CTL_IP6STAT   15       /* net.riptide.ip6stat   one struct rt_ip6_stats   */
#define RT_CTL_ICMP6STAT 16       /* net.riptide.icmp6stat one struct rt_icmp6_stats */
#define RT_CTL_IFACES6   17       /* net.riptide.ifaces6   struct rt_ctl_iface6[] */
#define RT_CTL_TCPINFO   18       /* net.riptide.tcpinfo   struct rt_ctl_tcpinfo[] (TCP, both families) */
#define RT_CTL_PROFILE   19       /* net.riptide.profile   struct rt_ctl_prof[] ("profile") */
#define RT_CTL_DRIVERS   20       /* net.riptide.drivers   struct rt_ctl_driver[] */
#define RT_CTL_MCAST     30       /* net.riptide.mcast     struct rt_ctl_mcast[] (IPv4 and IPv6 groups) */
#define RT_CTL_IGMPSTAT  31       /* net.riptide.igmpstat  one struct rt_igmp_stats */
#define RT_CTL_ADDRS4    40       /* net.riptide.addrs4    struct rt_ctl_addr4[] (every IPv4 address) */
#define RT_CTL_QOS       41       /* net.riptide.qos       struct rt_ctl_qos[] (transmit bands) */
#define RT_CTL_STATUS    42       /* net.riptide.status    one struct rt_ctl_status (0.23) */

struct rt_ctl_hdr {
	u16 version;              /* RT_CTL_VERSION */
	u16 recsize;              /* size of one record */
	u32 count;                /* number of records that follow */
};

/* ---- interfaces ---- */
#define RT_CTL_DESCRLEN 48

/* DHCP client state (rt_ctl_iface.dhcp_state) */
#define RT_DHCPS_NONE        0    /* no DHCP client on this interface */
#define RT_DHCPS_INIT        1
#define RT_DHCPS_SELECTING   2
#define RT_DHCPS_REQUESTING  3
#define RT_DHCPS_BOUND       4
#define RT_DHCPS_RENEWING    5
#define RT_DHCPS_REBINDING   6

struct rt_ctl_iface {
	char name[16];
	u32  index;
	u16  flags;               /* RT_IFF_* (BSD IFF_* values) */
	u8   type;                /* RT_IFT_* */
	u8   hwlen;
	u16  mtu;
	u16  dhcp_state;          /* RT_DHCPS_* */
	u8   hwaddr[16];
	u32  addr, netmask;       /* network order, 0 = none */
	u32  broadaddr, dstaddr;  /* network order */
	u32  metric;
	/* struct rt_netif_stats */
	u32  ipackets, ierrors, opackets, oerrors, collisions;
	u32  ibytes, obytes, imcasts, omcasts, iqdrops, noproto;
	/* DHCP lease (valid when dhcp_state >= BOUND) */
	u32  dhcp_server;         /* network order */
	u32  dhcp_router;         /* network order */
	u32  dhcp_lease_s;        /* lease time, 0xffffffff = infinite */
	u32  dhcp_left_s;         /* seconds until the lease expires */
	char descr[RT_CTL_DESCRLEN]; /* driver, e.g. "uaenet.device unit 0" */
	u32  tcp_window;          /* "tcpwindow": TCP receive window limit, 0 = none (0.12) */
	/* 0.15 */
	u8   ip4_off;             /* "ipv4 off" on this interface */
	u8   ip6_off;             /* "ipv6 off" on this interface */
	u8   naddr4;              /* IPv4 addresses (net.riptide.addrs4 lists them) */
	u8   qos;                 /* transmit priority bands in use */
	/* 0.16: 802.1Q (older stacks send shorter records: check recsize) */
	u32  vlan_parent;         /* index of the parent interface, 0 = not a VLAN */
	u16  vlan_id;             /* 1..4094 */
	u8   vlan_pcp;            /* tag priority 0..7, RT_CTL_VLAN_PCP_PRIO = the socket's */
	u8   nvlan;               /* VLAN interfaces on this one */
	/* 0.18 (check recsize) */
	u32  ll_addr;             /* IPv4 link-local address (RFC 3927), 0 = none */
	u8   ll_state;            /* RT_LL_* (riptide.h): 0 off, 1 probing, 2 announcing, 3 bound */
	u8   dhcp_routes;         /* classless static routes from the lease (option 121/249) */
	u8   ll_conflicts;        /* link-local address conflicts (saturates at 255) */
	u8   ll_on;               /* the DHCP client falls back to a link-local address */
};
#define RT_CTL_VLAN_PCP_PRIO 0xff

/* ---- IPv4 addresses (every address of every interface) ---- */
#define RT_CTL_A4_PRIMARY 0x01    /* the interface's primary address (rt_ctl_iface.addr) */
#define RT_CTL_A4_DHCP    0x02    /* from the DHCP lease */

struct rt_ctl_addr4 {
	char ifname[16];
	u32  ifindex;
	u32  addr, netmask;       /* network order */
	u32  broadaddr;           /* network order, 0 = none */
	u8   prefixlen;
	u8   flags;               /* RT_CTL_A4_* */
	u8   pad[2];
};

/* ---- transmit priority bands (QoS) per interface ---- */
#define RT_QOS_BANDS 3            /* 0 interactive, 1 default, 2 bulk */
struct rt_ctl_qos {
	char ifname[16];
	u32  ifindex;
	u32  limit;               /* packets queued per band at most */
	u32  queued[RT_QOS_BANDS];   /* now */
	u32  maxq[RT_QOS_BANDS];     /* most ever */
	u32  packets[RT_QOS_BANDS];  /* sent through the band */
	u32  bytes[RT_QOS_BANDS];
	u32  drops[RT_QOS_BANDS];    /* tail drops (band full) */
	u32  bypass;              /* sent straight to the driver (queues empty) */
};

/* ---- routes ---- */
/* rt_ctl_route.flags and rt_ctl_route6.flags: the RT_RTF_* values of
 * rt_ip.h and rt_ip6.h, for readers that do not have the core headers */
#define RT_CTL_RTF_UP        0x0001
#define RT_CTL_RTF_GATEWAY   0x0002
#define RT_CTL_RTF_HOST      0x0004
#define RT_CTL_RTF_REJECT    0x0008
#define RT_CTL_RTF_DYNAMIC   0x0010
#define RT_CTL_RTF_STATIC    0x0800
#define RT_CTL_RTF_CONNECTED 0x10000
#define RT_CTL_RTF_PMTU      0x20000
#define RT_CTL_RTF_DHCP      0x40000
#define RT_CTL_RTF_RA        0x80000

/* rt_ctl_route.proto (Linux RTPROT_* values) */
#define RT_PROTO_REDIRECT 1
#define RT_PROTO_KERNEL   2       /* connected (interface) routes, PMTU cache */
#define RT_PROTO_BOOT     3
#define RT_PROTO_STATIC   4
#define RT_PROTO_DHCP     16

struct rt_ctl_route {
	u32  dst, mask, gateway;  /* network order; gateway 0 = direct */
	u32  ifindex;             /* 0 = none (reject routes) */
	u32  flags;               /* RT_RTF_* (BSD RTF_* values plus RT_RTF_CONNECTED/PMTU/DHCP) */
	u32  metric;
	u32  mtu;                 /* 0 = interface MTU */
	u32  use;
	u32  expire_s;            /* seconds left, 0 = never */
	u8   proto;               /* RT_PROTO_* */
	u8   linkdown;            /* interface is down: route not used */
	u8   pad[2];
	char ifname[16];
};

/* ---- ARP / neighbour cache ---- */
#define RT_NUD_INCOMPLETE 0
#define RT_NUD_REACHABLE  1
#define RT_NUD_STALE      2
#define RT_NUD_PERMANENT  3
/* IPv6 neighbour cache only (rt_ctl_neigh6) */
#define RT_NUD_DELAY      4
#define RT_NUD_PROBE      5
#define RT_NUD_FAILED     6

struct rt_ctl_neigh {
	u32  addr;                /* network order */
	u32  ifindex;
	u32  age_s;               /* since the last state change */
	u8   hwaddr[6];
	u8   state;               /* RT_NUD_* */
	u8   pad;
	char ifname[16];
};

/* ---- sockets ---- */
#define RT_CTL_SOCK_TCP 1
#define RT_CTL_SOCK_UDP 2
#define RT_CTL_SOCK_RAW 3

struct rt_ctl_sock {
	u8   kind;                /* RT_CTL_SOCK_* */
	u8   proto;               /* IP protocol number */
	u8   state;               /* TCP: RT_TCPS_*; others 0 */
	u8   pad;
	u16  lport, fport;        /* host order */
	u32  laddr, faddr;        /* network order */
	u32  sendq, recvq;        /* bytes queued (listen: SYN queue) */
	u32  rtt_us, cwnd;        /* TCP only: smoothed RTT, cwnd in packets */
	u32  retrans;
};

/* ---- profiler ("profile start", see rt_diag.h) ----
 * Record 0 is the run itself (kind WALL): total = wall-clock time since
 * "profile start" (until "profile stop"), count = 1 while running,
 * rx_bytes = bytes received by all interfaces in that time. Then one
 * record per section (exclusive time) and per counter. */
#define RT_CTL_PROF_WALL    0
#define RT_CTL_PROF_SECTION 1
#define RT_CTL_PROF_COUNTER 2
struct rt_ctl_prof {
	char name[16];
	u32  kind;                /* RT_CTL_PROF_* */
	u32  count;               /* completed calls */
	u32  total_ms;            /* total time */
	u32  total_us;            /* the same in microseconds (saturates at 0xffffffff) */
	u32  max_us;              /* longest single call (sections: including nested sections) */
	u32  rx_bytes;            /* WALL record only */
};

/* ---- multicast group memberships (ip maddr, netstat -g) ---- */
struct rt_ctl_mcast {
	char ifname[16];
	u32  ifindex;
	u8   family;              /* RT_AF_INET / RT_AF_INET6 */
	u8   igmp;                /* IPv4: IGMP version spoken on the interface (1..3); IPv6: 0 */
	u8   reporter;            /* IPv4, IGMPv1/v2: we sent the last report */
	u8   hwlen;
	u32  refcnt;              /* users: socket memberships and internal joins */
	u8   group[16];           /* IPv4 as ::ffff:a.b.c.d */
	u8   hwaddr[8];           /* link layer address of the group (Ethernet) */
};

/* ---- resolver configuration ---- */
#define RT_CTL_MAXNS 8
struct rt_ctl_dns {
	u32  nservers;
	u32  servers[RT_CTL_MAXNS];  /* network order */
	char domain[64];             /* search domain */
	char hostname[64];
};

/* ---- IPv6 records (addresses as 16 network order bytes) ---- */

/* rt_ctl_addr6.flags: RT_IN6_IFF_* of rt_ip6.h */
#define RT_CTL_IN6_TENTATIVE  0x0001
#define RT_CTL_IN6_DEPRECATED 0x0002
#define RT_CTL_IN6_AUTOCONF   0x0004
#define RT_CTL_IN6_DUPLICATED 0x0008
#define RT_CTL_IN6_NODAD      0x0010
#define RT_CTL_IN6_PERMANENT  0x0020
#define RT_CTL_IN6_TEMPORARY  0x0040

struct rt_ctl_addr6 {
	u8   addr[16];
	u32  ifindex;
	u32  valid_s, pref_s;     /* seconds left, 0xffffffff = forever */
	u16  flags;               /* RT_CTL_IN6_* */
	u8   plen;
	u8   scope;               /* 1 interface (::1 uses 2), 2 link, 5 site, 14 global */
	char ifname[16];
};

/* per interface IPv6 state */
struct rt_ctl_iface6 {
	char name[16];
	u32  index;
	u8   enabled;             /* IPv6 on this interface */
	u8   nd;                  /* uses neighbour discovery (Ethernet) */
	u8   cur_hlim;            /* hop limit (router advertisement or sysctl) */
	u8   ra_flags;            /* M (0x80) / O (0x40) of the last RA */
	u32  mtu;                 /* IPv6 link MTU */
	u32  reachable_ms, retrans_ms;
};

/* rt_ctl_route6.proto: RT_PROTO_* plus */
#define RT_PROTO_RA       9       /* Linux RTPROT_RA */

struct rt_ctl_route6 {
	u8   dst[16];
	u8   gateway[16];         /* all zero: on-link */
	u32  ifindex;
	u32  flags;               /* RT_RTF_* (RT_RTF_RA = 0x80000) */
	u32  metric;
	u32  mtu;
	u32  use;
	u32  expire_s;            /* seconds left, 0 = never */
	u8   plen;
	u8   proto;               /* RT_PROTO_* */
	u8   linkdown;
	s8   pref;                /* RFC 4191 router preference: -1 low, 0, 1 high */
	char ifname[16];
};

struct rt_ctl_neigh6 {
	u8   addr[16];
	u32  ifindex;
	u32  age_s;
	u8   hwaddr[6];
	u8   state;               /* RT_NUD_* including DELAY/PROBE/FAILED */
	u8   router;
	char ifname[16];
};

struct rt_ctl_sock6 {
	u8   kind;                /* RT_CTL_SOCK_* */
	u8   proto;
	u8   state;               /* TCP: RT_TCPS_* */
	u8   v6only;
	u16  lport, fport;        /* host order */
	u8   laddr[16], faddr[16];/* IPv4 peers of dual-stack sockets as ::ffff:a.b.c.d */
	u32  sendq, recvq;
	u32  rtt_us, cwnd;
	u32  retrans;
};

/* ---- TCP connection details (netstat -T) ----
 * One record per TCP socket of either family (listeners included, time-wait
 * records not). Times are in ms; "_ago" fields count back from now (0 =
 * never). Sender chronographs follow Linux: busy_ms counts all time with
 * data unacknowledged or unsent, rwnd_limited_ms / sndbuf_limited_ms the
 * part of it held back by the peer's window / by our send buffer. Receive
 * side: unread_ms is time with received data waiting for the application,
 * zwin_ms time with our advertised window at zero. 64-bit byte counts are
 * split into _hi/_lo words. */
#define RT_CTL_TCPI_TS    1       /* options: timestamps */
#define RT_CTL_TCPI_SACK  2
#define RT_CTL_TCPI_WSCALE 4
#define RT_CTL_TCPI_ECN   8
struct rt_ctl_tcpinfo {
	u8   family;              /* RT_AF_INET / RT_AF_INET6 (socket domain) */
	u8   state;               /* RT_TCPS_* */
	u8   ca_state;            /* 0 open 1 disorder 2 cwr 3 recovery 4 loss */
	u8   options;             /* RT_CTL_TCPI_* */
	u8   snd_wscale, rcv_wscale;
	u8   backoff;             /* RTO backoff exponent */
	u8   pad;
	u16  lport, fport;        /* host order */
	u8   laddr[16], faddr[16];/* IPv4 as ::ffff:a.b.c.d */
	u32  srtt_us, rttvar_us, min_rtt_us, rto_us;
	u32  snd_mss, rcv_mss, advmss;
	u32  cwnd, ssthresh;      /* packets */
	u32  snd_wnd;             /* the peer's window, bytes */
	u32  rcv_wnd;             /* the window we advertised, bytes */
	u32  rcv_ssthresh;        /* window growth limit, bytes */
	u32  sndbuf, rcvbuf;      /* current (auto-tuned) buffer sizes, bytes */
	u32  sendq, recvq;        /* bytes unacknowledged+unsent / unread */
	u32  ofo_bytes, ofo_segs; /* out-of-order queue */
	u32  packets_out, retrans_out, sacked_out, lost_out;
	u32  total_retrans;       /* segments retransmitted */
	u32  fast_recoveries;     /* entries into fast recovery */
	u32  rto_timeouts;        /* retransmission timeouts */
	u32  tlp_probes;          /* tail loss probes */
	u32  dupacks_in;          /* duplicate ACKs received */
	u32  dupacks_out;         /* ACKs sent with out-of-order data held (or D-SACK) */
	u32  sack_blocks_out;     /* SACK blocks sent */
	u32  acks_out;            /* pure ACKs sent */
	u32  delayed_acks_out;    /* of those, sent by the delayed ACK timer */
	u32  zwin_out, zwin_in;   /* zero windows advertised / received */
	u32  segs_in, segs_out, data_segs_in, data_segs_out;
	u32  bytes_received_hi, bytes_received_lo;
	u32  bytes_acked_hi, bytes_acked_lo;
	u32  busy_ms, rwnd_limited_ms, sndbuf_limited_ms;
	u32  unread_ms, zwin_ms;
	u32  age_ms;              /* since the connection was established (0 never) */
	u32  last_data_recv_ago, last_data_sent_ago, last_ack_recv_ago;
	char cc[16];              /* congestion control */
	/* 0.15: background transfers (tcp_ledbat.c) */
	u8   bg;                  /* RT_CTL_TCPBG_* */
	u8   ledbat_phase;        /* 0 slow start 1 normal 2 slowdown 3 ramp (when a LEDBAT is on) */
	u8   bg_pad[2];
	u32  rledbat_wnd;         /* rLEDBAT's window limit, bytes (0: off) */
	u32  ledbat_qdelay_us;    /* queueing delay LEDBAT/rLEDBAT measures */
	u32  ledbat_base_us;      /* its base (minimum) RTT */
	/* 0.23 (check recsize) */
	char prog[16];            /* the program that made the socket ("": not known) */
	/* 0.43 (check recsize): its firewall session, while the policy is in use */
	u32  sess_id;             /* 0: none */
	char rule[24];            /* the rule that let it start ("default") */
	char app[16];
	char zone[16];
	char host[40];            /* the other side's name, if the Amiga looked it up */
};
#define RT_CTL_TCPBG_RECV   0x01  /* rLEDBAT wanted */
#define RT_CTL_TCPBG_SEND   0x02  /* LEDBAT wanted */
#define RT_CTL_TCPBG_RL_ON  0x04  /* rLEDBAT limits the window now */
#define RT_CTL_TCPBG_RULE   0x08  /* chosen by a "background" rule (not by the program) */

/* every resolver server, IPv4 ones IPv4-mapped (rt_ctl_dns keeps the IPv4 list) */
#define RT_CTL_DNS_STATIC 0
#define RT_CTL_DNS_RA     1
#define RT_CTL_DNS_DHCP6  2
struct rt_ctl_dns6 {
	u32  nservers;
	struct {
		u8  addr[16];
		u32 ifindex;      /* zone of a link-local server */
		u8  source;       /* RT_CTL_DNS_* */
		u8  pad[3];
	} servers[RT_CTL_MAXNS];
	char domain[64];
	char search[256];         /* 0.18: the search list, space separated (check recsize) */
};

/* ---- the stack at a glance (net.riptide.status, 0.23) ----
 * Reading it also runs the CPU meter for the next 12 seconds: the Riptide
 * process then counts the time it waits for work (cpu_idle, in ticks of
 * cpu_hz per second). Between two reads that both have cpu_on set, the
 * process was busy for 1 - (idle1 - idle0) / (now1 - now0) of the time. */
#define RT_CTL_NTP_OFF     0      /* NTP not on */
#define RT_CTL_NTP_WAIT    1      /* on, not synced yet */
#define RT_CTL_NTP_SYNCED  2      /* the last sync worked */
#define RT_CTL_NTP_FAILED  3      /* the last try failed */
struct rt_ctl_status {
	char version[16];         /* "0.23" */
	u32  uptime_s;            /* since Riptide started */
	/* socket buffer memory (tcp_mem.c), KB */
	u32  mem_used_kb, mem_pressure_kb, mem_high_kb;
	u32  buf_kb;              /* all packet buffers */
	u8   mem_state;           /* 0 normal, 1 under pressure, 2 at the limit */
	/* NTP */
	u8   ntp_state;           /* RT_CTL_NTP_* */
	u8   ntp_stratum;
	u8   pad;
	u32  ntp_ago_s;           /* since the last good sync, 0xffffffff = never */
	u32  ntp_next_s;          /* until the next try */
	s32  ntp_off_ms;          /* the clock's offset at the last sync (+: it was behind) */
	u32  ntp_delay_us;        /* round trip to the server */
	char ntp_server[48];      /* the server of the last sync */
	char ntp_error[48];       /* why the last try failed */
	/* resolver */
	u32  dns_hits, dns_neg_hits, dns_fail_hits;
	/* the CPU meter (see above) */
	u32  cpu_hz, cpu_now, cpu_idle;
	u8   cpu_on;              /* the meter was running before this read */
	u8   pad2[3];
};

/* the CPU meter: while rt_cpu_meter is set the OS layer counts the time
 * its stack process waits for work (rt_cpu_counts()); rt_cpu_meter_poll()
 * turns it off 12 s after the last read of net.riptide.status */
extern volatile u8 rt_cpu_meter;
extern u32 rt_cpu_idle;
void rt_cpu_meter_poll(void);
/* the OS layer's counts for the table: now and idle in ticks of hz per
 * second (AmigaOS: vertical blank samples; host: rt_prof_ticks() and
 * rt_cpu_idle) */
void rt_cpu_counts(u32 *now, u32 *idle, u32 *hz);
/* what the AmigaOS vertical blank server counts (rt_m68k.s rt_cpu_vbl) */
struct rt_cpu_samples {
	void *task;
	u32  ticks, waiting;
};
void rt_cpu_vbl(void);

/* ---- core entry points (src/core/ctl.c), lock held ---- */
void rt_ctl_init(void);

/* Execute one command line in the configuration language (riptide.conf
 * grammar plus the query verbs below) and write the text reply to out
 * (always NUL terminated). Query verbs:
 *   sysctl -a | sysctl NAME [NAME...] | sysctl NAME=VALUE | sysctl -w NAME=VALUE
 * Returns 0 or -errno; on error out holds the message. Lock held.
 * 'unknown' handles keywords the core does not know (OS glue). */
int rt_ctl_command(const char *line, char *out, u32 outlen,
                   int (*unknown)(int argc, char **argv, char *err, u32 errlen));

/* Prefix length of a contiguous netmask (network order). */
static inline int rt_ctl_prefixlen(u32 mask_n)
{
	const u8 *b = (const u8 *)&mask_n;
	int n = 0, i, k;

	for (i = 0; i < 4; i++)
		for (k = 7; k >= 0; k--) {
			if (!(b[i] & (1 << k)))
				return n;
			n++;
		}
	return n;
}

/* ---- driver counters (net.riptide.drivers) ----
 * One record per interface whose driver keeps them (SANA-II, MNI, host
 * TAP). Counters run since the last "interface NAME resetstats"; the
 * dq_*, gs_* and special[] values come from the driver and are not reset. */
#define RT_CTL_DRV_RXQ      3     /* rxq[]: 0 IPv4, 1 ARP, 2 IPv6 */
#define RT_CTL_DRV_BATCH    6     /* batch[]: 1, 2-3, 4-7, 8-15, 16-31, 32+ frames */
#define RT_CTL_DRV_NERR     8     /* rxerr[], txerr[] */
#define RT_CTL_DRV_NSPECIAL 8     /* special[] */
#define RT_CTL_DRV_ERR_OTHER  0x7fffffff /* rt_ctl_drv_err.code: all codes that did not fit */
#define RT_CTL_DRV_ERR_LENGTH 0x7ffffffe /* rt_ctl_drv_err.code: frame too short or too long */

/* rt_ctl_driver.flags */
#define RT_CTL_DRVF_DQ      0x01  /* dq_* valid (S2_DEVICEQUERY) */
#define RT_CTL_DRVF_GS      0x02  /* gs_* valid (S2_GETGLOBALSTATS) */
#define RT_CTL_DRVF_SS      0x04  /* special[] valid (S2_GETSPECIALSTATS) */
#define RT_CTL_DRVF_DROPS   0x08  /* drv_drops valid (MNI: frames refused, no free buffer) */
#define RT_CTL_DRVF_SHARED  0x10  /* rxq[0] is one buffer pool for every packet type (MNI) */
#define RT_CTL_DRVF_NOQ     0x20  /* no receive queue to report (host TAP) */
#define RT_CTL_DRVF_WIFI    0x40  /* wl_* valid: a wireless SANA-II driver (after Riptide 0.36) */
#define RT_CTL_DRVF_LINKEV  0x80  /* the driver reports link changes (S2_ONEVENT, netdev events) */

/* rt_ctl_driver.wl_flags */
#define RT_CTL_WLF_ASSOC    0x01  /* associated with a network (wl_ssid, wl_bssid valid) */
#define RT_CTL_WLF_SIGNAL   0x02  /* wl_signal, wl_noise valid */

struct rt_ctl_drv_rxq {
	u32  cfg;                 /* reads (receive buffers) configured */
	u32  queued;              /* handed to the driver now */
	u32  low;                 /* fewest the driver held at a wakeup (0: frames may be lost) */
	u32  empty;               /* wakeups at which the driver held none */
};

struct rt_ctl_drv_err {
	s32  code;                /* SANA-II io_Error (IOERR_* < 0), MNI status, -errno */
	u32  count;
};

struct rt_ctl_drv_special {
	u32  type;                /* S2SS_* */
	u32  count;
	char name[24];            /* the driver's name for it, may be empty */
};

struct rt_ctl_driver {
	char name[16];            /* interface */
	u32  index;
	char kind[8];             /* "sana2", "mni", "tap" */
	char driver[48];          /* device or driver file */
	u32  unit;
	u32  flags;               /* RT_CTL_DRVF_* */
	u32  since_s;             /* seconds since the counters were reset */
	u32  rx_frames, rx_bytes, tx_frames, tx_bytes;
	struct rt_ctl_drv_rxq rxq[RT_CTL_DRV_RXQ];
	u32  batch[RT_CTL_DRV_BATCH]; /* wakeups, by number of frames received in them */
	u32  batch_max;           /* most frames received in one wakeup */
	u32  rx_nobuf;            /* receive buffer allocation failures */
	u32  rx_errors, tx_errors;
	struct rt_ctl_drv_err rxerr[RT_CTL_DRV_NERR];
	struct rt_ctl_drv_err txerr[RT_CTL_DRV_NERR];
	u32  tx_slots;            /* transmit requests available, 0 = no limit */
	u32  tx_inflight;         /* handed to the driver, not completed */
	u32  tx_inflight_max;
	u32  tx_full;             /* packets dropped: no transmit request free */
	u32  drv_drops;           /* RT_CTL_DRVF_DROPS */
	/* S2_DEVICEQUERY */
	u32  dq_hwtype, dq_level, dq_mtu, dq_rawmtu, dq_bps;
	/* S2_GETGLOBALSTATS */
	u32  gs_rx, gs_tx, gs_baddata, gs_overruns, gs_unknown, gs_reconfig;
	u32  gs_laststart_s;      /* LastStart.tv_secs */
	u32  gs_age_ms;           /* age of gs_* and special[] */
	u32  nspecial;
	struct rt_ctl_drv_special special[RT_CTL_DRV_NSPECIAL];
	/* after Riptide 0.36, RT_CTL_DRVF_WIFI: S2_GETNETWORKINFO and
	 * S2_GETSIGNALQUALITY of a wireless driver, as last read. Older
	 * versions send shorter records: check rt_ctl_hdr.recsize. */
	u32  wl_flags;            /* RT_CTL_WLF_* */
	char wl_ssid[36];         /* network name (up to 32 bytes, NUL-terminated) */
	u8   wl_bssid[6];         /* the access point */
	u16  wl_pad;
	s32  wl_signal, wl_noise; /* dBm */
	u32  wl_age_ms;           /* age of the wl_* values */
};

/* State names shared by the core and the tools (never NULL). */
static inline const char *rt_ctl_tcp_state_name(int st)
{
	static const char *const n[] = { "CLOSE", "LISTEN", "SYN_SENT", "SYN_RECV", "ESTABLISHED",
	                                 "CLOSE_WAIT", "FIN_WAIT1", "CLOSING", "LAST_ACK",
	                                 "FIN_WAIT2", "TIME_WAIT" };
	return st >= 0 && st <= 10 ? n[st] : "UNKNOWN";
}
static inline const char *rt_ctl_nud_name(int st)
{
	static const char *const n[] = { "INCOMPLETE", "REACHABLE", "STALE", "PERMANENT",
	                                 "DELAY", "PROBE", "FAILED" };
	return st >= 0 && st <= 6 ? n[st] : "NONE";
}
static inline const char *rt_ctl_dhcp_state_name(int st)
{
	static const char *const n[] = { "none", "init", "selecting", "requesting", "bound",
	                                 "renewing", "rebinding" };
	return st >= 0 && st <= 6 ? n[st] : "unknown";
}

#endif
