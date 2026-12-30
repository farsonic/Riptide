/*
 * Riptide - RiptidePrefs: a model of riptide.conf that can be edited and
 * written back without disturbing what it does not understand.
 *
 * The file is kept as a list of lines. Lines the editor understands
 * (up to RP_NIF "interface NAME device=..." lines, the dhcp, ifconfig and
 * default route lines of those interfaces, "ifconfig IF alias" for them
 * and their VLANs, the VLAN lines, nameserver, hostname, domain, ipv4, ipv6, ntp,
 * timezone, mdns, "qos on|off", "qos rule" and the sysctls of the table
 * below) are parsed into struct rp_model; everything else - comments,
 * blank lines, unknown keywords - stays as it is. rp_conf_text() with an
 * unchanged model gives back the file byte for byte; with a changed model
 * only the lines of the changed settings are rewritten, inserted or
 * removed.
 *
 * Portable C (no AmigaOS calls): built into RiptidePrefs and into the host
 * test tests/t_prefs_conf.c. The program provides rp_alloc()/rp_free().
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_PREFS_CONF_EDIT_H
#define RT_PREFS_CONF_EDIT_H

#include <stddef.h>

/* Keywords of the time and name service settings. Riptide's core defines
 * them; they live here in one place so the editor follows the core. */
#define RP_KW_NTP       "ntp"         /* ntp SERVER [SERVER...] | ntp on | ntp off */
#define RP_KW_NTP_ON    "on"          /* servers from DHCP, else pool.ntp.org */
#define RP_KW_NTP_OFF   "off"
#define RP_KW_TIMEZONE  "timezone"    /* timezone [+-]HH[:MM] | auto (Locale prefs) */
#define RP_KW_MDNS      "mdns"        /* mdns on | mdns off */
#define RP_KW_IPV6      "ipv6"        /* ipv6 on | ipv6 off (default on) */
#define RP_KW_IPV4      "ipv4"        /* ipv4 on | ipv4 off (default on) */
#define RP_KW_QOS       "qos"         /* qos on|off; qos rule ... */

#define RP_STR   64
#define RP_ADDR  48
#define RP_NDNS  3
#define RP_LONG  160

/* "not set": numbers absent from the file */
#define RP_UNSET (-1L)

/* Sysctls edited as "sysctl NAME=VALUE" lines (Phase 3 settings; the
 * names, ranges and defaults are those of the core, see docs/AMIGA.md).
 * Numbers in rp_model.sc[] (RP_UNSET: no line), strings in ss[] ("": no
 * line). RP_SC_CC is a string sysctl kept as an index of rp_cc_names. */
enum {
	RP_SC_FASTOPEN, RP_SC_FASTOPEN_ALL, RP_SC_FO_BLACKHOLE, RP_SC_SYN_RTO_INIT, RP_SC_SYN_RTO_MAX,
	RP_SC_SYN_BACKOFF, RP_SC_CONNECT_TIMEOUT, RP_SC_SYN_ICMP_ABORT, RP_SC_TW_REUSE, RP_SC_MAX_TW,
	RP_SC_PORT_FIRST, RP_SC_PORT_LAST, RP_SC_KA_ALL, RP_SC_KEEPIDLE, RP_SC_KEEPINTVL, RP_SC_KEEPCNT,
	RP_SC_CC, RP_SC_LEDBAT_TARGET, RP_SC_LEDBAT_SLOWDOWN, RP_SC_BG_MODE, RP_SC_MEM_LOW,
	RP_SC_MEM_PRESSURE, RP_SC_MEM_HIGH, RP_SC_HE_ENABLE, RP_SC_HE_DELAY, RP_SC_HE_RESDELAY,
	RP_SC_HE_PREFER, RP_SC_HE_AAAA, RP_SC_QOS_INFLIGHT, RP_SC_QOS_LIMIT, RP_SC_QOS_PRIODSCP,
	RP_SC_DNS_EDNS, RP_SC_DNS_TCP, RP_SC_MTU_PROBING, RP_SC_DNS_NEGTTL, RP_SC_ECN,
	RP_SC_RTADV, RP_SC_TEMPADDR, RP_SC_ADDRGEN, RP_SC_DAD, RP_SC_GNA, RP_NSC
};
enum { RP_SS_BG_PROGRAMS, RP_SS_BG_PORTS, RP_SS_BG_LPORTS, RP_NSS };
#define RP_SSLEN 128
extern const char *const rp_sc_names[RP_NSC];
extern const char *const rp_ss_names[RP_NSS];
extern const char *const rp_cc_names[];     /* "cubic", "reno", "ledbat" */

/* lists: extra IPv4 addresses ("ifconfig IF alias SPEC"), QoS rules
 * ("qos rule SPEC") and VLANs; entries are packed (no empty ones in
 * between). A VLAN entry is "ID [dhcp|A.B.C.D/BITS|up] [pcp=N|pcp=priority]
 * [mtu=N] [ipv4=on|off] [ipv6=on|off] [qos=on|off] [tcpwindow=N]" (the keys
 * in this order) for the line "interface IF.ID vlan=ID parent=IF
 * [dhcp|address=A.B.C.D/BITS|up] [pcp=...] ...".
 * An address or VLAN entry of the first interface is just that; one of
 * another interface starts with its name and RP_IFSEP: "eth1|10 dhcp"
 * (a VLAN of eth1), "eth0.10|10.0.1.2/24" (an address of VLAN eth0.10).
 * rp_entry_if() and rp_entry_body() take an entry apart. */
#define RP_NALIAS   8
#define RP_ALIASLEN 72
#define RP_NQRULE   16
#define RP_NVLAN    8
#define RP_VLANLEN  112
#define RP_VLAN_NKEYS 6     /* pcp mtu ipv4 ipv6 qos tcpwindow */
/* Static routes ("route add ENTRY": "DEST [via GW] [dev IF] [metric N]
 * [reject|prohibit|unreachable|blackhole]", DEST default, A.B.C.D/BITS or
 * an IPv6 prefix, the keys in this order), static hosts ("host NAME
 * ADDR": "NAME ADDR"), static neighbours ("arp add ENTRY": "ADDR MAC [dev
 * IF]") and static IPv6 addresses ("ifconfig IF inet6 ADDR/PLEN [nodad]":
 * "[IF|]ADDR/PLEN [nodad]", IF as for the extra addresses). The cards'
 * own default routes (rp_iface.gateway) are not in the route list. */
#define RP_NROUTE   12
#define RP_ROUTELEN 112
#define RP_NHOST    16
#define RP_HOSTLEN  112
#define RP_NNEIGH   8
#define RP_NEIGHLEN 88
#define RP_NADDR6   8
#define RP_ADDR6LEN 80
/* The security policy: zones ("zone NAME IF,IF": entry "NAME IF,IF") and
 * rules ("policy ipv4|ipv6 out|in allow|deny|drop KEY=VALUE...": the
 * entry is the words after "policy"), in file order, which is the order
 * they are checked in; the zones' lines come first. The defaults
 * ("policy FAMILY DIR default ACTION [log=X]") and "policy on|off" are
 * settings of their own. Apps ("policy app NAME tcp/80,443 udp/53":
 * entry "NAME tcp/80,443 udp/53") come after the zones, before the
 * rules that use them. */
#define RP_NZONE    8
#define RP_ZONELEN  96
#define RP_NAPP     16
#define RP_APPLEN   96
#define RP_NPOL     32
#define RP_POLLEN   256
#define RP_LIST_MAXN 32     /* the longest list */
enum { RP_LIST_ALIAS, RP_LIST_QRULE, RP_LIST_VLAN, RP_LIST_ROUTE, RP_LIST_HOST, RP_LIST_NEIGH, RP_LIST_ADDR6,
       RP_LIST_ZONE, RP_LIST_POLICY, RP_LIST_APP };
#define RP_IFSEP '|'

/* A network card: an "interface NAME device=..." line and its address
 * lines. The first one (ifc[0]) is always there; the others are used when
 * their name is set (a deleted one leaves an empty slot). Its default
 * route is "route add default GW", another's "route add default GW dev IF
 * metric N" (so the first card's router is tried first). */
#define RP_NIF    4
#define RP_IFNAME 16
struct rp_iface {
	char ifname[RP_IFNAME];               /* "": slot not used */
	char device[RP_STR];
	long unit, mtu, reads, tcpwindow;     /* RP_UNSET when absent */
	int  raw;
	int  disabled;                        /* "disabled": kept in the file, not used */
	int  drvkey;                          /* the driver came as device= 0, netdev= 1, mni= 2 */
	char ifextra[RP_LONG];                /* other options, verbatim */
	/* IPv4 address */
	int  dhcp;                            /* 1 dhcp, 0 static */
	int  linklocal;                       /* 1 (default), 0 "dhcp IF linklocal off" */
	char addr[RP_ADDR];                   /* A.B.C.D or A.B.C.D/BITS */
	char netmask[RP_ADDR];
	char gateway[RP_ADDR];
	long metric;                          /* of a later card's default route (RP_UNSET: ours) */
	long dhcp_wait;                       /* "dhcp IF wait S": seconds before link-local (RP_UNSET: default) */
	int  ipv6;                            /* "ipv6 IF on|off": -1 no line (the stack's default), 0, 1 */
};

struct rp_model {
	struct rp_iface ifc[RP_NIF];
	char dns[RP_NDNS][RP_ADDR];
	/* names */
	char hostname[RP_STR];
	char domain[RP_STR];
	/* IPv6, time, mDNS */
	int  ipv6;                            /* 1 on (default), 0 off */
	int  ntp;                             /* 0 off/not configured, 1 on */
	char ntp_servers[RP_LONG];            /* space separated */
	char timezone[RP_STR];
	int  mdns;                            /* -1 not configured, 0 off, 1 on */
	/* TCP tuning (sysctl lines; RP_UNSET = not in the file) */
	long quickack, delack_segs, delack_ms;
	/* Phase 3 */
	int  ipv4;                            /* 1 on (default), 0 off */
	int  qos;                             /* "qos on|off": -1 no line, 0 off, 1 on */
	long sc[RP_NSC];                      /* sysctls, RP_UNSET = no line */
	char ss[RP_NSS][RP_SSLEN];            /* string sysctls, "" = no line */
	char alias[RP_NALIAS][RP_ALIASLEN];   /* "A.B.C.D/BITS" or "A.B.C.D netmask M" */
	char qrule[RP_NQRULE][RP_LONG];       /* the words after "qos rule" */
	char vlan[RP_NVLAN][RP_VLANLEN];      /* "ID MODE [pcp=N] ..." (see above) */
	char route[RP_NROUTE][RP_ROUTELEN];   /* "DEST [via GW] [dev IF] [metric N] [TYPE]" */
	char host[RP_NHOST][RP_HOSTLEN];      /* "NAME ADDR" */
	char neigh[RP_NNEIGH][RP_NEIGHLEN];   /* "ADDR MAC [dev IF]" */
	char addr6[RP_NADDR6][RP_ADDR6LEN];   /* "[IF|]ADDR/PLEN [nodad]" */
	/* the security policy (see above) */
	char zone[RP_NZONE][RP_ZONELEN];      /* "NAME IF,IF" */
	char app[RP_NAPP][RP_APPLEN];         /* "NAME tcp/80,443 udp/53" */
	char pol[RP_NPOL][RP_POLLEN];         /* "ipv4 out allow name=\"Web\" ..." */
	int  pol_on;                          /* "policy on|off": -1 no line, 0 off, 1 on */
	int  pol_def[4];                      /* the defaults [v6 * 2 + in]: -1 no line, 0 allow, 1 deny, 2 drop */
	int  pol_dlog[4];                     /* their log=: -1 none, 0 off, 1 denied, 2 all */
	char pol_lfpath[RP_STR];              /* "policy logfile PATH [size=KB] [keep=N]": "" none */
	int  pol_lfsize, pol_lfkeep;          /* RP_UNSET: not given */
	char pol_slhost[RP_ADDR + 8];         /* "policy syslog HOST[:PORT] [facility=localN]": "" none */
	int  pol_slfac;                       /* RP_UNSET, or 1-7 for local1-7 (local0 is the default) */
};

struct rp_line {
	struct rp_line *next, *prev;
	char *text;                           /* without the line end */
};

struct rp_conf {
	struct rp_line *head, *tail;
	int eol_crlf;                         /* lines ended with \r\n */
	int final_eol;                        /* the last line had a line end */
	struct rp_model orig, cur;
	/* what the running stack was last given by Apply (have_applied):
	 * live commands are worked out against it, not against the file, so
	 * an entry added, applied and deleted again is deleted there too */
	struct rp_model applied;
	int have_applied;
	/* where each setting lives (NULL: not in the file) */
	struct rp_line *l_iface[RP_NIF], *l_dhcp[RP_NIF], *l_ifconfig[RP_NIF], *l_route[RP_NIF];
	struct rp_line *l_dns[RP_NDNS];
	struct rp_line *l_hostname, *l_domain, *l_ipv6, *l_ntp, *l_tz, *l_mdns;
	struct rp_line *l_quickack, *l_delack_segs, *l_delack_ms;
	struct rp_line *l_ipv4, *l_qos, *l_sc[RP_NSC], *l_ss[RP_NSS];
	struct rp_line *l_alias[RP_NALIAS], *l_qrule[RP_NQRULE], *l_vlan[RP_NVLAN];
	struct rp_line *l_ipv6if[RP_NIF];     /* "ipv6 IF on|off" of each card */
	struct rp_line *l_sroute[RP_NROUTE], *l_host[RP_NHOST], *l_neigh[RP_NNEIGH], *l_addr6[RP_NADDR6];
	struct rp_line *l_zone[RP_NZONE], *l_app[RP_NAPP], *l_pol[RP_NPOL], *l_polon, *l_poldef[4], *l_pollf, *l_polsl;
	/* what the list lines say now (conf_edit.c's sync_list()) */
	char h_alias[RP_NALIAS][RP_ALIASLEN];
	char h_qrule[RP_NQRULE][RP_LONG];
	char h_vlan[RP_NVLAN][RP_VLANLEN];
	char h_sroute[RP_NROUTE][RP_ROUTELEN];
	char h_host[RP_NHOST][RP_HOSTLEN];
	char h_neigh[RP_NNEIGH][RP_NEIGHLEN];
	char h_addr6[RP_NADDR6][RP_ADDR6LEN];
	char h_zone[RP_NZONE][RP_ZONELEN];
	char h_app[RP_NAPP][RP_APPLEN];
	char h_pol[RP_NPOL][RP_POLLEN];
	char h_ifname[RP_IFNAME];             /* the first card's name in the alias lines */
	char h_vifname[RP_IFNAME];            /* the parent named in its VLAN lines */
	char h_a6ifname[RP_IFNAME];           /* the first card's name in the IPv6 address lines */
};

/* provided by the program */
void *rp_alloc(size_t n);
void rp_free(void *p);

/* Parse text (len bytes; need not be terminated). Defaults when the file
 * is empty: interface eth0 on uaenet.device unit 0, DHCP. 0 or -1. */
int  rp_conf_load(struct rp_conf *c, const char *text, size_t len);
void rp_conf_free(struct rp_conf *c);
/* The file for the current model, allocated with rp_alloc(); *len gets
 * its length. NULL when out of memory. */
char *rp_conf_text(struct rp_conf *c, size_t *len);
/* Did the model change since loading (or the last rp_conf_commit())? */
int  rp_conf_changed(const struct rp_conf *c);
/* After saving: the current model becomes the original one. */
void rp_conf_commit(struct rp_conf *c);

/* Lines the editor does not interpret (not comments or blank lines):
 * numbered 0..n-1 in file order, for the "Other lines" list. */
int  rp_other_count(const struct rp_conf *c);
const char *rp_other_get(const struct rp_conf *c, int i);
int  rp_other_set(struct rp_conf *c, int i, const char *text);   /* "" deletes */
int  rp_other_add(struct rp_conf *c, const char *text);

/* The lists of the current model (RP_LIST_*): count, entry, replace
 * ("" deletes; the rest moves up), append (-1 when full or empty). */
int  rp_list_count(const struct rp_conf *c, int which);
/* a list of the model has an entry whose first word is name (nl bytes,
 * any case): a zone or an app */
int  rp_model_named(const struct rp_model *m, int which, const char *name, size_t nl);
const char *rp_list_get(const struct rp_conf *c, int which, int i);
int  rp_list_set(struct rp_conf *c, int which, int i, const char *text);
int  rp_list_add(struct rp_conf *c, int which, const char *text);
/* entry i one place up (dir -1) or down (1): the new index, or -1 */
int  rp_list_move(struct rp_conf *c, int which, int i, int dir);

/* Interfaces of a model. rp_iface_add(): a new card in a free slot (a
 * free name ethN, DHCP), its index or -1 when all RP_NIF are used.
 * rp_iface_delete(): removes card k with its VLANs, the addresses on it
 * and on its VLANs and the routes and neighbours through them; when k is
 * the first card the next one takes its place (the only card stays). rp_iface_rename(): card k gets a new
 * name; the address and VLAN entries that name it follow. */
int  rp_iface_add(struct rp_model *m);
void rp_iface_delete(struct rp_model *m, int k);
/* how many cards the model has */
int  rp_iface_count(const struct rp_model *m);
void rp_iface_rename(struct rp_model *m, int k, const char *name);
/* the card named name (case does not matter), -1 if none */
int  rp_iface_find(const struct rp_model *m, const char *name);
/* How many entries name card k, its VLANs, addresses on them and routes
 * and neighbours through them (what a delete would remove). */
int  rp_iface_users(const struct rp_model *m, int k);
/* The names an address may be on (cards, then VLANs as PARENT.ID; with
 * vlans 0 the cards only), into names[max][RP_IFNAME+8]; their number. */
#define RP_IFNAMELEN (RP_IFNAME + 8)
int  rp_iface_names(const struct rp_model *m, char (*names)[RP_IFNAMELEN], int max, int vlans);
/* An entry's interface (its prefix, else the first card's name) and the
 * entry without the prefix. */
void rp_entry_if(const struct rp_model *m, const char *e, char *buf, size_t size);
const char *rp_entry_body(const char *e);

/* Validation: 1 if valid. */
int  rp_valid_ip4(const char *s, int allow_prefix);
int  rp_valid_name(const char *s);         /* host or domain name */
int  rp_valid_ip(const char *s);           /* IPv4 or IPv6 literal */
int  rp_valid_ip6(const char *s, int allow_prefix);   /* IPv6 literal [/0-128] */
int  rp_valid_mac(const char *s);          /* xx:xx:xx:xx:xx:xx */
int  rp_valid_tz(const char *s);           /* "auto" or [+-]HH[:MM] (timezone) */
int  rp_valid_alias(const char *s);        /* A.B.C.D[/BITS] [netmask M] [broadcast B] */
int  rp_valid_qrule(const char *s);        /* key=value words of "qos rule" */
int  rp_valid_vlan(const char *s);         /* a VLAN entry (see above) */
int  rp_valid_route(const char *s);        /* a route entry (see above) */
int  rp_valid_host(const char *s);         /* NAME ADDR */
int  rp_valid_neigh(const char *s);        /* ADDR MAC [dev IF] */
int  rp_valid_addr6(const char *s);        /* ADDR/PLEN [nodad] (without the IF| prefix) */
int  rp_valid_zone(const char *s);         /* NAME IF[,IF...] [log=...] */
int  rp_valid_app(const char *s);          /* NAME tcp[/P,X-Y] udp[/...] icmp ... (not a built-in name) */
int  rp_builtin_app(const char *name);     /* one of the stack's built-in apps */
int  rp_valid_logpath(const char *s);      /* "policy logfile" PATH */
int  rp_valid_sysloghost(const char *s);   /* "policy syslog" ADDRESS[:PORT] */
int  rp_valid_policy(const char *s);       /* ipv4|ipv6 out|in allow|deny|drop KEY=VALUE... */
/* the words of a rule entry, quotes ("name=\"A b\"") kept together and
 * taken off: up to max words into w[max][RP_POLLEN]; their number, -1
 * when a quote is not closed */
int  rp_pol_words(const char *s, char (*w)[RP_POLLEN], int max);
/* the "dev IF" of a route or neighbour entry into buf ("" when none) */
void rp_entry_dev(const char *e, char *buf, size_t size);
int  rp_valid_ports(const char *s);        /* P,P-Q,... (empty: valid) */
int  rp_valid_programs(const char *s);     /* name,name*,... without spaces */

/* Commands that apply the changes to a running stack (RIPTIDE port), one
 * per call of fn. Returns 1 when some changes need a restart of Riptide
 * (interface, address, IPv4/IPv6 on or off, a sysctl set back to its
 * default), else 0. */
int  rp_live_commands(const struct rp_conf *c, void (*fn)(const char *line, void *arg), void *arg);
/* the stack now has c->cur (after rp_live_commands() was sent) */
void rp_conf_applied(struct rp_conf *c);
/* rp_live_commands() would send something or ask for a restart */
int  rp_live_pending(const struct rp_conf *c);

#endif
