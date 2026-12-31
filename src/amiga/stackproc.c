/*
 * Riptide - the Riptide process: configuration, the main loop that runs
 * timers and completed driver I/O under the stack lock, the public
 * "RIPTIDE" port (STATUS/QUIT/RESTART), restarts and shutdown.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "amiga_priv.h"
#include "amiga_defaults.h"
#include "rt/rt_capture.h"
#include "rt/rt_sysctl.h"
#include "rt/rt_rexx.h"

/* ---- ARexx (include/rt/rt_rexx.h). The RexxMsg layout is ARexx's own
 * (rexx/storage.h), written out so both compilers build it the same. A
 * message on the RIPTIDE port is ARexx's when its node is named "REXX". */
struct rt_rexxmsg {
	struct Message rm_Node;
	APTR   rm_TaskBlock;
	APTR   rm_LibBase;
	LONG   rm_Action;
	LONG   rm_Result1;
	LONG   rm_Result2;
	STRPTR rm_Args[16];
	/* (rm_PassPort and the rest are ARexx's, not touched here) */
};
#define RT_RXCODEMASK  0xff000000UL
#define RT_RXCOMM      0x01000000UL
#define RT_RXFF_RESULT 0x00020000UL
#if defined(__VBCC__)
struct RxsLib *RexxSysBase;
#else
struct Library *RexxSysBase;
#endif
static char *rexx_out;
#define REXX_OUTLEN 24576

#define DEFAULT_CONFIG "ENV:Riptide/riptide.conf"
#define DEFAULT_HOSTS  "ENV:Riptide/hosts"

struct amiga_if *amiga_ifs;

static struct MsgPort *pub_port;
static struct MsgPort *tport;
static struct timerequest *treq;
static int timer_pending;
static u32 timer_deadline;
static struct timerequest *ireq;    /* the idle tick, apart from treq */
static int idle_pending;
static int quit_requested;
static u32 seed_saved_ms;          /* when the random seed was last saved */
int amiga_drv_opens;
static char config_path[128];      /* CONFIG=, "" for DEFAULT_CONFIG */
static int start_loglevel;         /* DEBUG= at start-up */
static u32 restarts;
static struct rt_timer lost_timer; /* after a restart: connections left without an address */

/* Long enough for a DHCP lease to come back (with the same address the
 * connections survive the restart), short enough not to leave programs
 * waiting on connections nothing can reach. */
#define RESTART_GRACE_MS 15000u

#define SEED_SAVE_MS (3600u * 1000u)

struct amiga_if *amiga_if_find(const char *name)
{
	struct amiga_if *ai;

	for (ai = amiga_ifs; ai; ai = ai->next)
		if (!strcmp(ai->nif.name, name))
			return ai;
	return NULL;
}

/* "interface NAME delete": take a driver interface out of service at run
 * time. Lock held (dropped while the driver closes). */
int amiga_if_delete(const char *name, char *err, u32 errlen)
{
	struct amiga_if **pp, *ai;

	for (pp = &amiga_ifs; (ai = *pp) != NULL; pp = &ai->next)
		if (!strcmp(ai->nif.name, name))
			break;
	if (!ai) {
		rt_snprintf(err, errlen, rt_netif_find(name) ? "interface %s cannot be removed" :
		            "no interface '%s'", name);
		return rt_netif_find(name) ? -RT_EPERM : -RT_ENXIO;
	}
	*pp = ai->next;
	ai->next = NULL;
	rt_unlock();
	ai->close(ai);             /* removes the netif (routes, ARP, DHCP) */
	rt_lock();
	return 0;
}

/* ---- configuration ---- */

static const char *kv(const char *arg, const char *key)
{
	u32 l = (u32)strlen(key);

	if (!rt_strncasecmp(arg, key, l) && arg[l] == '=')
		return arg + l + 1;
	return NULL;
}

/* Cards riptide.conf turns off ("interface NAME ... disabled"): while the
 * file is read, the lines that name them or their VLANs are skipped. */
#define NDISABLED 8
static char disabled_if[NDISABLED][RT_IFNAMSIZ];

static int is_disabled(const char *name)
{
	int i;

	for (i = 0; i < NDISABLED && disabled_if[i][0]; i++) {
		u32 l = (u32)strlen(disabled_if[i]);
		if (!rt_strncasecmp(name, disabled_if[i], l) && (name[l] == 0 || name[l] == '.'))
			return 1;
	}
	return 0;
}

/* does a config line name a disabled card (as a word, NAME.VLAN or
 * parent=NAME)? */
static int names_disabled(char *line)
{
	char *copy, *argv[24];
	const char *w;
	u32 len = (u32)strlen(line);
	int argc, i, r = 0;

	if (!disabled_if[0][0])
		return 0;
	copy = rt_malloc(len + 1);
	if (!copy)
		return 0;
	memcpy(copy, line, len + 1);
	argc = rt_config_split(copy, argv, 24);
	for (i = 1; i < argc && !r; i++) {
		w = argv[i];
		if (!rt_strncasecmp(w, "parent=", 7))
			w += 7;
		r = is_disabled(w);
	}
	rt_free(copy);
	return r;
}

int amiga_if_disabled(int i, const char **name)
{
	if (i < 0 || i >= NDISABLED || !disabled_if[i][0])
		return 0;
	*name = disabled_if[i];
	return 1;
}

int amiga_config_unknown(int argc, char **argv, char *err, u32 errlen)
{
	int i;

	if (!rt_strcasecmp(argv[0], "interface")) {
		const char *dev = NULL, *mni = NULL, *nd = NULL, *opts = NULL, *v;
		unsigned long unit = 0;
		int mtu = 0, raw = 0, reads = 0, r, ip4 = -1, ip6 = -1, qos = -1;
		long tcpwin = -1;

		if (argc == 3 && (!rt_strcasecmp(argv[2], "delete") || !rt_strcasecmp(argv[2], "del") ||
		                  !rt_strcasecmp(argv[2], "remove")))
			return amiga_if_delete(argv[1], err, errlen);

		if (argc < 3) {
			rt_snprintf(err, errlen, "usage: interface NAME device=DEVICE|netdev=DEVICE|mni=DRIVER [unit=N] [mtu=N] [reads=N] "
			            "[tcpwindow=N] [ipv4=on|off] [ipv6=on|off] [qos=on|off] [raw] [options=TEXT] [disabled]\n"
			            "       interface NAME serial=DEVICE [unit=N] [baud=N] [protocol=ppp|slip|cslip|auto] "
			            "[flow=rtscts|xonxoff|none] [user=NAME password=TEXT] [address=IP] [peer=IP] [mtu=N] "
			            "[vj=on|off] [dns=on|off] [defaultroute=on|off] [cd=on|off]");
			return -RT_EINVAL;
		}
		if (strlen(argv[1]) >= RT_IFNAMSIZ) {
			rt_snprintf(err, errlen, "interface name '%s' too long", argv[1]);
			return -RT_EINVAL;
		}
		/* "interface NAME reads=N" on a running interface */
		if (argc == 3 && (v = kv(argv[2], "reads")) != NULL &&
		    (amiga_if_find(argv[1]) || rt_netif_find(argv[1]))) {
			if (!amiga_if_find(argv[1])) {
				rt_snprintf(err, errlen, "%s: reads= applies to SANA-II interfaces", argv[1]);
				return -RT_EINVAL;
			}
			return sana2_set_reads(amiga_if_find(argv[1]), (int)rt_strtoul(v, NULL, 0), err, errlen);
		}
		if (amiga_if_find(argv[1]) || rt_netif_find(argv[1])) {
			rt_snprintf(err, errlen, "interface %s exists already", argv[1]);
			return -RT_EEXIST;
		}
		/* a serial line: PPP or SLIP, with options of its own */
		for (i = 2; i < argc; i++)
			if (kv(argv[i], "serial")) {
				int r2;
				rt_unlock();
				r2 = serial_open_if(argv[1], argc - 2, argv + 2, err, errlen);
				rt_lock();
				return r2;
			}
		/* a card turned off: remembered, not opened */
		for (i = 2; i < argc; i++)
			if (!rt_strcasecmp(argv[i], "disabled")) {
				int k;
				for (k = 0; k < NDISABLED && disabled_if[k][0] && rt_strcasecmp(disabled_if[k], argv[1]); k++)
					;
				if (k < NDISABLED)
					strcpy(disabled_if[k], argv[1]);
				return 0;
			}
		for (i = 2; i < argc; i++) {
			if ((v = kv(argv[i], "device")) != NULL)
				dev = v;
			else if ((v = kv(argv[i], "mni")) != NULL)
				mni = v;
			else if ((v = kv(argv[i], "netdev")) != NULL)
				nd = v;
			else if ((v = kv(argv[i], "unit")) != NULL)
				unit = rt_strtoul(v, NULL, 0);
			else if ((v = kv(argv[i], "mtu")) != NULL)
				mtu = (int)rt_strtoul(v, NULL, 0);
			else if ((v = kv(argv[i], "reads")) != NULL)
				reads = (int)rt_strtoul(v, NULL, 0);
			else if ((v = kv(argv[i], "tcpwindow")) != NULL) {
				const char *e;
				tcpwin = (long)rt_strtoul(v, &e, 0);
				if (*e || !*v || (tcpwin && tcpwin < 536) || tcpwin > 16L * 1024 * 1024) {
					rt_snprintf(err, errlen, "interface: tcpwindow is 0 or 536..16777216 bytes");
					return -RT_EINVAL;
				}
			} else if ((v = kv(argv[i], "ipv4")) != NULL || (v = kv(argv[i], "ipv6")) != NULL ||
			           (v = kv(argv[i], "qos")) != NULL) {
				int on = !rt_strcasecmp(v, "on") || !strcmp(v, "1") ? 1 :
				         !rt_strcasecmp(v, "off") || !strcmp(v, "0") ? 0 : -1;
				if (on < 0) {
					rt_snprintf(err, errlen, "interface: %.4s= is on or off", argv[i]);
					return -RT_EINVAL;
				}
				if (!rt_strncasecmp(argv[i], "ipv4", 4))
					ip4 = on;
				else if (!rt_strncasecmp(argv[i], "ipv6", 4))
					ip6 = on;
				else
					qos = on;
			} else if ((v = kv(argv[i], "options")) != NULL)
				opts = v;
			else if (!rt_strcasecmp(argv[i], "raw"))
				raw = 1;
			else {
				rt_snprintf(err, errlen, "interface: unknown option '%s'", argv[i]);
				return -RT_EINVAL;
			}
		}
		if ((dev != NULL) + (mni != NULL) + (nd != NULL) != 1) {
			rt_snprintf(err, errlen, "interface: give one of device=, netdev= or mni=");
			return -RT_EINVAL;
		}
		/* The drivers take the lock themselves and may wait for the
		 * device; drop the configuration lock meanwhile. */
		rt_unlock();
		if (dev) {
			r = sana2_open_if(argv[1], dev, (ULONG)unit, mtu, raw, reads, err, errlen);
			/* not SANA-II but netdev (Emu68's genet.device 4.x) */
			if (r == -RT_EPROTOTYPE)
				r = netdev_open_if(argv[1], dev, (ULONG)unit, mtu, err, errlen);
		} else if (nd)
			r = netdev_open_if(argv[1], nd, (ULONG)unit, mtu, err, errlen);
		else
			r = mni_open_if(argv[1], mni, (ULONG)unit, opts, mtu, err, errlen);
		rt_lock();
		if (r == 0 && rt_netif_find(argv[1])) {
			struct rt_netif *nif = rt_netif_find(argv[1]);
			if (tcpwin >= 0)
				nif->tcp_window = (u32)tcpwin;
			if (ip4 >= 0)
				rt_netif_ip4_enable(nif, ip4);
			if (ip6 == 0)
				rt_ip6_ifenable(nif, 0);
			else if (ip6 == 1)
				nif->ip6_disabled = 2;     /* comes up with the interface, whatever "ipv6 off" says */
			if (qos >= 0)
				rt_qos_enable(nif, qos);
		}
		return r;
	}
	if (!rt_strcasecmp(argv[0], "user")) {
		const char *v;
		if (argc < 2) {
			rt_snprintf(err, errlen, "usage: user NAME [uid=N] [gid=N] [home=DIR] [realname=TEXT]");
			return -RT_EINVAL;
		}
		rt_strlcpy(amiga_user_name, argv[1], sizeof(amiga_user_name));
		for (i = 2; i < argc; i++) {
			if ((v = kv(argv[i], "uid")) != NULL)
				amiga_user_uid = (LONG)rt_strtoul(v, NULL, 0);
			else if ((v = kv(argv[i], "gid")) != NULL)
				amiga_user_gid = (LONG)rt_strtoul(v, NULL, 0);
			else if ((v = kv(argv[i], "home")) != NULL)
				rt_strlcpy(amiga_user_home, v, sizeof(amiga_user_home));
			else if ((v = kv(argv[i], "realname")) != NULL)
				rt_strlcpy(amiga_user_realname, v, sizeof(amiga_user_realname));
			else {
				rt_snprintf(err, errlen, "user: unknown option '%s'", argv[i]);
				return -RT_EINVAL;
			}
		}
		return 0;
	}
	if (!rt_strcasecmp(argv[0], "priority")) {
		/* priority N: exec priority of the Riptide process (the config is
		 * always executed by that process) */
		long pri;
		const char *e;

		if (argc != 2) {
			rt_snprintf(err, errlen, "usage: priority N   (-128..127, default %d)", AMIGA_STACK_PRI);
			return -RT_EINVAL;
		}
		pri = argv[1][0] == '-' ? -(long)rt_strtoul(argv[1] + 1, &e, 0) : (long)rt_strtoul(argv[1], &e, 0);
		if (*e || pri < -128 || pri > 127) {
			rt_snprintf(err, errlen, "priority: bad value '%s'", argv[1]);
			return -RT_EINVAL;
		}
		SetTaskPri(FindTask(NULL), pri);
		return 0;
	}
	if (!rt_strcasecmp(argv[0], "compat")) {
		/* compat aliases on|off: publish riptide.library also under the
		 * name of the historical API it implements */
		int on;
		if (argc != 3 || rt_strcasecmp(argv[1], "aliases") ||
		    ((on = !rt_strcasecmp(argv[2], "on")) == 0 && rt_strcasecmp(argv[2], "off"))) {
			rt_snprintf(err, errlen, "usage: compat aliases on|off");
			return -RT_EINVAL;
		}
		return amiga_libs_set_compat(on, err, errlen);
	}
	if (!rt_strcasecmp(argv[0], "loglevel") && argc >= 2) {
		rt_log_level = (int)rt_strtoul(argv[1], NULL, 0);
		return 0;
	}
	rt_snprintf(err, errlen, "unknown keyword '%s'", argv[0]);
	return -RT_EINVAL;
}

/* Read a text file line by line. Returns -1 if it cannot be opened. */
static BPTR open_quiet(const char *path)
{
	struct Process *me = (struct Process *)FindTask(NULL);
	APTR win = me->pr_WindowPtr;
	BPTR fh;

	/* no "Please insert volume ENV:" requester when ENV: is missing */
	me->pr_WindowPtr = (APTR)-1;
	fh = Open((CONST_STRPTR)path, MODE_OLDFILE);
	me->pr_WindowPtr = win;
	return fh;
}

static int for_each_line(const char *path, void (*fn)(char *line, int lineno, const char *path))
{
	BPTR fh = open_quiet(path);
	char *buf, line[256];
	LONG n, i;
	int ll = 0, lineno = 1;

	if (!fh)
		return -1;
	buf = rt_malloc(512);
	if (!buf) {
		Close(fh);
		return -1;
	}
	while ((n = Read(fh, buf, 512)) > 0) {
		for (i = 0; i < n; i++) {
			if (buf[i] == '\n') {
				line[ll] = 0;
				fn(line, lineno++, path);
				ll = 0;
			} else if (buf[i] != '\r' && ll < (int)sizeof(line) - 1) {
				line[ll++] = buf[i];
			}
		}
	}
	if (ll) {
		line[ll] = 0;
		fn(line, lineno, path);
	}
	rt_free(buf);
	Close(fh);
	return 0;
}

static int config_errors;
static char *config_report;        /* a restart: errors also go here */
static u32 config_report_len;

static void report(const char *fmt, const char *path, int lineno, const char *msg)
{
	u32 o;

	amiga_out(fmt, path, lineno, msg);
	if (!config_report)
		return;
	o = (u32)strlen(config_report);
	if (o + 1 < config_report_len)
		rt_snprintf(config_report + o, config_report_len - o, fmt, path, lineno, msg);
}

static void config_line(char *line, int lineno, const char *path)
{
	char err[128];
	int r;

	rt_lock();
	r = names_disabled(line) ? 0 : rt_config_line(line, err, sizeof(err), amiga_config_unknown);
	rt_unlock();
	if (r < 0) {
		config_errors++;
		report("%s:%d: %s\n", path, lineno, err[0] ? err : rt_strerror(-r));
	}
	amiga_log_flush();
}

static void hosts_line(char *line, int lineno, const char *path)
{
	char *argv[8];
	char *hash = strchr(line, '#');
	u32 a;
	int argc, i;

	if (hash)
		*hash = 0;
	argc = rt_config_split(line, argv, 8);
	if (argc < 2)
		return;
	if (rt_parse_ipv4(argv[0], &a) < 0) {
		report("%s:%d: bad address '%s'\n", path, lineno, argv[0]);
		return;
	}
	for (i = 1; i < argc; i++)
		rt_hosts_add(argv[i], a);
}

int amiga_load_config(const char *path)
{
	int explicit_path = path != NULL;

	if (!path)
		path = DEFAULT_CONFIG;
	config_errors = 0;
	memset(disabled_if, 0, sizeof(disabled_if));
	if (for_each_line(path, config_line) < 0) {
		if (explicit_path) {
			amiga_out("Riptide: cannot open %s\n", path);
			return -1;
		}
		amiga_out("Riptide: no %s, only the loopback interface is configured\n", path);
	}
	for_each_line(DEFAULT_HOSTS, hosts_line);
	return config_errors ? -1 : 0;
}

/* ---- status ---- */

static const char *route_proto_name(u32 flags)
{
	if (flags & RT_RTF_CONNECTED)
		return "kernel";
	if (flags & RT_RTF_DYNAMIC)
		return "redirect";
	if (flags & RT_RTF_DHCP)
		return "dhcp";
	return "static";
}

int amiga_status_text(char *buf, u32 len)
{
	struct rt_netif *n;
	struct rt_route *r;
	struct amiga_if *ai;
	u32 o = 0, ns[RT_CTL_MAXNS];
	char a[16], m[16];
	int i, nns;

#define ADD(...) do { if (o + 1 < len) { o += (u32)rt_snprintf(buf + o, len - o, __VA_ARGS__); \
		if (o >= len) o = len - 1; } } while (0)
	rt_lock();
	ADD("Riptide %s, host %s, %d library users\n", RIPTIDE_VERSION_STRING,
	    rt_hostname[0] ? rt_hostname : "(unset)", amiga_libs_users());
	{
		char libs[160];
		amiga_libs_summary(libs, sizeof(libs));
		ADD("Libraries: %s\n", libs);
		rt_arch_describe(libs, sizeof(libs));
		ADD("%s\n", libs);
	}
	{
		/* what a restart must not leak: driver opens and signals */
		ULONG sa = amiga_stack_task ? amiga_stack_task->tc_SigAlloc : 0;
		int nsig = 0;
		for (; sa; sa &= sa - 1)
			nsig++;
		ADD("Drivers open %d, signals %d, restarts %lu\n", amiga_drv_opens, nsig, (unsigned long)restarts);
	}
	for (n = rt_netif_list(); n; n = n->next) {
		struct rt_dhcp_info di;
		char tw[24];
		tw[0] = 0;
		if (n->tcp_window)
			rt_snprintf(tw, sizeof(tw), " tcpwindow %lu", (unsigned long)n->tcp_window);
		ADD("%-6s %s/%s mtu %u%s %s%s in %lu out %lu err %lu/%lu\n",
		    n->name, rt_format_ipv4(n->addr, a), rt_format_ipv4(n->netmask, m),
		    (unsigned)n->mtu, tw, (n->flags & RT_IFF_UP) ? "UP" : "DOWN",
		    (n->flags & RT_IFF_RUNNING) ? ",RUNNING" : "",
		    (unsigned long)n->stats.ipackets, (unsigned long)n->stats.opackets,
		    (unsigned long)n->stats.ierrors, (unsigned long)n->stats.oerrors);
		if (n->nalias || n->ip4_disabled || (n->qos && n->type != RT_IFT_LOOP)) {
			int k;
			ADD("      ");
			if (n->ip4_disabled)
				ADD(" IPv4 off");
			for (k = 0; k < n->nalias; k++)
				ADD(" also %s/%s", rt_format_ipv4(n->alias[k].addr, a),
				    rt_format_ipv4(n->alias[k].netmask, m));
			if (n->qos)
				ADD(" QoS on");
			ADD("\n");
		}
		if (n->vlan_parent) {
			if (n->vlan_pcp_prio)
				ADD("       %s, 802.1Q, priority from the sockets\n", n->descr);
			else
				ADD("       %s, 802.1Q, priority %u\n", n->descr, (unsigned)n->vlan_pcp);
		}
		ai = amiga_if_find(n->name);
		if (ai && ai->status && o + 8 < len) {
			ADD("       ");
			if (o + 1 < len) {
				o += (u32)ai->status(ai, buf + o, len - o);
				if (o >= len)
					o = len - 1;
			}
			ADD("\n");
		}
		if (rt_dhcp_get_info(n, &di) != RT_DHCPS_NONE) {
			ADD("       DHCP %s", rt_ctl_dhcp_state_name(di.state));
			if (di.state >= RT_DHCPS_BOUND)
				ADD(", server %s, lease %lu s left", rt_format_ipv4(di.server, a),
				    (unsigned long)di.left_s);
			if (di.nroutes)
				ADD(", %u classless routes", (unsigned)di.nroutes);
			if (di.ll_addr)
				ADD(", link-local %s", rt_format_ipv4(di.ll_addr, a));
			else if (di.ll_state)
				ADD(", choosing a link-local address");
			ADD("\n");
		}
		{
			struct rt_in6_ifaddr_info ia[6];
			char a6[RT_INET6_ADDRSTRLEN];
			int k, na = rt_in6_addr_list(n, ia, 6);
			for (k = 0; k < na && k < 6; k++) {
				rt_inet6_ntop(&ia[k].addr, a6, sizeof(a6));
				ADD("       inet6 %s/%u%s%s%s\n", a6, (unsigned)ia[k].plen,
				    (ia[k].flags & RT_IN6_IFF_TENTATIVE) ? " tentative" : "",
				    (ia[k].flags & RT_IN6_IFF_DUPLICATED) ? " duplicated" : "",
				    (ia[k].flags & RT_IN6_IFF_TEMPORARY) ? " temporary" : "");
			}
		}
	}
	{
		const char *dn;
		int k;
		for (k = 0; amiga_if_disabled(k, &dn); k++)
			ADD("%-6s disabled in riptide.conf\n", dn);
	}
	{
		char sv[160];
		rt_ntp_status(sv, sizeof(sv));
		if (sv[0])
			ADD("%s\n", sv);
		rt_mdns_status(sv, sizeof(sv));
		ADD("%s\n", sv);
		rt_tcp_mem_status(sv, sizeof(sv));
		ADD("%s", sv);
		rt_tcp_bg_status(sv, sizeof(sv));
		ADD("%s", sv);
	}
	ADD("Routes:\n");
	for (r = rt_route_list(); r; r = r->next) {
		if (r->flags & RT_RTF_PMTU)
			continue;
		if (!r->dst && !r->mask)
			ADD("  default");
		else
			ADD("  %s/%d", rt_format_ipv4(r->dst, a), rt_ctl_prefixlen(r->mask));
		if (r->flags & RT_RTF_GATEWAY)
			ADD(" via %s", rt_format_ipv4(r->gateway, a));
		if (r->flags & RT_RTF_REJECT)
			ADD(" unreachable");
		if (r->netif)
			ADD(" dev %s", r->netif->name);
		ADD(" proto %s", route_proto_name(r->flags));
		if (r->metric)
			ADD(" metric %lu", (unsigned long)r->metric);
		if (r->netif && !(r->netif->flags & RT_IFF_UP))
			ADD(" linkdown");
		ADD("\n");
	}
	nns = rt_dns_get_servers(ns, RT_CTL_MAXNS);
	ADD("DNS:");
	for (i = 0; i < nns && i < RT_CTL_MAXNS; i++)
		ADD(" %s", rt_format_ipv4(ns[i], a));
	{
		rt_in6_addr ns6[6];
		char a6[RT_INET6_ADDRSTRLEN];
		int n6 = rt_dns_get_servers6(ns6, NULL, NULL, 6);
		for (i = 0; i < n6 && i < 6; i++) {
			if (rt_in6_is_v4mapped(&ns6[i]))
				continue;
			ADD(" %s", rt_inet6_ntop(&ns6[i], a6, sizeof(a6)));
			nns++;
		}
	}
	if (!nns)
		ADD(" (no servers)");
	if (rt_dns_search_list()[0])
		ADD(", search %s", rt_dns_search_list());
	else if (rt_domainname[0])
		ADD(", search %s", rt_domainname);
	ADD("\n");
	rt_unlock();
#undef ADD
	buf[o] = 0;
	return (int)o;
}

/* ---- main loop ---- */

static void send_timer(struct timerequest *t, u32 ms)
{
	t->tr_node.io_Command = TR_ADDREQUEST;
	t->tr_time.tv_secs = ms / 1000u;
	t->tr_time.tv_micro = (ms % 1000u) * 1000u;
	SendIO(&t->tr_node);
}

/* The idle tick (lets QUIT re-check users) has a request of its own: on
 * the one request, every delayed ACK timer after an idle spell would
 * abort the 10 s tick (AbortIO + WaitIO + SendIO, half a millisecond on a
 * 68020). Requests that turn out early only cost a spurious wakeup. */
static void arm_timer(u32 ms)
{
	u32 now, deadline;

	if (!treq)
		return;
	if (ms == RT_TIMER_NONE) {
		if (timer_pending || idle_pending)
			return;
		if (ireq) {
			send_timer(ireq, 10000);
			idle_pending = 1;
			return;
		}
		ms = 10000;
	}
	now = rt_now_ms();
	deadline = now + ms;
	if (timer_pending) {
		if ((s32)(deadline - timer_deadline) >= 0)
			return;           /* the pending one fires earlier */
		AbortIO(&treq->tr_node);
		WaitIO(&treq->tr_node);
		timer_pending = 0;
	}
	send_timer(treq, ms);
	timer_pending = 1;
	timer_deadline = deadline;
}

static int try_quit(char *msg, u32 len)
{
	int users = amiga_libs_users();

	if (users == 0 && amiga_libs_remove() == 0) {
		rt_snprintf(msg, len, "Riptide is shutting down.\n");
		quit_requested = 2;
		return 0;
	}
	rt_snprintf(msg, len, "Riptide: the TCP/IP libraries are still open (%d opens); not quitting.\n"
	            "'Riptide RESTART' applies a new configuration without quitting.\n", users ? users : 1);
	return -1;
}

/* Where the reply text of message m goes: the client's buffer (version 2
 * messages, checked to be RAM) or the text field. */
static char *reply_buf(struct RiptideMsg *m, u32 *len)
{
	if (m->msg.mn_Length >= sizeof(*m) && m->reply && m->replysize > 1 &&
	    m->replysize <= 0x1000000UL && TypeOfMem((APTR)m->reply) &&
	    TypeOfMem((APTR)(m->reply + m->replysize - 1))) {
		*len = m->replysize;
		return (char *)m->reply;
	}
	*len = sizeof(m->text);
	return m->text;
}

/* RTCMD_TABLES: the tables numbered in list (decimal, spaces between)
 * into out, each as a number, a length and the dump, 4-byte aligned;
 * returns the bytes used (lock held) */
static u32 read_tables(const char *list, char *out, u32 olen, ULONG *flags)
{
	s32 mib[3];
	u32 used = 0;

	*flags = 0;
	mib[0] = 4;             /* CTL_NET */
	mib[1] = RT_CTL_MIB_RIPTIDE;
	while (*list) {
		const char *e;
		unsigned long w;
		u32 *hd, dl;
		while (*list == ' ')
			list++;
		w = rt_strtoul(list, &e, 10);
		if (e == list)
			break;
		list = e;
		if (used + 8 > olen) {
			*flags = RTMSGF_TRUNCATED;
			break;
		}
		hd = (u32 *)(out + used);
		dl = olen - used - 8;
		mib[2] = (s32)w;
		if (rt_sysctl_bymib(mib, 3, out + used + 8, &dl, NULL, 0) != 0) {
			dl = 0;
			*flags = RTMSGF_TRUNCATED;
		}
		hd[0] = (u32)w;
		hd[1] = dl;
		used += 8 + ((dl + 3u) & ~3u);
		if (used > olen)
			used = olen;
	}
	return used;
}

static int is_rexx(struct Message *m)
{
	const char *n = m->mn_Node.ln_Name;
	return n && n[0] == 'R' && n[1] == 'E' && n[2] == 'X' && n[3] == 'X' && n[4] == 0;
}

/* an ARexx command: answered here, never run as a program or script */
static void handle_rexx(struct rt_rexxmsg *rm)
{
	char line[RT_REXX_MAXCMD + 1];
	int rc = RT_REXX_RC_ERROR, act, r;
	u32 n;

	rm->rm_Result1 = RT_REXX_RC_ERROR;
	rm->rm_Result2 = 0;
	if ((rm->rm_Action & RT_RXCODEMASK) != RT_RXCOMM)
		return;
	if (!rexx_out)
		rexx_out = rt_malloc(REXX_OUTLEN);
	if (!RexxSysBase)
#if defined(__VBCC__)
		RexxSysBase = (struct RxsLib *)OpenLibrary((CONST_STRPTR)"rexxsyslib.library", 36);
#else
		RexxSysBase = OpenLibrary((CONST_STRPTR)"rexxsyslib.library", 36);
#endif
	if (!rexx_out || !RexxSysBase)
		return;
	rt_lock();
	act = rt_rexx_parse((const char *)rm->rm_Args[0], line, sizeof(line), rexx_out, REXX_OUTLEN, &rc);
	switch (act) {
	case RT_REXXA_STATUS:
		rt_unlock();
		amiga_status_text(rexx_out, REXX_OUTLEN);
		rt_lock();
		rc = RT_REXX_RC_OK;
		break;
	case RT_REXXA_QUIT:
		rt_unlock();
		rc = try_quit(rexx_out, REXX_OUTLEN) == 0 ? RT_REXX_RC_OK : RT_REXX_RC_WARN;
		rt_lock();
		break;
	case RT_REXXA_RESTART:
		rt_unlock();
		r = amiga_stack_restart(line, rexx_out, REXX_OUTLEN);
		amiga_log_flush();
		rt_lock();
		rc = r < 0 ? RT_REXX_RC_ERROR : RT_REXX_RC_OK;
		break;
	case RT_REXXA_LINE:
		r = rt_ctl_command(line, rexx_out, REXX_OUTLEN, amiga_config_unknown);
		rc = r < 0 ? RT_REXX_RC_ERROR : RT_REXX_RC_OK;
		break;
	}
	rt_rexx_finish(rc, rexx_out);
	rt_unlock();
	if (act == RT_REXXA_LINE)
		amiga_log_flush();
	/* one line end less, so SAY RESULT prints it as it is */
	n = (u32)strlen(rexx_out);
	if (n && rexx_out[n - 1] == '\n')
		rexx_out[--n] = 0;
	rm->rm_Result1 = rc;
	/* ARexx's rule: a RESULT string only on success, when asked for */
	if (rc == RT_REXX_RC_OK && (rm->rm_Action & RT_RXFF_RESULT))
		rm->rm_Result2 = (LONG)CreateArgstring((CONST_STRPTR)rexx_out, n);
}

static void handle_port(void)
{
	struct RiptideMsg *m;
	char *out;
	u32 olen, used;
	int r;

	while ((m = (struct RiptideMsg *)GetMsg(pub_port)) != NULL) {
		if (is_rexx(&m->msg)) {
			handle_rexx((struct rt_rexxmsg *)m);
			ReplyMsg(&m->msg);
			continue;
		}
		if (m->msg.mn_Length < RIPTIDE_MSG_V1_SIZE) {
			ReplyMsg(&m->msg);
			continue;
		}
		out = reply_buf(m, &olen);
		/* a command without a reply buffer is answered in text, which
		 * holds the command line: RTCMD_COMMAND copies it first */
		if (out != m->text || (m->cmd != RTCMD_COMMAND && m->cmd != RTCMD_RESTART))
			out[0] = 0;
		switch (m->cmd) {
		case RTCMD_STATUS:
			amiga_status_text(out, olen);
			m->result = 0;
			break;
		case RTCMD_QUIT:
			m->result = try_quit(out, olen) == 0 ? 0 : RT_EBUSY;
			break;
		case RTCMD_RESTART: {
			char path[sizeof(config_path)];
			/* the file name is in text, which the reply may overwrite */
			m->text[sizeof(m->text) - 1] = 0;
			rt_strlcpy(path, m->text, sizeof(path));
			out[0] = 0;
			r = amiga_stack_restart(path, out, olen);
			m->result = r < 0 ? -r : 0;
			amiga_log_flush();
			break;
		}
		case RTCMD_COMMAND:
			/* the command line is in text; the reply may overwrite it */
			m->text[sizeof(m->text) - 1] = 0;
			if (out == m->text) {
				char *line = rt_malloc(sizeof(m->text));
				if (!line) {
					m->result = RT_ENOMEM;
					rt_strlcpy(out, "out of memory\n", olen);
					break;
				}
				memcpy(line, m->text, sizeof(m->text));
				rt_lock();
				r = rt_ctl_command(line, out, olen, amiga_config_unknown);
				rt_unlock();
				rt_free(line);
			} else {
				rt_lock();
				r = rt_ctl_command(m->text, out, olen, amiga_config_unknown);
				rt_unlock();
			}
			m->result = r < 0 ? -r : 0;
			amiga_log_flush();
			break;
		case RTCMD_TABLES:
			if (out == m->text) {
				m->result = RT_EINVAL;
				rt_strlcpy(out, "TABLES needs a reply buffer\n", olen);
				break;
			}
			m->text[sizeof(m->text) - 1] = 0;
			rt_lock();
			used = read_tables(m->text, out, olen, &m->flags);
			rt_unlock();
			m->replylen = used;
			m->result = 0;
			ReplyMsg(&m->msg);
			continue;
		default:
			m->result = RT_EINVAL;
			rt_strlcpy(out, "unknown command\n", olen);
		}
		if (m->msg.mn_Length >= sizeof(*m)) {
			used = (u32)strlen(out);
			m->replylen = used;
			m->flags = used + 1 >= olen ? RTMSGF_TRUNCATED : 0;
		}
		ReplyMsg(&m->msg);
	}
}

/* the Amiga defaults (amiga_defaults.h), before the config so it can
 * override them; lock held */
static void apply_defaults(int selftest)
{
	static const char *const amiga_defaults[] = RT_AMIGA_DEFAULTS;
	int i;

	for (i = 0; amiga_defaults[i]; i++) {
		char e[64];
		if (!selftest || !strncmp(amiga_defaults[i], "sysctl ", 7))
			rt_config_line(amiga_defaults[i], e, sizeof(e), NULL);
	}
}

static void lost_timer_fn(void *arg)
{
	int n = rt_tcp_drop_lost();

	if (n)
		rt_log(RT_LOG_INFO, "restart: %d connection%s reset, their address is gone", n, n == 1 ? "" : "s");
}

int amiga_stack_restart(const char *config, char *out, u32 olen)
{
	struct amiga_if *ai, *next, *list;
	struct rt_netif *n;
	const char *path;
	char err[96];
	int nifs = 0, r;
	u32 o;

	if (config && *config) {
		BPTR fh;
		if (strlen(config) >= sizeof(config_path)) {
			rt_snprintf(out, olen, "Riptide: the file name is too long\n");
			return -RT_ENAMETOOLONG;
		}
		/* a file that is not there leaves everything running */
		fh = open_quiet(config);
		if (!fh) {
			rt_snprintf(out, olen, "Riptide: cannot open %s; not restarting.\n", config);
			return -RT_ENOENT;
		}
		Close(fh);
		rt_strlcpy(config_path, config, sizeof(config_path));
	}
	path = config_path[0] ? config_path : NULL;
	amiga_log_line("Riptide: restarting the network");
	amiga_log_flush();
	rt_lock();
	rt_timer_del(&lost_timer);
	list = amiga_ifs;
	amiga_ifs = NULL;
	rt_unlock();
	/* VLANs go with their parent; routes, ARP and DHCP with each interface */
	for (ai = list; ai; ai = next) {
		next = ai->next;
		ai->close(ai);
	}
	rt_lock();
	rt_config_reset();
	amiga_user_reset();
	SetTaskPri(FindTask(NULL), AMIGA_STACK_PRI);
	rt_log_level = start_loglevel;
	if (amiga_libs_set_compat(1, err, sizeof(err)) < 0)
		rt_log(RT_LOG_WARN, "restart: %s", err);
	apply_defaults(0);
	rt_unlock();
	config_report = out;
	config_report_len = olen;
	r = amiga_load_config(path);
	config_report = NULL;
	rt_lock();
	rt_timer_after(&lost_timer, RESTART_GRACE_MS);
	for (n = rt_netif_list(); n; n = n->next)
		if (n->type != RT_IFT_LOOP)
			nifs++;
	rt_unlock();
	amiga_ctx_signal_addrchg();
	restarts++;
	o = (u32)strlen(out);
	if (o + 1 < olen)
		rt_snprintf(out + o, olen - o, "Riptide: restarted (%d interface%s)%s\n", nifs, nifs == 1 ? "" : "s",
		            r < 0 ? ", with the errors above" : "");
	{
		char line[48];
		rt_snprintf(line, sizeof(line), "Riptide: restarted (%d interface%s)", nifs, nifs == 1 ? "" : "s");
		amiga_log_line(line);
	}
	amiga_log_flush();
	return r < 0 ? -RT_EINVAL : 0;
}

int amiga_stack_start(const char *config, int selftest)
{
	int r;

	rt_sock_async_hook = amiga_async_hook;
	amiga_rs_init();
	/* Above ordinary programs (0) so received frames are taken off the
	 * driver promptly; 'priority N' in the config changes it. */
	if (!selftest)
		SetTaskPri(FindTask(NULL), AMIGA_STACK_PRI);
	/* before rt_init() draws the TCP and IP hash keys */
	amiga_random_init(!selftest);
	r = rt_init();
	if (r < 0) {
		amiga_out("Riptide: initialisation failed: %s\n", rt_strerror(-r));
		return -1;
	}
	/* before the configuration brings interfaces up */
	if (!selftest)
		amiga_ipv6_secret();
	rt_lock();
	apply_defaults(selftest);
	rt_unlock();
	/* what a restart reads again */
	if (config)
		rt_strlcpy(config_path, config, sizeof(config_path));
	start_loglevel = rt_log_level;
	rt_timer_init(&lost_timer, lost_timer_fn, NULL);
	if (amiga_load_config(config) < 0 && config)
		return -1;
	if (selftest)
		return 0;
	tport = CreateMsgPort();
	treq = tport ? (struct timerequest *)CreateIORequest(tport, sizeof(*treq)) : NULL;
	if (!treq || OpenDevice((CONST_STRPTR)"timer.device", UNIT_MICROHZ, &treq->tr_node, 0) != 0) {
		amiga_out("Riptide: cannot open timer.device\n");
		if (treq)
			DeleteIORequest((struct IORequest *)treq);
		treq = NULL;
		return -1;
	}
	ireq = (struct timerequest *)CreateIORequest(tport, sizeof(*ireq));
	if (ireq) {
		ireq->tr_node.io_Device = treq->tr_node.io_Device;
		ireq->tr_node.io_Unit = treq->tr_node.io_Unit;
	}
	pub_port = CreateMsgPort();
	if (!pub_port)
		return -1;
	pub_port->mp_Node.ln_Name = (char *)RIPTIDE_PORTNAME;
	pub_port->mp_Node.ln_Pri = 0;
	AddPort(pub_port);
	if (amiga_libs_init() < 0) {
		amiga_out("Riptide: cannot create the libraries\n");
		return -1;
	}
	{
		char libs[160];
		amiga_libs_summary(libs, sizeof(libs));
		amiga_out("Riptide %s running: %s\n", RIPTIDE_VERSION_STRING, libs);
	}
	return 0;
}

/* The CPU meter (net.riptide.status, RiptidePrefs' Status page): while it
 * runs, a vertical blank interrupt server (rt_cpu_vbl in rt_m68k.s) counts
 * 50 or 60 ticks a second and those in which this process was waiting
 * for work. Sampling costs nothing per packet; the server is only in the
 * chain while someone reads the table. */
static struct rt_cpu_samples cpu_samples;
static struct Interrupt cpu_int;
static int cpu_int_in;

static void cpu_meter_follow(int on)
{
	if (on && !cpu_int_in) {
		cpu_samples.task = FindTask(NULL);
		cpu_int.is_Node.ln_Type = NT_INTERRUPT;
		cpu_int.is_Node.ln_Pri = 0;
		cpu_int.is_Node.ln_Name = (char *)"Riptide CPU meter";
		cpu_int.is_Data = &cpu_samples;
		cpu_int.is_Code = rt_cpu_vbl;
		AddIntServer(INTB_VERTB, &cpu_int);
		cpu_int_in = 1;
	} else if (!on && cpu_int_in) {
		RemIntServer(INTB_VERTB, &cpu_int);
		cpu_int_in = 0;
	}
}

void rt_cpu_counts(u32 *now, u32 *idle, u32 *hz)
{
	u8 f = RT_AMIGA_VBLANKFREQ(SysBase);

	*now = cpu_samples.ticks;
	*idle = cpu_samples.waiting;
	*hz = f ? f : 50;
}

void amiga_stack_loop(void)
{
	char msg[128];

	quit_requested = 0;
	seed_saved_ms = rt_now_ms();
	for (;;) {
		struct amiga_if *ai;
		ULONG wait = amiga_kick_mask | SIGBREAKF_CTRL_C | SIGBREAKF_CTRL_F, sigs;
		u32 ms;

		rt_lock();
		RT_PROF_EV(RT_EV_LOOP);
		RT_PROF_ENTER(RT_PROF_STACK);
		/* the frames every driver has for us form one receive batch:
		 * one ACK per connection and one reader wakeup at its end */
		rt_rx_batch_begin();
		for (ai = amiga_ifs; ai; ai = ai->next)
			if (ai->poll)
				ai->poll(ai);
		rt_rx_batch_end();
		ms = rt_stack_poll();
		rt_cpu_meter_poll();
		RT_PROF_EXIT(RT_PROF_STACK);
		rt_unlock();
		cpu_meter_follow(rt_cpu_meter);
		amiga_log_flush();
		if (quit_requested == 2)
			break;
		if (quit_requested == 1 && try_quit(msg, sizeof(msg)) == 0) {
			amiga_out("%s", msg);
			break;
		}
		for (ai = amiga_ifs; ai; ai = ai->next)
			wait |= ai->sigmask;
		if (pub_port)
			wait |= 1UL << pub_port->mp_SigBit;
		if (tport)
			wait |= 1UL << tport->mp_SigBit;
		if (ms == 0) {
			sigs = SetSignal(0, wait) & wait;
		} else {
			u32 t0;
			arm_timer(ms);
			t0 = RT_PROF_T0();
			sigs = Wait(wait);
			RT_PROF_ADD(RT_PROF_IDLE, t0);
		}
		amiga_random_event(sigs);
		if ((u32)(rt_now_ms() - seed_saved_ms) >= SEED_SAVE_MS) {
			seed_saved_ms = rt_now_ms();
			amiga_random_save();
		}
		if (timer_pending && CheckIO(&treq->tr_node)) {
			WaitIO(&treq->tr_node);
			timer_pending = 0;
		}
		if (idle_pending && CheckIO(&ireq->tr_node)) {
			WaitIO(&ireq->tr_node);
			idle_pending = 0;
		}
		if (pub_port && (sigs & (1UL << pub_port->mp_SigBit)))
			handle_port();
		if (sigs & SIGBREAKF_CTRL_C) {
			if (try_quit(msg, sizeof(msg)) == 0) {
				amiga_out("%s", msg);
				break;
			}
			amiga_out("%s", msg);
			/* ask the users to finish (as the historical stack did) and re-check */
			amiga_libs_signal_users(SIGBREAKF_CTRL_C);
			quit_requested = 1;
		}
		if (sigs & SIGBREAKF_CTRL_F) {
			static char status[2048];
			char *p = status, *nl;
			amiga_status_text(status, sizeof(status));
			/* amiga_out() formats at most 255 characters at a time */
			while (*p) {
				nl = strchr(p, '\n');
				if (nl)
					*nl = 0;
				amiga_out("%s\n", p);
				if (!nl)
					break;
				p = nl + 1;
			}
		}
		if (quit_requested == 2)
			break;
	}
	cpu_meter_follow(0);
}

void amiga_stack_stop(void)
{
	struct amiga_if *ai, *next;

	if (pub_port) {
		struct RiptideMsg *m;
		Forbid();
		RemPort(pub_port);
		Permit();
		while ((m = (struct RiptideMsg *)GetMsg(pub_port)) != NULL) {
			if (is_rexx(&m->msg)) {
				((struct rt_rexxmsg *)m)->rm_Result1 = 20;
				((struct rt_rexxmsg *)m)->rm_Result2 = 0;
			} else if (m->msg.mn_Length >= RIPTIDE_MSG_V1_SIZE) {
				m->result = RT_ESHUTDOWN;
				rt_strlcpy(m->text, "Riptide is shutting down.\n", sizeof(m->text));
				if (m->msg.mn_Length >= sizeof(*m)) {
					u32 l;
					char *out = reply_buf(m, &l);
					if (out != m->text)
						rt_strlcpy(out, m->text, l);
					m->replylen = (ULONG)strlen(out);
					m->flags = 0;
				}
			}
			ReplyMsg(&m->msg);
		}
		DeleteMsgPort(pub_port);
		pub_port = NULL;
	}
	if (rexx_out) {
		rt_free(rexx_out);
		rexx_out = NULL;
	}
	if (RexxSysBase) {
		CloseLibrary((struct Library *)RexxSysBase);
		RexxSysBase = NULL;
	}
	rt_lock();
	rt_capture_shutdown();     /* saves to its file= first */
	rt_unlock();
	for (ai = amiga_ifs; ai; ai = next) {
		next = ai->next;
		ai->close(ai);
	}
	amiga_ifs = NULL;
	netdev_cleanup();          /* the signals the backends allocated */
	amiga_random_save();       /* the next start begins from here */
	mni_cleanup();
	if (ireq) {
		if (idle_pending) {
			AbortIO(&ireq->tr_node);
			WaitIO(&ireq->tr_node);
			idle_pending = 0;
		}
		DeleteIORequest((struct IORequest *)ireq);
		ireq = NULL;
	}
	if (treq) {
		if (timer_pending) {
			AbortIO(&treq->tr_node);
			WaitIO(&treq->tr_node);
		}
		CloseDevice(&treq->tr_node);
		DeleteIORequest((struct IORequest *)treq);
		treq = NULL;
	}
	if (tport)
		DeleteMsgPort(tport);
	tport = NULL;
	amiga_log_flush();
}
