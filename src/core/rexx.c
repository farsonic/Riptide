/*
 * Riptide - the ARexx commands (see include/rt/rt_rexx.h).
 *
 * A command is either answered here (VERSION, HELP, ONLINE, GETHOSTNAME,
 * GETADDRESS, AREXX), handed back to the glue (STATUS, QUIT, RESTART) or
 * turned into a configuration line for rt_ctl_command(), as the Riptide
 * command does. In read-only mode only the queries listed in readonly_ok()
 * pass; everything else is refused before it reaches the parser.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rt/riptide.h"
#include "rt/rt_rexx.h"
#include "rt/rt_netif.h"
#include "rt/rt_ip.h"
#include "rt/rt_ip6.h"
#include "rt/rt_version.h"
#include <string.h>

int rt_rexx_mode = RT_REXX_READONLY;
static char last_error[256];

void rt_rexx_finish(int rc, const char *out)
{
	u32 n;

	if (rc == RT_REXX_RC_OK)
		return;
	rt_strlcpy(last_error, out && out[0] ? out : "failed", sizeof(last_error));
	n = (u32)strlen(last_error);
	if (n && last_error[n - 1] == '\n')
		last_error[n - 1] = 0;
}

void rt_rexx_reset(void)
{
	rt_rexx_mode = RT_REXX_READONLY;
	last_error[0] = 0;
}

static const char *const mode_names[] = { "off", "readonly", "on" };

int rt_rexx_command(int argc, char **argv, char *err, u32 errlen)
{
	int i;

	if (argc == 1) {
		rt_snprintf(err, errlen, "arexx %s\n", mode_names[rt_rexx_mode]);
		return 0;
	}
	if (argc == 2)
		for (i = 0; i < 3; i++)
			if (!rt_strcasecmp(argv[1], mode_names[i])) {
				rt_rexx_mode = i;
				return 0;
			}
	rt_snprintf(err, errlen, "usage: arexx on|readonly|off\n");
	return -RT_EINVAL;
}

static const char help_text[] =
	"Riptide's ARexx port (ADDRESS RIPTIDE, OPTIONS RESULTS for answers):\n"
	"  VERSION                      Riptide's version\n"
	"  STATUS                       interfaces, addresses, routes, DNS\n"
	"  ONLINE                       1 when there's a route off this network\n"
	"  GETHOSTNAME                  the host name\n"
	"  GETADDRESS [IF] [IPV6]       an address (the first interface's without IF)\n"
	"  AREXX                        what ARexx may do: on, readonly or off\n"
	"  LASTERROR                    why the last command failed (RC 10 has no RESULT)\n"
	"  POLICY [STATUS|LOG [N]|SESSIONS [filters]|TEST ...|APPS]\n"
	"  NTP | DNS | MDNS | TIMEZONE | BACKGROUND | ZONE   (their status)\n"
	"  SYSCTL NAME                  a variable's value\n"
	"  CAPTURE STATUS, PROFILE SHOW, DEBUG STATUS|SHOW|CATEGORIES\n"
	"With 'arexx on' in riptide.conf, also every Riptide command and\n"
	"riptide.conf line (POLICY ON, IFCONFIG ..., ROUTE ...), QUIT and\n"
	"RESTART [file]. RC is 0, 5 (a warning) or 10 (refused or failed).\n";

static int is_number(const char *s)
{
	if (!*s)
		return 0;
	for (; *s; s++)
		if (*s < '0' || *s > '9')
			return 0;
	return 1;
}

static int is(const char *a, const char *b)
{
	return !rt_strcasecmp(a, b);
}

/* what read-only mode lets through: argv[0] is lower case */
static int readonly_ok(int argc, char **argv)
{
	const char *v = argv[0];
	int i;

	if (!strcmp(v, "policy")) {
		if (argc == 1 || is(argv[1], "status") || is(argv[1], "apps") || is(argv[1], "test") ||
		    (argc == 2 && is(argv[1], "report")))
			return 1;
		if (is(argv[1], "log"))
			return argc == 2 || (argc == 3 && is_number(argv[2]));
		if (is(argv[1], "sessions")) {
			for (i = 2; i < argc; i++)
				if (is(argv[i], "clear"))
					return 0;
			return 1;
		}
		return 0;
	}
	if (!strcmp(v, "ntp") || !strcmp(v, "dns") || !strcmp(v, "mdns"))
		return argc == 1 || (argc == 2 && is(argv[1], "status"));
	if (!strcmp(v, "timezone") || !strcmp(v, "background") || !strcmp(v, "zone"))
		return argc == 1;
	if (!strcmp(v, "capture"))
		return argc == 2 && is(argv[1], "status");
	if (!strcmp(v, "profile"))
		return argc == 2 && is(argv[1], "show");
	if (!strcmp(v, "debug"))
		return argc == 2 && (is(argv[1], "status") || is(argv[1], "show") || is(argv[1], "categories"));
	if (!strcmp(v, "sysctl"))
		return argc == 2 && !strchr(argv[1], '=');
	return 0;
}

static void ip4_text(u32 a, char *buf, u32 len)
{
	const u8 *b = (const u8 *)&a;
	rt_snprintf(buf, len, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

/* GETADDRESS [IF] [IPV6] */
static int get_address(int argc, char **argv, char *out, u32 outlen)
{
	const char *ifname = NULL;
	struct rt_in6_ifaddr_info a6[16];
	struct rt_netif *nif;
	int v6 = 0, i, n;

	for (i = 1; i < argc; i++) {
		if (is(argv[i], "ipv6") || is(argv[i], "6"))
			v6 = 1;
		else if (is(argv[i], "ipv4") || is(argv[i], "4"))
			v6 = 0;
		else if (!ifname)
			ifname = argv[i];
		else
			return -1;
	}
	for (nif = rt_netif_list(); nif; nif = nif->next) {
		if (ifname ? strcmp(nif->name, ifname) != 0 : (nif->flags & RT_IFF_LOOPBACK) || !(nif->flags & RT_IFF_UP))
			continue;
		if (!v6) {
			if (nif->addr) {
				ip4_text(nif->addr, out, outlen);
				return 0;
			}
		} else {
			n = rt_in6_addr_list(nif, a6, 16);
			if (n > 16)
				n = 16;
			for (i = 0; i < n; i++)
				if (a6[i].scope == RT_IN6_SCOPE_GLOBAL && !(a6[i].flags & RT_IN6_IFF_TENTATIVE)) {
					rt_inet6_ntop(&a6[i].addr, out, outlen);
					return 0;
				}
		}
		if (ifname)
			break;
	}
	out[0] = 0;
	return ifname && !nif ? -1 : 1;
}

/* a route to somewhere off this network: TEST-NET-1, only looked up */
static int online(void)
{
	struct rt_in6_ifaddr_info a6[16];
	struct rt_nexthop nh;
	int i, n;

	if (rt_ip_route(rt_htonl(0xc0000201u), &nh) == 0)
		return 1;
	n = rt_in6_addr_list(NULL, a6, 16);
	if (n > 16)
		n = 16;
	for (i = 0; i < n; i++)
		if (a6[i].scope == RT_IN6_SCOPE_GLOBAL && !(a6[i].flags & RT_IN6_IFF_TENTATIVE))
			return 1;
	return 0;
}

static int done(char *out, u32 outlen, int *rc, int code, const char *text)
{
	rt_strlcpy(out, text, outlen);
	*rc = code;
	return RT_REXXA_DONE;
}

int rt_rexx_parse(const char *cmd, char *line, u32 linelen, char *out, u32 outlen, int *rc)
{
	char copy[RT_REXX_MAXCMD + 1];
	char *argv[24];
	const char *s;
	u32 n, i;
	int argc, r;

	out[0] = 0;
	line[0] = 0;
	*rc = RT_REXX_RC_OK;
	if (rt_rexx_mode == RT_REXX_OFF)
		return done(out, outlen, rc, RT_REXX_RC_ERROR, "ARexx is off (arexx in riptide.conf)");
	if (!cmd)
		return done(out, outlen, rc, RT_REXX_RC_ERROR, "no command");
	while (*cmd == ' ' || *cmd == '\t')
		cmd++;
	n = (u32)strlen(cmd);
	while (n && (cmd[n - 1] == ' ' || cmd[n - 1] == '\t' || cmd[n - 1] == '\n' || cmd[n - 1] == '\r'))
		n--;
	if (!n)
		return done(out, outlen, rc, RT_REXX_RC_ERROR, "no command");
	if (n > RT_REXX_MAXCMD || n >= linelen)
		return done(out, outlen, rc, RT_REXX_RC_ERROR, "command too long");
	for (i = 0; i < n; i++)
		if ((u8)cmd[i] < 32 && cmd[i] != '\t')
			return done(out, outlen, rc, RT_REXX_RC_ERROR, "control characters in the command");
	memcpy(copy, cmd, n);
	copy[n] = 0;
	/* the verb in lower case, as the configuration language has it */
	for (i = 0; i < n && copy[i] != ' ' && copy[i] != '\t'; i++)
		if (copy[i] >= 'A' && copy[i] <= 'Z')
			copy[i] = (char)(copy[i] | 0x20);
	memcpy(line, copy, n + 1);
	argc = rt_config_split(copy, argv, 24);
	if (argc <= 0)
		return done(out, outlen, rc, RT_REXX_RC_ERROR, "no command");
	s = argv[0];

	if (!strcmp(s, "version")) {
		rt_snprintf(out, outlen, "Riptide %s (%s)", RIPTIDE_VERSION_STRING, RIPTIDE_DATE);
		return RT_REXXA_DONE;
	}
	if (!strcmp(s, "help") || !strcmp(s, "?"))
		return done(out, outlen, rc, RT_REXX_RC_OK, help_text);
	if (!strcmp(s, "lasterror"))
		return done(out, outlen, rc, RT_REXX_RC_OK, last_error);
	if (!strcmp(s, "online"))
		return done(out, outlen, rc, RT_REXX_RC_OK, online() ? "1" : "0");
	if (!strcmp(s, "gethostname"))
		return done(out, outlen, rc, RT_REXX_RC_OK, rt_hostname);
	if (!strcmp(s, "getaddress")) {
		r = get_address(argc, argv, out, outlen);
		if (r < 0)
			return done(out, outlen, rc, RT_REXX_RC_ERROR, "usage: GETADDRESS [IF] [IPV6] (no such interface?)");
		*rc = r ? RT_REXX_RC_WARN : RT_REXX_RC_OK;
		return RT_REXXA_DONE;
	}
	if (!strcmp(s, "arexx")) {
		/* scripts may ask, never change it */
		if (argc > 1)
			return done(out, outlen, rc, RT_REXX_RC_ERROR,
			            "the ARexx setting can't be changed from ARexx (riptide.conf or the Riptide command)");
		return done(out, outlen, rc, RT_REXX_RC_OK, mode_names[rt_rexx_mode]);
	}
	if (!strcmp(s, "status") && argc == 1)
		return RT_REXXA_STATUS;
	if (rt_rexx_mode != RT_REXX_ON && ((!strcmp(s, "quit") || !strcmp(s, "restart")) || !readonly_ok(argc, argv)))
		return done(out, outlen, rc, RT_REXX_RC_ERROR,
		            "refused: ARexx is read only here ('arexx on' in riptide.conf allows changes)");
	if (!strcmp(s, "quit"))
		return argc == 1 ? RT_REXXA_QUIT : done(out, outlen, rc, RT_REXX_RC_ERROR, "usage: QUIT");
	if (!strcmp(s, "restart")) {
		if (argc > 2)
			return done(out, outlen, rc, RT_REXX_RC_ERROR, "usage: RESTART [file]");
		rt_strlcpy(line, argc == 2 ? argv[1] : "", linelen);
		return RT_REXXA_RESTART;
	}
	return RT_REXXA_LINE;
}
