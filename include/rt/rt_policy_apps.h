/*
 * Riptide - the security policy's built-in apps: named sets of protocols
 * and ports, like a firewall's predefined service objects. Shared by the
 * stack (src/core/policy.c) and RiptidePrefs (its pick list), so they
 * cannot drift apart. What an Amiga or a Mac on a home or office network
 * talks, by the IANA port numbers. FTP is the control connection only
 * (its data connections come and go on other ports).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_POLICY_APPS_H
#define RT_POLICY_APPS_H

#include "rt_types.h"

#define RT_POL_APPSVCS 8        /* protocol/port ranges in one app */

/* proto: 6 TCP, 17 UDP, 1 ICMP (ICMPv6 too); lo 0: any port */
struct rt_pol_svc { u8 proto; u16 lo, hi; };
struct rt_pol_app {
	char name[16];
	u8 n;
	struct rt_pol_svc s[RT_POL_APPSVCS];
};

#define T_ 6
#define U_ 17
#define I_ 1
static const struct rt_pol_app rt_pol_builtin_apps[] = {
	{ "web", 3, { { T_, 80, 80 }, { T_, 443, 443 }, { U_, 443, 443 } } },
	{ "http", 2, { { T_, 80, 80 }, { T_, 8080, 8080 } } },
	{ "https", 2, { { T_, 443, 443 }, { U_, 443, 443 } } },
	{ "dns", 2, { { U_, 53, 53 }, { T_, 53, 53 } } },
	{ "dns-tls", 1, { { T_, 853, 853 } } },
	{ "ntp", 1, { { U_, 123, 123 } } },
	{ "dhcp", 2, { { U_, 67, 68 }, { U_, 546, 547 } } },
	{ "mdns", 1, { { U_, 5353, 5353 } } },
	{ "ping", 1, { { I_, 0, 0 } } },
	{ "ssh", 1, { { T_, 22, 22 } } },
	{ "telnet", 1, { { T_, 23, 23 } } },
	{ "ftp", 1, { { T_, 21, 21 } } },
	{ "tftp", 1, { { U_, 69, 69 } } },
	{ "mail", 7, { { T_, 25, 25 }, { T_, 465, 465 }, { T_, 587, 587 }, { T_, 110, 110 }, { T_, 995, 995 },
	               { T_, 143, 143 }, { T_, 993, 993 } } },
	{ "smtp", 3, { { T_, 25, 25 }, { T_, 465, 465 }, { T_, 587, 587 } } },
	{ "pop3", 2, { { T_, 110, 110 }, { T_, 995, 995 } } },
	{ "imap", 2, { { T_, 143, 143 }, { T_, 993, 993 } } },
	{ "news", 2, { { T_, 119, 119 }, { T_, 563, 563 } } },
	{ "irc", 2, { { T_, 6667, 6667 }, { T_, 6697, 6697 } } },
	{ "gopher", 1, { { T_, 70, 70 } } },
	{ "gemini", 1, { { T_, 1965, 1965 } } },
	{ "finger", 1, { { T_, 79, 79 } } },
	{ "smb", 3, { { T_, 445, 445 }, { T_, 139, 139 }, { U_, 137, 138 } } },
	{ "nfs", 4, { { T_, 2049, 2049 }, { U_, 2049, 2049 }, { T_, 111, 111 }, { U_, 111, 111 } } },
	{ "printing", 3, { { T_, 515, 515 }, { T_, 631, 631 }, { T_, 9100, 9100 } } },
	{ "vnc", 1, { { T_, 5900, 5909 } } },
	{ "rsync", 1, { { T_, 873, 873 } } },
	{ "git", 1, { { T_, 9418, 9418 } } },
	{ "syslog", 1, { { U_, 514, 514 } } },
	{ "snmp", 1, { { U_, 161, 162 } } },
};
#undef T_
#undef U_
#undef I_
#define RT_POL_NBUILTIN ((int)(sizeof(rt_pol_builtin_apps) / sizeof(rt_pol_builtin_apps[0])))

#endif
