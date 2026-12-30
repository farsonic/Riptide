/*
 * Riptide - unit tests of the ARexx commands (src/core/rexx.c): the three
 * modes, what read-only lets through and what it refuses, that ARexx can't
 * change its own setting, length and control character limits, the
 * queries (VERSION, ONLINE, GETHOSTNAME, GETADDRESS) and that the lines it
 * hands on run as the Riptide command's do.
 * Single threaded, no stack thread.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rt/riptide.h"
#include "rt/rt_host.h"
#include "rt/rt_rexx.h"
#include "rt/rt_version.h"
#include "../src/core/infra.h"

#include "t_infra_stubs.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static u32 ip4(int a, int b, int c, int d) { return rt_htonl(((u32)a << 24) | ((u32)b << 16) | ((u32)c << 8) | (u32)d); }

static int fake_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	rt_buf_free(b);
	return 0;
}

static struct rt_netif eth0;
static char line[1024], out[4096];
static int rc;

static int rx(const char *cmd)
{
	return rt_rexx_parse(cmd, line, sizeof(line), out, sizeof(out), &rc);
}

/* the action for cmd is a configuration line to run */
static int passes(const char *cmd)
{
	return rx(cmd) == RT_REXXA_LINE;
}

static int refused(const char *cmd)
{
	return rx(cmd) == RT_REXXA_DONE && rc == RT_REXX_RC_ERROR;
}

static void conf(const char *l)
{
	char err[256];
	CHECK(rt_config_line(l, err, sizeof(err), NULL) == 0);
}

static void test_modes(void)
{
	char err[256];

	/* read-only by default, and after a reset */
	CHECK(rt_rexx_mode == RT_REXX_READONLY);
	conf("arexx on");
	CHECK(rt_rexx_mode == RT_REXX_ON);
	rt_config_reset();
	CHECK(rt_rexx_mode == RT_REXX_READONLY);
	CHECK(rt_config_line("arexx sometimes", err, sizeof(err), NULL) < 0);
	CHECK(rt_config_line("arexx", err, sizeof(err), NULL) == 0 && strstr(err, "readonly"));

	/* off: everything refused, even VERSION */
	conf("arexx off");
	CHECK(refused("VERSION"));
	CHECK(strstr(out, "off") != NULL);
	CHECK(refused("STATUS"));
	conf("arexx readonly");

	/* ARexx may ask, never change it */
	CHECK(rx("AREXX") == RT_REXXA_DONE && rc == 0 && !strcmp(out, "readonly"));
	CHECK(refused("AREXX ON"));
	CHECK(rt_rexx_mode == RT_REXX_READONLY);
	conf("arexx on");
	CHECK(refused("arexx off"));
	CHECK(refused("Arexx readonly"));
	CHECK(rt_rexx_mode == RT_REXX_ON);
	conf("arexx readonly");
}

static void test_readonly(void)
{
	/* queries pass, in any case */
	CHECK(rx("status") == RT_REXXA_STATUS);
	CHECK(passes("POLICY"));
	CHECK(passes("policy status"));
	CHECK(passes("POLICY LOG"));
	CHECK(passes("POLICY LOG 20"));
	CHECK(passes("POLICY SESSIONS"));
	CHECK(passes("POLICY SESSIONS proto=tcp sort=bytes limit=5"));
	CHECK(passes("POLICY TEST out AmiFTP 192.0.2.7 21/tcp"));
	CHECK(passes("POLICY APPS"));
	CHECK(passes("POLICY REPORT"));
	CHECK(passes("NTP"));
	CHECK(passes("NTP STATUS"));
	CHECK(passes("DNS STATUS"));
	CHECK(passes("MDNS"));
	CHECK(passes("TIMEZONE"));
	CHECK(passes("BACKGROUND"));
	CHECK(passes("ZONE"));
	CHECK(passes("CAPTURE STATUS"));
	CHECK(passes("PROFILE SHOW"));
	CHECK(passes("DEBUG STATUS"));
	CHECK(passes("SYSCTL kern.hostname"));
	/* the verb goes on in lower case, the rest as written */
	CHECK(passes("POLICY SESSIONS host=*.Aminet.net") && !strcmp(line, "policy SESSIONS host=*.Aminet.net"));

	/* changes are refused, before the parser sees them */
	CHECK(refused("POLICY OFF"));
	CHECK(refused("policy flush"));
	CHECK(refused("POLICY ipv4 in default allow"));
	CHECK(refused("POLICY LOG CLEAR"));
	CHECK(refused("POLICY ZERO"));
	CHECK(refused("POLICY SESSIONS CLEAR ALL"));
	CHECK(refused("POLICY SESSIONS proto=tcp clear"));
	CHECK(refused("POLICY DNSLOG OFF"));
	CHECK(refused("POLICY LOGFILE RAM:x"));
	CHECK(refused("POLICY LOG SAVE RAM:x"));
	CHECK(refused("POLICY REPORT x"));
	CHECK(refused("ZONE Lab eth0"));
	CHECK(refused("ZONE Lab"));
	CHECK(refused("NTP SYNC"));
	CHECK(refused("NTP OFF"));
	CHECK(refused("DNS FLUSH"));
	CHECK(refused("MDNS OFF"));
	CHECK(refused("TIMEZONE +10:00"));
	CHECK(refused("BACKGROUND CLEAR"));
	CHECK(refused("CAPTURE START"));
	CHECK(refused("CAPTURE SAVE RAM:x.pcap"));
	CHECK(refused("DEBUG DUMP RAM:x"));
	CHECK(refused("PROFILE START"));
	CHECK(refused("SYSCTL kern.hostname=x"));
	CHECK(refused("SYSCTL kern.hostname x"));
	CHECK(refused("ifconfig eth0 down"));
	CHECK(refused("route add default 10.0.0.1"));
	CHECK(refused("hostname evil"));
	CHECK(refused("nameserver 203.0.113.53"));
	CHECK(refused("QUIT"));
	CHECK(refused("RESTART"));
	CHECK(refused("RESTART RAM:other.conf"));
	CHECK(strstr(out, "read only") != NULL);
	/* nothing changed */
	CHECK(rt_hostname[0] == 0 || strcmp(rt_hostname, "evil") != 0);
}

static void test_on(void)
{
	char reply[2048];

	conf("arexx on");
	CHECK(passes("POLICY OFF"));
	CHECK(passes("hostname amiga1200") && !strcmp(line, "hostname amiga1200"));
	/* it runs as the Riptide command's line does */
	CHECK(rt_ctl_command(line, reply, sizeof(reply), NULL) == 0);
	CHECK(!strcmp(rt_hostname, "amiga1200"));
	CHECK(rx("QUIT") == RT_REXXA_QUIT);
	CHECK(refused("QUIT NOW"));
	CHECK(rx("RESTART") == RT_REXXA_RESTART && line[0] == 0);
	CHECK(rx("RESTART \"RAM:my riptide.conf\"") == RT_REXXA_RESTART && !strcmp(line, "RAM:my riptide.conf"));
	CHECK(refused("RESTART a b"));
	conf("arexx readonly");
}

static void test_limits(void)
{
	char big[RT_REXX_MAXCMD + 50];

	CHECK(refused(""));
	CHECK(refused("   "));
	CHECK(refused(NULL));
	memset(big, 'a', sizeof(big) - 1);
	big[sizeof(big) - 1] = 0;
	CHECK(refused(big));
	CHECK(strstr(out, "too long") != NULL);
	/* exactly the limit is fine (an unknown verb, so refused as a change) */
	big[RT_REXX_MAXCMD] = 0;
	CHECK(rx(big) == RT_REXXA_DONE && strstr(out, "read only"));
	/* no control characters: a second line can't be smuggled in */
	CHECK(refused("POLICY\nPOLICY OFF"));
	CHECK(strstr(out, "control") != NULL);
	CHECK(refused("POLICY\rOFF"));
	CHECK(refused("POLICY \x1b[0m"));
	/* trailing blanks and a line end are fine */
	CHECK(passes("POLICY STATUS  \n"));
	/* a small line buffer is never overrun */
	CHECK(rt_rexx_parse("POLICY STATUS", line, 8, out, sizeof(out), &rc) == RT_REXXA_DONE && rc == RT_REXX_RC_ERROR);
	/* nor a small answer buffer */
	CHECK(rt_rexx_parse("HELP", line, sizeof(line), out, 16, &rc) == RT_REXXA_DONE && strlen(out) == 15);
}

static void test_queries(void)
{
	char want[64];

	CHECK(rx("VERSION") == RT_REXXA_DONE && rc == 0);
	snprintf(want, sizeof(want), "Riptide %s (%s)", RIPTIDE_VERSION_STRING, RIPTIDE_DATE);
	CHECK(!strcmp(out, want));
	CHECK(rx("help") == RT_REXXA_DONE && strstr(out, "GETADDRESS"));
	/* LASTERROR: why the last failure failed (the glue reports each) */
	CHECK(refused("POLICY OFF"));
	rt_rexx_finish(rc, out);
	CHECK(rx("LASTERROR") == RT_REXXA_DONE && rc == 0 && strstr(out, "read only"));
	rt_rexx_finish(RT_REXX_RC_ERROR, "ifconfig: no interface 'x'\n");
	CHECK(rx("LASTERROR") == RT_REXXA_DONE && !strcmp(out, "ifconfig: no interface 'x'"));
	rt_rexx_finish(RT_REXX_RC_OK, "fine");
	CHECK(rx("LASTERROR") == RT_REXXA_DONE && !strcmp(out, "ifconfig: no interface 'x'"));
	CHECK(rx("GETHOSTNAME") == RT_REXXA_DONE && !strcmp(out, "amiga1200"));
	CHECK(rx("GETADDRESS") == RT_REXXA_DONE && rc == 0 && !strcmp(out, "192.168.1.10"));
	CHECK(rx("GETADDRESS eth0") == RT_REXXA_DONE && rc == 0 && !strcmp(out, "192.168.1.10"));
	CHECK(rx("GETADDRESS eth0 IPV6") == RT_REXXA_DONE && rc == RT_REXX_RC_WARN && out[0] == 0);
	CHECK(refused("GETADDRESS nosuch0"));
	CHECK(refused("GETADDRESS eth0 eth1"));
	/* no default route yet: not online */
	CHECK(rx("ONLINE") == RT_REXXA_DONE && !strcmp(out, "0"));
	conf("route add default 192.168.1.1");
	CHECK(rx("ONLINE") == RT_REXXA_DONE && !strcmp(out, "1"));
}

int main(void)
{
	CHECK(rt_init() == 0);
	memset(&eth0, 0, sizeof(eth0));
	rt_strlcpy(eth0.name, "eth0", sizeof(eth0.name));
	eth0.type = RT_IFT_ETHER;
	eth0.hwlen = 6;
	eth0.hwaddr[0] = 2;
	eth0.flags = RT_IFF_BROADCAST | RT_IFF_MULTICAST;
	eth0.mtu = 1500;
	eth0.link_output = fake_output;
	rt_lock();
	CHECK(rt_netif_add(&eth0) == 0);
	CHECK(rt_netif_set_addr(&eth0, ip4(192, 168, 1, 10), ip4(255, 255, 255, 0), 0) == 0);
	rt_netif_up(&eth0);
	test_modes();
	test_readonly();
	test_on();
	test_limits();
	test_queries();
	rt_unlock();
	printf("t_rexx_unit: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
