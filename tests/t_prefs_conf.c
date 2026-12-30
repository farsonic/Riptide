/*
 * Riptide - RiptidePrefs' riptide.conf model (src/amiga/prefs/conf_edit.c):
 * byte-exact round trips (comments, unknown lines, CRLF, no final line
 * end), parsing, edits that touch only the lines of the changed settings
 * (keeping trailing comments), DHCP <-> static, the "other lines" list,
 * validation and the commands for the running stack; the Phase 3 settings
 * (ipv4, qos, sysctl table, extra addresses, QoS rules) and VLANs; the
 * editors' settings table (src/amiga/prefs/prefs_fields.c) and the defaults
 * its help shows, against the core's values (src/amiga/amiga_defaults.h).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/amiga/prefs/conf_edit.c"
#include "../src/amiga/prefs/prefs_fields.c"
#include "../src/amiga/amiga_defaults.h"
#include "rt/riptide.h"
#include "rt/rt_sysctl.h"
#include "rt/rt_qos.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

void *rp_alloc(size_t n) { return malloc(n); }
void rp_free(void *p) { free(p); }

static char *text_of(struct rp_conf *c)
{
	size_t len;
	char *t = rp_conf_text(c, &len);
	CHECK(t != NULL && strlen(t) == len);
	return t;
}

static void roundtrip(const char *name, const char *in)
{
	struct rp_conf c;
	char *t;

	CHECK(rp_conf_load(&c, in, strlen(in)) == 0);
	CHECK(!rp_conf_changed(&c));
	t = text_of(&c);
	if (strcmp(t, in)) {
		fprintf(stderr, "FAIL round trip %s:\n--- in\n%s\n--- out\n%s\n", name, in, t);
		failures++;
	}
	checks++;
	free(t);
	rp_conf_free(&c);
}

/* the installer's configuration (DHCP) */
static const char *inst_dhcp =
	"# Riptide configuration, written by Install_Riptide 0.12.\n"
	"# Riptide reads ENV:Riptide/riptide.conf; keep this copy in\n"
	"# ENVARC:Riptide/.\n"
	"\n"
	"hostname amiga\n"
	"#domain  lan\n"
	"\n"
	"# FS-UAE needs uae_sana2 = 1 and network_card = a2065.\n"
	"interface eth0 device=uaenet.device unit=0 mtu=1500 tcpwindow=1440\n"
	"\n"
	"# 1) DHCP.\n"
	"dhcp eth0\n"
	"\n"
	"# 2) Static.\n"
	"#ifconfig  eth0 10.0.2.15/24 up\n"
	"#route     add default 10.0.2.2\n"
	"#nameserver 10.0.2.3\n"
	"\n"
	"host amiga 127.0.0.1\n"
	"loglevel 1\n";

static const char *static_conf =
	"hostname   a1200   # the name\n"
	"domain lan\n"
	"interface eth0 device=\"Networks/my card.device\" unit=1 reads=64 options=\"x y\"\n"
	"ifconfig eth0 192.168.1.20 netmask 255.255.255.0 up\n"
	"route add default via 192.168.1.1\n"
	"nameserver 192.168.1.1\n"
	"nameserver add 1.1.1.1\n"
	"sysctl net.inet.tcp.delack_segs=1\n"
	"sysctl net.inet.tcp.sack 1\n"
	"ntp pool.ntp.org time.cloudflare.com\n"
	"mdns on\n";

static void test_roundtrips(void)
{
	roundtrip("empty", "");
	roundtrip("installer", inst_dhcp);
	roundtrip("static", static_conf);
	roundtrip("no final newline", "hostname a\ndhcp eth0");
	roundtrip("crlf", "hostname a\r\ninterface eth0 device=uaenet.device unit=0\r\ndhcp eth0\r\n");
	roundtrip("blank lines only", "\n\n\n");
	roundtrip("odd", "  # x\n\tinterface   eth0   device=a.device  unit=0  \nweird \"unterminated\n;semi\n");
}

static void test_parse(void)
{
	struct rp_conf c;

	CHECK(rp_conf_load(&c, inst_dhcp, strlen(inst_dhcp)) == 0);
	CHECK(!strcmp(c.cur.hostname, "amiga") && !c.cur.domain[0]);
	CHECK(!strcmp(c.cur.ifc[0].ifname, "eth0") && !strcmp(c.cur.ifc[0].device, "uaenet.device"));
	CHECK(c.cur.ifc[0].unit == 0 && c.cur.ifc[0].mtu == 1500 && c.cur.ifc[0].tcpwindow == 1440 && c.cur.ifc[0].reads == RP_UNSET);
	CHECK(c.cur.ifc[0].dhcp == 1 && c.l_dhcp[0] && !c.l_ifconfig[0]);
	CHECK(c.cur.ipv6 == 1 && c.cur.ntp == 0 && c.cur.mdns == -1);
	CHECK(rp_other_count(&c) == 1);
	CHECK(!strcmp(rp_other_get(&c, 0), "loglevel 1"));
	CHECK(rp_list_count(&c, RP_LIST_HOST) == 1 && !strcmp(rp_list_get(&c, RP_LIST_HOST, 0), "amiga 127.0.0.1"));
	rp_conf_free(&c);

	CHECK(rp_conf_load(&c, static_conf, strlen(static_conf)) == 0);
	CHECK(!strcmp(c.cur.hostname, "a1200") && !strcmp(c.cur.domain, "lan"));
	CHECK(!strcmp(c.cur.ifc[0].device, "Networks/my card.device") && c.cur.ifc[0].unit == 1 && c.cur.ifc[0].reads == 64);
	CHECK(!strcmp(c.cur.ifc[0].ifextra, "options=\"x y\""));
	CHECK(c.cur.ifc[0].dhcp == 0 && !strcmp(c.cur.ifc[0].addr, "192.168.1.20") && !strcmp(c.cur.ifc[0].netmask, "255.255.255.0"));
	CHECK(!strcmp(c.cur.ifc[0].gateway, "192.168.1.1"));
	CHECK(!strcmp(c.cur.dns[0], "192.168.1.1") && !strcmp(c.cur.dns[1], "1.1.1.1") && !c.cur.dns[2][0]);
	CHECK(c.cur.delack_segs == 1 && c.cur.quickack == RP_UNSET);
	CHECK(c.cur.ntp == 1 && !strcmp(c.cur.ntp_servers, "pool.ntp.org time.cloudflare.com"));
	CHECK(c.cur.mdns == 1);
	CHECK(rp_other_count(&c) == 1 && !strcmp(rp_other_get(&c, 0), "sysctl net.inet.tcp.sack 1"));
	rp_conf_free(&c);
}

static char *edit(const char *in, void (*fn)(struct rp_model *m))
{
	struct rp_conf c;
	char *t, *t2;

	if (rp_conf_load(&c, in, strlen(in)) != 0)
		return NULL;
	fn(&c.cur);
	t = text_of(&c);
	t2 = text_of(&c);           /* idempotent */
	CHECK(!strcmp(t, t2));
	free(t2);
	rp_conf_free(&c);
	return t;
}

static void e_host(struct rp_model *m) { strcpy(m->hostname, "amy"); }
static void e_domain(struct rp_model *m) { strcpy(m->domain, "home.arpa"); }
static void e_static(struct rp_model *m)
{
	m->ifc[0].dhcp = 0;
	strcpy(m->ifc[0].addr, "192.168.0.50/24");
	strcpy(m->ifc[0].gateway, "192.168.0.1");
	strcpy(m->dns[0], "192.168.0.1");
}
static void e_dhcp(struct rp_model *m) { m->ifc[0].dhcp = 1; }
static void e_tcpwin_off(struct rp_model *m) { m->ifc[0].tcpwindow = RP_UNSET; m->ifc[0].unit = 2; }
static void e_dns(struct rp_model *m) { strcpy(m->dns[1], ""); strcpy(m->dns[2], "9.9.9.9"); }
static void e_time(struct rp_model *m)
{
	m->ntp = 1;
	strcpy(m->ntp_servers, "pool.ntp.org");
	strcpy(m->timezone, "+10:00");
	m->mdns = 1;
	m->quickack = 1;
	m->ipv6 = 0;
}
static void e_ntp_off(struct rp_model *m) { m->ntp = 0; m->mdns = -1; m->delack_segs = RP_UNSET; }
static void e_hostname_clear(struct rp_model *m) { m->hostname[0] = 0; }
static void e_ntp_on(struct rp_model *m) { m->ntp = 1; m->ntp_servers[0] = 0; }

static void test_edits(void)
{
	char *t;

	t = edit(inst_dhcp, e_host);
	CHECK(t && strstr(t, "\nhostname amy\n#domain  lan\n"));
	CHECK(t && strlen(t) == strlen(inst_dhcp) - 2);
	free(t);

	t = edit(inst_dhcp, e_domain);       /* inserted after hostname */
	CHECK(t && strstr(t, "hostname amiga\ndomain home.arpa\n#domain  lan\n"));
	free(t);

	t = edit(static_conf, e_host);       /* trailing comment kept */
	CHECK(t && strstr(t, "hostname amy   # the name\n"));
	free(t);

	t = edit(inst_dhcp, e_static);       /* dhcp line replaced in place */
	CHECK(t && strstr(t, "# 1) DHCP.\nifconfig eth0 192.168.0.50/24 up\nroute add default 192.168.0.1\n"
	                     "nameserver 192.168.0.1\n\n# 2) Static.\n"));
	CHECK(t && !strstr(t, "\ndhcp eth0"));
	free(t);

	t = edit(static_conf, e_dhcp);       /* static lines replaced by dhcp */
	CHECK(t && strstr(t, "options=\"x y\"\ndhcp eth0\nnameserver 192.168.1.1\n"));
	CHECK(t && !strstr(t, "ifconfig") && !strstr(t, "route add"));
	free(t);

	t = edit(inst_dhcp, e_tcpwin_off);   /* interface rewritten, mtu kept */
	CHECK(t && strstr(t, "\ninterface eth0 device=uaenet.device unit=2 mtu=1500\n"));
	free(t);

	t = edit(static_conf, e_tcpwin_off); /* quoted device and options kept */
	CHECK(t && strstr(t, "interface eth0 device=\"Networks/my card.device\" unit=2 reads=64 options=\"x y\"\n"));
	free(t);

	t = edit(static_conf, e_dns);
	CHECK(t && strstr(t, "nameserver 192.168.1.1\nnameserver 9.9.9.9\nsysctl"));
	CHECK(t && !strstr(t, "1.1.1.1"));
	free(t);

	t = edit(inst_dhcp, e_time);         /* appended at the end */
	CHECK(t && strstr(t, "loglevel 1\nipv6 off\nntp pool.ntp.org\ntimezone +10:00\nmdns on\n"
	                     "sysctl net.inet.tcp.quickack=1\n"));
	free(t);

	t = edit(static_conf, e_ntp_off);
	CHECK(t && strstr(t, "\nntp off\n") && !strstr(t, "mdns") && !strstr(t, "delack_segs"));
	free(t);

	t = edit(static_conf, e_ntp_on);     /* no servers: "ntp on" (DHCP or pool.ntp.org) */
	CHECK(t && strstr(t, "\nntp on\n") && !strstr(t, "ntp off"));
	free(t);

	t = edit(static_conf, e_hostname_clear);
	CHECK(t && !strstr(t, "hostname") && !strncmp(t, "domain lan\n", 11));
	free(t);

	/* nothing to start from: the defaults become lines when changed */
	t = edit("", e_static);
	CHECK(t && !strcmp(t, "ifconfig eth0 192.168.0.50/24 up\nroute add default 192.168.0.1\n"
	                       "nameserver 192.168.0.1\n"));
	free(t);
}

static void test_other(void)
{
	struct rp_conf c;
	char *t;

	CHECK(rp_conf_load(&c, inst_dhcp, strlen(inst_dhcp)) == 0);
	CHECK(rp_other_set(&c, 0, "loglevel 2") == 0);
	CHECK(rp_other_add(&c, "user bob uid=1") == 0);
	CHECK(rp_list_set(&c, RP_LIST_HOST, 0, "") == 0);   /* delete "host ..." (the Hosts page) */
	CHECK(rp_other_count(&c) == 2);
	CHECK(rp_other_add(&c, "# comment") < 0);
	CHECK(rp_other_set(&c, 9, "x") < 0);
	t = text_of(&c);
	CHECK(strstr(t, "\n\nloglevel 2\nuser bob uid=1\n") && !strstr(t, "host amiga"));
	free(t);
	rp_conf_free(&c);
}

static void test_valid(void)
{
	CHECK(rp_valid_ip4("10.0.2.15", 0) && rp_valid_ip4("10.0.2.15/24", 1));
	CHECK(!rp_valid_ip4("10.0.2.15/24", 0) && !rp_valid_ip4("10.0.2.15/33", 1));
	CHECK(!rp_valid_ip4("256.1.1.1", 0) && !rp_valid_ip4("1.2.3", 0) && !rp_valid_ip4("1.2.3.4.5", 0));
	CHECK(!rp_valid_ip4("", 0) && !rp_valid_ip4("a.b.c.d", 0));
	CHECK(rp_valid_name("amiga") && rp_valid_name("home.arpa") && rp_valid_name("a-1.b_2"));
	CHECK(!rp_valid_name("") && !rp_valid_name("a..b") && !rp_valid_name("bad name") && !rp_valid_name("x/y"));
	CHECK(rp_valid_ip("1.1.1.1") && rp_valid_ip("2001:db8::1") && rp_valid_ip("::1") &&
	      rp_valid_ip("fe80::1%eth0") && rp_valid_ip("::ffff:1.2.3.4"));
	CHECK(!rp_valid_ip("1::2::3") && !rp_valid_ip("hello") && !rp_valid_ip("12345::1"));
	CHECK(rp_valid_tz("auto") && rp_valid_tz("+10:00") && rp_valid_tz("-5") && rp_valid_tz("+5:30") &&
	      rp_valid_tz("0"));
	CHECK(!rp_valid_tz("UTC+10") && !rp_valid_tz("+15") && !rp_valid_tz("+10:60") && !rp_valid_tz("+10:5") &&
	      !rp_valid_tz("") && !rp_valid_tz("+"));
	{
		struct rp_conf c;
		static const char on[] = "ntp on\n";
		CHECK(rp_conf_load(&c, on, strlen(on)) == 0);
		CHECK(c.cur.ntp == 1 && !c.cur.ntp_servers[0]);
		rp_conf_free(&c);
	}
}

static char cmds[1024];
static void collect(const char *line, void *arg)
{
	strcat(cmds, line);
	strcat(cmds, ";");
}

/* add, Apply, delete, Apply: the delete reaches the stack (0.30 said
 * "Nothing to apply" because it compared with the file, not the stack) */
static void test_live_applied(void)
{
	struct rp_conf c;
	const char *conf = "interface eth0 device=uaenet.device unit=0\ndhcp eth0\n";

	memset(&c, 0, sizeof(c));
	CHECK(rp_conf_load(&c, conf, strlen(conf)) == 0);
	CHECK(!rp_live_pending(&c));
	CHECK(rp_list_add(&c, RP_LIST_ROUTE, "10.0.0.0/8 via 192.168.2.2") >= 0);
	CHECK(rp_list_add(&c, RP_LIST_HOST, "10.1.2.3 nas") >= 0);
	cmds[0] = 0;
	rp_live_commands(&c, collect, NULL);
	CHECK(strstr(cmds, "route add 10.0.0.0/8 via 192.168.2.2;") && strstr(cmds, "host 10.1.2.3 nas;"));
	rp_conf_applied(&c);
	CHECK(!rp_live_pending(&c));                         /* applied: nothing more */
	CHECK(rp_list_set(&c, RP_LIST_ROUTE, 0, "") == 0);   /* deleted again */
	CHECK(rp_list_set(&c, RP_LIST_HOST, 0, "") == 0);
	CHECK(!rp_conf_changed(&c));                         /* the file is as it was ... */
	CHECK(rp_live_pending(&c));                          /* ... but the stack is not */
	cmds[0] = 0;
	rp_live_commands(&c, collect, NULL);
	CHECK((strstr(cmds, "route del 10.0.0.0/8 via 192.168.2.2;") && strstr(cmds, "host del 10.1.2.3;")) ||
	      (printf("cmds: %s\n", cmds), 0));
	rp_conf_applied(&c);
	CHECK(!rp_live_pending(&c));
	rp_conf_free(&c);
}

static void test_live(void)
{
	struct rp_conf c;

	CHECK(rp_conf_load(&c, static_conf, strlen(static_conf)) == 0);
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 0 && !cmds[0]);
	strcpy(c.cur.hostname, "amy");
	strcpy(c.cur.dns[2], "9.9.9.9");
	c.cur.quickack = 1;
	c.cur.mdns = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(!strcmp(cmds, "hostname amy;nameserver flush;nameserver add 192.168.1.1;nameserver add 1.1.1.1;"
	                    "nameserver add 9.9.9.9;mdns off;sysctl net.inet.tcp.quickack=1;"));
	c.cur.ifc[0].tcpwindow = 1440;
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	rp_conf_commit(&c);
	CHECK(!rp_conf_changed(&c));
	rp_conf_free(&c);
}

/* ---- Phase 3 ---- */
static const char *p3_conf =
	"interface eth0 device=uaenet.device unit=2 ipv4=on qos=on\n"
	"ifconfig eth0 192.168.1.20/24 up\n"
	"route add default 192.168.1.1\n"
	"ifconfig eth0 alias 10.0.0.5/24\n"
	"ifconfig eth0 alias 10.0.1.5 netmask 255.255.255.0   # lab\n"
	"ifconfig eth1 alias 10.9.9.9/24\n"
	"ipv6 on\n"
	"ipv4 on\n"
	"qos on\n"
	"qos rule port=22,23 priority=interactive dscp=EF\n"
	"qos rule program=AmiFTP priority=bulk\n"
	"qos rule nonsense\n"
	"sysctl net.inet.tcp.fastopen=1\n"
	"sysctl net.inet.tcp.cc=ledbat\n"
	"sysctl net.inet.tcp.bg_programs=AmiFTP,wget*\n"
	"sysctl net.inet.he.prefer 6\n"
	"sysctl net.inet.tcp.mem_high=2048   # KB\n"
	"sysctl net.inet.tcp.cc=reno\n"
	"background program=x\n";

static void test_p3_parse(void)
{
	struct rp_conf c;

	roundtrip("phase 3", p3_conf);
	CHECK(rp_conf_load(&c, p3_conf, strlen(p3_conf)) == 0);
	CHECK(c.cur.ipv4 == 1 && c.l_ipv4 && c.cur.qos == 1 && c.l_qos);
	CHECK(!strcmp(c.cur.ifc[0].ifextra, "ipv4=on qos=on"));
	CHECK(rp_list_count(&c, RP_LIST_ALIAS) == 2);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ALIAS, 0), "10.0.0.5/24"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ALIAS, 1), "10.0.1.5 netmask 255.255.255.0"));
	CHECK(rp_list_get(&c, RP_LIST_ALIAS, 2) == NULL);
	CHECK(rp_list_count(&c, RP_LIST_QRULE) == 2);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_QRULE, 1), "program=AmiFTP priority=bulk"));
	CHECK(c.cur.sc[RP_SC_FASTOPEN] == 1 && c.cur.sc[RP_SC_CC] == 2 && c.cur.sc[RP_SC_HE_PREFER] == 6);
	CHECK(c.cur.sc[RP_SC_MEM_HIGH] == 2048 && c.cur.sc[RP_SC_MEM_LOW] == RP_UNSET);
	CHECK(!strcmp(c.cur.ss[RP_SS_BG_PROGRAMS], "AmiFTP,wget*") && !c.cur.ss[RP_SS_BG_PORTS][0]);
	/* not understood: another interface, a bad rule, a second cc, the background keyword */
	CHECK(rp_other_count(&c) == 4);
	CHECK(!strcmp(rp_other_get(&c, 0), "ifconfig eth1 alias 10.9.9.9/24"));
	CHECK(!strcmp(rp_other_get(&c, 1), "qos rule nonsense"));
	CHECK(!strcmp(rp_other_get(&c, 2), "sysctl net.inet.tcp.cc=reno"));
	rp_conf_free(&c);
}

static void e_p3(struct rp_model *m)
{
	m->ipv4 = 0;
	m->qos = 0;
	m->sc[RP_SC_FASTOPEN] = RP_UNSET;
	m->sc[RP_SC_CONNECT_TIMEOUT] = 10;
	m->sc[RP_SC_CC] = 0;
	m->sc[RP_SC_HE_PREFER] = 4;
	strcpy(m->ss[RP_SS_BG_PROGRAMS], "");
	strcpy(m->ss[RP_SS_BG_PORTS], "20,21,6881-6889");
}

static void e_none_p3(struct rp_model *m)
{
	m->ipv4 = 0;
	m->sc[RP_SC_KEEPIDLE] = 120;
	strcpy(m->ss[RP_SS_BG_LPORTS], "8080");
	m->qos = 1;
}

/* the "MTU probing" cycle (Advanced: Connecting): net.inet.tcp.mtu_probing */
static const char *mtup_conf =
	"interface eth0 device=uaenet.device unit=2\n"
	"sysctl net.inet.tcp.mtu_probing=2   # always\n"
	"sysctl net.inet.tcp.keepidle=60\n";

static void e_mtup_off(struct rp_model *m) { m->sc[RP_SC_MTU_PROBING] = 0; }
static void e_mtup_default(struct rp_model *m) { m->sc[RP_SC_MTU_PROBING] = RP_UNSET; }
static void e_mtup_on(struct rp_model *m) { m->sc[RP_SC_MTU_PROBING] = 1; }

static void test_mtup(void)
{
	struct rp_conf c;
	char *t;

	roundtrip("mtu probing", mtup_conf);
	CHECK(rp_conf_load(&c, mtup_conf, strlen(mtup_conf)) == 0);
	CHECK(c.cur.sc[RP_SC_MTU_PROBING] == 2 && rp_other_count(&c) == 0);
	rp_conf_free(&c);
	t = edit(mtup_conf, e_mtup_off);
	CHECK(t && strstr(t, "sysctl net.inet.tcp.mtu_probing=0   # always\nsysctl net.inet.tcp.keepidle=60\n"));
	free(t);
	t = edit(mtup_conf, e_mtup_default);
	CHECK(t && !strstr(t, "mtu_probing") && strstr(t, "keepidle=60"));
	free(t);
	t = edit(inst_dhcp, e_mtup_on);
	CHECK(t && strstr(t, "\nsysctl net.inet.tcp.mtu_probing=1\n"));
	free(t);
}

/* the "ECN" cycle (TCP page): net.inet.tcp.ecn */
static const char *ecn_conf =
	"interface eth0 device=uaenet.device unit=2\n"
	"sysctl net.inet.tcp.ecn=2\n";

static void e_ecn_off(struct rp_model *m) { m->sc[RP_SC_ECN] = 0; }
static void e_ecn_default(struct rp_model *m) { m->sc[RP_SC_ECN] = RP_UNSET; }
static void e_ecn_on(struct rp_model *m) { m->sc[RP_SC_ECN] = 1; }

static void test_ecn(void)
{
	struct rp_conf c;
	char *t;

	roundtrip("ecn", ecn_conf);
	CHECK(rp_conf_load(&c, ecn_conf, strlen(ecn_conf)) == 0);
	CHECK(c.cur.sc[RP_SC_ECN] == 2 && rp_other_count(&c) == 0);
	rp_conf_free(&c);
	t = edit(ecn_conf, e_ecn_off);
	CHECK(t && strstr(t, "sysctl net.inet.tcp.ecn=0\n"));
	free(t);
	t = edit(ecn_conf, e_ecn_default);
	CHECK(t && !strstr(t, "tcp.ecn"));
	free(t);
	t = edit(inst_dhcp, e_ecn_on);
	CHECK(t && strstr(t, "\nsysctl net.inet.tcp.ecn=1\n"));
	free(t);
}

static void test_p3_edits(void)
{
	struct rp_conf c;
	char *t;
	int i;
	char a[32];

	t = edit(p3_conf, e_p3);
	CHECK(t && strstr(t, "ipv6 on\nipv4 off\nqos off\nqos rule port=22,23"));
	CHECK(t && !strstr(t, "fastopen") && !strstr(t, "bg_programs"));
	CHECK(t && strstr(t, "sysctl net.inet.tcp.cc=cubic\n"));
	CHECK(t && strstr(t, "sysctl net.inet.he.prefer=4\n"));
	CHECK(t && strstr(t, "sysctl net.inet.tcp.mem_high=2048   # KB\n"));       /* untouched */
	CHECK(t && strstr(t, "background program=x\nsysctl net.inet.tcp.connect_timeout=10\n"
	                     "sysctl net.inet.tcp.bg_ports=20,21,6881-6889\n"));
	free(t);

	/* from the defaults: ipv4 off, qos on and the sysctls are appended */
	t = edit(inst_dhcp, e_none_p3);
	CHECK(t && strstr(t, "loglevel 1\nipv4 off\nqos on\nsysctl net.inet.tcp.keepidle=120\n"
	                     "sysctl net.inet.tcp.bg_lports=8080\n"));
	free(t);

	/* lists: delete the first address, add one; add a QoS rule */
	CHECK(rp_conf_load(&c, p3_conf, strlen(p3_conf)) == 0);
	CHECK(rp_list_set(&c, RP_LIST_ALIAS, 0, "") == 0);
	CHECK(rp_list_count(&c, RP_LIST_ALIAS) == 1);
	CHECK(rp_list_add(&c, RP_LIST_ALIAS, "172.16.0.1/16") == 0);
	CHECK(rp_list_add(&c, RP_LIST_QRULE, "proto=udp rport=6667 dscp=AF41") == 0);
	CHECK(rp_list_set(&c, RP_LIST_QRULE, 5, "x") < 0);
	t = text_of(&c);
	CHECK(strstr(t, "route add default 192.168.1.1\nifconfig eth0 alias 10.0.1.5 netmask 255.255.255.0   # lab\n"
	                "ifconfig eth0 alias 172.16.0.1/16\nifconfig eth1 alias") != NULL);
	CHECK(strstr(t, "qos rule program=AmiFTP priority=bulk\nqos rule proto=udp rport=6667 dscp=AF41\n"
	                "qos rule nonsense\n") != NULL);
	free(t);
	rp_conf_free(&c);

	/* untouched entries keep their spelling; a replaced one keeps its comment */
	{
		static const char in[] = "dhcp eth0\nifconfig  eth0 add 10.0.0.5/24\nifconfig eth0 alias 10.0.1.5/24 # b\n";
		CHECK(rp_conf_load(&c, in, strlen(in)) == 0);
		CHECK(rp_list_set(&c, RP_LIST_ALIAS, 1, "10.0.2.5/24") == 0);
		CHECK(rp_list_add(&c, RP_LIST_ALIAS, "10.0.3.5/24") == 0);
		t = text_of(&c);
		CHECK(!strcmp(t, "dhcp eth0\nifconfig  eth0 add 10.0.0.5/24\nifconfig eth0 alias 10.0.2.5/24 # b\n"
		                 "ifconfig eth0 alias 10.0.3.5/24\n"));
		free(t);
		rp_conf_free(&c);
	}

	/* at most 8 addresses */
	CHECK(rp_conf_load(&c, "", 0) == 0);
	for (i = 0; i < RP_NALIAS; i++) {
		sprintf(a, "10.0.%d.1/24", i);
		CHECK(rp_list_add(&c, RP_LIST_ALIAS, a) == 0);
	}
	CHECK(rp_list_add(&c, RP_LIST_ALIAS, "10.1.0.1/24") < 0);
	t = text_of(&c);
	CHECK(!strncmp(t, "ifconfig eth0 alias 10.0.0.1/24\nifconfig eth0 alias 10.0.1.1/24\n", 64));
	free(t);
	rp_conf_free(&c);

	/* renaming the interface rewrites its address lines */
	CHECK(rp_conf_load(&c, p3_conf, strlen(p3_conf)) == 0);
	strcpy(c.cur.ifc[0].ifname, "net0");
	t = text_of(&c);
	CHECK(strstr(t, "ifconfig net0 alias 10.0.0.5/24\n") && strstr(t, "ifconfig eth1 alias"));
	free(t);
	rp_conf_free(&c);
}

static void test_p3_valid(void)
{
	CHECK(rp_valid_alias("10.0.0.5") && rp_valid_alias("10.0.0.5/24") &&
	      rp_valid_alias("10.0.0.5 netmask 255.255.0.0") && rp_valid_alias("10.0.0.5/24 broadcast 10.0.0.255"));
	CHECK(!rp_valid_alias("") && !rp_valid_alias("10.0.0.5 netmask") && !rp_valid_alias("10.0.0.5 up") &&
	      !rp_valid_alias("fe80::1") && !rp_valid_alias("10.0.0.5/40"));
	CHECK(rp_valid_ports("") && rp_valid_ports("21") && rp_valid_ports("20,21,6881-6889"));
	CHECK(!rp_valid_ports("0") && !rp_valid_ports("70000") && !rp_valid_ports("21,") && !rp_valid_ports("9-3") &&
	      !rp_valid_ports("a"));
	CHECK(rp_valid_programs("") && rp_valid_programs("AmiFTP,wget*") && !rp_valid_programs("a b") &&
	      !rp_valid_programs("a,,b"));
	CHECK(rp_valid_qrule("port=22 priority=interactive") && rp_valid_qrule("program=AmiFTP dscp=CS1") &&
	      rp_valid_qrule("proto=tcp lport=80,443 prio=5 dscp=46"));
	CHECK(!rp_valid_qrule("port=22") && !rp_valid_qrule("priority=bulk") && !rp_valid_qrule("port=1-9 dscp=EF") &&
	      !rp_valid_qrule("port=22 dscp=64") && !rp_valid_qrule("port=22 priority=8") &&
	      !rp_valid_qrule("port=1,2,3,4,5,6,7,8,9 dscp=EF") && !rp_valid_qrule("proto=icmp port=1 dscp=EF") &&
	      !rp_valid_qrule("foo=1 port=1 dscp=EF"));
}

static void test_p3_live(void)
{
	struct rp_conf c;

	CHECK(rp_conf_load(&c, p3_conf, strlen(p3_conf)) == 0);
	cmds[0] = 0;
	c.cur.sc[RP_SC_KA_ALL] = 120;
	c.cur.sc[RP_SC_CC] = 1;
	strcpy(c.cur.ss[RP_SS_BG_PROGRAMS], "");
	c.cur.qos = 0;
	CHECK(rp_list_set(&c, RP_LIST_QRULE, 0, "") == 0);
	CHECK(rp_list_set(&c, RP_LIST_ALIAS, 1, "10.0.2.5/24") == 0);
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(!strcmp(cmds, "sysctl net.inet.tcp.keepalive_all=120;sysctl net.inet.tcp.cc=reno;"
	                    "sysctl net.inet.tcp.bg_programs=;qos off;qos rules flush;"
	                    "qos rule program=AmiFTP priority=bulk;ifconfig eth0 10.0.1.5 -alias;"
	                    "ifconfig eth0 alias 10.0.2.5/24;"));
	/* back to the built-in value, or IPv4 off: a restart */
	cmds[0] = 0;
	c.cur.sc[RP_SC_FASTOPEN] = RP_UNSET;
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	c.cur.sc[RP_SC_FASTOPEN] = 1;
	c.cur.ipv4 = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	rp_conf_free(&c);
}

/* VLANs of the interface: "interface IF.ID vlan=ID parent=IF ..." lines */
static const char *vlan_conf =
	"interface eth0 device=uaenet.device unit=2\n"
	"dhcp eth0\n"
	"interface eth0.10 vlan=10 parent=eth0 address=10.10.0.2/24 pcp=4   # office\n"
	"interface eth0.20  vlan=20 parent=eth0 dhcp\n"
	"interface eth0.30 vlan=30 parent=eth0 mtu=1400 ipv6=off\n"
	"interface eth0.31 vlan=31 parent=eth0 foo=1\n"       /* unknown options: not in the list */
	"interface wlan.5 vlan=5 parent=eth0 up\n"            /* another name: not in the list */
	"hostname a\n";

/* "dhcp IF linklocal off" (RFC 3927 fallback, on by default) */
static void e_ll_off(struct rp_model *m) { m->ifc[0].linklocal = 0; }
static void e_ll_on(struct rp_model *m) { m->ifc[0].linklocal = 1; }
static void e_ll_off_static(struct rp_model *m) { m->ifc[0].linklocal = 0; e_static(m); }

static void test_linklocal(void)
{
	static const char *ll_off = "hostname a\ndhcp eth0 linklocal off\nloglevel 1\n";
	struct rp_conf c;
	char *t;

	roundtrip("linklocal off", ll_off);
	roundtrip("linklocal on", "dhcp eth0 start linklocal on\n");
	CHECK(rp_conf_load(&c, inst_dhcp, strlen(inst_dhcp)) == 0);
	CHECK(c.cur.ifc[0].dhcp == 1 && c.cur.ifc[0].linklocal == 1);
	rp_conf_free(&c);
	CHECK(rp_conf_load(&c, ll_off, strlen(ll_off)) == 0);
	CHECK(c.cur.ifc[0].dhcp == 1 && c.cur.ifc[0].linklocal == 0 && c.l_dhcp[0] && rp_other_count(&c) == 1);
	rp_conf_free(&c);
	/* not ours: kept as another line, the default stands */
	CHECK(rp_conf_load(&c, "dhcp eth0 linklocal maybe\n", 26) == 0);
	CHECK(c.cur.ifc[0].linklocal == 1 && !c.l_dhcp[0] && rp_other_count(&c) == 1);
	rp_conf_free(&c);

	t = edit(inst_dhcp, e_ll_off);          /* the dhcp line rewritten in place */
	CHECK(t && strstr(t, "# 1) DHCP.\ndhcp eth0 linklocal off\n\n# 2) Static.\n"));
	free(t);
	t = edit(ll_off, e_ll_on);
	CHECK(t && !strcmp(t, "hostname a\ndhcp eth0\nloglevel 1\n"));
	free(t);
	t = edit(ll_off, e_ll_off_static);     /* static: no dhcp line at all */
	CHECK(t && !strstr(t, "dhcp") && strstr(t, "ifconfig eth0 192.168.0.50/24 up\n"));
	free(t);
	t = edit(static_conf, e_ll_off);        /* static address: nothing changes */
	CHECK(t && !strcmp(t, static_conf));
	free(t);
}

static void test_vlan(void)
{
	struct rp_conf c;
	char *t;
	int i;

	roundtrip("vlans", vlan_conf);
	CHECK(rp_conf_load(&c, vlan_conf, strlen(vlan_conf)) == 0);
	CHECK(rp_list_count(&c, RP_LIST_VLAN) == 3);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_VLAN, 0), "10 10.10.0.2/24 pcp=4"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_VLAN, 1), "20 dhcp"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_VLAN, 2), "30 mtu=1400 ipv6=off"));
	CHECK(rp_other_count(&c) == 2);          /* eth0.31 and wlan.5 */
	/* change one (keeps its comment), delete one, add two */
	CHECK(rp_list_set(&c, RP_LIST_VLAN, 0, "10 10.10.0.3/24 pcp=priority") == 0);
	CHECK(rp_list_set(&c, RP_LIST_VLAN, 1, "") == 0);
	CHECK(rp_list_add(&c, RP_LIST_VLAN, "40 up") == 0);
	CHECK(rp_list_add(&c, RP_LIST_VLAN, "50") == 0);
	t = text_of(&c);
	CHECK(!strcmp(t, "interface eth0 device=uaenet.device unit=2\n"
	                 "dhcp eth0\n"
	                 "interface eth0.10 vlan=10 parent=eth0 address=10.10.0.3/24 pcp=priority   # office\n"
	                 "interface eth0.30 vlan=30 parent=eth0 mtu=1400 ipv6=off\n"
	                 "interface eth0.40 vlan=40 parent=eth0 up\n"
	                 "interface eth0.50 vlan=50 parent=eth0\n"
	                 "interface eth0.31 vlan=31 parent=eth0 foo=1\n"
	                 "interface wlan.5 vlan=5 parent=eth0 up\n"
	                 "hostname a\n") || (fprintf(stderr, "%s", t), 0));
	free(t);
	rp_conf_free(&c);
	/* the live commands: removed and changed ones go, new ones are made */
	CHECK(rp_conf_load(&c, vlan_conf, strlen(vlan_conf)) == 0);
	cmds[0] = 0;
	CHECK(rp_list_set(&c, RP_LIST_VLAN, 0, "10 10.10.0.3/24") == 0);
	CHECK(rp_list_add(&c, RP_LIST_VLAN, "60 dhcp pcp=1") == 0);
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(!strcmp(cmds, "interface eth0.10 delete;"
	                    "interface eth0.10 vlan=10 parent=eth0 address=10.10.0.3/24;"
	                    "interface eth0.60 vlan=60 parent=eth0 dhcp pcp=1;") ||
	      (fprintf(stderr, "%s\n", cmds), 0));
	/* renaming the parent rewrites the VLAN lines (and needs a restart) */
	strcpy(c.cur.ifc[0].ifname, "net0");
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	t = text_of(&c);
	CHECK(strstr(t, "interface net0.10 vlan=10 parent=net0 address=10.10.0.3/24   # office\n") &&
	      strstr(t, "interface net0.20 vlan=20 parent=net0 dhcp\n") &&
	      strstr(t, "interface net0.60 vlan=60 parent=net0 dhcp pcp=1\n") &&
	      strstr(t, "interface net0.30 vlan=30 parent=net0 mtu=1400 ipv6=off\n") &&
	      strstr(t, "interface eth0.31 vlan=31 parent=eth0 foo=1\n"));
	free(t);
	rp_conf_free(&c);
	/* at most 8 */
	CHECK(rp_conf_load(&c, "", 0) == 0);
	for (i = 1; i <= RP_NVLAN; i++) {
		char e[16];
		sprintf(e, "%d", i);
		CHECK(rp_list_add(&c, RP_LIST_VLAN, e) == 0);
	}
	CHECK(rp_list_add(&c, RP_LIST_VLAN, "100") < 0);
	rp_conf_free(&c);
	/* validation */
	CHECK(rp_valid_vlan("10") && rp_valid_vlan("10 dhcp") && rp_valid_vlan("4094 up pcp=7") &&
	      rp_valid_vlan("10 10.0.0.1/24") && rp_valid_vlan("10 pcp=priority 10.0.0.1/24"));
	CHECK(!rp_valid_vlan("") && !rp_valid_vlan("0") && !rp_valid_vlan("4095") && !rp_valid_vlan("x") &&
	      !rp_valid_vlan("10 dhcp up") && !rp_valid_vlan("10 10.0.0.1") && !rp_valid_vlan("10 pcp=8") &&
	      !rp_valid_vlan("10 pcp=1 pcp=2") && !rp_valid_vlan("10 foo"));
	/* the other per-VLAN settings (src/core/vlan.c) */
	CHECK(rp_valid_vlan("10 dhcp pcp=4 mtu=1400 ipv4=on ipv6=on qos=on tcpwindow=8192") &&
	      rp_valid_vlan("10 tcpwindow=0") && rp_valid_vlan("10 mtu=68") && rp_valid_vlan("10 qos=off up"));
	CHECK(!rp_valid_vlan("10 mtu=67") && !rp_valid_vlan("10 mtu=65536") && !rp_valid_vlan("10 mtu=") &&
	      !rp_valid_vlan("10 tcpwindow=535") && !rp_valid_vlan("10 tcpwindow=16777217") &&
	      !rp_valid_vlan("10 ipv4=maybe") && !rp_valid_vlan("10 mtu=1400 mtu=1300") && !rp_valid_vlan("10 vlan=3"));
	/* the stack refuses DHCP or an address with IPv4 off (t_prefs_wiring) */
	CHECK(!rp_valid_vlan("10 dhcp ipv4=off") && rp_valid_vlan("10 up ipv4=off"));
	/* a hand-written line with all of them: in the list, written back as it was */
	{
		static const char in[] = "interface eth0.7 vlan=7 parent=eth0 tcpwindow=4096 qos=on ipv4=on dhcp "
		                         "mtu=1000 pcp=priority ipv6=off\n";
		roundtrip("vlan keys", in);
		CHECK(rp_conf_load(&c, in, strlen(in)) == 0);
		CHECK(rp_list_count(&c, RP_LIST_VLAN) == 1 &&
		      !strcmp(rp_list_get(&c, RP_LIST_VLAN, 0),
		              "7 dhcp pcp=priority mtu=1000 ipv4=on ipv6=off qos=on tcpwindow=4096"));
		CHECK(rp_list_add(&c, RP_LIST_VLAN, "8 192.168.8.2/24 mtu=1400 ipv4=on") == 0);
		t = text_of(&c);
		CHECK(!strcmp(t, "interface eth0.7 vlan=7 parent=eth0 tcpwindow=4096 qos=on ipv4=on dhcp mtu=1000 "
		                 "pcp=priority ipv6=off\n"
		                 "interface eth0.8 vlan=8 parent=eth0 address=192.168.8.2/24 mtu=1400 ipv4=on\n") ||
		      (fprintf(stderr, "%s", t), 0));
		free(t);
		rp_conf_free(&c);
	}
}

/* the names the Interface and Parent cycles offer: one card */
static struct rp_lnames nm_eth0 = { NULL, 1, { "eth0" } }, nm_net0 = { NULL, 1, { "net0" } };

/* the forms of the list pages: an entry into fields and back unchanged */
static int lform_round(int page, const char *entry)
{
	struct rp_lvals v;
	char out[RP_LONG], err[120];
	int fi;

	rp_lform_get(page, entry, &nm_eth0, &v);
	if (rp_lform_put(page, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 || strcmp(out, entry)) {
		fprintf(stderr, "lform %d: '%s' -> '%s' (%s)\n", page, entry, out, fi >= 0 ? err : "");
		return 0;
	}
	return 1;
}

/* a form into an entry: the field refused, -1 for none */
static int lform_try(int page, struct rp_lvals *v, char *out, char *err)
{
	int fi;
	if (rp_lform_put(page, v, &nm_eth0, out, RP_LONG, &fi, err, 120) == 0)
		return -1;
	return fi;
}

static void test_lforms(void)
{
	struct rp_lvals v;
	char out[RP_LONG], err[120], row[160];
	int i, p;

	CHECK(rp_nlfields == RP_NLFIELDS && rp_nlfields <= RP_NLFIELDS_MAX);
	/* the fields of a page in one run; keys unique and not those of the
	 * pages (P), the buttons (S, U, A, C) or the list (Add, Replace, Delete) */
	for (p = 0; p < RP_NPAGES; p++) {
		char keys[RP_NLFIELDS_MAX];
		int nk = 0, k;
		for (i = 0; i < rp_nlfields; i++) {
			char key;
			if (rp_lfields[i].page != p)
				continue;
			CHECK(rp_page_list(p) >= 0 && rp_page_list(p) != RP_LIST_OTHER);
			CHECK(i == 0 || rp_lfields[i - 1].page == p || !(rp_lfields[i].flags & LF_SAMEROW));
			CHECK(rp_lfields[i].help && strlen(rp_lfields[i].help) > 20 && strlen(rp_lfields[i].help) < 160);
			CHECK(rp_lfields[i].type != LF_CYCLE || rp_lfields[i].cy || (rp_lfields[i].flags & LF_NAMES));
			key = rp_lfkey(i);
			if (rp_lfields[i].type == LF_INFO) {
				CHECK(!key);
				continue;
			}
			/* a form in a window of its own has only its own keys */
			CHECK(key && (rp_page_window(p) || !strchr("psuacrde", key)));
			for (k = 0; k < nk; k++)
				if (keys[k] == key)
					fprintf(stderr, "FAIL form of page %d: key %c twice\n", p, key), failures++;
			keys[nk++] = key;
		}
	}
	/* entries the forms show and write back unchanged */
	CHECK(lform_round(P_ALIAS, "10.0.1.2/24"));
	CHECK(lform_round(P_ALIAS, "10.0.1.2 netmask 255.255.255.0"));
	CHECK(lform_round(P_ALIAS, "10.0.1.2 netmask 255.255.255.0 broadcast 10.0.1.255"));
	CHECK(lform_round(P_VLAN, "10 dhcp"));
	CHECK(lform_round(P_VLAN, "10"));
	CHECK(lform_round(P_VLAN, "4094 up pcp=0"));
	CHECK(lform_round(P_VLAN, "10 dhcp pcp=4"));
	CHECK(lform_round(P_VLAN, "20 192.168.20.2/24 pcp=priority mtu=1400 ipv4=on ipv6=off qos=on tcpwindow=0"));
	CHECK(lform_round(P_QRULE, "port=22,23 priority=interactive"));
	CHECK(lform_round(P_QRULE, "proto=udp rport=53 dscp=EF"));
	CHECK(lform_round(P_QRULE, "proto=tcp lport=21 program=AmiFTP priority=bulk dscp=cs1"));
	CHECK(lform_round(P_QRULE, "program=wget* priority=3"));
	/* readable rows */
	rp_list_row(P_VLAN, "10 dhcp pcp=4 mtu=1400 ipv6=off", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "eth0.10: DHCP, PCP 4, MTU 1400, IPv6 off") || (fprintf(stderr, "%s\n", row), 0));
	rp_list_row(P_VLAN, "20 192.168.20.2/24 pcp=priority", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "eth0.20: 192.168.20.2/24, PCP from traffic") || (fprintf(stderr, "%s\n", row), 0));
	rp_list_row(P_VLAN, "30", &nm_net0, row, sizeof(row));
	CHECK(!strcmp(row, "net0.30: not started"));
	rp_list_row(P_ALIAS, "10.0.1.2 netmask 255.255.255.0", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "eth0: 10.0.1.2, netmask 255.255.255.0"));
	rp_list_row(P_QRULE, "proto=tcp port=22,23 priority=interactive", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "TCP ports 22,23: interactive") || (fprintf(stderr, "%s\n", row), 0));
	rp_list_row(P_QRULE, "program=AmiFTP dscp=CS1", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "program AmiFTP: DSCP CS1") || (fprintf(stderr, "%s\n", row), 0));
	rp_list_row(P_QRULE, "lport=21 program=AmiFTP priority=5", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "local ports 21, program AmiFTP: priority 5") || (fprintf(stderr, "%s\n", row), 0));

	/* a new VLAN: DHCP; its name follows the number */
	rp_lform_get(P_VLAN, NULL, &nm_eth0, &v);
	CHECK(v.cy[LV_MODE] == 0 && !strcmp(v.tx[LV_NAME], "eth0.?"));
	CHECK(rp_lform_disabled(LV_ADDR, &v));
	CHECK(lform_try(P_VLAN, &v, out, err) == LV_ID);
	strcpy(v.tx[LV_ID], "10");
	rp_lform_update(P_VLAN, &v, &nm_eth0);
	CHECK(!strcmp(v.tx[LV_NAME], "eth0.10"));
	v.cy[LV_PCP] = 5;                           /* "4 Video" */
	CHECK(lform_try(P_VLAN, &v, out, err) == -1 && !strcmp(out, "10 dhcp pcp=4"));
	v.cy[LV_MODE] = 1;                          /* static: an address with /BITS */
	CHECK(!rp_lform_disabled(LV_ADDR, &v));
	CHECK(lform_try(P_VLAN, &v, out, err) == LV_ADDR);
	strcpy(v.tx[LV_ADDR], "192.168.10.2");
	CHECK(lform_try(P_VLAN, &v, out, err) == LV_ADDR);
	strcpy(v.tx[LV_ADDR], " 192.168.10.2/24 ");
	strcpy(v.tx[LV_MTU], "60");
	CHECK(lform_try(P_VLAN, &v, out, err) == LV_MTU && !strcmp(err, "enter 68..65535, or leave it empty"));
	strcpy(v.tx[LV_MTU], "1400");
	strcpy(v.tx[LV_TCPWIN], "100");
	CHECK(lform_try(P_VLAN, &v, out, err) == LV_TCPWIN);
	v.tx[LV_TCPWIN][0] = 0;
	v.cy[LV_IP6] = 2;
	CHECK(lform_try(P_VLAN, &v, out, err) == -1 && !strcmp(out, "10 192.168.10.2/24 pcp=4 mtu=1400 ipv6=off"));
	CHECK(rp_list_entry_valid(P_VLAN, out, err, sizeof(err)));
	strcpy(v.tx[LV_ID], "4095");
	CHECK(lform_try(P_VLAN, &v, out, err) == LV_ID);

	/* extra addresses */
	rp_lform_get(P_ALIAS, "", &nm_eth0, &v);
	CHECK(lform_try(P_ALIAS, &v, out, err) == LA_ADDR);
	strcpy(v.tx[LA_ADDR], "10.0.1.2");
	strcpy(v.tx[LA_MASK], "255.255.255.0");
	strcpy(v.tx[LA_BCAST], "10.0.1.x");
	CHECK(lform_try(P_ALIAS, &v, out, err) == LA_BCAST);
	v.tx[LA_BCAST][0] = 0;
	CHECK(lform_try(P_ALIAS, &v, out, err) == -1 && !strcmp(out, "10.0.1.2 netmask 255.255.255.0"));
	strcpy(v.tx[LA_MASK], "255.255.255.0/8");
	CHECK(lform_try(P_ALIAS, &v, out, err) == LA_MASK);

	/* QoS rules: ports or a program, and a priority or a mark */
	rp_lform_get(P_QRULE, NULL, &nm_eth0, &v);
	CHECK(lform_try(P_QRULE, &v, out, err) == LQ_PORTS);
	strcpy(v.tx[LQ_PORTS], "22,23");
	CHECK(lform_try(P_QRULE, &v, out, err) == LQ_PRIO);
	v.cy[LQ_PRIO] = 1;
	CHECK(lform_try(P_QRULE, &v, out, err) == -1 && !strcmp(out, "port=22,23 priority=interactive"));
	strcpy(v.tx[LQ_PORTS], "1,2,3,4,5,6,7,8,9");
	CHECK(lform_try(P_QRULE, &v, out, err) == LQ_PORTS);
	strcpy(v.tx[LQ_PORTS], "6881-6889");
	CHECK(lform_try(P_QRULE, &v, out, err) == LQ_PORTS);
	v.tx[LQ_PORTS][0] = 0;
	strcpy(v.tx[LQ_PROG], "Ami FTP");
	CHECK(lform_try(P_QRULE, &v, out, err) == LQ_PROG);
	strcpy(v.tx[LQ_PROG], "AmiFTP");
	strcpy(v.tx[LQ_DSCP], "XX");
	CHECK(lform_try(P_QRULE, &v, out, err) == LQ_DSCP);
	strcpy(v.tx[LQ_DSCP], "AF41");
	v.cy[LQ_PRIO] = 0;
	v.cy[LQ_PROTO] = 1;
	CHECK(lform_try(P_QRULE, &v, out, err) == -1 && !strcmp(out, "proto=tcp program=AmiFTP dscp=AF41"));
	CHECK(rp_list_entry_valid(P_QRULE, out, err, sizeof(err)));
}

/* resolver: EDNS0 size and TCP fallback (Names page) */
static void e_edns_off(struct rp_model *m)
{
	m->sc[RP_SC_DNS_EDNS] = 0;
	m->sc[RP_SC_DNS_TCP] = RP_UNSET;
}

static void e_dns_new(struct rp_model *m)
{
	m->sc[RP_SC_DNS_EDNS] = 1232;
	m->sc[RP_SC_DNS_TCP] = 0;
}

static void test_dns(void)
{
	static const char in[] = "nameserver 9.9.9.9\nsysctl dns.edns_size=4096   # big\nsysctl dns.tcp_fallback 0\n";
	struct rp_conf c;
	char *t;

	roundtrip("dns", in);
	CHECK(rp_conf_load(&c, in, strlen(in)) == 0);
	CHECK(c.cur.sc[RP_SC_DNS_EDNS] == 4096 && c.cur.sc[RP_SC_DNS_TCP] == 0);
	cmds[0] = 0;
	c.cur.sc[RP_SC_DNS_EDNS] = 512;
	c.cur.sc[RP_SC_DNS_TCP] = 1;
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(!strcmp(cmds, "sysctl dns.edns_size=512;sysctl dns.tcp_fallback=1;"));
	rp_conf_free(&c);
	t = edit(in, e_edns_off);
	CHECK(t && !strcmp(t, "nameserver 9.9.9.9\nsysctl dns.edns_size=0   # big\n"));
	free(t);
	t = edit(inst_dhcp, e_dns_new);
	CHECK(t && strstr(t, "loglevel 1\nsysctl dns.edns_size=1232\nsysctl dns.tcp_fallback=0\n"));
	free(t);
}

/* the core's value of a sysctl as text ("" when there is none) */
static char *sysctl_now(const char *name, char *buf, u32 len)
{
	const struct rt_sysctl *e = rt_sysctl_find(name);

	buf[0] = 0;
	CHECK(e != NULL);
	if (e)
		rt_sysctl_get_text(e, buf, len);
	return buf;
}

static int field_labelled(const char *label)
{
	int i;

	for (i = 0; i < rp_nfields; i++)
		if (!strcmp(rp_fields[i].label, label))
			return i;
	CHECK(!"field label");
	return 0;
}

/* The defaults the help shows: those of the core, after the Amiga's own
 * lines (amiga_defaults.h) as the stack applies them. */
static void test_defaults(void)
{
	static const char *const amiga[] = RT_AMIGA_DEFAULTS;
	char b[64], v[96], e[96];
	const char *d;
	int i, mdns = 0;

	CHECK(rt_init() == 0);
	for (i = 0; amiga[i]; i++) {
		if (!strncmp(amiga[i], "sysctl ", 7))
			CHECK(rt_config_line(amiga[i], e, sizeof(e), NULL) == 0);
		else
			mdns |= !strcmp(amiga[i], "mdns on");
	}
	for (i = 0; i < RP_NSC; i++) {
		sysctl_now(rp_sc_names[i], v, sizeof(v));
		if (i == RP_SC_MEM_LOW || i == RP_SC_MEM_PRESSURE || i == RP_SC_MEM_HIGH)
			CHECK(rp_sc_def[i] == RP_UNSET);    /* follows the free memory */
		else if (i == RP_SC_CC)
			CHECK(!strcmp(rp_cc_names[rp_sc_def[i]], v));
		else if (strtol(v, NULL, 10) != rp_sc_def[i]) {
			fprintf(stderr, "default of %s: %ld, the core has %s\n", rp_sc_names[i], rp_sc_def[i], v);
			CHECK(0);
		}
	}
	for (i = 0; i < RP_NSS; i++)
		CHECK(!strcmp(sysctl_now(rp_ss_names[i], v, sizeof(v)), ""));
	/* every setting says its default; a cycle names one of its values */
	for (i = 0; i < rp_nfields; i++) {
		d = rp_fdefault(i, b, sizeof(b));
		CHECK(d && d[0] && strcmp(d, "Default"));
		if (!d)
			fprintf(stderr, "no default for %s\n", rp_fields[i].label);
	}
	CHECK(!strcmp(rp_fdefault(field_labelled("Default _TCP algorithm"), b, sizeof(b)), "CUBIC"));
	CHECK(!strcmp(rp_fdefault(field_labelled("SYN first _RTO (ms)"), b, sizeof(b)), "1000 ms"));
	CHECK(!strcmp(rp_fdefault(field_labelled("_EDNS size (0 = off)"), b, sizeof(b)), "1232"));
	/* the settings outside sc[] the core has a value for */
	CHECK(!strcmp(sysctl_now("net.inet.tcp.quickack", v, sizeof(v)), "0"));
	CHECK(!strcmp(rp_fdefault(field_labelled("_Quick ACK"), b, sizeof(b)), "Off"));
	sysctl_now("net.inet.tcp.delack_segs", v, sizeof(v));
	CHECK(!strcmp(rp_fdefault(field_labelled("Delayed ACK se_gments"), b, sizeof(b)), v));
	strcat(sysctl_now("net.inet.tcp.delack_ms", v, sizeof(v)), " ms");
	CHECK(!strcmp(rp_fdefault(field_labelled("Delayed ACK _limit (ms)"), b, sizeof(b)), v));
	strcat(sysctl_now("net.inet.ip.linklocal_wait", v, sizeof(v)), " s");
	CHECK(!strcmp(rp_fdefault(field_labelled("Link-local a_fter (s)"), b, sizeof(b)), v));
	CHECK(!strcmp(rp_fdefault(field_labelled("_QoS bands"), b, sizeof(b)), rt_qos_default ? "On" : "Off"));
	CHECK(!strcmp(rp_fdefault(field_labelled("_mDNS responder"), b, sizeof(b)), mdns ? "On" : "Off"));
	rt_snprintf(v, sizeof(v), "%d", RT_AMIGA_READS_DEF);
	CHECK(!strcmp(rp_fdefault(field_labelled("_Reads"), b, sizeof(b)), v));
	CHECK(rp_lfdefault(LV_ID) == NULL && !strcmp(rp_lfdefault(LV_MTU), "the card's less 4 bytes (1496)"));
}

/* the settings table both editors build their pages from */
static void test_fields(void)
{
	struct rp_conf c;
	char err[200];
	int i, p, fi;

	CHECK(rp_nfields <= RP_NFIELDS_MAX);
	CHECK(sizeof(rp_pages) / sizeof(rp_pages[0]) == RP_NPAGES);
	for (p = 0; p < RP_NPAGES; p++) {
		char keys[RP_NFIELDS_MAX];
		int nk = 0, rows = 0, k;
		CHECK(rp_pages[p].name && rp_pages[p].title && rp_pages[p].note && rp_pages[p].help && rp_pages[p].help[0]);
		for (i = 0; i < rp_nfields; i++) {
			char key;
			if (rp_fields[i].page != p)
				continue;
			if (!(rp_fields[i].flags & FL_RIGHT))
				rows++;
			key = rp_fkey(i);
			/* every setting has a key; P (pages), S, U, A, C (buttons) are taken */
			CHECK(key && !strchr("psuac", key));
			for (k = 0; k < nk; k++)
				if (keys[k] == key)
					fprintf(stderr, "FAIL page %d: key %c twice\n", p, key), failures++;
			keys[nk++] = key;
		}
		/* GadTools: seven rows; list pages have none */
		CHECK(rows <= 7);
		CHECK(rp_page_list(p) < 0 || rows == 0);
	}
	for (i = 0; i < rp_nfields; i++) {
		CHECK(rp_fields[i].page < RP_NPAGES);
		CHECK(rp_fields[i].help && strlen(rp_fields[i].help) > 20 && strlen(rp_fields[i].help) < 160);
		CHECK(rp_fields[i].type != F_CYCLE || (rp_fields[i].cy && rp_fields[i].cyv));
	}
	CHECK(rp_conf_load(&c, "", 0) == 0);
	/* numbers: empty is "not set", out of range is refused */
	fi = rp_find(&c.cur, &c.cur.ifc[0].mtu);
	CHECK(fi >= 0 && rp_fparse(&c.cur, fi, " 1400 ", err, sizeof(err)) == 0 && c.cur.ifc[0].mtu == 1400);
	CHECK(rp_fparse(&c.cur, fi, "", err, sizeof(err)) == 0 && c.cur.ifc[0].mtu == RP_UNSET);
	CHECK(rp_fparse(&c.cur, fi, "20", err, sizeof(err)) < 0 && !strcmp(err, "enter 68..65535, or leave it empty"));
	CHECK(rp_fparse(&c.cur, fi, "12x", err, sizeof(err)) < 0);
	fi = rp_find(&c.cur, &c.cur.ifc[0].tcpwindow);
	CHECK(rp_fparse(&c.cur, fi, "0", err, sizeof(err)) == 0 && c.cur.ifc[0].tcpwindow == 0);
	/* strings lose surrounding spaces */
	fi = rp_find(&c.cur, c.cur.hostname);
	CHECK(rp_fparse(&c.cur, fi, "  amy  ", err, sizeof(err)) == 0 && !strcmp(c.cur.hostname, "amy"));
	/* cycles and dependent settings */
	fi = rp_find(&c.cur, &c.cur.ifc[0].dhcp);
	CHECK(rp_fcycle(&c.cur, fi) == 0);
	c.cur.ifc[0].dhcp = 0;
	CHECK(rp_fcycle(&c.cur, fi) == 1);
	CHECK(!rp_fdisabled(&c.cur, rp_find(&c.cur, c.cur.ifc[0].addr)));
	CHECK(rp_fdisabled(&c.cur, rp_find(&c.cur, &c.cur.ifc[0].linklocal)));
	/* the whole model: a static address is needed without DHCP */
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && fi == rp_find(&c.cur, c.cur.ifc[0].addr));
	strcpy(c.cur.ifc[0].addr, "192.168.1.20/24");
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) == 0);
	c.cur.sc[RP_SC_PORT_FIRST] = 50000;
	c.cur.sc[RP_SC_PORT_LAST] = 40000;
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && fi == rp_find(&c.cur, &c.cur.sc[RP_SC_PORT_LAST]));
	/* list entries */
	CHECK(rp_list_entry_valid(P_ALIAS, "10.0.1.2/24", err, sizeof(err)));
	CHECK(!rp_list_entry_valid(P_ALIAS, "10.0.1.300", err, sizeof(err)) && !strncmp(err, "Extra address", 13));
	CHECK(rp_list_entry_valid(P_VLAN, "10 dhcp pcp=4", err, sizeof(err)));
	CHECK(rp_list_entry_valid(P_OTHER, "anything at all", err, sizeof(err)));
	rp_conf_free(&c);
}

/* several cards: two interface lines, a VLAN and addresses on the second
 * card and on its VLAN, a default route with dev and metric */
static const char *multi_conf =
	"# two cards\n"
	"hostname amy\n"
	"interface eth0 device=uaenet.device unit=0\n"
	"dhcp eth0\n"
	"ifconfig eth0 alias 10.0.1.2/24\n"
	"interface eth1 device=a2065.device unit=0   # the second card\n"
	"ifconfig eth1 192.168.2.5/24 up\n"
	"route add default 192.168.2.1 dev eth1 metric 10\n"
	"interface eth1.20 vlan=20 parent=eth1 dhcp pcp=3\n"
	"ifconfig eth1.20 alias 10.20.0.2/24\n"
	"nameserver 192.168.2.1\n";

static void test_multi(void)
{
	struct rp_conf c;
	struct rp_lnames nm;
	struct rp_lvals v;
	char *t, out[RP_LONG], err[160], row[120];
	int k, fi;

	roundtrip("multi", multi_conf);
	CHECK(rp_conf_load(&c, multi_conf, strlen(multi_conf)) == 0);
	CHECK(rp_other_count(&c) == 0);
	CHECK(!strcmp(c.cur.ifc[0].ifname, "eth0") && c.cur.ifc[0].dhcp == 1);
	CHECK(!strcmp(c.cur.ifc[1].ifname, "eth1") && !strcmp(c.cur.ifc[1].device, "a2065.device"));
	CHECK(c.cur.ifc[1].dhcp == 0 && !strcmp(c.cur.ifc[1].addr, "192.168.2.5/24"));
	CHECK(!strcmp(c.cur.ifc[1].gateway, "192.168.2.1") && c.cur.ifc[1].metric == 10);
	CHECK(!c.cur.ifc[2].ifname[0] && !c.cur.ifc[3].ifname[0]);
	CHECK(rp_list_count(&c, RP_LIST_VLAN) == 1 && !strcmp(rp_list_get(&c, RP_LIST_VLAN, 0), "eth1|20 dhcp pcp=3"));
	CHECK(rp_list_count(&c, RP_LIST_ALIAS) == 2);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ALIAS, 0), "10.0.1.2/24"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ALIAS, 1), "eth1.20|10.20.0.2/24"));
	CHECK(rp_iface_find(&c.cur, "ETH1") == 1 && rp_iface_find(&c.cur, "eth2") < 0);
	CHECK(rp_iface_users(&c.cur, 1) == 2);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) == 0);

	/* the forms: names and the cycles */
	rp_lform_names(&c.cur, P_ALIAS, &nm);
	CHECK(nm.n == 3 && !strcmp(nm.name[0], "eth0") && !strcmp(nm.name[1], "eth1") && !strcmp(nm.name[2], "eth1.20"));
	rp_lform_get(P_ALIAS, "eth1.20|10.20.0.2/24", &nm, &v);
	CHECK(v.cy[LA_IF] == 2 && !strcmp(v.tx[LA_ADDR], "10.20.0.2/24"));
	CHECK(rp_lform_put(P_ALIAS, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "eth1.20|10.20.0.2/24"));
	v.cy[LA_IF] = 0;
	CHECK(rp_lform_put(P_ALIAS, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 && !strcmp(out, "10.20.0.2/24"));
	rp_list_row(P_ALIAS, "eth1.20|10.20.0.2/24", &nm, row, sizeof(row));
	CHECK(!strcmp(row, "eth1.20: 10.20.0.2/24") || (fprintf(stderr, "%s\n", row), 0));
	rp_lform_names(&c.cur, P_VLAN, &nm);
	CHECK(nm.n == 2);
	rp_lform_get(P_VLAN, "eth1|20 dhcp pcp=3", &nm, &v);
	CHECK(v.cy[LV_PARENT] == 1 && !strcmp(v.tx[LV_NAME], "eth1.20") && v.cy[LV_PCP] == 4);
	CHECK(rp_lform_put(P_VLAN, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "eth1|20 dhcp pcp=3"));
	rp_list_row(P_VLAN, "eth1|20 dhcp pcp=3", &nm, row, sizeof(row));
	CHECK(!strcmp(row, "eth1.20: DHCP, PCP 3") || (fprintf(stderr, "%s\n", row), 0));
	rp_iface_row(&c.cur.ifc[1], row, sizeof(row));
	CHECK(!strcmp(row, "eth1: a2065.device unit 0, 192.168.2.5/24") || (fprintf(stderr, "%s\n", row), 0));

	/* the fields follow the card chosen */
	rp_ifsel = 1;
	fi = rp_find(&c.cur, c.cur.ifc[1].device);
	CHECK(fi >= 0 && !strcmp(rp_fstr(&c.cur, fi), "a2065.device"));
	CHECK(rp_fparse(&c.cur, fi, "x.device", err, sizeof(err)) == 0 && !strcmp(c.cur.ifc[1].device, "x.device"));
	CHECK(!strcmp(c.cur.ifc[0].device, "uaenet.device"));
	strcpy(c.cur.ifc[1].device, "a2065.device");
	rp_ifsel = 3;                               /* an empty slot: the first card */
	CHECK(rp_ifcur(&c.cur) == 0 && !strcmp(rp_fstr(&c.cur, fi), "uaenet.device"));
	rp_ifsel = 0;

	/* a third card, static, with a router */
	k = rp_iface_add(&c.cur);
	CHECK(k == 2 && !strcmp(c.cur.ifc[2].ifname, "eth2") && c.cur.ifc[2].dhcp == 1);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && rp_ifsel == 2);    /* no device yet */
	strcpy(c.cur.ifc[2].device, "a2065.device");
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && !strcmp(err, "another card uses this device and unit already"));
	c.cur.ifc[2].unit = 1;
	c.cur.ifc[2].dhcp = 0;
	strcpy(c.cur.ifc[2].addr, "172.16.0.9/16");
	strcpy(c.cur.ifc[2].gateway, "172.16.0.1");
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) == 0);
	t = text_of(&c);
	CHECK((t && strstr(t, "route add default 192.168.2.1 dev eth1 metric 10\n"
	                     "interface eth2 device=a2065.device unit=1\n"
	                     "ifconfig eth2 172.16.0.9/16 up\n"
	                     "route add default 172.16.0.1 dev eth2 metric 20\n"
	                     "interface eth1.20")) || (fprintf(stderr, "%s", t), 0));
	free(t);
	rp_conf_commit(&c);

	/* renaming the second card: its lines, VLAN and the VLAN's address follow */
	rp_ifsel = 1;
	fi = rp_find(&c.cur, c.cur.ifc[1].ifname);
	CHECK(rp_fparse(&c.cur, fi, "lan1", err, sizeof(err)) == 0);
	CHECK(rp_fparse(&c.cur, fi, "a.b", err, sizeof(err)) < 0);
	rp_ifsel = 0;
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_VLAN, 0), "lan1|20 dhcp pcp=3"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ALIAS, 1), "lan1.20|10.20.0.2/24"));
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	t = text_of(&c);
	CHECK((t && strstr(t, "interface lan1 device=a2065.device unit=0   # the second card\n"
	                     "ifconfig lan1 192.168.2.5/24 up\n"
	                     "route add default 192.168.2.1 dev lan1 metric 10\n") &&
	      strstr(t, "interface lan1.20 vlan=20 parent=lan1 dhcp pcp=3\n"
	                "ifconfig lan1.20 alias 10.20.0.2/24\n")) || (fprintf(stderr, "%s", t), 0));
	free(t);
	rp_conf_commit(&c);

	/* an address on the third card while Riptide runs */
	CHECK(rp_list_add(&c, RP_LIST_ALIAS, "eth2|172.17.0.9/16") == 0);
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 0 && !strcmp(cmds, "ifconfig eth2 alias 172.17.0.9/16;"));
	t = text_of(&c);
	CHECK(t && strstr(t, "ifconfig eth2 alias 172.17.0.9/16\n"));
	free(t);
	rp_conf_commit(&c);

	/* removing the second card takes its VLAN and their addresses with it */
	rp_iface_delete(&c.cur, 1);
	CHECK(!c.cur.ifc[1].ifname[0] && rp_list_count(&c, RP_LIST_VLAN) == 0 && rp_list_count(&c, RP_LIST_ALIAS) == 2);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) == 0);
	t = text_of(&c);
	CHECK((t && !strstr(t, "lan1") && strstr(t, "interface eth2") && strstr(t, "ifconfig eth0 alias 10.0.1.2/24\n")) ||
	      (fprintf(stderr, "%s", t), 0));
	free(t);
	rp_conf_commit(&c);

	/* removing the first card: the next one (eth2) takes its place */
	CHECK(rp_iface_count(&c.cur) == 2 && rp_iface_users(&c.cur, 0) == 1);   /* its alias */
	rp_iface_delete(&c.cur, 0);
	CHECK(!strcmp(c.cur.ifc[0].ifname, "eth2") && rp_iface_count(&c.cur) == 1);
	CHECK(rp_list_count(&c, RP_LIST_ALIAS) == 1 && !strcmp(rp_list_get(&c, RP_LIST_ALIAS, 0), "172.17.0.9/16"));
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) == 0);
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	t = text_of(&c);
	CHECK((t && !strstr(t, "eth0") && strstr(t, "interface eth2") && strstr(t, "ifconfig eth2 alias 172.17.0.9/16\n")) ||
	      (fprintf(stderr, "%s", t), 0));
	free(t);
	/* the only card stays */
	rp_iface_delete(&c.cur, 0);
	CHECK(!strcmp(c.cur.ifc[0].ifname, "eth2"));
	rp_conf_commit(&c);

	/* a card turned off: "disabled" in the file, taken out of the running
	 * stack at once; on again needs a restart */
	c.cur.ifc[0].disabled = 1;
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 0 && !strcmp(cmds, "interface eth2 delete;"));
	t = text_of(&c);
	CHECK((t && strstr(t, "interface eth2 device=a2065.device unit=1 disabled\n") &&
	       strstr(t, "route add default 172.16.0.1 dev eth2 metric 0\n")) || (fprintf(stderr, "%s", t), 0));
	free(t);
	rp_conf_commit(&c);
	CHECK(c.cur.ifc[0].disabled == 1);
	c.cur.ifc[0].disabled = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	rp_conf_free(&c);

	/* a VLAN or address on a card that is not there: kept as other lines;
	 * a fifth card too */
	{
		static const char *more =
			"interface eth0 device=a.device\n"
			"interface eth1 device=b.device\n"
			"interface eth2 device=c.device\n"
			"interface eth3 device=d.device\n"
			"interface eth4 device=e.device\n"
			"interface eth9.5 vlan=5 parent=eth9 dhcp\n"
			"ifconfig eth9 alias 10.9.0.1/24\n"
			"interface eth1 device=f.device\n";
		roundtrip("more cards", more);
		CHECK(rp_conf_load(&c, more, strlen(more)) == 0);
		CHECK(rp_other_count(&c) == 4 && !strcmp(c.cur.ifc[3].ifname, "eth3"));
		CHECK(rp_iface_add(&c.cur) < 0);
		strcpy(c.cur.ifc[3].ifname, "ETH1");
		CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && rp_ifsel == 3 &&
		      !strcmp(err, "another card has this name already"));
		rp_ifsel = 0;
		rp_conf_free(&c);
	}
	/* entries of another card pass the check before they are added */
	CHECK(rp_list_entry_valid(P_ALIAS, "eth1|192.168.3.5/24", err, sizeof(err)));
	CHECK(rp_list_entry_valid(P_VLAN, "eth1|30 dhcp", err, sizeof(err)));
	CHECK(!rp_list_entry_valid(P_VLAN, "|30 dhcp", err, sizeof(err)));
	CHECK(!rp_list_entry_valid(P_ALIAS, "e h|10.0.0.1/8", err, sizeof(err)));
	CHECK(!rp_list_entry_valid(P_ALIAS, "eth1|bad", err, sizeof(err)));
	/* entries that name a missing card or VLAN */
	CHECK(rp_conf_load(&c, "", 0) == 0);
	CHECK(rp_list_add(&c, RP_LIST_VLAN, "eth5|7 dhcp") == 0);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && strstr(err, "no card eth5"));
	rp_list_set(&c, RP_LIST_VLAN, 0, "");
	CHECK(rp_list_add(&c, RP_LIST_ALIAS, "eth0.7|10.7.0.1/24") == 0);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && strstr(err, "no card or VLAN eth0.7"));
	CHECK(rp_list_add(&c, RP_LIST_VLAN, "7 up") == 0);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) == 0);
	t = text_of(&c);
	CHECK(t && strstr(t, "ifconfig eth0.7 alias 10.7.0.1/24\n") && strstr(t, "interface eth0.7 vlan=7 parent=eth0 up\n"));
	free(t);
	rp_conf_free(&c);
}

/* routes, hosts, neighbours, IPv6 addresses, IPv6 on one card, the DHCP
 * wait: every form the stack takes, some it does not */
static const char *net_conf =
	"hostname amy\n"
	"interface eth0 device=uaenet.device unit=0\n"
	"dhcp eth0 linklocal off wait 30\n"
	"ipv6 eth0 off\n"
	"interface eth1 device=a2065.device unit=0\n"
	"ifconfig eth1 192.168.2.5/24 up\n"
	"route add default 192.168.2.1 dev eth1 metric 10\n"
	"interface eth1.20 vlan=20 parent=eth1 dhcp\n"
	"ifconfig eth1 inet6 2001:db8:1::5/64\n"
	"ifconfig eth1.20 inet6 2001:db8:20::5 prefixlen 48 nodad up\n"
	"ifconfig eth0 inet6 fd00::9 delete\n"
	"route add 10.0.0.0/8 via 192.168.2.2\n"
	"route add -net 10.9.0.0 netmask 255.255.0.0 gw 192.168.2.3 metric 5   # the lab\n"
	"route add -host 10.9.9.9 192.168.2.4\n"
	"route add 192.168.7.0/24 dev eth1.20\n"
	"route add 172.16.0.0/12 reject\n"
	"route add -inet6 2001:db8:99::/48 via 2001:db8:1::1\n"
	"route add default via fe80::1 dev eth1\n"
	"route add 10.8.0.0/16 via 192.168.2.9 mtu 1400\n"
	"host printer 192.168.2.9\n"
	"host nas.home.lan 2001:db8:1::10\n"
	"host printer-too 192.168.2.9 alias\n"
	"arp add 192.168.2.9 00:11:22:33:44:55\n"
	"arp add 2001:db8:1::9 lladdr 00:11:22:33:44:66 dev eth1\n"
	"arp add 192.168.2.10 00:11:22:33:44:77 dev eth1 permanent\n"
	"nameserver 192.168.2.1\n"
	"sysctl net.inet6.ip6.use_tempaddr=2\n"
	"sysctl net.inet6.ip6.accept_rtadv=0\n";

static void e_net(struct rp_model *m)
{
	m->ifc[0].dhcp_wait = RP_UNSET;
	m->ifc[0].ipv6 = -1;
	m->ifc[1].ipv6 = 1;
	m->sc[RP_SC_DAD] = 2;
}

static void test_netpages(void)
{
	struct rp_conf c;
	struct rp_lnames nm;
	struct rp_lvals v;
	char *t, out[RP_LONG], err[200], row[160];
	int fi;

	roundtrip("net pages", net_conf);
	CHECK(rp_conf_load(&c, net_conf, strlen(net_conf)) == 0);
	CHECK(c.cur.ifc[0].dhcp_wait == 30 && c.cur.ifc[0].linklocal == 0 && c.cur.ifc[0].ipv6 == 0 && c.l_ipv6if[0]);
	CHECK(c.cur.ifc[1].ipv6 == -1 && c.cur.ifc[1].dhcp_wait == RP_UNSET);
	CHECK(c.cur.sc[RP_SC_TEMPADDR] == 2 && c.cur.sc[RP_SC_RTADV] == 0 && c.cur.sc[RP_SC_DAD] == RP_UNSET);
	/* IPv6 addresses: on the second card and on its VLAN; the delete line is not ours */
	CHECK(rp_list_count(&c, RP_LIST_ADDR6) == 2);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ADDR6, 0), "eth1|2001:db8:1::5/64"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ADDR6, 1), "eth1.20|2001:db8:20::5/48 nodad"));
	/* routes: every form but the mtu one; the cards' default route is not a list entry */
	CHECK(rp_list_count(&c, RP_LIST_ROUTE) == 7 || (printf("%d routes\n", rp_list_count(&c, RP_LIST_ROUTE)), 0));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 0), "10.0.0.0/8 via 192.168.2.2"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 1), "10.9.0.0/16 via 192.168.2.3 metric 5"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 2), "10.9.9.9/32 via 192.168.2.4"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 3), "192.168.7.0/24 dev eth1.20"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 4), "172.16.0.0/12 reject"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 5), "2001:db8:99::/48 via 2001:db8:1::1"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 6), "default via fe80::1 dev eth1"));
	CHECK(!strcmp(c.cur.ifc[1].gateway, "192.168.2.1") && c.cur.ifc[1].metric == 10);
	/* hosts: name and address; the alias form is not ours */
	CHECK(rp_list_count(&c, RP_LIST_HOST) == 2);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_HOST, 0), "printer 192.168.2.9"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_HOST, 1), "nas.home.lan 2001:db8:1::10"));
	/* neighbours: with and without dev, lladdr; the permanent one is not ours */
	CHECK(rp_list_count(&c, RP_LIST_NEIGH) == 2);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_NEIGH, 0), "192.168.2.9 00:11:22:33:44:55"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_NEIGH, 1), "2001:db8:1::9 00:11:22:33:44:66 dev eth1"));
	CHECK(rp_other_count(&c) == 4 || (printf("%d other\n", rp_other_count(&c)), 0));
	CHECK(!strcmp(rp_other_get(&c, 0), "ifconfig eth0 inet6 fd00::9 delete"));
	CHECK(!strcmp(rp_other_get(&c, 1), "route add 10.8.0.0/16 via 192.168.2.9 mtu 1400"));
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) == 0);
	CHECK(rp_iface_users(&c.cur, 1) == 6);      /* the VLAN, 2 addresses, 2 routes and a neighbour */

	/* edits: change one route (keeps its comment), delete one, add one of
	 * each kind, IPv6 off on eth1, no wait on eth0 */
	CHECK(rp_list_set(&c, RP_LIST_ROUTE, 1, "10.9.0.0/16 via 192.168.2.3 metric 7") == 0);
	CHECK(rp_list_set(&c, RP_LIST_ROUTE, 4, "") == 0);
	CHECK(rp_list_add(&c, RP_LIST_ROUTE, "192.168.9.0/24 via 192.168.2.8 dev eth1 blackhole") == 0);
	CHECK(rp_list_add(&c, RP_LIST_HOST, "tv 192.168.2.20") == 0);
	CHECK(rp_list_set(&c, RP_LIST_HOST, 0, "") == 0);
	CHECK(rp_list_add(&c, RP_LIST_NEIGH, "192.168.2.20 aa:bb:cc:dd:ee:ff dev eth1") == 0);
	CHECK(rp_list_add(&c, RP_LIST_ADDR6, "fd00::1/64 nodad") == 0);
	CHECK(rp_list_set(&c, RP_LIST_ADDR6, 0, "") == 0);
	c.cur.ifc[1].ipv6 = 0;
	c.cur.ifc[0].dhcp_wait = RP_UNSET;
	c.cur.sc[RP_SC_DAD] = 2;
	t = text_of(&c);
	CHECK((t && !strcmp(t,
		"hostname amy\n"
		"interface eth0 device=uaenet.device unit=0\n"
		"dhcp eth0 linklocal off\n"
		"ipv6 eth0 off\n"
		"interface eth1 device=a2065.device unit=0\n"
		"ifconfig eth1 192.168.2.5/24 up\n"
		"route add default 192.168.2.1 dev eth1 metric 10\n"
		"ipv6 eth1 off\n"
		"interface eth1.20 vlan=20 parent=eth1 dhcp\n"
		"ifconfig eth1.20 inet6 2001:db8:20::5 prefixlen 48 nodad up\n"
		"ifconfig eth0 inet6 fd00::1/64 nodad\n"
		"ifconfig eth0 inet6 fd00::9 delete\n"
		"route add 10.0.0.0/8 via 192.168.2.2\n"
		"route add 10.9.0.0/16 via 192.168.2.3 metric 7   # the lab\n"
		"route add -host 10.9.9.9 192.168.2.4\n"
		"route add 192.168.7.0/24 dev eth1.20\n"
		"route add -inet6 2001:db8:99::/48 via 2001:db8:1::1\n"
		"route add default via fe80::1 dev eth1\n"
		"route add 192.168.9.0/24 via 192.168.2.8 dev eth1 blackhole\n"
		"route add 10.8.0.0/16 via 192.168.2.9 mtu 1400\n"
		"host nas.home.lan 2001:db8:1::10\n"
		"host tv 192.168.2.20\n"
		"host printer-too 192.168.2.9 alias\n"
		"arp add 192.168.2.9 00:11:22:33:44:55\n"
		"arp add 2001:db8:1::9 lladdr 00:11:22:33:44:66 dev eth1\n"
		"arp add 192.168.2.20 aa:bb:cc:dd:ee:ff dev eth1\n"
		"arp add 192.168.2.10 00:11:22:33:44:77 dev eth1 permanent\n"
		"nameserver 192.168.2.1\n"
		"sysctl net.inet6.ip6.use_tempaddr=2\n"
		"sysctl net.inet6.ip6.accept_rtadv=0\n"
		"sysctl net.inet6.ip6.dad_count=2\n")) || (printf("%s", t), 0));
	free(t);
	/* the commands for the running stack: removed first, then new */
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 1);     /* the wait: a restart */
	CHECK(!strcmp(cmds, "sysctl net.inet6.ip6.dad_count=2;"
	                    "ifconfig eth1 inet6 2001:db8:1::5 delete;"
	                    "ifconfig eth0 inet6 fd00::1/64 nodad;"
	                    "route del 10.9.0.0/16 via 192.168.2.3 metric 5;"
	                    "route del 172.16.0.0/12;"
	                    "route add 10.9.0.0/16 via 192.168.2.3 metric 7;"
	                    "route add 192.168.9.0/24 via 192.168.2.8 dev eth1 blackhole;"
	                    "arp add 192.168.2.20 aa:bb:cc:dd:ee:ff dev eth1;"
	                    "host del printer;host tv 192.168.2.20;"
	                    "ipv6 eth1 off;") || (printf("%s\n", cmds), 0));
	rp_conf_free(&c);
	/* a fresh file gets its lines in a sensible order */
	CHECK(rp_conf_load(&c, "", 0) == 0);
	CHECK(rp_list_add(&c, RP_LIST_ROUTE, "10.0.0.0/8 via 192.168.1.2") == 0);
	CHECK(rp_list_add(&c, RP_LIST_HOST, "printer 192.168.1.9") == 0);
	CHECK(rp_list_add(&c, RP_LIST_NEIGH, "192.168.1.9 00:11:22:33:44:55") == 0);
	CHECK(rp_list_add(&c, RP_LIST_ADDR6, "2001:db8::5/64") == 0);
	c.cur.ifc[0].ipv6 = 1;
	c.cur.ifc[0].dhcp_wait = 20;
	t = text_of(&c);
	/* (the default interface line is not written until it changes) */
	CHECK((t && !strcmp(t, "dhcp eth0 wait 20\n"
	                       "ipv6 eth0 on\n"
	                       "ifconfig eth0 inet6 2001:db8::5/64\n"
	                       "route add 10.0.0.0/8 via 192.168.1.2\n"
	                       "arp add 192.168.1.9 00:11:22:33:44:55\n"
	                       "host printer 192.168.1.9\n")) || (printf("%s", t), 0));
	free(t);
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 1);
	CHECK(strstr(cmds, "ipv6 eth0 on;") && strstr(cmds, "ifconfig eth0 inet6 2001:db8::5/64;"));
	rp_conf_free(&c);

	/* validation: the entries, and cards that are not there */
	CHECK(rp_valid_route("default via 192.168.1.1") && rp_valid_route("10.0.0.0/8 dev eth0 metric 3"));
	CHECK(rp_valid_route("2001:db8::/32 via 2001:db8::1") && rp_valid_route("::/0 via fe80::1 dev eth0"));
	CHECK(rp_valid_route("172.16.0.0/12 unreachable") && rp_valid_route("default via fe80::1%eth0"));
	CHECK(!rp_valid_route("10.0.0.0/8") && !rp_valid_route("10.0.0.0/8 via 2001:db8::1"));
	CHECK(!rp_valid_route("2001:db8::/32 via 192.168.1.1") && !rp_valid_route("10.0.0.0/33 via 192.168.1.1"));
	CHECK(!rp_valid_route("default via 192.168.1.1 via 192.168.1.2") && !rp_valid_route("default metric x dev eth0"));
	CHECK(!rp_valid_route("default dev eth0 via 192.168.1.1") && !rp_valid_route("default via 192.168.1.1 mtu 1400"));
	CHECK(rp_valid_host("printer 192.168.1.9") && rp_valid_host("nas.lan 2001:db8::9"));
	CHECK(!rp_valid_host("printer") && !rp_valid_host("10.0.0.1 10.0.0.2") && !rp_valid_host("a b c"));
	CHECK(rp_valid_neigh("192.168.1.9 00:11:22:33:44:55") && rp_valid_neigh("fe80::9 00:11:22:33:44:ff dev eth0"));
	CHECK(!rp_valid_neigh("192.168.1.9 00:11:22:33:44") && !rp_valid_neigh("192.168.1.9 00:11:22:33:44:55 eth0"));
	CHECK(rp_valid_addr6("2001:db8::5/64") && rp_valid_addr6("fd00::1/128 nodad"));
	CHECK(!rp_valid_addr6("2001:db8::5") && !rp_valid_addr6("2001:db8::5/64 dad") && !rp_valid_addr6("1.2.3.4/24"));
	CHECK(rp_valid_ip6("fe80::1%eth0", 0) && !rp_valid_ip6("fe80::1/129", 1) && rp_valid_ip6("::1", 0));
	CHECK(rp_valid_mac("00:11:22:33:44:55") && rp_valid_mac("AA:bb:CC:dd:EE:ff") && !rp_valid_mac("00-11-22-33-44-55"));
	CHECK(rp_list_entry_valid(P_ROUTE, "10.0.0.0/8 via 192.168.1.2", err, sizeof(err)));
	CHECK(!rp_list_entry_valid(P_ROUTE, "10.0.0.0/8", err, sizeof(err)) && !strncmp(err, "Route:", 6));
	CHECK(rp_list_entry_valid(P_ADDR6, "eth1|2001:db8::5/64", err, sizeof(err)));
	CHECK(!rp_list_entry_valid(P_HOST, "x", err, sizeof(err)) && !strncmp(err, "Host:", 5));
	CHECK(!rp_list_entry_valid(P_NEIGH, "x", err, sizeof(err)) && !strncmp(err, "Neighbour:", 10));
	CHECK(rp_conf_load(&c, "", 0) == 0);
	CHECK(rp_list_add(&c, RP_LIST_ROUTE, "10.0.0.0/8 dev eth2") == 0);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && rp_vpage == P_ROUTE && strstr(err, "no card or VLAN eth2"));
	CHECK(rp_list_set(&c, RP_LIST_ROUTE, 0, "") == 0);
	CHECK(rp_list_add(&c, RP_LIST_NEIGH, "10.0.0.5 00:11:22:33:44:55 dev eth0.5") == 0);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && rp_vpage == P_NEIGH);
	CHECK(rp_list_set(&c, RP_LIST_NEIGH, 0, "") == 0);
	CHECK(rp_list_add(&c, RP_LIST_ADDR6, "eth3|2001:db8::5/64") == 0);
	CHECK(rp_validate(&c.cur, &fi, err, sizeof(err)) < 0 && rp_vpage == P_ADDR6);
	rp_conf_free(&c);

	/* renaming and removing a card follows into the routes, neighbours
	 * and addresses */
	CHECK(rp_conf_load(&c, net_conf, strlen(net_conf)) == 0);
	rp_iface_rename(&c.cur, 1, "net1");
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 3), "192.168.7.0/24 dev net1.20"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ROUTE, 6), "default via fe80::1 dev net1"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_NEIGH, 1), "2001:db8:1::9 00:11:22:33:44:66 dev net1"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_ADDR6, 1), "net1.20|2001:db8:20::5/48 nodad"));
	rp_iface_delete(&c.cur, 1);
	CHECK(rp_list_count(&c, RP_LIST_ROUTE) == 5 && rp_list_count(&c, RP_LIST_NEIGH) == 1);
	CHECK(rp_list_count(&c, RP_LIST_ADDR6) == 0 && rp_list_count(&c, RP_LIST_VLAN) == 0);
	rp_conf_free(&c);

	/* the forms */
	CHECK(rp_conf_load(&c, net_conf, strlen(net_conf)) == 0);
	rp_lform_names(&c.cur, P_ROUTE, &nm);
	CHECK(nm.n == 4 && !strcmp(nm.name[0], RP_LNAME_ANY) && !strcmp(nm.name[2], "eth1") && !strcmp(nm.name[3], "eth1.20"));
	rp_lform_get(P_ROUTE, "10.9.0.0/16 via 192.168.2.3 dev eth1.20 metric 5 reject", &nm, &v);
	CHECK(!strcmp(v.tx[LR_DEST], "10.9.0.0/16") && !strcmp(v.tx[LR_GW], "192.168.2.3") && v.cy[LR_IF] == 3);
	CHECK(!strcmp(v.tx[LR_METRIC], "5") && v.cy[LR_TYPE] == 1);
	CHECK(rp_lform_put(P_ROUTE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "10.9.0.0/16 via 192.168.2.3 dev eth1.20 metric 5 reject"));
	v.cy[LR_IF] = 0;
	v.tx[LR_GW][0] = 0;
	v.cy[LR_TYPE] = 0;
	CHECK(rp_lform_put(P_ROUTE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LR_GW);
	strcpy(v.tx[LR_GW], "2001:db8::1");
	CHECK(rp_lform_put(P_ROUTE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LR_GW);
	strcpy(v.tx[LR_DEST], "0/0");
	CHECK(rp_lform_put(P_ROUTE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "default via 2001:db8::1 metric 5"));
	rp_list_row(P_ROUTE, "10.9.0.0/16 via 192.168.2.3 dev eth1.20 metric 5 reject", &nm, row, sizeof(row));
	CHECK(!strcmp(row, "10.9.0.0/16 via 192.168.2.3 on eth1.20, metric 5, reject") || (printf("%s\n", row), 0));
	rp_lform_get(P_HOST, "printer 192.168.2.9", &nm, &v);
	CHECK(!strcmp(v.tx[LH_NAME], "printer") && !strcmp(v.tx[LH_ADDR], "192.168.2.9"));
	strcpy(v.tx[LH_ADDR], "192.168.2.300");
	CHECK(rp_lform_put(P_HOST, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LH_ADDR);
	rp_list_row(P_HOST, "printer 192.168.2.9", &nm, row, sizeof(row));
	CHECK(!strcmp(row, "printer = 192.168.2.9"));
	rp_lform_names(&c.cur, P_NEIGH, &nm);
	rp_lform_get(P_NEIGH, "2001:db8:1::9 00:11:22:33:44:66 dev eth1", &nm, &v);
	CHECK(!strcmp(v.tx[LN_ADDR], "2001:db8:1::9") && !strcmp(v.tx[LN_MAC], "00:11:22:33:44:66") && v.cy[LN_IF] == 2);
	CHECK(rp_lform_put(P_NEIGH, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "2001:db8:1::9 00:11:22:33:44:66 dev eth1"));
	rp_list_row(P_NEIGH, out, &nm, row, sizeof(row));
	CHECK(!strcmp(row, "2001:db8:1::9 is 00:11:22:33:44:66 on eth1"));
	rp_lform_names(&c.cur, P_ADDR6, &nm);
	CHECK(nm.n == 3 && !strcmp(nm.name[2], "eth1.20"));
	rp_lform_get(P_ADDR6, "eth1.20|2001:db8:20::5/48 nodad", &nm, &v);
	CHECK(v.cy[L6_IF] == 2 && !strcmp(v.tx[L6_ADDR], "2001:db8:20::5/48") && v.cy[L6_DAD] == 1);
	CHECK(rp_lform_put(P_ADDR6, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "eth1.20|2001:db8:20::5/48 nodad"));
	v.cy[L6_IF] = 0;
	v.cy[L6_DAD] = 0;
	CHECK(rp_lform_put(P_ADDR6, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "2001:db8:20::5/48"));
	strcpy(v.tx[L6_ADDR], "2001:db8::5");
	CHECK(rp_lform_put(P_ADDR6, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == L6_ADDR);
	rp_list_row(P_ADDR6, "eth1.20|2001:db8:20::5/48 nodad", &nm, row, sizeof(row));
	CHECK(!strcmp(row, "eth1.20: 2001:db8:20::5/48, no duplicate check"));
	rp_conf_free(&c);
	CHECK(lform_round(P_ROUTE, "default via 192.168.1.1"));
	{
		/* with "dev eth0": the names of a Routes form, Any first */
		static const struct rp_lnames nm_any = { NULL, 2, { RP_LNAME_ANY, "eth0" } };
		rp_lform_get(P_ROUTE, "10.0.0.0/8 dev eth0 metric 3 blackhole", &nm_any, &v);
		CHECK(v.cy[LR_IF] == 1 && v.cy[LR_TYPE] == 4);
		CHECK(rp_lform_put(P_ROUTE, &v, &nm_any, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
		      !strcmp(out, "10.0.0.0/8 dev eth0 metric 3 blackhole"));
	}
	CHECK(lform_round(P_HOST, "nas.lan 2001:db8::9"));
	CHECK(lform_round(P_NEIGH, "192.168.1.9 00:11:22:33:44:55"));
	CHECK(lform_round(P_ADDR6, "2001:db8::5/64 nodad"));

	/* the Address page's new settings */
	CHECK(rp_conf_load(&c, "", 0) == 0);
	fi = rp_find(&c.cur, &c.cur.ifc[0].dhcp_wait);
	CHECK(fi >= 0 && rp_fparse(&c.cur, fi, "45", err, sizeof(err)) == 0 && c.cur.ifc[0].dhcp_wait == 45);
	CHECK(rp_fparse(&c.cur, fi, "0", err, sizeof(err)) < 0);
	c.cur.ifc[0].dhcp = 0;
	CHECK(rp_fdisabled(&c.cur, fi));
	fi = rp_find(&c.cur, &c.cur.ifc[0].ipv6);
	CHECK(fi >= 0 && rp_fcycle(&c.cur, fi) == 0);
	c.cur.ifc[0].ipv6 = 0;
	CHECK(rp_fcycle(&c.cur, fi) == 2);
	rp_conf_free(&c);
	t = edit(net_conf, e_net);
	CHECK(t && strstr(t, "dhcp eth0 linklocal off\n") && !strstr(t, "ipv6 eth0 off") &&
	      strstr(t, "route add default 192.168.2.1 dev eth1 metric 10\nipv6 eth1 on\n") &&
	      strstr(t, "sysctl net.inet6.ip6.dad_count=2\n"));
	free(t);
}

/* netdev= and mni= cards: the driver goes into the Device field, a change
 * keeps the keyword; a .mni name is written as mni= */
static void test_drvkeys(void)
{
	static const char *in =
		"interface eth0 netdev=DEVS:Networks/genet.device unit=0\n"
		"dhcp eth0\n"
		"interface eth1 mni=z2-am7990.mni unit=1 options=\"FT=2\"\n"
		"dhcp eth1\n";
	struct rp_conf c;
	char *t;

	CHECK(rp_conf_load(&c, in, strlen(in)) == 0);
	CHECK(!strcmp(c.cur.ifc[0].device, "DEVS:Networks/genet.device") && c.cur.ifc[0].drvkey == 1);
	CHECK(!strcmp(c.cur.ifc[1].device, "z2-am7990.mni") && c.cur.ifc[1].drvkey == 2);
	c.cur.ifc[0].unit = 1;
	c.cur.ifc[1].unit = 0;
	t = text_of(&c);
	CHECK((t && strstr(t, "interface eth0 netdev=DEVS:Networks/genet.device unit=1\n") &&
	       strstr(t, "interface eth1 mni=z2-am7990.mni unit=0 options=\"FT=2\"\n")) || (fprintf(stderr, "%s", t), 0));
	free(t);
	rp_conf_free(&c);
}


/* the security policy: zones, defaults, the switch and the rules, in
 * file order */
static const char *pol_conf =
	"interface eth0 device=uaenet.device unit=0\n"
	"dhcp eth0\n"
	"zone Lab eth0.20,eth0.30\n"
	"policy ipv4 in default deny   # protect my Amiga\n"
	"policy ipv6 in default drop log=all\n"
	"policy ipv4 out allow name=\"Web rule\" program=IBrowse,AWeb* proto=tcp port=http,https\n"
	"policy ipv4 out deny address=203.0.113.0/24,198.51.100.7 log=all\n"
	"policy ipv4 in allow zone=Lab program=ftpd proto=tcp port=21\n"
	"policy ipv6 in allow proto=icmp\n"
	"policy ipv4 out allow port=99999\n"                    /* bad: an Other line */
	"policy status\n"                                       /* a command: an Other line */
	"policy off\n";

static int pol_round(int page, const char *entry)
{
	static struct rp_lvals v;
	char out[RP_POLLEN], err[160];
	int fi;

	rp_lform_get(page, entry, &nm_eth0, &v);
	if (rp_lform_put(page, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 || strcmp(out, entry)) {
		fprintf(stderr, "policy form %d: '%s' -> '%s' (%s)\n", page, entry, out, fi >= 0 ? err : "");
		return 0;
	}
	return 1;
}

/* the policy log: a zone's log=, a rule's, the file and syslog lines */
static void test_policy_log(void)
{
	static const char conf[] =
		"interface eth0 device=uaenet.device unit=0\n"
		"zone Lab eth0.20 log=all\n"
		"policy logfile RAM:policy.log size=32\n"
		"policy syslog 10.0.0.9:5140 facility=local4\n"
		"policy logfile RAM:other.log\n"
		"policy syslog nowhere\n";
	static struct rp_conf c;
	char *t;

	roundtrip("policy log", conf);
	/* nothing said: unset, so the editors show them empty */
	CHECK(rp_conf_load(&c, "dhcp eth0\n", 10) == 0);
	CHECK(!c.cur.pol_lfpath[0] && c.cur.pol_lfsize == RP_UNSET && c.cur.pol_lfkeep == RP_UNSET &&
	      !c.cur.pol_slhost[0] && c.cur.pol_slfac == RP_UNSET);
	rp_conf_free(&c);
	CHECK(rp_conf_load(&c, conf, strlen(conf)) == 0);
	CHECK(rp_list_count(&c, RP_LIST_ZONE) == 1 && !strcmp(rp_list_get(&c, RP_LIST_ZONE, 0), "Lab eth0.20 log=all"));
	CHECK(!strcmp(c.cur.pol_lfpath, "RAM:policy.log") && c.cur.pol_lfsize == 32 && c.cur.pol_lfkeep == RP_UNSET);
	CHECK(!strcmp(c.cur.pol_slhost, "10.0.0.9:5140") && c.cur.pol_slfac == 4);
	/* the second of each, and a syslog server that is no address */
	CHECK(rp_other_count(&c) == 2 && !strcmp(rp_other_get(&c, 0), "policy logfile RAM:other.log"));
	c.cur.pol_lfkeep = 5;
	c.cur.pol_slfac = RP_UNSET;
	t = text_of(&c);
	CHECK(strstr(t, "policy logfile RAM:policy.log size=32 keep=5\npolicy syslog 10.0.0.9:5140\n") != NULL);
	free(t);
	/* only what changed: the zones and rules stay */
	cmds[0] = 0;
	rp_conf_commit(&c);
	c.cur.pol_lfpath[0] = 0;
	strcpy(c.cur.pol_slhost, "[2001:db8::9]:601");
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(!strcmp(cmds, "policy logfile off;policy syslog [2001:db8::9]:601;"));
	t = text_of(&c);
	CHECK(!strstr(t, "logfile RAM:policy.log") && strstr(t, "policy syslog [2001:db8::9]:601\n"));
	free(t);
	CHECK(rp_valid_logpath("RAM:policy.log") && rp_valid_logpath("Work:Logs/p.log"));
	CHECK(!rp_valid_logpath("RAM:") && !rp_valid_logpath("a b") && !rp_valid_logpath("off") &&
	      !rp_valid_logpath("x\"y") && !rp_valid_logpath(""));
	CHECK(rp_valid_sysloghost("10.0.0.1") && rp_valid_sysloghost("10.0.0.1:514") && rp_valid_sysloghost("::1") &&
	      rp_valid_sysloghost("[::1]:514"));
	CHECK(!rp_valid_sysloghost("10.0.0.1:0") && !rp_valid_sysloghost("loghost") && !rp_valid_sysloghost("[::1") &&
	      !rp_valid_sysloghost("[::1]x") && !rp_valid_sysloghost("10.0.0.1:70000"));
	/* the zone and rule forms: As zone writes nothing, Denied says so */
	CHECK(rp_valid_zone("Lab eth0 log=off") && !rp_valid_zone("Lab eth0 log=loud") && !rp_valid_zone("Lab eth0 x"));
	CHECK(pol_round(P_ZONE, "Lab eth0 log=off") && pol_round(P_ZONE, "Lab eth0 log=all") &&
	      pol_round(P_ZONE, "Lab eth0"));
	CHECK(pol_round(P_PRULE, "ipv4 in allow proto=icmp log=denied") &&
	      pol_round(P_PRULE, "ipv4 in allow proto=icmp log=off") && pol_round(P_PRULE, "ipv4 in allow proto=icmp"));
}

/* apps: "policy app" lines, the Apps page, app= in the rule form */
static void test_policy_apps(void)
{
	static const char conf[] =
		"interface eth0 device=uaenet.device unit=0\n"
		"zone Lab eth0.20\n"
		"policy app Games tcp/27015 udp/27015-27030,3478\n"
		"policy ipv4 out allow name=\"Play\" app=Games,ping\n"
		"policy app web tcp/8080\n";
	static struct rp_conf c;
	static struct rp_lvals v;
	static struct rp_lnames nm;
	char out[RP_POLLEN], err[160], row[200];
	char *t;
	int fi;

	roundtrip("policy apps", conf);
	CHECK(rp_conf_load(&c, conf, strlen(conf)) == 0);
	CHECK(rp_list_count(&c, RP_LIST_APP) == 1 &&
	      !strcmp(rp_list_get(&c, RP_LIST_APP, 0), "Games tcp/27015 udp/27015-27030,3478"));
	/* a built-in name is not an app of one's own: kept as it is */
	CHECK(rp_other_count(&c) == 1 && !strcmp(rp_other_get(&c, 0), "policy app web tcp/8080"));
	/* a new app goes after the others, before the rules */
	CHECK(rp_list_add(&c, RP_LIST_APP, "Radio tcp/8000") == 0);
	t = text_of(&c);
	CHECK(strstr(t, "policy app Games tcp/27015 udp/27015-27030,3478\npolicy app Radio tcp/8000\n"
	                "policy ipv4 out allow name=\"Play\"") != NULL);
	free(t);
	/* Apply: the rules go, the apps are made again, then the rules */
	cmds[0] = 0;
	rp_conf_commit(&c);
	CHECK(rp_list_set(&c, RP_LIST_APP, 1, "") == 0);
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(strstr(cmds, "policy flush;zone Lab eth0.20;policy app Radio;policy app Games tcp/27015 "
	                   "udp/27015-27030,3478;policy ipv4 out allow") != NULL ||
	      (fprintf(stderr, "%s\n", cmds), 0));
	rp_conf_free(&c);
	/* the first app of a file with no zones or rules */
	{
		static const char bare[] = "interface eth0 device=uaenet.device unit=0\npolicy ipv4 in default deny\n";
		CHECK(rp_conf_load(&c, bare, strlen(bare)) == 0);
		CHECK(rp_list_add(&c, RP_LIST_APP, "Games tcp/27015") == 0);
		CHECK(rp_list_add(&c, RP_LIST_POLICY, "ipv4 out allow app=Games") == 0);
		t = text_of(&c);
		CHECK(strstr(t, "policy ipv4 in default deny\npolicy app Games tcp/27015\npolicy ipv4 out allow app=Games\n") ||
		      (fprintf(stderr, "%s\n", t), 0));
		free(t);
		rp_conf_free(&c);
	}
	/* validators */
	CHECK(rp_valid_app("Games tcp/27015 udp/27015-27030 icmp") && rp_valid_app("All-TCP tcp"));
	CHECK(!rp_valid_app("web tcp/80") && !rp_valid_app("Games") && !rp_valid_app("Games sctp/9") &&
	      !rp_valid_app("Games tcp/") && !rp_valid_app("Games tcp/any") && !rp_valid_app("a.b tcp") &&
	      !rp_valid_app("Games tcp/1,2,3,4,5,6,7,8,9"));
	CHECK(rp_valid_policy("ipv4 out allow app=web,dns") && rp_valid_policy("ipv4 out allow app=web sport=1024-65535"));
	/* 0.43: names and patterns in address= */
	CHECK(rp_valid_policy("ipv4 out deny address=*.ads.example,tracker.example,192.0.2.0/24") &&
	      rp_valid_policy("ipv6 out deny address=2001:db8::/32,www.my-site.example"));
	CHECK(!rp_valid_policy("ipv4 out deny address=bad/name") && !rp_valid_policy("ipv4 out deny address=a b"));
	CHECK(!rp_valid_policy("ipv4 out allow app=web proto=tcp") && !rp_valid_policy("ipv4 out allow app=web port=80") &&
	      !rp_valid_policy("ipv4 out allow app=a,b,c,d,e") && !rp_valid_policy("ipv4 out allow app=a.b"));
	/* the forms */
	CHECK(pol_round(P_APP, "Games tcp/27015 udp/27015-27030,3478"));
	CHECK(pol_round(P_PRULE, "ipv4 out allow name=\"Browse\" program=AWeb app=web,dns"));
	rp_lform_get(P_APP, NULL, &nm_eth0, &v);
	strcpy(v.tx[LAP_NAME], "mail");
	strcpy(v.tx[LAP_PORTS], "tcp/25");
	CHECK(rp_lform_put(P_APP, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LAP_NAME &&
	      strstr(err, "built in"));
	strcpy(v.tx[LAP_NAME], "Mine");
	strcpy(v.tx[LAP_PORTS], "tcp/0");
	CHECK(rp_lform_put(P_APP, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LAP_PORTS);
	/* the rule form: an app with a protocol or ports; unknown zones and apps */
	rp_lform_get(P_PRULE, "ipv4 out allow app=web", &nm_eth0, &v);
	CHECK(rp_lform_disabled(LP_PROTO, &v) && rp_lform_disabled(LP_DPORT, &v) && !rp_lform_disabled(LP_SPORT, &v));
	v.cy[LP_PROTO] = 1;
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_PROTO);
	v.cy[LP_PROTO] = 0;
	strcpy(v.tx[LP_DPORT], "80");
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_DPORT);
	CHECK(rp_conf_load(&c, conf, strlen(conf)) == 0);
	rp_lform_names(&c.cur, P_PRULE, &nm);
	rp_lform_get(P_PRULE, "ipv4 out allow zone=Lab app=Games,dns", &nm, &v);
	CHECK(rp_lform_put(P_PRULE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0);
	strcpy(v.tx[LP_APP], "Games,Nope");
	CHECK(rp_lform_put(P_PRULE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_APP &&
	      strstr(err, "no such app"));
	strcpy(v.tx[LP_APP], "dns");
	strcpy(v.tx[LP_DZONE], "Nowhere");
	CHECK(rp_lform_put(P_PRULE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_DZONE &&
	      strstr(err, "no such zone"));
	strcpy(v.tx[LP_DZONE], "Amiga");
	CHECK(rp_lform_put(P_PRULE, &v, &nm, out, sizeof(out), &fi, err, sizeof(err)) == 0);
	rp_conf_free(&c);
	/* the pick lists */
	{
		static char rows[RP_PICKMAX][RP_PICKLEN];
		char txt[RP_LFTEXT];
		int n;
		CHECK(rp_conf_load(&c, conf, strlen(conf)) == 0);
		n = rp_pick_rows(&c.cur, LP_DZONE, rows, RP_PICKMAX);
		CHECK(n == 3 && !strcmp(rows[0], "Any (every interface)") && !strncmp(rows[1], "Other (", 7) &&
		      !strcmp(rows[2], "Lab (eth0.20)"));
		n = rp_pick_rows(&c.cur, LP_APP, rows, RP_PICKMAX);
		CHECK((n == 1 + RT_POL_NBUILTIN && !strcmp(rows[0], "Games (tcp/27015 udp/27015-27030,3478)") &&
		       !strcmp(rows[1], "web (tcp/80,443 udp/443)")) || (fprintf(stderr, "%s|%s\n", rows[0], rows[1]), 0));
		CHECK(rp_pick_rows(&c.cur, LP_NAME, rows, RP_PICKMAX) == 0 && rp_pick_rows(&c.cur, LP_APP, rows, 2) == 2);
		rp_conf_free(&c);
		strcpy(txt, "Home");
		rp_pick_apply(LP_DZONE, "Lab (eth0.20)", txt, sizeof(txt));
		CHECK(!strcmp(txt, "Lab"));
		rp_pick_apply(LP_DZONE, "Any (every interface)", txt, sizeof(txt));
		CHECK(!txt[0]);
		rp_pick_apply(LP_APP, "web (tcp/80,443 udp/443)", txt, sizeof(txt));
		rp_pick_apply(LP_APP, "dns (udp/53 tcp/53)", txt, sizeof(txt));
		rp_pick_apply(LP_APP, "web (tcp/80,443 udp/443)", txt, sizeof(txt));   /* there already */
		CHECK(!strcmp(txt, "web,dns") || (fprintf(stderr, "%s\n", txt), 0));
		strcpy(txt, "ssh, ");
		rp_pick_apply(LP_APP, "Games (tcp/27015)", txt, sizeof(txt));
		CHECK(!strcmp(txt, "ssh,Games"));
	}
	/* rows and columns */
	rp_list_row(P_APP, "Games tcp/27015 udp/3478", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "Games: tcp/27015 udp/3478") || (fprintf(stderr, "%s\n", row), 0));
	rp_list_row(P_PRULE, "ipv4 out allow name=\"Play\" app=Games,ping", &nm_eth0, row, sizeof(row));
	CHECK(strstr(row, "\"Play\" any program, Games,ping") || (fprintf(stderr, "%s\n", row), 0));
	{
		char col[9][RP_PCOLW];
		memset(col, 0, sizeof(col));
		rp_pol_cols(0, "ipv4 out allow app=web,dns", col);
		CHECK(!strcmp(col[6], "web,dns") || (fprintf(stderr, "%s\n", col[6]), 0));
	}
}

static void test_policy(void)
{
	static struct rp_conf c;
	static struct rp_lvals v;
	char *t, out[RP_POLLEN], err[160], row[200];
	int fi;

	roundtrip("policy", pol_conf);
	CHECK(rp_conf_load(&c, pol_conf, strlen(pol_conf)) == 0);
	CHECK(rp_list_count(&c, RP_LIST_ZONE) == 1 && !strcmp(rp_list_get(&c, RP_LIST_ZONE, 0), "Lab eth0.20,eth0.30"));
	CHECK(rp_list_count(&c, RP_LIST_POLICY) == 4);
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_POLICY, 0),
	              "ipv4 out allow name=\"Web rule\" program=IBrowse,AWeb* proto=tcp port=http,https"));
	CHECK(!strcmp(rp_list_get(&c, RP_LIST_POLICY, 3), "ipv6 in allow proto=icmp"));
	CHECK(c.cur.pol_def[1] == 1 && c.cur.pol_dlog[1] == -1 && c.cur.pol_def[3] == 2 && c.cur.pol_dlog[3] == 2);
	CHECK(c.cur.pol_def[0] == -1 && c.cur.pol_def[2] == -1 && c.cur.pol_on == 0);
	CHECK(rp_other_count(&c) == 2 && !strcmp(rp_other_get(&c, 0), "policy ipv4 out allow port=99999") &&
	      !strcmp(rp_other_get(&c, 1), "policy status"));
	/* the editor's changes: a default, the switch, a rule moved up, one
	 * added first, one deleted, a zone added */
	c.cur.pol_def[0] = 1;                 /* outbound IPv4: deny */
	c.cur.pol_def[3] = -1;                /* IPv6 inbound: keeps its log= */
	c.cur.pol_on = -1;
	CHECK(rp_list_move(&c, RP_LIST_POLICY, 1, -1) == 0);
	CHECK(rp_list_move(&c, RP_LIST_POLICY, 0, -1) == -1 && rp_list_move(&c, RP_LIST_POLICY, 3, 1) == -1);
	CHECK(rp_list_set(&c, RP_LIST_POLICY, 3, "") == 0);
	CHECK(rp_list_add(&c, RP_LIST_POLICY, "ipv4 in allow name=\"SSH\" proto=tcp port=22") == 0);
	CHECK(rp_list_move(&c, RP_LIST_POLICY, 3, -1) == 2 && rp_list_move(&c, RP_LIST_POLICY, 2, -1) == 1 &&
	      rp_list_move(&c, RP_LIST_POLICY, 1, -1) == 0);
	CHECK(rp_list_add(&c, RP_LIST_ZONE, "Home eth1") == 0);
	t = text_of(&c);
	CHECK(!strcmp(t,
		"interface eth0 device=uaenet.device unit=0\n"
		"dhcp eth0\n"
		"zone Lab eth0.20,eth0.30\n"
		"zone Home eth1\n"
		"policy ipv4 in default deny   # protect my Amiga\n"
		"policy ipv6 in default allow log=all\n"
		"policy ipv4 out default deny\n"
		"policy ipv4 in allow name=\"SSH\" proto=tcp port=22\n"
		"policy ipv4 out deny address=203.0.113.0/24,198.51.100.7 log=all\n"
		"policy ipv4 out allow name=\"Web rule\" program=IBrowse,AWeb* proto=tcp port=http,https\n"
		"policy ipv4 in allow zone=Lab program=ftpd proto=tcp port=21\n"
		"policy ipv4 out allow port=99999\n"
		"policy status\n"));
	free(t);
	/* the stack gets all of it again */
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(!strcmp(cmds, "policy flush;zone Lab eth0.20,eth0.30;zone Home eth1;policy ipv4 out default deny;"
	                    "policy ipv4 in default deny;policy ipv6 in default allow log=all;"
	                    "policy ipv4 in allow name=\"SSH\" proto=tcp port=22;"
	                    "policy ipv4 out deny address=203.0.113.0/24,198.51.100.7 log=all;"
	                    "policy ipv4 out allow name=\"Web rule\" program=IBrowse,AWeb* proto=tcp port=http,https;"
	                    "policy ipv4 in allow zone=Lab program=ftpd proto=tcp port=21;policy on;"));
	rp_conf_commit(&c);
	/* a zone removed */
	CHECK(rp_list_set(&c, RP_LIST_ZONE, 0, "") == 0);
	CHECK(rp_list_set(&c, RP_LIST_POLICY, 3, "") == 0);
	cmds[0] = 0;
	CHECK(rp_live_commands(&c, collect, NULL) == 0);
	CHECK(strstr(cmds, "policy flush;zone Lab;zone Home eth1;") == cmds);
	rp_conf_free(&c);
	/* the first rule in a file without any */
	CHECK(rp_conf_load(&c, "dhcp eth0\n", 10) == 0);
	CHECK(rp_list_add(&c, RP_LIST_POLICY, "ipv4 in deny proto=tcp port=23") == 0);
	c.cur.pol_def[1] = 2;
	t = text_of(&c);
	CHECK(!strcmp(t, "dhcp eth0\npolicy ipv4 in default drop\npolicy ipv4 in deny proto=tcp port=23\n"));
	free(t);
	rp_conf_free(&c);

	/* validation */
	CHECK(rp_valid_policy("ipv4 out allow") && rp_valid_policy("ipv6 in drop address=2001:db8::/32,fd00::1-fd00::ff"));
	CHECK(rp_valid_policy("ipv4 out deny address=10.0.0.1-10.0.0.9,192.168.0.0/16 port=8000-8080,ssh proto=udp"));
	CHECK(rp_valid_policy("ipv4 out allow name=\"Two words\" disabled zone=Amiga log=off"));
	CHECK(!rp_valid_policy("ipv4 out maybe") && !rp_valid_policy("ipv5 out allow") && !rp_valid_policy("ipv4 up allow"));
	CHECK(!rp_valid_policy("ipv4 out allow address=10.0.0.9-10.0.0.1") && !rp_valid_policy("ipv4 out allow address=2001:db8::1"));
	CHECK(!rp_valid_policy("ipv6 out allow address=10.0.0.1") && !rp_valid_policy("ipv4 out allow port=0"));
	CHECK(!rp_valid_policy("ipv4 out allow proto=icmp port=80") && !rp_valid_policy("ipv4 out allow colour=red"));
	CHECK(!rp_valid_policy("ipv4 out allow name=\"open") && !rp_valid_policy("ipv4 out allow port=90-80"));
	CHECK(!rp_valid_policy("ipv4 out allow name=\"a name far longer than thirty-one\""));
	CHECK(rp_valid_zone("Lab eth0.20,eth1*") && !rp_valid_zone("Amiga eth0") && !rp_valid_zone("Lab") &&
	      !rp_valid_zone("La b eth0") && !rp_valid_zone("Lab eth0,,eth1") && !rp_valid_zone("Lab eth0 x"));

	/* the forms */
	CHECK(pol_round(P_PRULE, "ipv4 out allow"));
	CHECK(pol_round(P_PRULE, "ipv6 in drop name=\"No scans\" address=2001:db8::/32 proto=tcp port=1-1024 log=all"));
	CHECK(pol_round(P_PRULE, "ipv4 out allow name=\"Web\" program=IBrowse,AWeb* zone=Lab address=10.0.0.0/8 "
	                         "proto=tcp port=http,https log=off disabled"));
	CHECK(pol_round(P_PRULE, "ipv4 in allow proto=icmp"));
	CHECK(pol_round(P_ZONE, "Lab eth0.20,eth0.30"));
	rp_lform_get(P_PRULE, NULL, &nm_eth0, &v);
	CHECK(v.cy[LP_FAM] == 0 && v.cy[LP_DIR] == 0 && v.cy[LP_ACT] == 0 && v.cy[LP_STATE] == 0);
	strcpy(v.tx[LP_DADDR], "10.0.0.300");
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_DADDR);
	strcpy(v.tx[LP_DADDR], "");
	strcpy(v.tx[LP_DPORT], "80");
	v.cy[LP_PROTO] = 3;
	CHECK(rp_lform_disabled(LP_DPORT, &v));
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_PROTO);
	v.cy[LP_PROTO] = 1;
	strcpy(v.tx[LP_NAME], "Say \"hi\"");
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_NAME);
	strcpy(v.tx[LP_NAME], " Web ");
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "ipv4 out allow name=\"Web\" proto=tcp port=80"));
	rp_lform_get(P_ZONE, NULL, &nm_eth0, &v);
	strcpy(v.tx[LZ_NAME], "Amiga");
	strcpy(v.tx[LZ_IFS], "eth0");
	CHECK(rp_lform_put(P_ZONE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LZ_NAME);
	strcpy(v.tx[LZ_NAME], "other");
	CHECK(rp_lform_put(P_ZONE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LZ_NAME);
	/* a zone's own inbound default */
	strcpy(v.tx[LZ_NAME], "Public");
	v.cy[LZ_IN] = 3;
	v.cy[LZ_LOG] = 2;
	CHECK(rp_lform_put(P_ZONE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "Public eth0 in=drop log=all"));
	CHECK(pol_round(P_ZONE, "Home eth0 in=allow") && pol_round(P_ZONE, "Public ppp0 in=deny log=off"));
	CHECK(rp_valid_zone("Home eth0 log=all in=allow") && !rp_valid_zone("Home eth0 in=maybe") &&
	      !rp_valid_zone("Home eth0 in=deny in=drop") && !rp_valid_zone("Home eth0 log=all log=off"));
	rp_list_row(P_ZONE, "Public ppp0 in=drop", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "Public: ppp0, inbound drop") || (fprintf(stderr, "%s\n", row), 0));
	CHECK(rp_valid_policy("ipv4 in deny zone=Other") && rp_valid_policy("ipv4 in deny zone=Amiga"));
	v.cy[LZ_IN] = v.cy[LZ_LOG] = 0;
	{
		static const char zc[] = "zone Public ppp0 in=drop log=all\nzone Home eth0 log=off in=allow\n";
		static struct rp_conf zcf;
		roundtrip("zone in=", zc);
		CHECK(rp_conf_load(&zcf, zc, strlen(zc)) == 0 && rp_list_count(&zcf, RP_LIST_ZONE) == 2 &&
		      !strcmp(rp_list_get(&zcf, RP_LIST_ZONE, 1), "Home eth0 log=off in=allow"));
		rp_conf_free(&zcf);
	}
	strcpy(v.tx[LZ_NAME], "Lab");
	strcpy(v.tx[LZ_IFS], "eth0.20 eth0.30");
	CHECK(rp_lform_put(P_ZONE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "Lab eth0.20,eth0.30"));
	/* the rows */
	rp_list_row(P_PRULE, "ipv4 in deny name=\"Telnet\" program=telnetd proto=tcp port=23 address=10.0.0.0/8 zone=Lab",
	            &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "IPv4 in:  Deny \"Telnet\" telnetd, TCP port 23, from 10.0.0.0/8, zone Lab"));
	rp_list_row(P_PRULE, "ipv6 out allow disabled", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "IPv6 out: Allow (disabled) any program"));
	/* the columns: # Name Type Source Source-port/app Destination Dest-port/app Action Options */
	{
		static char col[RP_PCOLS][RP_PCOLW];
		static const struct {
			int i;
			const char *e, *want;
		} cc[] = {
			{ 0, "ipv4 out allow name=\"Web\" program=IBrowse,AWeb* zone=Lab address=10.0.0.0/8 proto=tcp port=80,443",
			  "1|Web|IPv4 out|This Amiga|IBrowse,AWeb*|Lab: 10.0.0.0/8|TCP 80,443|Allow|" },
			{ 4, "ipv4 in deny program=sshd address=192.0.2.0/24 proto=tcp sport=1-1023 port=22 log=all disabled",
			  "5|Rule 5|IPv4 in|192.0.2.0/24|TCP 1-1023|This Amiga|sshd, TCP 22|Deny|disabled, log all" },
			{ 1, "ipv6 in drop zone=Lab proto=icmp log=off",
			  "2|Rule 2|IPv6 in|Lab|any|This Amiga|ICMP|Drop|no log" },
			{ 2, "ipv4 out allow program=sntp proto=udp sport=123 port=123",
			  "3|Rule 3|IPv4 out|This Amiga|sntp, UDP 123|any|UDP 123|Allow|" },
			{ 3, "ipv4 out deny port=25", "4|Rule 4|IPv4 out|This Amiga|any|any|25|Deny|" },
		};
		int k, j;
		for (k = 0; k < (int)(sizeof(cc) / sizeof(cc[0])); k++) {
			char got[600];
			size_t n = 0;
			rp_pol_cols(cc[k].i, cc[k].e, col);
			for (j = 0; j < RP_PCOLS; j++)
				n += (size_t)snprintf(got + n, sizeof(got) - n, "%s%s", j ? "|" : "", col[j]);
			if (strcmp(got, cc[k].want))
				fprintf(stderr, "FAIL columns of '%s':\n  got  %s\n  want %s\n", cc[k].e, got, cc[k].want), failures++;
			checks++;
		}
	}
	/* the sides follow the direction: what was typed moves across */
	rp_lform_get(P_PRULE, "ipv4 out allow program=IBrowse zone=Lab address=10.0.0.1", &nm_eth0, &v);
	CHECK(!strcmp(v.tx[LP_SADDR], RP_THIS_AMIGA) && !strcmp(v.tx[LP_DADDR], "10.0.0.1") &&
	      !strcmp(v.tx[LP_SAPP], "IBrowse") && !v.tx[LP_DAPP][0] && !strcmp(v.tx[LP_DZONE], "Lab"));
	CHECK(rp_lform_disabled(LP_SADDR, &v) && rp_lform_disabled(LP_SZONE, &v) && rp_lform_disabled(LP_DAPP, &v) &&
	      !rp_lform_disabled(LP_DADDR, &v) && !rp_lform_disabled(LP_SPORT, &v));
	v.cy[LP_DIR] = 1;
	rp_lform_update(P_PRULE, &v, &nm_eth0);
	CHECK(!strcmp(v.tx[LP_SADDR], "10.0.0.1") && !strcmp(v.tx[LP_DADDR], RP_THIS_AMIGA) &&
	      !strcmp(v.tx[LP_DAPP], "IBrowse") && !v.tx[LP_SAPP][0] && !strcmp(v.tx[LP_SZONE], "Lab") &&
	      !v.tx[LP_DZONE][0]);
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "ipv4 in allow program=IBrowse zone=Lab address=10.0.0.1"));
	strcpy(v.tx[LP_SPORT], "domain");
	strcpy(v.tx[LP_DPORT], "1024-65535");
	v.cy[LP_PROTO] = 2;
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) == 0 &&
	      !strcmp(out, "ipv4 in allow program=IBrowse zone=Lab address=10.0.0.1 proto=udp sport=domain port=1024-65535"));
	strcpy(v.tx[LP_SPORT], "0");
	CHECK(rp_lform_put(P_PRULE, &v, &nm_eth0, out, sizeof(out), &fi, err, sizeof(err)) < 0 && fi == LP_SPORT);
	CHECK(pol_round(P_PRULE, "ipv6 in allow zone=Lab address=fd00::/8 proto=tcp sport=1024-65535 port=ssh"));
	CHECK(rp_valid_policy("ipv4 in allow proto=udp sport=53") && !rp_valid_policy("ipv4 in allow proto=icmp sport=53"));
	rp_list_row(P_ZONE, "Lab eth0.20", &nm_eth0, row, sizeof(row));
	CHECK(!strcmp(row, "Lab: eth0.20"));
	CHECK(rp_list_entry_valid(P_PRULE, "ipv4 out allow", err, sizeof(err)) &&
	      !rp_list_entry_valid(P_PRULE, "ipv4 out", err, sizeof(err)) && strstr(err, "Rule:"));
}

int main(void)
{
	test_fields();
	test_defaults();
	test_roundtrips();
	test_parse();
	test_edits();
	test_other();
	test_valid();
	test_live();
	test_p3_parse();
	test_p3_edits();
	test_mtup();
	test_ecn();
	test_p3_valid();
	test_p3_live();
	test_vlan();
	test_lforms();
	test_dns();
	test_linklocal();
	test_multi();
	test_netpages();
	test_live_applied();
	test_drvkeys();
	test_policy();
	test_policy_log();
	test_policy_apps();
	printf("t_prefs_conf: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
