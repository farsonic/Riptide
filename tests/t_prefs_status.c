/*
 * Riptide - tests of RiptidePrefs' Status page model and wording
 * (src/amiga/prefs/prefs_status.c): rates over counters that wrap, the
 * CPU share, graph scales and history, the text of each part, and the
 * model fed with table records the way the editor reads them; the
 * Counters page fed with a running stack's tables, before and after
 * traffic.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/amiga/prefs/prefs_status.c"
#include "../src/amiga/prefs/prefs_counters.c"
#include "rt/riptide.h"

static int checks, failures;

#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECK_STR(a, b) do { checks++; if (strcmp((a), (b))) { failures++; \
	printf("FAIL %s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__, (a), (b)); } } while (0)

static u32 ip(int a, int b, int c, int d)
{
	u32 v;
	u8 *p = (u8 *)&v;
	p[0] = (u8)a; p[1] = (u8)b; p[2] = (u8)c; p[3] = (u8)d;
	return v;
}

static void test_rates(void)
{
	CHECK(rp_rate(100, 1100, 1000) == 1000);
	CHECK(rp_rate(0xfffffc00UL, 0x400, 1000) == 0x800);       /* wrapped */
	CHECK(rp_rate(0, 2000000000UL, 2000) == 1000000000UL);    /* no overflow */
	CHECK(rp_rate(5, 9, 0) == 0);
	CHECK(rp_rate(0, 4000000000UL, 4000) == 1000000000UL);
	CHECK(rp_cpu_permille(0, 0, 500, 1000) == 500);
	CHECK(rp_cpu_permille(0, 0, 0, 709379) == 1000);
	CHECK(rp_cpu_permille(100, 0, 100 + 709379 / 4, 709379) == 750);
	CHECK(rp_cpu_permille(0, 0, 2000, 1000) == 0);            /* more idle than time: 0 */
	CHECK(rp_cpu_permille(0, 0xffffff00UL, 0, 0x100) == 1000); /* clock wrapped */
	CHECK(rp_cpu_permille(0, 0, 0, 0) == 0);
	{ u32 x = rp_cpu_permille(0, 0, 7093790 / 10, 7093790); CHECK(x >= 899 && x <= 900); } /* 10 s at the E clock */
}

static void test_scale(void)
{
	struct rp_hist h;
	int i;

	CHECK(rp_nice_scale(0, 0) == 1);
	CHECK(rp_nice_scale(3, 0) == 5);
	CHECK(rp_nice_scale(7, 0) == 10);
	CHECK(rp_nice_scale(10, 0) == 10);
	CHECK(rp_nice_scale(1001, 0) == 2000);
	CHECK(rp_nice_scale(150, 1024) == 2000);
	CHECK(rp_nice_scale(4000000000UL, 0) == 0xffffffffUL);
	CHECK(rp_scale_y(50, 100, 40) == 20);
	CHECK(rp_scale_y(150, 100, 40) == 40);
	CHECK(rp_scale_y(0, 100, 40) == 0);
	CHECK(rp_scale_y(3000000000UL, 4000000000UL, 100) == 75);
	CHECK(rp_scale_y(5, 0, 40) == 0);
	rp_hist_clear(&h);
	CHECK(h.n == 0 && rp_hist_max(&h, -1) == 0);
	for (i = 0; i < 70; i++)
		rp_hist_push(&h, (u32)i, (u32)(200 - i));
	CHECK(h.n == RP_HIST);
	CHECK(rp_hist_at(&h, 0, 0) == 10);                       /* the oldest left */
	CHECK(rp_hist_at(&h, 0, RP_HIST - 1) == 69);
	CHECK(rp_hist_at(&h, 1, RP_HIST - 1) == 131);
	CHECK(rp_hist_max(&h, 0) == 69);
	CHECK(rp_hist_max(&h, 1) == 190);
	CHECK(rp_hist_max(&h, -1) == 190);
	CHECK(rp_hist_at(&h, 0, RP_HIST) == 0);
}

static void test_words(void)
{
	char b[80];
	u8 a6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	u8 a4[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2 };

	rp_fmt_bytes(b, sizeof(b), 0, 512); CHECK_STR(b, "512 B");
	rp_fmt_bytes(b, sizeof(b), 0, 12595); CHECK_STR(b, "12.2 KB");
	rp_fmt_bytes(b, sizeof(b), 0, 1024); CHECK_STR(b, "1.00 KB");
	rp_fmt_bytes(b, sizeof(b), 0, 4781507); CHECK_STR(b, "4.56 MB");
	rp_fmt_bytes(b, sizeof(b), 0, 1048575); CHECK_STR(b, "1023 KB");
	rp_fmt_bytes(b, sizeof(b), 1, 0); CHECK_STR(b, "4.00 GB");
	rp_fmt_rate(b, sizeof(b), 0); CHECK_STR(b, "0 B/s");
	rp_fmt_rate(b, sizeof(b), 713728); CHECK_STR(b, "697 KB/s");
	rp_fmt_count(b, sizeof(b), 0); CHECK_STR(b, "0");
	rp_fmt_count(b, sizeof(b), 999); CHECK_STR(b, "999");
	rp_fmt_count(b, sizeof(b), 1234567); CHECK_STR(b, "1 234 567");
	rp_fmt_count(b, 5, 1234567); CHECK_STR(b, "1 23");      /* cut, still ended */
	rp_fmt_dur(b, sizeof(b), 45); CHECK_STR(b, "45 s");
	rp_fmt_dur(b, sizeof(b), 720); CHECK_STR(b, "12 min");
	rp_fmt_dur(b, sizeof(b), 3 * 3600 + 5 * 60); CHECK_STR(b, "3 h 05 min");
	rp_fmt_dur(b, sizeof(b), 2 * 86400 + 4 * 3600); CHECK_STR(b, "2 days 4 h");
	rp_fmt_dur(b, sizeof(b), 86400); CHECK_STR(b, "1 day 0 h");
	rp_fmt_uptime(b, sizeof(b), 45); CHECK_STR(b, "0:00:45");
	rp_fmt_uptime(b, sizeof(b), 3 * 3600 + 4 * 60 + 5); CHECK_STR(b, "3:04:05");
	rp_fmt_uptime(b, sizeof(b), 86400 + 61); CHECK_STR(b, "1 day 0:01:01");
	rp_fmt_offset(b, sizeof(b), 12); CHECK_STR(b, "+0.012 s");
	rp_fmt_offset(b, sizeof(b), -1250); CHECK_STR(b, "-1.250 s");
	rp_fmt_offset(b, sizeof(b), 12345); CHECK_STR(b, "+12 s");
	rp_fmt_offset(b, sizeof(b), (s32)0x80000000UL); CHECK(b[0] == '-');
	rp_fmt_ms(b, sizeof(b), 400); CHECK_STR(b, "0.4 ms");
	rp_fmt_ms(b, sizeof(b), 9950); CHECK_STR(b, "9.9 ms");
	rp_fmt_ms(b, sizeof(b), 12000); CHECK_STR(b, "12 ms");
	rp_fmt_ms(b, sizeof(b), 1200000); CHECK_STR(b, "1 200 ms");
	rp_fmt_ip4(b, sizeof(b), ip(192, 168, 1, 2)); CHECK_STR(b, "192.168.1.2");
	rp_fmt_ip4(b, sizeof(b), 0); CHECK_STR(b, "-");
	rp_fmt_ip4_plen(b, sizeof(b), ip(192, 168, 1, 2), ip(255, 255, 255, 0)); CHECK_STR(b, "192.168.1.2/24");
	rp_fmt_ip4_plen(b, sizeof(b), ip(10, 1, 2, 3), ip(255, 255, 240, 0)); CHECK_STR(b, "10.1.2.3/20");
	rp_fmt_addr_port(b, sizeof(b), a4, 80); CHECK_STR(b, "10.0.0.2:80");
	rp_fmt_addr_port(b, sizeof(b), a4, 0); CHECK_STR(b, "10.0.0.2");
	rp_fmt_addr_port(b, sizeof(b), a6, 443); CHECK_STR(b, "[2001:db8::1]:443");
	rp_fmt_addr_port(b, sizeof(b), a6, 0); CHECK_STR(b, "2001:db8::1");
	CHECK_STR(rp_dhcp_state_name(4), "bound");
	CHECK_STR(rp_dhcp_state_name(99), "unknown");
	CHECK_STR(rp_tcp_state_words(4), "Connected");
	CHECK_STR(rp_tcp_state_words(1), "Listening");
	CHECK_STR(rp_tcp_state_words(-1), "?");
}

/* ---- the model fed with records ---- */
static struct rt_ctl_status st;
static struct rt_ctl_iface ifs[3];
static struct rt_ctl_addr6 a6[3];
static struct rt_ctl_route routes[2];
static struct rt_ctl_route6 routes6[1];
static struct rt_ctl_neigh neigh[1];
static struct rt_ctl_neigh6 neigh6[1];
static struct rt_ctl_tcpinfo tcp[3];
static struct rt_ctl_dns dns;
static struct rt_tcp_stats tcpst;
static struct rt_ip_stats ipst;
static struct rt_ctl_driver wdrv[2];
static u32 drvrec;

static void setup(void)
{
	memset(&st, 0, sizeof(st));
	strcpy(st.version, "0.23");
	st.uptime_s = 3725;
	st.mem_used_kb = 64;
	st.mem_pressure_kb = 384;
	st.mem_high_kb = 512;
	st.buf_kb = 100;
	st.cpu_hz = 1000;
	st.cpu_now = 10000;
	st.cpu_idle = 5000;
	st.cpu_on = 1;
	st.ntp_state = RT_CTL_NTP_SYNCED;
	st.ntp_ago_s = 120;
	st.ntp_next_s = 3480;
	st.ntp_off_ms = -12;
	st.ntp_delay_us = 23400;
	strcpy(st.ntp_server, "pool.ntp.org");
	st.dns_hits = 7;
	memset(ifs, 0, sizeof(ifs));
	strcpy(ifs[0].name, "lo0");
	ifs[0].index = 1;
	ifs[0].type = ST_IFT_LOOP;
	ifs[0].flags = ST_IFF_UP | ST_IFF_RUNNING;
	ifs[0].mtu = 16384;
	ifs[0].ibytes = ifs[0].obytes = 1000;
	strcpy(ifs[1].name, "eth0");
	ifs[1].index = 2;
	ifs[1].type = 1;
	ifs[1].flags = ST_IFF_UP | ST_IFF_RUNNING;
	ifs[1].mtu = 1500;
	strcpy(ifs[1].descr, "uaenet.device unit 0");
	ifs[1].addr = ip(192, 168, 1, 20);
	ifs[1].netmask = ip(255, 255, 255, 0);
	ifs[1].dhcp_state = RT_DHCPS_BOUND;
	ifs[1].dhcp_router = ip(192, 168, 1, 1);
	ifs[1].dhcp_left_s = 3 * 3600 + 5 * 60;
	ifs[1].ibytes = 0xfffff000UL;          /* wraps in the next sample */
	ifs[1].obytes = 1000;
	ifs[1].ipackets = 1234567;
	strcpy(ifs[2].name, "eth0.10");
	ifs[2].index = 3;
	ifs[2].type = 1;
	ifs[2].flags = ST_IFF_UP;
	ifs[2].mtu = 1496;
	ifs[2].vlan_parent = 2;
	ifs[2].vlan_id = 10;
	ifs[2].ll_addr = ip(169, 254, 7, 9);
	ifs[2].ip6_off = 1;
	memset(a6, 0, sizeof(a6));
	a6[0].addr[0] = 0xfe; a6[0].addr[1] = 0x80; a6[0].addr[15] = 1;
	a6[0].scope = 2;
	strcpy(a6[0].ifname, "eth0");
	a6[1].addr[0] = 0x20; a6[1].addr[1] = 0x01; a6[1].addr[2] = 0x0d; a6[1].addr[3] = 0xb8; a6[1].addr[15] = 2;
	a6[1].scope = 14;
	strcpy(a6[1].ifname, "eth0");
	a6[2] = a6[1];
	a6[2].addr[15] = 3;
	a6[2].flags = RT_CTL_IN6_TENTATIVE;
	memset(routes, 0, sizeof(routes));
	routes[0].dst = ip(192, 168, 1, 0);
	routes[0].mask = ip(255, 255, 255, 0);
	routes[0].ifindex = 2;
	routes[1].gateway = ip(192, 168, 1, 254);
	routes[1].ifindex = 3;
	strcpy(routes[0].ifname, "eth0");
	routes[0].flags = RT_CTL_RTF_UP | RT_CTL_RTF_CONNECTED;
	routes[0].proto = RT_PROTO_KERNEL;
	strcpy(routes[1].ifname, "eth0.10");
	routes[1].flags = RT_CTL_RTF_UP | RT_CTL_RTF_GATEWAY | RT_CTL_RTF_DHCP;
	routes[1].proto = RT_PROTO_DHCP;
	routes[1].metric = 10;
	routes[1].expire_s = 3661;
	memset(routes6, 0, sizeof(routes6));
	routes6[0].gateway[0] = 0xfe;
	routes6[0].gateway[1] = 0x80;
	routes6[0].gateway[15] = 1;
	routes6[0].flags = RT_CTL_RTF_UP | RT_CTL_RTF_GATEWAY | RT_CTL_RTF_RA;
	routes6[0].proto = RT_PROTO_RA;
	strcpy(routes6[0].ifname, "eth0");
	memset(neigh, 0, sizeof(neigh));
	neigh[0].addr = ip(192, 168, 1, 254);
	memcpy(neigh[0].hwaddr, "\x00\x11\x22\x33\x44\x55", 6);
	neigh[0].state = RT_NUD_REACHABLE;
	strcpy(neigh[0].ifname, "eth0");
	memset(neigh6, 0, sizeof(neigh6));
	neigh6[0].addr[0] = 0xfe;
	neigh6[0].addr[1] = 0x80;
	neigh6[0].addr[15] = 1;
	memcpy(neigh6[0].hwaddr, "\xaa\xbb\xcc\xdd\xee\xff", 6);
	neigh6[0].state = RT_NUD_STALE;
	neigh6[0].router = 1;
	strcpy(neigh6[0].ifname, "eth0");
	memset(tcp, 0, sizeof(tcp));
	tcp[0].state = 1;
	tcp[0].lport = 21;
	tcp[0].laddr[10] = tcp[0].laddr[11] = 0xff;
	strcpy(tcp[0].prog, "ftpd");
	tcp[1].state = 4;
	tcp[1].lport = 1025;
	tcp[1].fport = 80;
	tcp[1].laddr[10] = tcp[1].laddr[11] = 0xff;
	tcp[1].laddr[12] = 192; tcp[1].laddr[13] = 168; tcp[1].laddr[14] = 1; tcp[1].laddr[15] = 20;
	tcp[1].faddr[10] = tcp[1].faddr[11] = 0xff;
	tcp[1].faddr[12] = 93; tcp[1].faddr[13] = 184; tcp[1].faddr[14] = 216; tcp[1].faddr[15] = 34;
	tcp[1].srtt_us = 23400;
	tcp[1].cwnd = 10;
	tcp[1].options = RT_CTL_TCPI_ECN;
	tcp[1].bytes_received_lo = 1000;
	strcpy(tcp[1].prog, "AWeb");
	strcpy(tcp[1].cc, "cubic");
	tcp[2] = tcp[1];
	tcp[2].lport = 1026;
	tcp[2].options = 0;
	tcp[2].prog[0] = 0;
	memset(&dns, 0, sizeof(dns));
	dns.nservers = 2;
	dns.servers[0] = ip(192, 168, 1, 1);
	dns.servers[1] = ip(1, 1, 1, 1);
	strcpy(dns.hostname, "amiga");
	strcpy(dns.domain, "lan");
	memset(&tcpst, 0, sizeof(tcpst));
	tcpst.CurrEstab = 2;
	tcpst.RetransSegs = 10;
	tcpst.OutSegs = 5000;
	tcpst.TCPECNNegotiated = 1;
	memset(&ipst, 0, sizeof(ipst));
	ipst.InDiscards = 3;
	/* eth0 a wireless driver, associated; eth0.10 (as if) not associated */
	memset(wdrv, 0, sizeof(wdrv));
	drvrec = sizeof(wdrv[0]);
	strcpy(wdrv[0].name, "eth0");
	strcpy(wdrv[0].kind, "sana2");
	wdrv[0].flags = RT_CTL_DRVF_WIFI;
	wdrv[0].wl_flags = RT_CTL_WLF_ASSOC | RT_CTL_WLF_SIGNAL;
	strcpy(wdrv[0].wl_ssid, "HomeNet");
	memcpy(wdrv[0].wl_bssid, "\x12\x34\x56\x78\x9a\xbc", 6);
	wdrv[0].wl_signal = -55;
	wdrv[0].wl_noise = -90;
	strcpy(wdrv[1].name, "eth0.10");
	wdrv[1].flags = RT_CTL_DRVF_WIFI;
}

static void feed(struct rp_status_model *m, u32 now, int full)
{
	struct rp_st_input in;

	memset(&in, 0, sizeof(in));
	in.now_ms = now;
	in.st = &st;
	in.st_len = sizeof(st);
	in.ifaces = (const u8 *)ifs;
	in.nifaces = 3;
	in.ifrec = sizeof(ifs[0]);
	in.addrs6 = (const u8 *)a6;
	in.naddrs6 = 3;
	in.a6rec = sizeof(a6[0]);
	in.routes = (const u8 *)routes;
	in.nroutes = 2;
	in.rrec = sizeof(routes[0]);
	in.routes6 = (const u8 *)routes6;
	in.nroutes6 = 1;
	in.r6rec = sizeof(routes6[0]);
	in.neigh = (const u8 *)neigh;
	in.nneigh = 1;
	in.nrec = sizeof(neigh[0]);
	in.neigh6 = (const u8 *)neigh6;
	in.nneigh6 = 1;
	in.n6rec = sizeof(neigh6[0]);
	in.tcp = (const u8 *)tcp;
	in.ntcp = 3;
	/* an older stack: tcpinfo records without the program name */
	in.trec = full ? sizeof(tcp[0]) : (u32)offsetof(struct rt_ctl_tcpinfo, prog);
	if (!full) {
		/* records closer together, as that stack would send them */
		static u8 shortrec[3][sizeof(struct rt_ctl_tcpinfo)];
		int i;
		for (i = 0; i < 3; i++)
			memcpy(shortrec[0] + (size_t)i * in.trec, &tcp[i], in.trec);
		in.tcp = shortrec[0];
	}
	in.dns = &dns;
	in.dns_len = sizeof(dns);
	in.tcpst = &tcpst;
	in.tcpst_len = sizeof(tcpst);
	in.ipst = &ipst;
	in.ipst_len = sizeof(ipst);
	in.drivers = (const u8 *)wdrv;
	in.ndrivers = 2;
	in.drvrec = drvrec;
	rp_status_update(m, &in);
}

static void test_model(void)
{
	static struct rp_status_model m;
	char l1[120], l2[120], l3[120], b[600];

	setup();
	rp_status_init(&m);
	rp_st_summary(&m, b, sizeof(b));
	CHECK(strstr(b, "not running") != NULL);
	feed(&m, 100000, 1);
	CHECK(m.running && m.nif == 3 && m.have_st);
	CHECK(!m.cpu_ok);                             /* one sample: no CPU share yet */
	CHECK(m.ifs[1].rx_bps == 0 && m.ifs[1].hist.n == 0);
	rp_st_summary(&m, b, sizeof(b));
	CHECK_STR(b, "Riptide 0.23 is running. Up 1:02:05.");
	/* one second later */
	st.uptime_s++;
	st.cpu_now += 1000;
	st.cpu_idle += 750;                           /* busy a quarter of the time */
	ifs[1].ibytes += 0x2000;                      /* wraps: 8192 bytes */
	ifs[1].obytes += 2048;
	ifs[0].ibytes += 50000;                       /* loopback: not in the total */
	tcp[1].bytes_received_lo += 4096;
	tcpst.RetransSegs += 3;
	feed(&m, 101000, 1);
	CHECK(m.cpu_ok && m.cpu_pm == 250);
	CHECK(m.cpu_hist.n == 1);
	CHECK(m.ifs[1].rx_bps == 8192 && m.ifs[1].tx_bps == 2048);
	CHECK(m.rx_bps == 8192 && m.tx_bps == 2048);  /* without lo0 */
	CHECK(m.total.n == 1 && rp_hist_at(&m.total, 0, 0) == 8192);
	CHECK(m.ifs[1].hist.n == 1 && m.ifs[1].rx_peak == 8192);
	CHECK(m.retrans_ps == 3);
	rp_st_summary(&m, b, sizeof(b));
	CHECK_STR(b, "Riptide 0.23 is running. Up 1:02:06. CPU 25 %.");
	rp_st_memory(&m, b, sizeof(b));
	CHECK_STR(b, "Sockets use 64 of 512 KB, buffers 100 KB.");
	m.st.mem_state = 1;
	rp_st_memory(&m, b, sizeof(b));
	CHECK_STR(b, "Under pressure: sockets use 64 of 512 KB, buffers 100 KB.");
	m.st.mem_state = 0;
	/* interfaces */
	rp_st_if_lines(&m.ifs[1], l1, l2, l3, sizeof(l1));
	CHECK_STR(l1, "eth0  up  MTU 1500  uaenet.device unit 0");
	CHECK_STR(l2, "192.168.1.20/24 via 192.168.1.1, DHCP bound, 3 h 05 min left");
	CHECK_STR(l3, "2001:db8::2, fe80::1");       /* global first, the tentative one left out */
	rp_st_if_lines(&m.ifs[2], l1, l2, l3, sizeof(l1));
	CHECK_STR(l1, "eth0.10  up, no link  VLAN 10  MTU 1496");
	CHECK_STR(l2, "169.254.7.9/16 via 192.168.1.254, link-local");
	CHECK_STR(l3, "IPv6 off");
	rp_st_if_rates(&m.ifs[1], b, sizeof(b));
	CHECK_STR(b, "In 8.00 KB/s  Out 2.00 KB/s");
	/* the wireless line */
	CHECK(m.wifi);
	CHECK(rp_st_if_wifi(&m.ifs[1], b, sizeof(b)) == 1);
	CHECK_STR(b, "WiFi \"HomeNet\" 12:34:56:78:9a:bc, signal -55 dBm, noise -90 dBm");
	CHECK(rp_st_if_wifi(&m.ifs[2], b, sizeof(b)) == 1);
	CHECK_STR(b, "WiFi: not connected to a network");
	CHECK(rp_st_if_wifi(&m.ifs[0], b, sizeof(b)) == 0 && !b[0]);
	m.ifs[1].wl_flags = RT_CTL_WLF_SIGNAL;       /* the network's name not known yet */
	rp_st_if_wifi(&m.ifs[1], b, sizeof(b));
	CHECK_STR(b, "WiFi signal -55 dBm, noise -90 dBm");
	rp_st_if_wifi(&m.ifs[1], b, 12);
	CHECK_STR(b, "WiFi signal");                 /* cut, still ended */
	/* an older Riptide: records without the wireless fields */
	{
		static struct rp_status_model m2;
		rp_status_init(&m2);
		drvrec = (u32)offsetof(struct rt_ctl_driver, wl_flags);
		feed(&m2, 100000, 1);
		CHECK(!m2.wifi && !m2.ifs[1].wifi);
		drvrec = sizeof(wdrv[0]);
		/* and the driver no longer wireless: the line goes */
		feed(&m2, 101000, 1);
		CHECK(m2.wifi && m2.ifs[1].wifi);
		wdrv[0].flags = 0;
		wdrv[1].flags = 0;
		feed(&m2, 102000, 1);
		CHECK(!m2.wifi && !m2.ifs[1].wifi);
		wdrv[0].flags = wdrv[1].flags = RT_CTL_DRVF_WIFI;
	}
	rp_st_if_totals(&m.ifs[1], b, sizeof(b));
	CHECK(strstr(b, "1 234 567 packets") != NULL);
	/* connections: the one moving data first, the listener last */
	CHECK(m.nconn == 3 && m.nconn_all == 3);
	CHECK(m.conns[0].lport == 1025 && m.conns[0].rx_bps == 4096);
	CHECK(m.conns[2].state == 1);
	rp_st_conn_row(&m.conns[0], b, sizeof(b));
	CHECK_STR(b, "192.168.1.20:1025  to  93.184.216.34:80\nConnected\t23 ms\t10 ECN\t4.00 KB/s\tAWeb");
	rp_st_conn_row(&m.conns[2], b, sizeof(b));
	CHECK_STR(b, "0.0.0.0:21\nListening\t-\t-\t-\tftpd");
	rp_st_conn_row(&m.conns[1], b, sizeof(b));
	CHECK(strstr(b, "\t-") != NULL && strstr(b, "ECN") == NULL);
	CHECK_STR(rp_st_conn_header(), "State\tRTT\tWindow\tSpeed\tProgram");
	CHECK(m.conns[0].hist.n == 2 && rp_hist_at(&m.conns[0].hist, 0, 1) == 234);
	/* names and counters */
	rp_st_names_text(&m, b, sizeof(b));
	CHECK(strstr(b, "Host name: amiga.lan\n") != NULL);
	CHECK(strstr(b, "Name servers: 192.168.1.1, 1.1.1.1\n") != NULL);
	CHECK(strstr(b, "synced with pool.ntp.org 2 min ago, clock was -0.012 s off, round trip 23 ms") != NULL);
	CHECK(strstr(b, "Next sync in 58 min") != NULL);
	rp_st_counters_text(&m, b, sizeof(b));
	CHECK(strstr(b, "Resent: 13 of 5 000 segments (3 in the last second)") != NULL);
	CHECK(strstr(b, "ECN: 1 connection,") != NULL);
	CHECK(!strcmp(rp_plural(1), "") && !strcmp(rp_plural(0), "s") && !strcmp(rp_plural(2), "s"));
	CHECK(strstr(b, "IP: 3 packets dropped in") != NULL);
	/* routes and neighbours */
	CHECK(m.nr4 == 2 && m.nr6 == 1 && m.nn4 == 1 && m.nn6 == 1 && m.nr4_all == 2);
	rp_st_routes_text(&m, b, sizeof(b), 12);
	CHECK_STR(b, "Routes:\n"
	             "192.168.1.0/24  eth0  on the cable\n"
	             "default via 192.168.1.254  eth0.10  DHCP, metric 10, 1 h 01 min left\n"
	             "default via fe80::1  eth0  router advertisement\n"
	             "Neighbours:\n"
	             "192.168.1.254  00:11:22:33:44:55  eth0  reachable\n"
	             "fe80::1  aa:bb:cc:dd:ee:ff  eth0  stale, router");
	/* fewer lines: the routes first, "and more" */
	rp_st_routes_text(&m, b, sizeof(b), 3);
	CHECK_STR(b, "Routes:\n192.168.1.0/24  eth0  on the cable\n(and 2 more)");
	routes[0].flags |= RT_CTL_RTF_REJECT;
	routes[0].linkdown = 1;
	feed(&m, 101500, 1);
	rp_st_routes_text(&m, b, sizeof(b), 12);
	CHECK(strstr(b, "192.168.1.0/24  eth0  rejects, on the cable, link down\n") != NULL);
	routes[0].flags &= ~RT_CTL_RTF_REJECT;
	routes[0].linkdown = 0;
	/* a connection goes away, an interface too: the model follows */
	tcp[1] = tcp[2];
	feed(&m, 102000, 1);
	CHECK(m.nconn == 3);
	/* an older stack: shorter tcpinfo records (no program) */
	feed(&m, 103000, 0);
	CHECK(m.nconn == 3);
	{
		int i, named = 0;
		for (i = 0; i < m.nconn; i++)
			named += m.conns[i].prog[0] != 0;
		CHECK(named == 0);
	}
	/* the Time page's line: the clock time of the sync, whether the clock was set */
	rp_st_ntp_line(&m, 14 * 3600L + 7 * 60, b, sizeof(b));
	CHECK_STR(b, "Last NTP sync: 14:05 (2 min ago) with pool.ntp.org,\noffset -0.012 s, "
	             "the clock was left as it was. Next in 58 min.");
	st.ntp_flags = RT_CTL_NTPF_STEPPED;
	st.ntp_off_ms = 3214;
	feed(&m, 103100, 1);
	rp_st_ntp_line(&m, 60, b, sizeof(b));            /* just after midnight: the sync was yesterday */
	CHECK_STR(b, "Last NTP sync: 23:59 (2 min ago) with pool.ntp.org,\noffset +3.214 s, the clock was set. "
	             "Next in 58 min.");
	st.ntp_flags = RT_CTL_NTPF_STEPPED | RT_CTL_NTPF_BUSY;
	feed(&m, 103200, 1);
	rp_st_ntp_line(&m, -1, b, sizeof(b));
	CHECK_STR(b, "Last NTP sync: 2 min ago with pool.ntp.org,\noffset +3.214 s, the clock was set. Syncing now.");
	st.ntp_flags = 0;
	st.ntp_ago_s = 0xffffffffu;
	st.ntp_state = RT_CTL_NTP_WAIT;
	feed(&m, 103300, 1);
	rp_st_ntp_line(&m, 0, b, sizeof(b));
	CHECK_STR(b, "Last NTP sync: none yet. Next try in 58 min.");
	st.ntp_state = RT_CTL_NTP_FAILED;
	strcpy(st.ntp_error, "no answer");
	feed(&m, 103400, 1);
	rp_st_ntp_line(&m, 0, b, sizeof(b));
	CHECK_STR(b, "Last NTP sync: none yet.\nThe last try failed: no answer.");
	st.ntp_state = RT_CTL_NTP_OFF;
	feed(&m, 103500, 1);
	rp_st_ntp_line(&m, 0, b, sizeof(b));
	CHECK_STR(b, "Last NTP sync: none, NTP is off in the running Riptide.");
	rp_st_ntp_line(&m, 0, b, 12);
	CHECK(strlen(b) < 12);
	st.ntp_ago_s = 120;
	st.ntp_off_ms = -12;
	st.ntp_error[0] = 0;
	/* NTP off and failed */
	st.ntp_state = RT_CTL_NTP_OFF;
	feed(&m, 104000, 1);
	rp_st_names_text(&m, b, sizeof(b));
	CHECK(strstr(b, "NTP is off") != NULL);
	st.ntp_state = RT_CTL_NTP_FAILED;
	strcpy(st.ntp_error, "no answer from pool.ntp.org");
	feed(&m, 105000, 1);
	rp_st_names_text(&m, b, sizeof(b));
	CHECK(strstr(b, "Last try failed: no answer from pool.ntp.org") != NULL);
	/* small buffers stay terminated */
	rp_st_names_text(&m, b, 20);
	CHECK(strlen(b) < 20);
	rp_st_counters_text(&m, b, 10);
	CHECK(strlen(b) < 10);
	/* stopped */
	rp_status_stopped(&m);
	CHECK(!m.running && m.nif == 0 && m.total.n == 0);
	rp_st_ntp_line(&m, 0, b, sizeof(b));
	CHECK_STR(b, "Riptide is not running: no NTP sync yet.");
	/* a missing table is no problem */
	{
		struct rp_st_input in;
		memset(&in, 0, sizeof(in));
		in.now_ms = 1;
		rp_status_update(&m, &in);
		CHECK(m.running && m.nif == 0 && !m.have_tcpst && !m.have_st);
		/* no status table (0.22 or older): only that it runs */
		rp_st_summary(&m, b, sizeof(b));
		CHECK(strstr(b, "sends no status") != NULL);
		rp_st_counters_text(&m, b, sizeof(b));
		CHECK(strstr(b, "No counters") != NULL);
		rp_st_routes_text(&m, b, sizeof(b), 12);
		CHECK_STR(b, "Routes: none");
	}
}


/* the Counters page: rows, rates, Zero, short records of older stacks */
static struct rp_cnt_model cm;

static int row_of(const char *name)
{
	int i;
	for (i = 0; i < cm.n; i++)
		if (!strcmp(cm.rows[i].name, name))
			return i;
	return -1;
}

static void test_counters(void)
{
	struct rp_cnt_input in;
	struct rt_ip_stats ips;
	struct rt_tcp_stats tcps;
	struct rt_ctl_status cst;
	struct rt_ctl_iface cifs[2];
	struct rt_ctl_driver drv;
	struct rt_ctl_qos q;
	char name[64], val[32], rate[32], sum[80];
	int i, r, heads = 0;

	rp_cnt_init(&cm);
	rp_cnt_summary(&cm, sum, sizeof(sum));
	CHECK_STR(sum, "Riptide is not running.");
	memset(&in, 0, sizeof(in));
	memset(&ips, 0, sizeof(ips));
	memset(&tcps, 0, sizeof(tcps));
	memset(&cst, 0, sizeof(cst));
	memset(cifs, 0, sizeof(cifs));
	memset(&drv, 0, sizeof(drv));
	memset(&q, 0, sizeof(q));
	strcpy(cifs[0].name, "lo0");
	strcpy(cifs[1].name, "eth0");
	cifs[1].ipackets = 1000;
	cifs[1].ibytes = 1500000;
	strcpy(drv.name, "eth0");
	drv.rx_frames = 999;
	drv.tx_inflight_max = 7;
	strcpy(q.ifname, "eth0");
	q.packets[0] = 5;
	ips.InReceives = 2000;
	tcps.CurrEstab = 3;
	tcps.RetransSegs = 10;
	tcps.TCPECNNegotiated = 2;
	cst.dns_hits = 40;
	cst.mem_used_kb = 64;
	in.now_ms = 10000;
	in.ip = &ips; in.ip_len = sizeof(ips);
	in.tcp = &tcps; in.tcp_len = sizeof(tcps);
	in.st = &cst; in.st_len = sizeof(cst);
	in.ifaces = (const u8 *)cifs; in.nifaces = 2; in.ifrec = sizeof(cifs[0]);
	in.drivers = (const u8 *)&drv; in.ndrivers = 1; in.drvrec = sizeof(drv);
	in.qos = (const u8 *)&q; in.nqos = 1; in.qosrec = sizeof(q);
	rp_cnt_update(&cm, &in);
	CHECK(cm.running && cm.n > 100 && cm.n < RP_CNT_MAX);
	for (i = 0; i < cm.n; i++)
		heads += cm.rows[i].kind == RP_CNT_HEAD;
	/* lo0, eth0 with its driver and QoS, IPv4, TCP, names, memory */
	CHECK(heads == 8 || (printf("heads %d\n", heads), 0));
	CHECK(row_of("Interface lo0") == 0 && cm.rows[0].kind == RP_CNT_HEAD);
	r = row_of("Interface eth0\tPackets received");
	CHECK(r > 0 && cm.rows[r].val == 1000);
	CHECK(row_of("Driver of eth0") > r && row_of("QoS of eth0\tPackets interactive") > r);
	CHECK(row_of("ICMP") < 0 && row_of("UDP") < 0);    /* tables that were not read */
	rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
	CHECK_STR(name, "Packets received");
	CHECK_STR(val, "1 000");
	CHECK_STR(rate, "");                                /* one read: no rate yet */
	rp_cnt_text(&cm, row_of("TCP"), name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
	CHECK_STR(name, "TCP");
	CHECK_STR(val, "");
	/* the longest heading leaves its rows' names whole (0.30 cut them to 11) */
	{
		struct rt_icmp6_stats i6;
		memset(&i6, 0, sizeof(i6));
		in.icmp6 = &i6; in.icmp6_len = sizeof(i6);
		rp_cnt_update(&cm, &in);
		r = row_of("ICMPv6, Neighbor Discovery, MLD\tMessages received");
		CHECK(r > 0);
		rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
		CHECK_STR(name, "Messages received");
		in.icmp6 = NULL; in.icmp6_len = 0;
		rp_cnt_update(&cm, &in);
	}
	rp_cnt_summary(&cm, sum, sizeof(sum));
	CHECK_STR(sum, "Counts since Riptide started.");

	/* a second later: rates; levels have none */
	cifs[1].ipackets = 1250;
	tcps.RetransSegs = 12;
	tcps.CurrEstab = 4;
	in.now_ms = 11000;
	rp_cnt_update(&cm, &in);
	r = row_of("Interface eth0\tPackets received");
	rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
	CHECK_STR(val, "1 250");
	CHECK_STR(rate, "+250/s");
	r = row_of("TCP\tConnections open now");
	rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
	CHECK(cm.rows[r].kind == RP_CNT_LEVEL);
	CHECK_STR(val, "4");
	CHECK_STR(rate, "");

	/* Zero: counts from here; levels stay; new rows count from their start */
	rp_cnt_zero(&cm);
	cifs[1].ipackets = 1300;
	tcps.CurrEstab = 5;
	in.now_ms = 131000;
	in.icmp = NULL;
	rp_cnt_update(&cm, &in);
	r = row_of("Interface eth0\tPackets received");
	rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
	CHECK_STR(val, "50");
	r = row_of("TCP\tConnections open now");
	rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
	CHECK_STR(val, "5");
	rp_cnt_summary(&cm, sum, sizeof(sum));
	CHECK_STR(sum, "Counts since Zero, 2 min ago.");
	{
		struct rt_udp_stats us;
		memset(&us, 0, sizeof(us));
		us.InDatagrams = 77;
		in.udp = &us;
		in.udp_len = sizeof(us);
		in.now_ms = 132000;
		rp_cnt_update(&cm, &in);
		r = row_of("UDP\tDatagrams received");
		rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
		CHECK_STR(val, "0");
		/* Since start: as Riptide counts */
		rp_cnt_since_start(&cm);
		rp_cnt_text(&cm, r, name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
		CHECK_STR(val, "77");
		/* an older stack's shorter record: the counts it has */
		in.udp_len = offsetof(struct rt_udp_stats, TxNoRoom);
		rp_cnt_update(&cm, &in);
		CHECK(row_of("UDP\tDatagrams received") > 0 && row_of("UDP\tSends that waited (pacing)") < 0);
		in.udp = NULL;
	}
	/* a counter that wrapped */
	cifs[1].ipackets = 5;
	in.now_ms = 133000;
	rp_cnt_update(&cm, &in);
	r = row_of("Interface eth0\tPackets received");
	CHECK(cm.rows[r].rate == 4294967296ULL - 1300 + 5 || (printf("rate %u\n", (unsigned)cm.rows[r].rate), 0));
	rp_cnt_stopped(&cm);
	CHECK(!cm.running && cm.n == 0);
}

/* ---- the Counters page against a running stack: the tables read the
 * way status_amiga.c reads them ({CTL_NET, RT_CTL_MIB_RIPTIDE, n}),
 * then traffic, then again: the rows count what happened ---- */
enum { L_ST, L_IF, L_IP, L_ICMP, L_UDP, L_TCP, L_IP6, L_ICMP6, L_IGMP, L_DRV, L_QOS, L_N };
static const int live_what[L_N] = { RT_CTL_STATUS, RT_CTL_IFACES, RT_CTL_IPSTAT, RT_CTL_ICMPSTAT, RT_CTL_UDPSTAT,
                                    RT_CTL_TCPSTAT, RT_CTL_IP6STAT, RT_CTL_ICMP6STAT, RT_CTL_IGMPSTAT,
                                    RT_CTL_DRIVERS, RT_CTL_QOS };
static u8 live_buf[L_N][16384];
static struct rt_ctl_hdr live_hdr[L_N];

static void live_read(u32 now)
{
	struct rp_cnt_input in;
	int k;

	for (k = 0; k < L_N; k++) {
		s32 mib[3] = { 4, RT_CTL_MIB_RIPTIDE, live_what[k] };
		u32 len = sizeof(live_buf[k]);
		rt_lock();
		CHECK(rt_sysctl_bymib(mib, 3, live_buf[k], &len, NULL, 0) == 0);
		rt_unlock();
		memcpy(&live_hdr[k], live_buf[k], sizeof(live_hdr[k]));
	}
	memset(&in, 0, sizeof(in));
	in.now_ms = now;
#define ONE(k) (live_hdr[k].count ? live_buf[k] + sizeof(struct rt_ctl_hdr) : NULL)
#define LEN(k) (live_hdr[k].count ? (u32)live_hdr[k].recsize : 0)
	in.st = (const struct rt_ctl_status *)ONE(L_ST);       in.st_len = LEN(L_ST);
	in.ip = (const struct rt_ip_stats *)ONE(L_IP);         in.ip_len = LEN(L_IP);
	in.icmp = (const struct rt_icmp_stats *)ONE(L_ICMP);   in.icmp_len = LEN(L_ICMP);
	in.udp = (const struct rt_udp_stats *)ONE(L_UDP);      in.udp_len = LEN(L_UDP);
	in.tcp = (const struct rt_tcp_stats *)ONE(L_TCP);      in.tcp_len = LEN(L_TCP);
	in.ip6 = (const struct rt_ip6_stats *)ONE(L_IP6);      in.ip6_len = LEN(L_IP6);
	in.icmp6 = (const struct rt_icmp6_stats *)ONE(L_ICMP6); in.icmp6_len = LEN(L_ICMP6);
	in.igmp = (const struct rt_igmp_stats *)ONE(L_IGMP);   in.igmp_len = LEN(L_IGMP);
#undef ONE
#undef LEN
	in.ifaces = live_buf[L_IF] + sizeof(struct rt_ctl_hdr);
	in.nifaces = (int)live_hdr[L_IF].count;
	in.ifrec = live_hdr[L_IF].recsize;
	in.drivers = live_buf[L_DRV] + sizeof(struct rt_ctl_hdr);
	in.ndrivers = (int)live_hdr[L_DRV].count;
	in.drvrec = live_hdr[L_DRV].recsize;
	in.qos = live_buf[L_QOS] + sizeof(struct rt_ctl_hdr);
	in.nqos = (int)live_hdr[L_QOS].count;
	in.qosrec = live_hdr[L_QOS].recsize;
	rp_cnt_update(&cm, &in);
}

static u32 live_val(const char *name)
{
	int r = row_of(name);
	CHECK(r >= 0 || (printf("no row %s\n", name), 0));
	return r >= 0 ? cm.rows[r].val : 0;
}

static void test_counters_live(void)
{
	static const char *const names[] = { "UDP\tDatagrams sent", "UDP\tDatagrams received",
	                                     "IPv4\tPackets sent", "IPv4\tPackets received",
	                                     "Interface lo0\tPackets sent", "Interface lo0\tPackets received",
	                                     "TCP\tConnections made", "TCP\tConnections accepted" };
	enum { N = sizeof(names) / sizeof(names[0]) };
	struct rt_sockctx c;
	struct rt_sockaddr_in a;
	u32 before[N], l = sizeof(a);
	char b[8];
	int u, v, i, lfd, cfd, afd;

	CHECK(rt_init() == 0);
	CHECK(rt_ctx_init(&c, 16, NULL) == 0);
	rp_cnt_init(&cm);
	live_read(1000);
	CHECK(cm.running && row_of("Interface lo0") >= 0);
	for (i = 0; i < N; i++)
		before[i] = live_val(names[i]);
	/* five datagrams over lo0 */
	u = rt_api_socket(&c, RT_AF_INET, RT_SOCK_DGRAM, 0);
	v = rt_api_socket(&c, RT_AF_INET, RT_SOCK_DGRAM, 0);
	memset(&a, 0, sizeof(a));
	a.sin_len = sizeof(a);
	a.sin_family = RT_AF_INET;
	a.sin_addr = rt_htonl(0x7f000001u);
	CHECK(rt_api_bind(&c, v, &a, sizeof(a)) == 0 && rt_api_getsockname(&c, v, &a, &l) == 0);
	for (i = 0; i < 5; i++)
		CHECK(rt_api_sendto(&c, u, "count", 5, 0, &a, sizeof(a)) == 5);
	rt_lock();
	rt_stack_poll();
	rt_unlock();
	for (i = 0; i < 5; i++)
		CHECK(rt_api_recvfrom(&c, v, b, sizeof(b), RT_MSG_DONTWAIT, NULL, NULL) == 5);
	/* and one TCP connection */
	lfd = rt_api_socket(&c, RT_AF_INET, RT_SOCK_STREAM, 0);
	a.sin_port = 0;
	l = sizeof(a);
	CHECK(rt_api_bind(&c, lfd, &a, sizeof(a)) == 0 && rt_api_listen(&c, lfd, 2) == 0 &&
	      rt_api_getsockname(&c, lfd, &a, &l) == 0);
	cfd = rt_api_socket(&c, RT_AF_INET, RT_SOCK_STREAM, 0);
	{
		s32 on = 1;
		rt_api_ioctl(&c, cfd, RT_FIONBIO, &on);
	}
	rt_api_connect(&c, cfd, &a, sizeof(a));
	for (i = 0; i < 10; i++) {
		rt_lock();
		rt_stack_poll();
		rt_unlock();
	}
	afd = rt_api_accept(&c, lfd, NULL, NULL);
	CHECK(afd >= 0);
	live_read(2000);
	CHECK(live_val(names[0]) - before[0] == 5 && live_val(names[1]) - before[1] == 5);
	CHECK(live_val(names[2]) - before[2] >= 5 && live_val(names[3]) - before[3] >= 5);
	CHECK(live_val(names[4]) - before[4] >= 5 && live_val(names[5]) - before[5] >= 5);
	CHECK(live_val(names[6]) - before[6] == 1 && live_val(names[7]) - before[7] == 1);
	/* the rate over the second between the reads, and Zero */
	{
		char name[RP_CNT_NAME], val[24], rate[24];
		rp_cnt_text(&cm, row_of(names[0]), name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
		CHECK_STR(rate, "+5/s");
		rp_cnt_zero(&cm);
		rp_cnt_text(&cm, row_of(names[0]), name, sizeof(name), val, sizeof(val), rate, sizeof(rate));
		CHECK_STR(val, "0");
	}
	rt_api_close(&c, afd);
	rt_api_close(&c, cfd);
	rt_api_close(&c, lfd);
	rt_api_close(&c, u);
	rt_api_close(&c, v);
	rt_ctx_destroy(&c);
}

int main(void)
{
	test_rates();
	test_scale();
	test_words();
	test_model();
	test_counters();
	test_counters_live();
	printf("t_prefs_status: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
