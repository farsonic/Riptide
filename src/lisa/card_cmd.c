/*
 * Riptide - the Lisa's network card: the commands (card.h has the backstory, 14 December 2026).
 *
 * The owner asked for "telnet, ping etc." These are written for the card and not taken from the
 * Amiga's tools (src/amiga/cmd), which speak AmigaDOS and expect 32-bit pointers; they use the
 * same socket calls (rt_api_*) and say much the same. Whatever is not a command here is handed
 * to the configuration language (riptide.conf's lines, rt_ctl_command), so that an address, a
 * route or a name server can be set by hand.
 *
 * A command is plain blocking code. Where it waits for the network it sets card_hurry, so that
 * the Lisa's terminal comes back at once and an answer is not kept waiting for a turn.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"

static char reply[2048];

static void sin_set(struct rt_sockaddr_in *sin, u32 addr, u16 port)
{
	memset(sin, 0, sizeof *sin);
	sin->sin_len = sizeof *sin;
	sin->sin_family = RT_AF_INET;
	sin->sin_port = rt_htons(port);
	sin->sin_addr = addr;
}
static const char *herror(int r)
{
	switch (-r) {
	case RT_HOST_NOT_FOUND: return "no such name";
	case RT_TRY_AGAIN: return "no answer from a name server";
	case RT_NO_DATA: return "the name has no address";
	}
	return "the name could not be looked up";
}
static int no_net(void)
{
	if (card_nif())
		return 0;
	con_puts("No network is attached to the card.\n");
	return 1;
}
/* a host's name or address as an address (network order); 0 and a line on the screen if not */
static int lookup(const char *cmd, const char *host, u32 *addr)
{
	int r;
	if (rt_parse_ipv4(host, addr) == 0)
		return 1;
	card_hurry = 1;
	r = rt_resolve_name(host, addr, 1, NULL, 0);
	card_hurry = 0;
	if (r >= 1)
		return 1;
	if (con_break())
		con_printf("%s: stopped\n", cmd);
	else
		con_printf("%s: %s: %s\n", cmd, host, herror(r));
	return 0;
}

/* ---- ping ------------------------------------------------------------------------------- */
#define PING_DATA 56u
static void ms_text(char *buf, u32 len, u32 us)
{
	rt_snprintf(buf, len, "%u.%u", (unsigned)(us / 1000u), (unsigned)(us % 1000u / 100u));
}
static void cmd_ping(int argc, char **argv)
{
	struct rt_sockaddr_in to, from;
	u8 pkt[8 + PING_DATA], rbuf[512];
	char a[16], t[16];
	u32 dst, count = 4, sent = 0, got = 0, tmin = 0xffffffffu, tmax = 0;
	u64 tsum = 0;
	u16 ident;
	int fd;
	if (argc < 2) {
		con_puts("usage: ping HOST [COUNT]   (COUNT 0: until stopped)\n");
		return;
	}
	if (argc > 2)
		count = (u32)rt_strtoul(argv[2], NULL, 10);
	if (no_net() || !lookup("ping", argv[1], &dst))
		return;
	fd = rt_api_socket(&card_ctx, RT_AF_INET, RT_SOCK_RAW, RT_IPPROTO_ICMP);
	if (fd < 0) {
		con_printf("ping: %s\n", rt_strerror(-fd));
		return;
	}
	ident = (u16)rt_random32();
	sin_set(&to, dst, 0);
	con_printf("PING %s (%s): %u data bytes\n", argv[1], rt_format_ipv4(dst, a), (unsigned)PING_DATA);
	while (!con_break() && (count == 0 || sent < count)) {
		u16 seq = (u16)(sent + 1);
		u64 t0, now;
		int answered = 0, r;
		u32 k;
		memset(pkt, 0, 8);
		pkt[0] = RT_ICMP_ECHO;
		rt_put_be16(pkt + 4, ident);
		rt_put_be16(pkt + 6, seq);
		for (k = 0; k < PING_DATA; k++)
			pkt[8 + k] = (u8)k;
		{ u16 sum = rt_inet_csum(pkt, sizeof pkt); memcpy(pkt + 2, &sum, 2); }
		t0 = rt_now_us();
		r = rt_api_sendto(&card_ctx, fd, pkt, sizeof pkt, 0, &to, sizeof to);
		sent++;
		if (r < 0)
			con_printf("ping: %s\n", rt_strerror(-r));
		card_hurry = r >= 0;
		while (r >= 0 && !answered && !con_break() && (now = rt_now_us()) - t0 < 1000000u) {
			u32 fl = sizeof from, hl;
			const u8 *ic;
			int n = rt_api_recvfrom(&card_ctx, fd, rbuf, sizeof rbuf, RT_MSG_DONTWAIT, &from, &fl);
			if (n < 0) {
				card_turn();
				continue;
			}
			hl = (u32)(rbuf[0] & 0x0f) * 4;
			if ((u32)n < hl + 8)
				continue;
			ic = rbuf + hl;
			if (ic[0] == RT_ICMP_ECHOREPLY && rt_get_be16(ic + 4) == ident && rt_get_be16(ic + 6) == seq) {
				u32 us = (u32)(rt_now_us() - t0);
				ms_text(t, sizeof t, us);
				con_printf("%u bytes from %s: seq=%u ttl=%u time=%s ms\n", (unsigned)((u32)n - hl),
				           rt_format_ipv4(from.sin_addr, a), (unsigned)seq, (unsigned)rbuf[8], t);
				got++;
				tsum += us;
				if (us < tmin) tmin = us;
				if (us > tmax) tmax = us;
				answered = 1;
			} else if ((ic[0] == RT_ICMP_UNREACH || ic[0] == RT_ICMP_TIMXCEED) && (u32)n >= hl + 8 + 20 + 8) {
				const u8 *in = ic + 8, *iq = in + (u32)(in[0] & 0x0f) * 4;
				if (iq + 8 <= rbuf + n && in[9] == RT_IPPROTO_ICMP && iq[0] == RT_ICMP_ECHO &&
				    rt_get_be16(iq + 4) == ident) {
					con_printf("From %s: %s\n", rt_format_ipv4(from.sin_addr, a),
					           ic[0] == RT_ICMP_TIMXCEED ? "time to live exceeded" : "destination unreachable");
					answered = 1;
				}
			}
		}
		card_hurry = 0;
		if (r >= 0 && !answered && !con_break())
			con_printf("no answer to seq=%u\n", (unsigned)seq);
		if (con_break() || (count && sent >= count))
			break;
		now = rt_now_us();
		if (now - t0 < 1000000u)
			card_sleep((u32)((1000000u - (now - t0)) / 1000u));
	}
	rt_api_close(&card_ctx, fd);
	con_printf("--- %s: %u sent, %u received", argv[1], (unsigned)sent, (unsigned)got);
	if (got) {
		char b[16], c[16];
		ms_text(t, sizeof t, tmin);
		ms_text(b, sizeof b, (u32)(tsum / got));
		ms_text(c, sizeof c, tmax);
		con_printf(", time min/avg/max %s/%s/%s ms", t, b, c);
	}
	con_puts("\n");
}

/* ---- telnet (RFC 854, 855; options 857 echo, 858 suppress go ahead, 1091 terminal type,
        1073 window size) ---------------------------------------------------------------- */
#define IAC  255
#define DONT 254
#define DO   253
#define WONT 252
#define WILL 251
#define SB   250
#define SE   240
#define OPT_ECHO  1
#define OPT_SGA   3
#define OPT_TTYPE 24
#define OPT_NAWS  31

struct telnet {
	int fd;
	int state;                                  /* 0 data, 1 after IAC, 2 after WILL/WONT/DO/DONT, 3 in SB, 4 IAC in SB */
	u8  verb;
	u8  sb[40];
	u32 sblen;
	int remote_echo, sga_done, dead;
	int esc;                                    /* 0 none, 1 after ESC, 2 in CSI, 3 in OSC, 4 ESC in OSC, 5 one more byte */
	char csi[8];
	u32 csilen;
	int last_cr;
	char line[160];                             /* a line typed while the server does not echo */
	u32 linelen;
};
static void tn_send(struct telnet *tn, const u8 *p, u32 n)
{
	while (n && !tn->dead) {
		int r = rt_api_send(&card_ctx, tn->fd, p, n, 0);
		if (r <= 0) {
			tn->dead = 1;
			return;
		}
		p += r;
		n -= (u32)r;
	}
}
static void tn_verb(struct telnet *tn, u8 verb, u8 opt)
{
	u8 b[3];
	b[0] = IAC; b[1] = verb; b[2] = opt;
	tn_send(tn, b, 3);
}
/* a byte of the server's text: only what a glass teletype shows gets through (lisacard.h) */
static void tn_show(struct telnet *tn, u8 c)
{
	u8 out[2];
	switch (tn->esc) {
	case 1:
		tn->esc = c == '[' ? 2 : c == ']' ? 3 : (c == '(' || c == ')' || c == '*' || c == '+' || c == '#' || c == '%') ? 5 : 0;
		tn->csilen = 0;
		return;
	case 2:
		if (c >= 0x40 && c <= 0x7e) {
			tn->esc = 0;
			tn->csi[tn->csilen] = 0;
			if (c == 'J' && (!strcmp(tn->csi, "2") || !strcmp(tn->csi, "3"))) {    /* erase the display */
				out[0] = 12;
				con_raw_out(out, 1);
			}
		} else if (tn->csilen + 1 < sizeof tn->csi)
			tn->csi[tn->csilen++] = (char)c;
		return;
	case 3:
		tn->esc = c == 7 ? 0 : c == 27 ? 4 : 3;
		return;
	case 4:
	case 5:
		tn->esc = 0;
		return;
	}
	if (c == 27) {
		tn->esc = 1;
		return;
	}
	if (c == '\n') {
		if (!tn->last_cr) {                     /* a line feed on its own: taken as a new line */
			out[0] = '\r';
			con_raw_out(out, 1);
		}
		out[0] = '\n';
		con_raw_out(out, 1);
	} else if (c == '\r' || c == 8 || c == 7 || c == 9 || c == 12 || (c >= 32 && c < 127)) {
		out[0] = c;
		con_raw_out(out, 1);
	} else if (c >= 0xc0) {                     /* the start of a character beyond ASCII */
		out[0] = '?';
		con_raw_out(out, 1);
	}
	tn->last_cr = c == '\r';
}
static void tn_sub(struct telnet *tn)
{
	if (tn->sblen >= 2 && tn->sb[0] == OPT_TTYPE && tn->sb[1] == 1) {      /* SEND */
		static const u8 is[] = { IAC, SB, OPT_TTYPE, 0, 'D', 'U', 'M', 'B', IAC, SE };
		tn_send(tn, is, sizeof is);
	}
}
static void tn_naws(struct telnet *tn)
{
	u8 b[9];
	b[0] = IAC; b[1] = SB; b[2] = OPT_NAWS;
	b[3] = 0; b[4] = (u8)con_cols; b[5] = 0; b[6] = (u8)con_rows;      /* neither is 255 (card_os.c) */
	b[7] = IAC; b[8] = SE;
	if (b[4] == 255) b[4] = 254;
	if (b[6] == 255) b[6] = 254;
	tn_send(tn, b, sizeof b);
}
static void tn_option(struct telnet *tn, u8 verb, u8 opt)
{
	switch (verb) {
	case WILL:
		if (opt == OPT_ECHO) {
			if (!tn->remote_echo) {
				tn->remote_echo = 1;
				tn_verb(tn, DO, opt);
			}
		} else if (opt == OPT_SGA) {
			if (!(tn->sga_done & 1)) {
				tn->sga_done |= 1;
				tn_verb(tn, DO, opt);
			}
		} else
			tn_verb(tn, DONT, opt);
		break;
	case WONT:
		if (opt == OPT_ECHO && tn->remote_echo) {
			tn->remote_echo = 0;
			tn_verb(tn, DONT, opt);
		}
		break;
	case DO:
		if (opt == OPT_TTYPE)
			tn_verb(tn, WILL, opt);
		else if (opt == OPT_NAWS) {
			tn_verb(tn, WILL, opt);
			tn_naws(tn);
		} else if (opt == OPT_SGA) {
			if (!(tn->sga_done & 2)) {
				tn->sga_done |= 2;
				tn_verb(tn, WILL, opt);
			}
		} else
			tn_verb(tn, WONT, opt);
		break;
	case DONT:
		break;
	}
}
static void tn_input(struct telnet *tn, const u8 *p, u32 n)
{
	while (n--) {
		u8 c = *p++;
		switch (tn->state) {
		case 0:
			if (c == IAC) tn->state = 1; else tn_show(tn, c);
			break;
		case 1:
			if (c == IAC) { tn->state = 0; }                /* a data byte 255: nothing to show */
			else if (c == WILL || c == WONT || c == DO || c == DONT) { tn->verb = c; tn->state = 2; }
			else if (c == SB) { tn->sblen = 0; tn->state = 3; }
			else tn->state = 0;                             /* NOP, GA and the like */
			break;
		case 2:
			tn->state = 0;
			tn_option(tn, tn->verb, c);
			break;
		case 3:
			if (c == IAC) tn->state = 4;
			else if (tn->sblen < sizeof tn->sb) tn->sb[tn->sblen++] = c;
			break;
		case 4:
			if (c == SE) { tn->state = 0; tn_sub(tn); }
			else { if (tn->sblen < sizeof tn->sb) tn->sb[tn->sblen++] = c; tn->state = 3; }
			break;
		}
	}
}
/* a key; 0 when it is the one that leaves */
static int tn_key(struct telnet *tn, u8 k)
{
	u8 b[2];
	if (k == 29)                                /* Control-] */
		return 0;
	if (tn->remote_echo) {                      /* the server echoes: every key as it is typed */
		b[0] = k; b[1] = 0;
		if (k == '\r') tn_send(tn, b, 2);       /* CR NUL */
		else if (k == IAC) { b[1] = IAC; tn_send(tn, b, 2); }
		else tn_send(tn, b, 1);
		return 1;
	}
	/* it does not: the line is echoed and edited here and sent whole */
	if (k == '\r' || k == '\n') {
		con_putc('\n');
		tn->line[tn->linelen++] = '\r';
		tn->line[tn->linelen++] = '\n';
		tn_send(tn, (const u8 *)tn->line, tn->linelen);
		tn->linelen = 0;
	} else if (k == 8 || k == 127) {
		if (tn->linelen) {
			tn->linelen--;
			con_puts("\b \b");
		}
	} else if (k >= 32 && k < 127) {
		if (tn->linelen < sizeof tn->line - 2) {
			tn->line[tn->linelen++] = (char)k;
			con_putc((char)k);
		}
	} else {                                    /* a control character: at once, after what was typed */
		tn->line[tn->linelen++] = (char)k;
		tn_send(tn, (const u8 *)tn->line, tn->linelen);
		tn->linelen = 0;
	}
	return 1;
}
static void cmd_telnet(int argc, char **argv)
{
	static struct telnet tn;
	static u8 buf[1024];
	struct rt_sockaddr_in to;
	char a[16];
	u32 dst, port = 23;
	int r, left = 0;
	if (argc < 2) {
		con_puts("usage: telnet HOST [PORT]   (Control-] leaves)\n");
		return;
	}
	if (argc > 2)
		port = (u32)rt_strtoul(argv[2], NULL, 10);
	if (port < 1 || port > 65535) {
		con_puts("telnet: the port is 1 to 65535\n");
		return;
	}
	if (no_net() || !lookup("telnet", argv[1], &dst))
		return;
	memset(&tn, 0, sizeof tn);
	tn.fd = rt_api_socket(&card_ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	if (tn.fd < 0) {
		con_printf("telnet: %s\n", rt_strerror(-tn.fd));
		return;
	}
	sin_set(&to, dst, (u16)port);
	con_printf("Trying %s...\n", rt_format_ipv4(dst, a));
	card_hurry = 1;
	r = rt_api_connect(&card_ctx, tn.fd, &to, sizeof to);
	card_hurry = 0;
	if (r < 0) {
		con_printf("telnet: %s\n", con_break() ? "stopped" : rt_strerror(-r));
		rt_api_close(&card_ctx, tn.fd);
		return;
	}
	{ s32 one = 1; rt_api_setsockopt(&card_ctx, tn.fd, RT_IPPROTO_TCP, RT_TCP_NODELAY, &one, sizeof one); }
	con_printf("Connected to %s. Control-] leaves.\n", argv[1]);
	con_raw(1);
	while (!tn.dead) {
		int k, n, worked = 0;
		while ((k = con_key()) >= 0) {
			worked = 1;
			if (!tn_key(&tn, (u8)k)) {
				left = 1;
				break;
			}
		}
		if (left || con_break())
			break;
		n = rt_api_recv(&card_ctx, tn.fd, buf, sizeof buf, RT_MSG_DONTWAIT);
		if (n == 0) {
			con_puts("\nConnection closed by the other side.\n");
			break;
		}
		if (n > 0) {
			tn_input(&tn, buf, (u32)n);
			continue;
		}
		if (n != -RT_EWOULDBLOCK) {
			con_printf("\ntelnet: %s\n", rt_strerror(-n));
			break;
		}
		if (!worked)
			card_turn();
	}
	con_raw(0);
	if (left || con_break() || tn.dead)
		con_puts(tn.dead && !left && !con_break() ? "\nConnection lost.\n" : "\nConnection closed.\n");
	rt_api_close(&card_ctx, tn.fd);
}

/* ---- host ------------------------------------------------------------------------------- */
static void cmd_host(int argc, char **argv)
{
	u32 addrs[8], addr;
	char name[128], a[16];
	int r, i;
	if (argc < 2) {
		con_puts("usage: host NAME | host ADDRESS\n");
		return;
	}
	if (no_net())
		return;
	card_hurry = 1;
	if (rt_parse_ipv4(argv[1], &addr) == 0) {
		r = rt_resolve_addr(addr, name, sizeof name);
		card_hurry = 0;
		if (r == 0)
			con_printf("%s is %s\n", argv[1], name);
		else
			con_printf("host: %s: %s\n", argv[1], con_break() ? "stopped" : herror(r));
		return;
	}
	r = rt_resolve_name(argv[1], addrs, 8, name, sizeof name);
	card_hurry = 0;
	if (r < 1) {
		con_printf("host: %s: %s\n", argv[1], con_break() ? "stopped" : herror(r));
		return;
	}
	for (i = 0; i < r && i < 8; i++)
		con_printf("%s has address %s\n", name[0] ? name : argv[1], rt_format_ipv4(addrs[i], a));
}

/* ---- what is ---------------------------------------------------------------------------- */
static const char *dhcp_state(int s)
{
	switch (s) {
	case RT_DHCPS_INIT: return "starting";
	case RT_DHCPS_SELECTING: return "looking for a server";
	case RT_DHCPS_REQUESTING: return "asking for an address";
	case RT_DHCPS_BOUND: return "bound";
	case RT_DHCPS_RENEWING: return "renewing";
	case RT_DHCPS_REBINDING: return "rebinding";
	}
	return "off";
}
static void show_if(struct rt_netif *n)
{
	struct rt_ifaddr4 a4[1 + RT_IF_MAXADDR4];
	struct rt_in6_ifaddr_info a6[8];
	struct rt_dhcp_info di;
	char a[16], b[48];
	int i, c;
	con_printf("%s: %s%s, mtu %u", n->name, n->flags & RT_IFF_UP ? "up" : "down",
	           n->type == RT_IFT_ETHER ? (n->link_down ? ", no link" : ", link") : "", (unsigned)n->mtu);
	if (n->type == RT_IFT_ETHER)
		con_printf(", %02x:%02x:%02x:%02x:%02x:%02x", n->hwaddr[0], n->hwaddr[1], n->hwaddr[2], n->hwaddr[3],
		           n->hwaddr[4], n->hwaddr[5]);
	con_puts("\n");
	c = rt_netif_addrs(n, a4, 1 + RT_IF_MAXADDR4);
	for (i = 0; i < c && i < 1 + RT_IF_MAXADDR4; i++)
		con_printf("    inet %s/%d\n", rt_format_ipv4(a4[i].addr, a), rt_ctl_prefixlen(a4[i].netmask));
	c = rt_in6_addr_list(n, a6, 8);
	for (i = 0; i < c && i < 8; i++)
		con_printf("    inet6 %s/%u\n", rt_inet6_ntop(&a6[i].addr, b, sizeof b), (unsigned)a6[i].plen);
	if (rt_dhcp_get_info(n, &di) != RT_DHCPS_NONE) {
		con_printf("    dhcp %s", dhcp_state(di.state));
		if (di.state >= RT_DHCPS_BOUND)
			con_printf(", from %s, %u s left", rt_format_ipv4(di.server, a), (unsigned)di.left_s);
		con_puts("\n");
	}
	con_printf("    %u frames in, %u out", (unsigned)n->stats.ipackets, (unsigned)n->stats.opackets);
	if (n == card_nif() && card_tx_dropped)
		con_printf(", %u not sent (the card was full)", (unsigned)card_tx_dropped);
	con_puts("\n");
}
static void show_ifs(void)
{
	struct rt_netif *n;
	rt_lock();
	for (n = rt_netif_list(); n; n = n->next)
		show_if(n);
	rt_unlock();
	if (!card_nif())
		con_puts("No network is attached to the card.\n");
}
static void show_routes(void)
{
	struct rt_route *r;
	char a[16], g[16];
	rt_lock();
	for (r = rt_route_list(); r; r = r->next) {
		if (r->flags & RT_RTF_DYNAMIC)
			continue;
		if (!r->dst && !r->mask)
			con_puts("default");
		else
			con_printf("%s/%d", rt_format_ipv4(r->dst, a), rt_ctl_prefixlen(r->mask));
		if (r->gateway)
			con_printf(" via %s", rt_format_ipv4(r->gateway, g));
		if (r->netif)
			con_printf(" on %s", r->netif->name);
		if (r->flags & RT_RTF_REJECT)
			con_puts(" (refused)");
		con_puts("\n");
	}
	rt_unlock();
}
static void show_dns(void)
{
	u32 s[4];
	char a[16];
	int i, n = rt_dns_get_servers(s, 4);
	for (i = 0; i < n && i < 4; i++)
		con_printf("name server %s\n", rt_format_ipv4(s[i], a));
	if (rt_dns_search_list()[0])
		con_printf("search %s\n", rt_dns_search_list());
}
static void show_arp(void)
{
	static struct rt_arp_entry_info e[32];
	static const char *const st[] = { "incomplete", "reachable", "stale", "static" };
	char a[16];
	int i, n;
	rt_lock();
	n = rt_arp_list(e, 32);
	rt_unlock();
	for (i = 0; i < n && i < 32; i++)
		con_printf("%s at %02x:%02x:%02x:%02x:%02x:%02x (%s)\n", rt_format_ipv4(e[i].ip, a), e[i].hw[0], e[i].hw[1],
		           e[i].hw[2], e[i].hw[3], e[i].hw[4], e[i].hw[5], st[e[i].state & 3]);
	if (!n)
		con_puts("No addresses are known yet.\n");
}
static void show_conns(void)
{
	static struct rt_pcb_info p[16];
	static const char *const st[] = { "closed", "listening", "connecting", "connecting", "connected", "closing",
		"closing", "closing", "closing", "closing", "closed" };
	char a[16], b[16];
	int i, n, shown = 0;
	rt_lock();
	n = rt_tcp_list(p, 16);
	rt_unlock();
	for (i = 0; i < n && i < 16; i++) {
		if (p[i].v6)
			continue;
		con_printf("tcp %s:%u to %s:%u, %s\n", rt_format_ipv4(p[i].laddr, a), (unsigned)p[i].lport,
		           rt_format_ipv4(p[i].faddr, b), (unsigned)p[i].fport, p[i].state <= 10 ? st[p[i].state] : "?");
		shown++;
	}
	rt_lock();
	n = rt_udp_list(p, 16);
	rt_unlock();
	for (i = 0; i < n && i < 16; i++) {
		if (p[i].v6)
			continue;
		con_printf("udp %s:%u\n", rt_format_ipv4(p[i].laddr, a), (unsigned)p[i].lport);
		shown++;
	}
	if (!shown)
		con_puts("No connections.\n");
}
static void cmd_status(void)
{
	con_printf("Riptide %s (%s), host name %s\n", RIPTIDE_VERSION_STRING, RIPTIDE_DATE, rt_hostname);
	show_ifs();
	show_routes();
	show_dns();
	con_printf("%u KB of the card's memory free\n", (unsigned)(rt_os_mem_avail(NULL) / 1024u));
}

static u32 shown_addr;
void cmd_notice(void)
{
	struct rt_netif *n = card_nif();
	char a[16];
	if (!n || n->addr == shown_addr)
		return;
	shown_addr = n->addr;
	if (shown_addr)
		con_printf("\r%s: the address is %s/%d\n", n->name, rt_format_ipv4(n->addr, a), rt_ctl_prefixlen(n->netmask));
	else
		con_printf("\r%s: no address now\n", n->name);
}

static void cmd_help(void)
{
	con_puts("ping HOST [COUNT]     is HOST there, and how long an answer takes\n"
	         "telnet HOST [PORT]    a terminal session; Control-] leaves\n"
	         "host NAME             a name's addresses, or an address's name\n"
	         "ifconfig              the interfaces and their addresses\n"
	         "status                those, the routes and the name servers\n"
	         "route, arp, netstat   the routes, the neighbours, the connections\n"
	         "Apple-period or Control-C stops a command. Anything else is a line of\n"
	         "riptide.conf, for settings by hand:\n"
	         "  dhcp en0 stop           ifconfig en0 192.168.1.50/24\n"
	         "  route add default 192.168.1.1     nameserver 192.168.1.1\n"
	         "  sysctl -a               dhcp en0\n");
}

static int unknown_word(int argc, char **argv, char *err, u32 errlen)
{
	(void)argc;
	rt_snprintf(err, errlen, "%s is not a command (help lists them)", argv[0]);
	return -RT_EINVAL;
}
void cmd_run(char *line)
{
	static char copy[256];
	char *argv[12];
	int argc, r;
	rt_strlcpy(copy, line, sizeof copy);
	argc = rt_config_split(copy, argv, 12);
	if (argc < 1)
		return;
	if (!strcmp(argv[0], "help") || !strcmp(argv[0], "?")) cmd_help();
	else if (!strcmp(argv[0], "ping")) cmd_ping(argc, argv);
	else if (!strcmp(argv[0], "telnet")) cmd_telnet(argc, argv);
	else if (!strcmp(argv[0], "host") && argc <= 2) cmd_host(argc, argv);     /* host NAME ADDRESS is riptide.conf's */
	else if (!strcmp(argv[0], "status")) cmd_status();
	else if (!strcmp(argv[0], "ifconfig") && argc == 1) show_ifs();
	else if (!strcmp(argv[0], "route") && argc == 1) show_routes();
	else if (!strcmp(argv[0], "arp") && argc == 1) show_arp();
	else if (!strcmp(argv[0], "netstat")) show_conns();
	else {
		rt_lock();
		r = rt_ctl_command(line, reply, sizeof reply, unknown_word);
		rt_unlock();
		if (reply[0]) {
			con_puts(reply);
			if (reply[strlen(reply) - 1] != '\n')
				con_puts("\n");
		} else if (r < 0)
			con_printf("%s\n", rt_strerror(-r));
	}
}
