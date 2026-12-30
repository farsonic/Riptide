/*
 * Riptide - DHCP address conflict detection (RFC 5227) and the lease kept
 * across restarts (INIT-REBOOT, RFC 2131 3.2), against a scripted server on
 * the simulated Ethernet wire (as t_dhcp_wire.c):
 *   1. the first address ACKed is in use (another host answers the probe):
 *      DHCPDECLINE with options 50 and 54, nothing configured meanwhile,
 *      DISCOVER again after 10 s
 *   2. the next one is free: three probes from 0.0.0.0, then bound; the
 *      lease file has the card and the address
 *   3. detach (Riptide quits): no RELEASE, the file stays; start again:
 *      a REQUEST with option 50, no server id, ciaddr 0, no DISCOVER, no
 *      probe, bound
 *   4. INIT-REBOOT refused (NAK): DISCOVER without the old address
 *   5. INIT-REBOOT unanswered: two tries, then DISCOVER asking for it
 *   6. a file for another card is not used; rt_dhcp_stop() releases and
 *      deletes the file
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include "rt/riptide.h"
#include "rt/rt_host.h"
#include "t_infra_stubs.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define SRV_IP   0xc0a85801u   /* 192.168.88.1 */
#define TAKEN_IP 0xc0a85864u   /* 192.168.88.100: another host has it */
#define FREE_IP  0xc0a85865u   /* 192.168.88.101 */
static const u8 cli_mac[6] = { 0x02, 0, 0, 0, 0x11, 0x24 };
static const u8 srv_mac[6] = { 0x02, 0, 0, 0, 0x33, 0x46 };
static const u8 bc[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static char path_a[108], path_b[108], dir[128], lease_file[160];
static int wfd;
static struct rt_netif *nif;

static volatile int stop_server;
static volatile u32 offer_ip = TAKEN_IP;
static volatile int nak_reboot, silent_reboot;
static volatile int n_discover, n_request, n_decline, n_release, n_probe, n_reboot;
static volatile u32 decline_reqip, decline_srv, discover_reqip, reboot_reqip, reboot_ciaddr;
static volatile int reboot_has_srv;
static volatile u32 t_decline, t_discover_after, t_ack, t_bound;
static volatile int addr_while_probing;   /* the probed address was configured early */
static volatile int first_type;           /* the first message after a start */

static volatile int ev_bound;
static void dhcp_cb(struct rt_netif *n, int ev)
{
	(void)n;
	if (ev == RT_DHCP_EV_BOUND) {
		ev_bound++;
		t_bound = rt_now_ms();
	}
}

static void wire_send(const u8 *dst, u16 type, const u8 *payload, u32 len)
{
	u8 f[1600];
	struct sockaddr_un a;

	memcpy(f, dst, 6);
	memcpy(f + 6, srv_mac, 6);
	rt_put_be16(f + 12, type);
	memcpy(f + 14, payload, len);
	memset(&a, 0, sizeof(a));
	a.sun_family = AF_UNIX;
	strcpy(a.sun_path, path_a);
	sendto(wfd, f, 14 + len, 0, (struct sockaddr *)&a, sizeof(a));
}

static void send_reply(u8 type, u32 xid, u32 yiaddr)
{
	u8 pkt[600], *ip = pkt, *udp = pkt + 20, *m = pkt + 28, *o;
	u32 len, v;
	u16 ck;

	memset(pkt, 0, sizeof(pkt));
	m[0] = 2; m[1] = 1; m[2] = 6;
	rt_put_be32(m + 4, xid);
	rt_put_be32(m + 16, yiaddr);
	rt_put_be32(m + 20, SRV_IP);
	memcpy(m + 28, cli_mac, 6);
	rt_put_be32(m + 236, 0x63825363u);
	o = m + 240;
	*o++ = 53; *o++ = 1; *o++ = type;
	*o++ = 54; *o++ = 4; rt_put_be32(o, SRV_IP); o += 4;
	if (type != 6) {
		*o++ = 1; *o++ = 4; rt_put_be32(o, 0xffffff00u); o += 4;
		*o++ = 3; *o++ = 4; rt_put_be32(o, SRV_IP); o += 4;
		*o++ = 51; *o++ = 4; rt_put_be32(o, 3600); o += 4;
	}
	*o++ = 255;
	len = (u32)(o - m);
	if (len < 300)
		len = 300;
	rt_put_be16(udp, 67); rt_put_be16(udp + 2, 68); rt_put_be16(udp + 4, (u16)(8 + len));
	ip[0] = 0x45; rt_put_be16(ip + 2, (u16)(28 + len)); ip[8] = 64; ip[9] = 17;
	rt_put_be32(ip + 12, SRV_IP);
	v = 0xffffffffu;
	memcpy(ip + 16, &v, 4);
	ck = rt_inet_csum(ip, 20);
	memcpy(ip + 10, &ck, 2);
	wire_send(bc, 0x0800, pkt, 28 + len);
}

/* ARP: the client's probes (sender 0.0.0.0); the other host answers for
 * TAKEN_IP, the server for itself */
static void handle_arp(const u8 *p, u32 len)
{
	u8 r[28];
	u32 sip, tip;

	if (len < 28 || rt_get_be16(p + 6) != 1)
		return;
	sip = rt_get_be32(p + 14);
	tip = rt_get_be32(p + 24);
	if (sip == 0) {
		n_probe++;
		rt_lock();
		if (nif->addr == rt_htonl(tip))
			addr_while_probing = 1;
		rt_unlock();
	}
	if (tip != SRV_IP && !(sip == 0 && tip == TAKEN_IP))
		return;
	memcpy(r, p, 8);
	rt_put_be16(r + 6, 2);
	memcpy(r + 8, srv_mac, 6);
	rt_put_be32(r + 14, tip);
	memcpy(r + 18, p + 8, 10);
	wire_send(p + 8, 0x0806, r, 28);
}

static void handle_dhcp(const u8 *ip, u32 len)
{
	const u8 *m, *o, *end;
	u8 type = 0;
	u32 xid, ciaddr, reqip = 0, srv = 0, hl = (u32)(ip[0] & 15) * 4;

	if (len < hl + 8 + 240 || ip[9] != 17 || rt_get_be16(ip + hl + 2) != 67)
		return;
	m = ip + hl + 8;
	end = ip + len;
	if (m[0] != 1 || rt_get_be32(m + 236) != 0x63825363u || memcmp(m + 28, cli_mac, 6))
		return;
	xid = rt_get_be32(m + 4);
	ciaddr = rt_get_be32(m + 12);
	for (o = m + 240; o + 2 <= end && *o != 255;) {
		if (*o == 0) { o++; continue; }
		if (o[0] == 53)
			type = o[2];
		if (o[0] == 50 && o[1] == 4)
			reqip = rt_get_be32(o + 2);
		if (o[0] == 54 && o[1] == 4)
			srv = rt_get_be32(o + 2);
		o += 2 + o[1];
	}
	if (!first_type)
		first_type = type;
	if (type == 1) {
		n_discover++;
		discover_reqip = reqip;
		if (n_decline && !t_discover_after)
			t_discover_after = rt_now_ms();
		send_reply(2, xid, offer_ip);
	} else if (type == 3 && !srv && !ciaddr) {
		/* INIT-REBOOT */
		n_reboot++;
		reboot_reqip = reqip;
		reboot_ciaddr = ciaddr;
		reboot_has_srv = srv != 0;
		if (silent_reboot)
			return;
		if (nak_reboot) {
			send_reply(6, xid, 0);
			return;
		}
		t_ack = rt_now_ms();
		send_reply(5, xid, reqip);
	} else if (type == 3) {
		n_request++;
		t_ack = rt_now_ms();
		send_reply(5, xid, reqip ? reqip : offer_ip);
	} else if (type == 4) {
		n_decline++;
		decline_reqip = reqip;
		decline_srv = srv;
		t_decline = rt_now_ms();
		offer_ip = FREE_IP;             /* the server moves on */
	} else if (type == 7) {
		n_release++;
	}
}

static void *server_main(void *arg)
{
	u8 f[2048];

	(void)arg;
	while (!stop_server) {
		struct pollfd p = { wfd, POLLIN, 0 };
		ssize_t n;
		if (poll(&p, 1, 20) <= 0)
			continue;
		n = recv(wfd, f, sizeof(f), 0);
		if (n < 14)
			continue;
		if (rt_get_be16(f + 12) == 0x0806)
			handle_arp(f + 14, (u32)n - 14);
		else if (rt_get_be16(f + 12) == 0x0800)
			handle_dhcp(f + 14, (u32)n - 14);
	}
	return NULL;
}

static int wait_for(volatile int *v, int val, int ms)
{
	u32 t0 = rt_now_ms();
	while (*v < val && (int)(rt_now_ms() - t0) < ms)
		usleep(20000);
	return *v >= val;
}

static int file_text(char *buf, int len)
{
	FILE *f = fopen(lease_file, "rb");
	int n;

	if (!f)
		return -1;
	n = (int)fread(buf, 1, (size_t)len - 1, f);
	fclose(f);
	buf[n < 0 ? 0 : n] = 0;
	return n;
}

static void restart(void)
{
	rt_lock();
	rt_dhcp_detach(nif);
	first_type = 0;
	CHECK(rt_dhcp_start(nif, dhcp_cb) == 0);
	rt_unlock();
}

int main(void)
{
	struct sockaddr_un a;
	pthread_t th;
	char text[256];
	int k, b, probes;

	snprintf(path_a, sizeof(path_a), "/tmp/rt_acd_a.%d", (int)getpid());
	snprintf(path_b, sizeof(path_b), "/tmp/rt_acd_b.%d", (int)getpid());
	snprintf(dir, sizeof(dir), "/tmp/rt_acd_dir.%d/", (int)getpid());
	snprintf(lease_file, sizeof(lease_file), "%sdhcp-eth0", dir);
	unlink(path_a);
	unlink(path_b);
	mkdir(dir, 0700);
	wfd = socket(AF_UNIX, SOCK_DGRAM, 0);
	memset(&a, 0, sizeof(a));
	a.sun_family = AF_UNIX;
	strcpy(a.sun_path, path_b);
	if (wfd < 0 || bind(wfd, (struct sockaddr *)&a, sizeof(a)) < 0) {
		printf("t_dhcp_acd: SKIP (no AF_UNIX sockets)\n");
		return 77;
	}
	if (rt_host_start() != 0)
		return 1;
	nif = rt_host_wire_open(path_a, path_b, cli_mac);
	CHECK(nif != NULL);
	if (!nif)
		return 1;
	pthread_create(&th, NULL, server_main, NULL);

	rt_lock();
	CHECK(rt_dhcp_keep == 1 && rt_dhcp_acd == 1);
	rt_strlcpy(rt_dhcp_lease_dir, dir, sizeof(rt_dhcp_lease_dir));
	rt_ll_enable = 0;              /* its probes are not ours */
	CHECK(strcmp(nif->name, "eth0") == 0);
	CHECK(rt_dhcp_start(nif, dhcp_cb) == 0);
	rt_unlock();

	/* 1. the first address is taken */
	CHECK(wait_for(&n_decline, 1, 15000));
	CHECK(decline_reqip == TAKEN_IP && decline_srv == SRV_IP);
	CHECK(!addr_while_probing);
	CHECK(ev_bound == 0);
	{
		struct rt_dhcp_info di;
		rt_lock();
		rt_dhcp_get_info(nif, &di);
		rt_unlock();
		CHECK(di.declines == 1 && di.addr == 0);
	}

	/* 2. ten seconds later the next one, probed three times, then bound */
	probes = n_probe;
	CHECK(wait_for(&ev_bound, 1, 25000));
	CHECK(t_discover_after && (int)(t_discover_after - t_decline) >= 9500);
	CHECK(n_probe - probes == 3);
	CHECK(!addr_while_probing);
	CHECK((int)(t_bound - t_ack) >= 3000);       /* probes 1-2 s apart and 2 s quiet */
	rt_lock();
	CHECK(nif->addr == rt_htonl(FREE_IP));
	rt_unlock();
	for (k = 0; k < 100 && file_text(text, sizeof(text)) <= 0; k++)
		usleep(20000);
	CHECK((file_text(text, sizeof(text)) > 0 && strstr(text, "hw=02:00:00:00:11:24 ") &&
	       strstr(text, "addr=192.168.88.101")) || (fprintf(stderr, "file: %s\n", text), 0));

	/* 3. Riptide quits and starts again: INIT-REBOOT, no probe */
	probes = n_probe;
	b = ev_bound;
	k = n_discover;
	restart();
	CHECK(n_release == 0);
	CHECK(file_text(text, sizeof(text)) > 0);
	CHECK(wait_for(&ev_bound, b + 1, 5000));
	CHECK(first_type == 3 && n_discover == k);
	CHECK(reboot_reqip == FREE_IP && !reboot_has_srv && reboot_ciaddr == 0);
	CHECK(n_probe == probes);
	rt_lock();
	CHECK(nif->addr == rt_htonl(FREE_IP));
	rt_unlock();

	/* 4. the server refuses it: DISCOVER without the old address */
	nak_reboot = 1;
	b = ev_bound;
	k = n_discover;
	restart();
	CHECK(wait_for(&n_discover, k + 1, 5000));
	CHECK(discover_reqip == 0);
	CHECK(wait_for(&ev_bound, b + 1, 15000));
	nak_reboot = 0;

	/* 5. nobody answers: two tries, then DISCOVER asking for it */
	silent_reboot = 1;
	b = n_reboot;
	k = n_discover;
	restart();
	CHECK(wait_for(&n_discover, k + 1, 8000));
	CHECK(n_reboot - b == 2);
	CHECK(discover_reqip == FREE_IP);
	silent_reboot = 0;
	b = ev_bound;
	CHECK(wait_for(&ev_bound, b + 1, 15000));

	/* 6. another card's file is not used */
	{
		FILE *f = fopen(lease_file, "wb");
		fputs("riptide-dhcp 1 hw=02:00:00:00:99:99 addr=192.168.88.77 \n", f);
		fclose(f);
	}
	restart();
	usleep(600000);
	CHECK(first_type == 1);
	/* stop: RELEASE, the file gone */
	b = ev_bound;
	CHECK(wait_for(&ev_bound, b + 1, 15000));
	k = n_release;
	rt_lock();
	rt_dhcp_stop(nif);
	rt_unlock();
	usleep(200000);
	CHECK(n_release == k + 1);
	CHECK(file_text(text, sizeof(text)) < 0);

	stop_server = 1;
	pthread_join(th, NULL);
	unlink(path_a);
	unlink(path_b);
	rmdir(dir);
	printf("t_dhcp_acd: %d checks, %d failures (probes %d declines %d)\n", checks, failures, n_probe,
	       n_decline);
	return failures ? 1 : 0;
}
