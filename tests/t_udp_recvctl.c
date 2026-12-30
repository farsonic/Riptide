/*
 * Riptide - recvmsg() control messages on UDP over lo0: IP_RECVDSTADDR,
 * IP_RECVTOS (RFC 10055: the ECN bits a UDP application needs),
 * IPV6_RECVTCLASS and IPV6_RECVPKTINFO; the 4.4BSD layout, MSG_CTRUNC,
 * nothing when not asked.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <string.h>

#include "rt/riptide.h"
#include "rt/rt_host.h"
#include "t_infra_stubs.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static struct rt_sockctx c;

static void set_timeout(int fd)
{
	struct rt_timeval tv;

	tv.tv_secs = 2;
	tv.tv_micro = 0;
	rt_api_setsockopt(&c, fd, RT_SOL_SOCKET, RT_SO_RCVTIMEO, &tv, sizeof(tv));
}

/* the control message LEVEL/TYPE in ctl[0..len): its data, or NULL */
static const u8 *find(const u8 *ctl, u32 len, s32 level, s32 type, u32 *dlen)
{
	u32 at = 0, h[3];

	while (at + 12 <= len) {
		memcpy(h, ctl + at, 12);
		if (h[0] < 12 || at + h[0] > len)
			return NULL;
		if ((s32)h[1] == level && (s32)h[2] == type) {
			*dlen = h[0] - 12;
			return ctl + at + 12;
		}
		at += (h[0] + 3u) & ~3u;
	}
	return NULL;
}

static int rcv(int fd, u8 *ctl, u32 *ctllen, int *mf)
{
	char buf[64];
	struct rt_iov v;

	v.base = buf;
	v.len = sizeof(buf);
	return rt_api_recvmsg_ctl(&c, fd, &v, 1, 0, NULL, NULL, mf, ctl, ctllen);
}

static void test_v4(void)
{
	struct rt_sockaddr_in a;
	int rx = rt_api_socket(&c, RT_AF_INET, RT_SOCK_DGRAM, 0);
	int tx = rt_api_socket(&c, RT_AF_INET, RT_SOCK_DGRAM, 0);
	int one = 1, tos = 0xb9, v = 0, mf;     /* DSCP 46 (EF), ECT(1) */
	u32 len, dl, vl = sizeof(v);
	u8 ctl[64];
	const u8 *d;

	CHECK(rx >= 0 && tx >= 0);
	set_timeout(rx);
	memset(&a, 0, sizeof(a));
	a.sin_len = sizeof(a);
	a.sin_family = RT_AF_INET;
	a.sin_addr = rt_htonl(0x7f000001);
	a.sin_port = rt_htons(5301);
	CHECK(rt_api_bind(&c, rx, &a, sizeof(a)) == 0);
	CHECK(rt_api_setsockopt(&c, tx, RT_IPPROTO_IP, RT_IP_TOS, &tos, sizeof(tos)) == 0);

	/* not asked: nothing */
	CHECK(rt_api_sendto(&c, tx, "a", 1, 0, &a, sizeof(a)) == 1);
	len = sizeof(ctl);
	CHECK(rcv(rx, ctl, &len, &mf) == 1 && len == 0 && mf == 0);

	CHECK(rt_api_setsockopt(&c, rx, RT_IPPROTO_IP, RT_IP_RECVTOS, &one, sizeof(one)) == 0);
	CHECK(rt_api_getsockopt(&c, rx, RT_IPPROTO_IP, RT_IP_RECVTOS, &v, &vl) == 0 && v == 1);
	CHECK(rt_api_setsockopt(&c, rx, RT_IPPROTO_IP, RT_IP_RECVDSTADDR, &one, sizeof(one)) == 0);
	CHECK(rt_api_sendto(&c, tx, "bb", 2, 0, &a, sizeof(a)) == 2);
	len = sizeof(ctl);
	memset(ctl, 0xee, sizeof(ctl));
	CHECK(rcv(rx, ctl, &len, &mf) == 2 && mf == 0);
	CHECK(len == 16 + 16);           /* dstaddr 12 + 4, tos 12 + 1 padded (as CMSG_SPACE) */
	d = find(ctl, len, RT_IPPROTO_IP, RT_IP_RECVDSTADDR, &dl);
	CHECK(d && dl == 4 && memcmp(d, &a.sin_addr, 4) == 0);
	d = find(ctl, len, RT_IPPROTO_IP, RT_IP_RECVTOS, &dl);
	CHECK(d && dl == 1 && d[0] == 0xb9 && (d[0] & 3) == 1);

	/* too small for both: the first, and MSG_CTRUNC */
	CHECK(rt_api_sendto(&c, tx, "c", 1, 0, &a, sizeof(a)) == 1);
	len = 20;
	CHECK(rcv(rx, ctl, &len, &mf) == 1 && len == 16 && (mf & RT_MSG_CTRUNC));
	/* plain recvmsg (no control buffer) still works */
	CHECK(rt_api_sendto(&c, tx, "d", 1, 0, &a, sizeof(a)) == 1);
	{
		char b[8];
		struct rt_iov iov;
		iov.base = b;
		iov.len = sizeof(b);
		CHECK(rt_api_recvmsg(&c, rx, &iov, 1, 0, NULL, NULL, &mf) == 1 && mf == 0);
	}
	/* turned off again */
	v = 0;
	CHECK(rt_api_setsockopt(&c, rx, RT_IPPROTO_IP, RT_IP_RECVTOS, &v, sizeof(v)) == 0);
	CHECK(rt_api_setsockopt(&c, rx, RT_IPPROTO_IP, RT_IP_RECVDSTADDR, &v, sizeof(v)) == 0);
	CHECK(rt_api_sendto(&c, tx, "e", 1, 0, &a, sizeof(a)) == 1);
	len = sizeof(ctl);
	CHECK(rcv(rx, ctl, &len, &mf) == 1 && len == 0);
	rt_api_close(&c, rx);
	rt_api_close(&c, tx);
}

static void test_v6(void)
{
	struct rt_sockaddr_in6 a;
	int rx = rt_api_socket(&c, RT_AF_INET6, RT_SOCK_DGRAM, 0);
	int tx = rt_api_socket(&c, RT_AF_INET6, RT_SOCK_DGRAM, 0);
	int one = 1, tc = 0x2a, mf;     /* DSCP 10, ECT(0) */
	u32 len, dl, idx;
	u8 ctl[96];
	const u8 *d;
	s32 t;

	CHECK(rx >= 0 && tx >= 0);
	set_timeout(rx);
	memset(&a, 0, sizeof(a));
	a.sin6_len = sizeof(a);
	a.sin6_family = RT_AF_INET6;
	a.sin6_addr.b[15] = 1;               /* ::1 */
	a.sin6_port = rt_htons(5302);
	CHECK(rt_api_bind(&c, rx, &a, sizeof(a)) == 0);
	CHECK(rt_api_setsockopt(&c, tx, RT_IPPROTO_IPV6, RT_IPV6_TCLASS, &tc, sizeof(tc)) == 0);
	CHECK(rt_api_setsockopt(&c, rx, RT_IPPROTO_IPV6, RT_IPV6_RECVTCLASS, &one, sizeof(one)) == 0);
	CHECK(rt_api_setsockopt(&c, rx, RT_IPPROTO_IPV6, RT_IPV6_RECVPKTINFO, &one, sizeof(one)) == 0);
	CHECK(rt_api_sendto(&c, tx, "six", 3, 0, &a, sizeof(a)) == 3);
	len = sizeof(ctl);
	CHECK(rcv(rx, ctl, &len, &mf) == 3 && mf == 0);
	CHECK(len == 32 + 16);
	d = find(ctl, len, RT_IPPROTO_IPV6, RT_IPV6_TCLASS, &dl);
	memcpy(&t, d ? d : (const u8 *)"\0\0\0\0", 4);
	CHECK(d && dl == 4 && t == 0x2a && (t & 3) == 2);
	d = find(ctl, len, RT_IPPROTO_IPV6, RT_IPV6_PKTINFO, &dl);
	CHECK(d && dl == 20 && memcmp(d, &a.sin6_addr, 16) == 0);
	if (d) {
		memcpy(&idx, d + 16, 4);
		CHECK(idx != 0);             /* lo0's index */
	}
	rt_api_close(&c, rx);
	rt_api_close(&c, tx);
}

int main(void)
{
	CHECK(rt_host_start() == 0);
	CHECK(rt_ctx_init(&c, 16, NULL) == 0);
	test_v4();
	test_v6();
	rt_ctx_destroy(&c);
	rt_host_stop();
	printf("t_udp_recvctl: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
