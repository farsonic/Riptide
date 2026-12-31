/*
 * Riptide - the PPP client (src/core/ppp.c):
 *   - the FCS of RFC 1662 (its check value), the framing's escapes;
 *   - an ESP32 WiFi bridge as the peer (the THEA1200's): the frames are
 *     the ones lwIP's PPPoS server sent in a local run (MRU 1400, ACCM
 *     0x000A0000, VJ rejected, address and name servers by Nak). The link
 *     comes up with its values; IP goes both ways, nothing on the line
 *     is a raw XON or XOFF; Echo, Protocol-Reject, Code-Reject;
 *   - the peer asks for CHAP: we offer PAP, log in, and IP comes back;
 *     the peer ends the link: everything it gave is taken away, and we
 *     ask again a few seconds later; a peer that goes quiet is noticed;
 *   - two Riptides over a line that damages frames, with VJ: what
 *     arrives is right, and one end restarting is survived;
 *   - malformed options, lengths and garbage do not hurt.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "t_tcp_common.h"
#include "rt/rt_ppp.h"
#include "rt/rt_ip.h"

static u32 rng = 99;
static u32 rnd(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static void tick(u32 ms)
{
	while (ms--) {
		rt_host_advance_clock(1);
		rt_lock();
		rt_stack_poll();
		rt_unlock();
	}
}

/* ---- a peer's frames, built here with a bitwise CRC (not the table) ---- */
static u16 crc_bitwise(const u8 *d, u32 n)
{
	u16 f = 0xffff;
	u32 i;
	int b;

	for (i = 0; i < n; i++) {
		f ^= d[i];
		for (b = 0; b < 8; b++)
			f = (u16)(f & 1 ? (f >> 1) ^ 0x8408 : f >> 1);
	}
	return (u16)~f;
}

static u32 hdlc(u8 *out, const u8 *d, u32 n)
{
	u8 f[2048];
	u32 i, o = 0;
	u16 c;

	memcpy(f, d, n);
	c = crc_bitwise(d, n);
	f[n] = (u8)c;
	f[n + 1] = (u8)(c >> 8);
	out[o++] = 0x7e;
	for (i = 0; i < n + 2; i++) {
		if (f[i] < 0x20 || f[i] == 0x7e || f[i] == 0x7d) {
			out[o++] = 0x7d;
			out[o++] = f[i] ^ 0x20;
		} else
			out[o++] = f[i];
	}
	out[o++] = 0x7e;
	return o;
}

/* what Riptide sent: frames, unescaped, FCS checked and taken off */
static u8 tx[64][1600];
static u32 txn[64];
static int ntx, raw_xonxoff, bad_tx_fcs;

static void xmit(struct rt_ppp *p, const u8 *f, u32 n)
{
	u32 i, k = 0;
	int esc = 0;
	u8 d[1600];

	(void)p;
	for (i = 0; i < n; i++) {
		u8 c = f[i];
		if (c == 0x11 || c == 0x13)
			raw_xonxoff++;
		if (c == 0x7e)
			continue;
		if (c == 0x7d) {
			esc = 1;
			continue;
		}
		if (esc) {
			c ^= 0x20;
			esc = 0;
		}
		if (k < sizeof(d))
			d[k++] = c;
	}
	if (k < 3 || crc_bitwise(d, k - 2) != (u16)(d[k - 2] | d[k - 1] << 8)) {
		bad_tx_fcs++;
		return;
	}
	if (ntx < 64) {
		memcpy(tx[ntx], d, k - 2);
		txn[ntx] = k - 2;
	}
	ntx++;
}

/* the protocol and the packet of a captured frame */
static u16 tx_proto(int i, const u8 **pk, u32 *pn)
{
	const u8 *d = tx[i];
	u32 n = txn[i];
	u16 pr;

	if (n >= 2 && d[0] == 0xff && d[1] == 0x03) {
		d += 2;
		n -= 2;
	}
	if (d[0] & 1) {
		pr = d[0];
		d++;
		n--;
	} else {
		pr = (u16)(d[0] << 8 | d[1]);
		d += 2;
		n -= 2;
	}
	*pk = d;
	*pn = n;
	return pr;
}

/* the last captured control packet of a protocol (and code, 0 = any) */
static const u8 *last_ctl(u16 proto, u8 code, u32 *n)
{
	int i;

	for (i = (ntx < 64 ? ntx : 64) - 1; i >= 0; i--) {
		const u8 *pk;
		u32 pn;
		if (tx_proto(i, &pk, &pn) == proto && (!code || pk[0] == code)) {
			*n = pn;
			return pk;
		}
	}
	return NULL;
}

static struct rt_netif nif;
static struct rt_ppp ppp;

/* the driver's link_output: through PPP */
static int ppp_out(struct rt_netif *n, struct rt_buf *b, const u8 *hw, u16 et)
{
	(void)hw;
	(void)et;
	rt_ppp_output(n->driver, b);
	rt_buf_free(b);
	return 0;
}
static u8 got[16][1600];
static u32 gotlen[16];
static int ngot, misaligned;

static void cap_input(struct rt_netif *n, struct rt_buf *b)
{
	(void)n;
	if ((uintptr_t)b->data & 3)
		misaligned++;
	if (ngot < 16) {
		memcpy(got[ngot], b->data, b->len);
		gotlen[ngot] = b->len;
	}
	ngot++;
	rt_buf_free(b);
}

static void peer(const u8 *d, u32 n)
{
	u8 line[4200];
	u32 k = hdlc(line, d, n);

	rt_lock();
	rt_ppp_input(&ppp, line, k);
	rt_unlock();
}

/* a control packet from the peer: proto, then code id len data (with
 * address and control fields, as lwIP sends them) */
static void peer_ctl(u16 proto, u8 code, u8 id, const u8 *d, u32 n)
{
	u8 f[600];

	f[0] = 0xff;
	f[1] = 0x03;
	f[2] = (u8)(proto >> 8);
	f[3] = (u8)proto;
	f[4] = code;
	f[5] = id;
	rt_put_be16(f + 6, (u16)(n + 4));
	if (n)
		memcpy(f + 8, d, n);
	peer(f, n + 8);
}

static int has_route_via(u32 gw)
{
	struct rt_route *r;

	for (r = rt_route_list(); r; r = r->next)
		if (!r->dst && !r->mask && r->gateway == gw)
			return 1;
	return 0;
}

static int dns_has(u32 a)
{
	u32 s[8];
	int i, n = rt_dns_get_servers(s, 8);

	for (i = 0; i < n; i++)
		if (s[i] == a)
			return 1;
	return 0;
}

static void test_fcs(void)
{
	/* RFC 1662 C.2: the FCS of "123456789" */
	CHECK((u16)~rt_ppp_fcs(0xffff, (const u8 *)"123456789", 9) == 0x906e);
	CHECK(crc_bitwise((const u8 *)"123456789", 9) == 0x906e);
}

/* lwIP's frames from the local run (ESP32 settings) */
static const u8 esp_lcp_req[] = { 0x01, 0x04, 0x05, 0x78, 0x02, 0x06, 0x00, 0x0a, 0x00, 0x00,
	0x05, 0x06, 0xfe, 0x9c, 0x48, 0x77, 0x07, 0x02, 0x08, 0x02 };
static const u8 esp_ipcp_req[] = { 0x03, 0x06, 0x0a, 0x4d, 0x00, 0x01 };
static const u8 esp_ipcp_rej[] = { 0x02, 0x06, 0x00, 0x2d, 0x0f, 0x01 };
static const u8 esp_ipcp_nak[] = { 0x03, 0x06, 0x0a, 0x4d, 0x00, 0x02, 0x81, 0x06, 0x01, 0x01, 0x01, 0x01,
	0x83, 0x06, 0x01, 0x00, 0x00, 0x01 };

/* answer Riptide's last Configure-Request of proto with code and data */
static void peer_answer(u16 proto, u8 code, const u8 *d, u32 n)
{
	u32 rn;
	const u8 *r = last_ctl(proto, 1, &rn);

	CHECK(r != NULL);
	if (!r)
		return;
	if (code == 2)
		peer_ctl(proto, 2, r[1], r + 4, rt_get_be16(r + 2) - 4u);
	else
		peer_ctl(proto, code, r[1], d, n);
}

static void bring_up_esp(void)
{
	const u8 *r;
	u32 rn;

	ntx = 0;
	rt_lock();
	rt_ppp_start(&ppp);
	rt_unlock();
	r = last_ctl(RT_PPP_LCP, 1, &rn);
	CHECK(r != NULL);
	peer_ctl(RT_PPP_LCP, 1, 1, esp_lcp_req, sizeof(esp_lcp_req));
	r = last_ctl(RT_PPP_LCP, 2, &rn);
	CHECK(r && r[1] == 1 && rn == 4 + sizeof(esp_lcp_req));
	peer_answer(RT_PPP_LCP, 2, NULL, 0);
	CHECK(ppp.lcp.state == RT_PPP_OPENED && ppp.phase == RT_PPP_NETWORK);
	CHECK(ppp.tx_accm == 0x000a0000 && ppp.peer_mru == 1400 && nif.mtu == 1400);
	CHECK(ppp.tx_pfc && ppp.tx_acfc);
	peer_ctl(RT_PPP_IPCP, 1, 1, esp_ipcp_req, sizeof(esp_ipcp_req));
	CHECK(last_ctl(RT_PPP_IPCP, 2, &rn) != NULL);
	peer_answer(RT_PPP_IPCP, 4, esp_ipcp_rej, sizeof(esp_ipcp_rej));
	r = last_ctl(RT_PPP_IPCP, 1, &rn);
	CHECK(r && rn == 4 + 18 && r[4] == 3);          /* VJ gone: address, DNS, DNS */
	peer_answer(RT_PPP_IPCP, 3, esp_ipcp_nak, sizeof(esp_ipcp_nak));
	r = last_ctl(RT_PPP_IPCP, 1, &rn);
	CHECK(r && rn == 4 + 18 && !memcmp(r + 4, esp_ipcp_nak, 18));
	peer_answer(RT_PPP_IPCP, 2, NULL, 0);
}

static void test_esp32(void)
{
	static const u8 ip_in[] = {       /* 10.77.0.1 -> 10.77.0.2, compressed fields */
		0x21, 0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
		0x0a, 0x4d, 0x00, 0x01, 0x0a, 0x4d, 0x00, 0x02, 0x13, 0x88, 0x11, 0x11, 0x00, 0x08, 0x00, 0x00 };
	u8 pkt[sizeof(ip_in)];
	const u8 *r;
	u32 rn;
	struct rt_buf *b;
	int i;

	bring_up_esp();
	CHECK(ppp.phase == RT_PPP_RUNNING);
	CHECK(nif.addr == rt_htonl(0x0a4d0002) && nif.dstaddr == rt_htonl(0x0a4d0001));
	CHECK(dns_has(rt_htonl(0x01010101)) && dns_has(rt_htonl(0x01000001)));
	CHECK(has_route_via(rt_htonl(0x0a4d0001)));
	CHECK(!ppp.tx_vj && !ppp.rx_vj && !nif.tcp_nots);

	/* IP in, with the header checksum filled in */
	memcpy(pkt, ip_in, sizeof(pkt));
	{
		u16 s = rt_inet_csum(pkt + 1, 20);
		memcpy(pkt + 11, &s, 2);
	}
	ngot = 0;
	misaligned = 0;
	for (i = 0; i < 5; i++)
		peer(pkt, sizeof(pkt));
	CHECK(ngot == 5 && gotlen[0] == 28 && !memcmp(got[0], pkt + 1, 28) && !misaligned);

	/* IP out: PFC and ACFC used; no raw XON/XOFF on the line */
	ntx = 0;
	raw_xonxoff = 0;
	b = rt_buf_alloc(RT_BUF_HEADROOM, 600);
	for (i = 0; i < 600; i++)
		b->data[i] = (u8)(i % 2 ? 0x11 : 0x13);
	memcpy(b->data, pkt + 1, 20);
	b->len = 600;
	CHECK(rt_ppp_output(&ppp, b) == 0);
	rt_buf_free(b);
	CHECK(ntx == 1 && tx[0][0] == 0x21 && txn[0] == 601 && !memcmp(tx[0] + 1, pkt + 1, 20));
	CHECK(raw_xonxoff == 0 && bad_tx_fcs == 0);

	/* Echo-Request: a reply with our magic */
	{
		static const u8 m[4] = { 0xfe, 0x9c, 0x48, 0x77 };
		ntx = 0;
		peer_ctl(RT_PPP_LCP, 9, 42, m, 4);
		r = last_ctl(RT_PPP_LCP, 10, &rn);
		CHECK(r && r[1] == 42 && rt_get_be32(r + 4) == ppp.magic);
	}
	/* IPV6CP: Protocol-Reject naming it */
	{
		static const u8 v6[] = { 0xff, 0x03, 0x80, 0x57, 0x01, 0x01, 0x00, 0x0e, 0x01, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8 };
		ntx = 0;
		peer(v6, sizeof(v6));
		r = last_ctl(RT_PPP_LCP, 8, &rn);
		CHECK(r && rt_get_be16(r + 4) == 0x8057 && rn >= 6 + 14);
	}
	/* an LCP code nobody knows: Code-Reject */
	{
		static const u8 junk[3] = { 1, 2, 3 };
		ntx = 0;
		peer_ctl(RT_PPP_LCP, 77, 5, junk, 3);
		r = last_ctl(RT_PPP_LCP, 7, &rn);
		CHECK(r && r[4] == 77 && r[5] == 5);
	}
	/* a frame with a bad FCS is counted and dropped */
	{
		u8 line[200];
		u32 k = hdlc(line, pkt, sizeof(pkt)), bad = ppp.rx_bad_fcs;
		line[k / 2] ^= 0x01;
		ngot = 0;
		rt_lock();
		rt_ppp_input(&ppp, line, k);
		rt_unlock();
		CHECK(ngot == 0 && ppp.rx_bad_fcs == bad + 1);
	}
}

/* the peer renegotiates asking for CHAP; then PAP; then ends the link */
static void test_auth_and_end(void)
{
	static const u8 chap[] = { 0x03, 0x05, 0xc2, 0x23, 0x05, 0x02, 0x06, 0x00, 0x0a, 0x00, 0x00 };
	static const u8 pap[] = { 0x03, 0x04, 0xc0, 0x23, 0x02, 0x06, 0x00, 0x0a, 0x00, 0x00 };
	static const u8 ok[] = { 0x00 };
	const u8 *r;
	u32 rn;

	ntx = 0;
	peer_ctl(RT_PPP_LCP, 1, 2, chap, sizeof(chap));
	CHECK(ppp.phase != RT_PPP_RUNNING && !nif.addr);     /* renegotiating: IP is down */
	CHECK(!dns_has(rt_htonl(0x01010101)) && !has_route_via(rt_htonl(0x0a4d0001)));
	r = last_ctl(RT_PPP_LCP, 3, &rn);
	CHECK(r && r[1] == 2 && rn == 8 && r[4] == 3 && rt_get_be16(r + 6) == RT_PPP_PAP);
	peer_ctl(RT_PPP_LCP, 1, 3, pap, sizeof(pap));
	CHECK(last_ctl(RT_PPP_LCP, 2, &rn) != NULL);
	peer_answer(RT_PPP_LCP, 2, NULL, 0);
	CHECK(ppp.phase == RT_PPP_AUTH);
	r = last_ctl(RT_PPP_PAP, 1, &rn);
	CHECK(r && rn == 4 + 1 + 5 + 1 + 4 && r[4] == 5 && !memcmp(r + 5, "amiga", 5) && !memcmp(r + 11, "1200", 4));
	/* lost: it comes again after the restart time */
	ntx = 0;
	tick(3100);
	r = last_ctl(RT_PPP_PAP, 1, &rn);
	CHECK(r != NULL);
	peer_ctl(RT_PPP_PAP, 2, r[1], ok, 1);
	CHECK(ppp.phase == RT_PPP_NETWORK);
	peer_ctl(RT_PPP_IPCP, 1, 7, esp_ipcp_req, sizeof(esp_ipcp_req));
	peer_answer(RT_PPP_IPCP, 2, NULL, 0);
	CHECK(ppp.phase == RT_PPP_RUNNING && nif.addr == rt_htonl(0x0a4d0002));

	/* the peer ends it */
	ntx = 0;
	peer_ctl(RT_PPP_LCP, 5, 9, NULL, 0);
	r = last_ctl(RT_PPP_LCP, 6, &rn);
	CHECK(r && r[1] == 9);
	CHECK(!nif.addr && !dns_has(rt_htonl(0x01010101)) && !has_route_via(rt_htonl(0x0a4d0001)));
	CHECK(ppp.lcp.state == RT_PPP_STOPPED);
	ntx = 0;
	tick(4100);
	CHECK(last_ctl(RT_PPP_LCP, 1, &rn) != NULL);    /* and asks again */

	/* back up, then the peer goes quiet: noticed by Echo */
	peer_ctl(RT_PPP_LCP, 1, 11, esp_lcp_req, sizeof(esp_lcp_req));
	peer_answer(RT_PPP_LCP, 2, NULL, 0);
	ppp.pap = 0;
	CHECK(ppp.lcp.state == RT_PPP_OPENED);
	{
		u32 sent = ppp.lcp_echo_sent;
		tick(5 * 30000 + 1000);
		CHECK(ppp.lcp_echo_sent >= sent + 4);
		CHECK(ppp.lcp.state != RT_PPP_OPENED);          /* started again */
	}
	rt_lock();
	rt_ppp_lower_down(&ppp);
	rt_unlock();
	CHECK(ppp.phase == RT_PPP_DEAD);
}

/* options and lengths that make no sense */
static void test_malformed(void)
{
	static const u8 bad1[] = { 0x01, 0x04, 0x05 };                 /* option past the end */
	static const u8 bad2[] = { 0x01, 0x01, 0x05, 0x78 };           /* length 1 */
	static const u8 odd[] = { 0x01, 0x04, 0x05, 0x78, 0x0d, 0x03, 0x06, 0x99, 0x02 };
	const u8 *r;
	u32 rn;
	int i;

	rt_lock();
	rt_ppp_start(&ppp);
	rt_unlock();
	ntx = 0;
	peer_ctl(RT_PPP_LCP, 1, 1, bad1, sizeof(bad1));
	r = last_ctl(RT_PPP_LCP, 4, &rn);
	CHECK(r != NULL);
	peer_ctl(RT_PPP_LCP, 1, 2, bad2, sizeof(bad2));
	/* callback (13) and an unknown option rejected, the MRU not */
	ntx = 0;
	peer_ctl(RT_PPP_LCP, 1, 3, odd, sizeof(odd));
	r = last_ctl(RT_PPP_LCP, 4, &rn);
	CHECK(r && rn == 4 + 5 && r[4] == 0x0d && r[7] == 0x99);
	/* a length field longer than the frame, a short one */
	{
		static const u8 f1[] = { 0xff, 0x03, 0xc0, 0x21, 0x01, 0x05, 0x01, 0x00, 0x01, 0x04 };
		static const u8 f2[] = { 0xff, 0x03, 0xc0, 0x21, 0x02 };
		peer(f1, sizeof(f1));
		peer(f2, sizeof(f2));
	}
	/* garbage, and garbage with flags in it */
	for (i = 0; i < 2000; i++) {
		u8 g[300];
		u32 k, n = 1 + rnd() % sizeof(g);
		for (k = 0; k < n; k++)
			g[k] = (u8)(rnd() % 5 == 0 ? 0x7e : rnd() % 7 == 0 ? 0x7d : rnd());
		rt_lock();
		rt_ppp_input(&ppp, g, n);
		rt_unlock();
		if (i % 50 == 0) {
			u8 f[300];
			f[0] = 0xff;
			f[1] = 0x03;
			f[2] = rnd() % 2 ? 0xc0 : 0x80;
			f[3] = 0x21;
			for (k = 4; k < n && k < sizeof(f); k++)
				f[k] = (u8)rnd();
			peer(f, n < 4 ? 4 : (n < sizeof(f) ? n : sizeof(f)));
		}
	}
	CHECK(ppp.rx_bad_fcs > 0);
	rt_lock();
	rt_ppp_lower_down(&ppp);
	rt_unlock();
}

/* ---- two Riptides on one damaged line ---- */
static struct rt_netif na, nb;
static struct rt_ppp pa, pb;
static int damage;
static u32 frames_hit;
static u8 *pend[2];
static u32 pendn[2];

static void xmit2(struct rt_ppp *p, const u8 *f, u32 n)
{
	int w = p == &pa;                 /* frames from a go to b */
	u8 *q = realloc(pend[w], pendn[w] + n);

	if (!q)
		return;
	memcpy(q + pendn[w], f, n);
	if (damage && rnd() % 50 == 0) {
		q[pendn[w] + 1 + rnd() % (n - 1)] ^= (u8)(1u << (rnd() % 8));
		frames_hit++;
	}
	pend[w] = q;
	pendn[w] += n;
}

static u32 good2, wrong2;
static u8 sent2[2048];
static u32 sent2n;

static void input2(struct rt_netif *n, struct rt_buf *b)
{
	(void)n;
	if ((uintptr_t)b->data & 3)
		misaligned++;
	if (b->len == sent2n && !memcmp(b->data, sent2, sent2n))
		good2++;
	else
		wrong2++;
	rt_buf_free(b);
}

static void pump(void)
{
	int w;

	for (w = 0; w < 2; w++) {
		while (pendn[w]) {
			u8 *q = pend[w];
			u32 n = pendn[w];
			pend[w] = NULL;
			pendn[w] = 0;
			rt_lock();
			rt_ppp_input(w ? &pb : &pa, q, n);
			rt_unlock();
			free(q);
		}
	}
}

static void run2(u32 ms)
{
	while (ms--) {
		pump();
		tick(1);
	}
	pump();
}

static u32 mk_tcp(u8 *p, u32 src, u32 dst, u32 seq, u32 ack, u32 dl, u16 id)
{
	u32 i;
	u16 s;

	memset(p, 0, 40);
	p[0] = 0x45;
	rt_put_be16(p + 2, (u16)(40 + dl));
	rt_put_be16(p + 4, id);
	p[8] = 64;
	p[9] = RT_IPPROTO_TCP;
	rt_put_be32(p + 12, src);
	rt_put_be32(p + 16, dst);
	s = rt_inet_csum(p, 20);
	memcpy(p + 10, &s, 2);
	rt_put_be16(p + 20, 1234);
	rt_put_be16(p + 22, 80);
	rt_put_be32(p + 24, seq);
	rt_put_be32(p + 28, ack);
	p[32] = 0x50;
	p[33] = 0x18;
	rt_put_be16(p + 34, 8192);
	for (i = 0; i < dl; i++)
		p[40 + i] = (u8)rnd();
	s = rt_csum_fold(rt_csum_partial(p + 20, 20 + dl,
	                 rt_csum_pseudo(rt_htonl(src), rt_htonl(dst), RT_IPPROTO_TCP, (u16)(20 + dl))));
	memcpy(p + 36, &s, 2);
	return 40 + dl;
}

static void link_init(struct rt_netif *n, struct rt_ppp *p, const char *name, u32 addr)
{
	memset(n, 0, sizeof(*n));
	rt_strlcpy(n->name, name, sizeof(n->name));
	n->link_output = ppp_out;
	n->driver = p;
	CHECK(rt_ppp_init(p, n) == 0);
	p->xmit = xmit2;
	p->input = input2;
	p->want_addr = addr;
	p->defroute = 0;
	p->dns = 0;
	CHECK(rt_netif_add(n) == 0);
}

static void test_two_ends(void)
{
	u32 seq = 1000, i, sent = 0, resent = 0;
	u16 id = 1;

	rt_lock();
	link_init(&na, &pa, "ppa", 0x0a000001);
	link_init(&nb, &pb, "ppb", 0x0a000002);
	rt_ppp_start(&pa);
	rt_ppp_start(&pb);
	rt_unlock();
	run2(50);
	CHECK(pa.phase == RT_PPP_RUNNING && pb.phase == RT_PPP_RUNNING);
	CHECK(na.dstaddr == rt_htonl(0x0a000002) && nb.dstaddr == rt_htonl(0x0a000001));
	CHECK(pa.tx_vj && pa.rx_vj && pb.tx_vj && na.tcp_nots);
	CHECK(pa.tx_pfc && pa.tx_acfc && pa.tx_accm == 0);
	damage = 1;
	misaligned = 0;
	for (i = 0; i < 600; i++) {
		struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 1500);
		u32 dl = 200 + rnd() % 1200;
		sent2n = mk_tcp(sent2, 0x0a000001, 0x0a000002, seq, 1, dl, id++);
		memcpy(b->data, sent2, sent2n);
		b->len = sent2n;
		{
			u32 g = good2;
			int k;
			/* lost (damaged, or tossed by VJ until it hears of the
			 * connection again): TCP sends it again, uncompressed */
			for (k = 0; k < 4 && good2 == g; k++) {
				rt_lock();
				if (rt_ppp_output(&pa, b) == 0 && !k)
					sent++;
				rt_unlock();
				run2(1);
				if (good2 == g)
					resent++;
			}
		}
		rt_buf_free(b);
		seq += dl;
		if (i == 300) {               /* b's end restarts */
			rt_lock();
			rt_ppp_lower_down(&pb);
			rt_ppp_start(&pb);
			rt_unlock();
			run2(100);
			CHECK(pa.phase == RT_PPP_RUNNING && pb.phase == RT_PPP_RUNNING);
		}
	}
	damage = 0;
	printf("two ends: %u sent, %u again, %u arrived right, %u wrong, %u frames damaged, VJ in %u/%u, %u realigned\n",
	       (unsigned)sent, (unsigned)resent, (unsigned)good2, (unsigned)wrong2, (unsigned)frames_hit,
	       (unsigned)pb.vjs.i_compressed, (unsigned)pb.vjs.i_uncompressed, (unsigned)pb.rx_realigned);
	CHECK(wrong2 == 0 && !misaligned);
	CHECK(good2 >= sent - 2 && resent < 40);
	CHECK(pb.vjs.i_compressed > 250);          /* since its restart */
	rt_lock();
	rt_ppp_stop(&pa);
	rt_unlock();
	run2(50);
	CHECK(pa.phase == RT_PPP_DEAD && pb.phase != RT_PPP_RUNNING && !nb.addr);
	rt_lock();
	rt_ppp_lower_down(&pb);
	rt_ppp_free(&pa);
	rt_ppp_free(&pb);
	rt_unlock();
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(120);
	CHECK(rt_init() == 0);
	test_fcs();
	memset(&nif, 0, sizeof(nif));
	rt_strlcpy(nif.name, "ppp0", sizeof(nif.name));
	nif.link_output = ppp_out;
	nif.driver = &ppp;
	rt_lock();
	CHECK(rt_ppp_init(&ppp, &nif) == 0);
	CHECK(nif.type == RT_IFT_PTP && nif.ip6_disabled && nif.mtu == 1500);
	ppp.xmit = xmit;
	ppp.input = cap_input;
	ppp.rx_accm = 0x000a0000;
	strcpy(ppp.user, "amiga");
	strcpy(ppp.pass, "1200");
	CHECK(rt_netif_add(&nif) == 0);
	rt_unlock();
	test_esp32();
	test_auth_and_end();
	test_malformed();
	rt_lock();
	rt_ppp_free(&ppp);
	rt_unlock();
	test_two_ends();
	printf("t_ppp_unit: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
