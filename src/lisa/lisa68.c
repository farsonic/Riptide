/*
 * Riptide - LisaTCP's native provider: the stack on the Lisa's own 68000.
 *
 * Backstory (15 December 2026). LisaTCP (docs/LISATCP.md) had one transport, T1: Aurora68's kernel
 * hands each exchange to Riptide running on the Pi's ARM. The owner asked for the next step: "the
 * native 68000 provider ... detect if ARM is available and use it, otherwise if running on real or
 * simulated Lisa it keeps working", and then "this might need to be highly optimised for use on
 * stock Lisa": a Lisa 2 has a 68000 at 5 MHz and usually 1 MiB of memory, shared with Lisa OS and
 * the Office System.
 *
 * So this is Riptide built for the 68000 (Makefile.lisa, target native) into one image the LisaTCP
 * unit loads from the file LisaTCP.n68 into a data segment of the program's own and calls directly.
 * It is the card's program without the card: the same stack, the same OS layer (card_rt.c) and the
 * same provider (ltcp_prov.c, ltcp_answer), but no exchange block, no turns and no second stack of
 * frames. The provider never waits for the network (section 6.3), so nothing here has to stop in the
 * middle: an exchange is a call that returns with the answer, and between exchanges the unit calls
 * l68_idle so that timers run and frames move. What makes it small and quick on a stock Lisa:
 *
 *   - a clock in milliseconds (CARD_MS_CLOCK): no 64-bit division at every frame;
 *   - frames go straight between the stack's buffers and the link (no queues of whole frames);
 *   - a pool of L68_HEAP_BYTES (default 96 KiB) and small socket buffers (L68_SPACE);
 *   - the checksum and the copies in 68000 assembly (lisa68s.S), and its own small multiply and
 *     divide, as the compiler's library is for the 68020;
 *   - the linker drops whatever the provider does not reach (--gc-sections).
 *
 * The link. On Aurora68 (the unit says so in l68_start's flags) the frames are the host's network's,
 * through Aurora68's frame call (information register 23, LISA_CALL_FRAME). On any other Lisa there
 * is no link of that kind, so everything still works and every connection answers neNoNet; an
 * Ethernet card's driver is another link here, later.
 *
 * SLIP (added the same day, when the owner asked to "back this up to a linux machine with serial
 * interface to test SLIP"): with L68_F_SLIP in l68_start's flags the link is a serial line instead,
 * framed as RFC 1055 says (slip.c) and set by the unit from the user's settings (struct l68_slip: the
 * Lisa's address, the other end's, a name server, the MTU). The bytes go through Lisa OS's serial
 * driver, which only the unit can call: it hands what came in to l68_serial and writes what that
 * gives back. The stack's packets wait framed in a buffer of the image's (L68_SLIP_TX) until then.
 * Only IPv4: Linux's SLIP carries nothing else, and on a line of 1,900 bytes a second IPv6's
 * neighbour and router messages would only take time from the packets that matter.
 *
 * Called with the unit's stack switched to the image's own (lisa68s.S); one call at a time.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"
#include "ltcp.h"
#include "rt/rt_arch.h"
#include "rt/rt_sysctl.h"
#include "slip.h"

#ifndef L68_SPACE
#define L68_SPACE 4096                  /* TCP's send and receive buffers: two Ethernet frames and a bit */
#endif
#define ETH_HLEN 14u
#define INFO_MS  500u                   /* how often the link is looked at */
#define RX_BURST 8                      /* frames taken in one go: the stack gets its turn after them */
#ifndef L68_SLIP_TX
#define L68_SLIP_TX 6144                /* framed packets waiting for the serial line: three seconds at 19,200 baud */
#endif

/* lisa68s.S: Aurora68's frame call (LISA_FRAME_* or what the operation answers), the checksum and the copy */
int  l68_frame(int op, void *buf, int len, u32 token);
u32  l68_csum(const void *data, u32 len, u32 sum);
void l68_copy(void *dst, const void *src, u32 len);
static u32 l68_csum_copy(void *dst, const void *src, u32 len, u32 sum)
{
	l68_copy(dst, src, len);
	return l68_csum(dst, len, sum);
}

/* l68_start's flags, from the unit */
#define L68_F_AURORA 1                  /* Aurora68's instruction may be used: frames through register 23 */
#define L68_F_SLIP   2                  /* the link is a serial line: l68_start's fourth argument says how */

/* the serial line's settings, from the unit (all big-endian longs, as the 68000 has them) */
struct l68_slip {
	u32 local;                      /* the Lisa's IPv4 address */
	u32 peer;                       /* the other end's: the way to everything else */
	u32 dns;                        /* a name server, or 0 */
	u32 mtu;                        /* 0 for 1006, RFC 1055's; 296 to 1500 */
};

#define FR_INFO    1
#define FR_SEND    2
#define FR_RECV    3
#define FR_CLAIM   4                    /* every program with a stack has one: the frames are claimed first, */
#define FR_RELEASE 5                    /* so that two stacks never take each other's (lisa_board.h) */
#define FR_TAKEN   (-3)

int card_hurry, card_ending;
u32 card_tx_dropped;
struct rt_sockctx card_ctx;

static u32 now_ms, calls;
static u32 l68_flags;
static u32 token;                       /* this stack's claim on the frames */
static u32 who;                         /* the unit's process id: two programs' tokens differ */
static int started;

/* ---- the port (card.h) ------------------------------------------------------------------- */
u32 port_millis(void) { return now_ms; }
u32 port_jitter(void) { return now_ms ^ (calls << 16); }
u64 port_micros(void) { return (u64)now_ms * 1000u; }
void port_log(const char *line) { (void)line; }        /* nowhere to write to on the Lisa */
void port_entropy(void *buf, u32 len)
{
	/* a Lisa program has nothing better than the time and where its memory happens to be */
	u8 *p = buf;
	u32 x = now_ms * 2654435761u ^ (u32)(uintptr_t)buf ^ who * 40503u ^ 0x4c495341u;
	if (!x)
		x = 0x4c495341u;                /* xorshift never leaves 0 */
	for (u32 i = 0; i < len; i++) {
		x ^= x << 13; x ^= x >> 17; x ^= x << 5;
		p[i] = (u8)(x >> 24);
	}
}
struct lisacard_block *port_exchange(int *end) { *end = 1; return NULL; }
u32 port_block_bytes(void) { return 0; }

/* no turns here: waiting in the stack never waits (card_rt.c's rt_sleeper_wait times out at once),
   and nothing asks for a break */
int card_in_poll(void) { return 1; }
void card_turn(void) { }
int con_break(void) { return 0; }
struct lisacard_ltcp *card_ltcp(void) { return NULL; }

/* ---- the link: Ethernet frames through Aurora68's frame call ----------------------------------- */
static struct rt_netif nif;
static struct rt_drv_stats drv;
static int have_nif, link_up;
static u32 info_ms;
static u8 rxbuf[LISACARD_FRAME_MAX + 2];
static u8 txbuf[LISACARD_FRAME_MAX + 2];
static const u8 bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

struct rt_netif *card_nif(void) { return have_nif ? &nif : NULL; }
int card_link(void) { return have_nif && link_up; }

static int l68_output(struct rt_netif *n, struct rt_buf *b, const u8 *dsthw, u16 ethertype)
{
	u32 len = b->len + ETH_HLEN;
	int r;
	rt_drv_tx_start(n, len);
	if (len > LISACARD_FRAME_MAX || !link_up) {
		rt_drv_tx_done(n, -RT_EIO);
		rt_buf_free(b);
		return len > LISACARD_FRAME_MAX ? -RT_EMSGSIZE : -RT_ENETDOWN;
	}
	memcpy(txbuf, dsthw ? dsthw : bcast, 6);
	memcpy(txbuf + 6, n->hwaddr, 6);
	rt_put_be16(txbuf + 12, ethertype);
	rt_copy(txbuf + ETH_HLEN, b->data, b->len);
	rt_buf_free(b);
	r = l68_frame(FR_SEND, txbuf, (int)len, token);
	if (r != 1) {
		card_tx_dropped++;
		rt_drv_tx_done(n, -RT_EIO);
		return -RT_ENOBUFS;
	}
	rt_drv_tx_done(n, 0);
	return 0;
}
static void l68_drv_info(struct rt_netif *n, struct rt_ctl_driver *r)
{
	(void)n;
	rt_strlcpy(r->kind, "lisa68", sizeof(r->kind));
	rt_strlcpy(r->driver, "Aurora68's frames", sizeof(r->driver));
}

static void net_create(const u8 *hw)
{
	static const u8 zero[6];
	memset(&nif, 0, sizeof nif);
	memset(&drv, 0, sizeof drv);
	rt_strlcpy(nif.name, "en0", sizeof nif.name);
	rt_strlcpy(nif.descr, "the Lisa's Ethernet", sizeof nif.descr);
	nif.type = RT_IFT_ETHER;
	nif.hwlen = 6;
	memcpy(nif.hwaddr, hw, 6);
	if (!memcmp(hw, zero, 6) || (hw[0] & 1)) {
		rt_random_bytes(nif.hwaddr, 6);
		nif.hwaddr[0] = (u8)((nif.hwaddr[0] & 0xfc) | 2);
	}
	nif.flags = RT_IFF_BROADCAST | RT_IFF_MULTICAST | RT_IFF_SIMPLEX;
	nif.mtu = 1500;
	nif.link_output = l68_output;
	nif.driver = &nif;
	drv.noqueue = 1;
	drv.info = l68_drv_info;
	rt_drv_attach(&nif, &drv);
	if (rt_netif_add(&nif) < 0)
		return;
	rt_netif_link_change(&nif, link_up);
	have_nif = 1;
	if (!rt_hostname[0])
		rt_strlcpy(rt_hostname, "lisa", sizeof rt_hostname);
	rt_dhcp_start(&nif, NULL);
}

/* the link's state, now and then */
static void net_look(void)
{
	u8 info[8];
	int r, link;
	if (!(l68_flags & L68_F_AURORA) || (have_nif && now_ms - info_ms < INFO_MS))
		return;
	info_ms = now_ms;
	r = l68_frame(FR_INFO, info, 8, token);
	if (r < 0)
		r = 0;                          /* not offered, or a card has the network: no link for now */
	link = (r & LISACARD_H_NET) && (r & LISACARD_H_LINK);
	if (!have_nif) {
		if (!(r & LISACARD_H_NET))
			return;
		link_up = link;
		net_create(info + 2);
		return;
	}
	if (link != link_up) {
		link_up = link;
		rt_netif_link_change(&nif, link);
	}
}

/* frames received, into the stack; the number taken */
static int net_in(void)
{
	int got = 0;
	if (!have_nif || !link_up || nif.type != RT_IFT_ETHER)
		return 0;
	while (got < RX_BURST) {
		int len = l68_frame(FR_RECV, rxbuf, LISACARD_FRAME_MAX, token);
		struct rt_buf *b;
		u16 bflags = 0;
		if (len <= 0)
			break;
		if ((u32)len < ETH_HLEN || (u32)len > (u32)nif.mtu + ETH_HLEN + 4)
			continue;
		if (!memcmp(rxbuf, bcast, 6))
			bflags = RT_BUFF_BCAST;
		else if (rxbuf[0] & 1)
			bflags = RT_BUFF_MCAST;
		else if (memcmp(rxbuf, nif.hwaddr, 6))
			continue;                   /* the host's network hears everything; not ours */
		b = rt_buf_alloc(RT_BUF_HEADROOM, (u32)len - ETH_HLEN);
		if (!b) {
			rt_drv_rx_nobuf(&nif);
			break;
		}
		rt_copy(b->data, rxbuf + ETH_HLEN, (u32)len - ETH_HLEN);
		b->len = (u32)len - ETH_HLEN;
		rt_drv_rx_done(&nif, -1, (u32)len, 0);
		got++;
		rt_netif_input(&nif, b, rt_get_be16(rxbuf + 12), rxbuf + 6, bflags);
	}
	if (got)
		rt_drv_batch(&nif, (u32)got);
	return got;
}

/* ---- the link: a serial line (SLIP) ---------------------------------------------------------- */
static u8 sltx[L68_SLIP_TX];            /* framed, from sltx_head to sltx_tail */
static u32 sltx_head, sltx_tail;
static struct slip_rx slrx;

static int sl_output(struct rt_netif *n, struct rt_buf *b, const u8 *dsthw, u16 ethertype)
{
	u32 put;
	(void)dsthw;
	if (ethertype != RT_ETH_P_IP) {
		rt_buf_free(b);                 /* IPv4 only (above) */
		return 0;
	}
	rt_drv_tx_start(n, b->len);
	if (sltx_head == sltx_tail)
		sltx_head = sltx_tail = 0;
	else if (sltx_tail + SLIP_FRAMED(b->len) > sizeof sltx && sltx_head) {
		memmove(sltx, sltx + sltx_head, sltx_tail - sltx_head);
		sltx_tail -= sltx_head;
		sltx_head = 0;
	}
	put = slip_encode(sltx + sltx_tail, sizeof sltx - sltx_tail, b->data, b->len);
	rt_buf_free(b);
	if (!put) {
		card_tx_dropped++;              /* the line is behind: TCP sends it again */
		rt_drv_tx_done(n, -RT_EIO);
		return -RT_ENOBUFS;
	}
	sltx_tail += put;
	rt_drv_tx_done(n, 0);
	return 0;
}
static void sl_drv_info(struct rt_netif *n, struct rt_ctl_driver *r)
{
	(void)n;
	rt_strlcpy(r->kind, "slip", sizeof(r->kind));
	rt_strlcpy(r->driver, "a serial line (SLIP)", sizeof(r->driver));
}

static int sl_create(const struct l68_slip *c)
{
	u32 mtu = c->mtu ? c->mtu : 1006;
	if (!c->local || !c->peer || mtu < 296 || mtu > 1500)
		return -1;
	memset(&nif, 0, sizeof nif);
	memset(&drv, 0, sizeof drv);
	rt_strlcpy(nif.name, "sl0", sizeof nif.name);
	rt_strlcpy(nif.descr, "the Lisa's serial line", sizeof nif.descr);
	nif.type = RT_IFT_PTP;
	nif.flags = RT_IFF_POINTOPOINT | RT_IFF_NOARP;
	nif.mtu = (u16)mtu;
	nif.link_output = sl_output;
	nif.driver = &nif;
	drv.noqueue = 1;
	drv.info = sl_drv_info;
	rt_drv_attach(&nif, &drv);
	slip_rx_init(&slrx, rxbuf, sizeof rxbuf);
	if (rt_netif_add(&nif) < 0)
		return -1;
	if (rt_netif_set_addr(&nif, c->local, 0xffffffffu, c->peer) < 0)
		return -1;
	rt_netif_up(&nif);
	link_up = 1;                            /* a serial line has no carrier to look at: it is up */
	rt_netif_link_change(&nif, 1);
	rt_route_add(0, 0, c->peer, &nif, RT_RTF_UP | RT_RTF_GATEWAY | RT_RTF_STATIC, 0);
	if (c->dns)
		rt_dns_add_server(c->dns);
	have_nif = 1;
	if (!rt_hostname[0])
		rt_strlcpy(rt_hostname, "lisa", sizeof rt_hostname);
	return 0;
}

/* a packet the line brought, into the stack */
static void sl_in(u32 len)
{
	struct rt_buf *b;
	if ((rxbuf[0] >> 4) != 4 || len < 20)
		return;
	b = rt_buf_alloc(RT_BUF_HEADROOM, len);
	if (!b) {
		rt_drv_rx_nobuf(&nif);
		return;
	}
	rt_copy(b->data, rxbuf, len);
	b->len = len;
	rt_drv_rx_done(&nif, -1, len, 0);
	rt_netif_input(&nif, b, RT_ETH_P_IP, NULL, 0);
}

static void work(void)
{
	rt_lock();
	net_look();
	while (net_in() == RX_BURST)
		rt_stack_poll();
	rt_stack_poll();
	rt_unlock();
}

/* ---- the entries (lisa68s.S's table; the unit's ltcpnat.asm calls them) ----------------------- */

/* the stack started: 0; 1 if another program's stack has the frames (the unit answers neBusy); -1 if it
   could not start. id is the calling process's (My_ID): it goes into the frames' token. slip is the serial
   line's settings, read only with L68_F_SLIP (an older unit passes 0 there). */
int l68_start(u32 flags, u32 ms, u32 id, const struct l68_slip *slip)
{
	static const struct { const char *name; s32 v; } space[] = {
		{ "net.inet.tcp.sendspace", L68_SPACE }, { "net.inet.tcp.recvspace", L68_SPACE },
		{ "net.inet.udp.recvspace", L68_SPACE },
	};
	now_ms = ms;
	if ((flags & L68_F_SLIP) && slip)
		flags &= ~(u32)L68_F_AURORA;    /* the serial line is the link: the frames stay another's */
	else
		flags &= ~(u32)L68_F_SLIP;
	l68_flags = flags;
	who = id;
	calls++;
	if (started)
		return 0;
	card_clock_start();
	card_pool_init();
	{
		u8 seed[32];
		port_entropy(seed, sizeof seed);
		rt_rng_stir(seed, sizeof seed);
	}
	rt_set_wallclock_hook = card_set_wallclock;
	while (!token)
		port_entropy(&token, sizeof token);
	if ((flags & L68_F_AURORA) && l68_frame(FR_CLAIM, rxbuf, 0, token) == FR_TAKEN)
		return 1;                       /* nothing else is started: the unit may try again later */
	if (rt_init() < 0)
		return -1;
	rt_arch.csum = l68_csum;
	rt_arch.csum_copy = l68_csum_copy;
	rt_arch.copy = l68_copy;
	rt_arch.copy_buf = l68_copy;
	for (u32 i = 0; i < sizeof space / sizeof space[0]; i++)
		rt_sysctl_byname(space[i].name, NULL, NULL, &space[i].v, sizeof space[i].v);
	if (flags & L68_F_SLIP) {
		int r;
		rt_lock();
		r = sl_create(slip);
		rt_unlock();
		if (r < 0)
			return -1;
	}
	started = 1;
	work();
	return 0;
}

/* one exchange (docs/LISATCP.md, section 8), answered in place: room is the exchange's length */
int l68_exchange(u8 *exch, u32 room, u32 ms)
{
	now_ms = ms;
	calls++;
	if (!started)
		return -1;
	work();
	ltcp_answer(exch, room);
	ltcp_poll();
	work();
	return 0;
}

/* between exchanges: 1 if something under way wants another call soon */
int l68_idle(u32 ms)
{
	now_ms = ms;
	calls++;
	if (!started)
		return 0;
	work();
	ltcp_poll();
	work();
	return ltcp_busy();
}

/* the serial line, both ways: in (inlen bytes) as the driver read them; into out (room bytes) what is to
   be written. The bytes put in out, or -1 without a serial line. */
int l68_serial(const u8 *in, u32 inlen, u8 *out, u32 room)
{
	u32 n;
	calls++;
	if (!started || !(l68_flags & L68_F_SLIP))
		return -1;
	rt_lock();
	while (inlen) {
		u32 used, len = slip_rx(&slrx, in, inlen, &used);
		in += used;
		inlen -= used;
		if (len)
			sl_in(len);
	}
	rt_stack_poll();
	rt_unlock();
	n = sltx_tail - sltx_head;
	if (n > room)
		n = room;
	l68_copy(out, sltx + sltx_head, n);
	sltx_head += n;
	return (int)n;
}

/* the program is ending: every client goes */
void l68_stop(void)
{
	if (started)
		ltcp_reset();
	if (l68_flags & L68_F_AURORA)
		l68_frame(FR_RELEASE, rxbuf, 0, token);
}
