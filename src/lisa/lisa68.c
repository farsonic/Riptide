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
 * is no link yet, so everything still works and every connection answers neNoNet: a serial line
 * (SLIP) or an Ethernet card's driver is another link here, later.
 *
 * Called with the unit's stack switched to the image's own (lisa68s.S); one call at a time.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"
#include "ltcp.h"
#include "rt/rt_arch.h"
#include "rt/rt_sysctl.h"

#ifndef L68_SPACE
#define L68_SPACE 4096                  /* TCP's send and receive buffers: two Ethernet frames and a bit */
#endif
#define ETH_HLEN 14u
#define INFO_MS  500u                   /* how often the link is looked at */
#define RX_BURST 8                      /* frames taken in one go: the stack gets its turn after them */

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
	if (!have_nif || !link_up)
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
   could not start. id is the calling process's (My_ID): it goes into the frames' token. */
int l68_start(u32 flags, u32 ms, u32 id)
{
	static const struct { const char *name; s32 v; } space[] = {
		{ "net.inet.tcp.sendspace", L68_SPACE }, { "net.inet.tcp.recvspace", L68_SPACE },
		{ "net.inet.udp.recvspace", L68_SPACE },
	};
	now_ms = ms;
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

/* the program is ending: every client goes */
void l68_stop(void)
{
	if (started)
		ltcp_reset();
	if (l68_flags & L68_F_AURORA)
		l68_frame(FR_RELEASE, rxbuf, 0, token);
}
