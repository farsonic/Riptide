/*
 * Riptide - the Lisa's network card: the operating system layer (rt_os.h) for a card that is one
 * thread, the turns it works in, and its Ethernet interface (card.h has the backstory, 14 December
 * 2026).
 *
 * The card has no interrupts and no second thread. It runs in turns (lisacard.h): the Lisa's
 * terminal hands it the exchange block, the card works for a moment and hands the block back.
 * Whatever would block in the stack (rt_sleeper_wait: a connect, a name lookup, a send with the
 * buffer full) ends the turn where it stands and goes on in the next one, which the two ports
 * make possible: the ARM image stops in an ask with its registers and stack kept, the process
 * in a read. So the commands are written as plain blocking code, as on the Amiga.
 *
 * Each turn's start takes the keys and the received frames out of the block and runs the stack's
 * timers; each turn's end puts the screen's bytes and the frames to send into it. The stack lock
 * is a counter: there is nobody to keep out.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"

#ifndef CARD_HEAP_BYTES
#define CARD_HEAP_BYTES (1024u * 1024u)        /* the stack's pool, as on the Mac */
#endif
#define TXQ_BYTES       (48u * 1024u)           /* frames waiting for a turn's end */
#define ETH_HLEN        14u

int rt_log_level = RT_LOG_WARN;
int card_hurry, card_ending;
u32 card_tx_dropped;
struct rt_sockctx card_ctx;

static struct lisacard_block *blk;              /* this turn's block */
static struct lisacard_block scratch;           /* in its place when the port has none */
static int in_poll;
static int booted;

/* ---- the lock --------------------------------------------------------------------------- */
static int lock_depth;
void rt_lock(void) { lock_depth++; }
void rt_unlock(void) { if (lock_depth > 0) lock_depth--; }
int  rt_lock_held(void) { return lock_depth > 0; }
int  rt_lock_wanted(void) { return 0; }
int  rt_lock_yield(void) { return 0; }
void rt_kick(void) { }                          /* the timers are looked at every turn */

/* ---- clocks ----------------------------------------------------------------------------- */
static u64 clock_base;
static u32 wall_base, wall_base_us;             /* the time of day at clock_base, once somebody set it (NTP) */
static int wall_known;
u64 rt_now_us(void) { return port_micros() - clock_base; }
u32 rt_now_ms(void) { return (u32)(rt_now_us() / 1000u); }
void rt_wallclock_tv(u32 *sec, u32 *usec)
{
	u64 t;
	if (!wall_known) {
		*sec = 0; *usec = 0;
		return;
	}
	t = rt_now_us() + wall_base_us;
	*sec = wall_base + (u32)(t / 1000000u);
	*usec = (u32)(t % 1000000u);
}
u32 rt_wallclock(void) { u32 s, u; rt_wallclock_tv(&s, &u); return s; }
static int set_wallclock(u32 sec, u32 usec)
{
	u64 now = rt_now_us();
	u64 want = (u64)sec * 1000000u + usec;
	if (want < now)
		return -RT_EINVAL;
	want -= now;
	wall_base = (u32)(want / 1000000u);
	wall_base_us = (u32)(want % 1000000u);
	wall_known = 1;
	return 0;
}
u32 rt_prof_ticks(void) { return (u32)rt_now_us(); }
u32 rt_prof_hz(void) { return 1000000u; }
void rt_cpu_counts(u32 *now, u32 *idle, u32 *hz) { *now = rt_now_ms(); *idle = *now; *hz = 1000; }

/* ---- memory: a first-fit pool with coalescing (the Mac layer's, with pointers of any size) --- */
struct blk { size_t size; struct blk *next; };  /* size with this header; the free list is by address */
#define BLK_HDR  ((size_t)16)
#define BLK_USED ((struct blk *)(uintptr_t)0x52495054u)     /* 'RIPT' */
static union { u8 bytes[CARD_HEAP_BYTES]; u64 align[2]; } pool;
static size_t pool_free;
static struct blk *free_list;
static void pool_init(void)
{
	free_list = (struct blk *)pool.bytes;
	free_list->size = CARD_HEAP_BYTES & ~(size_t)15;
	free_list->next = NULL;
	pool_free = free_list->size;
}
void *rt_malloc(size_t n)
{
	size_t want = (n + BLK_HDR + 15) & ~(size_t)15;
	struct blk **pp = &free_list, *b;
	if (want < n)
		return NULL;
	for (b = free_list; b; pp = &b->next, b = b->next) {
		if (b->size < want)
			continue;
		if (b->size - want >= 64) {             /* split: the tail stays free */
			struct blk *r = (struct blk *)((u8 *)b + want);
			r->size = b->size - want;
			r->next = b->next;
			*pp = r;
			b->size = want;
		} else
			*pp = b->next;
		pool_free -= b->size;
		b->next = BLK_USED;
		return (u8 *)b + BLK_HDR;
	}
	return NULL;
}
void *rt_zalloc(size_t n) { void *p = rt_malloc(n); if (p) memset(p, 0, n); return p; }
void rt_free(void *p)
{
	struct blk *b, *n, *prev = NULL;
	if (!p)
		return;
	b = (struct blk *)((u8 *)p - BLK_HDR);
	if (b->next != BLK_USED)
		return;                                 /* not ours, or freed twice */
	pool_free += b->size;
	for (n = free_list; n && n < b; n = n->next)
		prev = n;
	b->next = n;
	if (prev) prev->next = b; else free_list = b;
	if (n && (u8 *)b + b->size == (u8 *)n) { b->size += n->size; b->next = n->next; }
	if (prev && (u8 *)prev + prev->size == (u8 *)b) { prev->size += b->size; prev->next = b->next; }
}
u32 rt_os_mem_avail(int *chip_only) { if (chip_only) *chip_only = 0; return (u32)pool_free; }

/* ---- small things ----------------------------------------------------------------------- */
void rt_os_program_name(char *buf, u32 len) { if (len) rt_strlcpy(buf, "lisa", len); }
static u32 jitter_count;
u32 rt_os_jitter(void) { return (u32)port_micros() ^ (++jitter_count * 2654435761u); }
u32 rt_random32(void) { u32 x; rt_rng_bytes(&x, sizeof x); return x; }
void rt_random_bytes(void *buf, size_t n) { rt_rng_bytes(buf, (u32)n); }
void *rt_file_create(const char *path) { (void)path; return NULL; }
int   rt_file_write(void *f, const void *p, u32 n) { (void)f; (void)p; (void)n; return -1; }
int   rt_file_close(void *f) { (void)f; return -1; }
void rt_log(int level, const char *fmt, ...)
{
	char line[200];
	va_list ap;
	if (level > rt_log_level)
		return;
	va_start(ap, fmt);
	rt_vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	port_log(line);
}

/* ---- waiting ---------------------------------------------------------------------------- */
static struct rt_sleeper the_sleeper;
struct rt_sleeper *rt_sleeper_self(void) { return &the_sleeper; }
void rt_waitq_add(struct rt_waitq *wq, struct rt_wait_entry *e, struct rt_sleeper *s)
{
	e->sleeper = s; e->prev = NULL; e->next = wq->head;
	if (wq->head) wq->head->prev = e;
	wq->head = e;
}
void rt_waitq_remove(struct rt_waitq *wq, struct rt_wait_entry *e)
{
	if (e->prev) e->prev->next = e->next; else if (wq->head == e) wq->head = e->next;
	if (e->next) e->next->prev = e->prev;
	e->next = e->prev = NULL;
}
void rt_waitq_wake(struct rt_waitq *wq)
{
	for (struct rt_wait_entry *e = wq->head; e; e = e->next)
		if (e->sleeper)
			e->sleeper->woken = 1;
}
#define BREAK_SIGNAL (1u << 12)                 /* SIGBREAKF_CTRL_C, as the socket layer's default mask has it */
int rt_sleeper_wait(struct rt_sleeper *s, s32 timeout_ms, u32 *extra_signals)
{
	u32 want = extra_signals ? *extra_signals : 0, t0 = rt_now_ms();
	if (extra_signals)
		*extra_signals = 0;
	for (;;) {
		if (s->woken) {
			s->woken = 0;
			return 0;
		}
		if (in_poll)
			return -RT_ETIMEDOUT;               /* the stack's own work never waits */
		if (con_break()) {
			if (want & BREAK_SIGNAL) {
				*extra_signals = BREAK_SIGNAL;
				return 0;
			}
			return -RT_EINTR;
		}
		if (timeout_ms == 0 || (timeout_ms > 0 && rt_now_ms() - t0 >= (u32)timeout_ms))
			return -RT_ETIMEDOUT;
		card_turn();
	}
}

/* ---- the Ethernet interface: frames in the block's records ------------------------------ */
static struct rt_netif nif;
static struct rt_drv_stats drv;
static int have_nif, link_up;
static u8 txq[TXQ_BYTES];
static u32 txq_head, txq_tail;                  /* records from head to tail */
static const u8 bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

struct rt_netif *card_nif(void) { return have_nif ? &nif : NULL; }
int card_link(void) { return have_nif && link_up; }

static int card_output(struct rt_netif *n, struct rt_buf *b, const u8 *dsthw, u16 ethertype)
{
	u32 len = b->len + ETH_HLEN, rec = 2 + ((len + 1) & ~1u);
	u8 *p;
	if (len > LISACARD_FRAME_MAX || !link_up) {
		rt_drv_tx_start(n, len);
		rt_drv_tx_done(n, -RT_EIO);
		rt_buf_free(b);
		return len > LISACARD_FRAME_MAX ? -RT_EMSGSIZE : -RT_ENETDOWN;
	}
	if (txq_tail + rec > TXQ_BYTES && txq_head) {       /* move what waits to the front */
		memmove(txq, txq + txq_head, txq_tail - txq_head);
		txq_tail -= txq_head;
		txq_head = 0;
	}
	if (txq_tail + rec > TXQ_BYTES) {                   /* as a card with its ring full: the frame is lost */
		card_tx_dropped++;
		rt_drv_tx_full(n);
		rt_buf_free(b);
		return -RT_ENOBUFS;
	}
	p = txq + txq_tail;
	rt_put_be16(p, (u16)len);
	memcpy(p + 2, dsthw ? dsthw : bcast, 6);
	memcpy(p + 8, n->hwaddr, 6);
	rt_put_be16(p + 14, ethertype);
	memcpy(p + 16, b->data, b->len);
	if (len & 1)
		p[2 + len] = 0;
	txq_tail += rec;
	rt_drv_tx_start(n, len);
	rt_drv_tx_done(n, 0);
	rt_buf_free(b);
	return 0;
}
static u32 net_flush(u8 *out, u32 max)
{
	u32 o = 0;
	while (txq_head < txq_tail) {
		u32 len = rt_get_be16(txq + txq_head), rec = 2 + ((len + 1) & ~1u);
		if (o + rec > max)
			break;
		memcpy(out + o, txq + txq_head, rec);
		o += rec;
		txq_head += rec;
	}
	if (txq_head == txq_tail)
		txq_head = txq_tail = 0;
	return o;
}
static void card_drv_info(struct rt_netif *n, struct rt_ctl_driver *r)
{
	(void)n;
	rt_strlcpy(r->kind, "lisacard", sizeof(r->kind));
	rt_strlcpy(r->driver, "the Lisa's network card", sizeof(r->driver));
}
static int card_config_unknown(int argc, char **argv, char *err, u32 errlen)
{
	(void)argc;
	rt_snprintf(err, errlen, "unknown keyword '%s'", argv[0]);
	return -RT_EINVAL;
}
static void config(const char *line)
{
	char err[96];
	int r;
	err[0] = 0;
	rt_lock();
	r = rt_config_line(line, err, sizeof err, card_config_unknown);
	rt_unlock();
	if (r < 0)
		rt_log(RT_LOG_WARN, "%s: %s", line, err[0] ? err : rt_strerror(-r));
}
static void net_create(const u8 *hw)
{
	static const u8 zero[6];
	int r;
	memset(&nif, 0, sizeof nif);
	memset(&drv, 0, sizeof drv);
	rt_strlcpy(nif.name, "en0", sizeof nif.name);
	rt_strlcpy(nif.descr, "the Lisa's network card", sizeof nif.descr);
	nif.type = RT_IFT_ETHER;
	nif.hwlen = 6;
	memcpy(nif.hwaddr, hw, 6);
	if (!memcmp(hw, zero, 6) || (hw[0] & 1)) {  /* the host gave none: one of our own, locally administered */
		rt_random_bytes(nif.hwaddr, 6);
		nif.hwaddr[0] = (u8)((nif.hwaddr[0] & 0xfc) | 2);
	}
	nif.flags = RT_IFF_BROADCAST | RT_IFF_MULTICAST | RT_IFF_SIMPLEX;
	nif.mtu = 1500;
	nif.link_output = card_output;
	nif.driver = &nif;
	drv.noqueue = 1;
	drv.info = card_drv_info;
	rt_drv_attach(&nif, &drv);
	rt_lock();
	r = rt_netif_add(&nif);
	if (r == 0 && !link_up)
		rt_netif_link_change(&nif, 0);
	rt_unlock();
	if (r < 0) {
		rt_log(RT_LOG_ERR, "the interface could not be added (%d)", r);
		return;
	}
	have_nif = 1;
	if (!rt_hostname[0])
		config("hostname lisa");
	config("mdns on");                          /* lisa.local, unless a line says otherwise */
	config("dhcp en0");
}
static void net_begin(void)
{
	u16 flags = rt_ntohs(blk->host_flags);
	int net = (flags & LISACARD_H_NET) != 0, link = net && (flags & LISACARD_H_LINK);
	u32 n = rt_ntohs(blk->rx_len), at = 0, got = 0;
	if (net && !have_nif) {
		link_up = link;
		net_create(blk->hwaddr);
	}
	if (!have_nif)
		return;
	rt_lock();
	if (link != link_up) {
		link_up = link;
		rt_netif_link_change(&nif, link);
	}
	if (n > LISACARD_FRAMES)
		n = LISACARD_FRAMES;
	while (at + 2 <= n) {
		u32 len = rt_get_be16(blk->rx + at);
		const u8 *f = blk->rx + at + 2;
		struct rt_buf *b;
		u16 bflags = 0;
		if (len < ETH_HLEN || at + 2 + len > n)
			break;
		at += 2 + ((len + 1) & ~1u);
		if (!memcmp(f, bcast, 6))
			bflags = RT_BUFF_BCAST;
		else if (f[0] & 1)
			bflags = RT_BUFF_MCAST;             /* the host's filter is not ours to set: the stack sorts them */
		else if (memcmp(f, nif.hwaddr, 6) && !(nif.flags & RT_IFF_PROMISC))
			continue;
		if (len > (u32)nif.mtu + ETH_HLEN + 4) {
			rt_drv_rx_done(&nif, -1, 0, RT_CTL_DRV_ERR_LENGTH);
			continue;
		}
		b = rt_buf_alloc(RT_BUF_HEADROOM - ETH_HLEN, len);  /* the IP header aligned after the pull */
		if (!b) {
			rt_drv_rx_nobuf(&nif);
			break;
		}
		memcpy(b->data, f, len);
		b->len = len;
		rt_drv_rx_done(&nif, -1, len, 0);
		rt_buf_pull(b, ETH_HLEN);
		got++;
		rt_netif_input(&nif, b, rt_get_be16(f + 12), f + 6, bflags);
	}
	rt_drv_batch(&nif, got);
	rt_unlock();
}

/* ---- the turns -------------------------------------------------------------------------- */
int card_in_poll(void) { return in_poll; }
static void stack_poll(void)
{
	rt_lock();
	in_poll++;
	rt_stack_poll();
	in_poll--;
	rt_unlock();
}
static void turn_begin(void)
{
	u32 n = rt_ntohs(blk->in_len);
	u16 cols = rt_ntohs(blk->cols), rows = rt_ntohs(blk->rows);
	if (blk->magic != rt_htonl(LISACARD_MAGIC)) {       /* not a block: a turn with nothing in it */
		stack_poll();
		return;
	}
	if (cols >= 20 && cols <= 255) con_cols = cols;
	if (rows >= 4 && rows <= 255) con_rows = rows;
	if (n > LISACARD_IN)
		n = LISACARD_IN;
	con_keys_in(blk->in, n, (rt_ntohs(blk->term_flags) & LISACARD_T_BREAK) != 0);
	in_poll++;
	net_begin();
	in_poll--;
	stack_poll();
}
static void turn_end(void)
{
	u16 flags = 0;
	stack_poll();                               /* what this turn's work left for the stack to do */
	blk->out_len = rt_htons((u16)con_flush(blk->out, LISACARD_OUT));
	blk->tx_len = rt_htons((u16)net_flush(blk->tx, LISACARD_FRAMES));
	if (con_pending() || txq_head < txq_tail || card_hurry)
		flags |= LISACARD_C_MORE;
	if (con_is_raw())
		flags |= LISACARD_C_RAW;
	blk->card_flags = rt_htons(flags);
	blk->spare = 0;
}
void card_turn(void)
{
	int end = 0;
	struct lisacard_block *next;
	if (card_ending || in_poll)
		return;
	turn_end();
	next = port_exchange(&end);
	blk = next ? next : &scratch;
	if (end) {
		card_ending = 1;
		return;
	}
	turn_begin();
}
void card_sleep(u32 ms)
{
	u32 t0 = rt_now_ms();
	while (!con_break() && rt_now_ms() - t0 < ms)
		card_turn();
}

struct lisacard_files *card_files(void)
{
	struct lisacard_files *x;
	if (blk == &scratch || port_block_bytes() < LISACARD_FILES_BYTES ||
	    rt_ntohs(blk->version) != LISACARD_VERSION_FILES)
		return NULL;
	x = (struct lisacard_files *)((u8 *)blk + LISACARD_BYTES);
	return rt_ntohl(x->magic) == LISACARD_FILES_MAGIC ? x : NULL;
}

struct lisacard_ltcp *card_ltcp(void)
{
	struct lisacard_ltcp *x;
	if (blk == &scratch || port_block_bytes() < LISACARD_FILES_BYTES ||
	    rt_ntohs(blk->version) != LISACARD_VERSION_LTCP)
		return NULL;
	x = (struct lisacard_ltcp *)((u8 *)blk + LISACARD_BYTES);
	return rt_ntohl(x->magic) == LISACARD_LTCP_MAGIC ? x : NULL;
}

int card_main(struct lisacard_block *first)
{
	char line[256];
	blk = first ? first : &scratch;
	card_ending = 0;
	card_hurry = 0;
	if (!booted) {
		u8 seed[40];
		u64 t = port_micros();
		clock_base = t;
		pool_init();
		port_entropy(seed, 32);
		memcpy(seed + 32, &t, 8);
		rt_rng_stir(seed, sizeof seed);
		rt_set_wallclock_hook = set_wallclock;
		if (rt_init() < 0 || rt_ctx_init(&card_ctx, 16, NULL) < 0) {
			port_log("riptide: the stack did not start");
			return 1;
		}
		booted = 1;
	}
	con_reset();
	turn_begin();
	/* 15 December 2026: a file-service terminal (Lagoon's tool) gets the file service, which works through the
	   same stack, turns and interface; built without it, the card says so on the screen, which that tool shows */
	if (rt_ntohs(blk->version) == LISACARD_VERSION_FILES) {
#ifdef CARD_FILES
		if (card_files()) {
			int r = files_main();
			if (blk != &scratch)
				turn_end();
			return r;
		}
#endif
		con_puts("This card's program has no file service: it was built without Lagoon.\n");
	}
	/* 15 December 2026: a LisaTCP terminal (a version-3 block) gets LisaTCP's provider, until the kernel carries
	   LisaTCP's exchanges itself */
	if (card_ltcp()) {
		int r = ltcp_main();
		if (blk != &scratch)
			turn_end();
		return r;
	}
	con_printf("Riptide %s on the Lisa's network card. help lists the commands.\n", RIPTIDE_VERSION_STRING);
	if (!have_nif)
		con_puts("No network is attached to the card.\n");
	for (;;) {
		int n = con_readline("> ", line, sizeof line);
		if (n < 0)
			break;
		if (n > 0) {
			con_break_clear();
			cmd_run(line);
			con_raw(0);
			card_hurry = 0;
		}
	}
	/* the last turn's end: what the closing connections had to say goes with the block */
	if (blk != &scratch)
		turn_end();
	return 0;
}
