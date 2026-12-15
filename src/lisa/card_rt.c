/*
 * Riptide - the Lisa's network card: the operating system layer (rt_os.h) for a card that is one
 * thread: the lock, the clocks, the pool, logging and waiting (card.h has the backstory, 14 December
 * 2026).
 *
 * 15 December 2026: taken out of card_os.c, unchanged but for the clock, so that the stack on the
 * Lisa's own 68000 (lisa68.c, LisaTCP's native provider) has the same layer as the card. Waiting
 * ends a turn through card_turn(); where there are no turns (lisa68.c), card_in_poll() is always
 * true and a wait that has nothing yet times out at once.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"

#ifndef CARD_HEAP_BYTES
#define CARD_HEAP_BYTES (1024u * 1024u)        /* the stack's pool, as on the Mac */
#endif

int rt_log_level = RT_LOG_WARN;

/* ---- the lock --------------------------------------------------------------------------- */
static int lock_depth;
void rt_lock(void) { lock_depth++; }
void rt_unlock(void) { if (lock_depth > 0) lock_depth--; }
int  rt_lock_held(void) { return lock_depth > 0; }
int  rt_lock_wanted(void) { return 0; }
int  rt_lock_yield(void) { return 0; }
void rt_kick(void) { }                          /* the timers are looked at every turn */

/* ---- clocks ----------------------------------------------------------------------------- */
static u32 wall_base, wall_base_us;             /* the time of day at clock_base, once somebody set it (NTP) */
static int wall_known;
#ifdef CARD_MS_CLOCK
/* 15 December 2026: on the Lisa's own 68000 a 64-bit division costs hundreds of microseconds, and the stack
   asks for the time at every frame; the port's clock there counts milliseconds, and the microseconds follow */
static u32 clock_base;
u32 rt_now_ms(void) { return port_millis() - clock_base; }
u64 rt_now_us(void) { return (u64)rt_now_ms() * 1000u; }
void card_clock_start(void) { clock_base = port_millis(); }
#define JITTER() port_jitter()
#else
static u64 clock_base;
u64 rt_now_us(void) { return port_micros() - clock_base; }
u32 rt_now_ms(void) { return (u32)(rt_now_us() / 1000u); }
void card_clock_start(void) { clock_base = port_micros(); }
#define JITTER() ((u32)port_micros())
#endif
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
int card_set_wallclock(u32 sec, u32 usec)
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
void card_pool_init(void)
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
u32 rt_os_jitter(void) { return JITTER() ^ (++jitter_count * 2654435761u); }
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
		if (card_in_poll())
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
