/*
 * Riptide - operating system abstraction.
 *
 * Implemented by src/host/os_host.c (POSIX threads, for tests) and by
 * src/amiga/os_amiga.c (exec.library).
 *
 * Concurrency model: the whole stack is protected by ONE lock (the "stack
 * lock", like the old BSD splnet()). Protocol code always runs with it held:
 *  - API calls (socket layer) take it on entry, in the caller's context
 *    (on AmigaOS: the client task that called bsdsocket.library);
 *  - the stack thread/process takes it while handling received frames and
 *    timers.
 * Blocking API calls sleep on a wait queue, which atomically drops the lock.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_OS_H
#define RT_OS_H

#include "rt_types.h"

void rt_lock(void);
void rt_unlock(void);
int  rt_lock_held(void);          /* debugging aid; may always return 1 */
/* Another task waits for the lock (the Riptide process with ACKs to
 * process while an application's send() copies): a long holder lets it
 * in with rt_lock_yield(), which returns nonzero when it gave the lock
 * up (the caller re-checks what it holds). Both may always answer 0. */
int  rt_lock_wanted(void);
int  rt_lock_yield(void);

/* Monotonic clocks. rt_now_ms() wraps after ~49 days; always compare with
 * (s32)(a - b). */
u32  rt_now_ms(void);
u64  rt_now_us(void);
/* Wall clock seconds since 1970 (for DHCP lease logging etc); may be 0. */
u32  rt_wallclock(void);
/* The same with microseconds (UTC); for NTP. */
void rt_wallclock_tv(u32 *sec, u32 *usec);

void *rt_malloc(size_t n);
void *rt_zalloc(size_t n);
void  rt_free(void *p);           /* rt_free(NULL) is a no-op */
/* Memory free for socket buffers, in bytes (0: unknown). *chip_only is
 * set when there is no Fast RAM (buffers then share Chip RAM with the
 * display). For the TCP memory limits. */
u32   rt_os_mem_avail(int *chip_only);

/* The calling program's name (AmigaOS: the command a Shell runs, else
 * the task name), "" when unknown. For per-program socket policies;
 * called in the program's context. */
void  rt_os_program_name(char *buf, u32 len);

/* Cryptographically strong random numbers (the host's kernel generator,
 * on AmigaOS the ChaCha20 generator of random.c). Used for ISNs,
 * ephemeral ports, DNS ids, DHCP xids, hash secrets. Any task. */
u32  rt_random32(void);
void rt_random_bytes(void *buf, size_t n);
/* A cheap, fast-changing machine reading (beam position, cycle counter)
 * for the entropy pool; called for every received frame. */
u32  rt_os_jitter(void);

/* The generator of src/core/random.c, for OS layers without one.
 * rt_rng_add() mixes one event word into the pool (cheap); rt_rng_stir()
 * absorbs seed material at once; rt_rng_bytes() hands out output. The
 * OS layer serialises stir/bytes. */
void rt_rng_add(u32 v);
void rt_rng_stir(const void *data, u32 len);
void rt_rng_bytes(void *buf, u32 len);
void rt_chacha20_block(const u32 key[8], u32 counter, const u32 nonce[3], u8 out[64]);

/* Files, for debug output (packet captures). Called from the stack
 * thread (on AmigaOS a process), without the lock. NULL or -1 on error. */
void *rt_file_create(const char *path);
int   rt_file_write(void *f, const void *p, u32 n);
int   rt_file_close(void *f);
/* For log files: open for writing at the end (made when missing, others
 * may read it meanwhile); rename and delete (0, or -1) */
void *rt_file_append(const char *path);
int   rt_file_rename(const char *from, const char *to);
int   rt_file_delete(const char *path);
/* Read up to max bytes of a small file (the DHCP lease): bytes read, or -1 */
int   rt_file_read(const char *path, void *buf, u32 max);

/* Logging. level: 0=err 1=warn 2=info 3=debug */
#define RT_LOG_ERR   0
#define RT_LOG_WARN  1
#define RT_LOG_INFO  2
#define RT_LOG_DEBUG 3
void rt_log(int level, const char *fmt, ...) RT_PRINTF(2, 3);
extern int rt_log_level;

/* Ask the stack thread to wake up and recompute its next timer deadline
 * (call after arming a timer that may be earlier than the current one, or
 * after queueing work for it). Safe to call with the lock held. */
void rt_kick(void);

/* ---- Sleeping ----------------------------------------------------------
 * A "sleeper" represents one thread/task that can block. A wait queue holds
 * entries pointing at sleepers. One sleeper may be on many queues at once
 * (WaitSelect). Wakeups are sticky: a wakeup that happens between
 * rt_waitq_add() and rt_sleeper_wait() is not lost.
 */
struct rt_sleeper;                /* OS specific */

struct rt_wait_entry {
	struct rt_wait_entry *next;
	struct rt_wait_entry *prev;
	struct rt_sleeper *sleeper;
};

struct rt_waitq {
	struct rt_wait_entry *head;
};

/* The sleeper of the calling thread/task (never NULL in API context). */
struct rt_sleeper *rt_sleeper_self(void);

static inline void rt_waitq_init(struct rt_waitq *wq) { wq->head = NULL; }
void rt_waitq_add(struct rt_waitq *wq, struct rt_wait_entry *e, struct rt_sleeper *s);
void rt_waitq_remove(struct rt_waitq *wq, struct rt_wait_entry *e);
void rt_waitq_wake(struct rt_waitq *wq);   /* wake every sleeper on wq */

/* Called with the stack lock held; releases it while sleeping and
 * re-acquires it before returning.
 *  timeout_ms < 0 : no timeout
 *  extra_signals  : (AmigaOS) in: additional exec signal mask to wait for,
 *                   out: which of those arrived. May be NULL. Ignored on host.
 * Returns 0 when woken (or extra signal arrived), -RT_ETIMEDOUT on timeout,
 * -RT_EINTR when the task's break signal (Ctrl-C mask from
 * SBTC_BREAKMASK) arrived. */
int rt_sleeper_wait(struct rt_sleeper *s, s32 timeout_ms, u32 *extra_signals);

#endif
