/*
 * Riptide - the Lisa's network card as an ARM image (card.h has the backstory, 14 December 2026).
 *
 * On the Pi the card is a program Aurora68's kernel loads for the Lisa's terminal through the
 * native call (Aurora68: sdk/native, emu68/src/lisa/lisa_board.h): big-endian AArch64, run
 * unprivileged on the 68000's own core while the 68000 waits. The terminal calls it once with
 * the selector LISACARD_SEL_RUN and its exchange block's address; the card never returns from
 * that call while it works. It ends each turn with an ask, which stops it with every register
 * and its stack kept until the terminal's RESUME, so the card's code may stop in the middle of
 * anything. The Lisa's system may move the terminal's memory between turns: the block's pointer
 * is asked for again after every ask.
 *
 * No C library: the string routines are src/amiga/libc.c, as on the Amiga and the Mac.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"
#include "a68arm.h"

static const A68Env *the_env;
static u32 block_addr, block_bytes;
static int ask_refused;

struct lisacard_block *port_exchange(int *end)
{
	u32 answer = a68_ask(the_env, LISACARD_ASK_EXCHANGE, 0, 0, 0, 0, 0);
	if (answer == 0xffffffffu)
		ask_refused = 1;                        /* another image's call waits for its answer: no turns to be had */
	if (answer != LISACARD_GO)
		*end = 1;
	return a68_mac(the_env, block_addr, block_bytes);
}
u32 port_block_bytes(void) { return block_bytes; }
u64 port_micros(void) { return the_env->micros(); }
void port_log(const char *line) { the_env->log("[RIPTIDE] %s\n", line); }
void port_entropy(void *buf, u32 len)
{
	/* the card has no generator of its own: the microsecond clock, read at moments the Lisa's
	   user chose, and what the stack stirs in with every frame (rt_os_jitter) */
	u8 *p = buf;
	u64 t = the_env->micros(), x = t ^ ((u64)block_addr << 32) ^ (u64)(uintptr_t)the_env;
	for (u32 i = 0; i < len; i++) {
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		x += the_env->micros();
		p[i] = (u8)(x >> 24);
	}
}

/* results: 0 the card finished; 1 the stack did not start; 2 the kernel is too old for asks, or
   another image's ask was in the way; A68_BAD_SELECTOR, A68_BAD_ADDRESS */
A68_MAIN(env, sel, a)
{
	struct lisacard_block *b;
	int r;
	if (sel != LISACARD_SEL_RUN)
		return A68_BAD_SELECTOR;
	if (env->version < 2)
		return 2;
	block_bytes = a[1] >= LISACARD_FILES_BYTES ? LISACARD_FILES_BYTES : LISACARD_BYTES;
	if (a[1] < LISACARD_BYTES || (b = a68_mac(env, a[0], block_bytes)) == NULL)
		return A68_BAD_ADDRESS;
	the_env = env;
	block_addr = a[0];
	ask_refused = 0;
	r = card_main(b);
	return ask_refused ? 2 : (uint64_t)r;
}
