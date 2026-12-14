/*
 * Riptide - the Lisa's network card: the console (card.h has the backstory, 14 December 2026).
 *
 * The Lisa's terminal is a glass teletype (lisacard.h): it shows the bytes it is given and sends
 * the keys it is typed. Echo and the editing of a line are done here, on the card, so that the
 * terminal stays that small. The screen's bytes wait in a ring until a turn's end takes up to
 * LISACARD_OUT of them; when the ring is full the writer ends the turn and goes on in the next.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"

#define OUTQ 8192u
#define KEYQ 256u

u16 con_cols = 80, con_rows = 24;
static u8 outq[OUTQ];
static u32 out_head, out_tail;                  /* bytes from head to tail, counting up for ever */
static u8 keyq[KEYQ];
static u32 key_head, key_tail;
static int raw, break_pending;
static char last_line[256];

void con_reset(void)
{
	out_head = out_tail = 0;
	key_head = key_tail = 0;
	raw = 0;
	break_pending = 0;
}
static void out_byte(u8 c)
{
	while (out_tail - out_head >= OUTQ) {
		if (card_in_poll() || card_ending)
			return;                             /* nowhere to wait: the byte is lost */
		card_turn();
	}
	outq[out_tail++ % OUTQ] = c;
}
void con_raw_out(const u8 *p, u32 n) { while (n--) out_byte(*p++); }
void con_putc(char c)
{
	if (c == '\n')
		out_byte('\r');
	out_byte((u8)c);
}
void con_puts(const char *s) { while (*s) con_putc(*s++); }
void con_printf(const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	va_start(ap, fmt);
	rt_vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	con_puts(buf);
}
u32 con_flush(u8 *out, u32 max)
{
	u32 n = 0;
	while (n < max && out_head != out_tail)
		out[n++] = outq[out_head++ % OUTQ];
	return n;
}
int con_pending(void) { return out_head != out_tail; }

void con_keys_in(const u8 *p, u32 n, int brk)
{
	if (brk)
		break_pending = 1;
	while (n--) {
		u8 k = *p++;
		if (k == 3 && !raw) {                   /* Control-C stops a command, as on the Amiga */
			break_pending = 1;
			continue;
		}
		if (key_tail - key_head < KEYQ)
			keyq[key_tail++ % KEYQ] = k;
	}
}
int con_key(void) { return key_head != key_tail ? keyq[key_head++ % KEYQ] : -1; }
int con_key_wait(void)
{
	for (;;) {
		int k = con_key();
		if (k >= 0)
			return k;
		if (break_pending || card_ending)
			return -1;
		card_turn();
	}
}
void con_raw(int on) { raw = on; }
int  con_is_raw(void) { return raw; }
int  con_break(void) { return break_pending || card_ending; }
void con_break_clear(void) { break_pending = 0; }

int con_readline(const char *prompt, char *buf, u32 max)
{
	u32 n = 0;
	con_puts(prompt);
	for (;;) {
		int k = con_key();
		if (k < 0) {
			if (card_ending)
				return -1;
			if (break_pending) {                  /* a break at the prompt: the line is dropped */
				break_pending = 0;
				con_puts("^C\n");
				con_puts(prompt);
				n = 0;
				continue;
			}
			if (n == 0) {
				u32 before = out_tail;
				cmd_notice();                   /* an address that came while nobody typed */
				if (out_tail != before)
					con_puts(prompt);
			}
			card_turn();
			continue;
		}
		if (k == '\r' || k == '\n') {
			con_putc('\n');
			buf[n] = 0;
			if (n)
				rt_strlcpy(last_line, buf, sizeof last_line);
			return (int)n;
		}
		if (k == 8 || k == 127) {
			if (n) {
				n--;
				con_puts("\b \b");
			}
		} else if (k == 21) {                   /* Control-U: the whole line */
			while (n) {
				n--;
				con_puts("\b \b");
			}
		} else if (k == 16 && n == 0) {         /* Control-P: the line before */
			n = (u32)rt_strlcpy(buf, last_line, max);
			if (n >= max)
				n = max - 1;
			con_puts(buf);
		} else if (k >= 32 && k < 127) {
			if (n + 1 < max) {
				buf[n++] = (char)k;
				con_putc((char)k);
			} else
				con_putc(7);
		}
	}
}
