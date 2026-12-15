/*
 * Riptide - SLIP (RFC 1055) framing for a Lisa's serial port: see slip.h.
 *
 * Backstory (15 December 2026): written for LisaTCP's native provider on a stock Lisa, where a byte
 * at 19,200 baud arrives every half a millisecond and the 68000 does about two thousand instructions
 * in that time; a loop of a few instructions a byte is plenty, so this stays plain C.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "slip.h"

void slip_rx_init(struct slip_rx *s, u8 *buf, u32 room)
{
	s->buf = buf;
	s->room = room;
	s->len = 0;
	s->esc = 0;
	s->over = 0;
	s->dropped = 0;
}

u32 slip_rx(struct slip_rx *s, const u8 *in, u32 n, u32 *used)
{
	u32 i;
	for (i = 0; i < n; i++) {
		u8 c = in[i];
		if (c == SLIP_END) {
			u32 len = s->len;
			int bad = s->over || s->esc;
			s->len = 0;
			s->esc = 0;
			s->over = 0;
			if (bad) {
				s->dropped++;
				continue;
			}
			if (!len)
				continue;           /* the END before a frame, or two in a row */
			*used = i + 1;
			return len;
		}
		if (s->esc) {
			s->esc = 0;
			if (c == SLIP_ESC_END)
				c = SLIP_END;
			else if (c == SLIP_ESC_ESC)
				c = SLIP_ESC;
			else
				s->over = 1;        /* not an escape RFC 1055 has: the frame is spoilt */
		} else if (c == SLIP_ESC) {
			s->esc = 1;
			continue;
		}
		if (s->len < s->room)
			s->buf[s->len++] = c;
		else
			s->over = 1;
	}
	*used = n;
	return 0;
}

u32 slip_encode(u8 *out, u32 room, const u8 *pkt, u32 len)
{
	u32 o = 0, i;
	if (room < 2)
		return 0;
	out[o++] = SLIP_END;
	for (i = 0; i < len; i++) {
		u8 c = pkt[i];
		if (o + 2 + (c == SLIP_END || c == SLIP_ESC) > room)    /* this byte, escaped or not, and the END after it */
			return 0;
		if (c == SLIP_END) {
			out[o++] = SLIP_ESC;
			out[o++] = SLIP_ESC_END;
		} else if (c == SLIP_ESC) {
			out[o++] = SLIP_ESC;
			out[o++] = SLIP_ESC_ESC;
		} else
			out[o++] = c;
	}
	out[o++] = SLIP_END;
	return o;
}
