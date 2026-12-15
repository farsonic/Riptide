/*
 * Riptide - SLIP (RFC 1055) framing for a Lisa's serial port.
 *
 * Backstory (15 December 2026). LisaTCP's native provider (lisa68.c) had one link, Aurora68's
 * frames. The owner asked for SLIP, "back this up to a linux machine with serial interface to test
 * SLIP also": a Lisa with no network card (a stock one, or one whose card has no driver here) reaches
 * the network through a serial cable to a PC that runs slattach. This is only the framing; the bytes
 * come and go through Lisa OS's serial driver in the LisaTCP unit (docs/LISATCP.md, section 11.2).
 *
 * A frame is the packet with END (0xC0) and ESC (0xDB) in it written as ESC ESC_END and ESC ESC_ESC,
 * and an END after it; an END before it as well flushes whatever line noise came first (RFC 1055's
 * advice). An empty frame between two ENDs is nothing. SLIP has no type: an IP packet's first four
 * bits say which IP it is.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef LISA_SLIP_H
#define LISA_SLIP_H

#include "rt/rt_types.h"

#define SLIP_END     0xc0
#define SLIP_ESC     0xdb
#define SLIP_ESC_END 0xdc
#define SLIP_ESC_ESC 0xdd

/* a frame coming in */
struct slip_rx {
	u8 *buf;                /* the packet so far */
	u32 room;               /* buf's size: a longer packet is dropped whole */
	u32 len;
	u8 esc;                 /* the last byte was ESC */
	u8 over;                /* this frame went past room: dropped at its END */
	u32 dropped;            /* frames dropped: too long, or a bad escape */
};

/* the bytes a packet takes at most, framed */
#define SLIP_FRAMED(len) (2u * (len) + 2u)

void slip_rx_init(struct slip_rx *s, u8 *buf, u32 room);

/* Takes bytes from in (n of them) until a frame is complete: then returns its length (the packet is in
   s->buf, and the next call starts a new one) and sets *used to the bytes taken. Returns 0 when all n
   were taken and no frame is complete yet. */
u32 slip_rx(struct slip_rx *s, const u8 *in, u32 n, u32 *used);

/* The packet framed into out: the bytes written, or 0 if room is too small for it. */
u32 slip_encode(u8 *out, u32 room, const u8 *pkt, u32 len);

#endif
