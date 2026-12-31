/*
 * Riptide - SLIP (RFC 1055) and CSLIP: SLIP with Van Jacobson TCP/IP
 * header compression (RFC 1144), over any byte stream: the Amiga's
 * serial.device and its replacements (src/amiga/serial.c), a pty on the
 * host. Host independent; the driver moves the bytes.
 *
 * The same protocol as Miami's built-in "serial driver (PPP/CSLIP)"
 * interface with SLIP selected (VJC = CSLIP), Linux's slip.ko and BSD's
 * if_sl: 16 connection slots each way, the connection number left out
 * when it repeats.
 *
 * Sending: rt_slip_output() turns an IPv4 packet into the line bytes in
 * one pass (header compression and escaping), without changing the
 * packet: TCP's send queue shares its data. Receiving: the driver hands
 * whatever came off the line to rt_slip_input(), which copies frames in
 * runs, restores compressed headers and passes the packets up
 * (rt_netif_input). Both are called with the stack lock held.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_SLIP_H
#define RT_SLIP_H

#include "rt_types.h"

struct rt_netif;
struct rt_buf;

#define RT_SLIP_END     0xC0
#define RT_SLIP_ESC     0xDB
#define RT_SLIP_ESC_END 0xDC
#define RT_SLIP_ESC_ESC 0xDD

#define RT_SLIP_MTU     1006     /* RFC 1055, Miami's and Linux's default */
#define RT_SLIP_MTU_MAX 1500

/* ---- VJ header compression (RFC 1144) ---- */
#define RT_VJ_SLOTS   16
#define RT_VJ_HDRMAX  128        /* IP + TCP header with options (60 + 60) */

/* frame types: the top bits of the first byte on the line */
#define RT_VJ_TYPE_IP            0x40
#define RT_VJ_TYPE_UNCOMPRESSED  0x70
#define RT_VJ_TYPE_COMPRESSED    0x80
#define RT_VJ_TYPE_ERROR         0x00

struct rt_vj_slot {
	u8  hdr[RT_VJ_HDRMAX];   /* IP + TCP header of the last packet */
	u16 hlen;                /* 0: empty */
	u8  id;
};

struct rt_vj {
	struct rt_vj_slot tx[RT_VJ_SLOTS];
	struct rt_vj_slot rx[RT_VJ_SLOTS];
	u8  lru[RT_VJ_SLOTS];    /* transmit slots, most recently used first */
	u8  tx_last_id;          /* last connection number sent (0xff: none) */
	u8  rx_last_id;          /* last one received */
	u8  rx_toss;             /* after an error: drop until a number comes */
	u8  compress_cid;        /* leave out a repeated connection number */
	u8  tx_slots;            /* slots the peer keeps (PPP's Max-Slot-Id + 1) */
	/* counters */
	u32 o_tcp, o_compressed, o_uncompressed, o_searches, o_misses;
	u32 i_compressed, i_uncompressed, i_errors, i_tossed;
};

void rt_vj_init(struct rt_vj *vj, int compress_cid);
/* Compress the IPv4 packet pkt[0, len). Returns the frame type. For
 * RT_VJ_TYPE_IP the packet goes as it is (*hlen = *skip = 0); otherwise
 * the line carries hdr[0, *hlen) followed by pkt[*skip, len). hdr needs
 * RT_VJ_HDRMAX bytes. pkt is not changed. */
int  rt_vj_compress(struct rt_vj *vj, const u8 *pkt, u32 len, u8 *hdr, u32 *hlen, u32 *skip);
/* Restore a received frame of the given type in place. The frame is
 * f[0, *len) and must have RT_VJ_HDRMAX bytes of room in front of it;
 * on success *f and *len are the IPv4 packet. Returns 0, or -1 (dropped:
 * the receive side now tosses frames until it learns a connection again). */
int  rt_vj_uncompress(struct rt_vj *vj, int type, u8 **f, u32 *len);
/* the line lost a frame (framing error, overrun): resynchronise */
void rt_vj_toss(struct rt_vj *vj);

/* ---- framing ---- */
/* Worst case line bytes for a packet of n bytes (escaping doubles, plus
 * the two ENDs and a compressed header). */
#define RT_SLIP_ENCODED_MAX(n) (2u * ((n) + RT_VJ_HDRMAX) + 2u)
/* Escape a[0, an) then b[0, bn) into out, between two ENDs (the first
 * flushes line noise, RFC 1055). Returns the bytes written. */
u32  rt_slip_encode2(u8 *out, const u8 *a, u32 an, const u8 *b, u32 bn);

/* ---- the interface ---- */
#define RT_SLIP_MODE_SLIP  0     /* plain SLIP */
#define RT_SLIP_MODE_CSLIP 1     /* VJ compression both ways */
#define RT_SLIP_MODE_AUTO  2     /* plain until the peer sends CSLIP */

struct rt_slip {
	struct rt_netif *nif;
	struct rt_vj vj;
	u8   mode;               /* RT_SLIP_MODE_* */
	u8   vj_on;              /* compressing (CSLIP, or AUTO after a CSLIP frame) */
	u8   esc;                /* receive: last byte was ESC */
	u8   drop;               /* receive: discarding up to the next END */
	u8   rx_skew;            /* receive: frames start this far past a 4-byte
	                          * boundary, so the header VJ restores in front
	                          * of them comes out aligned (learnt per frame) */
	struct rt_buf *rx;       /* frame being received */
	u32  rx_max;             /* largest frame taken: RT_SLIP_MTU_MAX */
	/* counters (ifconfig / netstat -i -v) */
	u32  rx_frames, rx_bad_esc, rx_overruns, rx_nobuf, rx_empty;
	u32  tx_frames, tx_bytes, rx_bytes;
	u32  rx_realigned;       /* frames moved to put their IP header on 4 bytes */
	/* where received packets go: NULL = rt_netif_input() (tests set it) */
	void (*input)(struct rt_netif *nif, struct rt_buf *b);
};

/* nif: its mtu set (RT_SLIP_MTU if 0); makes it point-to-point, no ARP,
 * IPv4 only. 0 or -errno. */
int  rt_slip_init(struct rt_slip *s, struct rt_netif *nif, int mode);
void rt_slip_free(struct rt_slip *s);
/* Encode the packet b (IPv4) into out (RT_SLIP_ENCODED_MAX(b->len)
 * bytes). Returns the line bytes, or 0 for a packet SLIP cannot carry
 * (not IPv4). b stays the caller's. */
u32  rt_slip_output(struct rt_slip *s, const struct rt_buf *b, u8 *out);
/* bytes from the line, any amount, frames may span calls */
void rt_slip_input(struct rt_slip *s, const u8 *in, u32 n);

#endif
