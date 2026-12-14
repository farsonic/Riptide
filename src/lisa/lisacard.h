/* SPDX-License-Identifier: MPL-2.0
 *
 * lisacard.h - the Lisa's network card: what its three parties share.
 *
 * Backstory (14 December 2026). The owner asked for "a basic TCP stack based on Riptide working in this system,
 * telnet, ping etc." Riptide is the owner's own TCP/IP stack for the Amiga and the Macintosh, written for a 68020
 * and half a megabyte of code: more than a Lisa's 68000 and its 128 KiB segments take lightly. The network cards of
 * the Lisa's own time with TCP/IP on them had the same trouble and the same answer, a processor of their own on the
 * card that ran the protocols, with the computer talking to it. So the Lisa gets such a card. Riptide runs on the
 * Pi's ARM as a program loaded through the native call (lisa_board.h, sdk/native), and the Lisa's side is a
 * terminal: a window that sends what is typed and shows what comes back. The card's program holds the stack and
 * its tools (ping, telnet and so on) and lives in Riptide's source tree (src/lisa, GPL-2.0-only); this header is the
 * interface and is carried in both trees, so keep the two copies in step.
 *
 * The three parties:
 *   the terminal   a Lisa program (tools/lisa/a68net). It owns one exchange block in its memory.
 *   the card       Riptide's program. On the Pi an ARM image, on a PC a process of its own (lisarun --card).
 *   the host       the Pi kernel or lisarun. It runs the card and moves Ethernet frames between the block and
 *                  the network; the terminal never sees a frame.
 *
 * How they meet. The terminal loads the card's program with the native call's LOAD, giving LISACARD_ROM as the
 * image's address and 0 as its length: the host keeps the program (the Pi reads it from the SD card as
 * lisa-net.a68; lisarun starts the process named by --card) and answers with a handle, or with "no such image"
 * if it has none. Then one CALL with the selector LISACARD_SEL_RUN, arg[0] the block's address and arg[1]
 * LISACARD_BYTES. The card never returns from it while it works: it stops in an ask (code LISACARD_ASK_EXCHANGE)
 * each time it has dealt with the block, and the terminal's RESUME (answer LISACARD_GO, or LISACARD_END to have
 * the card finish and return 0) is the next turn. A turn is short, a few milliseconds at most, and the card's
 * clock runs only by turns: the terminal comes back often (every pass of its event loop, at once when
 * LISACARD_C_MORE or LISACARD_H_MORE is set).
 *
 * Each turn: the terminal writes its fields (keys typed, its size, a break), the host writes its own (frames
 * received, the link), the card reads both, works, and writes its fields (bytes for the screen, frames to send),
 * which the host and the terminal take when the turn ends. Everything is big-endian, the 68000's order.
 *
 * The screen's bytes are a plain stream for a glass teletype: printable ASCII, CR (to the line's start), LF (down
 * one line, scrolling at the bottom), BS (left one), BEL, FF (clear the screen), TAB (to the next multiple of
 * eight). The card keeps anything else away from the terminal (a telnet server's escape sequences among it).
 * Keys are bytes as typed: printable ASCII, CR for Return, BS for Backspace, ESC, TAB, and control characters.
 */
#ifndef LISACARD_H
#define LISACARD_H
#include <stdint.h>

#define LISACARD_MAGIC        0x4C4E4554u   /* 'LNET' */
#define LISACARD_VERSION      1u
#define LISACARD_ROM          0xA68C0000u   /* LOAD's address for the card's program (its length given as 0) */
#define LISACARD_SEL_RUN      1u            /* CALL's selector: arg[0] the block, arg[1] LISACARD_BYTES */
#define LISACARD_ASK_EXCHANGE 1u            /* the card's ask at the end of each turn */
#define LISACARD_GO           0u            /* RESUME's answer: the next turn */
#define LISACARD_END          1u            /* RESUME's answer: finish (the card closes its connections and returns 0) */

#define LISACARD_IN           64u           /* keys a turn */
#define LISACARD_OUT          1024u         /* screen bytes a turn */
#define LISACARD_FRAMES       3072u         /* bytes of frame records each way a turn: two full frames */
#define LISACARD_FRAME_MAX    1514u         /* an Ethernet frame without its check sequence */

/* term_flags (the terminal's) */
#define LISACARD_T_BREAK      1u            /* stop the running command (Apple-period) */
/* host_flags (the host's) */
#define LISACARD_H_NET        1u            /* a network is attached (hwaddr holds) */
#define LISACARD_H_LINK       2u            /* its link is up */
#define LISACARD_H_MORE       4u            /* more frames wait: come back at once */
/* card_flags (the card's) */
#define LISACARD_C_MORE       1u            /* more to show or to do: come back at once */
#define LISACARD_C_RAW        2u            /* keys go to a connection as typed (the terminal need not care) */

/* A frame record in rx[] and tx[]: the frame's length as two bytes, the frame (destination address first, no
   check sequence), and a byte of padding if the length is odd. rx_len and tx_len count all of it. */
struct lisacard_block {
    uint32_t magic;             /* terminal: LISACARD_MAGIC */
    uint16_t version;           /* terminal: LISACARD_VERSION */
    uint16_t term_flags;        /* terminal: LISACARD_T_* */
    uint16_t cols, rows;        /* terminal: its size in characters */
    uint16_t in_len;            /* terminal: bytes in in[] */
    uint16_t host_flags;        /* host: LISACARD_H_* */
    uint8_t  hwaddr[6];         /* host: the network's Ethernet address */
    uint16_t rx_len;            /* host: bytes of frame records in rx[] */
    uint16_t card_flags;        /* card: LISACARD_C_* */
    uint16_t out_len;           /* card: bytes in out[] */
    uint16_t tx_len;            /* card: bytes of frame records in tx[] */
    uint16_t spare;             /* 0 */
    uint8_t  in[LISACARD_IN];
    uint8_t  out[LISACARD_OUT];
    uint8_t  rx[LISACARD_FRAMES];
    uint8_t  tx[LISACARD_FRAMES];
};
#define LISACARD_BYTES        7264u
_Static_assert(sizeof(struct lisacard_block) == LISACARD_BYTES, "struct lisacard_block is 7264 bytes");

/* The card as a process (lisarun --card COMMAND; a PC has no ARM). The block's bytes travel in the terminal's
   place: lisarun writes all LISACARD_BYTES of the block to the process's standard input at the start of a turn
   and reads all of them back from its standard output at the turn's end. The process ends when its input ends.
   Its standard error is its log. */
#endif
