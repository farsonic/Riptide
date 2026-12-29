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

/* The file service (15 December 2026). The owner asked for Lagoon, their program that mounts SMB, AFP and NFS
   shares on the Amiga and the Macintosh, on the Lisa too, working "with the limited memory while still having
   functionality". Lagoon's core runs on the card beside Riptide (it is linked into the same card program when
   that is built with Lagoon), so the Lisa holds no protocol and no list longer than its window: its tool, Lagoon
   (tools/lisa/a68share), draws rows the card hands it and writes and reads the Lisa's files a piece at a time.

   A file-service terminal sets version to LISACARD_VERSION_FILES and gives arg[1] LISACARD_FILES_BYTES: its
   block is the struct lisacard_block above followed at once by a struct lisacard_files. The host reads and
   writes only the first LISACARD_BYTES, as for any terminal, so it moves frames for this one unchanged; the
   extension is between the tool and the card. A card without the service answers a version-2 block as a
   version-1 terminal would be answered, and its screen bytes say so; the tool shows them.

   The extension is two mailboxes with a number each. The tool puts an ask in its box and adds one to ask_seq;
   the card deals with each ask once, when it sees the number change, and answers with a say in its own box and
   say_seq one higher. The tool sends no other ask until the say for this one (the say's answer field is the
   ask's number) has come, except LF_ASK_STOP, which the card looks at in every turn, as it looks at the break
   flag. The card may also say things nobody asked for (LF_SAY_BUSY while it works, LF_SAY_WRITE to have a piece
   of a file written); each is dealt with once, by its number. What the asks and says carry is Lagoon's, in its
   tree: src/lisa/lisa_share.h. */
#define LISACARD_VERSION_FILES 2u
#define LISACARD_FILES_MAGIC   0x4C46494Cu  /* 'LFIL' */
#define LISACARD_FILES_DATA    4096u        /* bytes in each mailbox */
/* 28 December 2026: an ask only the host puts in, when the file service is carried by LisaTCP (Riptide's
   docs/LISATCP.md, section 16) and the program that had it has gone: the service stops what it was doing, forgets
   its server and answers with any say. The next program to ask starts afresh. */
#define LISACARD_FILES_GONE    0xFFFFu

struct lisacard_files {
    uint32_t magic;             /* tool: LISACARD_FILES_MAGIC */
    uint16_t ask_seq;           /* tool: one more for each new ask */
    uint16_t ask;               /* tool: what it asks (lisa_share.h's LF_ASK_*) */
    int32_t  ask_arg;           /* tool: a number the ask takes (a row, an offset, a result) */
    uint16_t ask_len;           /* tool: bytes in ask_data */
    uint16_t say_seq;           /* card: one more for each new say */
    uint16_t say;               /* card: what it says (LF_SAY_*) */
    uint16_t say_answer;        /* card: the ask_seq this says answers, or 0 */
    int32_t  say_arg;           /* card: a number the say takes */
    uint16_t say_len;           /* card: bytes in say_data */
    uint16_t spare;             /* 0 */
    uint8_t  ask_data[LISACARD_FILES_DATA];
    uint8_t  say_data[LISACARD_FILES_DATA];
};
#define LISACARD_EXT_BYTES     8220u
#define LISACARD_FILES_BYTES   (LISACARD_BYTES + LISACARD_EXT_BYTES)    /* 15,484 */
_Static_assert(sizeof(struct lisacard_files) == LISACARD_EXT_BYTES, "struct lisacard_files is 8220 bytes");

/* LisaTCP (15 December 2026): the standard way for Lisa programs to use TCP/IP, whatever card carries it
   (Riptide's docs/LISATCP.md). A tool reaches the card's LisaTCP provider the way Lagoon's tool reaches the
   file service (and the host's own card, below, does the same): it sets version to LISACARD_VERSION_LTCP,
   gives arg[1] LISACARD_FILES_BYTES, and the extension holds one exchange. The tool writes a request into
   exch and adds one to req_seq; the card answers into exch in that turn and sets ans_seq to req_seq. The
   extension keeps the file service's size, so hosts and ports need nothing new. */
#define LISACARD_VERSION_LTCP 3u
#define LISACARD_LTCP_MAGIC   0x4C544358u  /* 'LTCX' */
#define LISACARD_LTCP_EXCH    (64u + 4096u)  /* LisaTCP's header and its largest data area */

struct lisacard_ltcp {
    uint32_t magic;             /* tool: LISACARD_LTCP_MAGIC */
    uint16_t req_seq;           /* tool: one more for each new request */
    uint16_t ans_seq;           /* card: req_seq once it is answered */
    uint32_t spare;             /* 0 */
    uint8_t  exch[LISACARD_LTCP_EXCH];
    uint8_t  pad[LISACARD_EXT_BYTES - 12u - LISACARD_LTCP_EXCH];
};
_Static_assert(sizeof(struct lisacard_ltcp) == LISACARD_EXT_BYTES, "struct lisacard_ltcp fills the extension");

/* Later on 15 December 2026: the host's own card, LisaTCP's T1 (lisa_board.h, LISA_CALL_LTCP). The owner asked
   for "the card program kept by the kernel and run on its own, and an exchange call for any number of Lisa
   programs". The host keeps a block of LISACARD_SERVICE_BYTES after the Lisa's RAM, where no Lisa program can
   reach it, and runs the card's program on it as a version-3 tool would: LOAD from LISACARD_ROM, CALL with
   arg[0] = LISACARD_SERVICE and arg[1] = LISACARD_FILES_BYTES, and a RESUME for every later turn. To the card
   it is a tool's block at an address like any other; the host maps that address to its hidden block while it
   runs the card's turns, and only then. Each LisaTCP exchange a Lisa program makes is copied into exch, the
   card answers it in the next turn, and the answer is copied back. Between exchanges the host runs a turn every
   few milliseconds (at once while the card or the network has more to do), so connections go on while no Lisa
   program is asking. A tool that loads the card itself (the terminal, Lagoon's) takes the card back: the host's
   copy is stopped first, and LisaTCP's clients find their sockets gone. */
#define LISACARD_SERVICE       0xA6800000u  /* the host's own block, as the card is given it */
#define LISACARD_SERVICE_BYTES 16384u       /* the room kept for it after the Lisa's RAM */
_Static_assert(LISACARD_SERVICE_BYTES >= LISACARD_FILES_BYTES, "the host's block holds a version-3 block");

/* The card as a process (lisarun --card COMMAND; a PC has no ARM). The block's bytes travel in the terminal's
   place: lisarun writes LISACARD_FILES_BYTES to the process's standard input at the start of a turn (a version-1
   terminal's block and then zeros in the extension's place) and reads as many back from its standard output at
   the turn's end, of which it keeps what the terminal's block holds. The process ends when its input ends. Its
   standard error is its log. (Until 15 December 2026 both ways were LISACARD_BYTES.) */
#endif
