/*
 * Riptide - the Lisa's network card: what the card's files share.
 *
 * Backstory (14 December 2026). The owner asked for a basic TCP/IP on the Apple Lisa that Aurora68
 * emulates on a Raspberry Pi: "based on Riptide ... telnet, ping etc." A Lisa's 68000 and its
 * 128 KiB segments are a poor home for a stack this size, and the Lisa's own time had an answer:
 * network cards with a processor of their own that ran the protocols. So Riptide runs on the card
 * (the Pi's ARM, or a process beside the PC emulator) and the Lisa has a terminal window to it.
 * lisacard.h (Aurora68's file, carried here) is the interface; docs/LISA.md tells the rest.
 *
 *   card_rt.c    rt_os.h for one thread: lock, clocks, pool, logging, waiting
 *   card_os.c    the turns, the Ethernet interface on the block's frames
 *   card_con.c   the console: the screen's bytes, the keys, a line editor
 *   card_cmd.c   the commands: ping, telnet, host, ifconfig, status, arp, route, netstat
 *   ltcp.c       LisaTCP's exchange (docs/LISATCP.md), and ltcp_prov.c its provider on the card
 *   port_arm.c   the card as an ARM image (Aurora68's native call, sdk/native)
 *   port_host.c  the card as a process (lisarun --card; tests/lisa/cardterm.py)
 *   lisa68.c     15 December 2026: no card at all: the stack and LisaTCP's provider on the Lisa's own
 *                68000, called by the LisaTCP unit (docs/LISATCP.md, section 11)
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_LISA_CARD_H
#define RT_LISA_CARD_H
#include "rt/riptide.h"
#include "lisacard.h"

struct rt_sleeper { int woken; };

/* ---- the port's (port_arm.c, port_host.c) ---- */
/* The turn ends here and the next begins: the block, with the terminal's and the host's fields
   new. *end is set when no turn follows (the terminal said LISACARD_END, or the host is gone):
   the block may then be NULL; if it is not, the card's last fields are still taken from it. */
struct lisacard_block *port_exchange(int *end);
u32  port_block_bytes(void);                /* how much of the terminal's memory the block is: LISACARD_BYTES, or
                                               LISACARD_FILES_BYTES for a terminal with the file service's extension */
u64  port_micros(void);                     /* a clock that never goes back */
void port_log(const char *line);            /* no line end */
void port_entropy(void *buf, u32 len);      /* whatever the port has that is hard to guess */
#ifdef CARD_MS_CLOCK                        /* lisa68.c's: the clock counts milliseconds */
u32  port_millis(void);
u32  port_jitter(void);                     /* a fast-moving counter, if the machine has one */
#endif

/* ---- card_rt.c: the lock, the clocks, the pool, logging, waiting ---- */
void card_clock_start(void);
void card_pool_init(void);
int  card_set_wallclock(u32 sec, u32 usec);

/* ---- card_os.c ---- */
int  card_main(struct lisacard_block *first);   /* the card, from its first turn to its last; 0 */
void card_turn(void);                       /* end this turn and work through the start of the next */
void card_sleep(u32 ms);                    /* turns until the time is up, a break or the end */
int  card_in_poll(void);                    /* inside the stack's own work: no turn may end here */
extern int card_hurry;                      /* a command waits for the network: LISACARD_C_MORE */
extern int card_ending;                     /* no turn follows: everything unwinds */
extern struct rt_sockctx card_ctx;          /* the commands' sockets */
struct rt_netif *card_nif(void);            /* the Ethernet interface, or NULL while the host has none */
int  card_link(void);
extern u32 card_tx_dropped;
struct lisacard_files *card_files(void);    /* this turn's file-service extension, or NULL (a version-1 terminal);
                                               like the block, it may be somewhere else after each turn */

struct lisacard_ltcp *card_ltcp(void);      /* this turn's LisaTCP extension, or NULL (not a version-3 terminal) */

/* ---- ltcp_prov.c: LisaTCP's provider (docs/LISATCP.md) ---- */
int  ltcp_answer(u8 *exch, u32 room);       /* one exchange (header and data area, room bytes), answered in place;
                                               1 when its answer waits for the turn's end (FILES) */
void ltcp_turn_begin(struct lisacard_ltcp *t);  /* a turn's start and end on a LisaTCP block (card_os.c) */
void ltcp_turn_end(struct lisacard_ltcp *t);
void ltcp_poll(void);                       /* between exchanges: lookups, connections by name, echoes move on */
int  ltcp_busy(void);                       /* something under way wants turns soon */
void ltcp_reset(void);                      /* every client ends */
int  ltcp_main(void);                       /* the card for a LisaTCP terminal, from its first turn to its last */

/* ---- the file service: Lagoon's src/lisa/lisa_share.c, linked in when the card is built with LAGOON= ---- */
#ifdef CARD_FILES
int  files_main(void);                      /* the card for a file-service terminal, from its first turn to its last */
struct lisacard_files *ltcp_files_box(void);    /* the mailboxes when LisaTCP carries the file service */
int  ltcp_files_end(u8 *exch);              /* the turn's end: a FILES exchange answered; 1 if there was one */
#endif

/* ---- card_con.c ---- */
void con_reset(void);
void con_putc(char c);                      /* LF goes out as CR LF */
void con_raw_out(const u8 *p, u32 n);       /* as they are */
void con_puts(const char *s);
void con_printf(const char *fmt, ...) RT_PRINTF(1, 2);
u32  con_flush(u8 *out, u32 max);           /* card_os.c: this turn's screen bytes */
int  con_pending(void);
void con_keys_in(const u8 *p, u32 n, int brk);  /* card_os.c: this turn's keys */
int  con_key(void);                         /* a key, or -1 */
int  con_key_wait(void);                    /* ... waiting through turns; -1 at a break or the end */
void con_raw(int on);                       /* keys as typed (Control-C too): LISACARD_C_RAW */
int  con_is_raw(void);
int  con_break(void);                       /* a break since con_break_clear(), or the end */
void con_break_clear(void);
int  con_readline(const char *prompt, char *buf, u32 max);  /* the line's length; -1 at the end */
extern u16 con_cols, con_rows;

/* ---- card_cmd.c ---- */
void cmd_run(char *line);
void cmd_notice(void);                      /* at an empty prompt: say what changed (an address came) */
#endif
