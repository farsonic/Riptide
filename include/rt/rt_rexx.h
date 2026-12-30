/*
 * Riptide - the ARexx commands (src/core/rexx.c).
 *
 * ARexx scripts talk to the running stack through its public port
 * "RIPTIDE": ADDRESS RIPTIDE, then a command, with OPTIONS RESULTS for the
 * answer in RESULT. The port is an Exec message port. Only programs on the
 * same Amiga can reach it, and nothing in Riptide turns network input into
 * an ARexx command.
 *
 * Some programs do pass network input to ARexx scripts (IRC clients and
 * mail filters, say), so how much a script may do is a setting:
 *
 *   arexx readonly   status and queries only (the default)
 *   arexx on         everything the Riptide command can do
 *   arexx off        ARexx messages are refused
 *
 * It's set in riptide.conf or with the Riptide command, never from ARexx.
 * Nothing here starts a program or runs a script.
 *
 * This file is host-independent: the Amiga glue (src/amiga/stackproc.c)
 * receives the message, calls rt_rexx_parse() with the lock held, does
 * what it says and replies.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_REXX_H
#define RT_REXX_H

#include "rt_types.h"

enum { RT_REXX_OFF, RT_REXX_READONLY, RT_REXX_ON };
extern int rt_rexx_mode;

/* what rt_rexx_parse() asks the glue to do */
enum {
	RT_REXXA_DONE,       /* out holds the answer, *rc the return code */
	RT_REXXA_LINE,       /* run line through rt_ctl_command() */
	RT_REXXA_STATUS,     /* the status text (amiga_status_text) */
	RT_REXXA_QUIT,       /* quit, as Riptide QUIT */
	RT_REXXA_RESTART     /* restart the network; line: another configuration file or "" */
};

/* ARexx return codes */
#define RT_REXX_RC_OK    0
#define RT_REXX_RC_WARN  5
#define RT_REXX_RC_ERROR 10

/* the longest command taken; longer ones are refused, never cut short */
#define RT_REXX_MAXCMD 512

/* cmd: the command string from rm_Args[0] (any case). Returns RT_REXXA_*.
 * line (linelen bytes) gets the configuration line or file name; out
 * (outlen bytes) the answer for RT_REXXA_DONE, with *rc. Call with the
 * stack locked (the queries read interfaces and routes). */
int rt_rexx_parse(const char *cmd, char *line, u32 linelen, char *out, u32 outlen, int *rc);

/* after a command: an answer with rc != 0 becomes what LASTERROR says */
void rt_rexx_finish(int rc, const char *out);

/* the "arexx [on|readonly|off]" configuration command */
int rt_rexx_command(int argc, char **argv, char *err, u32 errlen);
void rt_rexx_reset(void);

#endif
