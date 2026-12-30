/*
 * Riptide - RiptidePrefs: what both editors (GadTools and MUI) share on
 * the Amiga side: the configuration being edited, reading and writing
 * riptide.conf, applying changes to the running stack, the list pages and
 * requesters.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_PREFS_IO_H
#define RT_PREFS_IO_H

#include "prefs/conf_edit.h"
#include "prefs/prefs_fields.h"

#define RP_ENV_CONF    "ENV:Riptide/riptide.conf"
#define RP_ENVARC_CONF "ENVARC:Riptide/riptide.conf"
#define RP_TITLE       "Riptide Preferences"

extern struct rp_conf rp_cfg;          /* the configuration being edited */
extern const char *rp_from_path;       /* FROM=, or NULL */
extern int rp_wb;                      /* started from Workbench: no CLI output */

/* The front end's requester (NULL: the text goes to the CLI). Returns the
 * number of the button pressed, counted as EasyRequest does (the last
 * one is 0). */
extern long (*rp_request_fn)(const char *text, const char *buttons);
long rp_request(const char *text, const char *buttons);
void rp_message(const char *text);

/* riptide.conf: ENV: (or ENVARC: when ENV: has none, or FROM). 0 or -1
 * (message shown). */
int  rp_load(void);
/* save = 1: ENVARC: (old file kept as .bak) and ENV:; 0: ENV: only */
int  rp_store(int save);
/* Send the changes a running Riptide can take to its port. ask = 1 (after
 * Save or Use): only when something changed, and after asking. */
void rp_apply(int ask);

/* the entries of a list page (rp_page_list() != -1) */
int  rp_list_n(int page);
const char *rp_list_at(int page, int i);
/* Add (sel < 0) or replace entry sel by text, or delete it (text NULL).
 * Returns the entry to select afterwards, -1 for none, or -2 when the
 * text was refused (message shown). */
int  rp_list_edit(int page, int sel, const char *text);
/* entry sel of a list page one place up (dir -1) or down (1): its new
 * index, or -1 when it cannot move */
int  rp_list_moveat(int page, int sel, int dir);

/* ENVARC:Riptide/RiptidePrefs.prefs: the editor's own settings ("key=value"
 * lines; the MUI editor's theme and help bubbles) */
int  rp_eprefs_get(const char *key, int def);
void rp_eprefs_set(const char *key, int v);
void rp_eprefs_save(void);

void *rp_read_file(const char *path, long *len);
/* The running Riptide's security report ("policy report") into buf, or a
 * line saying why there is none. 1 when Riptide answered. */
#define RP_REPORT_LEN 12288
int  rp_report_fetch(char *buf, int len);

/* One editor at a time: the public port RP_PORTNAME belongs to the
 * editor that is open. rp_single_start() makes it, or, when another
 * editor has it, asks that one to come to the front and returns 1 (this
 * copy then ends). The message is not replied: the editor that gets it
 * frees it, so the second copy never waits for a busy first one. */
#define RP_PORTNAME "RiptidePrefs"
int  rp_single_start(void);
void rp_single_end(void);
/* the port's signal (0: no port) */
unsigned long rp_single_sig(void);
/* 1 when another copy asked since the last call (the window comes to the front) */
int  rp_single_poll(void);

/* DEBUG=file: a log of what the editor does (start-up, commands); costs
 * nothing without it */
void rp_log_open(const char *path);
void rp_log_close(void);
void rp_log(const char *fmt, ...);

#endif
