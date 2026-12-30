/*
 * Riptide - RiptidePrefs: the GadTools editor (AmigaOS 2.04+ and AROS;
 * used when MUI is not installed, or with GADTOOLS). One window: a page
 * cycle gadget, up to seven settings of the page (prefs_fields.c) and the
 * Save, Use, Apply and Cancel buttons; everything works from the keyboard
 * (the underlined letters, P for the next page).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stddef.h>
#include "cmd/cmdlib.h"
#include "prefs/prefs_io.h"
#include "prefs/prefs_driver.h"
#include "prefs/prefs_gui.h"
#include "prefs/prefs_status.h"
#include "rt/rt_version.h"

#if defined(__VBCC__)
#include <intuition/intuition.h>
#include <intuition/screens.h>
#include <libraries/gadtools.h>
#include <proto/intuition.h>
#include <proto/gadtools.h>
#include <proto/graphics.h>
#else
#include "os/intuition.h"
#include "gen/intuition_calls.h"
#include "gen/gadtools_calls.h"
#include "gen/graphics_calls.h"
#endif

struct Library *GadToolsBase;

#define NFIELDS RP_NFIELDS_MAX
#define IS_LIST(p) (rp_page_list(p) >= 0)

/* gadget IDs: fields are 100 + index */
enum { G_PAGE = 1, G_SAVE, G_USE, G_APPLY, G_CANCEL, G_LIST, G_LINE, G_ADD, G_REPL, G_DEL, G_NOTE, G_STAT,
       G_HIGHER, G_LOWER, G_REPORT, G_REFRESH };
#define G_FIELD 100

/* ---- state ---- */
#define conf rp_cfg
static const char *page_names[RP_NPAGES + 1];
static struct Screen *scr;
static APTR vi;
static struct Window *win;
static struct Gadget *glist, *fgad[NFIELDS], *g_list, *g_line, *g_page;
static struct List olist;
static struct Node *onodes;
static int page, osel = -1;
static char linebuf[RP_LONG * 2];
static char numtext[NFIELDS][12];
static int stale;               /* gadgets rebuilt: queued gadget messages are old */
/* the Status page: lines of text, read again every second while shown */
#define ST_ROWS 7
static struct Gadget *g_stat[ST_ROWS];
static char st_line[ST_ROWS][120];
static struct rp_status_model st_model;
static struct MsgPort *tport;
static struct timerequest *treq;
static int timer_on;

/* layout (font sensitive) */
static int fh, cw, lw, fw, rowh, ystep, x0, y0, body_y, btn_y, inner_w, inner_h;
#define NROWS 8

static const char *gstr(struct Gadget *g)
{
	/* GadTools string gadget: StringInfo, whose first field is Buffer */
	return *(const char **)g->SpecialInfo;
}

/* ---- messages ---- */
static long gt_request(const char *text, const char *buttons)
{
	struct EasyStruct es;
	const char *arg = text;

	es.es_StructSize = sizeof(es);
	es.es_Flags = 0;
	es.es_Title = (CONST_STRPTR)RP_TITLE;
	es.es_TextFormat = (CONST_STRPTR)"%s";
	es.es_GadgetFormat = (CONST_STRPTR)buttons;
	return EasyRequestArgs(win, &es, NULL, (APTR)&arg);
}

/* ---- validation ---- */
static int show_page(int p);

static int bad(int fi, const char *why)
{
	char msg[300], label[40];

	rp_flabel(fi, label, sizeof(label));
	rt_snprintf(msg, sizeof(msg), "%s: %s", label, why);
	if (win && rp_fields[fi].page != page)
		show_page(rp_fields[fi].page);
	rp_message(msg);
	if (win && fgad[fi] && (rp_fields[fi].type == F_STR || rp_fields[fi].type == F_NUM))
		ActivateGadget(fgad[fi], win, NULL);
	return -1;
}

static int validate(void)
{
	char err[200];
	int fi;

	if (rp_validate(&conf.cur, &fi, err, sizeof(err)) < 0) {
		/* this editor shows the first card only: name another one */
		if (rp_vpage < 0 && rp_ifsel > 0 && (rp_fields[fi].flags & FL_IF)) {
			char msg[260];
			rt_snprintf(msg, sizeof(msg), "%s (%s; edit it in the MUI editor or riptide.conf)", err,
			            conf.cur.ifc[rp_ifsel].ifname);
			rp_ifsel = 0;
			rp_message(msg);
			return -1;
		}
		rp_ifsel = 0;
		return bad(fi, err);
	}
	return 0;
}

/* ---- gadgets ---- */
static void free_nodes(void)
{
	if (onodes)
		FreeVec(onodes);
	onodes = NULL;
}

static void build_list(void)
{
	int i, n = rp_list_n(page);

	olist.lh_Head = (struct Node *)&olist.lh_Tail;
	olist.lh_Tail = NULL;
	olist.lh_TailPred = (struct Node *)&olist.lh_Head;
	free_nodes();
	if (n <= 0 || !(onodes = AllocVec(sizeof(struct Node) * (ULONG)n, MEMF_ANY | MEMF_CLEAR)))
		return;
	for (i = 0; i < n; i++) {
		onodes[i].ln_Name = (char *)rp_list_at(page, i);
		AddTail(&olist, &onodes[i]);
	}
}

/* Firewall: Report: the running Riptide's "policy report", one line a
 * node, read when the page is shown and on Refresh */
static struct List rlist;
static struct Node *rnodes;
static char *rtext;

static void rep_free(void)
{
	if (rnodes)
		FreeVec(rnodes);
	if (rtext)
		FreeVec(rtext);
	rnodes = NULL;
	rtext = NULL;
}

static void rep_load(void)
{
	char *p;
	int n = 1, i, ok;

	rep_free();
	rlist.lh_Head = (struct Node *)&rlist.lh_Tail;
	rlist.lh_Tail = NULL;
	rlist.lh_TailPred = (struct Node *)&rlist.lh_Head;
	if (!(rtext = AllocVec(RP_REPORT_LEN, MEMF_ANY | MEMF_CLEAR)))
		return;
	ok = rp_report_fetch(rtext, RP_REPORT_LEN);
	for (p = rtext; *p; p++)
		if (*p == '\n')
			n++;
	if (!(rnodes = AllocVec(sizeof(struct Node) * (ULONG)n, MEMF_ANY | MEMF_CLEAR)))
		return;
	for (p = rtext, i = 0; *p && i < n; i++) {
		char *e = strchr(p, '\n');
		if (e)
			*e = 0;
		rnodes[i].ln_Name = p;
		AddTail(&rlist, &rnodes[i]);
		p = e ? e + 1 : p + strlen(p);
	}
	rp_log("report: %d lines%s", i, ok ? "" : " (none from Riptide)");
}

/* pixel width of a label without its '_' */
static int textw(const char *s)
{
	char t[64];
	int i = 0;

	for (; *s && i < (int)sizeof(t) - 1; s++)
		if (*s != '_')
			t[i++] = *s;
	t[i] = 0;
	return TextLength(&scr->RastPort, (CONST_STRPTR)t, (ULONG)i);
}

static void layout(void)
{
	int i, w;
	static const char *const btns[] = { "_Save", "_Use", "_Apply", "_Cancel" };

	fh = scr->Font->ta_YSize;
	cw = (TextLength(&scr->RastPort, (CONST_STRPTR)"abcdefghijklmnopqrstuvwxyz", 26) + 25) / 26;
	rowh = fh + 6;
	ystep = rowh + 3;
	lw = textw("_Page");
	for (i = 0; i < rp_nfields; i++)
		if ((w = textw(rp_fields[i].label)) > lw)
			lw = w;
	lw += 2 * cw;
	fw = 30 * cw;
	x0 = scr->WBorLeft + 8;
	y0 = scr->WBorTop + fh + 1 + 6;
	body_y = y0 + rowh + 8;
	btn_y = body_y + NROWS * ystep + 4;
	inner_w = 8 + lw + fw + 8;
	w = 0;
	for (i = 0; i < 4; i++)
		if (textw(btns[i]) > w)
			w = textw(btns[i]);
	w += 4 * cw;
	if (inner_w < 4 * w + 5 * 8)
		inner_w = 4 * w + 5 * 8;
	inner_h = btn_y + rowh + 6 - (scr->WBorTop + fh + 1);
}

static struct Gadget *mk(ULONG kind, struct Gadget *prev, int id, const char *label, ULONG flags,
                         int x, int y, int w, int h, struct TagItem *tags)
{
	struct NewGadget ng;

	memset(&ng, 0, sizeof(ng));
	ng.ng_LeftEdge = (WORD)x;
	ng.ng_TopEdge = (WORD)y;
	ng.ng_Width = (WORD)w;
	ng.ng_Height = (WORD)h;
	ng.ng_GadgetText = (CONST_STRPTR)label;
	ng.ng_TextAttr = scr->Font;
	ng.ng_GadgetID = (UWORD)id;
	ng.ng_Flags = flags;
	ng.ng_VisualInfo = vi;
	return prev ? CreateGadgetA(kind, prev, &ng, tags) : NULL;
}

static struct Gadget *mk_field(struct Gadget *g, int i, int y)
{
	const struct rp_field *f = &rp_fields[i];
	struct TagItem t[5];
	int n = 0, x = (f->flags & FL_RIGHT) ? x0 + lw + fw - 26 : x0 + lw, h = rowh, half;
	ULONG kind = STRING_KIND;

	t[n].ti_Tag = GT_Underscore;
	t[n++].ti_Data = '_';
	t[n].ti_Tag = GA_Disabled;
	t[n++].ti_Data = rp_fdisabled(&conf.cur, i);
	switch (f->type) {
	case F_STR:
		t[n].ti_Tag = GTST_String;
		t[n++].ti_Data = (ULONG)rp_fstr(&conf.cur, i);
		t[n].ti_Tag = GTST_MaxChars;
		t[n++].ti_Data = f->size - 1;
		break;
	case F_NUM:
		if (rp_fget(&conf.cur, i) == RP_UNSET)
			numtext[i][0] = 0;
		else
			rt_snprintf(numtext[i], sizeof(numtext[i]), "%ld", rp_fget(&conf.cur, i));
		t[n].ti_Tag = GTST_String;
		t[n++].ti_Data = (ULONG)numtext[i];
		t[n].ti_Tag = GTST_MaxChars;
		t[n++].ti_Data = 9;
		break;
	case F_CHECK:
		kind = CHECKBOX_KIND;
		t[n].ti_Tag = GTCB_Checked;
		t[n++].ti_Data = rp_fget(&conf.cur, i) != 0;
		h = 11;
		y += (rowh - 11) / 2;
		break;
	case F_CYCLE:
		kind = CYCLE_KIND;
		t[n].ti_Tag = GTCY_Labels;
		t[n++].ti_Data = (ULONG)f->cy;
		t[n].ti_Tag = GTCY_Active;
		t[n++].ti_Data = (ULONG)rp_fcycle(&conf.cur, i);
		break;
	}
	t[n].ti_Tag = TAG_DONE;
	t[n].ti_Data = 0;
	/* a field with a check box at the right of its row takes half of it */
	half = i + 1 < rp_nfields && rp_fields[i + 1].page == f->page && (rp_fields[i + 1].flags & FL_RIGHT);
	g = mk(kind, g, G_FIELD + i, f->label, PLACETEXT_LEFT, x,
	       y, kind == CHECKBOX_KIND ? 26 : (kind == CYCLE_KIND || half) ? fw / 2 : fw, h, t);
	fgad[i] = g;
	return g;
}

static void clear_body(void)
{
	SetAPen(win->RPort, 0);
	RectFill(win->RPort, win->BorderLeft, win->BorderTop, win->Width - win->BorderRight - 1,
	         win->Height - win->BorderBottom - 1);
}

static int build(void)
{
	struct TagItem t[6];
	struct Gadget *g;
	int i, y = body_y, bw, gap, nb;
	static const char *const btn[4] = { "_Save", "_Use", "_Apply", "_Cancel" };

	if (win && glist)
		RemoveGList(win, glist, -1);
	FreeGadgets(glist);
	glist = NULL;
	g_list = g_line = NULL;
	memset(fgad, 0, sizeof(fgad));
	free_nodes();

	g = CreateContext(&glist);
	t[0].ti_Tag = GTCY_Labels;
	t[0].ti_Data = (ULONG)page_names;
	t[1].ti_Tag = GTCY_Active;
	t[1].ti_Data = (ULONG)page;
	t[2].ti_Tag = GT_Underscore;
	t[2].ti_Data = '_';
	t[3].ti_Tag = TAG_DONE;
	g = g_page = mk(CYCLE_KIND, g, G_PAGE, "_Page", PLACETEXT_LEFT, x0 + lw, y0, fw, rowh, t);

	if (IS_LIST(page)) {
		int lh = 5 * ystep - 8;
		build_list();
		t[0].ti_Tag = GTLV_Labels;
		t[0].ti_Data = (ULONG)&olist;
		t[1].ti_Tag = GTLV_ShowSelected;
		t[1].ti_Data = 0;
		t[2].ti_Tag = GTLV_Selected;
		t[2].ti_Data = osel >= 0 ? (ULONG)osel : ~0UL;
		t[3].ti_Tag = GTLV_Top;
		t[3].ti_Data = osel >= 0 ? (ULONG)osel : 0;
		t[4].ti_Tag = TAG_DONE;
		g = g_list = mk(LISTVIEW_KIND, g, G_LIST, NULL, 0, x0, y, lw + fw, lh, t);
		y += lh + 4;
		t[0].ti_Tag = GTST_String;
		t[0].ti_Data = (ULONG)linebuf;
		t[1].ti_Tag = GTST_MaxChars;
		t[1].ti_Data = sizeof(linebuf) - 1;
		t[2].ti_Tag = GT_Underscore;
		t[2].ti_Data = '_';
		t[3].ti_Tag = TAG_DONE;
		g = g_line = mk(STRING_KIND, g, G_LINE, "_Line", PLACETEXT_LEFT, x0 + textw("_Line") + 2 * cw, y,
		                lw + fw - textw("_Line") - 2 * cw, rowh, t);
		y += ystep;
		nb = rp_page_ordered(page) ? 5 : 3;
		bw = (lw + fw - 8 * (nb - 1)) / nb;
		t[0].ti_Tag = GT_Underscore;
		t[0].ti_Data = '_';
		t[1].ti_Tag = GA_Disabled;
		t[1].ti_Data = 0;
		t[2].ti_Tag = TAG_DONE;
		g = mk(BUTTON_KIND, g, G_ADD, "A_dd", PLACETEXT_IN, x0, y, bw, rowh, t);
		t[1].ti_Data = osel < 0;
		g = mk(BUTTON_KIND, g, G_REPL, "_Replace", PLACETEXT_IN, x0 + bw + 8, y, bw, rowh, t);
		g = mk(BUTTON_KIND, g, G_DEL, "D_elete", PLACETEXT_IN, x0 + 2 * (bw + 8), y, bw, rowh, t);
		if (nb == 5) {
			/* the order is the order the rules are checked in */
			t[1].ti_Data = osel <= 0;
			g = mk(BUTTON_KIND, g, G_HIGHER, "Mo_ve up", PLACETEXT_IN, x0 + 3 * (bw + 8), y, bw, rowh, t);
			t[1].ti_Data = osel < 0 || osel + 1 >= rp_list_n(page);
			g = mk(BUTTON_KIND, g, G_LOWER, "Move do_wn", PLACETEXT_IN, x0 + 4 * (bw + 8), y, bw, rowh, t);
		}
	} else if (page == P_ABOUT) {
		/* which Riptide, its licence and source, and support */
		static char ver[64];
		static const char *const about[6] = {
			ver, "A TCP/IP stack for AmigaOS 3.x.", "Free software (GPL-2.0). Source:",
			"https://github.com/farsonic/riptide", "Buy its author a coffee:",
			"https://buymeacoffee.com/farsonic",
		};
		rt_snprintf(ver, sizeof(ver), "Riptide %s (%s)", RIPTIDE_VERSION_STRING, RIPTIDE_DATE);
		for (i = 0; i < 6; i++) {
			t[0].ti_Tag = GTTX_Text;
			t[0].ti_Data = (ULONG)about[i];
			t[1].ti_Tag = TAG_DONE;
			g = mk(TEXT_KIND, g, G_STAT + ST_ROWS + i, NULL, 0, x0, y, lw + fw, rowh, t);
			y += ystep;
		}
	} else if (page == P_REPORT) {
		int lh = (NROWS - 2) * ystep - 4;
		if (!rtext)
			rep_load();
		t[0].ti_Tag = GTLV_Labels;
		t[0].ti_Data = (ULONG)&rlist;
		t[1].ti_Tag = GTLV_ReadOnly;
		t[1].ti_Data = TRUE;
		t[2].ti_Tag = TAG_DONE;
		g = mk(LISTVIEW_KIND, g, G_REPORT, NULL, 0, x0, y, lw + fw, lh, t);
		y += lh + 4;
		t[0].ti_Tag = GT_Underscore;
		t[0].ti_Data = '_';
		t[1].ti_Tag = TAG_DONE;
		g = mk(BUTTON_KIND, g, G_REFRESH, "_Refresh", PLACETEXT_IN, x0, y, textw("_Refresh") + 4 * cw, rowh, t);
	} else if (page == P_STATUS) {
		/* text gadgets, filled by st_refresh() */
		memset(g_stat, 0, sizeof(g_stat));
		for (i = 0; i < ST_ROWS; i++) {
			t[0].ti_Tag = GTTX_Text;
			t[0].ti_Data = (ULONG)st_line[i];
			t[1].ti_Tag = TAG_DONE;
			g = g_stat[i] = mk(TEXT_KIND, g, G_STAT + i, NULL, 0, x0, y, lw + fw, rowh, t);
			y += ystep;
		}
	} else {
		for (i = 0; i < rp_nfields; i++)
			if (rp_fields[i].page == page) {
				if (rp_fields[i].flags & FL_RIGHT)
					y -= ystep;
				g = mk_field(g, i, y);
				y += ystep;
			}
	}
	t[0].ti_Tag = GTTX_Text;
	t[0].ti_Data = (ULONG)rp_pages[page].note;
	/* the Interface page: the card's driver, its kind and version, instead */
	if (page == P_IFACE) {
		static char drv[160];
		struct rp_drvinfo di;
		rp_drv_probe(conf.cur.ifc[0].device, conf.cur.ifc[0].ifname, &di);
		rp_drv_line(&di, conf.cur.ifc[0].device, drv, sizeof(drv));
		t[0].ti_Data = (ULONG)drv;
	}
	t[1].ti_Tag = TAG_DONE;
	g = mk(TEXT_KIND, g, G_NOTE, NULL, 0, x0, body_y + (NROWS - 1) * ystep, lw + fw, rowh, t);

	gap = 8;
	bw = (inner_w - 5 * gap) / 4;
	t[0].ti_Tag = GT_Underscore;
	t[0].ti_Data = '_';
	t[1].ti_Tag = TAG_DONE;
	for (i = 0; i < 4; i++)
		g = mk(BUTTON_KIND, g, G_SAVE + i, btn[i], PLACETEXT_IN,
		       scr->WBorLeft + gap + i * (bw + gap), btn_y, bw, rowh, t);
	if (!g)
		return -1;
	if (win) {
		stale = 1;
		clear_body();
		AddGList(win, glist, (ULONG)~0, -1, NULL);
		RefreshGList(glist, win, NULL, -1);
		GT_RefreshWindow(win, NULL);
	}
	return 0;
}

/* Take the text of the string gadgets of the page into the model.
 * Returns -1 (message shown) on a bad number. */
static int harvest(void)
{
	char err[80];
	int i;

	if (IS_LIST(page)) {
		if (g_line)
			rt_strlcpy(linebuf, gstr(g_line), sizeof(linebuf));
		return 0;
	}
	for (i = 0; i < rp_nfields; i++) {
		if (!fgad[i] || (rp_fields[i].type != F_STR && rp_fields[i].type != F_NUM))
			continue;
		if (rp_fparse(&conf.cur, i, gstr(fgad[i]), err, sizeof(err)) < 0) {
			bad(i, err);
			return -1;
		}
	}
	return 0;
}

static int show_page(int p)
{
	if (p != page) {
		osel = -1;
		linebuf[0] = 0;
		if (p == P_REPORT)
			rep_free();        /* read again when shown */
	}
	page = p;
	return build();
}

/* ---- the window ---- */
static void toggle(int i, int dir)
{
	const struct rp_field *f = &rp_fields[i];

	if (f->type == F_CHECK) {
		rp_fset(&conf.cur, i, !rp_fget(&conf.cur, i));
	} else if (f->type == F_CYCLE) {
		int a, n;
		for (n = 0; f->cy[n]; n++)
			;
		a = (rp_fcycle(&conf.cur, i) + n + dir) % n;
		rp_fset(&conf.cur, i, f->cyv[a]);
	}
}

/* 1: done (saved, used or cancelled) */
static int finish(int what)
{
	if (what == G_CANCEL)
		return 1;
	if (harvest() < 0 || validate() < 0)
		return 0;
	if (what == G_APPLY) {
		rp_apply(0);
		return 0;
	}
	if (rp_store(what == G_SAVE) < 0)
		return 0;
	rp_apply(1);
	return 1;
}

static int other_edit(int id)
{
	int r;

	harvest();
	if (id == G_ADD && linebuf[0])
		r = rp_list_edit(page, -1, linebuf);
	else if (id == G_REPL && osel >= 0 && linebuf[0])
		r = rp_list_edit(page, osel, linebuf);
	else if (id == G_DEL && osel >= 0)
		r = rp_list_edit(page, osel, NULL);
	else
		return 0;
	if (r == -2) {
		ActivateGadget(g_line, win, NULL);
		return 0;
	}
	osel = r;
	if (id == G_DEL)
		linebuf[0] = 0;
	return build();
}

/* Move up and Move down: the entry chosen moves, and stays chosen */
static int list_move(int dir)
{
	int r;

	if (osel < 0 || (r = rp_list_moveat(page, osel, dir)) < 0)
		return 0;
	osel = r;
	return build();
}

/* the Status page's lines from a new read of Riptide's tables */
static void st_refresh(void)
{
	static char nl[ST_ROWS][120];
	const struct rp_st_if *f = NULL;
	char l3[120];
	int i;

	rp_status_read(&st_model);
	for (i = 0; i < ST_ROWS; i++)
		nl[i][0] = 0;
	rp_st_summary(&st_model, nl[0], sizeof(nl[0]));
	if (st_model.running) {
		if (st_model.have_st)
			rp_st_memory(&st_model, nl[1], sizeof(nl[1]));
		/* the first interface that is not loopback */
		for (i = 0; i < st_model.nif && !f; i++)
			if (strncmp(st_model.ifs[i].name, "lo", 2))
				f = &st_model.ifs[i];
		if (f) {
			rp_st_if_lines(f, nl[2], nl[3], l3, sizeof(nl[2]));
			rp_st_if_rates(f, nl[4], sizeof(nl[4]));
		}
		rt_snprintf(nl[5], sizeof(nl[5]), "TCP: %d connection%s, %lu segment%s resent a second",
		            st_model.nconn_all, rp_plural((unsigned long)st_model.nconn_all), (unsigned long)st_model.retrans_ps,
		            rp_plural(st_model.retrans_ps));
		{
			char n[600], *l = n, *e;
			rp_st_names_text(&st_model, n, sizeof(n));
			/* the line about the time */
			while (*l && strncmp(l, "Time: ", 6)) {
				while (*l && *l != '\n')
					l++;
				if (*l)
					l++;
			}
			rt_strlcpy(nl[6], l, sizeof(nl[6]));
			if ((e = strchr(nl[6], '\n')) != NULL)
				*e = 0;
		}
	}
	/* only the lines that changed are drawn again */
	for (i = 0; i < ST_ROWS; i++)
		if (g_stat[i] && strcmp(nl[i], st_line[i])) {
			struct TagItem t[2];
			rt_strlcpy(st_line[i], nl[i], sizeof(st_line[i]));
			t[0].ti_Tag = GTTX_Text;
			t[0].ti_Data = (ULONG)st_line[i];
			t[1].ti_Tag = TAG_DONE;
			GT_SetGadgetAttrsA(g_stat[i], win, NULL, t);
		}
}

/* the one second timer of the Status page: on while it is shown */
static void st_timer(int on)
{
	if (on && !timer_on && treq) {
		treq->tr_node.io_Command = TR_ADDREQUEST;
		/* while Riptide is not running only a look for it starting */
		treq->tr_time.tv_secs = st_model.running ? 1 : 3;
		treq->tr_time.tv_micro = 0;
		SendIO((struct IORequest *)treq);
		timer_on = 1;
	} else if (!on && timer_on) {
		if (!CheckIO((struct IORequest *)treq))
			AbortIO((struct IORequest *)treq);
		WaitIO((struct IORequest *)treq);
		timer_on = 0;
	}
}

static int event_loop(void)
{
	for (;;) {
		struct IntuiMessage *im;
		ULONG cls;
		UWORD code;
		struct Gadget *gad;
		ULONG got;

		if (page == P_STATUS && !timer_on) {
			st_refresh();
			st_timer(1);
		} else if (page != P_STATUS) {
			st_timer(0);
		}
		got = Wait((1UL << win->UserPort->mp_SigBit) | rp_single_sig() | (tport ? 1UL << tport->mp_SigBit : 0));
		if (timer_on && (got & (1UL << tport->mp_SigBit)) && CheckIO((struct IORequest *)treq)) {
			WaitIO((struct IORequest *)treq);
			timer_on = 0;
			if (page == P_STATUS) {
				st_refresh();
				st_timer(1);
			}
		}
		if (rp_single_poll()) {
			/* another RiptidePrefs was started: this one comes to the front */
			ScreenToFront(win->WScreen);
			WindowToFront(win);
			ActivateWindow(win);
		}
		stale = 0;
		while ((im = GT_GetIMsg(win->UserPort)) != NULL) {
			int id, i;
			cls = im->Class;
			code = im->Code;
			gad = (struct Gadget *)im->IAddress;
			GT_ReplyIMsg(im);
			switch (cls) {
			case IDCMP_REFRESHWINDOW:
				GT_BeginRefresh(win);
				GT_EndRefresh(win, TRUE);
				break;
			case IDCMP_CLOSEWINDOW:
				return 0;
			case IDCMP_GADGETUP:
				/* IAddress of a message queued before a rebuild points
				 * to a freed gadget */
				if (stale)
					break;
				id = gad->GadgetID;
				if (id == G_PAGE) {
					if (harvest() < 0)
						build();
					else
						show_page(code);
				} else if (id >= G_SAVE && id <= G_CANCEL) {
					if (finish(id))
						return 0;
				} else if (id == G_LIST) {
					osel = code;
					rt_strlcpy(linebuf, rp_list_at(page, osel) ? rp_list_at(page, osel) : "",
					           sizeof(linebuf));
					build();
				} else if (id >= G_ADD && id <= G_DEL) {
					other_edit(id);
				} else if (id == G_HIGHER || id == G_LOWER) {
					list_move(id == G_HIGHER ? -1 : 1);
				} else if (id == G_REFRESH) {
					rep_free();
					build();
				} else if (id >= G_FIELD && id < G_FIELD + rp_nfields) {
					const struct rp_field *f = &rp_fields[id - G_FIELD];
					if (f->type == F_CHECK || f->type == F_CYCLE) {
						if (f->type == F_CHECK)
							rp_fset(&conf.cur, id - G_FIELD, (gad->Flags & GFLG_SELECTED) != 0);
						else
							rp_fset(&conf.cur, id - G_FIELD, f->cyv[code]);
						if (harvest() == 0)
							build();
					}
				}
				break;
			case IDCMP_VANILLAKEY: {
				char k = (char)(code >= 'A' && code <= 'Z' ? code + 32 : code);
				int shift = code >= 'A' && code <= 'Z';
				if (IS_LIST(page)) {
					if (k == 'l') {
						ActivateGadget(g_line, win, NULL);
						break;
					}
					if (k == 'd' || k == 'r' || k == 'e') {
						other_edit(k == 'd' ? G_ADD : k == 'r' ? G_REPL : G_DEL);
						break;
					}
					if ((k == 'v' || k == 'w') && rp_page_ordered(page)) {
						list_move(k == 'v' ? -1 : 1);
						break;
					}
				}
				if (page == P_REPORT && k == 'r') {
					rep_free();
					build();
					break;
				}
				for (i = 0; i < rp_nfields; i++)
					if (fgad[i] && rp_fkey(i) == k)
						break;
				if (i < rp_nfields) {
					if (rp_fdisabled(&conf.cur, i))
						break;
					if (rp_fields[i].type == F_STR || rp_fields[i].type == F_NUM) {
						ActivateGadget(fgad[i], win, NULL);
					} else if (harvest() == 0) {
						toggle(i, shift ? -1 : 1);
						build();
					}
				} else if (k == 'p') {
					if (harvest() == 0)
						show_page((page + (shift ? RP_NPAGES - 1 : 1)) % RP_NPAGES);
				} else if (k == 's' || k == 'u' || k == 'a' || k == 'c' || k == 27) {
					if (finish(k == 's' ? G_SAVE : k == 'u' ? G_USE : k == 'a' ? G_APPLY : G_CANCEL))
						return 0;
				}
				break;
			}
			}
		}
	}
}

int gt_run(const struct rp_gui_args *a)
{
	struct TagItem t[16];
	int n = 0, r = CL_FAIL, i;

	for (i = 0; i < RP_NPAGES; i++)
		page_names[i] = rp_pages[i].name;
	page_names[RP_NPAGES] = NULL;
	page = a->page >= 0 ? a->page : P_ABOUT;
	GadToolsBase = OpenLibrary((CONST_STRPTR)"gadtools.library", 37);
	if (!GadToolsBase)
		goto out;
	rp_request_fn = gt_request;
	scr = LockPubScreen((CONST_STRPTR)a->pubscreen);
	if (!scr && a->pubscreen)
		scr = LockPubScreen(NULL);
	if (!scr || !(vi = GetVisualInfoA(scr, NULL)))
		goto out;
	layout();
	if (build() < 0) {
		rp_message("Cannot create the gadgets");
		goto out;
	}
#define TAG(a, b) (t[n].ti_Tag = (a), t[n++].ti_Data = (ULONG)(b))
	TAG(WA_Title, RP_TITLE);
	TAG(WA_PubScreen, scr);
	TAG(WA_Left, (scr->Width - inner_w) / 2 > 0 ? (scr->Width - inner_w) / 2 : 0);
	TAG(WA_Top, scr->BarHeight + 1);
	TAG(WA_InnerWidth, inner_w);
	TAG(WA_InnerHeight, inner_h);
	TAG(WA_Gadgets, glist);
	TAG(WA_IDCMP, BUTTONIDCMP | STRINGIDCMP | CYCLEIDCMP | CHECKBOXIDCMP | LISTVIEWIDCMP |
	    IDCMP_CLOSEWINDOW | IDCMP_REFRESHWINDOW | IDCMP_VANILLAKEY);
	TAG(WA_DragBar, TRUE);
	TAG(WA_DepthGadget, TRUE);
	TAG(WA_CloseGadget, TRUE);
	TAG(WA_Activate, TRUE);
	TAG(WA_SimpleRefresh, TRUE);
	TAG(WA_AutoAdjust, TRUE);
	TAG(TAG_DONE, 0);
#undef TAG
	win = OpenWindowTagList(NULL, t);
	if (!win) {
		rp_message("Cannot open the window");
		goto out;
	}
	GT_RefreshWindow(win, NULL);
	tport = CreateMsgPort();
	treq = tport ? (struct timerequest *)CreateIORequest(tport, sizeof(*treq)) : NULL;
	if (treq && OpenDevice((CONST_STRPTR)"timer.device", UNIT_VBLANK, (struct IORequest *)treq, 0)) {
		DeleteIORequest((struct IORequest *)treq);
		treq = NULL;
	}
	rp_status_init(&st_model);
	r = event_loop();
	st_timer(0);
	rp_status_free();
out:
	if (treq) {
		CloseDevice((struct IORequest *)treq);
		DeleteIORequest((struct IORequest *)treq);
		treq = NULL;
	}
	if (tport) {
		DeleteMsgPort(tport);
		tport = NULL;
	}
	rp_request_fn = NULL;
	if (win) {
		CloseWindow(win);
		win = NULL;
	}
	FreeGadgets(glist);
	glist = NULL;
	free_nodes();
	rep_free();
	if (vi)
		FreeVisualInfo(vi);
	if (scr)
		UnlockPubScreen(NULL, scr);
	if (GadToolsBase)
		CloseLibrary(GadToolsBase);
	GadToolsBase = NULL;
	return r;
}
