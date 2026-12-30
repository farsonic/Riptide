/*
 * Riptide - quillconv: Quill's document core, run on the build machine.
 *
 * Quill is our word processor for the Amiga (GPL-2.0). Its core/ is plain
 * C99, so tools/mkguide.sh builds this file against a Quill source drawer
 * when it can't run Quill on an emulated Amiga (QUILL_AMIGA=0). It reads
 * docs/GUIDE.md, makes it a book with the same ARexx commands Quill on the
 * Amiga gets (tools/guide-book.cmds, run by Quill's own command code), and
 * writes the Word and PDF versions, laid out by Quill's own layout.
 *
 *   quillconv [-cmds FILE] FONTDIR IN OUT
 *
 * IN is read by its contents or name (.md, .docx, ...). OUT is written by
 * its name's ending: .pdf through Quill's layout and PDF export, anything
 * else (.docx) through Quill's own save. FONTDIR is Quill's TrueType drawer.
 * FILE holds one Quill ARexx command per line (; starts a comment); the
 * first one that fails stops it.
 *
 * Build: cc -std=c99 -O2 -I$QUILL/Source $QUILL/Source/core/(*).c quillconv.c -lm
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "core/doc.h"
#include "core/docx.h"
#include "core/edit.h"
#include "core/fonts.h"
#include "core/layout.h"
#include "core/pdf.h"
#include "core/rexx.h"

/* the host Quill's commands work through: the document, its caret and
   selection, the editing commands and a layout */
static Ed ed;
static Layout *lay;
static FontSet fs;

static Doc *h_doc(void *u) { (void)u; return ed.doc; }
static void h_get_sel(void *u, Pos *c, Pos *a) { (void)u; *c = ed.caret; *a = ed.anchor; }
static void h_set_sel(void *u, Pos c, Pos a) { (void)u; ed.caret = c; ed.anchor = a; }
static int h_edit(void *u, unsigned cmd, long arg)
{
	(void)u;
	if (cmd == CMD_PAGESETUP)       /* (the window's page setup: nothing to show here) */
		return 0;
	return ed_command(&ed, cmd, arg);
}
static struct Layout *h_layout(void *u)
{
	(void)u;
	if (!lay && !(lay = lay_new(ed.doc, &fs)))
		return NULL;
	lay_update(lay);
	return lay;
}
static struct FontSet *h_fonts(void *u) { (void)u; return &fs; }
/* a contents entry's page, for the Word file (as Quill's page view does) */
static int pageref(void *ctx, const char *bm) { return lay_bmark_page((Layout *)ctx, bm); }

static int run_cmds(const char *file)
{
	RxHost h;
	char line[1024];
	int n = 0, rc;
	FILE *f = fopen(file, "r");

	if (!f) {
		fprintf(stderr, "quillconv: can't read %s\n", file);
		return 0;
	}
	memset(&h, 0, sizeof h);
	h.doc = h_doc;
	h.get_sel = h_get_sel;
	h.set_sel = h_set_sel;
	h.edit = h_edit;
	h.layout = h_layout;
	h.fonts = h_fonts;
	while (fgets(line, sizeof line, f)) {
		size_t k = strlen(line);
		n++;
		while (k && (line[k - 1] == '\n' || line[k - 1] == '\r'))
			line[--k] = 0;
		if (!k || line[0] == ';')
			continue;
		rc = rx_run(&h, line, NULL);
		if (rc >= 10) {
			fprintf(stderr, "quillconv: %s:%d: %s: RC %d, %s\n", file, n, line, rc,
			        rx_last_error() ? rx_last_error() : "");
			fclose(f);
			return 0;
		}
	}
	fclose(f);
	return 1;
}

int main(int argc, char **argv)
{
	const char *cmds = NULL;
	unsigned lost = 0;
	char err[256] = "";
	int a = 1;
	size_t n;
	Doc *d;

	for (; a < argc && argv[a][0] == '-'; a++) {
		if (!strcmp(argv[a], "-cmds") && a + 1 < argc)
			cmds = argv[++a];
		else
			break;
	}
	if (argc - a != 3) {
		fprintf(stderr, "usage: quillconv [-cmds FILE] FONTDIR IN OUT\n");
		return 2;
	}
	if (fonts_init(&fs, argv[a]) <= 0) {
		fprintf(stderr, "quillconv: no fonts in %s\n", argv[a]);
		return 1;
	}
	d = doc_load_file(argv[a + 1], &lost, err, sizeof err);
	if (!d) {
		fprintf(stderr, "quillconv: can't read %s: %s\n", argv[a + 1], err);
		return 1;
	}
	memset(&ed, 0, sizeof ed);
	ed.doc = d;
	ed.caret = ed.anchor = doc_start(d);
	if (cmds && !run_cmds(cmds))
		return 1;
	/* laid out afresh for what the commands made */
	if (lay) {
		lay_free(lay);
		lay = NULL;
	}
	n = strlen(argv[a + 2]);
	if (n > 4 && !strcmp(argv[a + 2] + n - 4, ".pdf")) {
		if (!h_layout(NULL))
			return 1;
		if (!pdf_save_file(lay, argv[a + 2])) {
			fprintf(stderr, "quillconv: can't write %s\n", argv[a + 2]);
			return 1;
		}
	} else {
		if (!h_layout(NULL))
			return 1;
		docx_pageref = pageref;
		docx_pageref_ctx = lay;
		if (!doc_save_file(d, argv[a + 2])) {
			fprintf(stderr, "quillconv: can't write %s\n", argv[a + 2]);
			return 1;
		}
	}
	if (lay)
		lay_free(lay);
	doc_free(d);
	fonts_free(&fs);
	return 0;
}
