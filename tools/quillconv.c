/*
 * Riptide - quillconv: Quill's document core, run on the build machine.
 *
 * Quill is our word processor for the Amiga (GPL-2.0). Its core/ is plain
 * C99, so tools/mkguide.sh builds this file against a Quill source drawer
 * and uses it to turn docs/GUIDE.md into the Word and PDF versions of the
 * guide, laid out by Quill exactly as Quill on an Amiga would lay them out.
 *
 *   quillconv [-book] [-title T] [-subtitle S] [-version V] [-author A] FONTDIR IN OUT
 *
 * IN is read by its contents or name (.md, .docx, ...). OUT is written by
 * its name's ending: .pdf through Quill's layout and PDF export, anything
 * else (.docx) through Quill's own save. FONTDIR is Quill's TrueType drawer.
 *
 * -title and -author go into the document's properties. -book makes it a
 * book: a title page (with the author), a table of contents (a Word TOC
 * field), each Heading 1 on a new page, a footer with the title, version
 * and page number, and Calibri (Carlito) with blue headings. Everything is
 * done with Quill's own editing functions.
 *
 * Build: cc -std=c99 -O2 -I$QUILL/Source $QUILL/Source/core/(*).c quillconv.c -lm
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "core/doc.h"
#include "core/docx.h"
#include "core/fonts.h"
#include "core/layout.h"
#include "core/pdf.h"
#include "core/toc.h"

static Para *styled(Doc *d, int style, const char *text)
{
	ParaFmt pf = d->styles[style].pf;
	CharFmt cf = d->styles[style].cf;
	Para *p;

	pf.style = (u8)style;
	p = para_new(&pf, &cf);
	if (p && text)
		para_append(p, text, (u32)strlen(text), &cf);
	return p;
}

/* "TITLE VERSION" on the left and the page number on the right of every
   page but the first */
static int footer(Doc *d, int normal, const char *title, const char *version)
{
	Para *p = styled(d, normal, NULL);
	Story *s = &d->ftr[HF_DEFAULT];
	CharFmt cf = d->styles[normal].cf;
	char line[160];

	if (!p)
		return 0;
	cf.size = 16;
	cf.color = 0x7a869a;
	p->pf.before = p->pf.after = 0;
	p->pf.tabs[0] = d->page.width - d->page.left - d->page.right;
	p->pf.tabkind[0] = TAB_RIGHT;
	snprintf(line, sizeof line, "%s %s\t%s", title, version, FIELD_PAGE);
	para_append(p, line, (u32)strlen(line), &cf);
	s->p = (Para **)malloc(sizeof(Para *));
	if (!s->p)
		return 0;
	s->p[0] = p;
	s->np = 1;
	d->titlepg = 1;                 /* the title page has none */
	return 1;
}

static int book(Doc *d, FontSet *fs, const char *title, const char *subtitle, const char *version,
                const char *author)
{
	int st = doc_style_by_name(d, "Title"), ss = doc_style_by_name(d, "Subtitle");
	int h1 = doc_style_by_name(d, "Heading 1"), n0 = doc_style_by_name(d, "Normal");
	int code = doc_style_by_name(d, "Code");
	char ver[64];
	Para *p;
	Layout *L;
	Pos at;
	int again = 0;
	u32 i, toc;

	if (st < 0 || ss < 0 || h1 < 0 || n0 < 0) {
		fprintf(stderr, "quillconv: a style is missing (Title, Subtitle, Heading 1, Normal)\n");
		return 0;
	}
	doc_theme_fonts(d, TF_CALIBRI_CALIBRI);
	doc_color_set(d, CS_BLUE);
	for (i = 0; i < d->np; i++) {
		Para *q = d->p[i];
		if (q->pf.style == h1)
			q->pf.pagebreak = 1;
		/* a code block's last line: the space after a paragraph, so the
		   text after it doesn't sit right under it */
		else if (code >= 0 && q->pf.style == code && (i + 1 == d->np || d->p[i + 1]->pf.style != code))
			q->pf.after = d->styles[n0].pf.after;
		para_touch(q);
	}
	snprintf(ver, sizeof ver, "Version %s", version);
	/* backwards, each at the top: title, subtitle, version, author, the contents' place */
	if (!(p = styled(d, n0, NULL)) || !doc_insert_para(d, 0, p))
		return 0;
	if (*author && (!(p = styled(d, ss, author)) || !doc_insert_para(d, 0, p)))
		return 0;
	if (!(p = styled(d, ss, ver)) || !doc_insert_para(d, 0, p) ||
	    !(p = styled(d, ss, subtitle)) || !doc_insert_para(d, 0, p) ||
	    !(p = styled(d, st, title)) || !doc_insert_para(d, 0, p))
		return 0;
	p->pf.before = 4000;
	if (!footer(d, n0, title, version))
		return 0;
	L = lay_new(d, fs);
	if (!L)
		return 0;
	lay_update(L);
	at.para = toc = *author ? 4 : 3;
	at.off = 0;
	if (!doc_toc(d, L, &at, &again))
		return 0;
	lay_free(L);
	/* the contents on a page of their own */
	for (i = toc; i < d->np; i++)          /* (doc_toc moves at past it) */
		if (d->p[i]->len) {
			d->p[i]->pf.pagebreak = 1;
			para_touch(d->p[i]);
			break;
		}
	return 1;
}

int main(int argc, char **argv)
{
	static FontSet fs;
	const char *title = "", *subtitle = "", *version = "", *author = "";
	unsigned lost = 0;
	char err[256] = "";
	int bk = 0, a = 1;
	size_t n;
	Doc *d;

	for (; a < argc && argv[a][0] == '-'; a++) {
		if (!strcmp(argv[a], "-book"))
			bk = 1;
		else if (!strcmp(argv[a], "-title") && a + 1 < argc)
			title = argv[++a];
		else if (!strcmp(argv[a], "-subtitle") && a + 1 < argc)
			subtitle = argv[++a];
		else if (!strcmp(argv[a], "-version") && a + 1 < argc)
			version = argv[++a];
		else if (!strcmp(argv[a], "-author") && a + 1 < argc)
			author = argv[++a];
		else
			break;
	}
	if (argc - a != 3) {
		fprintf(stderr, "usage: quillconv [-book] [-title T] [-subtitle S] [-version V] [-author A] FONTDIR IN OUT\n");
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
	if (*title)
		snprintf(d->title, sizeof d->title, "%s", title);
	if (*author)
		snprintf(d->author, sizeof d->author, "%s", author);
	if (bk && !book(d, &fs, title, subtitle, version, author)) {
		fprintf(stderr, "quillconv: out of memory\n");
		return 1;
	}
	n = strlen(argv[a + 2]);
	if (n > 4 && !strcmp(argv[a + 2] + n - 4, ".pdf")) {
		Layout *L = lay_new(d, &fs);
		if (!L)
			return 1;
		lay_update(L);
		if (!pdf_save_file(L, argv[a + 2])) {
			fprintf(stderr, "quillconv: can't write %s\n", argv[a + 2]);
			return 1;
		}
		lay_free(L);
	} else if (!doc_save_file(d, argv[a + 2])) {
		fprintf(stderr, "quillconv: can't write %s\n", argv[a + 2]);
		return 1;
	}
	doc_free(d);
	fonts_free(&fs);
	return 0;
}
