#!/bin/sh
# Riptide - build the guide book from docs/GUIDE.md: an AmigaGuide
# (tools/md2guide.py), and a Word document and a PDF made by Quill, our word
# processor for the Amiga.
#
#   QUILL=/path/to/Quill tools/mkguide.sh [OUTDIR]      (default build/guide)
#
# Writes OUTDIR/Riptide.guide, OUTDIR/Riptide-Guide.docx and
# OUTDIR/Riptide-Guide.pdf. QUILL is the Quill drawer as unpacked from
# Quill's archive (with Source/ and TrueType/).
#
#  1. tools/quillconv.c, built against Quill's core, reads GUIDE.md and makes
#     it a book: title page, contents, chapters on new pages, page numbers.
#  2. tools/quill-amiga.sh runs Quill itself on an emulated Amiga (Kickstart
#     and Workbench 3.1.4, MUI 3.8), which opens that, lays it out and saves
#     the Word file and the PDF. Without an Amiga to run it on (see that
#     script), or with QUILL_AMIGA=0, quillconv does the last step on this
#     machine with the same code, and says so.
# SPDX-License-Identifier: GPL-2.0-only
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-build/guide}
mkdir -p "$out"
out=$(cd "$out" && pwd)
python3 -I "$here/tools/md2guide.py" "$here/docs/GUIDE.md" "$out/Riptide.guide"
echo "mkguide: $out/Riptide.guide"
[ -n "${QUILL:-}" ] && [ -f "$QUILL/Source/core/doc.h" ] ||
	{ echo "mkguide: set QUILL to the Quill drawer for the Word file and PDF"; exit 0; }

# quillconv, rebuilt when it or Quill changes
conv=$here/build/quillconv
if [ ! -x "$conv" ] || [ -n "$(find "$here/tools/quillconv.c" "$QUILL/Source/core" -newer "$conv" 2>/dev/null | head -1)" ]; then
	mkdir -p "$here/build"
	cc -std=c99 -O2 -w -I"$QUILL/Source" "$QUILL"/Source/core/*.c "$here/tools/quillconv.c" -o "$conv" -lm
fi

# the front matter (Quill doesn't read it) as quillconv's options, and the
# rest next to its pictures
meta() { sed -n "1,/^---\$/{s/^$1: *//p}" "$here/docs/GUIDE.md" | head -1; }
body=$here/docs/.guide-body.md
trap 'rm -f "$body"' EXIT
awk 'NR == 1 && /^---$/ { f = 1; next } f && /^---$/ { f = 0; next } !f' "$here/docs/GUIDE.md" >"$body"
"$conv" -book -title "$(meta title)" -subtitle "$(meta subtitle)" -version "$(meta version)" \
	-author "$(meta author)" "$QUILL/TrueType" "$body" "$out/book.docx"

if [ "${QUILL_AMIGA:-1}" != 0 ]; then
	set +e
	sh "$here/tools/quill-amiga.sh" "$out/book.docx" "$out"
	rc=$?
	set -e
	[ $rc -eq 0 ] && { rm -f "$out/book.docx"; exit 0; }
	[ $rc -eq 1 ] && { echo "mkguide: Quill on the Amiga failed"; exit 1; }
fi
echo "mkguide: Quill's core on this machine, not on an Amiga"
"$conv" "$QUILL/TrueType" "$out/book.docx" "$out/Riptide-Guide.pdf"
mv "$out/book.docx" "$out/Riptide-Guide.docx"
echo "mkguide: $out/Riptide-Guide.docx"
echo "mkguide: $out/Riptide-Guide.pdf"
