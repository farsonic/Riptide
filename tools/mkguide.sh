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
# Quill does it all, on an emulated Amiga (tools/quill-amiga.sh: Kickstart
# and Workbench 3.1.4, MUI 3.8): it opens GUIDE.md, makes it a book with the
# ARexx commands in tools/guide-book.cmds (title page, contents, chapters on
# new pages, page numbers, the look), lays it out and saves the Word file
# and the PDF. Without an Amiga to run it on (see that script), or with
# QUILL_AMIGA=0, tools/quillconv.c, built against Quill's core, sends the
# same commands to the same code on this machine, and says so.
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

# the book's commands, with the front matter's title, version and author
meta() { sed -n "1,/^---\$/{s/^$1: *//p}" "$here/docs/GUIDE.md" | head -1; }
cmds=$out/book.cmds
sed -e "s|@TITLE@|$(meta title)|g" -e "s|@VERSION@|$(meta version)|g" -e "s|@AUTHOR@|$(meta author)|g" \
	"$here/tools/guide-book.cmds" >"$cmds"

if [ "${QUILL_AMIGA:-1}" != 0 ]; then
	set +e
	sh "$here/tools/quill-amiga.sh" "$here/docs/GUIDE.md" "$cmds" "$out"
	rc=$?
	set -e
	[ $rc -eq 0 ] && { rm -f "$cmds"; exit 0; }
	[ $rc -eq 1 ] && { echo "mkguide: Quill on the Amiga failed"; exit 1; }
fi

# quillconv, rebuilt when it or Quill changes: the same commands through
# Quill's own command code, on this machine
echo "mkguide: Quill's core on this machine, not on an Amiga"
conv=$here/build/quillconv
if [ ! -x "$conv" ] || [ -n "$(find "$here/tools/quillconv.c" "$QUILL/Source/core" -newer "$conv" 2>/dev/null | head -1)" ]; then
	mkdir -p "$here/build"
	cc -std=c99 -O2 -w -I"$QUILL/Source" "$QUILL"/Source/core/*.c "$here/tools/quillconv.c" -o "$conv" -lm
fi
"$conv" -cmds "$cmds" "$QUILL/TrueType" "$here/docs/GUIDE.md" "$out/Riptide-Guide.docx"
"$conv" -cmds "$cmds" "$QUILL/TrueType" "$here/docs/GUIDE.md" "$out/Riptide-Guide.pdf"
rm -f "$cmds"
echo "mkguide: $out/Riptide-Guide.docx"
echo "mkguide: $out/Riptide-Guide.pdf"
