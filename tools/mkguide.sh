#!/bin/sh
# Riptide - build the guide book from docs/GUIDE.md: an AmigaGuide
# (tools/md2guide.py) and a PDF (pandoc to HTML, then Chromium's print to
# PDF through Playwright, with page numbers).
#
#   tools/mkguide.sh [OUTDIR]          (default build/guide)
#
# Writes OUTDIR/Riptide.guide and OUTDIR/Riptide-Guide.pdf. Needs python3,
# pandoc and node with playwright (the PDF is skipped without them).
# SPDX-License-Identifier: GPL-2.0-only
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-build/guide}
mkdir -p "$out"
out=$(cd "$out" && pwd)
python3 -I "$here/tools/md2guide.py" "$here/docs/GUIDE.md" "$out/Riptide.guide"
echo "mkguide: $out/Riptide.guide"
command -v pandoc >/dev/null 2>&1 || { echo "mkguide: no pandoc, no PDF"; exit 0; }
ver=$(sed -n 's/^version: *//p' "$here/docs/GUIDE.md" | head -1)
# the title page's version line, and figures from images with a caption
(cd "$here/docs" && pandoc GUIDE.md -s --toc --toc-depth=2 --css guide.css --embed-resources \
	--metadata pagetitle="The Riptide Guide" -V lang=en-AU \
	--include-before-body=/dev/null -o "$out/Riptide-Guide.html")
python3 -I - "$out/Riptide-Guide.html" "$ver" <<'PY'
import sys
p, ver = sys.argv[1], sys.argv[2]
s = open(p, encoding='utf-8').read()
s = s.replace('<h1 class="title">', '<div class="wave">~~~</div><h1 class="title">', 1)
s = s.replace('</header>', '<p class="version">Version %s</p></header>' % ver, 1)
open(p, 'w', encoding='utf-8').write(s)
PY
node - "$out/Riptide-Guide.html" "$out/Riptide-Guide.pdf" "$ver" <<'JS'
const { chromium } = require('playwright');
(async () => {
  const [html, pdf, ver] = process.argv.slice(2);
  const b = await chromium.launch();
  const p = await b.newPage();
  await p.goto('file://' + html, { waitUntil: 'load' });
  await p.pdf({ path: pdf, format: 'A4', printBackground: true, displayHeaderFooter: true,
    headerTemplate: '<span></span>',
    footerTemplate: '<div style="width:100%;font:8px DejaVu Sans,sans-serif;color:#7a869a;padding:0 20mm;' +
      'display:flex;justify-content:space-between"><span>The Riptide Guide ' + ver + '</span>' +
      '<span class="pageNumber"></span></div>',
    margin: { top: '20mm', bottom: '22mm', left: '0', right: '0' } });
  await b.close();
})();
JS
rm -f "$out/Riptide-Guide.html"
echo "mkguide: $out/Riptide-Guide.pdf"
