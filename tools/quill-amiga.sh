#!/bin/sh
# Riptide - run Quill on an emulated Amiga to make the guide's Word file and
# PDF: our own word processor, on our own platform (tools/mkguide.sh).
#
#   tools/quill-amiga.sh IN.md CMDS OUTDIR
#
# Boots Kickstart 3.1.4 and Workbench 3.1.4 in FS-UAE on a 68040 with 64 MB,
# with MUI, starts Quill and drives it over its ARexx port (QUILL.1): OPEN
# IN (with the picture drawers it names, beside it), each command in CMDS
# (one a line, ; for comments; the first that fails stops it), SAVEAS
# OUTDIR/Riptide-Guide.docx, EXPORTPDF OUTDIR/Riptide-Guide.pdf. The book,
# its layout, the Word file and the PDF are all Quill's, made on the Amiga.
#
# Needs QUILL (the Quill drawer, unpacked from Quill's archive), MUI_DIR (MUI
# 3.8's MUI drawer), KS314_ROM and KS314_SYS (tests/amiga/ks314.sh), fs-uae
# and Xvfb (or DISPLAY). None of them are part of Riptide. Exits 2 when one
# is missing, 1 when the run fails. The emulator's files and a screenshot
# stay in OUTDIR/amiga.
# SPDX-License-Identifier: GPL-2.0-only
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
in=$1
cmds=$2
outdir=$3
KS314_REPO=$here
. "$here/tests/amiga/ks314.sh"
missing() { echo "quill-amiga: $*"; exit 2; }
[ -f "$KS314_ROM" ] && [ -f "$KS314_SYS/C/LoadWB" ] || missing "no Kickstart 3.1.4 / Workbench (KS314_ROM, KS314_SYS)"
command -v fs-uae >/dev/null 2>&1 || missing "fs-uae not installed"
[ -n "${QUILL:-}" ] && [ -f "$QUILL/Quill" ] || missing "set QUILL to the Quill drawer"
[ -n "${MUI_DIR:-}" ] && [ -f "$MUI_DIR/Libs/muimaster.library" ] || missing "set MUI_DIR to MUI 3.8's MUI drawer"
[ -f "$KS314_SYS/Rexxc/RX" ] || missing "no ARexx in $KS314_SYS"

work=$outdir/amiga
rm -rf "$work"
mkdir -p "$work"
work=$(cd "$work" && pwd)
sys=$work/sys
out=$sys/out

# Workbench with MUI (ks314_system also installs Riptide; Riptide's own
# package isn't needed here, so an empty one)
mkdir -p "$work/pkg/C"
: >"$work/pkg/C/none"
: >"$work/pkg/RiptidePrefs"
: >"$work/pkg/RiptidePrefs.info"
ks314_system "$sys" "$work/pkg" || { echo "quill-amiga: cannot prepare the system"; exit 1; }
sed -i '/^;BEGIN Riptide/,/^;END Riptide/d' "$sys/S/User-Startup"
rm -f "$sys/C/none" "$sys/Prefs/RiptidePrefs" "$sys/Prefs/RiptidePrefs.info"
cp -R "$QUILL" "$sys/Quill"
# Quill's region: British, so A4 paper. Its Automatic one goes by Locale
# prefs, and a Workbench with none is American (US Letter). It has to be
# set before the file is opened: the tables are made as wide as its page.
echo "region=en-GB" >>"$sys/Quill/Quill.prefs"
mkdir -p "$sys/guide" "$out"
cp "$in" "$sys/guide/book.md"
# the drawers its pictures are in (](drawer/...)
for dir in $(grep -o '](\([A-Za-z0-9_-]*\)/' "$in" | sed 's/^](//; s/\/$//' | sort -u); do
	[ -d "$(dirname "$in")/$dir" ] && cp -R "$(dirname "$in")/$dir" "$sys/guide/"
done
# (ARexx's strings are Latin-1 on the Amiga)
iconv -f UTF-8 -t LATIN1 "$cmds" >"$sys/guide/book.cmds" || { echo "quill-amiga: $cmds isn't Latin-1"; exit 1; }
cat >"$sys/guide/build.rexx" <<'EOF'
/* the guide, built by Quill */
OPTIONS RESULTS
ADDRESS 'QUILL.1'
'OPEN SYS:guide/book.md'
ropen = rc
/* the book's commands, one a line */
cmds = 0
rcmd = 0
IF ropen = 0 & Open(c, 'SYS:guide/book.cmds', 'R') THEN DO
  DO WHILE ~Eof(c)
    line = ReadLn(c)
    IF line = '' | Left(line, 1) = ';' THEN ITERATE
    line
    IF rc >= 10 THEN DO
      rcmd = rc
      'LASTERROR'
      SAY 'failed:' line '(RC' rcmd':' result')'
      LEAVE
    END
    cmds = cmds + 1
  END
  CALL Close(c)
END
'GETPAGES'
pages = result
'SAVEAS SYS:out/Riptide-Guide.docx'
rsave = rc
'EXPORTPDF SYS:out/Riptide-Guide.pdf'
rpdf = rc
IF Open(f, 'SYS:out/result', 'W') THEN DO
  CALL WriteLn(f, 'open' ropen 'commands' cmds 'rc' rcmd 'pages' pages 'saveas' rsave 'exportpdf' rpdf)
  CALL Close(f)
END
'QUIT'
EOF
ks314_hook "$sys" <<'EOF'
Echo hook >SYS:out/hook
Run >NIL: SYS:System/RexxMast
Wait 2
CD SYS:Quill
Stack 65536
Run >SYS:out/quill.out SYS:Quill/Quill DEBUG=SYS:out/quill.log
Lab waitquill
SYS:Rexxc/WaitForPort QUILL.1
If WARN
  Skip waitquill BACK
EndIf
Echo started >SYS:out/started
SYS:Rexxc/RX SYS:guide/build.rexx >SYS:out/rx.log
Echo done >SYS:out/done
EOF
ks314_config "$work/quill.fs-uae" "$sys"
# an A1200 with a 68040 card and 64 MB on it (the A1200 Kickstart doesn't
# find Zorro III memory on an emulated A4000), as fast as the PC can go
printf '%s\n' "cpu = 68040" "uae_mbresmem_size = 64" >>"$work/quill.fs-uae"

xpid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || missing "no DISPLAY and no Xvfb"
	Xvfb :${XDISP:-203} -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=:${XDISP:-203}
	export DISPLAY
	sleep 1
fi
SDL_AUDIODRIVER=dummy fs-uae "$work/quill.fs-uae" >"$work/fs-uae.log" 2>&1 &
upid=$!
cleanup() {
	kill "$upid" 2>/dev/null && wait "$upid" 2>/dev/null
	[ -n "$xpid" ] && kill "$xpid" 2>/dev/null
}
trap cleanup EXIT

shot() { python3 "$here/tests/amiga/fsuae_pointer.py" shot "$work/$1.png" >/dev/null 2>&1; }
t=0
limit=${QUILL_AMIGA_SECS:-1800}
while [ ! -f "$out/done" ] && [ $t -lt "$limit" ]; do
	sleep 5
	t=$((t + 5))
	[ $((t % 60)) -eq 0 ] && shot "progress"
	[ -f "$out/started" ] && [ ! -f "$work/started" ] && { echo "quill-amiga: Quill is up after ${t}s"; : >"$work/started"; }
done
shot "last"
[ -f "$out/done" ] || { echo "quill-amiga: Quill didn't finish in ${limit}s (see $work/last.png)"; exit 1; }
echo "quill-amiga: $(cat "$out/result" 2>/dev/null) after ${t}s"
grep -q ' rc 0 ' "$out/result" 2>/dev/null ||
	{ echo "quill-amiga: a command failed: $(cat "$out/rx.log" 2>/dev/null)"; exit 1; }
[ -s "$out/Riptide-Guide.pdf" ] && [ -s "$out/Riptide-Guide.docx" ] ||
	{ echo "quill-amiga: no PDF or Word file came back"; exit 1; }
cp "$out/Riptide-Guide.docx" "$out/Riptide-Guide.pdf" "$outdir/"
echo "quill-amiga: $outdir/Riptide-Guide.docx"
echo "quill-amiga: $outdir/Riptide-Guide.pdf"
