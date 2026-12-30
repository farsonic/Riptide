#!/bin/sh
# Riptide - RiptidePrefs' menu commands and buttons that the other editor
# tests do not press, on FS-UAE (AROS Kickstart) with MUI 3.8, each
# through CMD= and checked in the file it writes or the editor's log:
# Last Saved, Restore (its Amiga-R shortcut), Help Bubbles, Quit, Support
# Riptide, the coffee button (no OpenURL: a message), Remove card, Open
# and Save As (the AROS ROM has no asl.library: their message; with
# KS314=1, Kickstart and Workbench 3.1.4, a real file requester).
#
#   MUI_DIR=/path/to/MUI tests/amiga/run_fsuae_prefs_menu.sh [BUILD] [OUTDIR]
#
# Needs what run_fsuae_prefs_mui.sh needs; its helpers are repeated here.
# SPDX-License-Identifier: GPL-2.0-only
set -u
BUILD=${1:-build/amiga}
here=$(cd "$(dirname "$0")" && pwd)
ptr="python3 $here/fsuae_pointer.py"
VBCC=${VBCC:-/opt/vbcc}
NDK=${NDK:-/opt/ndk3.2}
VASM=${VASM:-$VBCC/bin/vasmm68k_mot}
XDISPLAY=${XDISPLAY:-:115}
command -v fs-uae >/dev/null 2>&1 || { echo "SKIP: fs-uae not installed"; exit 0; }
command -v xdotool >/dev/null 2>&1 || { echo "SKIP: xdotool not installed"; exit 0; }
[ -n "${MUI_DIR:-}" ] && [ -f "$MUI_DIR/Libs/muimaster.library" ] ||
	{ echo "SKIP: set MUI_DIR to the MUI drawer of MUI 3.8 (mui38usr.lha)"; exit 0; }
[ -f "$BUILD/RiptidePrefs" ] || { echo "SKIP: $BUILD/RiptidePrefs not built"; exit 0; }
[ -x "$VBCC/bin/vc" ] && [ -x "$VASM" ] || { echo "SKIP: vbcc or vasm not found"; exit 0; }
work=${2:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-prefs-menu.XXXXXX")}
mkdir -p "$work"
work=$(cd "$work" && pwd)
dh0=$work/dh0
rm -rf "$dh0"
mkdir -p "$dh0/C" "$dh0/S" "$dh0/out" "$dh0/Libs" "$dh0/MUI" "$dh0/ENV/Riptide" "$dh0/Prefs/Env-Archive/Riptide"
# KS314=1: the real Kickstart 3.1.4 and an installed Workbench 3.1.4
# (tests/amiga/ks314.sh; not part of Riptide) instead of the AROS ROM and
# library stubs: Open and Save As get a real ASL file requester
if [ -n "${KS314:-}" ]; then
	. "$here/ks314.sh"
	ks314_init
	cp -R "$KS314_SYS/." "$dh0/" || { echo "FAIL: cannot copy $KS314_SYS"; exit 1; }
fi
cp "$BUILD/RiptidePrefs" "$dh0/C/"
cp -r "$MUI_DIR/Libs/." "$dh0/Libs/"
[ -d "$MUI_DIR/Images" ] && cp -r "$MUI_DIR/Images" "$dh0/MUI/"

# test helpers: the AROS ROM has no C:Assign and no Wait
cat > "$work/tassign.c" <<'EOF'
/* tassign NAME PATH: AssignLock() */
#include <proto/dos.h>
int main(int argc, char **argv)
{
	BPTR l;
	if (argc < 3 || !(l = Lock((STRPTR)argv[2], ACCESS_READ)))
		return 20;
	if (!AssignLock((STRPTR)argv[1], l)) {
		UnLock(l);
		return 20;
	}
	return 0;
}
EOF
cat > "$work/tpubscreen.c" <<'EOF'
/* tpubscreen NAME WIDTH HEIGHT DEPTH MODEID COMMAND: open a public screen,
 * run COMMAND, close the screen again */
#include <stdlib.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/intuition.h>
#include <intuition/screens.h>
struct IntuitionBase *IntuitionBase;
int main(int argc, char **argv)
{
	struct Screen *s;
	LONG rc;
	if (argc < 7 || !(IntuitionBase = (struct IntuitionBase *)OpenLibrary((STRPTR)"intuition.library", 39)))
		return 20;
	s = OpenScreenTags(NULL, SA_PubName, (ULONG)argv[1], SA_Title, (ULONG)argv[1], SA_Width, atol(argv[2]),
	                   SA_Height, atol(argv[3]), SA_Depth, atol(argv[4]), SA_DisplayID, strtoul(argv[5], NULL, 0),
	                   SA_LikeWorkbench, TRUE, SA_SharePens, TRUE, SA_Type, PUBLICSCREEN, TAG_DONE);
	if (!s)
		return 20;
	PubScreenStatus(s, 0);
	rc = SystemTags((STRPTR)argv[6], TAG_DONE);
	while (!CloseScreen(s))
		Delay(10);
	return (int)rc;
}
EOF
for h in tassign tpubscreen; do
	PATH=$VBCC/bin:$PATH VBCC=$VBCC "$VBCC/bin/vc" +aos68k -O2 -I"$NDK/Include_H" -o "$dh0/C/$h" "$work/$h.c" -lamiga ||
		{ echo "FAIL: cannot build $h"; exit 1; }
done
# stand-ins for the libraries the AROS ROM lacks (locale's GetCatalogStr()
# returns the default string it is given)
mklib() {
	n=$1
	shift
	python3 "$here/mkstublib.py" "$n" "$@" > "$work/$n.s" &&
		"$VASM" -quiet -m68020 -Fhunkexe -nosym -o "$dh0/Libs/$n" "$work/$n.s" ||
		{ echo "FAIL: cannot build the $n stub"; exit 1; }
}
if [ -z "${KS314:-}" ]; then
	mklib locale.library 40 60 '72=move.l a1,d0'
	mklib iffparse.library 40 50
	mklib diskfont.library 40 20
	mklib commodities.library 40 40
	mklib datatypes.library 40 50
	mklib asl.library 40 20
fi

cat > "$work/orig.conf" <<'EOF'
# Riptide configuration (RiptidePrefs test)

interface eth0 device=uaenet.device unit=0 mtu=1500 tcpwindow=1440
dhcp eth0
hostname amy    # the old name
# keep this comment
compat aliases on
sysctl net.inet.tcp.delack_ms=40
EOF
reset_conf() {
	cp "$work/orig.conf" "$dh0/Prefs/Env-Archive/Riptide/riptide.conf"
	cp "$work/orig.conf" "$dh0/ENV/Riptide/riptide.conf"
	rm -f "$dh0/Prefs/Env-Archive/Riptide/riptide.conf.bak"
}
cat > "$work/test.fs-uae" <<CFG
[fs-uae]
amiga_model = A1200
${KS314:+kickstart_file = $KS314_ROM}
fast_memory = 8192
hard_drive_0 = $dh0
hard_drive_0_label = DH0
sound_card = none
floppy_drive_count = 0
automatic_input_grab = 0
video_sync = off
CFG

xpid=
upid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || { echo "SKIP: no DISPLAY and no Xvfb"; exit 0; }
	Xvfb "$XDISPLAY" -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=$XDISPLAY
	export DISPLAY
	sleep 1
fi
cleanup_uae() {
	[ -n "$upid" ] && kill "$upid" 2>/dev/null && wait "$upid" 2>/dev/null
	upid=
}
cleanup() {
	cleanup_uae
	[ -n "$xpid" ] && kill "$xpid" 2>/dev/null
	xpid=
}
trap cleanup EXIT
fails=0
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
key() {
	for k in "$@"; do
		xdotool key "$k"
		sleep ${KEYDELAY:-0.7}
	done
}
typ() {
	xdotool type --delay 200 "$1"
	sleep ${KEYDELAY:-0.7}
}
settle() {
	$ptr stable 2 60 ${gone:-} >/dev/null || fail "screen did not settle before $1"
	gone=
	$ptr shot "$work/$1.png"
}
# boot with the given Startup-Sequence lines (after the assigns)
boot() {
	{
		echo "FailAt 30"
		[ -n "${KS314:-}" ] && echo "C:SetPatch QUIET"
		echo "DH0:C/tassign ENVARC DH0:Prefs/Env-Archive"
		echo "DH0:C/tassign ENV DH0:ENV"
		echo "DH0:C/tassign MUI DH0:MUI"
		cat
	} > "$dh0/S/Startup-Sequence"
	SDL_AUDIODRIVER=dummy fs-uae "$work/test.fs-uae" >>"$work/fs-uae.log" 2>&1 &
	upid=$!
	sleep 10
}
# wait for out/NAME, the mark a finished RiptidePrefs leaves
waitfor() {
	t=0
	while [ $t -lt 40 ] && [ ! -s "$dh0/out/$1" ]; do sleep 1; t=$((t + 1)); done
	[ -s "$dh0/out/$1" ] || { fail "RiptidePrefs did not finish ($1)"; return 1; }
	grep -q '^rc 0' "$dh0/out/$1" || fail "RiptidePrefs ($1): $(cat "$dh0/out/$1")"
	# the next RiptidePrefs takes a moment to open (MUI longer on a busy
	# host): an empty screen is "stable" too, so the next settle waits for
	# a screen other than this one
	sleep 1
	gone="$work/gone.png"
	$ptr shot "$gone"
	sleep 2
}
# STAGES="1 2 3": the boots to run (default all)
# the saved file (ENVARC), the one in use (ENV) and another one, told
# apart by their host names
mkconf() {
	cat <<CONF
# Riptide configuration (RiptidePrefs menu test)

interface eth0 device=uaenet.device unit=0
dhcp eth0
$2
hostname $1
CONF
}
mkconf amyarc "" > "$work/arc.conf"
mkconf amyenv "" > "$work/env.conf"
mkconf amyopen "" > "$dh0/out/open.conf"
mkconf amytwo "interface eth1 device=a2065.device unit=0
dhcp eth1" > "$work/two.conf"
set_conf() {
	cp "$work/arc.conf" "$dh0/Prefs/Env-Archive/Riptide/riptide.conf"
	cp "$work/$1.conf" "$dh0/ENV/Riptide/riptide.conf"
	rm -f "$dh0/Prefs/Env-Archive/Riptide/riptide.conf.bak" "$dh0/ENV/Riptide/RiptidePrefs.prefs" \
		"$dh0/Prefs/Env-Archive/Riptide/RiptidePrefs.prefs"
}
host_is() {
	grep -q "^hostname $2\$" "$dh0/ENV/Riptide/riptide.conf" ||
		fail "$1: ENV:Riptide/riptide.conf has $(grep '^hostname' "$dh0/ENV/Riptide/riptide.conf"), not $2"
}
differs() {
	cmp -s "$work/$2.png" "$work/$3.png" && fail "$1: the screen did not change"
}

# ---- 1: Last Saved, Restore, Help Bubbles, Quit ----
set_conf env
boot <<'EOF2'
DH0:C/RiptidePrefs CMD=201 DEBUG=DH0:out/log1
Echo "rc $RC" >DH0:out/zz_1a
DH0:C/RiptidePrefs CMD=201 DEBUG=DH0:out/log1b
Echo "rc $RC" >DH0:out/zz_1b
DH0:C/RiptidePrefs CMD=301
Echo "rc $RC" >DH0:out/zz_1c
DH0:C/RiptidePrefs CMD=106
Echo "rc $RC" >DH0:out/zz_1d
EOF2
t=0
while [ $t -lt 60 ] && ! grep -q '^window open' "$dh0/out/log1" 2>/dev/null; do sleep 1; t=$((t + 1)); done
# Last Saved, then Use: the ENV file is the saved one
settle m01-lastsaved
key Shift_L u
waitfor zz_1a && host_is "Last Saved, Use" amyarc
cp "$work/env.conf" "$dh0/ENV/Riptide/riptide.conf"
# Last Saved, then Restore (Amiga-R): back to the ENV file, which Use keeps
t=0
while [ $t -lt 60 ] && ! grep -q '^window open' "$dh0/out/log1b" 2>/dev/null; do sleep 1; t=$((t + 1)); done
settle m02-lastsaved
key Super_R+r
grep -q '^command 202' "$dh0/out/log1b" || fail "Amiga-R did not reach Restore"
key u
waitfor zz_1b && host_is "Last Saved, Restore, Use" amyenv
# Help Bubbles off: saved in RiptidePrefs.prefs; Cancel leaves riptide.conf
settle m03-tips
key Escape
waitfor zz_1c
grep -q 'bubbles' "$dh0/ENV/Riptide/RiptidePrefs.prefs" 2>/dev/null ||
	fail "Help Bubbles: no bubbles line in ENV:Riptide/RiptidePrefs.prefs"
grep -q 'bubbles.*0' "$dh0/ENV/Riptide/RiptidePrefs.prefs" 2>/dev/null ||
	fail "Help Bubbles: not switched off ($(cat "$dh0/ENV/Riptide/RiptidePrefs.prefs" 2>/dev/null))"
host_is "Help Bubbles, Cancel" amyenv
# Quit: ends at once, changes nothing
waitfor zz_1d
host_is "Quit" amyenv
cleanup_uae

# ---- 2: Support Riptide, the coffee button, Remove card, Open, Save As ----
set_conf two
boot <<'EOF2'
DH0:C/RiptidePrefs DEBUG=DH0:out/log2
Echo "rc $RC" >DH0:out/zz_2z
DH0:C/RiptidePrefs PAGE=Names CMD=107
Echo "rc $RC" >DH0:out/zz_2a
DH0:C/RiptidePrefs CMD=410
Echo "rc $RC" >DH0:out/zz_2b
DH0:C/RiptidePrefs PAGE=Interface CMD=407
Echo "rc $RC" >DH0:out/zz_2c
DH0:C/RiptidePrefs CMD=100
Echo "rc $RC" >DH0:out/zz_2d
DH0:C/RiptidePrefs CMD=101
Echo "rc $RC" >DH0:out/zz_2e
EOF2
t=0
while [ $t -lt 60 ] && ! grep -q '^window open' "$dh0/out/log2" 2>/dev/null; do sleep 1; t=$((t + 1)); done
# opened plainly: About Riptide; Support Riptide from the Names page:
# the same picture
settle m03b-about
key Escape
waitfor zz_2z
settle m04-support
python3 -I -c 'import sys
from PIL import Image, ImageChops
a, b = (Image.open(f).convert("RGB") for f in sys.argv[1:3])
sys.exit(0 if ImageChops.difference(a, b).getbbox() is None else 1)' "$work/m03b-about.png" "$work/m04-support.png" ||
	fail "Support Riptide did not show About Riptide (m03b-about.png, m04-support.png)"
key Escape
waitfor zz_2a
# the coffee button without OpenURL: a message with the address
settle m05-coffee
key Return
settle m06-coffee-closed
differs "coffee message" m05-coffee m06-coffee-closed
key Escape
waitfor zz_2b
# Remove card (the first, eth0): eth1 takes its place; Use writes it
settle m07-removed
key Shift_L u
waitfor zz_2c
grep -q '^interface eth0 device=a2065.device' "$dh0/ENV/Riptide/riptide.conf" ||
	grep -q '^interface eth1 device=a2065.device' "$dh0/ENV/Riptide/riptide.conf" ||
	fail "Remove card: a2065.device card gone"
grep -q 'uaenet.device' "$dh0/ENV/Riptide/riptide.conf" && fail "Remove card: uaenet.device card still there"
[ $(grep -c '^interface ' "$dh0/ENV/Riptide/riptide.conf") -eq 1 ] || fail "Remove card: not one card left"
cp "$work/env.conf" "$dh0/ENV/Riptide/riptide.conf"
if [ -n "${KS314:-}" ]; then
	# Open: the ASL requester, a file typed in; Use writes what it read
	settle m08-open
	# the File field holds riptide.conf: Amiga-X empties it first
	key Super_R+x
	typ DH0:out/open.conf
	# the first Return splits the path into Drawer and File, the
	# second takes it
	key Return
	sleep 1
	key Return
	settle m08b-opened
	key u
	waitfor zz_2d && host_is "Open, Use" amyopen
	# Save As: the file typed in gets the settings
	settle m09-saveas
	# the File field holds riptide.conf: Amiga-X empties it first
	key Super_R+x
	typ DH0:out/saveas.conf
	# the first Return splits the path into Drawer and File, the
	# second takes it
	key Return
	sleep 1
	key Return
	settle m09b-saved
	key Escape
	waitfor zz_2e
	grep -q '^hostname amyopen$' "$dh0/out/saveas.conf" 2>/dev/null ||
		fail "Save As: DH0:out/saveas.conf missing or without hostname amyopen"
else
	# Open and Save As with no asl.library: a message says so, the
	# window stays, Cancel is clean
	settle m08-open
	key Return
	settle m08b-open-closed
	differs "Open: no asl.library message" m08-open m08b-open-closed
	key Escape
	waitfor zz_2d
	settle m09-saveas
	key Return
	settle m09b-saveas-closed
	differs "Save As: no asl.library message" m09-saveas m09b-saveas-closed
	key Escape
	waitfor zz_2e
	host_is "Open, Save As, Cancel" amyenv
fi
cleanup_uae

echo "---- screenshots and files in $work"
if [ "$fails" -eq 0 ]; then
	echo "run_fsuae_prefs_menu: PASSED"
	exit 0
fi
echo "run_fsuae_prefs_menu: FAILED ($fails)"
exit 1
