#!/bin/sh
# Riptide - every field of RiptidePrefs operated from the keyboard, in the
# MUI editor and in the GadTools one, on FS-UAE (AROS Kickstart, MUI 3.8):
# tests/prefs_guiplan (a host program built from the editors' own field
# table) makes one change per field - a check box toggled, a cycle gadget
# a step on, a string or number replaced - and writes the riptide.conf
# that must come out. The editor is started on each page in turn (PAGE=),
# its keys typed and Use pressed, Save on the last; the saved file must
# hold the same lines as that one (the order differs). A first pass
# with a static address, a second with DHCP (the fields only DHCP uses).
# IPv4, NTP and Mode are pressed by run_fsuae_prefs.sh and
# run_fsuae_prefs_mui.sh (they disable other fields).
#
#   MUI_DIR=/path/to/MUI tests/amiga/run_fsuae_prefs_fields.sh [BUILD] [OUTDIR]
#
# Needs what run_fsuae_prefs_mui.sh needs, and the host build of
# tests/prefs_guiplan.c (make build/host/tests/prefs_guiplan).
# EDITORS="mui gadtools" (default both), PASSES="static dhcp". KS314=1:
# on Kickstart and Workbench 3.1.4 (tests/amiga/ks314.sh) instead of AROS.
# SPDX-License-Identifier: GPL-2.0-only
set -u
BUILD=${1:-build/amiga}
here=$(cd "$(dirname "$0")" && pwd)
ptr="python3 $here/fsuae_pointer.py"
VBCC=${VBCC:-/opt/vbcc}
NDK=${NDK:-/opt/ndk3.2}
VASM=${VASM:-$VBCC/bin/vasmm68k_mot}
XDISPLAY=${XDISPLAY:-:116}
command -v fs-uae >/dev/null 2>&1 || { echo "SKIP: fs-uae not installed"; exit 0; }
command -v xdotool >/dev/null 2>&1 || { echo "SKIP: xdotool not installed"; exit 0; }
[ -n "${MUI_DIR:-}" ] && [ -f "$MUI_DIR/Libs/muimaster.library" ] ||
	{ echo "SKIP: set MUI_DIR to the MUI drawer of MUI 3.8 (mui38usr.lha)"; exit 0; }
[ -f "$BUILD/RiptidePrefs" ] || { echo "SKIP: $BUILD/RiptidePrefs not built"; exit 0; }
[ -x "$VBCC/bin/vc" ] && [ -x "$VASM" ] || { echo "SKIP: vbcc or vasm not found"; exit 0; }
work=${2:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-prefs-fields.XXXXXX")}
mkdir -p "$work"
work=$(cd "$work" && pwd)
dh0=$work/dh0
rm -rf "$dh0"
mkdir -p "$dh0/C" "$dh0/S" "$dh0/out" "$dh0/Libs" "$dh0/MUI" "$dh0/ENV/Riptide" "$dh0/Prefs/Env-Archive/Riptide"
# KS314=1: the real Kickstart 3.1.4 and an installed Workbench 3.1.4
# (tests/amiga/ks314.sh; not part of Riptide) instead of the AROS ROM and
# library stubs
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
	xdotool type --delay 200 -- "$1"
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

PLAN=${PLAN:-build/host/tests/prefs_guiplan}
[ -x "$PLAN" ] || { echo "SKIP: build $PLAN first (make build/host/tests/prefs_guiplan)"; exit 0; }
cat > "$work/base-static.conf" <<'EOF'
# Riptide configuration (RiptidePrefs fields test)
interface eth0 device=uaenet.device unit=0 mtu=1500
ifconfig eth0 10.0.2.15/24 up
route add default 10.0.2.2
hostname amy
ntp on
EOF
cat > "$work/base-dhcp.conf" <<'EOF'
# Riptide configuration (RiptidePrefs fields test, DHCP)
interface eth0 device=uaenet.device unit=0
dhcp eth0
hostname amy
EOF
for p in static dhcp; do
	"$PLAN" "$work/base-$p.conf" "$work/plan-$p.txt" "$work/expect-$p.conf" $([ $p = dhcp ] && echo dhcp) \
		2>"$work/plan-$p.log" || { echo "FAIL: prefs_guiplan ($p): $(cat "$work/plan-$p.log")"; exit 1; }
done
# an Intuition or MUI string field emptied: the cursor to the end, then
# back over it
clear() {
	# Del from wherever the cursor is, then BackSpace for the rest: no
	# cursor keys or Shift, which the emulator does not always pass on
	i=0
	while [ $i -lt 26 ]; do xdotool key Delete; sleep 0.08; i=$((i + 1)); done
	i=0
	while [ $i -lt 26 ]; do xdotool key BackSpace; sleep 0.08; i=$((i + 1)); done
	sleep 0.4
}
# play plan $1 into the open editor
play() {
	# the plan on fd 3: the tools in the loop read standard input
	while read -r w k kind rest <&3; do
		key "$k"
		case $kind in
		text)
			clear
			typ "${rest%%|*}"
			key Return
			;;
		esac
	done 3< "$1"
}
# the plan one page at a time: plan-P.N.txt holds page N's keys (N is
# its PAGE= number, counted as rp_pages[] counts). The editor is started
# once per page and Use passes the edits on to the next start through
# ENV:; the last page ends with Save. No page keys: the emulator drops
# a key now and then, and a P lost puts every later key on the wrong page.
for p in ${PASSES:-static dhcp}; do
	rm -f "$work/plan-$p".[0-9]*.txt
	awk -v out="$work/plan-$p" '
		BEGIN { pg = 0 }
		/^page / { pg += $2; next }
		/^key / { print > (out "." pg ".txt") }' "$work/plan-$p.txt"
done
for ed in ${EDITORS:-mui gadtools}; do
	for p in ${PASSES:-static dhcp}; do
		tag=$ed-$p
		gt=
		[ $ed = gadtools ] && gt=GADTOOLS
		cp "$work/base-$p.conf" "$dh0/Prefs/Env-Archive/Riptide/riptide.conf"
		cp "$work/base-$p.conf" "$dh0/ENV/Riptide/riptide.conf"
		rm -f "$dh0/Prefs/Env-Archive/Riptide/riptide.conf.bak" "$dh0/out/"*
		pgs=$(ls "$work/plan-$p".[0-9]*.txt | sed 's/.*\.\([0-9]*\)\.txt$/\1/' | sort -n)
		last=$(echo "$pgs" | tail -1)
		for n in $pgs; do
			echo "DH0:C/RiptidePrefs PAGE=$n $gt DEBUG=DH0:out/log$n"
			echo "Echo \"rc \$RC\" >DH0:out/zz_$n"
		done > "$work/startup-$tag"
		boot < "$work/startup-$tag"
		for n in $pgs; do
			t=0
			while [ $t -lt 90 ] && ! grep -q '^window open' "$dh0/out/log$n" 2>/dev/null; do
				sleep 1
				t=$((t + 1))
			done
			# the log says the window is open: no need to wait for the
			# last one's screen to go (a fast system has the new one up
			# before that picture is taken)
			gone=
			settle "$tag-p$n"
			# the pointer onto the title bar: over a field MUI opens its
			# help bubble, and the key that closes the bubble is lost
			xdotool mousemove 400 131
			sleep 3
			# the emulator can drop the first key a new window gets
			key Shift_L Shift_L
			play "$work/plan-$p.$n.txt"
			settle "$tag-p$n-done"
			if [ "$n" = "$last" ]; then
				key s
				# Save asks whether to apply to a running Riptide; none
				# runs here
				sleep 3
				$ptr shot "$work/$tag-saved.png"
			else
				key u
			fi
			waitfor "zz_$n" || break
		done
		cleanup_uae
		got=$dh0/Prefs/Env-Archive/Riptide/riptide.conf
		tr -d '\r' < "$got" > "$work/got-$tag.conf"
		# a save per page puts lines in another order than one save:
		# the same lines are what counts
		if [ "$(sort "$work/got-$tag.conf")" = "$(sort "$work/expect-$p.conf")" ]; then
			echo "ok $tag: $(grep -c '^key' "$work/plan-$p.txt") fields, riptide.conf as expected"
		else
			fail "$tag: riptide.conf differs (- expected, + saved):"
			sort "$work/expect-$p.conf" > "$work/expect-$p.sorted"
			sort "$work/got-$tag.conf" > "$work/got-$tag.sorted"
			diff -u "$work/expect-$p.sorted" "$work/got-$tag.sorted" | sed 's/^/    /'
		fi
		cmp -s "$dh0/ENV/Riptide/riptide.conf" "$got" || fail "$tag: ENV: and ENVARC: differ after Save"
		[ -f "$dh0/Prefs/Env-Archive/Riptide/riptide.conf.bak" ] || fail "$tag: no riptide.conf.bak"
	done
done
echo "---- screenshots and files in $work"
if [ $fails -eq 0 ]; then
	echo "run_fsuae_prefs_fields: PASSED"
	exit 0
fi
echo "run_fsuae_prefs_fields: FAILED ($fails)"
exit 1
