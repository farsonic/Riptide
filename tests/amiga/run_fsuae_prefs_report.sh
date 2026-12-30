#!/bin/sh
# Riptide - RiptidePrefs' Firewall: Report page on a real Kickstart 3.1.4
# with Workbench 3.1.4, Riptide running with a few rules and some pings
# turned away. Checks, in one boot:
#   - "Riptide POLICY REPORT" in a Shell: the denied pings, the shadowed
#     rule, the unused one;
#   - the MUI editor (MUI 3.8) started on the page reads the report (its
#     DEBUG log counts the lines) and shows it; Esc closes it;
#   - the GadTools editor the same.
# Screenshots of both stay in OUTDIR (report-mui.png, report-gt.png).
#
#   MUI_DIR=/path/to/MUI tests/amiga/run_fsuae_prefs_report.sh [BUILD] [OUTDIR]
#
# BUILD is an Amiga build directory (default build/amiga-gcc). Needs
# KS314_ROM and KS314_SYS (tests/amiga/ks314.sh), MUI_DIR, fs-uae, Xvfb
# (or DISPLAY), xdotool and Python PIL.
# SPDX-License-Identifier: GPL-2.0-only
set -u
here=$(cd "$(dirname "$0")" && pwd)
KS314_REPO=$(cd "$here/../.." && pwd)
. "$here/ks314.sh"
ks314_init
BUILD=${1:-$KS314_REPO/build/amiga-gcc}
for f in Riptide RiptidePrefs ping; do
	[ -f "$BUILD/$f" ] || { echo "SKIP: no $f in $BUILD"; exit 0; }
done
command -v xdotool >/dev/null 2>&1 || { echo "SKIP: xdotool not installed"; exit 0; }
[ -n "${MUI_DIR:-}" ] && [ -f "$MUI_DIR/Libs/muimaster.library" ] ||
	{ echo "SKIP: set MUI_DIR to the MUI drawer of MUI 3.8 (mui38usr.lha)"; exit 0; }
ptr="python3 $here/fsuae_pointer.py"
work=${2:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-report.XXXXXX")}
mkdir -p "$work"
work=$(cd "$work" && pwd)
sys=$work/sys
out=$sys/out

pkg=$work/pkg
mkdir -p "$pkg/C"
cp "$BUILD/Riptide" "$BUILD/ping" "$pkg/C/"
cp "$BUILD/RiptidePrefs" "$pkg/RiptidePrefs"
: >"$pkg/RiptidePrefs.info"
conf=$work/riptide.conf
printf '%s\n' "# Riptide configuration (report test)" "" \
	"interface eth0 device=uaenet.device unit=0 mtu=1500" \
	"ifconfig eth0 10.0.2.15/24 up" "hostname amiga" \
	'policy ipv4 out deny name="No ping" proto=icmp' \
	'policy ipv4 out deny name="Ping too" proto=icmp program=ping' \
	'policy ipv4 out allow name="Unused" program=nothing' >"$conf"
ks314_system "$sys" "$pkg" "$conf" || { echo "FAIL: cannot prepare the system"; exit 1; }
mkdir -p "$out"
ks314_hook "$sys" <<'EOF'
Lab waitrt
If NOT EXISTS ENV:Riptide/riptide.conf
  Wait 1
EndIf
C:Riptide STATUS >NIL:
If WARN
  Wait 1
  Skip waitrt BACK
EndIf
Wait 2
C:ping -c 3 10.0.2.2 >SYS:out/ping.txt
C:Riptide POLICY REPORT >SYS:out/report.txt
SYS:Prefs/RiptidePrefs PAGE=Report DEBUG=SYS:out/mui.log
SYS:Prefs/RiptidePrefs GADTOOLS PAGE=Report DEBUG=SYS:out/gt.log
Echo done >SYS:out/done
EOF
ks314_config "$work/test.fs-uae" "$sys"

xpid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || { echo "SKIP: no DISPLAY and no Xvfb"; exit 0; }
	Xvfb :${XDISP:-205} -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=:${XDISP:-205}
	export DISPLAY
	sleep 1
fi
SDL_AUDIODRIVER=dummy fs-uae "$work/test.fs-uae" >"$work/fs-uae.log" 2>&1 &
upid=$!
cleanup() {
	kill "$upid" 2>/dev/null && wait "$upid" 2>/dev/null
	[ -n "$xpid" ] && kill "$xpid" 2>/dev/null
}
trap cleanup EXIT

fails=0
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
ok() { echo "ok   $*"; }
waitlog() {
	# waitlog FILE TEXT SECS
	t=0
	while [ $t -lt "$3" ]; do
		[ -f "$1" ] && tr -d '\r' <"$1" | grep -qF -- "$2" && return 0
		sleep 1
		t=$((t + 1))
	done
	return 1
}
has() { tr -d '\r' <"$out/report.txt" | grep -qF -- "$1"; }

# the editors: open on the page, the report read, a screenshot, Esc
for ed in mui gt; do
	# both editors log "report: N lines" when the page has read it
	if ! waitlog "$out/$ed.log" "report:" 300; then
		fail "$ed: the page did not read the report"
		$ptr shot "$work/report-$ed.png" >/dev/null 2>&1
		break
	fi
	sleep 4
	$ptr stable 2 30 >/dev/null 2>&1
	$ptr shot "$work/report-$ed.png" >/dev/null 2>&1
	n=$(tr -d '\r' <"$out/$ed.log" | sed -n 's/.*report: \([0-9]*\) lines.*/\1/p' | tail -1)
	if tr -d '\r' <"$out/$ed.log" | grep -q 'none from Riptide'; then
		fail "$ed: no report from Riptide"
	elif [ "${n:-0}" -ge 20 ]; then
		ok "$ed: the page read the report ($n lines)"
	else
		fail "$ed: the report has ${n:-no} lines"
	fi
	xdotool key Escape
	sleep 3
done
waitlog "$out/done" done 60 || fail "the editors did not close (see report-*.png)"

if [ -f "$out/report.txt" ]; then
	has "Security report: firewall on, 3 rules, 0 zones" && ok "report: its head" || fail "report: no head"
	has "0 allowed, " && tr -d '\r' <"$out/report.txt" | grep -Eq ' [1-9][0-9]* denied' &&
		ok "report: the pings were denied" || fail "report: no denied pings"
	tr -d '\r' <"$out/report.txt" | grep -Eq '^ +1 No ping +deny +IPv4 out +[1-9][0-9]* #' &&
		ok "report: the rule with its hits and bar" || fail "report: rule 1 line"
	has 'programs: ping ' && ok "report: ping turned away most" || fail "report: programs line"
	has '! Rule 2 "Ping too" never matches:' && has 'rule 1 "No ping" takes it all.' &&
		ok "report: the shadowed rule" || fail "report: shadowed rule"
	has '- Not used yet: "Unused"' && ok "report: the unused rule" || fail "report: unused rule"
else
	fail "no report from the Shell"
fi
echo "$fails failures; files in $work"
[ $fails -eq 0 ]
