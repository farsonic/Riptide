#!/bin/sh
# Riptide - the ARexx port on a real Kickstart 3.1.4 with Workbench 3.1.4:
# ARexx scripts (RexxMast, RX) talk to the running stack with ADDRESS
# RIPTIDE.
#
#   tests/amiga/run_fsuae_arexx.sh [BUILD] [OUTDIR]
#
# BUILD is an Amiga build directory with Riptide and RiptidePrefs (default
# build/amiga-gcc). Checks, in one boot:
#   - read-only by default: VERSION, STATUS, GETHOSTNAME, GETADDRESS, ONLINE,
#     AREXX, POLICY SESSIONS and SYSCTL answer in RESULT;
#   - changes are refused (RC 10, no RESULT, LASTERROR says why) and change
#     nothing: POLICY OFF, hostname, QUIT, AREXX ON;
#   - after "Riptide AREXX ON" in a Shell: hostname changes, POLICY works,
#     AREXX OFF is still refused (scripts can't change the setting);
#   - the Riptide command still works between the scripts;
#   - "Riptide AREXX OFF": even VERSION is refused;
#   - a long command and one with a line end are refused;
#   - examples/Riptide.rexx (in the package's Docs) runs.
# Needs KS314_ROM and KS314_SYS (tests/amiga/ks314.sh), fs-uae and Xvfb (or
# DISPLAY).
# SPDX-License-Identifier: GPL-2.0-only
set -u
here=$(cd "$(dirname "$0")" && pwd)
KS314_REPO=$(cd "$here/../.." && pwd)
. "$here/ks314.sh"
ks314_init
BUILD=${1:-$KS314_REPO/build/amiga-gcc}
[ -f "$BUILD/Riptide" ] || { echo "SKIP: no Riptide in $BUILD"; exit 0; }
[ -f "$KS314_SYS/Rexxc/RX" ] || { echo "SKIP: no ARexx in $KS314_SYS"; exit 0; }
work=${2:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-arexx.XXXXXX")}
mkdir -p "$work"
work=$(cd "$work" && pwd)
sys=$work/sys
out=$sys/out

pkg=$work/pkg
mkdir -p "$pkg/C"
cp "$BUILD/Riptide" "$pkg/C/"
cp "$BUILD/RiptidePrefs" "$pkg/RiptidePrefs" 2>/dev/null || : >"$pkg/RiptidePrefs"
: >"$pkg/RiptidePrefs.info"
ks314_system "$sys" "$pkg" || { echo "FAIL: cannot prepare the system"; exit 1; }
mkdir -p "$out"

cp "$KS314_REPO/examples/Riptide.rexx" "$sys/S/Riptide.rexx"
# one script: each line "name rc [result]" to SYS:out/rexx.log
cat >"$sys/S/rt-test.rexx" <<'EOF'
/* Riptide ARexx test */
OPTIONS RESULTS
PARSE ARG phase
IF ~Open(log, 'SYS:out/rexx-'phase'.log', 'W') THEN EXIT 20
ADDRESS RIPTIDE
SELECT
  WHEN phase = 'ro' THEN DO
    CALL try 'VERSION'
    CALL try 'GETHOSTNAME'
    CALL try 'GETADDRESS'
    CALL try 'GETADDRESS eth0'
    CALL try 'GETADDRESS nosuch0'
    CALL try 'ONLINE'
    CALL try 'AREXX'
    CALL try 'SYSCTL kern.hostname'
    CALL try 'POLICY SESSIONS'
    CALL try 'STATUS'
    CALL try 'POLICY OFF'
    CALL try 'LASTERROR'
    CALL try 'hostname evil'
    CALL try 'GETHOSTNAME'
    CALL try 'AREXX ON'
    CALL try 'QUIT'
    CALL try 'POLICY' || '0a'x || 'POLICY OFF'
    CALL try Copies('x', 600)
    CALL try 'LASTERROR'
    CALL try 'POLICY OFF'
    CALL try 'LASTERROR'
  END
  WHEN phase = 'on' THEN DO
    CALL try 'AREXX'
    CALL try 'hostname rexxed'
    CALL try 'GETHOSTNAME'
    CALL try 'policy ipv4 in default drop'
    CALL try 'POLICY'
    CALL try 'policy flush'
    CALL try 'AREXX OFF'
    CALL try 'ifconfig nosuch0 up'
    CALL try 'LASTERROR'
  END
  OTHERWISE DO
    CALL try 'VERSION'
  END
END
CALL Close(log)
EXIT 0

try:
  PARSE ARG c
  DROP RESULT
  ADDRESS RIPTIDE c
  r = rc
  IF Symbol('RESULT') = 'VAR' THEN res = Translate(RESULT, '  ', '0a0d'x)
  ELSE res = '<none>'
  c = Translate(c, '~', '0a'x)
  IF Length(c) > 30 THEN c = Left(c, 30)
  CALL WriteLn(log, c '|' r '|' res)
  RETURN
EOF
ks314_hook "$sys" <<'EOF'
Run >NIL: SYS:System/RexxMast
Lab waitrt
SYS:Rexxc/WaitForPort RIPTIDE
If WARN
  Skip waitrt BACK
EndIf
Wait 3
SYS:Rexxc/RX SYS:S/rt-test.rexx ro
C:Riptide AREXX >SYS:out/mode1
C:Riptide AREXX ON >SYS:out/cli-on
SYS:Rexxc/RX SYS:S/rt-test.rexx on
C:Riptide STATUS >SYS:out/status
SYS:Rexxc/RX SYS:S/Riptide.rexx sessions >SYS:out/example
C:Riptide AREXX OFF >NIL:
SYS:Rexxc/RX SYS:S/rt-test.rexx off
Echo done >SYS:out/done
EOF
ks314_config "$work/test.fs-uae" "$sys"

xpid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || { echo "SKIP: no DISPLAY and no Xvfb"; exit 0; }
	Xvfb :${XDISP:-204} -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=:${XDISP:-204}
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

t=0
while [ ! -f "$out/done" ] && [ $t -lt 300 ]; do
	sleep 2
	t=$((t + 2))
done
python3 "$here/fsuae_pointer.py" shot "$work/last.png" >/dev/null 2>&1
fails=0
[ -f "$out/done" ] || { echo "FAIL: the scripts didn't finish (see $work/last.png)"; exit 1; }

# expect LOG COMMAND RC RESULT-PATTERN (grep -E on the result column)
expect() {
	# the Nth line for COMMAND (N: EXPECT_NTH, default 1)
	line=$(tr -d '\r' <"$out/rexx-$1.log" | awk -F' [|] ' -v c="$2" -v n="${EXPECT_NTH:-1}" '$1 == c && ++seen == n { print; exit }')
	rc=$(printf '%s' "$line" | awk -F' [|] ' '{ print $2 }')
	res=$(printf '%s' "$line" | awk -F' [|] ' '{ print $3 }' | sed 's/ *$//')
	if [ -z "$line" ]; then
		echo "FAIL $1: $2: no line"; fails=$((fails + 1))
	elif [ "$rc" != "$3" ] || ! printf '%s\n' "$res" | grep -Eq -- "$4"; then
		echo "FAIL $1: $2: rc $rc result '$res' (wanted rc $3, /$4/)"; fails=$((fails + 1))
	else
		echo "ok   $1: $2 -> $3 $(printf '%s' "$res" | cut -c1-50)"
	fi
}
expect ro VERSION 0 '^Riptide [0-9.]+ \('
expect ro GETHOSTNAME 0 '^amiga$'
expect ro GETADDRESS 0 '^10\.0\.2\.15$'
expect ro "GETADDRESS eth0" 0 '^10\.0\.2\.15$'
expect ro "GETADDRESS nosuch0" 10 '^<none>$'
expect ro ONLINE 0 '^[01]$'
expect ro AREXX 0 '^readonly$'
expect ro "SYSCTL kern.hostname" 0 'amiga'
expect ro "POLICY SESSIONS" 0 '.'
expect ro STATUS 0 'Riptide [0-9.]+, host amiga'
expect ro "POLICY OFF" 10 '^<none>$'
expect ro "hostname evil" 10 '^<none>$'
expect ro "AREXX ON" 10 '^<none>$'
expect ro QUIT 10 '^<none>$'
expect ro "POLICY~POLICY OFF" 10 '^<none>$'
expect ro "$(printf 'x%.0s' $(seq 1 30))" 10 '^<none>$'
expect ro LASTERROR 0 'read only'
EXPECT_NTH=2 expect ro LASTERROR 0 'too long'
EXPECT_NTH=3 expect ro LASTERROR 0 'read only'
EXPECT_NTH=2 expect ro GETHOSTNAME 0 '^amiga$'
tr -d '\r' <"$out/mode1" | grep -q readonly && echo "ok   Riptide AREXX says readonly" ||
	{ echo "FAIL Riptide AREXX: $(cat "$out/mode1")"; fails=$((fails + 1)); }
expect on AREXX 0 '^on$'
expect on "hostname rexxed" 0 '^$'
expect on GETHOSTNAME 0 '^rexxed$'
expect on "policy ipv4 in default drop" 0 '^$'
expect on POLICY 0 'default drop'
expect on "policy flush" 0 '^$'
expect on "AREXX OFF" 10 '^<none>$'
expect on "ifconfig nosuch0 up" 10 '^<none>$'
expect on LASTERROR 0 'nosuch0'
tr -d '\r' <"$out/status" | grep -q 'eth0' && echo "ok   Riptide STATUS still works" ||
	{ echo "FAIL Riptide STATUS: $(head -3 "$out/status")"; fails=$((fails + 1)); }
for want in '^Riptide [0-9.]+ \(' '^Host name: rexxed' '^IPv4: +10\.0\.2\.15' '^Online: ' '^Firewall: +policy: on' '^sessions: '; do
	tr -d '\r' <"$out/example" | grep -Eq "$want" && echo "ok   examples/Riptide.rexx: /$want/" ||
		{ echo "FAIL examples/Riptide.rexx: no /$want/"; fails=$((fails + 1)); }
done
expect off VERSION 10 '^<none>$'
echo "$fails failures (files in $work)"
[ $fails -eq 0 ]
