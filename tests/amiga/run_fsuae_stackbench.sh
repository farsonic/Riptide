#!/bin/sh
# Riptide - the stack comparison kit (tools/stackbench) from end to end on
# FS-UAE: make-kit.sh builds a kit for uaenet.device unit 2 (bridged to a
# veth pair, as in run_fsuae_speedcmp.sh), the first boot runs the kit's
# Install as a user would, then the Amiga reboots once per stack and
# stackbench-peer.py on the host collects the results and writes the
# report. Passes when every stack's speed and stackprobe results came back
# and the run uninstalled itself.
#
#   FSUAE_PCAP=path/to/fs-uae KICKSTART_ROM=... WB_DIR=... [ROADSHOW=archive] \
#     tests/amiga/run_fsuae_stackbench.sh [OUTDIR]
#
#   ROADSHOW  your Roadshow archive (the demo will do); without it the kit
#             runs Riptide and AmiTCP 3.0b2 (fetched from Aminet)
#   STACKS    make-kit.sh's --stacks (default: its own choice). miami runs
#             without Setup-Miami here, so the check is that its boot moves
#             straight on and the report says it was not set up
#   TIMEOUT   seconds for the whole run (2400)
# Needs root (veth), python3, Xvfb when DISPLAY is not set.
# SPDX-License-Identifier: GPL-2.0-only
set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
[ -n "${FSUAE_PCAP:-}" ] && [ -x "$FSUAE_PCAP" ] || { echo "SKIP: set FSUAE_PCAP to a patched fs-uae (tools/fs-uae)"; exit 0; }
[ -n "${KICKSTART_ROM:-}" ] && [ -f "$KICKSTART_ROM" ] && [ -n "${WB_DIR:-}" ] && [ -d "$WB_DIR" ] ||
	{ echo "SKIP: KICKSTART_ROM and WB_DIR (an installed Workbench) are needed"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root (veth)"; exit 0; }
TIMEOUT=${TIMEOUT:-2400}
SC_IF=rtsb0
SC_PEER=rtsb1
work=${1:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-stackbench.XXXXXX")}
mkdir -p "$work"
set -- --device uaenet.device --unit 2 --address 192.168.83.2 --peer 192.168.83.1 --repeat 2 \
	--machine "FS-UAE A1200 (68020), Kickstart 3.1.4"
[ -n "${ROADSHOW:-}" ] && set -- "$@" --roadshow "$ROADSHOW"
[ -n "${STACKS:-}" ] && set -- "$@" --stacks "$STACKS"
"$top/tools/stackbench/make-kit.sh" "$@" "$work/kit" || { echo "FAIL: make-kit.sh"; exit 1; }
stacks=$(cat "$work/kit/StackBench/stacks.list")
sys=$work/System
wk=$work/Work
rm -rf "$sys" "$wk"
cp -R "$WB_DIR" "$sys"
mkdir -p "$wk" "$sys/S"
cp -R "$work/kit/StackBench" "$work/kit/StackBench.info" "$wk/"
# the first boot: what double-clicking Install does
cat >> "$sys/S/User-Startup" <<'EOF'
If NOT EXISTS SYS:sb-first
  Echo >SYS:sb-first first
  CD Work:StackBench
  bin/stackbench INSTALL REBOOT
EndIf
EOF
cat > "$work/test.fs-uae" <<CFG
[fs-uae]
amiga_model = A1200
kickstart_file = $KICKSTART_ROM
fast_memory = 8192
hard_drive_0 = $sys
hard_drive_0_label = System
hard_drive_1 = $wk
hard_drive_1_label = Work
sound_card = none
floppy_drive_count = 0
automatic_input_grab = 0
video_sync = off
uae_sana2 = true
uaenet_pcap = $SC_IF
base_dir = $work/fsuae
CFG
ip link del "$SC_IF" 2>/dev/null
ip link add "$SC_IF" type veth peer name "$SC_PEER" || { echo "SKIP: cannot create a veth pair"; exit 0; }
xpid= ppid= upid=
cleanup() {
	[ -n "$upid" ] && kill "$upid" 2>/dev/null
	[ -n "$ppid" ] && kill "$ppid" 2>/dev/null
	[ -n "$xpid" ] && kill "$xpid" 2>/dev/null
	ip link del "$SC_IF" 2>/dev/null
}
trap cleanup EXIT
ip link set "$SC_IF" up
ip link set "$SC_PEER" up
ip addr add 192.168.83.1/24 dev "$SC_PEER"
if command -v ethtool >/dev/null 2>&1; then
	for d in "$SC_IF" "$SC_PEER"; do ethtool -K "$d" tso off gso off gro off tx off rx off >/dev/null 2>&1; done
fi
if [ -z "${DISPLAY:-}" ]; then
	Xvfb ":${XDISP:-243}" -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=":${XDISP:-243}"
	export DISPLAY
	sleep 1
fi
python3 -I "$work/kit/StackBench-PC/stackbench-peer.py" --bind 192.168.83.1 --out "$work/results" >"$work/peer.log" 2>&1 &
ppid=$!
sleep 1
SDL_AUDIODRIVER=dummy "$FSUAE_PCAP" "$work/test.fs-uae" >"$work/fs-uae.log" 2>&1 &
upid=$!
t=0
while [ $t -lt "$TIMEOUT" ]; do
	kill -0 $ppid 2>/dev/null || break       # the peer ends after the report
	kill -0 $upid 2>/dev/null || break
	sleep 5
	t=$((t + 5))
done
[ $t -ge "$TIMEOUT" ] && { echo "WARN: no end after $TIMEOUT s"; kill -INT $ppid 2>/dev/null; sleep 3; }
# the last boot: the kit uninstalls itself
t=0
while [ $t -lt 180 ] && grep -q 'BEGIN StackBench' "$sys/S/User-Startup"; do sleep 5; t=$((t + 5)); done
sleep 5
kill $upid 2>/dev/null
wait $upid 2>/dev/null
upid=
cat "$work/peer.log" | grep -v ' got \| download \| upload '
fail=0
for s in $stacks; do
	if [ $s = miami ] && [ ! -f "$work/kit/StackBench/stacks/miami/MiamiInit.config" ]; then
		grep -q 'Nothing came back from miami: not set up' "$work/results/REPORT.md" ||
			{ echo "FAIL: miami: the report does not say it was not set up"; fail=1; }
		continue
	fi
	j=$work/results/$s/speed.json
	if ! python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); sys.exit(0 if r["download_kbs"] and r["upload_kbs"] and r["udp_received"] else 1)' "$j" 2>/dev/null; then
		echo "FAIL: $s: no speed results"; fail=1
	fi
	[ -s "$work/results/$s/stackprobe.json" ] || { echo "FAIL: $s: no stackprobe report"; fail=1; }
done
[ -s "$work/results/REPORT.md" ] || { echo "FAIL: no REPORT.md"; fail=1; }
grep -q 'BEGIN StackBench' "$sys/S/User-Startup" && { echo "FAIL: the kit did not uninstall itself"; fail=1; }
[ -e "$sys/Prefs/Env-Archive/StackBench/step" ] && { echo "FAIL: ENVARC:StackBench/step left behind"; fail=1; }
if [ $fail = 0 ]; then
	echo "run_fsuae_stackbench: PASSED ($work/results/REPORT.md)"
	exit 0
fi
echo "run_fsuae_stackbench: FAILED (files in $work)"
exit 1
