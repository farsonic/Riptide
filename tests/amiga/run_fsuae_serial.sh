#!/bin/sh
# Riptide - PPP, SLIP and CSLIP over the A1200's serial port on FS-UAE with
# Kickstart 3.1.4 (its serial.device), against a peer program on a host
# pty that FS-UAE uses as the Amiga's serial port.
# Checks: the link comes up (PPP: address, peer, MTU 1400 and name servers
# from the peer), ping, a 1300 byte ping, a 200000 byte upload, a 16000
# byte echo that comes back the same, a 100000 byte download that is
# right, VJ in use on CSLIP; prints the peer's timings and TCP's resends.
#
#   SERIAL_PEER=path/to/peer tests/amiga/run_fsuae_serial.sh [BUILDDIR] [ppp|slip|cslip] [FLOW] [TIMEOUT]
#
# SERIAL_PEER is not in Riptide (the one used was built locally from lwIP
# and Linux's slhc). It is run as "peer PROTO LINK LOG SECONDS": make a
# pty, symlink it at LINK, stop on SIGTERM. It is 10.77.0.1 and the Amiga
# 10.77.0.2; for PPP it gives the Amiga its address, MTU 1400 and name
# servers 1.1.1.1 and 1.0.0.1, with no login (as the ESP32 bridges do).
# TCP 5001 takes data, 7 echoes, 5002 sends 100000 bytes of i % 251. In LOG:
# "sink done: N bytes", and "line: ... vj in C/U" (frames that came
# compressed / uncompressed) when it stops.
# FSUAE_PCAP: the fs-uae to run (any FS-UAE 3.x will do here).
# KICKSTART_ROM: a Kickstart 3.1.4 for the A1200; WB_DIR: an installed
# Workbench 3.1.4 for its Devs/serial.device (neither shipped).
# FLOW: none (default) or xonxoff, as the THEA1200's MiamiDX setting.
# Headless: starts Xvfb on :${XDISP:-96} when DISPLAY is not set.
# SPDX-License-Identifier: GPL-2.0-only
set -u
BUILD=${1:-build/amiga-gcc}
PROTO=${2:-ppp}
FLOW=${3:-none}
TIMEOUT=${4:-420}
KICKSTART_ROM=${KICKSTART_ROM:-/root/amiga-os314/rom/kick.a1200.46.143}
# Kickstart 3.1.4 has no serial.device in ROM: it is on the Workbench disk
WB_DIR=${WB_DIR:-/root/amiga-os314/system}
[ -n "${FSUAE_PCAP:-}" ] && [ -x "$FSUAE_PCAP" ] || { echo "SKIP: set FSUAE_PCAP to an fs-uae"; exit 0; }
[ -n "${SERIAL_PEER:-}" ] && [ -x "$SERIAL_PEER" ] || { echo "SKIP: set SERIAL_PEER (see the top of this script)"; exit 0; }
[ -f "$KICKSTART_ROM" ] || { echo "SKIP: no Kickstart 3.1.4 at $KICKSTART_ROM"; exit 0; }
[ -f "$WB_DIR/Devs/serial.device" ] || { echo "SKIP: no Devs/serial.device in WB_DIR ($WB_DIR)"; exit 0; }
for f in Riptide rtcheck ping nc ifconfig netstat ip; do
	[ -f "$BUILD/$f" ] || { echo "SKIP: $BUILD/$f not built"; exit 0; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/riptide-serial.XXXXXX")
dh0=$work/dh0
mkdir -p "$dh0/C" "$dh0/S" "$dh0/out" "$dh0/T" "$dh0/Devs"
cp "$WB_DIR/Devs/serial.device" "$dh0/Devs/"
for f in Riptide rtcheck ping nc ifconfig netstat ip; do cp "$BUILD/$f" "$dh0/C/"; done
python3 -I -c "import sys; open(sys.argv[1],'wb').write(bytes((i*7+3)&255 for i in range(200000))); open(sys.argv[2],'wb').write(bytes((i*13+1)&255 for i in range(16000)))" \
	"$dh0/T/up" "$dh0/T/echo"
case $PROTO in
ppp)   IFLINE="interface ppp0 serial=serial.device unit=0 baud=115200 protocol=ppp flow=$FLOW" ;;
slip)  IFLINE="interface sl0 serial=serial.device unit=0 baud=115200 protocol=slip flow=$FLOW address=10.77.0.2 peer=10.77.0.1" ;;
cslip) IFLINE="interface sl0 serial=serial.device unit=0 baud=115200 protocol=cslip flow=$FLOW address=10.77.0.2 peer=10.77.0.1" ;;
*) echo "protocol is ppp, slip or cslip"; exit 2 ;;
esac
IF=${IFLINE#interface }
IF=${IF%% *}
cat > "$dh0/S/riptide.conf" <<CONF
hostname serial-test
loglevel 3
$IFLINE
ipv6 off
CONF
# the link needs a moment: ping waits for it
cat > "$dh0/S/Startup-Sequence" <<SEQ
FailAt 30
Assign DEVS: DH0:Devs
Path DH0:C ADD
DH0:C/rtcheck START="DH0:C/Riptide >DH0:out/riptide.log CONFIG=DH0:S/riptide.conf" NOCHECK >DH0:out/start
Wait 3
DH0:C/ping -c 3 -W 10 10.77.0.1 >DH0:out/ping
DH0:C/ifconfig $IF >DH0:out/ifconfig
DH0:C/netstat -r >DH0:out/routes
DH0:C/ip dns show >DH0:out/dns
DH0:C/nc -w 60 10.77.0.1 5001 <DH0:T/up >DH0:out/up
DH0:C/nc -w 60 10.77.0.1 7 <DH0:T/echo >DH0:out/echo
DH0:C/nc -w 60 10.77.0.1 5002 <NIL: >DH0:out/down
DH0:C/Riptide STATUS >DH0:out/status
DH0:C/netstat -s -p tcp >DH0:out/tcpstats
DH0:C/ping -c 2 -s 1300 10.77.0.1 >DH0:out/ping_big
Echo done >DH0:out/zz_done
SEQ
cat > "$work/test.fs-uae" <<CFG
[fs-uae]
amiga_model = A1200
kickstart_file = $KICKSTART_ROM
fast_memory = 8192
hard_drive_0 = $dh0
hard_drive_0_label = DH0
sound_card = none
floppy_drive_count = 0
automatic_input_grab = 0
video_sync = off
serial_port = $work/tty
base_dir = $work/fsuae
CFG

xpid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || { echo "SKIP: no DISPLAY and no Xvfb"; exit 0; }
	Xvfb :${XDISP:-96} -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=:${XDISP:-96}
	export DISPLAY
	sleep 1
fi
"$SERIAL_PEER" "$PROTO" "$work/tty" "$work/peer.log" "$TIMEOUT" >"$work/peer.err" 2>&1 &
ppid=$!
t=0
while [ ! -e "$work/tty" ] && [ $t -lt 50 ]; do sleep 0.1; t=$((t + 1)); done
SDL_AUDIODRIVER=dummy "$FSUAE_PCAP" "$work/test.fs-uae" >"$work/fs-uae.log" 2>&1 &
upid=$!
t=0
while [ $t -lt "$TIMEOUT" ] && [ ! -f "$dh0/out/zz_done" ]; do
	kill -0 $upid 2>/dev/null || break
	sleep 1
	t=$((t + 1))
done
sleep 2
kill $upid $ppid 2>/dev/null
wait $upid $ppid 2>/dev/null
[ -n "$xpid" ] && kill "$xpid" 2>/dev/null

fails=0
out() { tr -d '\r' < "$dh0/out/$1" 2>/dev/null; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
expect() {
	n=$1; shift
	for re in "$@"; do
		out "$n" | grep -Eq -- "$re" || fail "$n: no line matches /$re/"
	done
}
[ -f "$dh0/out/zz_done" ] || fail "the Startup-Sequence did not finish"
expect ping "3 (packets )?received|3 received"
expect ifconfig "10\.77\.0\.2" "10\.77\.0\.1"
expect routes "default|0\.0\.0\.0.*10\.77\.0\.1"
if [ "$PROTO" = ppp ]; then
	expect ifconfig "mtu 1400"
	expect dns "1\.1\.1\.1"
	expect riptide.log "ppp: $IF: up"
fi
expect ping_big "2 (packets )?received|2 received"
cmp -s "$dh0/out/echo" "$dh0/T/echo" || fail "echo: what came back differs ($(wc -c <"$dh0/out/echo" 2>/dev/null) bytes)"
python3 -I -c "import sys; d=open(sys.argv[1],'rb').read(); sys.exit(0 if d==bytes(i%251 for i in range(100000)) else 1)" "$dh0/out/down" ||
	fail "download: $(wc -c <"$dh0/out/down" 2>/dev/null) bytes, not the 100000 sent"
grep -q "sink done: 200000 bytes" "$work/peer.log" || fail "upload: the peer did not get 200000 bytes"
if [ "$PROTO" = cslip ] || [ -n "${PEER_VJ:-}" ]; then
	grep -Eq "vj in [1-9][0-9]+/" "$work/peer.log" || [ "$PROTO" = ppp ] || fail "CSLIP: the peer saw no compressed frames"
	expect status "CSLIP|VJ"
fi
echo "--- peer"
grep -E "done|acked|status|line:|slhc" "$work/peer.log"
echo "--- Riptide STATUS ($IF)"
out status | grep -i "serial" | head -3
out tcpstats | grep -Ei "retransmit|out of order|duplicate|bad" | head -8
if [ $fails -eq 0 ]; then
	echo "ALL OK ($PROTO, flow $FLOW)"
	rm -rf "$work"
else
	echo "$fails failures; output kept in $work"
	echo "--- riptide.log"; out riptide.log | tail -25
fi
[ $fails -eq 0 ]
