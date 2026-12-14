#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# run.sh - the Lisa's network card (build/lisa/riptide-lisacard) tested on a PC: a TAP interface
# of its own with the PC's end at 198.18.83.1 (a range kept for tests), the test's servers there
# (testpeer.py: DHCP, names, a telnet server, a plain service) and cardterm.py as the Lisa's
# terminal and host, working through card.script. 14 December 2026.
#
#   sh tests/lisa/run.sh [CARD]     exit 0 passed, 1 failed, 77 skipped (no TAP to be had: needs
#                                   Linux, /dev/net/tun and root)
here=$(cd "$(dirname "$0")" && pwd)
card=${1:-$here/../../build/lisa/riptide-lisacard}
tap=lisacard$$
tap=$(printf %s "$tap" | cut -c1-15)
work=${TMPDIR:-/tmp}/lisacard-test.$$
[ -x "$card" ] || { echo "run.sh: $card is not built (make -f Makefile.lisa host)"; exit 1; }
python3 "$here/tap.py" make "$tap" 198.18.83.1/24
r=$?
[ $r -eq 0 ] || { echo "run.sh: SKIPPED: no TAP interface could be made"; exit 77; }
mkdir -p "$work"
python3 "$here/testpeer.py" "$tap" 198.18.83.1 198.18.83.50 "$work/peer.log" 2> "$work/peer.err" &
peer=$!
finish() {
    kill "$peer" 2> /dev/null
    python3 "$here/tap.py" remove "$tap"
    rm -f "$work/peer.log" "$work/peer.err" "$work/card.log" "$work/screen.txt"
    rmdir "$work" 2> /dev/null
}
trap 'finish' EXIT
n=0
until grep -q ready "$work/peer.log" 2> /dev/null; do
    n=$((n + 1))
    [ $n -gt 50 ] && { echo "run.sh: FAILED: the test's servers did not start"; cat "$work/peer.err"; exit 1; }
    sleep 0.1
done
python3 "$here/cardterm.py" "$card" --tap "$tap" --mac 02:4c:49:53:41:01 --script "$here/card.script" \
    --log "$work/card.log" > "$work/screen.txt"
r=$?
failed=0
if [ $r -ne 0 ]; then
    echo "run.sh: FAILED: the terminal's script (the screen's last lines follow)"
    tail -n 12 "$work/screen.txt"
    echo "--- the card's log"; tail -n 5 "$work/card.log"
    failed=1
fi
# what the telnet server saw of the card's side
for want in 'dhcp discover' 'dhcp request' 'WILL 24' 'ttype DUMB' 'WILL 31' 'naws 80x24' 'DO 1' 'DO 3' 'WONT 39' \
            'line hello' 'plain abc' 'closed'; do
    grep -q "^$want\$" "$work/peer.log" || { echo "run.sh: FAILED: the servers did not see: $want"; failed=1; }
done
[ -s "$work/peer.err" ] && { echo "run.sh: the servers' errors:"; cat "$work/peer.err"; failed=1; }
if [ $failed -eq 0 ]; then
    echo "run.sh: passed ($(grep -c . "$here/card.script") script lines, $(grep -c . "$work/peer.log") server records)"
    exit 0
fi
exit 1
