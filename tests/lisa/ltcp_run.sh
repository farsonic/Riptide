#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# ltcp_run.sh - LisaTCP's provider on the Lisa's network card (build/lisa/riptide-lisacard), tested on a
# PC through the exchange alone (15 December 2026): the codec's test against docs/LISATCP.md, then a TAP
# interface of its own with the PC's end at 198.18.84.1 (a range kept for tests), testpeer.py's servers
# there (DHCP, names, TCP and UDP echo) and ltcpterm.py as a Lisa program, through a version-3 block.
#
#   sh tests/lisa/ltcp_run.sh [CARD [CLIENTS]]   exit 0 passed, 1 failed, 77 skipped (no TAP to be
#                                     had: needs Linux, /dev/net/tun and root); CLIENTS the provider's
#                                     clients (8; 4 in the Lisa's own 68000, tests/lisa/n68_run.sh)
here=$(cd "$(dirname "$0")" && pwd)
top=$here/../..
card=${1:-$top/build/lisa/riptide-lisacard}
clients=${2:-8}
tap=lisaltcp$$
tap=$(printf %s "$tap" | cut -c1-15)
work=${TMPDIR:-/tmp}/lisaltcp-test.$$
cc=${HOSTCC:-cc}
[ -x "$card" ] || { echo "ltcp_run.sh: $card is not built (make -f Makefile.lisa host)"; exit 1; }
mkdir -p "$work"
$cc -std=gnu99 -Wall -Wextra -Wno-unused-parameter -I"$top/include/rt" -I"$top/src/lisa" -o "$work/t_ltcp" \
    "$here/t_ltcp.c" "$top/src/lisa/ltcp.c" || { echo "ltcp_run.sh: FAILED: t_ltcp did not build"; exit 1; }
"$work/t_ltcp" "$top/docs/LISATCP.md" || { echo "ltcp_run.sh: FAILED: the codec against the document"; exit 1; }
rm -f "$work/t_ltcp"
python3 "$here/tap.py" make "$tap" 198.18.84.1/24
r=$?
[ $r -eq 0 ] || { echo "ltcp_run.sh: SKIPPED: no TAP interface could be made"; rmdir "$work"; exit 77; }
python3 "$here/testpeer.py" "$tap" 198.18.84.1 198.18.84.50 "$work/peer.log" 2> "$work/peer.err" &
peer=$!
finish() {
    kill "$peer" 2> /dev/null
    python3 "$here/tap.py" remove "$tap"
    rm -f "$work/peer.log" "$work/peer.err" "$work/card.log"
    rmdir "$work" 2> /dev/null
}
trap 'finish' EXIT
n=0
until grep -q ready "$work/peer.log" 2> /dev/null; do
    n=$((n + 1))
    [ $n -gt 50 ] && { echo "ltcp_run.sh: FAILED: the test's servers did not start"; cat "$work/peer.err"; exit 1; }
    sleep 0.1
done
python3 "$here/ltcpterm.py" "$card" --tap "$tap" --mac 02:4c:49:53:41:03 --log "$work/card.log" \
    --peer 198.18.84.1 --me 198.18.84.50 --peer-log "$work/peer.log" --clients "$clients"
r=$?
if [ $r -ne 0 ]; then
    echo "--- the card's log"; tail -n 10 "$work/card.log"
    echo "--- the servers' log"; tail -n 10 "$work/peer.log"
fi
[ -s "$work/peer.err" ] && { echo "ltcp_run.sh: the servers' errors:"; cat "$work/peer.err"; r=1; }
exit $r
