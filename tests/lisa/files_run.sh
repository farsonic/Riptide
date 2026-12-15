#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# files_run.sh - the Lisa's network card built with Lagoon (make -f Makefile.lisa host LAGOON=DIR),
# tested on a PC as the Lisa's Lagoon tool uses it (15 December 2026): a TAP interface with the PC's
# end at 192.168.78.1 (the address range Lagoon's private Samba lets in), testpeer.py's DHCP for the
# card, Lagoon's private smbd (its tests/servers/smb/start.sh) on port 4459, and filesterm.py as the
# tool: a share opened with a name and password, its rows, a file copied to "the Lisa" as text, one
# copied back, a larger one as it is.
#
#   sh tests/lisa/files_run.sh LAGOON_DIR [CARD]   exit 0 passed, 1 failed, 77 skipped (no TAP, no
#                                                 smbd, or not root)
here=$(cd "$(dirname "$0")" && pwd)
lagoon=${1:?usage: files_run.sh LAGOON_DIR [CARD]}
card=${2:-$here/../../build/lisa/riptide-lisacard}
tap=lisafs$$
tap=$(printf %s "$tap" | cut -c1-15)
work=${TMPDIR:-/tmp}/lisafiles-test.$$
port=4459
[ -x "$card" ] || { echo "files_run.sh: $card is not built (make -f Makefile.lisa host LAGOON=...)"; exit 1; }
# Samba names its sockets inside the directory (lock/msg.sock/PID): a long TMPDIR makes smbd stop
# with "File name too long", so say so instead of skipping quietly.
[ ${#work} -le 60 ] || { echo "files_run.sh: TMPDIR is too long for Samba's socket names ($work); use a shorter one"; exit 1; }
mkdir -p "$work"
sh "$lagoon/tests/servers/smb/start.sh" "$work/smb" $port any > "$work/smb.out" 2>&1
r=$?
[ $r -eq 0 ] || { echo "files_run.sh: SKIPPED: no Samba ($(cat "$work/smb.out"))"; exit 77; }
python3 "$here/tap.py" make "$tap" 192.168.78.1/24
r=$?
[ $r -eq 0 ] || { echo "files_run.sh: SKIPPED: no TAP interface could be made"; sh "$lagoon/tests/servers/smb/stop.sh" "$work/smb"; exit 77; }
python3 "$here/testpeer.py" "$tap" 192.168.78.1 192.168.78.50 "$work/peer.log" 2> "$work/peer.err" &
peer=$!
finish() {
    kill "$peer" 2> /dev/null
    python3 "$here/tap.py" remove "$tap"
    sh "$lagoon/tests/servers/smb/stop.sh" "$work/smb" > /dev/null 2>&1
}
trap 'finish' EXIT
mkdir -p "$work/smb/plain/Sub"
printf 'From the PC.\n  caf\303\251\n\n' > "$work/smb/plain/hello.txt"
chmod -R a+rwX "$work/smb/plain"
python3 "$here/filesterm.py" "$card" --tap "$tap" --mac 02:4c:49:53:41:02 --log "$work/card.log" \
    --url "smb://192.168.78.1:$port/plain" --user lagoon --password lagoon-test-pw --dir "$work/smb/plain"
r=$?
[ $r -eq 0 ] || { echo "--- the card's log"; tail -n 20 "$work/card.log"; }
exit $r
