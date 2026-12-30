#!/bin/sh
# Riptide - rtupdate on a real Kickstart 3.1.4 with Workbench 3.1.4: the
# release checks and the LHA reader running on a 68020, from both
# compilers.
#
#   tests/amiga/run_fsuae_rtupdate.sh [ARCHIVE] [OUTDIR]
#
# ARCHIVE is a Riptide .lha (default build/riptide-<newest>.lha). The
# test signs its SHA256SUMS with RFC 8032's test key, which the
# rtupdate-testkey builds (gcc: build/amiga-gcc, vbcc: build/amiga) trust,
# and checks, for each:
#   - a good release: signature and checksum good, unpacked (NOINSTALL)
#     into RAM: byte-identical to what lhasa unpacks;
#   - an archive with one byte changed: refused, nothing unpacked;
#   - SHA256SUMS changed after signing: refused;
#   - no signature file: refused;
# and that the packaged rtupdate (no release key yet) refuses without
# NOSIG, and that rtupdate CHECK says where to download.
# The Installer hand-off is not run (Workbench 3.1.4 has no Installer;
# tests/amiga/run_fsuae_installer.sh covers the installer).
# Needs KS314_ROM and KS314_SYS (tests/amiga/ks314.sh), fs-uae, Xvfb (or
# DISPLAY), lhasa (lha) and Python with "cryptography".
# SPDX-License-Identifier: GPL-2.0-only
set -u
here=$(cd "$(dirname "$0")" && pwd)
KS314_REPO=$(cd "$here/../.." && pwd)
. "$here/ks314.sh"
ks314_init
ARC=${1:-$(ls -t "$KS314_REPO"/build/riptide-*.lha 2>/dev/null | head -1)}
[ -f "$ARC" ] || { echo "SKIP: no Riptide archive (make -f Makefile.amiga TOOLCHAIN=gcc package)"; exit 0; }
ARC=$(cd "$(dirname "$ARC")" && pwd)/$(basename "$ARC")
G=$KS314_REPO/build/amiga-gcc
V=$KS314_REPO/build/amiga
for f in "$G/rtupdate" "$G/rtupdate-testkey" "$V/rtupdate-testkey" "$G/Riptide"; do
	[ -f "$f" ] || { echo "SKIP: no $f"; exit 0; }
done
command -v lha >/dev/null 2>&1 || { echo "SKIP: no lha (lhasa)"; exit 0; }
python3 -c 'import cryptography' 2>/dev/null || { echo "SKIP: Python cryptography missing"; exit 0; }
work=${2:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-rtupdate.XXXXXX")}
mkdir -p "$work"
work=$(cd "$work" && pwd)
sys=$work/sys
out=$sys/out
name=$(basename "$ARC")

pkg=$work/pkg
mkdir -p "$pkg/C"
cp "$G/Riptide" "$G/rtupdate" "$pkg/C/"
cp "$G/rtupdate-testkey" "$pkg/C/rtupdate-tk-gcc"
cp "$V/rtupdate-testkey" "$pkg/C/rtupdate-tk-vbcc"
: >"$pkg/RiptidePrefs"
: >"$pkg/RiptidePrefs.info"
ks314_system "$sys" "$pkg" || { echo "FAIL: cannot prepare the system"; exit 1; }
mkdir -p "$out"

# the releases: good, a changed archive, changed sums, no signature
sign() {
	python3 - "$1/SHA256SUMS" "$1/SHA256SUMS.sig" <<'EOF'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))  # RFC 8032 7.1 test 1
open(sys.argv[2], "wb").write(k.sign(open(sys.argv[1], "rb").read()))
EOF
}
for d in good badarc badsums nosig; do
	mkdir -p "$sys/rel/$d"
	cp "$ARC" "$sys/rel/$d/$name"
	(cd "$sys/rel/$d" && sha256sum "$name" >SHA256SUMS)
	sign "$sys/rel/$d"
done
python3 - "$sys/rel/badarc/$name" <<'EOF'
import sys
p = sys.argv[1]; d = bytearray(open(p, "rb").read()); d[len(d) // 2] ^= 0x40; open(p, "wb").write(d)
EOF
echo "# and one more line" >>"$sys/rel/badsums/SHA256SUMS"
rm "$sys/rel/nosig/SHA256SUMS.sig"

ks314_hook "$sys" <<EOF
Wait 3
C:rtupdate CHECK >SYS:out/check.txt
C:rtupdate FILE=SYS:rel/good/$name CHECKONLY >SYS:out/nokey.txt
Echo "rc \$RC" >>SYS:out/nokey.txt
C:rtupdate FILE=SYS:rel/good/$name CHECKONLY NOSIG >SYS:out/nosigopt.txt
Echo "rc \$RC" >>SYS:out/nosigopt.txt
Lab next
EOF
for c in gcc vbcc; do
	cat >>"$sys/ks314-hook" <<EOF
C:rtupdate-tk-$c FILE=SYS:rel/good/$name NOINSTALL TO=RAM:u-$c >SYS:out/$c-good.txt
Echo "rc \$RC" >>SYS:out/$c-good.txt
C:rtupdate-tk-$c FILE=SYS:rel/badarc/$name NOINSTALL TO=RAM:b-$c >SYS:out/$c-badarc.txt
Echo "rc \$RC" >>SYS:out/$c-badarc.txt
Date >SYS:out/$c-t0.txt
C:rtupdate-tk-$c FILE=SYS:rel/badsums/$name CHECKONLY >SYS:out/$c-badsums.txt
Echo "rc \$RC" >>SYS:out/$c-badsums.txt
Date >SYS:out/$c-t1.txt
C:rtupdate-tk-$c FILE=SYS:rel/nosig/$name CHECKONLY >SYS:out/$c-nosig.txt
Echo "rc \$RC" >>SYS:out/$c-nosig.txt
Copy RAM:u-$c SYS:out/u-$c ALL QUIET
If EXISTS RAM:b-$c/Riptide/C/Riptide
  Echo "unpacked" >SYS:out/$c-badarc-files.txt
EndIf
EOF
done
echo "Echo done >SYS:out/done" >>"$sys/ks314-hook"
ks314_config "$work/test.fs-uae" "$sys"

xpid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || { echo "SKIP: no DISPLAY and no Xvfb"; exit 0; }
	Xvfb :${XDISP:-206} -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=:${XDISP:-206}
	export DISPLAY
	sleep 1
fi
start=$(date +%s)
SDL_AUDIODRIVER=dummy fs-uae "$work/test.fs-uae" >"$work/fs-uae.log" 2>&1 &
upid=$!
cleanup() {
	kill "$upid" 2>/dev/null && wait "$upid" 2>/dev/null
	[ -n "$xpid" ] && kill "$xpid" 2>/dev/null
}
trap cleanup EXIT

t=0
while [ ! -f "$out/done" ] && [ $t -lt 1500 ]; do
	sleep 3
	t=$((t + 3))
done
python3 "$here/fsuae_pointer.py" shot "$work/last.png" >/dev/null 2>&1
fails=0
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
ok() { echo "ok   $*"; }
[ -f "$out/done" ] || { echo "FAIL: did not finish in time (see $work/last.png)"; exit 1; }
echo "(emulated run: $(( $(date +%s) - start )) s)"
has() { tr -d '\r' <"$out/$1" | grep -qF -- "$2"; }
rc_of() { tr -d '\r' <"$out/$1" | sed -n 's/^rc //p' | tail -1; }

has check.txt "releases/latest" && ok "CHECK says where to download" || fail "CHECK: $(cat "$out/check.txt")"
has nokey.txt "no release key built in" && [ "$(rc_of nokey.txt)" != 0 ] &&
	ok "no release key: refused" || fail "no key: $(tr -d '\r' <"$out/nokey.txt")"
has nosigopt.txt "Checksum good" && [ "$(rc_of nosigopt.txt)" = 0 ] &&
	ok "NOSIG: checksum only, with a warning" || fail "NOSIG: $(tr -d '\r' <"$out/nosigopt.txt")"

ref=$work/ref
mkdir -p "$ref"
(cd "$ref" && lha xq "$ARC")
for c in gcc vbcc; do
	has $c-good.txt "Signature good." && has $c-good.txt "Checksum good" && [ "$(rc_of $c-good.txt)" = 0 ] &&
		ok "$c: good release: signature and checksum good" || fail "$c good: $(tr -d '\r' <"$out/$c-good.txt")"
	if diff -r -x "*.uaem" "$ref" "$out/u-$c" >"$work/$c-diff.txt" 2>&1; then
		ok "$c: unpacked byte-identical to lhasa ($(find "$ref" -type f | wc -l) files)"
	else
		fail "$c: unpacked files differ (see $work/$c-diff.txt)"
	fi
	has $c-badarc.txt "does not match its SHA-256" && [ "$(rc_of $c-badarc.txt)" != 0 ] &&
		[ ! -f "$out/$c-badarc-files.txt" ] && ok "$c: changed archive refused, nothing unpacked" ||
		fail "$c badarc: $(tr -d '\r' <"$out/$c-badarc.txt")"
	has $c-badsums.txt "NOT signed by the Riptide release key" && [ "$(rc_of $c-badsums.txt)" != 0 ] &&
		ok "$c: changed SHA256SUMS refused" || fail "$c badsums: $(tr -d '\r' <"$out/$c-badsums.txt")"
	has $c-nosig.txt "missing or not 64 bytes" && [ "$(rc_of $c-nosig.txt)" != 0 ] &&
		ok "$c: no signature refused" || fail "$c nosig: $(tr -d '\r' <"$out/$c-nosig.txt")"
	secs() { tr -d '\r' <"$1" | grep -o '[0-9][0-9]:[0-9][0-9]:[0-9][0-9]' | head -1 |
		awk -F: '{ print $1 * 3600 + $2 * 60 + $3 }'; }
	[ -f "$out/$c-t0.txt" ] && [ -f "$out/$c-t1.txt" ] &&
		echo "info $c: one signature check took $(( $(secs "$out/$c-t1.txt") - $(secs "$out/$c-t0.txt") )) s by the Amiga's clock"
done
echo "$fails failures; files in $work"
[ $fails -eq 0 ]
