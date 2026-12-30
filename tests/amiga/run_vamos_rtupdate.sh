#!/bin/sh
# Riptide - rtupdate under vamos, on a 68020 with a Shell's 4 KB stack:
# the quick version of run_fsuae_rtupdate.sh, for "make check".
#   tests/amiga/run_vamos_rtupdate.sh build/amiga        (or build/amiga-gcc)
# Makes a small archive with jlha, signs its SHA256SUMS with RFC 8032's
# test key (which rtupdate-testkey trusts) and checks: a good release is
# unpacked byte for byte; a changed archive, changed SHA256SUMS or a
# missing signature are refused; rtupdate with no key refuses unless NOSIG.
# Needs vamos, jlha and Python's "cryptography"; skips without them.
# SPDX-License-Identifier: GPL-2.0-only
set -u
B=${1:-build/amiga}
command -v vamos >/dev/null 2>&1 || { echo "SKIP: vamos not installed"; exit 0; }
command -v jlha >/dev/null 2>&1 || { echo "SKIP: jlha not installed"; exit 0; }
python3 -c 'import cryptography' 2>/dev/null || { echo "SKIP: Python cryptography missing"; exit 0; }
for f in "$B/rtupdate" "$B/rtupdate-testkey"; do
	[ -f "$f" ] || { echo "SKIP: $f not built"; exit 0; }
done
B=$(cd "$B" && pwd)
w=$(mktemp -d "${TMPDIR:-/tmp}/rtupdate-vamos.XXXXXX")
trap 'rm -rf "$w"' EXIT
fail=0
bad() { echo "FAIL: $*"; fail=1; }

# the release: a stored file, a packed one, a drawer
mkdir -p "$w/src/Riptide/C" "$w/src/Riptide/Docs"
head -c 3000 /dev/urandom >"$w/src/Riptide/C/tool"
i=0; while [ $i -lt 400 ]; do echo "line $i of the read-me, compressible"; i=$((i + 1)); done >"$w/src/Riptide/Docs/ReadMe"
(cd "$w/src" && jlha a2q "$w/rel.lha" Riptide/C/tool Riptide/Docs/ReadMe >/dev/null 2>&1)
sign() {
	(cd "$1" && sha256sum riptide-9.9.lha >SHA256SUMS)
	python3 - "$1/SHA256SUMS" "$1/SHA256SUMS.sig" <<'EOF'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))  # RFC 8032 7.1 test 1
open(sys.argv[2], "wb").write(k.sign(open(sys.argv[1], "rb").read()))
EOF
}
for d in good badarc badsums nosig; do
	mkdir -p "$w/$d"
	cp "$w/rel.lha" "$w/$d/riptide-9.9.lha"
	sign "$w/$d"
done
python3 - "$w/badarc/riptide-9.9.lha" <<'EOF'
import sys
p = sys.argv[1]; d = bytearray(open(p, "rb").read()); d[len(d) // 2] ^= 0x40; open(p, "wb").write(d)
EOF
echo "# one more line" >>"$w/badsums/SHA256SUMS"
rm "$w/nosig/SHA256SUMS.sig"
mkdir -p "$w/out"

run() { vamos -q -C 68020 -s 4 -V "w:$w" "$@" 2>&1 | grep -v 'WARNING'; }
o=$(run "$B/rtupdate-testkey" FILE=w:good/riptide-9.9.lha NOINSTALL TO=w:out/u)
echo "$o" | grep -q "Signature good." && echo "$o" | grep -q "Unpacked 2 files" ||
	bad "good release: $o"
for f in Riptide/C/tool Riptide/Docs/ReadMe; do
	cmp -s "$w/src/$f" "$w/out/u/$f" || bad "unpacked $f differs"
done
o=$(run "$B/rtupdate-testkey" FILE=w:badarc/riptide-9.9.lha NOINSTALL TO=w:out/b)
echo "$o" | grep -q "does not match its SHA-256" && [ ! -e "$w/out/b" ] || bad "changed archive: $o"
o=$(run "$B/rtupdate-testkey" FILE=w:badsums/riptide-9.9.lha CHECKONLY)
echo "$o" | grep -q "NOT signed by the Riptide release key" || bad "changed SHA256SUMS: $o"
o=$(run "$B/rtupdate-testkey" FILE=w:nosig/riptide-9.9.lha CHECKONLY)
echo "$o" | grep -q "missing or not 64 bytes" || bad "no signature: $o"
o=$(run "$B/rtupdate" FILE=w:good/riptide-9.9.lha CHECKONLY)
echo "$o" | grep -q "no release key built in" || bad "no key: $o"
o=$(run "$B/rtupdate" FILE=w:good/riptide-9.9.lha CHECKONLY NOSIG)
echo "$o" | grep -q "Checksum good" || bad "NOSIG: $o"
[ $fail -eq 0 ] && echo "run_vamos_rtupdate: all passed ($B)"
exit $fail
