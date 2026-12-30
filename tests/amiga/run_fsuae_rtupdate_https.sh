#!/bin/sh
# Riptide - rtupdate CHECK and INSTALL over HTTPS (AmiSSL) on a real
# Kickstart 3.1.4 with Workbench 3.1.4, against tests/amiga/https_server.py
# on this PC. Needs the FS-UAE built with tools/fs-uae (uaenet.device
# bridged through libpcap) over a veth pair, as run_fsuae_dns.sh: Riptide's
# eth0 is uaenet.device unit 2 on 'rtd0', the PC's end 'rtd1' is
# 192.168.161.1 and runs the servers; rel.test, objects.test and
# wrong.test are in Riptide's hosts file. Needs root.
#
#   FSUAE_PCAP=path/to/fs-uae \
#     tests/amiga/run_fsuae_rtupdate_https.sh AMISSL_DIR [ARCHIVE] [OUTDIR]
#
# AMISSL_DIR is an unpacked AmiSSL-X-OS3.lha (the drawer holding AmiSSL/),
# 6.x or 5.x: run it once with each. It's put on the emulated disk for the
# test only. The test CA goes in AmiSSL:UserCerts; AmiSSL:Certs is
# AmiSSL's own. ARCHIVE (default build/riptide-<newest>.lha) is served as
# riptide-9.0.lha, its SHA256SUMS signed with RFC 8032's test key (the
# rtupdate-testkey builds trust it). Checks, with the packaged rtupdate:
#   - CHECK: a newer release (rc 5, chunked JSON), the same one (rc 0);
#   - refused: a certificate for another name, a CA AmiSSL doesn't know,
#     a redirect to http://, a redirect loop, a 404, an http:// URL;
#   - INSTALL without a release key: downloaded, then refused (NOSIG
#     doesn't change that);
# and with rtupdate-testkey from both compilers:
#   - INSTALL NOINSTALL: three downloads through a redirect to another
#     host, signature and checksum good, unpacked byte-identical to lhasa;
#   - INSTALL of a release whose archive was changed: refused.
# Needs KS314_ROM and KS314_SYS (tests/amiga/ks314.sh), fs-uae, Xvfb (or
# DISPLAY), lhasa, openssl and Python with "cryptography". BR_IF, BR_PEER
# and BR_NET choose other veth names and another subnet.
# SPDX-License-Identifier: GPL-2.0-only
set -u
BR_IF=${BR_IF:-rtd0}
BR_PEER=${BR_PEER:-rtd1}
BR_NET=${BR_NET:-192.168.161}
here=$(cd "$(dirname "$0")" && pwd)
KS314_REPO=$(cd "$here/../.." && pwd)
. "$here/ks314.sh"
ks314_init
[ -n "${FSUAE_PCAP:-}" ] && [ -x "$FSUAE_PCAP" ] || { echo "SKIP: set FSUAE_PCAP to a patched fs-uae (tools/fs-uae)"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root (veth, packet capture)"; exit 0; }
AMISSL=${1:-}
[ -n "$AMISSL" ] && [ -f "$AMISSL/AmiSSL/Libs/AmigaOS3/amisslmaster.library" ] ||
	{ echo "SKIP: give the drawer of an unpacked AmiSSL-X-OS3.lha"; exit 0; }
AMISSL=$(cd "$AMISSL" && pwd)
ARC=${2:-$(ls -t "$KS314_REPO"/build/riptide-*.lha 2>/dev/null | head -1)}
[ -f "$ARC" ] || { echo "SKIP: no Riptide archive (make -f Makefile.amiga TOOLCHAIN=gcc package)"; exit 0; }
ARC=$(cd "$(dirname "$ARC")" && pwd)/$(basename "$ARC")
G=$KS314_REPO/build/amiga-gcc
V=$KS314_REPO/build/amiga
for f in "$G/rtupdate" "$G/rtupdate-testkey" "$V/rtupdate-testkey" "$G/Riptide"; do
	[ -f "$f" ] || { echo "SKIP: no $f"; exit 0; }
done
# ethtool: the veth's checksum offload must be off, or the PC's TCP
# segments reach the Amiga with checksums never filled in
for t in lha openssl ethtool; do
	command -v $t >/dev/null 2>&1 || { echo "SKIP: no $t"; exit 0; }
done
python3 -c 'import cryptography' 2>/dev/null || { echo "SKIP: Python cryptography missing"; exit 0; }
ip link add $BR_IF type veth peer name $BR_PEER 2>/dev/null || { echo "SKIP: cannot create a veth pair"; exit 0; }
ip link set $BR_IF up
ip link set $BR_PEER up
ip addr add $BR_NET.1/24 dev $BR_PEER
for d in $BR_IF $BR_PEER; do ethtool -K $d tso off gso off gro off tx off rx off >/dev/null 2>&1; done
work=${3:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-https.XXXXXX")}
mkdir -p "$work"
work=$(cd "$work" && pwd)
sys=$work/sys
out=$sys/out
name=riptide-9.0.lha

pkg=$work/pkg
mkdir -p "$pkg/C"
cp "$G/Riptide" "$G/rtupdate" "$G/ping" "$G/host" "$pkg/C/"
cp "$G/rtupdate-testkey" "$pkg/C/rtupdate-tk-gcc"
cp "$V/rtupdate-testkey" "$pkg/C/rtupdate-tk-vbcc"
: >"$pkg/RiptidePrefs"
: >"$pkg/RiptidePrefs.info"
printf '%s\n' "interface eth0 device=uaenet.device unit=2" "ifconfig eth0 $BR_NET.2/24 up" \
	"hostname amiga" "ipv6 off" >"$work/riptide.conf"
ks314_system "$sys" "$pkg" "$work/riptide.conf" || { echo "FAIL: cannot prepare the system"; ip link del $BR_IF; exit 1; }
mkdir -p "$out"
echo "$BR_NET.1 rel.test objects.test wrong.test" >>"$sys/Prefs/Env-Archive/Riptide/hosts"

# AmiSSL as its installer lays it out: AmiSSL:Libs/amisslmaster.library,
# AmiSSL:Libs/AmiSSL/<the 68020-40 libraries>, AmiSSL:Certs
a=$sys/AmiSSL
mkdir -p "$a/Libs/AmiSSL" "$a/UserCerts"
cp "$AMISSL/AmiSSL/Libs/AmigaOS3/amisslmaster.library" "$a/Libs/"
cp "$AMISSL"/AmiSSL/Libs/AmigaOS3/AmiSSL/68020-40/*.library "$a/Libs/AmiSSL/"
cp -R "$AMISSL/AmiSSL/Certs" "$a/Certs"
amissl_libs=$(cd "$a/Libs/AmiSSL" && ls)

# the releases
sign() {
	python3 - "$1/SHA256SUMS" "$1/SHA256SUMS.sig" <<'EOF'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))  # RFC 8032 7.1 test 1
open(sys.argv[2], "wb").write(k.sign(open(sys.argv[1], "rb").read()))
EOF
}
for d in good bad; do
	mkdir -p "$work/rel/$d"
	cp "$ARC" "$work/rel/$d/$name"
	(cd "$work/rel/$d" && sha256sum "$name" >SHA256SUMS)
	sign "$work/rel/$d"
done
python3 - "$work/rel/bad/$name" <<'EOF'
import sys
p = sys.argv[1]; d = bytearray(open(p, "rb").read()); d[len(d) // 3] ^= 0x01; open(p, "wb").write(d)
EOF

mkdir -p "$work/srv"
python3 -I "$here/https_server.py" "$work/srv" "$work/rel/good" "$work/rel/bad" $BR_NET.1 >"$work/srv/server.log" 2>&1 &
spid=$!
t=0
while [ ! -f "$work/srv/ready" ] && [ $t -lt 60 ]; do sleep 1; t=$((t + 1)); done
[ -f "$work/srv/ready" ] || { echo "FAIL: the HTTPS server did not start ($work/srv/server.log)"; kill $spid; ip link del $BR_IF; exit 1; }
cp "$work/srv/ca.pem" "$a/UserCerts/$(cat "$work/srv/ca.hash").0"

S=https://rel.test:8443
run() {     # run NAME COMMAND...: output and rc into SYS:out/NAME.txt
	n=$1
	shift
	printf '%s >SYS:out/%s.txt\nEcho "rc $RC" >>SYS:out/%s.txt\n' "$*" "$n" "$n" >>"$sys/ks314-hook"
}
ks314_hook "$sys" <<EOF
Assign >NIL: AmiSSL: SYS:AmiSSL
Assign >NIL: LIBS: AmiSSL:Libs ADD
Wait 5
C:ping -c 3 rel.test >SYS:out/ping.txt
EOF
run new C:rtupdate CHECK URL=$S/api/new
run same C:rtupdate URL=$S/api/same
run old C:rtupdate CHECK URL=$S/api/old
run wrongname C:rtupdate CHECK URL=https://wrong.test:8443/api/same
run untrusted C:rtupdate CHECK URL=https://rel.test:8446/api/same
run tohttp C:rtupdate CHECK URL=$S/api/http
run loop C:rtupdate CHECK URL=$S/api/loop
run notfound C:rtupdate CHECK URL=$S/api/nothing
run plainhttp C:rtupdate CHECK URL=http://rel.test:8443/api/new
run nokey C:rtupdate INSTALL NOSIG NOINSTALL URL=$S/api/new DIR=RAM:dl-nokey TO=RAM:u-nokey
# AmiSSL takes 4 MB of the 8: keep RAM: to one release at a time
echo "Delete RAM:dl-nokey RAM:u-nokey ALL QUIET FORCE" >>"$sys/ks314-hook"
for c in gcc vbcc; do
	echo "Date >SYS:out/$c-t0.txt" >>"$sys/ks314-hook"
	run $c-good C:rtupdate-tk-$c INSTALL NOINSTALL URL=$S/api/new DIR=RAM:dl-$c TO=RAM:u-$c
	echo "Date >SYS:out/$c-t1.txt" >>"$sys/ks314-hook"
	printf '%s\n' "Copy RAM:u-$c SYS:out/u-$c ALL QUIET" "Delete RAM:dl-$c RAM:u-$c ALL QUIET FORCE" >>"$sys/ks314-hook"
	run $c-bad C:rtupdate-tk-$c INSTALL NOINSTALL URL=$S/api/bad DIR=RAM:db-$c TO=RAM:b-$c
	cat >>"$sys/ks314-hook" <<EOF
If EXISTS RAM:b-$c/Riptide/C/Riptide
  Echo "unpacked" >SYS:out/$c-bad-files.txt
EndIf
Delete RAM:db-$c RAM:b-$c ALL QUIET FORCE
EOF
done
echo "Echo done >SYS:out/done" >>"$sys/ks314-hook"
ks314_config "$work/test.fs-uae" "$sys" "uaenet_pcap = $BR_IF
base_dir = $work/fsuae"

xpid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || { echo "SKIP: no DISPLAY and no Xvfb"; kill $spid; ip link del $BR_IF; exit 0; }
	Xvfb :${XDISP:-207} -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=:${XDISP:-207}
	export DISPLAY
	sleep 1
fi
start=$(date +%s)
SDL_AUDIODRIVER=dummy "$FSUAE_PCAP" "$work/test.fs-uae" >"$work/fs-uae.log" 2>&1 &
upid=$!
cleanup() {
	kill "$upid" 2>/dev/null && wait "$upid" 2>/dev/null
	kill "$spid" 2>/dev/null
	[ -n "$xpid" ] && kill "$xpid" 2>/dev/null
	ip link del $BR_IF 2>/dev/null
}
trap cleanup EXIT

t=0
while [ ! -f "$out/done" ] && [ $t -lt 2400 ]; do
	sleep 3
	t=$((t + 3))
done
python3 "$here/fsuae_pointer.py" shot "$work/last.png" >/dev/null 2>&1
fails=0
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
ok() { echo "ok   $*"; }
[ -f "$out/done" ] || { echo "FAIL: did not finish in time (see $work/last.png, $work/srv/requests.log)"; exit 1; }
echo "(emulated run: $(( $(date +%s) - start )) s; AmiSSL libraries: $(echo $amissl_libs))"
has() { tr -d '\r' <"$out/$1.txt" | grep -qF -- "$2"; }
rc_of() { tr -d '\r' <"$out/$1.txt" | sed -n 's/^rc //p' | tail -1; }
show() { tr -d '\r' <"$out/$1.txt" | tr '\n' '|'; }
expect() {  # expect NAME RC TEXT WHAT
	if has "$1" "$3" && [ "$(rc_of "$1")" = "$2" ]; then ok "$4"; else fail "$4: $(show "$1")"; fi
}
expect_fail() {
	if has "$1" "$2" && [ "$(rc_of "$1")" != 0 ] && [ "$(rc_of "$1")" != 5 ]; then ok "$3"; else fail "$3: $(show "$1")"; fi
}

has new "(AmiSSL " && ok "CHECK opened $(tr -d '\r' <"$out/new.txt" | grep -o 'AmiSSL [0-9]')" || fail "AmiSSL: $(show new)"
expect new 5 "Riptide 9.0 is out" "CHECK: a newer release (chunked JSON), rc 5"
expect same 0 "is up to date" "no arguments: the same release, rc 0"
expect old 0 "is up to date" "an older release: up to date, rc 0"
expect_fail wrongname "certificate is not trusted" "a certificate for another name: refused"
expect_fail untrusted "certificate is not trusted" "a CA AmiSSL doesn't know: refused"
expect_fail tohttp "won't follow a redirect away from https" "a redirect to http://: refused"
expect_fail loop "too many redirects" "a redirect loop: stopped"
expect_fail notfound "HTTP 404" "a 404: reported"
expect_fail plainhttp "not an https:// URL" "an http:// URL: refused"
if has nokey "Downloading riptide-9.0.lha" && has nokey "no release key built in" && [ "$(rc_of nokey)" != 0 ]; then
	ok "INSTALL without a release key: downloaded, then refused (NOSIG ignored)"
else
	fail "nokey: $(show nokey)"
fi

ref=$work/ref
mkdir -p "$ref"
(cd "$ref" && lha xq "$ARC")
for c in gcc vbcc; do
	if has $c-good "Downloading riptide-9.0.lha" && has $c-good "Signature good." && has $c-good "Checksum good" &&
		[ "$(rc_of $c-good)" = 0 ]; then
		ok "$c: INSTALL: downloaded through a redirect, signature and checksum good"
	else
		fail "$c good: $(show $c-good)"
	fi
	if diff -r -x "*.uaem" "$ref" "$out/u-$c" >"$work/$c-diff.txt" 2>&1; then
		ok "$c: unpacked byte-identical to lhasa ($(find "$ref" -type f | wc -l) files)"
	else
		fail "$c: unpacked files differ (see $work/$c-diff.txt)"
	fi
	has $c-bad "does not match its SHA-256" && [ "$(rc_of $c-bad)" != 0 ] && [ ! -f "$out/$c-bad-files.txt" ] &&
		ok "$c: a changed archive: refused, nothing unpacked" || fail "$c bad: $(show $c-bad)"
	secs() { tr -d '\r' <"$1" | grep -o '[0-9][0-9]:[0-9][0-9]:[0-9][0-9]' | head -1 |
		awk -F: '{ print $1 * 3600 + $2 * 60 + $3 }'; }
	[ -f "$out/$c-t0.txt" ] && [ -f "$out/$c-t1.txt" ] &&
		echo "info $c: CHECK, 3 downloads ($(( $(wc -c <"$ARC") / 1024 )) KB) and the checks took $(( $(secs "$out/$c-t1.txt") - $(secs "$out/$c-t0.txt") )) s by the Amiga's clock"
done
echo "$fails failures; files in $work"
[ $fails -eq 0 ]
