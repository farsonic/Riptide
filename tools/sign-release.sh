#!/bin/sh
# Riptide - the release signing key and signatures for rtupdate.
#
#   tools/sign-release.sh newkey [KEYFILE]   make the key pair (once)
#   tools/sign-release.sh sign DIR [KEYFILE] sign DIR/SHA256SUMS -> DIR/SHA256SUMS.sig
#   tools/sign-release.sh verify DIR [KEYFILE|PUBFILE]
#
# The private key stays outside the repository (default
# ~/.config/riptide/release-key.pem, mode 600) and never goes to GitHub:
# keep a copy offline. "newkey" prints the public half as the line for
# src/apps/update/up_key.c; once it is there, every build's rtupdate
# refuses a release whose SHA256SUMS.sig does not verify.
#
# SHA256SUMS.sig is the raw 64-byte Ed25519 signature (RFC 8032) of the
# SHA256SUMS file as it is. Needs OpenSSL 3 (pkeyutl -rawin).
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cmd=${1:-}
default_key=${RIPTIDE_RELEASE_KEY:-$HOME/.config/riptide/release-key.pem}

pub_c() {
	# the 32 bytes of the public key as C
	openssl pkey -in "$1" -pubout -outform DER 2>/dev/null | tail -c 32 | od -An -v -tx1 |
		tr -s ' \n' ' ' | sed 's/^ //; s/ $//; s/\([0-9a-f][0-9a-f]\)/0x\1,/g; s/,$//'
}

case "$cmd" in
newkey)
	key=${2:-$default_key}
	if [ -e "$key" ]; then
		echo "sign-release: $key exists; not overwriting it" >&2
		exit 1
	fi
	mkdir -p "$(dirname "$key")"
	umask 077
	openssl genpkey -algorithm ed25519 -out "$key"
	chmod 600 "$key"
	echo "sign-release: private key in $key (keep a copy offline, never commit it)"
	echo "Put this in src/apps/update/up_key.c:"
	echo
	echo "const u8 up_release_key[32] = {"
	echo "	$(pub_c "$key")"
	echo "};"
	;;
sign)
	dir=${2:?DIR}
	key=${3:-$default_key}
	[ -f "$dir/SHA256SUMS" ] || { echo "sign-release: no $dir/SHA256SUMS (make package writes it)" >&2; exit 1; }
	[ -f "$key" ] || { echo "sign-release: no key $key (sign-release.sh newkey)" >&2; exit 1; }
	openssl pkeyutl -sign -rawin -inkey "$key" -in "$dir/SHA256SUMS" -out "$dir/SHA256SUMS.sig"
	[ "$(wc -c <"$dir/SHA256SUMS.sig")" -eq 64 ] || { echo "sign-release: signature not 64 bytes" >&2; exit 1; }
	"$0" verify "$dir" "$key"
	echo "sign-release: attach SHA256SUMS and SHA256SUMS.sig to the release with the .lha"
	;;
verify)
	dir=${2:?DIR}
	key=${3:-$default_key}
	openssl pkeyutl -verify -rawin -pubin -inkey "$key" -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" \
		>/dev/null 2>&1 ||
	openssl pkeyutl -verify -rawin -inkey "$key" -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null
	(cd "$dir" && sha256sum -c SHA256SUMS)
	echo "sign-release: signature good"
	;;
*)
	sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
