#!/bin/sh
# Riptide - set up a Linux development machine (Ubuntu 24.04, run as root):
# everything needed to build and package the Amiga version and run its
# tests. See docs/DEVELOPMENT.md.
#
#   tools/setup-dev.sh                 packages, vasm, vlink, vbcc, NDK 3.2
#   tools/setup-dev.sh --copperline    also build the Copperline emulator
#
# What it installs:
#   apt     gcc-m68k-linux-gnu (the release toolchain, TOOLCHAIN=gcc),
#           jlha-utils (writes .lha), lhasa, fs-uae, xvfb, xdotool,
#           imagemagick, python3-pil; for Copperline libasound2-dev,
#           libudev-dev, pkg-config, mesa-vulkan-drivers
#   pip     amitools (xdftool for ADF images, vamos)
#   /opt/vbcc     vasm (m68k, Motorola syntax), vlink and vbcc built from
#                 source (compilers.de, ibaug.de) with the m68k-amigaos
#                 target from Aminet, and a config for a Unix host
#   /opt/ndk3.2   the NDK 3.2 from Aminet (dev/misc/NDK3.2.lha)
#   COPPERLINE_DIR (default /opt/copperline): Copperline from GitHub,
#                 built with cargo (needs a Rust toolchain, 1.95 or newer)
#
# Network: archive.ubuntu.com (apt), pypi.org, www.compilers.de,
# www.ibaug.de, aminet.net, github.com and crates.io (Copperline).
# Downloads are unpacked each into its own directory under $WORK.
# SPDX-License-Identifier: GPL-2.0-only
set -eu
VBCC=${VBCC:-/opt/vbcc}
NDK=${NDK:-/opt/ndk3.2}
COPPERLINE_DIR=${COPPERLINE_DIR:-/opt/copperline}
WORK=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/riptide-setup.XXXXXX")}
copperline=0
[ "${1:-}" = "--copperline" ] && copperline=1

say() { echo "setup-dev: $*"; }
get() { # URL FILE
	curl -sfL --retry 3 --max-time 300 -o "$2" "$1" || { say "cannot download $1"; exit 1; }
}

say "apt packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -y -q gcc-m68k-linux-gnu binutils-m68k-linux-gnu jlha-utils lhasa \
	fs-uae xvfb xdotool imagemagick python3-pil curl make gcc >/dev/null
# vamos: amitools 0.10.2 runs the self tests; it needs machine68k 0.5.x
# (0.3.0 has no high RAM) and greenlet
pkgs="amitools==0.10.2 machine68k==0.5.3 greenlet"
pip install -q $pkgs 2>/dev/null || pip install -q --break-system-packages $pkgs

mkdir -p "$WORK" "$VBCC/bin" "$VBCC/config" "$VBCC/targets"
cd "$WORK"

if [ ! -x "$VBCC/bin/vasmm68k_mot" ]; then
	say "vasm"
	get http://www.compilers.de/vasm.tar.gz vasm.tar.gz
	mkdir x-vasm && tar xzf vasm.tar.gz -C x-vasm
	(cd x-vasm/vasm && mkdir -p obj && make -s CPU=m68k SYNTAX=mot >/dev/null &&
		cp vasmm68k_mot vobjdump "$VBCC/bin/")
fi
if [ ! -x "$VBCC/bin/vlink" ]; then
	say "vlink"
	get http://www.compilers.de/vlink.tar.gz vlink.tar.gz
	mkdir x-vlink && tar xzf vlink.tar.gz -C x-vlink
	(cd x-vlink/vlink && mkdir -p objects && make -s >/dev/null && cp vlink "$VBCC/bin/")
fi
if [ ! -x "$VBCC/bin/vbccm68k" ]; then
	say "vbcc"
	get http://www.ibaug.de/vbcc/vbcc.tar.gz vbcc.tar.gz
	mkdir x-vbcc && tar xzf vbcc.tar.gz -C x-vbcc
	# dtgen asks about the host's types: every default is right on x86-64
	(cd x-vbcc/vbcc && mkdir -p bin && yes '' | make TARGET=m68k >build.log 2>&1 &&
		cp bin/vbccm68k bin/vc bin/vprof "$VBCC/bin/") || { say "vbcc build failed: $WORK/x-vbcc/vbcc/build.log"; exit 1; }
fi
if [ ! -d "$VBCC/targets/m68k-amigaos/lib" ]; then
	say "vbcc m68k-amigaos target"
	get http://aminet.net/dev/c/vbcc_target_m68k-amiga.lha target.lha
	mkdir x-target && (cd x-target && lhasa xq ../target.lha)
	cp -R x-target/vbcc_target_m68k-amigaos/targets/m68k-amigaos "$VBCC/targets/"
fi
# the target's config is for an Amiga host (vincludeos3:, vlibos3:)
cat >"$VBCC/config/aos68k" <<'EOF'
-cc=vbccm68k -quiet %s -o= %s %s -O=%ld -I"$VBCC"/targets/m68k-amigaos/include
-ccv=vbccm68k %s -o= %s %s -O=%ld -I"$VBCC"/targets/m68k-amigaos/include
-as=vasmm68k_mot -quiet -Fhunk -nowarn=62 %s -o %s
-asv=vasmm68k_mot -Fhunk -nowarn=62 %s -o %s
-rm=rm -f %s
-rmv=rm -fv %s
-ld=vlink -bamigahunk -x -Bstatic -Cvbcc -nostdlib -mrel "$VBCC"/targets/m68k-amigaos/lib/startup.o %s %s -L"$VBCC"/targets/m68k-amigaos/lib -lvc -o %s
-l2=vlink -bamigahunk -x -Bstatic -Cvbcc -nostdlib -mrel %s %s -L"$VBCC"/targets/m68k-amigaos/lib -o %s
-ldv=vlink -bamigahunk -t -x -Bstatic -Cvbcc -nostdlib -mrel "$VBCC"/targets/m68k-amigaos/lib/startup.o %s %s -L"$VBCC"/targets/m68k-amigaos/lib -lvc -o %s
-l2v=vlink -bamigahunk -t -x -Bstatic -Cvbcc -nostdlib -mrel %s %s -L"$VBCC"/targets/m68k-amigaos/lib -o %s
-ldnodb=-s -Rshort
-ul=-l%s
-cf=-F%s
-ml=500
-hunkdebug
-amiga-softfloat
EOF
if [ ! -d "$NDK/Include_H" ]; then
	say "NDK 3.2"
	get http://aminet.net/dev/misc/NDK3.2.lha ndk.lha
	mkdir x-ndk && (cd x-ndk && lhasa xq ../ndk.lha)
	rm -rf "$NDK" && cp -R x-ndk "$NDK"
fi

say "checking vbcc"
printf '#include <proto/dos.h>\nint main(void){PutStr("ok\\n");return 0;}\n' >hi.c
PATH=$VBCC/bin:$PATH VBCC=$VBCC "$VBCC/bin/vc" +aos68k -c99 -O2 -cpu=68020 -I"$NDK/Include_H" -o hi hi.c -lamiga
[ "$(od -A n -N 4 -t x1 hi | tr -d ' ')" = "000003f3" ] || { say "vbcc made no Amiga executable"; exit 1; }

if [ $copperline = 1 ]; then
	say "Copperline (about 15 minutes)"
	apt-get install -y -q libasound2-dev libudev-dev pkg-config mesa-vulkan-drivers >/dev/null
	command -v cargo >/dev/null || { say "no cargo: install Rust (rustup) first"; exit 1; }
	[ -d "$COPPERLINE_DIR/.git" ] || git clone -q --depth 1 https://github.com/CopperlineHQ/copperline "$COPPERLINE_DIR"
	# only the emulator, two jobs and thin LTO: the default fat-LTO build of
	# all its programs needs more than 16 GB
	(cd "$COPPERLINE_DIR" && CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
		cargo build -q --release --locked --bin copperline -j 2)
	ln -sf "$COPPERLINE_DIR/target/release/copperline" /usr/local/bin/copperline
fi
say "done (VBCC=$VBCC NDK=$NDK); build with: make -f Makefile.amiga TOOLCHAIN=gcc"
