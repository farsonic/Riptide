#!/bin/sh
# Riptide - install AmigaOS 3.1.4 (and optionally PrismRTG for a Picasso II)
# into host folders for the emulator tests, from your own copies of the
# disks. See docs/DEVELOPMENT.md.
#
#   tests/amiga/setup-os314.sh ROM ADFDIR [PrismRTG.lha]
#
#   ROM      an A1200 Kickstart 3.1.4 image (46.143)
#   ADFDIR   Workbench3_1_4.adf, Install3_1_4.adf, Extras3_1_4.adf,
#            Storage3_1_4.adf, Fonts.adf and Locale.adf (names may have a
#            prefix, as uploads do)
#   PrismRTG.lha    PrismRTG 0.3.7 or later, the RTG system, with its own
#                   Picasso II driver (picasso2.buffer): no Picasso96 file
#
# It makes, in OS314 (default /root/amiga-os314, what tests/amiga/ks314.sh
# expects):
#   rom/kick.a1200.46.143     the ROM
#   adf/<disk>/               each disk unpacked (xdftool)
#   system/                   an installed Workbench 3.1.4 (KS314_SYS)
#   system-rtg/               the same with PrismRTG, installed by its own
#                             installer; at the first boot its AutoMode puts
#                             Workbench on the Picasso II (640x480, 24-bit)
#   copperline/wb314.toml, wb314-rtg.toml   Copperline configurations
#
# The ROM and the disks are copyrighted: they stay in OS314 and
# never go into the Riptide tree or a package.
# Needs: xdftool (pip install amitools), lhasa, python3; copperline on PATH
# (or COPPERLINE=) for the RTG system: PrismRTG-Install runs in one boot.
# SPDX-License-Identifier: GPL-2.0-only
set -eu
[ $# -ge 2 ] || { sed -n '2,/^# SPDX/p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
ROM=$1 ADFDIR=$2 PRISM=${3:-}
OS314=${OS314:-/root/amiga-os314}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
COPPERLINE=${COPPERLINE:-$(command -v copperline || true)}
say() { echo "setup-os314: $*"; }

mkdir -p "$OS314/rom" "$OS314/adf" "$OS314/copperline"
cp "$ROM" "$OS314/rom/kick.a1200.46.143"

for d in Workbench3_1_4 Install3_1_4 Extras3_1_4 Storage3_1_4 Fonts Locale; do
	f=$(ls "$ADFDIR"/*"$d.adf" 2>/dev/null | head -1)   # also with a prefix (uploads)
	[ -n "$f" ] || { say "missing $ADFDIR/$d.adf"; exit 1; }
	rm -rf "$OS314/adf/$d"; mkdir -p "$OS314/adf/$d"
	xdftool "$f" unpack "$OS314/adf/$d" >/dev/null
done
vol() { m=$(ls "$OS314/adf/$1"/*.xdfmeta); echo "${m%.xdfmeta}"; }   # the volume's folder

say "Workbench 3.1.4 -> $OS314/system"
S=$OS314/system
rm -rf "$S"; cp -R "$(vol Workbench3_1_4)" "$S"
cp -R --update=none "$(vol Extras3_1_4)"/. "$S"/                    # Extras, keeping Workbench's files
cp "$(vol Install3_1_4)"/Libs/icon.library "$(vol Install3_1_4)"/Libs/workbench.library "$S/Libs/"
cp "$(vol Install3_1_4)"/Update/Startup-HardDrive "$S/S/Startup-Sequence"
mkdir -p "$S/Storage" "$S/Fonts" "$S/Locale"
cp -R "$(vol Storage3_1_4)"/. "$S/Storage/"
cp -R "$(vol Fonts)"/. "$S/Fonts/"
cp -R "$(vol Locale)"/. "$S/Locale/"
rm -f "$S"/*.xdfmeta

cat >"$OS314/copperline/wb314.toml" <<EOF
rom = "$OS314/rom/kick.a1200.46.143"
[machine]
profile = "A1200"
[memory]
fast = "8M"
[[filesys]]
path = "$S"
volume = "System"
bootpri = 6
EOF

[ -n "$PRISM" ] || { say "no PrismRTG archive: done"; exit 0; }
[ $# -le 3 ] || say "Picasso96 is no longer used (PrismRTG brings picasso2.buffer): ignored"
[ -n "$COPPERLINE" ] || { say "the RTG system needs copperline (PrismRTG-Install runs on the Amiga)"; exit 1; }

say "PrismRTG -> $OS314/system-rtg"
R=$OS314/system-rtg
rm -rf "$R" "$OS314/prism"; cp -R "$S" "$R"
mkdir -p "$OS314/prism" "$R/out"
(cd "$OS314/prism" && lhasa xq "$PRISM")
[ -f "$OS314/prism/PrismRTG/PrismRTG-Install" ] || { say "not the PrismRTG archive expected"; exit 1; }
[ -f "$OS314/prism/PrismRTG/VideoBuffers/picasso2.buffer" ] ||
	{ say "this PrismRTG has no picasso2.buffer: 0.3.7 or later is needed"; exit 1; }
cp -R "$OS314/prism/PrismRTG" "$R/out/PrismRTG"

# Copperline: a Picasso II (Zorro II); 8 MB Fast RAM would leave no Zorro II
# space for its 2 MB of video memory, so 4 MB
cat >"$OS314/copperline/wb314-rtg.toml" <<EOF
rom = "$OS314/rom/kick.a1200.46.143"
[machine]
profile = "A1200"
[memory]
fast = "4M"
[rtg]
card = "picasso2"
vram = "2M"
[[filesys]]
path = "$R"
volume = "System"
bootpri = 6
EOF

boot() {   # one boot of system-rtg, a screenshot after $2 s
	(cd "$OS314/copperline" && timeout 300 "$COPPERLINE" --config wb314-rtg.toml --noaudio \
		--native-screenshots --screenshot-after "$2" "$OS314/copperline/$1.png" \
		>"$OS314/copperline/$1.log" 2>&1) || true
}

say "running PrismRTG-Install on the Amiga (one boot)"
printf 'CD SYS:out/PrismRTG\nPrismRTG-Install >SYS:out/install.txt\nCD SYS:\n' >"$R/S/User-Startup"
boot install 25
grep -q '^Done' "$R/out/install.txt" 2>/dev/null ||
	{ say "PrismRTG-Install did not finish: see $R/out/install.txt"; exit 1; }
[ -f "$R/Libs/VideoBuffers/picasso2.buffer" ] ||
	{ say "PrismRTG-Install did not install picasso2.buffer: see $R/out/install.txt"; exit 1; }
rm -rf "$R/out/PrismRTG"
# keep what the installer added to User-Startup (AutoMode CONFIRM), not
# our lines that ran it; CardInfo logs each boot
sed -i '/^CD SYS:out\/PrismRTG$/d; /^PrismRTG-Install >SYS:out\/install.txt$/d; /^CD SYS:$/d' "$R/S/User-Startup"
printf 'C:CardInfo >SYS:out/cardinfo.txt\n' >>"$R/S/User-Startup"

say "first boot: AutoMode picks the Workbench's mode"
boot firstboot 50
grep -q '^Workbench screen: .* mode \$5' "$R/out/cardinfo.txt" 2>/dev/null ||
	{ say "Workbench is not on the card: see $R/out/cardinfo.txt"; exit 1; }
say "$(grep '^Workbench screen' "$R/out/cardinfo.txt")"
say "done"
