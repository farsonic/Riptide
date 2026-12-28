#!/bin/sh
# Riptide - install AmigaOS 3.1.4 (and optionally Picasso96 RTG) into host
# folders for the emulator tests, from your own copies of the disks.
# See docs/DEVELOPMENT.md.
#
#   tests/amiga/setup-os314.sh ROM ADFDIR [Picasso96.lha]
#
#   ROM      an A1200 Kickstart 3.1.4 image (46.143)
#   ADFDIR   Workbench3_1_4.adf, Install3_1_4.adf, Extras3_1_4.adf,
#            Storage3_1_4.adf, Fonts.adf and Locale.adf (names may have a
#            prefix, as uploads do)
#   Picasso96.lha   Picasso96 3.6 (iComp's archive); optional
#
# It makes, in OS314 (default /root/amiga-os314, what tests/amiga/ks314.sh
# expects):
#   rom/kick.a1200.46.143     the ROM
#   adf/<disk>/               each disk unpacked (xdftool)
#   system/                   an installed Workbench 3.1.4 (KS314_SYS)
#   system-rtg/               the same with Picasso96 for a Picasso II,
#                             settings attached, Workbench on
#                             PicassoII:1024x768 8bit (with the archive)
#   copperline/wb314.toml, wb314-rtg.toml   Copperline configurations
#
# The ROM, the disks and Picasso96 are copyrighted: they stay in OS314 and
# never go into the Riptide tree or a package.
# Needs: xdftool (pip install amitools), lhasa, python3; copperline on PATH
# (or COPPERLINE=) to attach the Picasso96 settings, which is done by
# booting the RTG system once.
# SPDX-License-Identifier: GPL-2.0-only
set -eu
[ $# -ge 2 ] || { sed -n '2,/^# SPDX/p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
ROM=$1 ADFDIR=$2 P96=${3:-}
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

[ -n "$P96" ] || { say "no Picasso96 archive: done"; exit 0; }

say "Picasso96 -> $OS314/system-rtg"
R=$OS314/system-rtg
rm -rf "$R" "$OS314/p96"; cp -R "$S" "$R"
mkdir -p "$OS314/p96" && (cd "$OS314/p96" && lhasa xq "$P96")
P=$OS314/p96/Picasso96Install
[ -f "$P/Libs/Picasso96/rtg.library" ] || { say "not the Picasso96 archive expected"; exit 1; }
mkdir -p "$R/Libs/Picasso96" "$R/Tools/P96" "$R/out"
cp "$P/Libs/Picasso96API.library" "$R/Libs/"
cp "$P"/Libs/Picasso96/rtg.library "$P"/Libs/Picasso96/emulation.library \
   "$P"/Libs/Picasso96/PicassoII.card "$P"/Libs/Picasso96/CirrusGD542X.chip "$R/Libs/Picasso96/"
cp "$P/devs/monitors/Picasso96" "$R/Devs/Monitors/PicassoII"
python3 "$REPO/tools/mkicon.py" tool "$R/Devs/Monitors/PicassoII.info" --tooltype IgnoreMask=Yes \
	--tooltype SettingsFile=SYS:Devs/Picasso96Settings --tooltype BoardType=PicassoII >/dev/null
cp "$P/devs/Picasso96Settings.31" "$R/Devs/Picasso96Settings"
cp "$P"/prefs/Picasso96Mode "$P"/prefs/Picasso96Mode.info "$P"/prefs/P96Prefs "$P"/prefs/P96Prefs.info "$R/Prefs/"
cp "$P/picasso96/debug/CheckBoards" "$P/picasso96/AttachSettings" "$R/Tools/P96/"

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

# The settings file has no board until AttachSettings gives it one (the
# monitor driver then finds no modes): boot once to run it
if [ -n "$COPPERLINE" ]; then
	say "attaching the Picasso96 settings (one boot)"
	echo 'SYS:Tools/P96/AttachSettings PicassoII 0 SYS:Devs/Picasso96Settings >SYS:out/attach.txt' >"$R/S/User-Startup"
	(cd "$OS314/copperline" && timeout 300 "$COPPERLINE" --config wb314-rtg.toml --noaudio \
		--screenshot-after 25 "$OS314/copperline/attach.png" >"$OS314/copperline/attach.log" 2>&1) || true
	rm -f "$R/S/User-Startup"
	grep -q 'Set: PicassoII' "$R/out/attach.txt" 2>/dev/null ||
		{ say "AttachSettings did not run: see $OS314/copperline/attach.log"; exit 1; }
else
	say "no copperline: boot system-rtg once with AttachSettings (see docs/DEVELOPMENT.md)"
fi

# Workbench on PicassoII:1024x768 8bit (mode ID 0x50031000, as ScreenMode
# saves it): an IFF PREF file with PRHD and an SCRM chunk
mkdir -p "$R/Prefs/Env-Archive/Sys"
printf 'FORM\000\000\0006PREFPRHD\000\000\000\006\000\000\000\000\000\000SCRM\000\000\000\034\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\120\003\020\000\377\377\377\377\000\002\000\001' \
	>"$R/Prefs/Env-Archive/Sys/ScreenMode.prefs"
say "done"
