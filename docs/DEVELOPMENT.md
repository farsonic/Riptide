# Riptide — development environment

How to set up a Linux machine (or a Claude Code cloud session) to build,
test and package Riptide, and to run it on emulated Amigas with
AmigaOS 3.1.4 and RTG. Design and conventions: [DESIGN.md](DESIGN.md);
user documentation: [AMIGA.md](AMIGA.md), [MAC.md](MAC.md); upstream
review: [UPSTREAM.md](UPSTREAM.md).

Everything here was set up on Ubuntu 24.04 (x86-64), as root. Each step of
`tools/setup-dev.sh` was run and checked by hand; the script as a whole has
not yet been run on a fresh machine. `tests/amiga/setup-os314.sh` has.

## 1. Toolchains: `tools/setup-dev.sh`

```
tools/setup-dev.sh                 # packages, vasm, vlink, vbcc, NDK 3.2
tools/setup-dev.sh --copperline    # also the Copperline emulator (about 15 minutes more)
```

It installs:

| What | Where | Used for |
|---|---|---|
| `gcc-m68k-linux-gnu` (Ubuntu) | `/usr/bin` | the release build (`TOOLCHAIN=gcc`), the Mac build |
| vasm 2.0 (m68k, Motorola syntax), vlink, from compilers.de sources | `/opt/vbcc/bin` | the 680x0 assembly in both Amiga builds |
| vbcc (ibaug.de sources) with the m68k-amigaos target (Aminet `dev/c/vbcc_target_m68k-amiga.lha`) and a Unix config `config/aos68k` | `/opt/vbcc` | the vbcc build, `stackprobe`, the small test helpers |
| NDK 3.2 (Aminet `dev/misc/NDK3.2.lha`) | `/opt/ndk3.2` | headers for vbcc, layout checks |
| jlha-utils (writes `.lha`; Ubuntu's `lha` is lhasa and only extracts), lhasa | `/usr/bin` | packaging, unpacking archives |
| amitools 0.10.2 (pip: `xdftool`, `vamos`), with machine68k 0.5.3 and greenlet | pip | ADF images, `make check`'s vamos tests |
| fs-uae, xvfb, xdotool, imagemagick | `/usr/bin` | the FS-UAE system tests |
| Copperline (optional, `--copperline`) | `/opt/copperline`, `/usr/local/bin/copperline` | headless Amiga with RTG and scripted input |

Details the script takes care of, in case you do it by hand:

* The old download links (`sun.hasenbraten.de/vasm/release/...`) are gone;
  vasm and vlink are `www.compilers.de/vasm.tar.gz` and `vlink.tar.gz`.
  vasm's makefile needs an `obj/` directory, vlink's an `objects/`.
* vbcc's build runs `dtgen`, which asks about the host's types. Answer
  every question with its default (Enter); `yes y` writes wrong headers.
* The target archive's `config/aos68k` is for an Amiga host
  (`vincludeos3:`); the script writes one with `$VBCC/targets/...` paths.
* Copperline's default release profile (fat LTO, all its programs) was
  killed for lack of memory at 16 GB; `--bin copperline` with thin LTO and
  `-j 2` builds in about 14 minutes. Needs `libasound2-dev`, `libudev-dev`,
  `pkg-config` and Rust 1.95 or newer.

Network hosts it needs: archive.ubuntu.com, pypi.org, www.compilers.de,
www.ibaug.de, aminet.net, and github.com plus crates.io for Copperline.
In a Claude Code cloud session they must be allowed by the environment's
network settings; the script can be the environment's setup script so that
every new session starts with the toolchains.

## 2. Building

```
make check                                   # host build and all host tests (tests/t_*.c)
make -s build/host/tests/t_tcp_edge_unit     # one host test
make -f Makefile.amiga TOOLCHAIN=gcc         # Amiga, release toolchain -> build/amiga-gcc/
make -f Makefile.amiga                       # Amiga, vbcc -> build/amiga/
make -f Makefile.amiga check                 # SDK up to date, hunk checks, vamos self tests
make -f Makefile.mac                         # classic Mac OS -> build/mac/
```

Releases are built with gcc (faster code; see AMIGA.md, "Building").

### The fuzzer

`tests/t_fuzz.c` throws made-up and broken input at everything that reads
bytes from outside: Ethernet frames (ARP, VLAN, IPv4 and IPv6 with their
fragments, ICMP, IGMP, ND and MLD), TCP segments built from what the stack
last sent so they get past the sequence checks, DHCP, DHCPv6, mDNS and NTP
answers, and directly the DNS parser, the firewall's ClientHello reader,
rtupdate's HTTP, JSON, URL, SHA256SUMS and LHA readers, config lines and
ARexx commands. It checks for leaks by running two halves and comparing,
and the stack has to answer a ping at the end.

```
make -s SAN=1 build/host/tests/t_fuzz && build/host/tests/t_fuzz   # 200,000 inputs, ~2 s (also in make check)
FUZZ_SEED=7 FUZZ_ITERS=5000000 build/host/tests/t_fuzz             # a longer run, another seed
FUZZ_TARGET=dhcp FUZZ_VERBOSE=1 build/host/tests/t_fuzz            # one target
make fuzz && build/fuzz/riptide_fuzz -max_total_time=3600 build/fuzz/corpus   # libFuzzer, coverage-guided (clang)
```

Run it with `SAN=1` after changing anything that parses input.

## 3. Packaging a release

1. Version in four places: `include/rt/rt_version.h`,
   `install/Install_Riptide` (`$VER` and `(set #version ...)`),
   `src/amiga/cmd/ip.c`, `src/amiga/cmd/netstat.c`.
2. Release notes in `dist/RELEASE-NOTES-vX.md` (not in git). They become
   the Changes section of the Aminet readme: ASCII after the markup is
   removed, lines of at most 78 columns, or `mkpackage.sh` stops.
3. `LHA=jlha tools/mkpackage.sh build/amiga-gcc build X` makes
   `build/riptide-X.lha`, `build/riptide-X.readme`,
   `build/aminet/riptide.{lha,readme}` and `build/riptide-X.hdf`: an 8 MB
   hard disk image (RDB, FFS partition `RIPTIDE`, volume `Riptide`) with
   the package, for emulators, PiStorm/Emu68 and CF/SD cards. At 1.8 MB
   the package fits no floppy (880 KB or 1.76 MB), so there is no ADF.
4. The release on GitHub: `gh release create vX build/riptide-X.lha
   --notes-file dist/RELEASE-NOTES-vX.md`. Cloud sessions cannot push tags
   or create releases; the maintainer does that step.

### The guide

`docs/GUIDE.md` is the source. The package gets an AmigaGuide made from it
(`tools/md2guide.py`). The Word file and PDF are made by Quill, our word
processor for the Amiga, running on an emulated Amiga:

```
QUILL=/path/to/Quill MUI_DIR=/path/to/MUI tools/mkguide.sh
```

`QUILL` is the Quill drawer unpacked from Quill's archive (0.16-test6 or
later: it needs Quill's ARexx book commands). `tools/quill-amiga.sh` boots
Kickstart and Workbench 3.1.4 (as in section 4) on a 68040 with 64 MB and
starts Quill, set to British so new documents are A4. Over ARexx, Quill
opens `GUIDE.md` (its front matter gives the title page), runs the commands
in `tools/guide-book.cmds` (version and author, the footer, the contents,
Calibri and blue, chapters on new pages), and saves the Word file and the
PDF. That takes about 35 seconds. Without the ROM and Workbench, or with
`QUILL_AMIGA=0`, `tools/quillconv.c`, built against Quill's `Source/core`,
sends the same commands to the same code on the PC and says so. Both give
the same text. The results are in `build/guide`.

## 4. Emulators

| Emulator | ROM | Used by |
|---|---|---|
| vamos (amitools) | none (emulated libraries) | `make -f Makefile.amiga check` |
| FS-UAE | the built-in AROS ROM, or a Kickstart 3.1.4 (`KICKSTART=`, `KS314_ROM=`) | `tests/amiga/run_fsuae_*.sh` (under xvfb) |
| Copperline | a Kickstart 3.1.4 | manual and scripted runs with RTG |

* **vamos** has a `bsdsocket.library` of its own, which would answer in
  place of Riptide's: `tests/amiga/run_vamos.sh` turns it off with
  `-O bsdsocket.library=mode:off`.
* **Fast RAM.** The FS-UAE tests give the A1200 8 MB of Fast RAM
  (`fast_memory = 8192`; `FSUAE_FAST=` in the benchmarks). With Chip RAM
  only, Riptide's buffers do not fit next to Workbench and it stops with
  "not enough memory available", as AMIGA.md says it would.

The FS-UAE tests and their variables are listed in AMIGA.md
("Tests"). Those named `run_fsuae_ks314_*` and `tests/amiga/ks314.sh`
need the installed Workbench below and skip without it.

### AmigaOS 3.1.4 and PrismRTG: `tests/amiga/setup-os314.sh`

You need your own copies of the A1200 Kickstart 3.1.4 (46.143), the six
Workbench 3.1.4 disks and, for RTG, `PrismRTG.lha` (0.3.7 or later). The
ROM and the disks are copyrighted: they live outside the tree (default
`/root/amiga-os314`, `OS314=` to change) and never go into git or a
package. Picasso96 is no longer needed.

```
tests/amiga/setup-os314.sh kick.a1200.46.143 ADFDIR [PrismRTG.lha]
```

It unpacks each disk with `xdftool` and installs what Install3.1.4 would on
a hard disk: the Workbench disk, Extras merged without replacing its files,
`icon.library` and `workbench.library` from the Install disk, Storage, Fonts
and Locale, and `Update/Startup-HardDrive` as `S:Startup-Sequence`. Then:

| Folder | Contents |
|---|---|
| `system/` | Workbench 3.1.4 (`KS314_SYS` of the FS-UAE tests) |
| `system-rtg/` | the same plus PrismRTG, booting to Workbench on the Picasso II at 640x480 in 24-bit |
| `copperline/wb314.toml`, `wb314-rtg.toml` | Copperline configurations (A1200, the folder as `System:`) |

The RTG system is PrismRTG alone, our own: since 0.3.7 it brings its own
Picasso II driver, `picasso2.buffer` (written clean-room from the Cirrus
GD542x register set; source in the archive's `SDK/picasso2`). The script
boots the system once with `PrismRTG-Install` in `S:User-Startup`, so
Prism's own installer puts in `DEVS:Monitors/PrismRTG`, `C:CardInfo`,
`C:AutoMode`, `SYS:Prefs/PrismRTG`, `SYS:Prefs/Screens`,
`LIBS:VideoBuffers/picasso2.buffer` (it finds the board) and the other
`.buffer` drivers (its report: `SYS:out/install.txt`). It keeps the
installer's `C:AutoMode CONFIRM` and boots once more: AutoMode puts the
Workbench in the display's own mode, 640x480 in 24-bit (`$50011200`), and
the script checks that it did. Every boot writes `C:CardInfo`'s report to
`SYS:out/cardinfo.txt`: the driver, the resolutions, the pixel formats,
the Workbench screen and Prism's log.

The modes offered are the board's real ones: 640x480 in 8, 16 and 24 bits,
800x600 in 8 and 16, 1024x768 in 8 (the GD5426's 80 MHz video clock and
2 MB of memory allow no more). All progressive. Another one is chosen in
`SYS:Prefs/Screens` (or `Screens MODE=50031000 SAVE` in a Shell); a saved
mode the board does not have is replaced by AutoMode's at the next boot.

Things found on the way:

* **Zorro II space.** With 8 MB Fast RAM the 8 MB Zorro II area is full and
  Kickstart's expansion diagnostic says "Picasso II VRAM Disabled": the
  RTG configuration uses 4 MB Fast RAM.
* **PrismRTG 0.3.6 with Picasso96's `PicassoII.card`** (what this script
  used before): AutoMode saved a mode that did not fit (1280x720 in
  24-bit, an invalid ID ending in 1303), modes the chip cannot show were
  offered, a refused mode left the monitor black and 24-bit opened in 256
  colours. All fixed in 0.3.7 with `picasso2.buffer`.
* **Better than Picasso96 here:** Picasso96's 1024x768 mode was interlaced
  at 31 kHz (Copperline's capture showed one 1024x384 field); PrismRTG's is
  not (1024x768 captures).

### Copperline

[Copperline](https://github.com/CopperlineHQ/copperline) is GPL-3: use it
as a tool only, never copy its code into Riptide (GPL-2.0-only). Run it
from its configuration's directory:

```
cd /root/amiga-os314/copperline
copperline --config wb314-rtg.toml --noaudio --native-screenshots \
    --screenshot-after 40 wb.png
```

Headless runs take timed actions in emulated seconds:
`--screenshot-after S FILE`, `--mouse-to-after S X Y` (coordinates of
the 716x540 capture), `--click-after S left MS`, `--type-after S TEXT`,
`--press-after S KEY`. Workbench 3.1.4 is up after about 8 s of real time.
`[[filesys]]` mounts a host folder (bootable with `bootpri`); `[a2065]`
gives an A2065 Ethernet card with a NAT backend for Riptide; keep
`[hostsocket]` off, as it provides its own `bsdsocket.library`.

## 5. Rules

* Never commit or package Kickstart ROMs, Workbench disks, Picasso96, the
  MUI SDK or libraries, AmiSSL, or other third-party binaries.
* No AmiSSL headers or code (Apache-2.0) in Riptide: the calls are our own
  declarations in `src/amiga/cmd/amissl_lvos.txt`, checked against
  AmiSSL's SFD files (`AMISSL6_SFD=... AMISSL5_SFD=... python3
  tests/amiga/check_layouts.py`).
* Downloaded archives are untrusted: unpack each into its own directory.
* Commits stay focused, with messages that say why; upstream review
  follows UPSTREAM.md.
