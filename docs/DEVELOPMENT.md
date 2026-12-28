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
| amitools (pip: `xdftool`, `vamos`) | pip | ADF images, `make check`'s vamos tests |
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

## 4. Emulators

| Emulator | ROM | Used by |
|---|---|---|
| vamos (amitools) | none (emulated libraries) | `make -f Makefile.amiga check` |
| FS-UAE | the built-in AROS ROM, or a Kickstart 3.1.4 (`KICKSTART=`, `KS314_ROM=`) | `tests/amiga/run_fsuae_*.sh` (under xvfb) |
| Copperline | a Kickstart 3.1.4 | manual and scripted runs with RTG |

The FS-UAE tests and their variables are listed in AMIGA.md
("Tests"). Those named `run_fsuae_ks314_*` and `tests/amiga/ks314.sh`
need the installed Workbench below and skip without it.

### AmigaOS 3.1.4 and Picasso96: `tests/amiga/setup-os314.sh`

You need your own copies of the A1200 Kickstart 3.1.4 (46.143), the six
Workbench 3.1.4 disks and, for RTG, iComp's `Picasso96.lha` (3.6). They
are copyrighted: they live outside the tree (default `/root/amiga-os314`,
`OS314=` to change) and never go into git or a package.

```
tests/amiga/setup-os314.sh kick.a1200.46.143 ADFDIR [Picasso96.lha]
```

It unpacks each disk with `xdftool` and installs what Install3.1.4 would on
a hard disk: the Workbench disk, Extras merged without replacing its files,
`icon.library` and `workbench.library` from the Install disk, Storage, Fonts
and Locale, and `Update/Startup-HardDrive` as `S:Startup-Sequence`. Then:

| Folder | Contents |
|---|---|
| `system/` | Workbench 3.1.4 (`KS314_SYS` of the FS-UAE tests) |
| `system-rtg/` | the same plus Picasso96 for a Picasso II, booting to Workbench on `PicassoII:1024x768 8bit` |
| `copperline/wb314.toml`, `wb314-rtg.toml` | Copperline configurations (A1200, the folder as `System:`) |

The Picasso96 part, done by hand as `InstallPicasso96` would:
`Picasso96API.library`; `rtg.library`, `emulation.library`,
`PicassoII.card` and `CirrusGD542X.chip` in `LIBS:Picasso96/`; the monitor
driver as `DEVS:Monitors/PicassoII` with tool types `BoardType=PicassoII`,
`SettingsFile=SYS:Devs/Picasso96Settings`, `IgnoreMask=Yes`;
`Picasso96Settings.31` as the settings; `Picasso96Mode`, `P96Prefs`;
`CheckBoards` and `AttachSettings` in `SYS:Tools/P96/`.

Things found on the way:

* **Zorro II space.** With 8 MB Fast RAM the 8 MB Zorro II area is full and
  Kickstart's expansion diagnostic says "Picasso II VRAM Disabled": the
  RTG configuration uses 4 MB Fast RAM.
* **Attach the settings.** The settings file comes with no board, and the
  monitor driver then adds no modes (ScreenMode shows only PAL). The script
  boots the RTG system once with `AttachSettings PicassoII 0
  SYS:Devs/Picasso96Settings` in `S:User-Startup` (output in
  `SYS:out/attach.txt`, "Set: PicassoII"). Without Copperline, do that
  boot yourself.
* **The screen mode** is written as ScreenMode saves it
  (`ENVARC:Sys/ScreenMode.prefs`, mode ID 0x50031000). It is interlaced at
  31 kHz, and Copperline's native screenshots show one field: 1024x384.
* `CheckBoards` (in `SYS:Tools/P96`) shows the board: PicassoII, GD542X,
  registers at 0xEB0000, memory at 0x600000, 2 MB.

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
  MUI SDK or libraries, or other third-party binaries.
* Downloaded archives are untrusted: unpack each into its own directory.
* Commits stay focused, with messages that say why; upstream review
  follows UPSTREAM.md.
