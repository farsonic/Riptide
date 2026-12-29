# Riptide for the Apple Lisa: the network card's program

Written 14 December 2026. State: the card's program builds for a PC and for the Pi's ARM; on a
PC it has been tested against a real network interface, and both have run under the Lisa's own
terminal, the ARM image in Aurora68's kernel on QEMU's model of a Pi 3 (below, "What was
tested"). It has not run on a Pi.

## What this is

Aurora68 (github.com/farsonic/Aurora68) can be an Apple Lisa as well as a Macintosh. Its owner
asked for "a basic TCP stack based on Riptide working in this system, telnet, ping etc."

Riptide does not run on the Lisa's processor. It was written for a 68020 and is about 400 KB of
code; the Lisa has a 68000, programs made of segments of 128 KiB at most, and an operating
system with no place for a network stack. The Lisa's own time had the same trouble with TCP/IP
and one common answer: a card with a processor of its own that ran the protocols, and the
computer talked to the card. This is that card.

- **The card** is this program: Riptide's core (`src/core`, unchanged), a small OS layer for it,
  a console and a few commands, all in `src/lisa`. On the Pi it is an ARM image the kernel loads
  for the Lisa through Aurora68's native call; on a PC it is a process.
- **The terminal** is a Lisa program in Aurora68's tree. It has a window, sends what is typed and
  shows what comes back. It knows nothing about networks.
- **The host** is the Pi's kernel or Aurora68's PC emulator. It runs the card and moves Ethernet
  frames between the card and the network.

They share one block of memory, 7264 bytes, described in `src/lisa/lisacard.h` (a copy of the
file in Aurora68's tree, under its MPL-2.0 line; keep the two the same). The work goes in turns:
the terminal puts in the keys typed, the host the frames received, the card works for a moment
and puts in the bytes for the screen and the frames to send, and stops until the next turn. The
prompt, the echo and the line editing are the card's, so the terminal stays small.

## Building

One source, two builds, both from `Makefile.lisa`:

    make -f Makefile.lisa host
    make -f Makefile.lisa arm AURORA68=/path/to/Aurora68

`host` makes `build/lisa/riptide-lisacard` with the PC's C compiler. It needs nothing else. This
is the card for Aurora68's PC emulator (`lisarun --card build/lisa/riptide-lisacard`) and for
the tests here. `SAN=1` builds it with the address and undefined-behaviour sanitizers.

`arm` makes `build/lisa/lisa-net.a68`, the image for the Pi's SD card. It needs:

- an Aurora68 source tree: its `sdk/native` has `a68arm.h` (the native call's interface),
  `a68arm.ld` (the link script) and `mkblob.py` (which turns the linked program into an image);
- a GCC for AArch64 that takes `-mbig-endian` (the Pi's kernel is big-endian). The Makefile uses
  `ARMCC` and `ARMLD` if they are set, otherwise the first of `aarch64-linux-gnu-`,
  `aarch64_be-none-linux-gnu-`, `aarch64-elf-`, `aarch64-none-elf-` and
  `aarch64-unknown-linux-gnu-` it finds. Built here with Ubuntu's `gcc-aarch64-linux-gnu` 13 and
  with Arm's GNU toolchain 15.2 for `aarch64_be-none-linux-gnu`; neither gave a warning.

The image is freestanding. Its C library is Riptide's own (`src/amiga/libc.c` with the headers
in `src/amiga/include`, the same the Amiga build uses), so Aurora68's `a68arm_rt.c` is not
linked: both define `memcpy` and its relatives.

Size of the image (14 December 2026, GCC 13, `-O2`):

| Part | Bytes |
|---|---|
| Code and constant data | 384,252 |
| Initialised data | 588 |
| Zeroed data (bss) | 1,170,768 |
| of that: the heap (`CARD_HEAP_BYTES` in `card_os.c`) | 1,048,576 |
| of that: frames waiting to be sent | 49,152 |
| of that: screen bytes waiting to be shown | 8,192 |
| In memory, all of it | 1,555,608 (1.48 MiB) |
| The file `lisa-net.a68` | 388,044 |

The kernel keeps 4 MiB for all loaded images and gives an image 256 KiB of stack. The largest
stack frame in `src/lisa` is under 1 KB.

### With Lagoon

Either build takes `LAGOON=DIR`, a Lagoon source tree (github.com/farsonic/Lagoon, branch
`lisa-port`):

    make -f Makefile.lisa arm AURORA68=/path/to/Aurora68 LAGOON=/path/to/Lagoon

The card then also has Lagoon's file service, which the Lisa's Lagoon tool (Aurora68's tool 72)
uses for SMB, AFP and NFS shares: Lagoon's portable core and its `src/lisa` are compiled into the
same image, and the heap is 2.5 MiB in place of 1 MiB. On 15 December 2026, with GCC 13 and
LisaTCP's provider in it too: 582,088 bytes of code and data, 2,780,392 of bss, 3.21 MiB in
memory, which leaves the kernel's 4 MiB room for the Mandelbrot's ARM half and others. On
28 December 2026, after the file service moved into LisaTCP: 584,344 bytes of code and data,
2,788,680 of bss. Without `LAGOON` nothing changes, and a Lagoon tool is told that the network has no
file service.

Since 28 December 2026 the Lagoon tool does not load the card for itself. The owner asked "why can our
TCP stack only support one tool at a time?" and then "Share Lagoon's card": while Lagoon had loaded the
card, the kernel refused every other LisaTCP program. Now the card that serves all of them carries the
file service too, as LisaTCP's FILES operation, for one program at a time ([LISATCP.md](LISATCP.md),
section 16).

## The commands

The card greets with one line and a `> ` prompt. Backspace erases, Control-U erases the line,
Control-P brings the last line back.

| Command | What it does |
|---|---|
| `help` or `?` | The list. |
| `ping HOST [COUNT]` | ICMP echo, once a second, 56 data bytes. COUNT is 4 unless given; 0 goes on until stopped. Each answer with its time, then a summary. |
| `telnet HOST [PORT]` | A terminal session (port 23 unless given). Control-] leaves. |
| `host NAME` or `host ADDRESS` | The name's IPv4 addresses, or the address's name. |
| `ifconfig` | The interfaces: addresses (IPv4 and IPv6), the link, the DHCP lease, the frame counts. |
| `status` | The same with the routes, the name servers and the free memory. |
| `route`, `arp`, `netstat` | The routes, the neighbours, the connections. |

Apple-period on the Lisa (the terminal's break) or Control-C stops a running command.

Any other line goes to Riptide's configuration language, the one `riptide.conf` is written in
(docs/AMIGA.md), and its answer is shown. The card asks for an address by DHCP as soon as the
link is up; to set one by hand:

    dhcp en0 stop
    ifconfig en0 192.168.1.50/24
    route add default 192.168.1.1
    nameserver 192.168.1.1

`sysctl NAME`, `sysctl NAME=VALUE` and `sysctl -a` read and set the stack's tunables.
`host NAME ADDRESS`, with both, is the configuration's line for a name the card should know
without asking a server. Nothing is saved: the card has no disk, and it starts from DHCP each
time its program is loaded.

When the address changes while the prompt is empty, the card says so (`en0: the address is ...`).

### Telnet

The card is a dumb terminal and says so:

- It accepts the server's ECHO and SUPPRESS-GO-AHEAD. With the server echoing, each key goes as
  typed (Return as CR NUL). Without it, the card echoes and edits the line itself and sends it
  whole with CR LF.
- It answers TERMINAL-TYPE with `DUMB` and NAWS with the terminal window's columns and rows.
- It refuses every other option.
- Escape sequences (colours, cursor movement, window titles) are kept off the screen. A
  clear-screen sequence becomes a form feed, which the terminal takes as "clear". A line feed
  alone becomes a new line. Letters outside ASCII are shown as `?`.
- Control-] ends the session. So does Apple-period. Control-C goes to the server.

Full-screen programs (editors, `top`) will not work: there is no cursor addressing. A shell, a
BBS in plain mode, a router's console, a MUD do.

## How it works

`card_os.c` is the layer `rt_os.h` asks for, on the pattern of the Mac's (`src/mac/os_mac.c`):
one thread, no interrupts. The commands are written as plain blocking code. Wherever one would
wait (a sleep, a socket with nothing to read, a full screen buffer), `card_turn()` ends the
turn: it lets the stack do its work, moves waiting screen bytes and frames into the block, hands
the block over and comes back when the next turn starts, with the new keys and frames taken in.
When the card has more to show or is waiting for an answer from the network it sets
`LISACARD_C_MORE`, and the terminal comes back at once.

The two ports are thin. `port_arm.c`: the image's entry, the turn's end as the native call's ask,
the clock from the kernel's microsecond counter, the log through the kernel's. `port_host.c`:
the block read from standard input at a turn's start and written to standard output at its end,
the log on standard error (`-v` for more of it), the end when the input ends.

The heap is a fixed megabyte inside the image; the stack's buffers, sockets and tables come from
it. `status` shows what is free.

A terminal block of version 2 (`lisacard.h`, "The file service") carries two mailboxes after the
terminal's bytes, one for the tool's asks and one for the card's says (since 28 December 2026 the
Lagoon tool uses FILES instead, and on a LisaTCP block the mailboxes are the provider's: section 16
of LISATCP.md; version 2 still works). With such a block, `card_os.c` runs Lagoon's `files_main()` in
the commands' place: the same turns, the same stack,
the same blocking style. On the ARM the image maps the longer block itself (`port_arm.c` takes the
size from the native call's second argument), so the kernel moves only the frames as before; on
a PC `lisarun` hands the process the longer block.

How Lisa programs are to reach the network themselves, through this card, through a native
Riptide running on the Lisa's own 68000, or through any other card (an FPGA Lisa's included), is
written down in [LISATCP.md](LISATCP.md) (draft, 15 December 2026). The card is LisaTCP's first
provider (`ltcp.c`, the exchange's codec; `ltcp_prov.c`, the provider). Aurora68's kernel keeps
the card running itself and carries LisaTCP's exchanges for any number of Lisa programs (LISATCP.md,
section 15.3); to the card that is a version-3 block, whose extension holds one exchange
(section 15.2), and `card_os.c` then runs `ltcp_main()` in the commands' place. Aurora68 Network
uses it through the LisaTCP unit (section 15.4) and no longer shows this card's terminal; the
terminal's commands are still here for a tool that loads the card with a version-1 block.

## Limits

- `ping`, `telnet` and `host` use IPv4 only. IPv6 runs in the stack (the interface takes its
  addresses and answers pings and neighbour discovery; `ifconfig` shows them), but the commands
  do not connect over it yet.
- One command at a time, one telnet session.
- The card does not wrap long lines; the terminal wraps or clips at its right edge.
- The card's clock moves only when the terminal gives it turns. If the Lisa program is not
  running or is held up (a menu held down), nothing is answered meanwhile, pings included.
  Ping times cannot be finer than the turns are.
- The time of day is unknown to the card (no NTP is configured at the start; `ntp SERVER` sets
  it). Nothing here needs it.
- On the Pi the only randomness the card has is the microsecond clock and the arrival times of
  frames. That is enough for port numbers and DHCP, and no secret depends on it: telnet has
  none.
- Telnet sends everything in the clear, passwords included, as it always did.
- The card answers mDNS as `lisa.local` (the host name is `lisa` until `hostname` changes it).

## What was tested

On a PC (14 December 2026), `make -f Makefile.lisa check`, which runs `tests/lisa/run.sh`. It
needs to be root: it makes a TAP interface with addresses from the range kept for tests
(198.18.0.0/15), starts `testpeer.py` on it (a DHCP server, a DNS server, a telnet server and a
plain line service) and runs the card with `cardterm.py`, a terminal and host in one, from
`card.script`. It exits 77 where a TAP cannot be made. Passed, also with `SAN=1`:

- the address by DHCP, the notice, `ifconfig` and `status` with the route and name server;
- `ping` of the PC's end by address and by name; of an address that is not there, stopped by the
  terminal's break and by Control-C;
- `host` for a name that exists and one that does not;
- a telnet session: the server saw TERMINAL-TYPE `DUMB`, NAWS 80x24, its ECHO and
  SUPPRESS-GO-AHEAD accepted and NEW-ENVIRON refused; the banner's escape sequences and window
  title stayed off the screen; typed text came back by the server's echo; Control-] left and the
  server saw the connection close;
- the plain service in line mode: local echo, Backspace, the line sent whole, break closes;
- a refused connection;
- DHCP stopped and an address set by hand; a static host name; `arp`, `netstat`;
- the link taken down and brought back; a word that is no command.

`cardterm.py` also works by hand: `python3 tests/lisa/cardterm.py build/lisa/riptide-lisacard
--tap NAME` gives the card's prompt in a terminal (Control-\ ends), with the card on that TAP.

With Aurora68 the same day (its docs/28-lisa.md, section 33), under the Lisa's own terminal
program in the Lisa Office System:

- the PC process in Aurora68's PC emulator (`lisarun --card build/lisa/riptide-lisacard --net
  BASE`, the frames joined to a TAP by Aurora68's `tools/lisa/lisanet.py`): the address by DHCP,
  `ifconfig`, `ping` of the PC (4 of 4), a telnet session to a line server on the PC;
- the ARM image `lisa-net.a68` in Aurora68's kernel on QEMU's Pi 3, on the SD card image, with
  the kernel's test Ethernet: loaded (792 relocations applied), the greeting in the Lisa's
  window, the address by DHCP, `ping` of the PC (4 of 4), the same telnet session, and the Lisa
  shut down with the terminal open.

Not tested: a real Pi, with its WiFi or Ethernet under the card.

With Lagoon (15 December 2026): `sh tests/lisa/files_run.sh LAGOON_DIR`, root, a TAP with the
PC's end at 192.168.78.1, Lagoon's private Samba on port 4459 and `filesterm.py` in the tool's
place: a share opened with a name and password, its rows, a text file copied to "the Lisa" and
one back, a larger one as it is. Then in Aurora68's `lisarun` with Lisa OS and the Lagoon tool
itself (Aurora68's docs/28-lisa.md, section 51): connect, list, both copies each way, byte for
byte.

LisaTCP's provider (15 December 2026): `sh tests/lisa/ltcp_run.sh`, also run by `make -f
Makefile.lisa check`. It first checks the codec against LISATCP.md itself (`t_ltcp.c`), then, as
root, makes a TAP with the PC's end at 198.18.84.1, starts `testpeer.py` (with its TCP echo on
port 2327 and UDP echo on 2328) and runs `ltcpterm.py`, a Lisa program's side of LisaTCP, through
a version-3 block: every operation but SECURE and WAIT, the list in LISATCP.md section 15.1. All
passed, also with `SAN=1` and in the build with Lagoon (whose `files_run.sh` passed too). The PC
had no IPv6, so IPv6 was tried inside the card (`::1`) only. Not yet run: the provider in the ARM
image on QEMU or a Pi. A Lisa program using it, Aurora68 Network on the LisaTCP unit through the
kernel's card, was run in Aurora68's `lisarun` with this card as a process (LISATCP.md, section 15.4).

FILES (28 December 2026): `make -f Makefile.lisa check LAGOON=DIR BUILD=build/lisa-lagoon`. Until this
day `check` tested `build/lisa/riptide-lisacard` whatever `BUILD` said, so the build with Lagoon had not
been tested by it; now it tests the card it built. `ltcpterm.py`'s `files_tests()`: HELLO through FILES
answered with VIEW, a second program refused the service (neBusy) while it keeps the network (a socket
made meanwhile), a say not sent twice, the handover after BYE with a new session, the second program's
HELLO answered. Without Lagoon: FILES answered with neNoCap. All passed with both builds, and both ARM
images built. In Aurora68's `lisarun` (its docs/28-lisa.md, section 97): Lagoon and Aurora68 Radio at
once on this card as a process, a share of Lagoon's own SMB server on the PC listed, two files copied to
the Lisa and one back, byte for byte, while the radio played 2.3 MB that matched what the station sent.
`files_run.sh` (version 2) was not run again: the PC had no Samba.
