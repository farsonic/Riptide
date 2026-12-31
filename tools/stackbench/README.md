# StackBench: compare TCP/IP stacks on your own Amiga

My stack comparisons so far all ran in FS-UAE (`docs/COMPARISON.md`
sections 12 and 13). Emulator numbers aren't real Amiga numbers, so this
kit runs the same tests on a real machine. You build it on a PC,
copy one drawer to the Amiga and double-click Install. The Amiga then
reboots once per stack. Each stack gets the same tests on a fresh boot,
the results go to the PC, and when the last one is done the PC writes the
report. Afterwards the Amiga boots as normal again.

What each stack gets, with the same programs for all of them
(bsdsocket.library version 3 calls only):

* TCP: 2 MB downloads and uploads against the PC, three of each, medians
  (`netbench`, with the CPU time left idle);
* UDP: 3000 datagrams of 1400 bytes to the PC (`udpblast`), and how many
  arrived;
* TCP over 127.0.0.1, the stack on its own with no driver in the way;
* ten pings from the PC while the Amiga is idle;
* `stackprobe PERF PEER=pc`: about 220 feature and behaviour checks.

## What you need

* A PC (Linux, macOS, or Windows with WSL) on the same network as the
  Amiga, with `python3`, `curl` and an LHA unpacker (`lhasa` or `lha`). An
  LHA writer (`lha` or `jlha`) gives you an archive; without one you copy
  the drawer over yourself.
* Riptide built from this tree: `make -f Makefile.amiga TOOLCHAIN=gcc` and
  `make -f Makefile.amiga` (the vbcc build supplies netbench and udpblast).
* A free static address for the Amiga. Every stack gets the same one.
* The Amiga booting with no TCP/IP stack started by the system: take it
  out of `S:Startup-Sequence` or `S:User-Startup` for the run. If you have
  Roadshow installed, `LIBS:bsdsocket.library` stops AmiTCP from starting
  (Install warns you about that).

## Which stacks

| Stack | Where it comes from |
|---|---|
| Riptide | this tree (the gcc release build) |
| AmiTCP 3.0b2 | fetched from Aminet (`comm/net/AmiTCP-bin-30b2.lha`) |
| Roadshow | your archive: `--roadshow Roadshow-Demo-1.15.lha`. The demo is free from roadshow.apc-tcp.de; its licence doesn't allow passing it on, so the kit takes it from your copy. The demo stops after a while; one bench run fits easily. |
| AmiTCP_NG, AmiNetXDuo, PrismNet, tolunnet | `--dir NAME=DIR` with the drawer you unpacked or built (see the top of `make-kit.sh` for what each needs) |

Miami and MiamiDx need their settings made in their own GUI first, so the
kit doesn't do them (the emulator comparison did: `tests/amiga/run_fsuae_speedcmp.sh`).

## Build it

```
tools/stackbench/make-kit.sh --device a2065.device --unit 0 \
    --address 192.168.1.50 --peer 192.168.1.10 \
    --roadshow ~/Downloads/Roadshow-Demo-1.15.lha \
    --machine "A3000, 68030 25 MHz, A2065" ~/stackbench
```

`--address` is the Amiga, `--peer` is the PC. The gateway defaults to
the PC; `--gateway` and `--netmask` change that. `--stacks "riptide
roadshow"` picks which stacks run and in what order. You get:

* `~/stackbench/StackBench.lha` (and `StackBench/`): the Amiga drawer;
* `~/stackbench/StackBench-PC/`: the PC half.

Nothing from the downloads runs on the PC. They're only unpacked, each
into its own directory.

## Run it

1. On the PC: `python3 ~/stackbench/StackBench-PC/stackbench-peer.py`.
   It listens on TCP 7900, UDP 7901 and 7007/7009/7019, so let those
   through any firewall on the PC.
2. On the Amiga: unpack `StackBench.lha` onto a hard disk (not RAM:),
   open the drawer and double-click **Install**. The machine reboots into
   the first stack.
3. Wait. Each stack takes about five minutes plus a reboot. The PC prints
   what comes in.
4. The report is `StackBench-PC/results/REPORT.md`, with `summary.json`
   and every stack's raw files next to it.

To stop: press Ctrl-C in the boot window while it says "stack N of M",
or double-click **Uninstall**. A stack that hangs the machine just gets
skipped: reset, and the run carries on with the next one. If the PC
missed something, the files are also in `StackBench/results` on the
Amiga. Copy them over and run `stackbench-peer.py --report DIR`.

## What it changes on the Amiga

A block at the top of `S:User-Startup` (your old file is kept as
`S:User-Startup.stackbench`) and `ENVARC:StackBench/step`. Both go when
the run ends or you uninstall. Each stack's libraries and settings stay
in the kit's drawer. For the one boot a stack runs, `LIBS:` and `DEVS:`
look in that drawer first and then in `SYS:Libs` and `SYS:Devs`.

## Testing the kit

`tests/amiga/run_fsuae_stackbench.sh` builds a kit for FS-UAE's
`uaenet.device` and runs all of it: Install, a reboot per stack, the peer,
the report. It needs the FS-UAE from `tools/fs-uae` with
`0005-sana2-reset.patch`. Without that patch the emulator either froze on
the first reboot or, after it, handed every frame to the Amiga twice.
