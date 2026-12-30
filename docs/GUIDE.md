---
title: The Riptide Guide
subtitle: A TCP/IP stack for the Amiga, and how to drive it
version: 0.43
author: Francois Prowse
---

# Hello

G'day, and thanks for giving Riptide a go.

Riptide is a TCP/IP stack for AmigaOS 3.x. It gets your Amiga onto your
network and the Internet, and it does it properly: modern TCP, IPv6, DHCP,
DNS, the lot. It takes the place of the stack you might have now, and your
programs won't know the difference. Your browser, mail client, FTP program
and IRC client all keep working, because Riptide speaks the same language
they already use.

I wrote it because I wanted my Amigas on the network with a stack that is
looked after today, not one that stopped changing decades ago. Riptide
follows what the Linux kernel and the current RFCs do, bug fixes included,
and every change gets tested on emulated Amigas before it goes out.

This guide walks through everything Riptide does, one feature at a time.
You don't have to read it front to back. Install it, get online, then dip
in when you want to know what a button does or how to set something up.

## What you need

* An Amiga with a **68020 or better** (an A1200, A3000, A4000, an
  accelerated A500/A2000, a PiStorm or Emu68 machine, or an emulator).
* **AmigaOS 3.x** (3.1, 3.1.4, 3.2 and AROS all work).
* **Fast RAM**, ideally. Riptide is about 600 KB plus buffers. It runs on
  Chip RAM alone, but there won't be much left for anything else.
* A **network card with a driver**: SANA-II (the classic Amiga kind),
  netdev (the newer kind, like Emu68's genet.device 4.x) or MNI. In an
  emulator, uaenet.device does the job.
* Optional: **MUI 3.8 or later** for the nicer settings window. Without it
  you get a plain GadTools one that does the same job.

## What's in the box

| Thing | What it is |
|---|---|
| `Riptide` | The stack itself. Runs in the background. |
| `RiptidePrefs` | The settings window. Lives in `SYS:Prefs`. |
| `ip`, `ifconfig`, `route`, `arp`, `netstat` | Look at and change your network setup. |
| `ping`, `ping6`, `traceroute`, `traceroute6`, `host` | Is it up? How do I get there? What's its address? |
| `nc`, `ftp`, `speedtest` | Talk to other machines, move files, see how fast you are. |
| `sysctl`, `hostname` | Fine tuning and naming. |
| `rtdiag`, `rtcheck` | Gather a bug report; check the stack is alive. |
| `rtupdate` | Ask GitHub for a newer Riptide, check it's really mine, install it. |
| Docs and SDK | The full reference (`AMIGA.md`) and everything a programmer needs. |

If you want the full technical reference, every keyword and every option,
that's `AMIGA.md` in the Docs drawer. This guide is the friendly version.

# Installing

## The easy way

Unpack `riptide-0.43.lha` somewhere (RAM: is fine), open the `Riptide`
drawer and double-click **Install_Riptide**. It's a normal Amiga Installer
script.

* **Novice** asks nothing and uses sensible defaults.
* **Average** asks which bits you want and how your network is set up
  (DHCP or a fixed address, which network card).
* **Expert** also lets you pick where the programs go.

Not sure? Pick "Pretend to Install" first. It shows you everything it
would do without touching your disk.

Here's what the installer does for you:

1. **Looks for another stack.** If one is running it tells you how to turn
   it off. If it finds another stack's `bsdsocket.library` in `LIBS:` it
   offers to rename it to `bsdsocket.library.disabled`. It never deletes
   anything.
2. **Copies the programs** to `C:`, RiptidePrefs to `SYS:Prefs`, and the
   docs (and the SDK if you want it) to a `Riptide` drawer.
3. **Writes your settings** to `ENVARC:Riptide/riptide.conf`.
4. **Starts Riptide at boot** with a little block at the very end of
   `S:User-Startup`:

   ```
   ;BEGIN Riptide
   Wait 5
   Run >NIL: C:Riptide
   ;END Riptide
   ```

   It's always the last thing in there, after your drivers, and the
   `Wait 5` gives slow devices like USB network adapters time to turn up.

## Upgrading

Run the installer from the new version over the old one. That's it. Your
`riptide.conf` is kept, your startup block gets moved to the end if
something has crept in after it, and the programs are replaced. Only the
Expert level offers to replace your settings, and even then the old file
is kept as `riptide.conf.bak`.

Or let `rtupdate` do it. With [AmiSSL](https://github.com/jens-maus/amissl)
installed (5.1 or later; most of us have it for a browser or mail
already), it asks GitHub for you:

```
1> rtupdate
Asking GitHub (AmiSSL 6)...
Riptide 0.44 is out; this is 0.43.
"rtupdate INSTALL" downloads, checks and installs it.
1> rtupdate INSTALL
```

`INSTALL` downloads the archive, its `SHA256SUMS` and `SHA256SUMS.sig`,
checks the signature (made with a key of mine that never goes near
GitHub, so a swapped download won't pass), checks the checksum, unpacks
the archive itself and runs the installer for you. Nothing is installed
until everything matches. The connection to GitHub is checked properly
too (certificate, host name, TLS 1.2 or later), but that only keeps the
download private and tidy; the signature is what decides.

It's not quick on a stock A1200. Every HTTPS connection starts with a
handshake that's heavy on maths, there are seven of them, and the
signature check is another 25 seconds: on a 14 MHz 68020 an `INSTALL`
takes four or five minutes. An accelerator makes a big difference. The certificates have dates, so if the clock is way off you'll
get "not yet valid": `Riptide NTP SYNC` fixes that.

No AmiSSL? Download the `.lha`, `SHA256SUMS` and `SHA256SUMS.sig` from
the release page into one drawer and point rtupdate at it:

```
1> rtupdate FILE=RAM:riptide-0.43.lha
```

Same checks, same install. When it's done, restart Riptide or reboot.

## Uninstalling

Run the installer again and choose to remove Riptide. It takes out the
programs, the docs and the startup block. Your settings are only deleted
if you say so.

## The hard disk image

There's also `riptide-0.43.hdf`, a small hard disk image with everything
on it. It's handy for emulators and for PiStorm or Emu68 setups: mount it,
and the installer and programs are right there.

## In an emulator

FS-UAE and WinUAE both work well.

* **FS-UAE:** add `uae_sana2 = 1` and `network_card = a2065` to your
  config. That gives you `uaenet.device`.
* **WinUAE:** add uaenet.device under Hardware, Expansions.
* **In both:** turn off the emulator's own "bsdsocket.library emulation".
  Two stacks at once won't end well.

Then boot, open a Shell and type `Riptide STATUS`. If it shows your
interface with an address, you're online.

## Doing it by hand

If you'd rather do it yourself:

1. Copy `Riptide` and the tools from the `C` drawer to `C:`.
2. Put your settings in `ENV:Riptide/riptide.conf`, and a copy in
   `ENVARC:Riptide/` so it survives a reboot.
3. Start it from `S:User-Startup` or a Shell with `Run >NIL: Riptide`.

Want to watch what it's doing while it starts? Send its output to a window
instead: `Run >CON:0/0/640/100/Riptide Riptide`.

# Getting online

## Is it running?

Open a Shell and type:

```
1> Riptide STATUS
```

You get a summary of everything: your interfaces and their addresses, the
packet counters, DHCP, the routes, your DNS servers, and which programs
have the network open. If it says "Riptide is not running", start it with
`Run >NIL: Riptide`.

Then try a ping:

```
1> ping -c 3 aminet.net
```

Three replies means your Amiga is on the Internet. Done.

## DHCP or a fixed address

Most home networks hand out addresses with DHCP, and that's what Riptide
uses unless you tell it otherwise. If your router doesn't answer, Riptide
gives itself a `169.254.x.x` link-local address after 10 seconds, so you
can still talk to other machines on the same cable, and it keeps asking
for a proper address in the background.

A bit of background: DHCP ([RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)) is how your router hands out addresses,
the gateway and the DNS servers, so you don't have to type any of them.
The `169.254` fallback is IPv4 link-local addressing ([RFC 3927](https://www.rfc-editor.org/rfc/rfc3927)). It's what
lets two machines on a bare cable, or a network whose DHCP server has
died, still find each other.

Two things happen quietly here. The first time the router gives Riptide
an address, Riptide checks nobody's already using it
([RFC 5227](https://www.rfc-editor.org/rfc/rfc5227)) before it takes it.
That costs a few seconds, once. If something else has it, like a printer
someone set up by hand, Riptide says no thanks and gets another one,
rather than having both machines fight over it. And Riptide remembers
the lease in `ENVARC:Riptide`, so next time it starts it simply asks for
the same address again. That's quicker, and your Amiga keeps the same
address from one day to the next. `ip dhcp release dev eth0` gives the
address back if you really want a fresh one.

If you want a fixed address, set it on the **IPv4** page of
RiptidePrefs: pick **Static**, then type the address (like
`192.168.1.50/24`), and the gateway (your router, usually `192.168.1.1`).
Put your DNS server on the **Names** page.

## Changing settings without rebooting

This is one of my favourite bits. You never need to reboot to change your
network. Hit **Apply** in RiptidePrefs, or type `Riptide RESTART` in a
Shell, and Riptide reloads its settings while everything keeps running.
Your browser stays open, your IRC client stays connected (as long as its
address didn't change), and servers keep listening.

```
1> Riptide RESTART
Riptide: restarting the network...
Riptide: restarted (1 interface)
```

## Stopping Riptide

`Riptide QUIT` stops it. But if a program still has the network open,
Riptide won't quit, because yanking the libraries out from under a program
would crash it. It tells you how many programs are still holding on. Close
them, or use `RESTART` if all you wanted was new settings. Ctrl-C in
Riptide's window does the same as `QUIT`, and asks each program to let go.

# RiptidePrefs, page by page

RiptidePrefs is where you set everything up. Double-click it in
`SYS:Prefs`. If you've got MUI 3.8 or later installed you get the MUI
editor, with a page list down the left. If not, you get a GadTools window
with a Page cycle gadget at the top. Both have the same pages and the same
settings.

![The MUI editor on its IPv4 page](guide-img/prefs-ipv4.png)

## The buttons along the bottom

* **Save** keeps your settings for good (in `ENVARC:`) and uses them now.
  The old file is kept as `riptide.conf.bak`, just in case.
* **Use** uses them until the next reboot, without saving.
* **Apply** sends your changes to the running Riptide straight away and
  leaves the window open, so you can try something and see.
* **Cancel** (or Esc, or the close gadget) throws your changes away.

When a change needs the network restarted (a new card, a new address),
RiptidePrefs asks **Restart now** or **Later**. Restart now does a
`Riptide RESTART` for you and shows what Riptide said. Later keeps the
restart for the next Apply.

RiptidePrefs only touches the lines you actually changed. Your comments,
your blank lines, the order of things, lines it doesn't understand: all
left exactly as they were. Open it, Save without changing anything, and
the file is byte for byte the same.

## The keyboard

Everything works from the keyboard.

* The underlined letter of a setting jumps to it. On a check box or a
  cycle gadget it flips it (hold Shift to cycle backwards).
* `p` goes to the next page, `P` to the previous one.
* `s`, `u`, `a`, `c` are Save, Use, Apply and Cancel. Esc cancels.
* On list pages: `d` adds, `r` replaces the selected entry, `e` deletes
  it, `l` jumps to the line you type in (GadTools).

## The menus (MUI editor)

* **Project:** Open (a different riptide.conf), Save As, Save, Use, Apply,
  About, Support Riptide, Quit.
* **Edit:** Reset to Defaults puts every setting back to Riptide's
  default (lines it doesn't know about stay). Last Saved loads what's in
  `ENVARC:`. Restore goes back to what you had when you opened the window.
* **Settings:** Dark Theme, and Help Bubbles on or off.

Help bubbles are worth leaving on. Rest the pointer on any setting and it
tells you what it does and what the default is.

## About Riptide

The first page. The version, the licence, where the source lives, and a
**Buy its author a coffee** button. Riptide is free, and it takes a lot of
evenings, so if it's useful to you, that's how to say thanks. The button
opens your web browser if you have OpenURL installed; otherwise it shows
the address.

## Status

What Riptide is doing right now, updated every second while you look at
it. Nothing on this page changes anything.

* **At the top:** is it running, which version, how long it's been up, how
  much CPU it's using, and how much memory sockets and buffers take.
* **Graphs:** the last minute of traffic and CPU.
* **Tabs** (click, or press `1` to `5`):
  * *Interfaces:* each card and VLAN, its addresses, DHCP lease, speed in
    and out, and for WiFi the network name, signal and noise.
  * *Connections:* every TCP connection, where it goes, how fast, its
    round trip time, and which program opened it. Click one to see its
    graph.
  * *Names:* your host name, DNS servers, the name cache, and the time
    sync.
  * *Counters:* connections, resends, timeouts and the like.
  * *Routes:* where your packets go, and the neighbours Riptide knows.
* **Update:** every second, every 2 or 5 seconds, or Paused.

Drawing graphs costs a 68020 real effort. I timed it on an emulated
A1200 with a 256-colour screen: a download that used all the CPU ran 10
to 17% slower with the Status page open and updating every second, and
6 to 11% slower updating every 5 seconds. So if you're after every last
bit of speed for a big download, set Update to 5 seconds or Paused, go
to another page, or close the window. On a 68040 or 68060 you'll hardly
notice.

## Interface

Your network cards. Up to four of them.

* **Interface name:** what Riptide calls the card, like `eth0`.
* **Device:** the driver, like `a2065.device`, `uaenet.device` or
  `genet.device`.
* **Unit:** which card, if the driver handles more than one. Usually 0.
* **MTU:** the biggest packet. Leave it at 1500 unless you know better.
* **TCP window:** leave this empty. It's only for old FS-UAE builds that
  drop frames. Setting it on a real card makes downloads crawl.
* **Reads:** each one is a buffer held for the driver, so more costs
  memory. Only worth raising on a fast card (100 Mbit/s and up) with a
  fast CPU.
* **Reads:** how many receive buffers Riptide keeps queued with the
  driver. More can help a fast card.
* **Card off:** keeps the card's settings but stops using it. Apply takes
  it down along with its routes and addresses.
* **IPv4** and **IPv6:** switch each one off for all cards (you can't
  switch both off).

In the MUI editor there's a list of cards with **New card** and **Remove
card** buttons. Under the list it shows what kind of driver the card has
(SANA-II, netdev or MNI) and its version. Handy when you're not sure
which driver file you've actually got loaded.

## IPv4

How each card gets its address.

* **Mode:** DHCP or Static.
* **Address, Netmask, Gateway:** for a static address. You can type
  `192.168.1.50/24` and skip the netmask.
* **Link-local if no DHCP:** give yourself a `169.254` address while
  there's no DHCP server. On by default.
* **Link-local after:** how long to wait for a DHCP server first (10 s).
* **IPv6 on this card:** Default (follows the Interface page), On or Off.

With more than one card, the **Card** cycle at the top picks which one
you're looking at.

## IPv4 addresses

More IPv4 addresses on a card, up to eight. Only useful if you have
more than one network on the same cable; most people never need it. Useful if you run a server on
a second address, or sit on two networks on one cable. Type
`192.168.2.5/24`, pick the card, and Add.

## VLANs

VLANs (IEEE 802.1Q) split one cable into several separate networks: a
switch tags each packet with the network it belongs to. Handy for
keeping a lab or a retro corner apart from the family network without
another card. If you don't know whether your network uses VLANs, it
doesn't, and you can skip this page. If your network uses them, Riptide can join them, up to
eight. Give each one an ID, and say whether it gets its address from DHCP,
has a static one, or just comes up. You can set a priority, an MTU, and
IPv4, IPv6 and QoS for each one. A VLAN on `eth0` with ID 10 is called
`eth0.10`.

## Routes

Static routes, up to twelve, for when some network isn't behind your
default router. With one router at home you won't need any. Each one is a destination (`10.0.0.0/8`), and either a
gateway, an interface, or a type like Reject or Blackhole for networks you
want refused. IPv6 routes go here too.

## IPv6

Riptide does IPv6 out of the box. Most people never touch this page.

Why bother with IPv6 on an Amiga? More and more of the Internet is
reachable over it, some providers only hand out shared IPv4 addresses
now, and with IPv6 your Amiga gets real addresses of its own. Riptide
does it the way current operating systems do: it builds its own
addresses from what the router announces (SLAAC, [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862)), checks nobody
else is using them, and keeps a stable address that doesn't give your
card's MAC address away to every site you visit.

* **Router advertisements:** take addresses, routes and DNS servers from
  your router (SLAAC). On by default.
* **Temporary addresses:** (only if privacy towards the sites you visit
  matters to you; each one is another address to look after) extra
  addresses that change every so often,
  so the sites you visit can't follow your Amiga around by its address
  ([RFC 8981](https://www.rfc-editor.org/rfc/rfc8981)). Off, Create, or Prefer them for outgoing connections.
* **Address identifiers:** Stable ([RFC 7217](https://www.rfc-editor.org/rfc/rfc7217), the default) gives one address
  per network that stays the same, but isn't built from your card's MAC.
  From the MAC is the old way (EUI-64), for networks that expect it.
* **Duplicate checks:** Duplicate Address Detection ([RFC 4862](https://www.rfc-editor.org/rfc/rfc4862)) asks the
  network whether anyone already has the address before using it. 0
  turns it off and saves a second at start, if you're sure.
* **Announce new addresses:** tell the router about a new address
  straight away ([RFC 9131](https://www.rfc-editor.org/rfc/rfc9131)), so the first packets to it aren't lost while the
  router works out where you are.

## IPv6 addresses

Fixed IPv6 addresses, up to eight, like `2001:db8::5/64`. Tick off "Check
for duplicates" only if you're sure.

## Names

* **Host name** and **Domain:** your Amiga's name, like `amiga4000` and
  `home.lan`.
* **DNS servers 1 to 3:** leave them empty with DHCP; your router hands
  them out.
* **EDNS size:** EDNS(0) ([RFC 6891](https://www.rfc-editor.org/rfc/rfc6891)) lets a DNS server send a bigger answer
  in one packet instead of a truncated one. Riptide uses 1232 bytes, the
  size the DNS world settled on so answers never need fragmenting. Leave
  it empty. 0 turns it off if some old router chokes on it.
* **DNS over TCP:** when an answer is too big even so, Riptide asks
  again over TCP ([RFC 7766](https://www.rfc-editor.org/rfc/rfc7766)) rather than giving up.

## Hosts

Names that don't need a DNS server, up to sixteen, like `printer
192.168.1.9`. It's the hosts file, without having to edit one.

## Time

* **NTP time sync:** set the Amiga's clock from the network. The servers
  come from DHCP if you leave them empty, otherwise `pool.ntp.org`.
* **NTP servers:** your own, if you want.
* **Time zone:** `auto` takes it from your Locale preferences, or type
  `+10:00`.
* **mDNS responder:** answer to `yourname.local` on the network, so other
  machines can find your Amiga without DNS. It's Multicast DNS ([RFC 6762](https://www.rfc-editor.org/rfc/rfc6762)),
  the same thing Macs, Linux and Windows use to find each other at home.
  It answers every `.local` question it hears, which on a busy home
  network is a steady trickle of small work; switch it off if you never
  use `.local` names.

NTP ([RFC 5905](https://www.rfc-editor.org/rfc/rfc5905)) is the Internet's time protocol. Riptide asks a few servers,
works out how long the answer took to come back, and corrects the clock
for it, so your Amiga's clock is right to within a few milliseconds
instead of drifting a minute a month.

## TCP

TCP is the protocol under almost everything you do: the web, mail, FTP,
IRC. Riptide's TCP follows the current standard ([RFC 9293](https://www.rfc-editor.org/rfc/rfc9293)) and what Linux
does today, which matters more than you'd think: old stacks are slow on
fast links, and some of their behaviour is now known to be unsafe.

* **Quick ACK, Delayed ACK segments, Delayed ACK limit:** how quickly
  Riptide acknowledges data. Waiting a moment and acknowledging two
  packets at once halves the acknowledgements (and the CPU they cost),
  but at the start of a transfer quick acknowledgements get the sender
  up to speed faster. The defaults do both.
* **ECN:** Explicit Congestion Notification ([RFC 3168](https://www.rfc-editor.org/rfc/rfc3168)). A router that's
  getting busy marks your packets instead of dropping them, so TCP slows
  down a little before anything is lost, rather than after. Fewer
  resends, smoother transfers.

## Firewall

The Firewall heading has six pages: **Policy**, **Rules**, **Zones**,
**Apps**, **Log** and **Report**. They're all explained in
[The firewall](#the-firewall) below, so here's just how they work.

![The Rules page](guide-img/prefs-rules.png)

The Rules page looks like a firewall's policy table: one line per rule,
read from the top, with the four defaults in italics at the bottom. **Add**
and **Edit** open the rule window. **Move up** and **Move down** change
the order, or drag a line where you want it (in the MUI editor). Order
matters: the first rule that matches decides.

![A rule being edited](guide-img/prefs-rule-window.png)

The rule window is laid out the way you'd say it out loud: who it's
from (Source), where it's going (Destination), what it is (Service) and
what to do (Action). Leave a field empty and it matches anything. The
**»** buttons next to Zone and Apps list the zones and apps you've got;
pick one and it goes in the field.

On **Policy** you set the four defaults: what happens to whatever no
rule decides, going out and coming in, for IPv4 and IPv6. **Zones** and
**Apps** are lists you add to like the others. **Log** is where the log
goes besides memory: a file, a syslog server, or both.

![The Report page](guide-img/prefs-report.png)

**Report** has no settings. It asks the running Riptide what the
firewall has been up to: how much it let through and turned away, your
rules from most used to least (with a little bar so the busy ones stand
out), which programs and addresses got turned away most, and a short
list of things worth a look: a rule that can never match, rules nothing
has used yet, connections to addresses no DNS lookup gave, inbound
traffic let in by default. **Refresh** asks again. It's the same text as
`Riptide POLICY REPORT` in a Shell, and ARexx scripts can read it too.

## Advanced pages

Everything from here on has good defaults, and empty or Default always
means "Riptide's built-in value". Have a look, but you don't need to.

* **Connecting:** TCP Fast Open ([RFC 7413](https://www.rfc-editor.org/rfc/rfc7413)) sends the request along with the
  connection set-up when you go back to a server you've talked to
  before, which saves a whole round trip. It's for programs that ask for
  it, or for every connection if you switch that on. Also how long to wait for a
  reply to a connection attempt and how fast to give up, and MTU probing
  ([RFC 4821](https://www.rfc-editor.org/rfc/rfc4821)): some paths silently eat big packets, and probing finds the size
  that gets through instead of the connection hanging. Only worth
  turning on if connections through a VPN or a PPPoE line hang on big
  transfers.
* **Ports:** the connect timeout, what to do when a host says it's
  unreachable, TIME_WAIT reuse, and the range of local ports. Riptide
  picks the local port of each connection from that range in a way an
  outsider can't predict
  ([RFC 6056](https://www.rfc-editor.org/rfc/rfc6056)), which makes it much harder for someone to inject fake packets
  into your connections.
* **Keepalive:** every so often send a tiny probe on an idle
  connection. It keeps home routers from forgetting a quiet connection
  (your telnet session that sat idle over lunch), and finds connections
  whose other end has gone away. For every connection or just those
  that ask for it.
* **Background:** this one's good. Tell Riptide which programs are
  "background" (say `AmiFTP` or `wget*`), or which ports, and their
  transfers politely step aside when you're doing something else. LEDBAT
  does the clever bit. Your big download no longer makes your IRC lag. It costs nothing when
nothing is marked as background, and very little when something is.
* **Memory:** how much memory sockets may use before Riptide gets
  careful. Empty means "work it out from the free memory".
* **Happy Eyeballs:** with both IPv4 and IPv6, try both and use
  whichever answers first ([RFC 8305](https://www.rfc-editor.org/rfc/rfc8305)). It only matters if your network has
both IPv4 and IPv6. Without it a site whose IPv6 is broken
  makes you wait for a timeout before falling back to IPv4; with it you
  never notice.
* **QoS:** priority bands for what goes out of the card first, so a
  Shell session or a game isn't stuck behind a big upload. It only helps
  when the line out is full (big uploads, or a 10 Mbit/s card); with a
  fast card on a 68020 the CPU runs out before the line does, so there's
  nothing to sort. Rules can
  also mark packets with a DSCP value ([RFC 2474](https://www.rfc-editor.org/rfc/rfc2474)) for routers that honour
  them.
* **QoS rules:** which traffic goes in which band: by port, by protocol,
  or by program name. Up to sixteen rules.
* **Neighbours:** fixed ARP ([RFC 826](https://www.rfc-editor.org/rfc/rfc826)) and IPv6 neighbour ([RFC 4861](https://www.rfc-editor.org/rfc/rfc4861)) entries, for a
  device that never answers ARP, or to pin a server's hardware address.
* **Other lines:** anything in your riptide.conf that RiptidePrefs doesn't
  edit itself, so you can still change it here.
* **Counters:** every count Riptide keeps, in plain words, with how fast
  each one is changing. **Zero** (`z`) starts counting from now (Riptide's
  own counters aren't touched), **Since start** (`t`) goes back, and
  **Refresh** (`f`) reads them right now.

## The GadTools editor

No MUI? You get the GadTools editor: the same pages and settings, in a
plain window that needs nothing but your ROM. It edits the first card
only (there's no room for a card chooser); for the others, use the MUI
editor or the Other lines page. Its Status page is seven lines of text.
You can also ask for it on purpose with `RiptidePrefs GADTOOLS`.

## From a Shell

```
RiptidePrefs [FROM=file] [USE] [SAVE] [PUBSCREEN=name] [GADTOOLS]
             [PAGE=name] [THEME=DARK|LIGHT]
```

* `PAGE=Names` opens on that page.
* `RiptidePrefs USE` copies your saved settings to `ENV:` without opening
  a window. `RiptidePrefs FROM=RAM:test.conf SAVE` saves a file you made.
* The same words work as tool types in the icon.

Start RiptidePrefs while it's already open and it just brings the open
window to the front.

# The settings file

Everything RiptidePrefs does ends up in `ENVARC:Riptide/riptide.conf`, a
plain text file. You can edit it with any editor if you prefer. Here's a
typical one:

```
# my A1200
interface eth0 device=a2065.device unit=0
dhcp eth0
hostname amiga1200
domain home.lan
ntp on
timezone auto
```

And with a fixed address:

```
interface eth0 device=a2065.device unit=0
ifconfig eth0 192.168.1.50/24 up
route add default 192.168.1.1
nameserver 192.168.1.1
hostname amiga1200
```

Lines starting with `#` are comments. After editing it, `Riptide RESTART`
picks up the changes. If there's a mistake, Riptide tells you which line,
and carries on with the rest.

# Network cards

## SANA-II

The classic Amiga driver. Most cards have one: `a2065.device`,
`ariadne.device`, `prism2.device`, `uaenet.device` in emulators, and so
on. Put the file in `DEVS:Networks` and name it on the Interface page.

## netdev

The newer driver interface. Emu68's `genet.device` 4.x on the Raspberry
Pi is netdev. Riptide works out which kind a driver is by itself and shows
it in RiptidePrefs, so you just name the device.

## MNI

The MNI driver interface works too: name the `.mni` driver as the device.

## WiFi

Riptide doesn't pick networks or handle WiFi passwords. That stays with
your WiFi tool (WirelessManager, or your driver's own). But it notices
when the WiFi connects, takes the address the network hands out, and shows
the network name, signal and noise in `Riptide STATUS` and on the Status
page.

## Cables in and out

Riptide notices when a link goes down and comes back, if the driver tells
it. Unplug the cable and your addresses are kept. Plug it back in and
Riptide checks its DHCP lease straight away, tells the network it's back,
and asks the IPv6 router again. Move to a different network and you've got
a new address in a few seconds.

# Names and time

## DNS

Riptide has its own resolver with a cache. It asks your DNS servers in the
right order, falls back to TCP for big answers, and keeps failed lookups
for a short while so a broken name doesn't keep you waiting. From a Shell:

```
1> host aminet.net
1> Riptide DNS            ; what the resolver is doing
1> Riptide DNS FLUSH      ; forget everything it has cached
```

On an IPv6-only network with NAT64, the router can announce its NAT64
prefix ([RFC 8781](https://www.rfc-editor.org/rfc/rfc8781)). Riptide then
asks DNS servers inside that prefix last, because they only reach the
IPv4 Internet through the translator
([RFC 10001](https://www.rfc-editor.org/rfc/rfc10001)). Most home networks
don't have this; `Riptide DNS` shows the prefix when there is one.

## .local names

With the mDNS responder on, your Amiga answers to `amiga1200.local` (its
host name plus `.local`) without any DNS server. Other Macs, PCs and
phones on your network can find it by that name, and Riptide can look up
`.local` names too.

## The clock

With NTP on, Riptide sets your clock from the network and keeps it right.
It can write the time to your battery clock too.

```
1> Riptide NTP STATUS     ; when it last synced, how far off it was
1> Riptide NTP SYNC       ; sync right now
1> Riptide TIMEZONE +10:00
```

# Speed, priority and the background

## Background transfers

This is LEDBAT ([RFC 6817](https://www.rfc-editor.org/rfc/rfc6817), and [RFC 9840](https://www.rfc-editor.org/rfc/rfc9840) for downloads), the same idea BitTorrent
clients and operating system updates use: a background transfer
watches how long its packets take, and as soon as the delay starts to
climb (because something else wants the line) it eases off. When the
line is quiet again it takes all of it. Normal connections use CUBIC
([RFC 9438](https://www.rfc-editor.org/rfc/rfc9438)), the same as Linux.

Tell Riptide a program is "background" and its transfers back off when
anything else needs the line. The browser stays snappy while AmiFTP pulls
down a 50 MB archive. Set it on the Background page, or from a Shell:

```
1> Riptide BACKGROUND program=AmiFTP,wget*
1> Riptide BACKGROUND            ; show the rules
1> Riptide BACKGROUND CLEAR
```

## QoS

QoS bands send interactive traffic first. Turn them on on the QoS page and
add rules on QoS rules: by port (`22,23` for SSH and Telnet), by program,
with a priority of interactive, default or bulk.

## What costs CPU, and what doesn't

On a 68020 every bit of CPU shows up in your transfer speed, so here's
the short version:

| Costs noticeable CPU while on | Costs next to nothing |
|---|---|
| The Status page, while it's on screen (graphs) | Background transfers (LEDBAT) |
| Packet capture | ECN, Fast Open, Happy Eyeballs |
| The debug log, the verbose one most of all | Keepalive, NTP |
| The profiler | DNS cache, EDNS, DNS over TCP |
| Logging every session (`log=all`) on a busy rule | The firewall's rules and session table |
| `speedtest` itself (it's measuring the CPU as much as the line) | IPv6 with nothing to do |

If a download seems slow, close RiptidePrefs (or leave the Status page)
and check that capture and the debug log are off (`Riptide CAPTURE
status`, `Riptide DEBUG STATUS`) before blaming the network.

## How fast am I?

```
1> speedtest
```

It's a speedtest.net test, with the same options as the well-known
speedtest-cli. `speedtest --simple` gives just the three numbers.
`speedtest --list` shows the servers near you.

# The firewall

Riptide has a firewall built in. It's the kind of security policy you
get on a Palo Alto or a FortiGate box at work, cut down to what one
machine needs: it decides which programs on your Amiga may connect
where, and who on the network may connect to your Amiga. It doesn't
route, it doesn't do NAT, it doesn't share your connection. It looks
after this one computer.

Why would an Amiga want one? A few reasons:

* **Old programs talk to old places.** Plenty of Amiga software was
  written when the Internet was a friendlier place. Some of it phones
  home to servers that now belong to someone else entirely. A rule can
  stop that, and the log tells you it tried.
* **Servers you forgot you were running.** An FTP server or a Telnet
  daemon is fine at home and a bad idea on a hotel's WiFi or a
  dial-up line. Zones let you trust one network and not the other.
* **Seeing what's going on.** Even if you allow everything, the firewall
  can log every connection: which program, where to, how much, how long.
  That's handy when something's slow, or when you just want to know.

It's off until you add a rule or change a default, and then it costs
very little (see [what it costs](#what-it-costs)).

## Rules, and how they're read

A rule says: *this kind of traffic gets this action*. You can match on
the program, the other end's address, the protocol and port (or an
**app**, which is a name for a set of ports), and the **zone**. Leave
something out and it matches anything.

The rules are read from the top and **the first one that matches
decides**. Whatever no rule matches gets the default at the bottom.
IPv4 and IPv6 each have their own rules and defaults, one set going out
and one coming in. That's exactly how commercial firewalls do it, so if
you've used one, you already know how this works.

There are three actions:

* **Allow** lets it through.
* **Deny** says no, politely. A program on the Amiga gets an error
  straight away ("permission denied") and nothing is sent. Someone
  connecting in gets a reset, so they know straight away it's closed.
* **Drop** says nothing at all. Going out, nothing is sent and the
  program's connection times out; coming in, the other side hears nothing, as if your Amiga wasn't
  there. With the inbound default on drop, a port scan sees nothing at
  all, closed ports included.

Here's a sensible start for an Amiga at home, in the settings file or
typed after `Riptide`:

```
zone Home eth0 in=allow
policy ipv4 out deny name="No telemetry" program=Tracker log=all
policy ipv4 in allow name="Ping" app=ping
policy ipv4 in default deny
policy ipv6 in default deny
```

Everything goes out except the program called Tracker. The home network
can reach the Amiga. Anyone else gets turned away, except for pings.

Addresses can be names, too: `address=*.ads.example,tracker.example`.
Riptide doesn't look the name up to check. It uses the name it already
has for the address: your hosts file, its DNS cache, or the answer a
program got when it looked the name up itself. So a program that
connects to a bare address no lookup ever gave won't match a name rule.
That's one more reason the log marks those `(no DNS)`.

Not sure what a rule will do? Ask:

```
1> Riptide POLICY TEST out AmiFTP 192.0.2.7 21/tcp
1> Riptide POLICY TEST in - 192.0.2.7 23/tcp ppp0
```

It tells you which rule (or default) would decide, without sending
anything. `Riptide POLICY` lists your rules with how many times each has
matched, which is the quickest way to find a rule that never does
anything.

It also spots a rule that *can't* do anything, because one above it
already takes everything it would. Say you allow IBrowse out on ports 80
and 443, then further down deny IBrowse on port 80. The deny never gets
a look in. `Riptide POLICY` marks it with `^ never matches: rule 1
"Web" above takes everything it would`, and the same goes in the log
when you add it. Drag it above the other one, or make the first rule
narrower. It only says so when it's sure, so a rule it doesn't mark can
still be one that never happens to match.

## Zones

A zone is a name for one or more interfaces: `Home` for your Ethernet,
`Public` for the WiFi or the dial-up. Rules can say `zone=Home`, and a
zone can have its own inbound default:

```
zone Home eth0 in=allow
zone Public ppp0 in=drop
```

This is the same idea as Windows asking whether a new network is
Private or Public. Your home network gets in; on the public one your
Amiga goes quiet. Any interface you haven't put in a zone is in the zone
called `Other`.

## Apps

Nobody wants to remember that mail is ports 25, 110, 143, 465, 587, 993
and 995. So Riptide has apps: `web`, `mail`, `ftp`, `ssh`, `dns`, `irc`,
`smb` and 30-odd more, and a rule can just say `app=mail`. You can make
your own, for a game say:

```
policy app Games tcp/27015 udp/27015-27030
policy ipv4 out allow name="Play" program=Quake* app=Games,ping
```

`Riptide POLICY APPS` lists them all.

## Setting it up, page by page

Here's how I'd set up a firewall from nothing in RiptidePrefs. You can do
the same with lines in the settings file (each page says which lines
it writes), but the pages make it hard to get wrong.

**1. Decide what you trust (Zones).** Start here, not with the rules,
because rules and defaults both lean on zones. Put each network card or
VLAN you trust in a zone: type a **Name** (`Home`), the **Interfaces**
(`eth0`, or `eth0,eth0.10` for more than one), choose what comes in by
default (**Inbound**: As policy, Allow, Deny or Drop) and what it logs,
then **Add**. Anything you don't put in a zone is in `Other`, so a
card you plug in later is untrusted until you say otherwise.

![The Zones page, with Home picked](guide-img/prefs-zones.png)

**2. Set the defaults (Policy).** Four cycle gadgets: what happens to
traffic no rule decides, in and out, IPv4 and IPv6. Out of the box it's
all allow, and the firewall stays off. My usual is **Inbound: Deny** for
both, **Outbound: Default (allow)**. Then nothing gets in unless a zone
or a rule lets it, and your programs work as before. If you'd rather your
Amiga didn't answer at all from outside, pick **Drop**: deny sends a
"no" (a TCP reset or an ICMP message) so the other end gives up at once,
drop says nothing, so it looks like nobody's home.

![The Policy page](guide-img/prefs-policy.png)

**3. Name what you need (Apps).** Only if the built-in apps don't cover
it. A game or a server on odd ports gets a **Name** and its **Protocols
and ports**, written like `tcp/27015 udp/27015-27030`. Then rules can
say `app=Games` and the list stays readable.

![The Apps page with a game's ports](guide-img/prefs-apps.png)

**4. Write the rules (Rules).** **Add...** opens the rule window. Fill
in only what matters and leave the rest empty, which means "any". For
"Tracker may not go anywhere" that's a Name, Direction Outbound, the
Program, and Action Deny. The **»** buttons give you the zones and apps
you already have, so you don't have to remember the spelling.

![A deny rule for one program](guide-img/prefs-rule-window.png)

Order matters, so put narrow rules above wide ones: "deny Tracker"
before "allow web". If you get it backwards, the Rules page marks the
rule that can never match, and adding it puts a warning in the log.

**5. Say where the log goes (Log).** A **Log file** (I use a file on a
hard disk, not RAM:, so it survives a reboot) with its **File size**
and how many **Old files** to keep, and a **Syslog server** if you want
the log on a PC (see [Watching it on a PC](#watching-it-on-a-pc)). Left
empty, the log stays in memory, where `Riptide POLICY LOG` shows it.

![The Log page with a file and a syslog server](guide-img/prefs-log.png)

**6. Try it before you trust it.** Press **Use** (or **Apply** to keep
the window open) and then ask Riptide what it would do, without sending
anything:

```
1> Riptide POLICY TEST out Tracker 203.0.113.5 80/tcp
deny by rule "No telemetry"
1> Riptide POLICY TEST in - 192.0.2.7 21/tcp eth0
allow by zone Home's inbound default
```

Then use the Amiga for a day and look at the Report page. Rules with no
hits, programs turned away that you didn't expect and traffic let in by
a default are all listed there, and they're usually where the next
change comes from. When it's right, **Save**.

## Recipes

A few setups I've found useful, as settings-file lines. Each one is a
whole firewall: put it in, change the names to yours, and it works.

**Home only, nothing in from anywhere else.** The most common one. The
home network can reach your servers (FTP, a web server, Samba), the
rest of the world can't, and going out nothing changes:

```
zone Home eth0 in=allow
policy ipv4 in default deny
policy ipv6 in default deny
```

**Public WiFi or a hotel.** Your Amiga goes quiet on the untrusted
network, but you can still ping out and browse:

```
zone Home eth0 in=allow
zone Public wlan0 in=drop log=denied
policy ipv4 in default drop
policy ipv6 in default drop
```

Here `drop` rather than `deny`, so a port scan gets nothing back at all.

**Only the programs I know.** The strict one: going out, only the
programs you've named get through, and everything else is turned away
and logged. Good for finding out what an old program is really doing:

```
policy ipv4 out allow name="Browsers" program=IBrowse,AWeb*,NetSurf app=web,dns
policy ipv4 out allow name="Mail" program=YAM,SimpleMail app=mail,dns
policy ipv4 out allow name="IRC" program=AmIRC,WookieChat app=irc,dns
policy ipv4 out allow name="Clock" app=ntp,dns
policy ipv4 out default deny
```

On IPv6 the same rules again with `ipv6`, or `policy ipv6 out default deny`
and let programs fall back to IPv4. Riptide's own lookups and DHCP aren't programs, so they never need a
rule. The lookups your programs ask for are theirs, which is why each
rule has `dns` in it. Watch the log for a day: anything turned away that
you want goes in a rule.

**Block one program, allow the rest.** For the old game that phones
home:

```
policy ipv4 out deny name="No telemetry" program=Tracker log=all
```

**A server for one machine.** Your Amiga runs an FTP server, and only
your PC at 192.168.1.10 may use it:

```
policy ipv4 in allow name="FTP from my PC" address=192.168.1.10 app=ftp log=all
policy ipv4 in deny name="No FTP" app=ftp log=all
```

The second rule is there to make it plain in the log that someone else
tried. With `policy ipv4 in default deny` it isn't needed.

**Log everything for ELK.** Allow it all, but log every session's start
and end with its program, bytes and time:

```
zone Home eth0 log=all
policy syslog 192.168.1.10:5514
```

That costs a syslog packet at the start and end of every connection. On
a busy browser that's a few a second, which a 68030 won't notice, but if
you're downloading over a slow serial link, `log=denied` is kinder.

## Sessions

The firewall is *stateful*. It checks a connection once, when it
starts, and from then on it keeps it in a table of sessions, along with
the replies. It doesn't look at every packet. That's how real firewalls
work too, and it's why it costs so little.

```
1> Riptide POLICY SESSIONS
sessions: 3 of 128 (interim every 300 s, UDP idle 60 s)
#41 TCP out established 10.0.0.15:49152 -> 93.184.216.34:443
    (www.example.com) IBrowse "Web" web Home 312s
    sent 18311 received 2204811
#43 TCP in  established 10.0.0.15:21 <- 10.0.0.7:51003
    ftpd "FTP from the lab" ftp Lab 4s sent 512 received 88
#44 UDP out open 10.0.0.15:5000 -> 203.0.113.12:27015
    quake "Games" Games Home 90s sent 14402 received 51230
```

(Each session is one line on screen; they're wrapped here to fit.)

That's every open connection: who, where to, which rule let it through,
and how much has gone each way. On a busy machine you can narrow it
down, the same way you would with `show session` on a firewall:

```
1> Riptide POLICY SESSIONS program=AWeb*
1> Riptide POLICY SESSIONS proto=tcp dir=in
1> Riptide POLICY SESSIONS host=*.aminet.net
1> Riptide POLICY SESSIONS sort=bytes limit=10    ; the ten biggest
1> Riptide POLICY SESSIONS 41                     ; one in full
1> Riptide POLICY SESSIONS CLEAR 41               ; hang it up
```

`CLEAR` also takes the same filters (`CLEAR program=quake`) or `ALL`.

UDP has no "goodbye", so a UDP conversation ends after a minute of
quiet. And if you change a rule while things are connected, every
session is checked again straight away. Anything the new rules don't
allow is hung up. That's the bit people expect and plenty of simpler
firewalls don't do.

## The log

The log is where the firewall earns its keep. By default it records
what it turned away. Give a rule (or a zone) `log=all` and it records
the sessions it lets through as well: a line when each one starts, an
update every five minutes for long ones, and a line when it ends, with
the bytes, the packets and why it ended.

```
1> Riptide POLICY LOG
2026-12-30 14:05:09 deny in "default" - ICMP 192.0.2.99:0
    -> 10.0.0.15:0 eth0 (and 2 more)
2026-12-30 14:06:02 dns IBrowse www.example.com A+AAAA NOERROR
    2 answers 2606:2800:21f:cb07::1 41 ms
2026-12-30 14:11:14 allow out "Web" IBrowse TCP 10.0.0.15:49152
    -> 93.184.216.34:443 (www.example.com) sni www.example.com
    eth0 #41 end tcp-fin 312s, sent 18311, received 2204811
```

(Wrapped here too.) The first is someone pinging from outside, turned
away three times. The second is IBrowse looking up a name. The third is
a secure web connection ending normally after five minutes.

`Riptide POLICY LOG SAVE RAM:log.txt` puts the whole log in a file,
which is handy for sending someone or keeping before a reboot.
`netstat -T` shows the firewall's view of each TCP connection too: its
session number, the rule that let it through, its app and zone.

Two more things go in the log while the firewall is on:

* **Every name a program looks up** (the `dns` lines): which program,
  what name, what it got back and how long it took. It's the quickest
  way to see what a new program talks to. `Riptide POLICY DNSLOG OFF`
  turns these off if you'd rather not keep them.
* **Which website an HTTPS connection is for.** A secure connection's
  first message names the site it wants (that's SNI,
  [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066)), so the log can
  say `www.example.com` even when the address belongs to a big shared
  network that hosts thousands of sites. Riptide only reads that one
  name and changes nothing.

Memory holds the last 320 entries. To keep more, send them to a file
that starts afresh when it gets big, or to a syslog server, on the
Firewall's Log page or like this:

```
policy logfile RAM:firewall.log size=256 keep=3
policy syslog 192.168.1.10
```

What goes to syslog is laid out the way commercial firewalls send
theirs (`key=value` pairs: the addresses and ports, the program, the
rule, the zones, the bytes, the TCP state), so anything that reads a
firewall's log can read Riptide's.

### Watching it on a PC

A log is handy, but a picture of a week of it is better. If you've got a
PC with Docker, the Riptide source has a ready-made Elasticsearch,
Logstash and Kibana setup (the "ELK stack") in `tools/elk`. Riptide sends
its log to the PC, the PC fills in where each address is and who owns
it, and Kibana draws it.

You need a PC on your own network with Docker and Docker Compose, about
3 GB of memory to spare, and the Riptide source. Then:

1. **Start it on the PC.** From the top of the Riptide source:

   ```
   make elk-up
   ```

   The first time, Docker fetches Elastic's images (about 1.5 GB), so
   give it a few minutes. After that it starts in about a minute, and it
   keeps running until you say `make elk-down`. The log stays on the PC
   between runs.

2. **Point Riptide at it.** On the Amiga, with your PC's address:

   ```
   1> Riptide POLICY SYSLOG 192.168.1.10:5514
   ```

   or put `policy syslog 192.168.1.10:5514` in the settings file, or
   type it on the Firewall's Log page. Port 5514, not syslog's usual 514,
   so nothing on the PC needs to run as root. If the PC has a firewall
   of its own, let UDP 5514 in.

3. **Say what to log.** What no rule decides going out is logged
   anyway. For the rest, give the rules you care about `log=all`:

   ```
   policy ipv4 out allow name="Web" app=web log=all
   policy ipv4 in allow name="FTP from home" zone=Home app=ftp log=all
   ```

4. **Open Kibana** in a browser on the PC:
   <http://localhost:5601/app/dashboards#/view/rt-dashboard> (or the PC's
   address instead of `localhost` from another machine). Set the time at
   the top right to the last hour or the last week.

Each entry is one line of `key=value` pairs, the way commercial
firewalls send theirs. Here's a secure web connection ending (one line
really; wrapped here to fit):

```
<134>1 2026-12-30T22:15:47+00:00 amiga1200 Riptide - end - event=end
  action=allow fw_action=permit session_id=5 dir=out rule="Browsers"
  app=web family=ipv4 proto=TCP src=100.64.0.1 sport=59654
  dst=151.101.0.1 dport=443 dst_host=aminet.net src_zone=Amiga
  dst_zone=Internet if=ppp0 program=IBrowse reason=tcp-fin duration=22
  bytes_sent=4073 bytes_received=15400 packets_sent=25
  packets_received=12 state=closed rtt_us=20077 retransmits=0
  tls_sni=aminet.net
```

That's IBrowse fetching from aminet.net for 22 seconds, let through by
the rule called "Browsers": 4 KB up, 15 KB down, a 20 ms round trip, no
resends, closed normally. The other kinds of line are `start`, `interim`
(every five minutes for a long one), `dns` (a name looked up, with the
answer and how long it took), and `deny` or `drop` (something turned
away, with the rule that did it). They're sent as standard syslog
([RFC 5424](https://www.rfc-editor.org/rfc/rfc5424)) over UDP, so any
syslog server or SIEM can take them too, not just this one.

Three more turn up when there's something to say. On a VLAN, `vlan_id=`
(and the tag's priority, `vlan_pcp=`). For traffic that's marked for
priority (a game or a voice program setting EF, say), `dscp_sent=` and
`dscp_received=`, so you can see whether the marking survives the trip
back. And for TCP with ECN agreed, `ecn=1` and how many segments the
routers marked as congested. They're numbers Riptide has anyway, so
logging them costs nothing.

The line's third word is the Amiga's host name (`hostname` in the
settings), so with several Amigas sending to one PC you can tell them
apart. Kibana has it as `host.name`.

On the PC, Logstash adds to each entry: the country, city and network
(the AS, such as "Google LLC") of the other end, the standard Elastic
names for every field so Kibana's own Security and Maps apps understand
them, and the Community ID, the connection's fingerprint that Zeek and
Suricata use, so you can line Riptide's entries up with theirs.

![The top of the Riptide dashboard in Kibana](guide-img/elk-dashboard.png)

The dashboard starts with what's using the network (sessions by app),
how the connections ended, and which zone talked to which. The map shows
where the other ends are: green for the servers your programs went
out to, blue for others connecting in, red for what was blocked. Next to it, the
countries, and the countries the blocked attempts came from. Further
down there are bytes in and out by app over time, the busiest
destinations and networks, and a table of everything blocked, with the
rule that did it.

![Names looked up, websites visited, and connections with no lookup](guide-img/elk-names.png)

These panels are where you find out what your programs actually do. The
names each program looked up, the websites (the TLS server name) each
one visited, by bytes, and the connections made straight to an address
with no lookup at all. On the Internet that last one is worth a look:
it's a program with an address built in.

![One log entry, opened in Discover](guide-img/elk-entry.png)

At the bottom is the session log itself. Click the arrow on any entry
to see every field, which is how you'd chase one odd connection.
Discover (in Kibana's menu) does the same with searching, such as
`process.name:IBrowse and destination.geo.country_name:China`.

(The pictures come from `make elk-check`, which runs Riptide's own code
on the PC with pretend programs and pretend addresses, so the names and
places are made up.)

If nothing arrives:

* `Riptide POLICY` on the Amiga should list the syslog server. Is the
  address right, and the port 5514?
* Is the Amiga's clock right? Kibana shows the last hour by default,
  so entries stamped a day ago won't show. Riptide's own time setting
  (the Time page) sorts that out.
* On the PC, `docker logs elk-logstash-1` shows what Logstash got.
* `make elk-check` sends test traffic from the PC itself and says
  which fields arrived. If that works, the problem is between the
  Amiga and the PC.

Security is off in this setup (no passwords), because it's meant for a
PC on your own network. Don't put it on the Internet. Its README in
`tools/elk` has the details: the containers, the fields, and how to
change the dashboard.

## What it doesn't do

It's worth knowing the edges:

* **It's not a router firewall.** It looks after the Amiga it runs on,
  nothing behind it.
* **Riptide's own traffic isn't checked**: getting an address (DHCP),
  name lookups, the clock. Blocking those would just break things.
* **A program that connects to a plain IP address doesn't make a DNS
  line**, because there was no lookup. The connection is still checked
  and, going out, logged even with no rule asking (that's what `log all`
  on the outbound default means). It's marked `(no DNS)`, and
  `no_dns=1` in syslog, so you can pick them out. Kibana has a panel of
  just those. On your own network that's normal (the printer, the NAS);
  out on the Internet it's a program with an address built in, which is
  worth a look.
* **DNS hidden inside HTTPS or TLS** (DNS over HTTPS, DNS over TLS) can't
  be read. You'll see the connection, not the names. DNS over TLS goes to
  port 853, so it shows up as app `dns-tls`; DNS over HTTPS looks like
  any other web traffic. Few Amiga programs do either. Plain DNS over
  TCP is read: the query's name goes in the log.
* **Inbound sessions are only logged if you ask.** Without `log=all` on
  a rule or zone, allowed connections coming in show up in `POLICY
  SESSIONS` but don't go in the log. Going out, the default logs
  everything no rule matched. Give a rule `log=all` to log its
  connections too, or the default `log=denied` to keep the log quiet.

## What it costs

Almost nothing while it's on. A connection is checked once when it
starts, not packet by packet. The session table takes about 22 KB and
the log about 95 KB, and both only when the firewall first needs them.
Logging to a file or syslog costs a little for each entry, so `log=all`
on a busy rule is the one thing that shows up. A syslog server is
cheaper than a file on a slow disk.

# The command-line tools

They work like their Linux counterparts, so if you've used Linux you
already know them. Every one stops on Ctrl-C and shows its options with
`-h`.

## ip

The Swiss Army knife. Short forms work: `ip a` is `ip addr`.

```
1> ip a                                  ; addresses
1> ip r                                  ; routes
1> ip -s link                            ; cards and their counters
1> ip addr add 192.168.2.5/24 dev eth0   ; another address
1> ip route add 10.0.0.0/8 via 192.168.1.2
1> ip neigh                              ; who's on the cable
1> ip dns                                ; DNS servers
1> ip dhcp show dev eth0                 ; the DHCP lease
1> ip dhcp renew dev eth0
1> ip link set eth0 down                 ; and up again
1> ip -6 addr                            ; IPv6
```

## ifconfig, route, arp

The old-school ones, BSD and Linux style, for people (and scripts) that
grew up with them.

```
1> ifconfig eth0
1> ifconfig eth0 192.168.1.50 netmask 255.255.255.0
1> ifconfig eth0 alias 192.168.2.5/24
1> route -n
1> route add -net 10.0.0.0/8 gw 192.168.1.2
1> arp -an
1> arp -s 192.168.1.9 00:11:22:33:44:55
```

## netstat

What's connected, what's listening, and lots of statistics.

```
1> netstat -an          ; every socket
1> netstat -ltn         ; what's listening
1> netstat -rn          ; routes
1> netstat -i           ; cards
1> netstat -s           ; all the counters
1> netstat -T           ; TCP connections in detail
1> netstat -c -i        ; keep going until Ctrl-C
```

## ping and traceroute

```
1> ping -c 3 aminet.net
1> ping 192.168.1.1 COUNT=5 SIZE=1000     ; Amiga style works too
1> ping6 ipv6.google.com
1> traceroute aminet.net
1> traceroute -n -I aminet.net            ; with ICMP, no names
```

## host

```
1> host aminet.net
1> host 1.1.1.1                 ; the name of an address
1> host -t MX amiga.org         ; NS, SOA, TXT, CNAME, PTR, AAAA, ANY too
```

## hostname and sysctl

```
1> hostname                     ; or hostname -f for the full name
1> hostname amiga4000           ; give it a new one
1> sysctl net.inet.ip.ttl
1> sysctl -w net.inet.tcp.cc=ledbat
1> sysctl -a                    ; every setting
```

## nc

Netcat: connect to anything, or listen on a port.

```
1> nc aminet.net 80             ; type a request by hand
1> nc -l -p 2000                ; wait for someone to connect
1> nc -u 192.168.1.9 514        ; UDP
```

## ftp

A full FTP client, with passive and active mode, IPv6, resuming, and URL
downloads in one line:

```
1> ftp ftp.aminet.net
1> ftp -o RAM:readme.txt ftp://ftp.aminet.net/pub/aminet/README
```

Inside it, the usual commands: `ls`, `cd`, `get`, `put`, `mget`, `mput`,
`binary`, `passive`, `help`, `bye`.

# ARexx

Riptide has an ARexx port, also called `RIPTIDE`. It's handy for the
little jobs you'd otherwise do by hand: wait until the network is up
before fetching mail, show your address in a script, or check whether
the firewall's on. RexxMast has to be running, and it is on a standard
Workbench.

```rexx
/* wait for the network, then say where we are */
OPTIONS RESULTS
ADDRESS RIPTIDE
DO 30
  ONLINE
  IF RESULT = 1 THEN LEAVE
  ADDRESS COMMAND 'Wait 2'
END
GETADDRESS
SAY 'Online as' RESULT
```

There's a longer example in `Docs/Riptide.rexx`. Run it with `rx
Riptide.rexx`, or `rx Riptide.rexx sessions` to see the session table
as well.

The commands of its own are `VERSION`, `STATUS`, `ONLINE`,
`GETHOSTNAME`, `GETADDRESS [IF] [IPV6]`, `AREXX` (what scripts may do),
`LASTERROR` (why the last one failed) and `HELP`. Anything else goes to
the stack as the `Riptide` command would send it, so `POLICY SESSIONS
proto=tcp` or `SYSCTL net.inet.tcp.cc` work too. The answer lands in
`RESULT` as long as you've said `OPTIONS RESULTS`.

## Keeping it safe

ARexx only works inside your Amiga. It's an Exec message port, so
nothing on the network can talk to it, and Riptide never starts a
program or a script because of it. All it does is answer.

Some programs do hand text from the network to ARexx, though: IRC
clients, mail filters, a browser's ARexx menu. A badly written script
there could be fooled into sending Riptide something you didn't mean.
So out of the box ARexx can only *ask*: status, addresses and the
firewall's tables. Anything that changes a setting comes back with RC 10
and "refused: ARexx is read only".

If you want scripts to change things (turn the firewall off for a game,
add a route, restart the network), put this in `riptide.conf`, or type
`Riptide AREXX ON` in a Shell:

```
arexx on
```

`arexx off` turns the port off for ARexx altogether. ARexx can read
this setting but can't change it. That has to come from you.

# When things go wrong

## First checks

1. `Riptide STATUS`: is the card up, does it have an address?
2. `ping` your router. No reply? It's the card, the cable or the address.
3. `ping 1.1.1.1`. Works? Then the Internet is fine, and it's DNS.
4. `host aminet.net`. No answer? Check your DNS servers on the Names page.

## "A TCP/IP stack is already running"

Something else owns `bsdsocket.library`. Quit the other stack, turn off
your emulator's bsdsocket emulation, or rename the other stack's
`LIBS:bsdsocket.library`. Riptide prints which stack it found.

## The driver won't open

Check the device name and unit on the Interface page, and that the file
is in `DEVS:Networks`. RiptidePrefs shows whether it found the file and
what kind of driver it is.

## rtdiag: a bug report in one go

If something's odd and you want to tell me about it, `rtdiag` gathers
everything I need:

```
1> rtdiag ftp -o NIL: ftp://ftp.example.org/pub/big.lha
```

It runs the command with the profiler, the debug log and a packet capture
on, then writes `report.txt`, `debug.txt` and `capture.pcap` to
`RAM:rtdiag`. Or run `rtdiag -t 60` and do the thing in another Shell; it
records for 60 seconds. Zip up the drawer and send it over with what you
were doing.

## Packet capture

You can capture packets on the Amiga itself and open them in Wireshark:

```
1> Riptide CAPTURE start
   (do the thing)
1> Riptide CAPTURE stop
1> Riptide CAPTURE save RAM:cap.pcap
```

Capturing costs a copy of every packet into a 256 KB ring while it's on,
so only run it while you're chasing something. When it's off it costs
next to nothing (one check per packet).

## The debug log and profiler

`Riptide DEBUG` switches on a detailed log of what the stack is doing,
`Riptide PROFILE` shows where the time goes. You'll mostly only need these
if I ask you for them; `rtdiag` turns them on for you. Both cost CPU while they run, the
verbose debug log (`rtdiag -v`) most of all because it writes a line for
every packet and acknowledgement, so turn them off again afterwards
(`rtdiag` does that itself).

# For programmers

Riptide gives you `bsdsocket.library` 4.1 (the AmiTCP API, all 46 calls),
the Roadshow extensions on top, `usergroup.library`, and its own
`riptide.library` with `getaddrinfo()`, interface queries, sysctls and
fast UDP. Programs written for the historical commercial stack keep
working, because Riptide also answers under that library's name.

The SDK (headers, FD files, examples) is in the archive's `SDK` drawer,
and the full API is in `AMIGA.md`. If your program works on another
stack and not on Riptide, I want to hear about it.

# On the Mac

Riptide runs on the classic Mac OS too, as a MacTCP replacement, with its
own RiptidePrefs and the Riptide Command Terminal, a window for the same
command-line tools. It's the same stack underneath.
See `MAC.md` for that one.

# The standards behind it

Everything Riptide does on the wire is written down in an RFC, the
Internet's standards documents. They're all free to read at
www.rfc-editor.org (add `/rfc/rfc` and the number, like
www.rfc-editor.org/rfc/rfc2131). These are the ones this guide talks
about:

| RFC | What it's for |
|---|---|
| [RFC 826](https://www.rfc-editor.org/rfc/rfc826) | ARP: finding a neighbour's hardware address |
| [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) | DHCP: getting an address from the router |
| [RFC 2474](https://www.rfc-editor.org/rfc/rfc2474) | DSCP: priority marks in IP packets |
| [RFC 3168](https://www.rfc-editor.org/rfc/rfc3168) | ECN: congestion signalled instead of packets dropped |
| [RFC 3927](https://www.rfc-editor.org/rfc/rfc3927) | IPv4 link-local (169.254) addresses |
| [RFC 4821](https://www.rfc-editor.org/rfc/rfc4821) | finding the packet size a path takes |
| [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861) | IPv6 neighbour discovery |
| [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862) | IPv6 addresses from the router (SLAAC), duplicate checks |
| [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905) | NTP: network time |
| [RFC 6056](https://www.rfc-editor.org/rfc/rfc6056) | unpredictable local ports |
| [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066) | TLS extensions, including the site name (SNI) the firewall logs |
| [RFC 6762](https://www.rfc-editor.org/rfc/rfc6762) | mDNS: .local names |
| [RFC 6817](https://www.rfc-editor.org/rfc/rfc6817) | LEDBAT: background transfers |
| [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891) | EDNS(0): bigger DNS answers |
| [RFC 7217](https://www.rfc-editor.org/rfc/rfc7217) | stable IPv6 addresses that don't reveal the MAC |
| [RFC 7413](https://www.rfc-editor.org/rfc/rfc7413) | TCP Fast Open |
| [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766) | DNS over TCP |
| [RFC 8305](https://www.rfc-editor.org/rfc/rfc8305) | Happy Eyeballs: IPv4 and IPv6 raced |
| [RFC 8981](https://www.rfc-editor.org/rfc/rfc8981) | temporary IPv6 addresses |
| [RFC 9131](https://www.rfc-editor.org/rfc/rfc9131) | announcing new IPv6 addresses |
| [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) | TCP itself |
| [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438) | CUBIC congestion control |
| [RFC 9840](https://www.rfc-editor.org/rfc/rfc9840) | rLEDBAT: background downloads |

The full list, with what was checked and when, is in `UPSTREAM.md` in the
source.

# Thanks

Riptide is free software under the GPL, version 2. The source is on
GitHub at github.com/farsonic/riptide. Bug reports, ideas and fixes are
all welcome there.

Thanks for reading this far, and enjoy having your Amiga on the network.
