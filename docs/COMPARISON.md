# Riptide compared with MiamiDx and Roadshow

This document compares Riptide with the two best-known commercial TCP/IP
stacks for classic AmigaOS:

* **MiamiDx 1.0c** (Nordic Global, 2000), the stack whose
  binary interfaces Riptide reimplements. Facts about it come from our
  analysis of the binary, recorded in `docs/RE-NOTES.md` (RE-NOTES for
  short below), unless a source is given.
* **Roadshow** (Olaf Barthel, sold by APC&TCP), the actively maintained
  commercial stack for AmigaOS 2.04 to 3.9. AmigaOS 4 uses a port of it.
  Every Roadshow claim below cites a source. A claim we could not check
  against a primary source is marked **unverified**.
* **Riptide** facts come from this repository: its code (`src/core`,
  `src/amiga`), its tests and `docs/AMIGA.md`.

Roadshow sources used:

| Key | Source |
|---|---|
| [RS-README] | Roadshow product description, as shipped in a public mirror of the Roadshow SDK 1.5 (`$VER: Roadshow-SDK 1.5 (7.12.2019)`): https://ranger.innolan.net/rainlance/amiga-roadshow (README.md). The official site http://roadshow.apc-tcp.de/ returned HTTP 503 when we checked it. |
| [RS-DOC] | Roadshow `bsdsocket.library` autodoc from the same SDK: https://ranger.innolan.net/rainlance/amiga-roadshow/raw/branch/master/doc/bsdsocket.doc |
| [RS-SRC] | Source directory listing of the same SDK: https://ranger.innolan.net/rainlance/amiga-roadshow/src/branch/master/source_code and https://ranger.innolan.net/rainlance/amiga-roadshow/src/branch/master/source_code/Roadshow |
| [RS-1.13] | amiga-news.de, Roadshow 1.13 release (May 2017): https://amiga-news.de/en/news/AN-2017-05-00006-EN.html |
| [RS-1.15] | amiga-news.de, Roadshow 1.15 release (Feb 2024): https://amiga-news.de/en/news/AN-2024-02-00066-EN.html |
| [RS-2012] | amiga-news.de, Roadshow for AmigaOS 2/3 announced (Dec 2012): https://amiga-news.de/en/news/AN-2012-12-00034-EN.html |
| [RS-IPv6] | Hyperion forum thread "Is it road mapped or possible to update Roadshow to include IPv6?" (2016-2017): https://forum.hyperion-entertainment.com/viewtopic.php?p=38960 |

A note on the version we compare: the Roadshow autodoc is from SDK 1.5
(2019), and Roadshow 1.15 (2024) is newer. Features added after the 2019
SDK may be missing here.

## 1. Summary

| | MiamiDx 1.0c | Roadshow | Riptide |
|---|---|---|---|
| Status | Last release 2000; no longer sold | Commercial, maintained (1.15 in Feb 2024 [RS-1.15]) | Open source, in development (0.15, October 2026) |
| Licence | Commercial shareware with registration key (RE-NOTES, intro) | Commercial; free 15-minute demo [RS-README] | GPL-2.0-only, full source |
| Kernel | 4.4BSD-Lite derived (RE-NOTES 5) | BSD derived, see 2.1 | New clean-room core; TCP modelled on Linux |
| TCP | Reno/NewReno, early SACK, IW 1, 500 ms ticks, T/TCP on | 4.4BSD-style tunables (RFC 1323 switches, `tcp.rttdflt`) [RS-DOC]; modern loss recovery not documented | CUBIC+HyStart++ (RFC 9406), SACK/D-SACK, RACK-TLP, PRR, F-RTO, IW 10, 200 ms RTO min |
| Newer TCP features | No | Not documented [RS-DOC] (**unverified**) | TCP Fast Open client (RFC 7413); LEDBAT++ and receive-side LEDBAT (RFC 9840) background transfers chosen by program or port; 20 s connect timeout; TIME_WAIT reuse; `keepalive_all`; `TCP_CORK`; global socket memory limits; PMTU black hole detection (RFC 4821) |
| Address handling | Not analysed | **Unverified** | Up to 9 IPv4 addresses per interface; IPv4 and IPv6 switchable per interface; Happy Eyeballs v2 (RFC 8305) |
| Traffic priority | Not analysed | **Unverified** | `SO_PRIORITY`, DSCP/`IP_TOS` marking, `qos rule` lines for old programs, optional priority transmit bands |
| IPv6 | No | Not documented (unverified, see 4) | Yes: dual-stack host (SLAAC, MLDv2, stateless DHCPv6, RDNSS; see 4) |
| Multicast | Yes (multicast routing tools in the package) | Yes [RS-README], [RS-DOC] `-ip-` | Host side: IGMPv3 (v2/v1 fallback) and MLDv2; no multicast routing |
| PPP | Built in (dialer, PPP, PPPoE/PPTP/L2TP) | PPP and PPPoE drivers included [RS-README] | Built in on serial.device (PAP, VJ, name servers; no CHAP, dialer or PPPoE); SLIP and CSLIP |
| Firewall/NAT | Yes (IPFW, IP-NAT) | "IP packet filter/network address translation (firewall)" [RS-README] | No |
| GUI | MUI/plain GUI, setup wizard | None; text configuration [RS-README] | RiptidePrefs (GadTools): every setting of the text configuration, including eight Advanced pages; Installer package |
| Drivers | SANA-II, MNI, serial | SANA-II (R3 with DMA) [RS-README] | SANA-II (R3 with DMA), MNI (direct loader), serial |
| Tested on real hardware | Yes, widely | Yes, widely | Not yet (emulators and host tests) |

The short version: Riptide has the most modern protocol engine of the
three and, as far as the published documentation of the others shows, the
widest set of protocol features on classic AmigaOS: the only IPv6, the
only modern TCP loss recovery (SACK scoreboard, RACK-TLP, PRR), and,
since 0.15, TCP Fast Open, background transfers, Happy Eyeballs, socket
memory limits and traffic priorities, all of them editable in
RiptidePrefs. It is also the only one with its source open and its
behaviour tested against a reference TCP (Linux). MiamiDx and Roadshow
are complete products with decades of use on real Amigas and features
around the protocol engine that Riptide does not have: dial-up (Riptide
has PPP but no dialer), NAT (and, in MiamiDx, multicast routing).
Riptide implements Roadshow's bsdsocket.library API extensions, BPF included (section 5).
Riptide has run only in emulators so far, so its real-hardware speed and
robustness are unproven. Section 9 lists where it is behind.

## 2. Lineage, licensing and availability

### 2.1 Codebase

* **MiamiDx.** A single 497 KB executable containing stack, dialer, PPP,
  drivers, inetd, NAT, firewall and GUI host (RE-NOTES 1). The kernel is
  4.4BSD-Lite derived: BSD mbufs, `tcpcb`, protosw tables, 4.4BSD sysctl
  MIBs, BSD slow/fast timers (RE-NOTES 5). Compiled with SAS/C for 68020.
* **Roadshow.** Implements the AmiTCP 4.0 API, "This implementation of
  "bsdsocket.library" follows the AmiTCP V4.0 API definition" [RS-DOC],
  extended with its own calls (section 5). Its tunables are 4.4BSD names
  (`tcp.do_rfc1323`, `tcp.rttdflt`, `tcp.mssdflt`, `ip.subnetsarelocal`,
  `if.minclustersize`, "clusters" of 2048 bytes) [RS-DOC]
  `ChangeRoadshowData`, and its SDK contains a `4.4BSD-Lite2` source
  directory [RS-SRC]. A BSD-derived kernel is therefore very likely, but
  the exact lineage is **unverified**; a forum poster says it is based on
  "an old IPStack of NetBSD" [RS-IPv6] (not an official statement).
  Barthel ported it to AmigaOS 4 first; the AmigaOS 2/3 version appeared
  later [RS-2012].
* **Riptide.** Written from scratch. MiamiDx's binary was analysed only
  for its interfaces (library vector tables, MNI driver ABI, structure
  layouts; RE-NOTES), and no code of it was used. The protocol core
  (`src/core`) is portable C99 without floating point. Its TCP follows the
  structure and algorithms of the modern Linux TCP stack (function and RFC
  names in the comments), which is why Riptide is GPL-2.0-only.

### 2.2 Licence and availability

| | MiamiDx | Roadshow | Riptide |
|---|---|---|---|
| Licence | Commercial; registration key (`Miami:MiamiDx.key`, RE-NOTES intro) | Commercial; download, CD or USB [RS-1.15] | GPL-2.0-only |
| Source | Closed | Closed stack; SDK includes source of the tools [RS-README] | Everything, including tests |
| Price | No longer sold | Not stated by a primary source we could read; amiga-news quoted an estimate of 20-25 EUR in 2012 [RS-2012] (current price **unverified**) | Free |
| Demo | — | Time limited to 15 minutes per session [RS-README] | — |

### 2.3 CPU and OS requirements

| | MiamiDx 1.0c | Roadshow | Riptide |
|---|---|---|---|
| CPU | 68020+ (RE-NOTES 7.10) | 68000 or better; optimised builds for 68020-68060 [RS-README], [RS-1.13] | 68020+ |
| OS | AmigaOS 3.x | AmigaOS 2.04 or higher; MorphOS "expected to work" [RS-README] | AmigaOS 3.x (tested with the AROS Kickstart replacement under FS-UAE) |
| RAM | — | 2 MB minimum [RS-README] | Not yet measured on hardware |
| FPU | No | No | No (integer-only core, also for CUBIC) |

## 3. TCP

### 3.1 Feature table

| Feature | MiamiDx 1.0c (RE-NOTES 5, 6, 7) | Roadshow | Riptide (defaults; sysctl in brackets) |
|---|---|---|---|
| Congestion control | 4.4BSD Reno + NewReno | Not documented [RS-DOC] (**unverified**) | CUBIC with HyStart++ (RFC 9406; classic HyStart selectable); NewReno and LEDBAT++ selectable (`net.inet.tcp.cc`, `TCP_CONGESTION`) |
| Background transfers | No | **Unverified** | LEDBAT++ (sender) and rLEDBAT (receiver window, RFC 9840), chosen per socket (`TCP_BACKGROUND`) or by rules on program name and ports (`background`) |
| Socket memory limit | Not analysed | **Unverified** | Global watermarks like Linux `tcp_mem` (`net.inet.tcp.mem_low`/`mem_pressure`/`mem_high`, from the free memory at start) |
| Initial window | 1 segment (`initwin` 1) | Not documented (**unverified**) | 10 segments, RFC 6928 (`net.inet.tcp.initcwnd`) |
| SACK (RFC 2018) | Yes, early implementation, bitmask default 208 (SACK + NewReno + "modified fast retransmit") | No SACK switch among the documented tunables [RS-DOC] (**unverified**) | Yes, on (`net.inet.tcp.sack`) |
| D-SACK (RFC 2883) | No | **Unverified** | Yes, on (`dsack`) |
| RACK-TLP (RFC 8985) | No | **Unverified** | Yes: RACK loss detection and tail loss probes (`recovery`) |
| PRR (RFC 9937) | No | **Unverified** | Yes: RecoverFS from the data in flight, SSRB only on ACKs that mark no new loss |
| F-RTO (RFC 5682) and undo | No | **Unverified** | F-RTO on (`frto` 2); Eifel/D-SACK undo of spurious recoveries |
| Timestamps / PAWS, window scaling (RFC 7323) | Implemented, `rfc1323` = 0 by default; enabled per interface by a heuristic | Implemented; `tcp.do_rfc1323`, `tcp.do_timestamps`, `tcp.do_win_scale` switches [RS-DOC]; defaults not documented | Both on (`timestamps`, `window_scaling`), with PAWS |
| ECN (RFC 3168) | No | **Unverified** | Yes: asked for on outgoing connections and accepted (`ecn` 1, as Apple and many Linux distributions); a resent SYN falls back to no ECN |
| RTO estimator | 4.4BSD, 500 ms slow ticks, minimum about 1 s | `tcp.rttdflt` tunable [RS-DOC]; granularity **unverified** | RFC 6298 with Linux's estimator; RTT sampled in microseconds; RTO min 200 ms (`rto_min_ms`) |
| Timer granularity | 2 Hz slow timer, 5 Hz fast timer; in 4.4BSD-Lite the `tcpcb` keeps timers and RTT state as 16-bit tick counts (`t_timer[]`, `t_srtt`, `t_rttvar`); RE-NOTES does not record MiamiDx's exact layout | **Unverified** | Millisecond timers (`rt_now_ms()`), driven by timer.device |
| Delayed ACK | 200 ms fast timer | **Unverified** | Delayed ACK with quickack mode after start and loss, as Linux |
| Buffer sizing | Static 16 KB send/receive | `tcp.sendspace`/`tcp.recvspace` tunables [RS-DOC] | Receive auto-tuning (`moderate_rcvbuf`) up to `rmem_max` 256 KB; send buffer grows to `wmem_max` 256 KB |
| SYN flood protection | None; listen queue 7 | **Unverified** | SYN cookies (`syncookies` 1) |
| RFC 5961 (blind RST/SYN/ACK) | No | **Unverified** | Challenge ACKs with a rate limit |
| ISNs | Not analysed (4.4BSD-Lite uses a predictable increment) | **Unverified** | RFC 6528 (SipHash of the 4-tuple and a secret) |
| Ephemeral ports | 1024-5000 by default ("tiny and predictable", RE-NOTES 7.8) | **Unverified** | 49152-65535, RFC 6056 algorithm 4 (`net.inet.ip.portrange.*`) |
| TIME_WAIT | 4.4BSD 2*MSL (inferred, not analysed) | **Unverified** | Mini-sockets, capped (`max_tw_buckets` 1024); `connect()` reuses TIME_WAIT pairs with timestamps (`tw_reuse` 1; Linux: loopback only); orphan limit (`max_orphans`) |
| Path MTU discovery | On | **Unverified** | On (RFC 1191), cached in `ip route show cache`, expires after `mtu_expires` 600 s |
| PMTU black holes (ICMP filtered) | Connection stalls | **Unverified** | Packetization layer PMTU discovery (RFC 4821, Linux `tcp_mtu_probing` 1): after three timeouts of a segment the MSS drops to `base_mss` 1024 and probes back up; remembered per destination; IPv4 and IPv6 |
| Keepalive | 2 h idle, 75 s interval | Standard `SO_KEEPALIVE` [RS-DOC]; times **unverified** | 7200 s idle, 75 s interval, 9 probes (`keepidle`, `keepintvl`, `keepcnt`); per socket `TCP_KEEPIDLE`/`INTVL`/`CNT`; `keepalive_all` for programs that never ask (NAT routers) |
| T/TCP (RFC 1644) | Implemented, on by default (`rfc1644` 1) | Not documented | Not implemented, on purpose: it is obsolete (moved to Historic by RFC 6247) and lets a spoofed SYN execute a transaction |
| Socket options | BSD | `TCP_NODELAY` only: "TCP supports one socket option" [RS-DOC] | `TCP_NODELAY`, `TCP_MAXSEG`, `TCP_NOPUSH`, `TCP_CORK`, `MSG_MORE`, `TCP_KEEPINIT`, `TCP_USER_TIMEOUT`, `TCP_FASTOPEN_CONNECT` and other Linux-style knobs (`rt_bsd.h`) |
| TCP Fast Open (RFC 7413) | No | **Unverified** | Client: cookie cache, data in the SYN (`TCP_FASTOPEN_CONNECT`, `MSG_FASTOPEN`, or `fastopen_all`), middlebox detection |
| Connecting to a dead host | 4.4BSD backoff, 75 s connection-establishment timer (not analysed) | **Unverified** | SYN after 1, 2, 4, 4 ... s, gives up after `connect_timeout` 20 s; ICMP host/net unreachable ends it after the second SYN |

### 3.2 What the modernisation does in practice

The numbers below are from Riptide's own test suite on the Linux host
build (`tests/t_tcp_wire.c`: two Riptide stacks over a simulated wire with
seeded loss, reordering, delay and rate limits; `tests/t_tcp_tun.c`:
Riptide against the Linux kernel over TUN with `netem`). They were
measured on a fast x86 host, **not on a 68020**: they show how the
algorithms behave, not what an Amiga achieves, where CPU and the network
driver usually limit throughput long before TCP does. Results vary
slightly between runs (seeded but timing dependent).

* **Loss recovery without timeouts.** With 1% random loss, a 20 MB
  transfer ran at 193 Mbit/s against 210 Mbit/s without loss, and needed
  **0 retransmission timeouts**: all 127 losses were found by RACK and
  repaired by fast retransmit, 14 tail losses by TLP probes. (An earlier
  run measured 167 Mbit/s; same result, 0 RTOs.) A BSD stack of MiamiDx's
  generation repairs single losses with fast retransmit too, but a lost
  retransmission or a loss at the end of a burst falls back to a timeout of
  at least about 1 s (500 ms ticks), and the window then restarts at 1
  segment.
* **Heavy loss.** At 5% loss with SACK and RACK the transfer needed 18
  RTOs for 740 retransmissions. With SACK switched off (NewReno only, the
  algorithm closest to a BSD stack) the same loss rate in the other
  direction needed 39 RTOs for 278 retransmissions, and throughput fell to
  about a tenth. Each RTO costs at least 200 ms in Riptide, at least about
  1 s in MiamiDx.
* **Reordering.** With 5% reordering and 1% duplication D-SACK detected 852
  spurious retransmissions and undid 23 window reductions, so the
  connection kept its rate instead of halving it again and again.
* **Start-up on long paths.** With an initial window of 10 segments the
  first round trip carries about 14 KB instead of one 512-1460 byte
  segment. On a 50 ms (or a 300 ms satellite or modem) path, slow start
  from IW1 needs about 3-4 more round trips to reach the same window, which
  dominates short transfers such as web pages and mail.
* **RTO granularity.** Riptide's RTO follows the measured RTT (RFC 6298)
  down to a 200 ms floor, with millisecond timers. MiamiDx's 2 Hz slow
  timer makes the smallest RTO about 1 s and RTT samples are counted in
  500 ms ticks, so on a LAN every timeout is 5-10 times longer than
  needed.
* **Interoperability.** Against the Linux kernel over TUN, transfers in
  both directions, ECN negotiation, an MTU of 576 and 1-2% loss with
  reordering all completed without timeouts.
* **Window size.** MiamiDx's fixed 16 KB windows limit a single
  connection to 16 KB per round trip (about 1.3 Mbit/s at 100 ms), no
  matter how fast the link is. Riptide scales the receive window up to
  256 KB as the connection needs it.

## 4. IP, UDP and ICMP

| | MiamiDx | Roadshow | Riptide |
|---|---|---|---|
| IPv6 | No (`MiamiSupportsIPV6()` returns 0) | Not mentioned in the product description [RS-README] or the autodoc's protocol sections [RS-DOC]; users asking for it in 2016-2017 got no roadmap [RS-IPv6]. No IPv6 as far as we can tell (**unverified**) | Yes, host side: SLAAC with RFC 7217 stable and RFC 8981 temporary addresses, DAD, new addresses announced to routers (RFC 9131), NDP (RFC 4861 states), MLDv2, RA routes/MTU/RDNSS/DNSSL, stateless DHCPv6, RFC 6724 address selection, PMTU, fragments (RFC 5722/7112); dual-stack sockets (`IPV6_V6ONLY` 0 by default), KAME-numbered API, `getaddrinfo()` with AAAA. No stateful DHCPv6, no ancillary data |
| Multicast / IGMP | Yes; multicast routing tools (mrouted, mtrace) in the package | Yes; `IP_ADD_MEMBERSHIP` etc. documented [RS-DOC], "Multicast support" [RS-README] | Host side. IPv4: IGMPv3 (RFC 3376, exclude mode without source lists) falling back to IGMPv2/v1 queriers, `IP_ADD_MEMBERSHIP`/`IP_DROP_MEMBERSHIP` (BSD per-socket delivery), `IP_MULTICAST_IF`/`TTL`/`LOOP`; no source-specific options. IPv6: MLDv2 and `IPV6_JOIN_GROUP`. No multicast routing |
| Fragment reassembly | Not analysed | **Unverified** | 30 s timeout, at most 64 queues, 64 fragments each, 256 KB memory high-water mark |
| ICMP rate limiting | Not analysed | Echo and timestamp replies can be switched off (`icmp.processecho`, `icmp.procesststamp`) [RS-DOC] | Linux model: global token bucket plus per-destination limit (`net.inet.icmp.ratelimit`, `msgs_per_sec`, `msgs_burst`) |
| Raw sockets | Yes | Yes, with `IP_HDRINCL` [RS-DOC] | Yes (ICMP, `IP_HDRINCL`) |
| Forwarding / router | Yes (`ip.forwarding` 1 by default) | `ip.forwarding` tunable [RS-DOC] | IPv4 no; IPv6 basic forwarding (`net.inet6.ip6.forwarding`, off), no router advertisements |
| ZeroConf (169.254/16) | Not analysed | Yes, as DHCP fallback [RS-README] | Yes (0.18): RFC 3927 link-local address when DHCP gets no lease (probing, conflict defence, rate limits), announced by mDNS; on by default, `dhcp IF linklocal off` |
| Several IPv4 addresses per interface | Not analysed | **Unverified** | Yes (0.15): up to 9 per interface (`ifconfig IF alias`, `ip addr add`, BSD `SIOCAIFADDR`/`SIOCDIFADDR`), source address by subnet, DHCP keeps the primary |
| VLAN interfaces (802.1Q) | Not analysed (**unverified**) | Not mentioned in [RS-README] or [RS-DOC] (**unverified**) | Yes (0.16): `interface eth0.10 vlan=10 parent=eth0`, `ip link add ... type vlan`, `ifconfig ... create vlan`; several per Ethernet interface, each with its own addresses, DHCP, IPv6 and routes; PCP fixed or from `SO_PRIORITY`; RiptidePrefs page. Needs a SANA-II driver that passes type 0x8100 frames; no QinQ |
| IPv4 / IPv6 per interface on or off | Not applicable (no IPv6) | **Unverified** | Yes (0.15): `ipv4 [IF] on\|off`, `ipv6 [IF] on\|off` |
| Happy Eyeballs (RFC 8305) | No | **Unverified** | Yes (0.15): parallel A/AAAA lookups (50 ms resolution delay), RFC 6724 order, connection racing with 250 ms attempt delay (`RiptideConnectName()`, nc, ftp); no AAAA for `getaddrinfo()` while IPv6 has no route |
| QoS / DiffServ | Not analysed | **Unverified** | Yes (0.15): three strict-priority transmit bands in front of SANA-II/MNI drivers (ACKs, DNS, small segments, EF first; CS1 last), `SO_PRIORITY` with DSCP marking, `IP_TOS`/`IPV6_TCLASS`, `qos rule` by port or program |
| UDP send pacing, batches, no checksum | Not analysed | **Unverified** | Yes (0.17): a UDP socket is writable only while the driver (or QoS band) has room, a blocking send waits, a non-blocking one says `EWOULDBLOCK` instead of dropping with `ENOBUFS`; `RiptideSendMMsg()`/`RiptideRecvMMsg()` (Linux `sendmmsg`/`recvmmsg`, riptide.library 3); `SO_NO_CHECK` per socket (IPv4) |

## 5. Application interfaces

| | MiamiDx | Roadshow | Riptide |
|---|---|---|---|
| bsdsocket.library | AmiTCP 4 (46 LVOs) | AmiTCP 4.0 API [RS-DOC] plus many extensions (below) | AmiTCP 4, all 46 functions, and the Roadshow extensions at Roadshow's vector offsets (below) |
| Extended API | miami.library 21: sysctl, getaddrinfo & co., fd callbacks, packet filter hooks, SSL | In bsdsocket.library itself [RS-DOC]: routing (`AddRouteTagList`, `DeleteRouteTagList`, `ChangeRouteTagList`, `GetRouteInfo`), interfaces (`AddInterfaceTagList`, `ConfigureInterfaceTagList`, `QueryInterfaceTagList`, `ObtainInterfaceList`, `RemoveInterface`), DNS (`AddDomainNameServer`, `ObtainDomainNameServerList`, `SetDefaultDomainName`...), monitoring (`AddNetMonitorHookTagList`, `GetNetworkStatistics`), BPF (`bpf_open`...), mbuf access, `ObtainRoadshowData`/`ChangeRoadshowData`, server sockets, `gethostbyname_r`, `getaddrinfo`/`getnameinfo` | `riptide.library` 2 (the MiamiDx API under Riptide names, plus `RiptideConnectName()`) and a compat alias under the old name; `net.riptide.*` tables via `RiptideSysCtl()`; the RIPTIDE command port; BSD routing and ARP ioctls |
| usergroup.library | Yes | **Unverified** | Yes, single user |

Riptide implements Roadshow's bsdsocket.library extensions at the vector
offsets of the Roadshow SDK (`bpf_open()` at -366 to `getnameinfo()` at
-822; `docs/AMIGA.md`, "Roadshow extensions"): the packet filter, routes,
interfaces and DHCP address allocation, monitoring hooks, statistics, DNS,
the netdb enumeration, address conversion, `RoadshowData`,
`gethostbyname_r()` and Roadshow's `getaddrinfo()` family. Changes go
through the same code as Riptide's configuration language. Not provided:
the kernel memory (`mbuf_*`) calls (no mbufs), the private IP filter calls
(`ipf_*`), and an Internet superserver (`ProcessIsServer()` is always FALSE).
`IFC_GetPeerAddress`/`IFC_GetDNS` need SANA-II R4 address queries that
Riptide's driver layer does not make. We could not run Roadshow itself
(section 11), so the comparison with it rests on its SDK documentation and
on Roadshow programs we could try. NetMon 0.34 (Aminet
`comm/net/netmon.lha`, freeware: an interface monitor "for Roadshow" built
on `ObtainInterfaceList()` and `QueryInterfaceTagList()`) ran under Riptide
on Kickstart 3.1.4 with MUI 3.8 in FS-UAE. Its `WRITESTATS` statistics
in `ENV:` counted the 1680 bytes that ten loopback pings moved through
`lo0`.

## 6. Drivers and configuration

| | MiamiDx | Roadshow | Riptide |
|---|---|---|---|
| SANA-II | Yes | Yes, SANA-II R3 including DMA access [RS-README] | Yes, with buffer-management callbacks including the R3 DMA calls (0.13), checksum computed while copying; cooked or raw Ethernet; point-to-point devices |
| MNI (MiamiDx native drivers) | Yes | No | Yes, direct loader with zero-copy receive |
| Serial (SLIP/PPP built in) | Yes | PPP via its `ppp-serial.device`, PPPoE via `ppp-ethernet.device` [RS-1.13], [RS-README] | Yes: PPP, SLIP, CSLIP on `serial.device` (0.43) |
| Configuration | GUI + settings database (IFF), setup wizard | Text files in `DEVS:` subdirectories, "mount file" style driver configuration, tracked by file notification; no GUI [RS-README] | One text file (`ENV:Riptide/riptide.conf`), edited by hand or with RiptidePrefs (which changes only the lines you change); every line can also be sent to the running stack (RIPTIDE port); an Installer script writes the first one |
| Run-time changes | GUI | Shell commands (`AddNetInterface`, `ConfigureNetInterface`, `AddNetRoute`, `RoadshowControl`, ...) [RS-SRC] | `ip`, `ifconfig`, `route`, `arp`, `sysctl`, `hostname`, the RIPTIDE port commands; RiptidePrefs' Apply |

## 7. DHCP, DNS and tools

| | MiamiDx | Roadshow | Riptide |
|---|---|---|---|
| DHCP client | Yes | Yes [RS-README] | Yes (lease renewal, rebinding, static routes win over DHCP ones; classless static routes (121/249), domain search list (119); link-local fallback) |
| Resolver | BIND 4.9-era, DNS cache (32 entries) (RE-NOTES 6, 7.9) | "Built-in DNS cache", IDN (ISO Latin 1 to Punycode) [RS-README] | Own resolver with a 32-entry cache (8 addresses per name), a search list of up to six domains, static host table, PTR lookups, EDNS0 (1232-byte UDP answers, fallback for old servers) and TCP fallback for truncated answers; negative caching (NXDOMAIN/NODATA for as long as the zone's SOA says, RFC 2308) and failed lookups not repeated for 1 to 30 s (RFC 9520); random IDs and ports; no IDN, no DNSSEC |
| inetd | Yes (built in) | Yes, "inetd style Internet superserver" [RS-README] | No |
| TCP: handler | Not analysed | Yes [RS-README] | No |
| Packet capture | `MiamiTCPDump` (miamibpf/miamipcap) | `tcpdump`, BPF [RS-README] | `Riptide CAPTURE` records into a RAM ring with filters and saves pcap files for Wireshark/tcpdump; `rtdiag` bundles capture, profile and debug log for bug reports. No BPF API, no live tcpdump |
| Tools | `Miami*` tools: ping, traceroute, netstat (kvm based), route, arp, ifconfig, sysctl, host, DiG, NSLookup, ftp, telnet, finger, IPFW, IPNatD... | Configuration and status commands (`ShowNetStatus`, `GetNetStatus`, `NetShutdown`, `Online`, `Offline`, `SampleNetSpeed`...) [RS-SRC], plus `ping`, `traceroute`, `wget`, `ftp`, `tcpdump` [RS-1.13], [RS-1.15] | Linux-style `ip` (iproute2), `ifconfig`, `route`, `arp`, `netstat`, `traceroute`/`traceroute6`, `ping`/`ping6`, `host`, `sysctl`, `hostname`, `nc` (Fast Open, keepalive, multicast), `ftp`, `speedtest`, `rtdiag`; no wget, telnet or dig |
| Time and names | Not analysed | **Unverified** | SNTP client setting the clock (and battclock) from DHCP or configured servers; mDNS responder for `HOSTNAME.local` and `.local` lookups |

## 8. Security posture

* **MiamiDx** (RE-NOTES 7): T/TCP on by default, no SYN cookies and a
  listen queue of 7, sequential ephemeral ports 1024-5000, 4.4BSD ISNs, a
  BIND 4.9-era resolver with query-ID randomisation not verified, and an
  internal inetd with diagnostic services. It does have a firewall and NAT.
* **Roadshow** ships a packet filter/NAT firewall [RS-README], which
  Riptide does not have. Its TCP hardening (ISNs, port randomisation, SYN
  flood handling, RFC 5961) is not documented: **unverified**.
* **Riptide** implements the current host-side TCP defences: RFC 6528
  ISNs and RFC 6056 port selection with a SipHash secret, SYN cookies,
  RFC 5961 challenge ACKs with rate limiting, PAWS, ICMP rate limiting,
  bounded reassembly and TIME_WAIT memory, and no T/TCP. Fuzz tests feed
  thousands of random and partly in-window segments and random fragments
  into the stack (`tests/t_tcp_unit.c`, `tests/t_infra_unit.c`). It has no
  firewall, so an Amiga running Riptide should sit behind a router.
  `usergroup.library`'s `crypt()` is a placeholder, not DES.

## 9. Known gaps: where MiamiDx or Roadshow are ahead

Riptide is younger and narrower. Be aware of these before choosing it:

* **Maturity on real hardware.** MiamiDx and Roadshow have run on real
  Amigas for decades. Riptide has been tested on Linux (native, ASan/UBSan,
  big-endian under qemu-m68k) and on AmigaOS only in emulation (vamos,
  FS-UAE with the AROS Kickstart). SANA-II receive on real hardware and MNI
  drivers are still to be verified.
* **Performance on real hardware** is not measured yet. Roadshow quotes
  997 KB/s receive on an A3000T with a 40 MHz 68040 [RS-README]. Riptide
  has emulator figures only (section 11), which are not comparable with
  that: the emulated network card costs the CPU almost nothing. Its more
  complex TCP (SACK scoreboard, RACK, CUBIC) costs CPU that a slow Amiga
  may notice.
* **PPP and dial-up.** MiamiDx's main use case was modem/ISDN dial-up with
  its built-in PPP, PPPoE, PPTP and L2TP. Roadshow includes PPP and PPPoE
  drivers. Riptide has PPP, SLIP and CSLIP on `serial.device` since
  0.43, but no dialer, CHAP, PPPoE, PPTP or L2TP.
* **No multicast routing** (MiamiDx ships mrouted and friends); IPv4
  multicast is host side only (IGMP, no source filters). IPv6, which
  neither of the others has, is there, but only host-side: no stateful
  DHCPv6, no RFC 3542 ancillary data, and SANA-II drivers need a
  multicast filter.
* **No firewall or NAT**: Roadshow's monitoring hooks (which can drop
  ICMP, UDP, connection requests and packets) and BPF channels are there,
  but no rule-based filter; no live tcpdump program (capture to pcap
  files, or a program of one's own on the BPF API), no SOCKS, no SSL
  (`RiptideOpenSSL()` returns NULL), no inetd, no `TCP:` handler, no
  IDN.
* **No server-side TCP Fast Open** (the client side is there).
* **Roadshow's API extensions** are implemented except the kernel memory
  (`mbuf_*`) and IP filter (`ipf_*`) calls, the superserver and SANA-II R4
  peer/DNS queries (section 5).
* **MiamiDx's private vectors** (resolver internals, kvm access, settings
  database) return 0, so MiamiDx's own NetStat, DiG and NSLookup do not
  work with Riptide's compat alias.
* **Single usergroup user, no IPv4 forwarding/router mode.**
* **Emulator caveats.** On FS-UAE, Riptide stops at the first transfer
  when the 68030/68060 MMU is emulated (cause unknown). Under heavy
  timer-interrupt load the AROS Kickstart replacement sometimes loses a
  task from exec's ready list; this reproduces without Riptide
  (`tests/amiga/run_fsuae_execrace.sh`), but Riptide's stack process,
  woken for every packet, is the likeliest victim.

## 10. Testing methodology

| | MiamiDx | Roadshow | Riptide |
|---|---|---|---|
| Public test suite | None known | None known (SDK has example sources [RS-1.15]) | Yes, in the repository |

Riptide is tested in layers, all automated:

* **Host interop.** The portable core runs on Linux and talks to the
  **Linux kernel's TCP over TUN**: connects in both directions, bulk
  transfers, ECN, small MTUs, `netem` loss and reordering, DNS, ICMP, UDP,
  DHCP, IPv6, multicast, NTP and mDNS; Fast Open, connect timeouts,
  TIME_WAIT reuse, keepalive and cork against Linux in a network
  namespace with iptables rules playing middleboxes; LEDBAT and rLEDBAT
  against Linux CUBIC through an emulated bottleneck; IPv4 aliases and
  DSCP marking over TAP (40 test programs, `make check`).
* **Simulated wire.** Two Riptide instances over a wire with seeded loss,
  reordering, duplication, delay and rate limits, byte-exact verification,
  and counters for every recovery mechanism (`tests/t_tcp_wire.c`).
* **Big-endian 68020.** The same tests built for m68k and run under
  `qemu-m68k`, so byte order and 68020 code generation are covered.
* **Sanitisers and fuzzing.** `make SAN=1` (ASan/UBSan); fuzzers for TCP
  segments, ICMP errors and IP fragments.
* **AmigaOS.** Layout checks of every structure, constant and library
  vector against the NDK 3.2, the AmiTCP SDK and the historical API's SDK;
  hunk/relocation checks; a library self test under vamos; and full-system
  tests in FS-UAE with the AROS Kickstart: about 90 live library checks
  (including the compat alias), every network tool, and a client built
  from the developer SDK alone; RiptidePrefs driven page by page with
  screenshots; the Installer with Installer 43.3 and InstallerLG; and,
  on an FS-UAE patched to bridge `uaenet.device` to a Linux veth pair,
  LAN, IPv6, Happy Eyeballs with a dead IPv6 address, Fast Open, NTP,
  mDNS and multicast against real Linux peers.
* **Independent conformance.** [bsdsocktest](https://github.com/tbdye/bsdsocktest)
  0.2.3, a third-party bsdsocket.library suite: 130 of 130 loopback
  tests pass on both builds (vbcc and gcc).
* **Speed lab.** The throughput benchmark of section 11 runs against a
  stored baseline and fails on a drop of more than 10 %.

What is missing is the most important layer for users: long-term use on
real Amiga hardware with real SANA-II and MNI drivers.

## 11. Measured throughput (emulated)

`tests/amiga/run_fsuae_netbench.sh` (the speed lab) measures TCP bulk
throughput on FS-UAE. The emulated Amiga runs `tests/amiga/netbench`, which
uses only bsdsocket.library version 3 calls, so the same binary runs on any
stack; it throws received data away and generates sent data, so no disk is
in the path. The other end is `tests/amiga/netbench_host.py` on Linux. The
two are connected by FS-UAE's uaenet.device bridged with libpcap
(`tools/fs-uae`) to a veth pair, with checksum and segmentation offloads
off: no slirp and no NAT in between.

Per CPU preset, one boot runs a 64 KB warm-up, three 2 MB downloads and
three 2 MB uploads (the table shows the medians), one more transfer each
way under `Riptide PROFILE`, and five pings. Times are emulated time, from
the request to the last byte (download) or to the host's confirmation that
it has every byte (upload).

| CPU preset | FS-UAE | Download KB/s | Upload KB/s | Ping ms |
|---|---|---|---|---|
| a1200-020 | A1200, 68020 14 MHz, 8 MB Fast RAM | 447.9 → 522.2 → **599.9** | 269.4 → 309.8 → **414.3** | 8.6 |
| a1200-030 | A1200, 68030 25 MHz, 8 MB Fast RAM | 791.3 | 459.2 | 3.5 |
| a4000-040 | A4000, 68040 25 MHz, 16 MB Zorro III RAM | 1574.2 → 1906.9 → **2109.2** | 900.6 → 1080.2 → **1352.7** | 3.0 |
| a4000-060 | A4000, 68060 50 MHz, 16 MB Zorro III RAM | 2760.1 | 1539.8 | 7.7 |

The first figure is Riptide 0.12 (main d814867, 22 October 2026); the
second is 0.13's receive path (SANA-II DMA callbacks, checksum while
copying, receive batches, one clock read per stack pass): +17 % down and
+15 % up on the 68020, +21 % and +20 % on the 68040. 0.15 measured the
same as 0.13 on the 68020 preset (517-522 KB/s down, 274-311 KB/s up over
several runs on a loaded host). The bold figure is the send path work of
23 October 2026 (zero-copy transmit with the payload summed while it is
copied from the application, a per-connection route cache, cheaper
cached clock reads, the per-packet core at vbcc `-O3`; see
`docs/DESIGN.md`, "Send path"), now the baseline in
`tests/amiga/netbench-baseline.json` for these two presets. Measured
against main in alternating runs on the same host, medians of 3 each:
uploads 309.0/308.9 → 414.3/418.0 KB/s on the 68020 (+34 %) and
1053.5/1051.9 → 1352.7/1304.5 KB/s on the 68040 (+27 %); downloads
gained too, 507.9/509.4 → 599.9/612.2 (+19 %) and 1798.1/1744.5 →
2109.2/2160.3 (+20 %), mostly from `-O3` and the cheaper clock reads. The
68030 and 68060 presets were not rerun. KB = 1024 bytes. The
three downloads of a run spread by 1 % on the 68020 and 68030, 2.5 % on
the 68040 and 13 % on the 68060; the uploads by 5 % or less. A speed lab
run with `BASELINE=tests/amiga/netbench-baseline.json` fails when a median
is more than 10 % below the baseline.

**0.26, and a real Kickstart.** The runs above boot FS-UAE's AROS ROM
replacement. With the user's Kickstart 3.1.4 (`KICKSTART=`) the same
emulated A1200 is faster, most of all on loopback, and the figures below
are what an emulated A1200 with its own ROM does. Medians of 3, GCC
build; the three runs of each spread by 1 % or less unless noted:

| A1200, 68020 14 MHz, Kickstart 3.1.4 | Download KB/s | Upload KB/s |
|---|---|---|
| 0.25 | 799.4 | 479.5 |
| 0.26 (`movem.l` copy, TCP ms clock per entry, `delack_batch`, lock yield in `send()`) | 818.5 | 498.9 |
| 0.25 on FS-UAE with the DMA callbacks (`tools/fs-uae` patch 0004) | 901.0 | 698.3 |
| 0.26 on FS-UAE with the DMA callbacks | 918.8 | 682.2 |

The DMA callbacks are the biggest single item: the emulator moves each
frame straight between its buffers and Riptide's, so neither
`CopyToBuff` nor `CopyFromBuff` runs on the 68k. They are part of the
combined FS-UAE patch from 0.26 (older builds of it need rebuilding), and
only help a stack that offers the SANA-II R3 DMA callbacks, which of the
stacks in section 12 only Riptide does. On the AROS ROM 0.26 measured
704.7/461.9 KB/s on the 68020 (0.25: 694.2/475.1; the uploads of both
spread by 5-8 %) and 2550.4/1308.6 on the 68040 (0.25: 2470.4/1323.0).
`docs/DESIGN.md` ("Where a segment's time goes") has the per-segment
budget these came from and the changes measured and dropped. The
`a4000-040` preset cannot use the A1200 Kickstart (no `68040.library` on
the install disks), so the 68040 figures stay AROS ROM ones.

For scale: on a patched FS-UAE bridged to a home network on a Mac, with
FS-UAE's CPU speed setting not cycle-exact, a user measured about
60 Mbit/s down and 29 Mbit/s up with AmiSpeedTest against a server over
the internet (Riptide 0.14). That is the emulator's speed, not a real
Amiga's.

**How far to trust these numbers.**

* They are emulator numbers. All four presets use FS-UAE's cycle-exact CPU
  timing without JIT, so they do not depend on the speed of the host and
  repeat well. The 68020 timing is close to a real A1200. For the 68040
  and 68060, UAE approximates the caches and pipelines, so treat those
  rows as a rough guide.
* The network card is the emulator's uaenet.device. Moving a frame
  through it costs the Amiga one copy and almost no bus time. A real
  Zorro or PCMCIA Ethernet card costs much more: PIO through a slow bus,
  interrupts, driver code. On real hardware the figures will be lower,
  probably much lower on an A1200 with a PCMCIA card. They are not
  comparable with Roadshow's 997 KB/s on a real A3000T [RS-README].
* The upload is slower than the download on every CPU. The profile says
  why: on the 68020, sending spends most of its time in TCP output and
  waiting for the stack lock, while receiving is dominated by TCP input,
  checksums and copies. 0.13 sped up the receive side, the send path
  work of 23 October 2026 the send side; on the 68020 an upload is still about a
  third slower than a download.
* MMU emulation is off. With FS-UAE's 68030 or 68060 MMU emulated, Riptide
  hangs the machine at the first transfer over uaenet.device. The cause
  is not yet known; it may be the emulator, the stack, or both.

**Competitors.** Section 13 runs the same kind of benchmark under seven
other stacks on the same emulated machine, with a real Kickstart and
Workbench; the paragraphs that used to be here (why AmiTCP 3.0b2 could not
run on the AROS ROM, and so on) are superseded by it.

## 12. Measured features: stackprobe

`stackprobe` (see `docs/AMIGA.md`, "stackprobe") asks a running stack, through
the public APIs only, which features it has and how they behave: every
bsdsocket.library call, every `SocketBaseTagList()` code, TCP and UDP
semantics on loopback, socket options, WaitSelect(), descriptors, IPv6, and
the extension APIs (Roadshow, miami.library, usergroup.library). It is
plain 68000 code, so the same binary ran under every stack below. The
reports are in `docs/stackprobe/*.json`; `docs/stackprobe/RESULTS.md` has
every test side by side, made by `tools/stackprobe_compare.py`.

**How it was run** (`tests/amiga/run_fsuae_stackprobe.sh`, one emulator run
per stack, October 2026). The machine was identical for every stack:
- **Emulator:** FS-UAE 3.2.35, A1200 preset (68020, 2 MB chip + 8 MB fast RAM).
- **OS:** a real Kickstart 3.1.4 ROM (46.143) and Workbench 3.1.4, so each stack
  ran under the OS it was written for. The ROM and Workbench are not part of
  this repository.
- **Network:** one interface, `uaenet.device` unit 0 at 10.0.2.15/24, with
  nothing on the other end. The tests use loopback and that interface, so
  DNS and the `PEER=` tests were skipped. That costs every stack the same two
  tests.

These are emulator results, not measurements on real hardware.

| Stack | Version | Obtained |
|---|---|---|
| Riptide | 0.24 with the Roadshow extensions (this repository) | built here |
| AmiNetXDuo | 1.0.0-rc2 (NetX Duo 6.5.2), commit eba3a41 | nightly release binary of 29.10.2026; its "full" stack installed into the system as its Installer's system layout does, with a static `DEVS:NetInterfaces/eth0` |
| AmiTCP_NG | 4.1.8, source commit 90575fa (8.10.2026) | built from source with `amigadev/crosstools:m68k-amigaos` (gcc 6.5), its library, usergroup.library and AddNetInterface |
| MiamiDx | 1.0c (10.04.2000), evaluation version | the user's `MiamiDx10cmain.lha` with Aminet `comm/tcp/MiamiDx10c-MUI.lha` and MUI 3.8, laid out as `Install_MiamiDx` does; settings imported in its GUI from the MiamiInit file below and saved |
| Miami | 3.2b (09.11.98), 68020 version, evaluation version | Aminet `comm/tcp/Miami32b-020.lha`, which holds only the program: no GUI module. MiamiInit 3.0 (from the MiamiDx archive) wrote the settings, which Miami imported (`IMPORTMIAMIINIT=… SAVESETTINGS NOGUI`); it ran without a GUI |
| PrismNet | bsdsocket.library 4.4 (lwIP 2.2.1), commit 0caa32c (28.10.2026) | built from source, same toolchain (its stack targets; one unrelated tool needs headers the toolchain lacks) |
| tolunnet | 1.2.0-rc6, commit a8d53df (8.10.2026) | built from source, same toolchain; its usergroup.library does not compile against that toolchain's NDK headers, so it ran without one |
| AmiTCP 3.0b2 | bsdsocket.library 3.28 (1994) | Aminet `comm/net/AmiTCP-bin-30b2.lha`, set up as its HowToInstall describes |

GitHub release downloads are blocked here, so AmiTCP_NG, PrismNet and
tolunnet were built from their sources with the cross-compiler their build
scripts name, in a network-less container. AmiNetXDuo needs a newer
toolchain than the one available, and its release binary was used instead.

The two Miamis were set up through their GUIs (MiamiInit's and MiamiDx's
windows, driven with `tests/amiga/fsuae_pointer.py`); the probe runs then
started them with the saved settings and sent `ONLINE` to their ARexx port.
MiamiInit insists on a gateway, so they have 10.0.2.2 as default route (no
machine answers there; the other stacks have no default route). Both are
unregistered evaluation versions. Their documented limits: a nag requester
at start (only on the first, unconfigured start here; nothing had to be
clicked in the probe runs), a warning after 30 minutes online and a
disconnect after 60 (a probe run takes under a minute), and no multicast,
T/TCP, IP filter or miamibpf/miamipcap libraries. Those last count against
them below as unsupported.

| Stack | bsdsocket | Passed | Failed | Unsupported | Skipped | Score |
|---|---|---|---|---|---|---|
| Riptide 0.24 + Roadshow API | 4.1 | 208 | 0 | 5 | 2 | 98 % |
| AmiNetXDuo 1.0.0-rc2 | 4.11 | 181 | 5 | 15 | 2 | 90 % |
| AmiTCP_NG 4.1.8 | 4.1 | 172 | 6 | 15 | 2 | 89 % |
| PrismNet (lwIP 2.2.1) | 4.4 | 149 | 21 | 23 | 2 | 77 % |
| MiamiDx 1.0c (evaluation) | 4.1 | 155 | 6 | 44 | 2 | 76 % |
| Miami 3.2b (evaluation) | 4.1 | 153 | 8 | 44 | 2 | 75 % |
| tolunnet 1.2.0-rc6 | 4.1 | 137 | 11 | 37 | 2 | 74 % |
| AmiTCP 3.0b2 | 3.28 | 131 | 9 | 50 | 4 | 69 % |

These are the second round of runs. Riptide had gained the Roadshow
extensions of bsdsocket.library, and stackprobe had gained 22 Roadshow
tests to look at them more closely. 12 of them call more of the API:
interface queries, the routing message format, `In_CanForward()`,
statistics, adding a DNS server, the default domain, `RoadshowData`,
`gethostbyname_r()`, the Roadshow `getaddrinfo()`, BPF ioctls, and an
`MHT_Connect` hook that must refuse a `connect()`. 10 more ask the
`SBTC_HAVE_*` style tags. Every stack ran again with that stackprobe, so
the totals are higher than in the first round (175 tests then for Riptide
0.24).

The score is passed / (passed + failed + unsupported). It measures breadth
and correctness together, and the extension families weigh in:
- **The Miamis:** the 13 tests of miami.library. Their unsupported tests
  are the 33 Roadshow ones.
- **AmiNetXDuo, AmiTCP_NG, PrismNet, tolunnet:** the Roadshow calls
  instead, as far as each has them.
- **Riptide:** both families. It has miami.library as its compatibility
  alias and the Roadshow calls in bsdsocket.library.

So read the failures more than the percentages.

Riptide also ran on the AROS ROM, with 208 passed and the same results.
AmiTCP 3.0b2 had run on an emulated plain 68000 in the first round, with
131 passed, the same as on the 68020. AmiTCP_NG crashed the emulated
machine (a black screen) in three of five runs with this stackprobe, at
no fixed test: a run with `VERBOSE`, which flushes every line, completed.
Its report is from a complete run.

What each stack did not do (failures, from `RESULTS.md`):

* **Riptide**: nothing since 0.24. 0.23 sent no SIGURG signal to a
  socket's FIOSETOWN owner when urgent data arrived (only to FIOASYNC
  sockets); found by stackprobe and fixed. Its five unsupported tests are
  the legacy socket.library, inet.library, ifconfig.library, miamibpf and
  miamipcap libraries.
* **AmiNetXDuo**:
  - **TCP close:** neither SO_LINGER 0 nor closing with unread data resets
    the peer.
  - **Urgent data:** SIOCATMARK is 0 at the mark.
  - **UDP:** a connected socket never learns ECONNREFUSED; broadcast is
    allowed without SO_BROADCAST.
* **AmiTCP_NG**:
  - `getprotobynumber(6)` finds nothing.
  - `In_CanForward(127.0.0.1)` says the loopback net may be forwarded.
  - Closing a socket with unread data does not reset the peer (RFC 2525).
  - `MSG_DONTWAIT` is not known (a blocking `recv()` waits).
  - Datagrams of 32 KB and more are refused on loopback.
* **MiamiDx 1.0c** and **Miami 3.2b** (the same results except where noted):
  - **Close and recv:** closing with unread data does not reset the peer;
    `MSG_DONTWAIT` is not known (a blocking `recv()` waits).
  - **UDP:** datagrams of 32 KB and more are refused (ENOBUFS).
  - **WaitSelect():** a 20 ms timeout lasts 200 ms.
  - **miami.library:** `inet_pton()` does not take an IPv6 address (Miami
    has no IPv6). In Miami 3.2b `if_nameindex()` and its friends do not
    agree with each other.
  - **Urgent data** (Miami 3.2b only): no SIGURG signal.
* **PrismNet**:
  - **Urgent data:** not delivered (except set, `MSG_OOB`, SIOCATMARK,
    SIGURG), and no FIOASYNC signal.
  - **UDP:** a connected socket never learns ECONNREFUSED; broadcast is
    allowed without SO_BROADCAST.
  - **Options:** SO_REUSEPORT, SO_DONTROUTE and SO_OOBINLINE are accepted but
    cannot be read back.
  - **netdb:** `getnetby*()` and `getprotoent()`/`getservent()` find nothing.
  - **Sockets:** at most 14 per program here (ENOBUFS).
  - **Close:** closing with unread data does not reset the peer.
  - **Roadshow calls that answer but do nothing:**
    - `In_CanForward()` says no to 8.8.8.8.
    - `ObtainRoadshowData()` returns NULL.
    - `gethostbyname_r()` finds nothing.
    - `bpf_ioctl()` leaves the version and the buffer size at 0.
    - An `MHT_Connect` hook is accepted but never called.
* **tolunnet**:
  - `inet_network("10.1")` gives 10.0.0.1, not 10.1 (0x0a01).
  - `gethostbyaddr(127.0.0.1)` finds nothing.
  - **TCP close:** SO_LINGER 0 does not reset the peer.
  - **Urgent data:** MSG_WAITALL returns early; urgent data is not in the
    except set; no SIGURG; SIOCATMARK is 0.
  - **UDP:** a 64 KB datagram is refused (ENOBUFS); a connected socket does
    not learn ECONNREFUSED; broadcast is allowed without SO_BROADCAST.
  - **Sockets:** at most 48 per program here.
* **AmiTCP 3.0b2**:
  - **netdb:** `getprotobynumber(6)` and `getnetbyname("loopback")` find
    nothing.
  - **Close and recv:** closing with unread data does not reset the peer;
    `MSG_DONTWAIT` is not known.
  - **UDP:** datagrams of 32 KB and more say EMSGSIZE.
  - **usergroup.library:** knows no users or groups without its setup.
  - **Missing:** no IPv6, no multicast, no AmiTCP 4 socket events and no
    Roadshow calls (unsupported, not failed).

Not in the table:

* **MiamiDx 1.0c** (the user's archive): its Installer refuses to continue
  without the separate MUI GUI module (`MiamiDx10-MUI.lha`, not in the
  archive), and MiamiDx needs settings made through that GUI. Started by
  hand, it did not open a bsdsocket.library, so there was nothing to probe.
* **AmiNetXDuo** could not be built. It needs its own pinned m68k-amigaos GCC
  (15/16, newlib), which is published only as a GitHub release asset that the
  proxy here blocks. The available gcc 6.5 (libnix) toolchain fails its
  toolchain check.

## 13. Measured throughput: the same benchmark under eight stacks

Section 11 measures Riptide against itself. This section puts the stacks
of section 12 through the same transfers on the same emulated machine, so
that "fast" is a number next to the others' numbers.
`tests/amiga/run_fsuae_speedcmp.sh` does one boot per stack and writes a
JSON report (`docs/speedcmp/`); `tools/speedcmp_table.py` makes the
tables; `docs/speedcmp/RESULTS.md` is the generated one. The full
reports hold every run, the CPU idle figures and the notes.
The same tests on a real Amiga: `tools/stackbench` (a kit you copy to
the machine; it reboots into each stack in turn and the PC writes the
report).

**The machine and the measurements.** FS-UAE's A1200 preset (68020 at 14
MHz, cycle exact, no JIT), 2 MB chip and 8 MB fast RAM, the user's
Kickstart 3.1.4 and an installed Workbench 3.1.4 (both copyrighted, never
committed), `uaenet.device` bridged with libpcap (`tools/fs-uae`) to a
veth pair on the Linux host; no slirp, no NAT, offloads off. Each stack is
installed on a fresh copy of that Workbench the way its own documentation
says, with a static address and the host as its router, and started from
`S:User-Startup`; the host pings it before the transfers. Then, with the
same programs for every stack (bsdsocket.library version 3 calls only):

* three 2 MB TCP downloads and three uploads with `tests/amiga/netbench.c`
  against `netbench_host.py` (medians; 32 KB application buffers; the
  idle task of `netbench -I` measures the CPU time nobody used);
* 3000 UDP datagrams of 1400 bytes with `tests/amiga/udpblast.c`, blocking
  `sendto()`, counted on the host by `udpsink.py`;
* 2 MB through a TCP connection from the Amiga to itself over 127.0.0.1
  (`netbench -L`: the stack's own path, no driver in it);
* ten pings from the host while the Amiga is idle.

Defaults everywhere: no stack was tuned, Riptide included (it ran with the
`riptide.conf` the installer writes plus the static address). The Miamis
are the evaluation versions. Their saved settings name `uaenet.device`
unit 0 and we found no way to give them another unit from the command
line, so they ran under an FS-UAE started with `FSUAE_UAENET_PCAP_FIRST=1`
(`tools/fs-uae`): the same bridge as the others, numbered unit 0 instead
of 2, with their saved addresses 10.0.2.15 and router 10.0.2.2 on the
veth. Versions and sources are those of section 12 (AmiNetXDuo: the
nightly release binary; AmiTCP_NG, PrismNet and tolunnet built from their
sources; AmiTCP 3.0b2 from Aminet).

| Stack | Download KB/s | Upload KB/s | UDP dgram/s | Loopback KB/s | Ping ms | CPU idle down/up | UDP received | Notes |
|---|---|---|---|---|---|---|---|---|
| Riptide 0.26 | 818.2 | 496.4 | 443 | **1008.4** | 15.4 | 0 % / 0 % | 3000 of 3000 |  |
| AmiNetXDuo 1.0.0-rc2 | **1168.3** | **518.5** | **539** | 910.6 | 11.3 | 0 % / 0 % | 3000 of 3000 |  |
| AmiTCP_NG 4.1.8 | 599.5 | 170.1 | 444 | 489.2 | 9.4 | 6 % / 0 % | 2999 of 3000 |  |
| MiamiDx 1.0c (evaluation) | 226.1 | 132.8 | 153 | 450.7 | 16.4 | 2 % / 0 % | 3000 of 3000 |  |
| Miami 3.2b (evaluation) | 232.6 | 164.7 | 161 | 455.1 | **7.3** | 0 % / 0 % | 3000 of 3000 |  |
| PrismNet (lwIP 2.2.1) | 758.8 | 140.7 | 406 | 456.9 | 10.5 | 8 % / 0 % | 3000 of 3000 |  |
| tolunnet 1.2.0-rc6 | n/a | n/a | n/a | n/a | n/a | n/a / n/a | n/a | 0 of 3 downloads and 0 of 3 uploads completed; did not finish |
| AmiTCP 3.0b2 | 702.3 | 278.7 | 518 | 494.8 | 11.5 | 4 % / 1 % | 3000 of 3000 |  |

Medians of 3 transfers of 2 MB each way, KB/s = 1024 bytes per second of
emulated time; the three downloads of a stack agree within 1 % except
PrismNet's (2.6 %); uploads spread more (Riptide 484-529, AmiNetXDuo
424-532, AmiTCP 3.0b2 149-290, PrismNet 135-252, AmiTCP_NG 167-221).

**What it says.**

* **AmiNetXDuo is the fastest stack at TCP over the emulated card, not
  Riptide.** Its downloads run 43 % faster than Riptide's (1168 against 818
  KB/s) and its uploads 4 % faster (519 against 496); it also sends the
  most UDP datagrams per second. Riptide is second on both TCP directions,
  ahead of the next stack by 17 % (download, AmiTCP 3.0b2) and 78 %
  (upload, AmiTCP 3.0b2). Riptide is the fastest on loopback (1008 KB/s,
  11 % ahead of AmiNetXDuo, twice the others): its own receive and send
  paths are the quickest; its driver side is not.
* **Every stack is CPU bound** on this machine: the idle task got nothing
  during Riptide's and AmiNetXDuo's transfers, and at most 8 % during the
  others'. The 68020 is the limit, and what differs is how much work each
  stack does per segment.
* **Uploads are slower than downloads everywhere**, by 56 % for Riptide
  and AmiNetXDuo and by 60-80 % for the rest. A sending stack copies and
  checksums the application's data and then runs the driver's own copy;
  section 11 and `docs/DESIGN.md` have Riptide's per-segment budget.
* **UDP.** A blocking `sendto()` of 1400 bytes costs Riptide 2.26 ms on
  this machine (443/s), AmiTCP 3.0b2 and AmiNetXDuo 1.9 ms, the Miamis
  6.3 ms. Every stack delivered all 3000 datagrams (AmiTCP_NG 2999).
* **Ping.** The round trip as the host sees it, idle Amiga: Miami 3.2b
  7.3 ms, AmiTCP_NG 9.4, PrismNet 10.5, AmiNetXDuo 11.3, AmiTCP 3.0b2
  11.5, Riptide 15.4, MiamiDx 16.4 (averages of 10; minima from 1.0 ms
  for PrismNet to 12.8 ms for MiamiDx, Riptide 3.4). Riptide answers an
  echo request more slowly than most: its receive path collects frames in
  batches before it wakes the stack process, which pays off under load and
  costs a few milliseconds on an idle machine. Not investigated further.
* **tolunnet** came up and answered pings, but its 64 KB warm-up download
  took 700 s (0.09 KB/s): the data arrives, one small piece at a time,
  and the run was stopped after 900 s before any measured transfer. The
  lwIP core says nothing in its log. Its loopback test did not run either
  (the run never got that far). Reported as it happened; not diagnosed.
* **The Miamis** are the slowest at TCP by a wide margin (about 230 KB/s
  down, 130-165 up), with the old BSD stack's 16 KB windows and the
  evaluation version's limits; the figures are what the evaluation
  version does, not necessarily the registered one.

**On the wire: Riptide and AmiNetXDuo.** A second run of each with
`tcpdump` on the host end of the veth (the numbers of those runs: Riptide
808/513 KB/s, AmiNetXDuo 1179/419; the uploads' spread again) shows what
differs and what does not:

* Both ask for an MSS of 1460 and SACK. Riptide also uses timestamps,
  window scaling (factor 2, a 32 KB window) and ECN; AmiNetXDuo none of
  the three, with a 54 KB window. On a download both receive about 1450
  to 1480 full segments and acknowledge them about every 9 to 11
  segments (Riptide 9.1-9.5, AmiNetXDuo 10.6-11.4), and both advertised a
  zero window at some point: the application could not keep up. So the
  download difference is not in the protocol exchange; it is what each
  stack does with a received segment, where AmiNetXDuo spends about 30 %
  less of the 68020's time.
* On an upload Riptide sent 2.14-2.18 MB for 2 MB of data: 141 of its
  4745 data segments (3 %) were retransmissions, while AmiNetXDuo
  retransmitted nothing. The host's ACKs carried SACK blocks about 550
  times for either stack, so the host saw the same holes from both; they
  were reordering, not loss, since AmiNetXDuo never had to resend. Riptide
  treated some of them as losses: its loss detection is quicker to resend
  under reordering than it needs to be, and the resent 80 KB cost its
  uploads a few per cent. Where the reordering comes from (the emulator's
  bridge, the veth) is not known. AmiNetXDuo's uploads sent many
  segments below the MSS (average 1290-1300 bytes, 17 % not full size);
  Riptide's averaged 1370 bytes.
* A ping is answered after 13.6 ms by Riptide and 10-11 ms by AmiNetXDuo
  in these captures (the first one 35 ms): the emulator's card delivers
  frames to the guest in batches, and most of the round trip is that.

**Not run.** The same transfers under the FS-UAE with the SANA-II DMA
callbacks (`tools/fs-uae` patch 0004; only Riptide offers the callbacks,
section 11 has its numbers) and a second look at tolunnet were planned
and stopped: one run per stack is what there is. Nothing was measured on
a 68040 (the A1200 Kickstart cannot run that preset).

**How far to trust it.** Emulator numbers, one machine, one card that
costs the Amiga one copy per frame and almost no bus time; real cards
cost more (section 11). The emulation is cycle exact, so the numbers
repeat (the download spreads above), but a stack's own driver code can
behave differently on real hardware. One run per stack; the host end was
the same Linux kernel and the same Python helper every time.
