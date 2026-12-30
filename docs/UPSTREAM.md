# Riptide — upstream review record

Riptide's core is modelled on Linux and on the RFCs. This file says where
to look for changes, what Riptide implements, and what each review
checked, took in or left out, so the next review only looks at what is
new. `tools/upstreams.tsv` holds the same "reviewed up to" marks in a
form `tools/check-upstreams.sh` can read.

Rule from the owner: anything added must be relevant to an Amiga or
classic Mac host stack (68020+, little memory, one user, mostly a
client) and not obsolete.

## How to review

1. Run `tools/check-upstreams.sh`. For each source it prints `ok`,
   `NEW ...` with a link, or `??` for sources checked by hand.
2. Look only at what is newer than the "reviewed" column of
   `tools/upstreams.tsv` and than the last log entry below. Skip
   everything in the "not relevant" lists unless it changed again.
3. For each item: confirm in the code (grep `src/core`) whether Riptide
   already does it; then implement, or record why not.
4. At the end update `tools/upstreams.tsv`, the standards table and add
   a log entry (reviewed up to, taken in with commits, not relevant with
   one line each, open items with effort).

### Sources

| Source | URL | How to see what is new |
|---|---|---|
| Linux TCP/IP (mainline) | https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git | Per-path logs, newest first: `.../log/net/ipv4/tcp_input.c` (also `tcp_output.c`, `tcp_cubic.c`, `tcp_recovery.c`, `tcp_timer.c`, `tcp_ipv4.c`, `tcp_minisocks.c`, `tcp.c`, `tcp_fastopen.c`, `syncookies.c`, `igmp.c`, `arp.c`, `ip_fragment.c`, `net/ipv6/addrconf.c`, `ndisc.c`, `mcast.c`, `route.c`, `reassembly.c`, `exthdrs.c`, `net/core/secure_seq.c`); `?ofs=50` pages back. Read every commit after the last reviewed date; the commit message usually names the RFC. Tags: `.../refs/tags`; releases: https://www.kernel.org/releases.json |
| LWN merge window articles | https://lwn.net/Kernel/Index/#Releases | One "merge window part 1/2" article per release: the networking paragraphs list new sysctls and default changes. |
| Kernel Newbies | https://kernelnewbies.org/LinuxChanges | Per release "Networking" section. |
| RFC index | https://www.rfc-editor.org/rfc-index.xml (and `rfc-index.txt`) | Entries after the last reviewed RFC number; filter by working group: tcpm, tsvwg, 6man, v6ops, intarea, dnsop, add, dnssd, dhc, ntp, ccwg, pim, iccrg (IRTF, no WG field), 6lo, snac. `tools/check-upstreams.sh` lists them. |
| RFC errata | https://www.rfc-editor.org/errata.php?rfc=NNNN | For the RFCs in the table below; "Verified" and "Held for Document Update" errata matter (e.g. RFC 3376 erratum 4375 became RFC 9776 8.12). |
| IANA: TCP parameters | https://www.iana.org/assignments/tcp-parameters/ | New TCP option kinds and experiment IDs. |
| IANA: BOOTP/DHCP options | https://www.iana.org/assignments/bootp-dhcp-parameters/ | New DHCPv4 options. |
| IANA: DHCPv6 | https://www.iana.org/assignments/dhcpv6-parameters/ | New DHCPv6 options and status codes. |
| IANA: ICMPv6 / ND | https://www.iana.org/assignments/icmpv6-parameters/ | ND option types, RA flags (e.g. bit 6 SNAC, RFC 10075). |
| IANA: special-purpose addresses | https://www.iana.org/assignments/iana-ipv4-special-registry/ and `iana-ipv6-special-registry/` | Address ranges source selection and scope rules must know. |

## Standards Riptide implements

Status: **full** (all a host needs), **partial** (see notes), **not
done** (listed because people ask). Code is under `src/core` unless said
otherwise; tests under `tests`.

| RFC | Title (short) | Code | Tests | Status | Notes |
|---|---|---|---|---|---|
| 768 | UDP | udp.c | t_udptx_unit, t_udp_loop, t_udp_wire | full | zero checksum on IPv4 by option |
| 791, 815 | IPv4, reassembly | ip.c, ip_frag.c | t_infra_unit, t_ip_tap | full | |
| 792, 1812 | ICMP (host parts) | icmp.c | t_icmp_tun | full | rate limits |
| 826 | ARP | arp.c | t_infra_unit | full | |
| 1112, 2236, 9776 | IGMPv1/v2/v3 | igmp.c | t_igmp_unit, t_mcast_tap | partial | EXCLUDE{} only (no source filter API); v1/v2 fallback timer per RFC 9776 8.12 |
| 1122 | Host requirements | everywhere | many | full | |
| 1191, 8201 | PMTU discovery | route.c, route6.c, tcp_input.c | t_mtup_tun | full | |
| 4821 | Packetization layer PMTUD (TCP) | tcp_mtup.c | t_mtup_wire, t_mtup_tun | full | |
| 1071 | Internet checksum | checksum.c, src/arch | t_infra_unit, t_arch_m68k | full | |
| 1035, 3596 | DNS, AAAA | resolv.c | t_dns_unit, t_dns_tun | full (stub) | |
| 2308, 9520 | Negative caching, failure caching | resolv.c | t_dns_unit | full | |
| 6891 | EDNS(0) | resolv.c | t_dns_unit, t_dns_tun | full | |
| 7766 | DNS over TCP | resolv.c | t_dns_tun | full | |
| 9715 | No fragmented DNS over UDP | resolv.c | t_dns_tun | full | |
| 10001 | DNS transport, mixed IPv4/IPv6 | resolv.c (`servers_order`) | t_ip6_unit, t_dns_unit | full | servers in RFC 6724 order; ones inside the PREF64 prefix last (4.3), not dropped |
| 2131, 2132 | DHCP | dhcp.c | t_dhcp_wire, t_dhcp_tap | partial | no option overload; the lease is kept across restarts (INIT-REBOOT) |
| 3442, 3397, 3396, 4702 | DHCP classless routes, search list, long options, client FQDN | dhcp.c | t_dhcp_ll | full | |
| 3927 | IPv4 link-local | ipv4ll.c | t_dhcp_ll | full | |
| 5227 | IPv4 address conflict detection | arp.c, ipv4ll.c, dhcp.c | t_infra_unit, t_dhcp_ll, t_dhcp_wire | partial | defence, link-local and DHCP probing (DECLINE on conflict); not for static addresses |
| 2474, 8622 | DiffServ, LE PHB | qos.c | t_qos_unit, t_ip_tap | full | |
| 3168 | ECN (TCP) | tcp_input.c, tcp_output.c | t_ecn_unit | full | |
| 3493, 2133, 3542 | IPv6 socket API | socket_api.c, inet.c, raw.c | t_ip6_loop, t_sock_unit | full | 24-byte RFC 2133 sockaddr accepted |
| 4291, 5952 | IPv6 addressing, text form | inet6_text.c | t_ip6_unit | full | |
| 8200, 2711, 6946 | IPv6, Router Alert, atomic fragments | ip6.c | t_ip6_unit | full | |
| 5722, 7112, 7739 | IPv6 fragments: overlaps, header chain, random IDs | ip6_frag.c, ip.c | t_ip6_unit | full | |
| 4443 | ICMPv6 | icmp6.c | t_ip6_unit | full | |
| 4861, 4862 | ND, SLAAC | nd6.c, ip6_if.c | t_ip6_unit, t_ip6_gvisor | full | |
| 4191 | Router preferences, RIOs | nd6.c, route6.c | t_ip6_unit | full | type C host |
| 8106 | RDNSS/DNSSL | nd6.c, resolv.c | t_ip6_unit | full | |
| 7217, 8981 | Stable and temporary IIDs | ip6_if.c | t_ip6_unit | full | |
| 7527, 9131, 7559, 6980 | DAD nonces, gratuitous NA, RS backoff, no fragmented ND | ip6_if.c, nd6.c, icmp6.c | t_ip6_unit | full | |
| 3810, 9777 | MLDv2 (with MLDv1 fallback) | ip6_if.c | t_ip6_unit | partial | EXCLUDE{} only; fallback timer per RFC 9777 9.12 |
| 6724, 10076 | Address selection | ip6_if.c, inet.c | t_ip6_unit | partial | rules 4 (home addresses) and 7 not done; 5.5 by the two newest routers per prefix; known-local ULAs as RFC 10076 3.3, display requirement n/a |
| 10075 | SNAC router flag | nd6.c | t_ip6_unit | full (host) | only to ignore those RAs for RFC 10076 |
| 8415, 9915, 3646 | DHCPv6 | dhcp6.c | t_ip6_unit, t_ip6_gvisor | partial | stateless only (Information-request, DNS, domain list, refresh, INF_MAX_RT); no IA_NA/IA_PD |
| 6762 | mDNS | mdns.c, resolv.c | t_ip6_unit | partial | own name and .local lookups; no DNS-SD, no NSEC |
| 8305 | Happy Eyeballs v2 | happy.c, resolv.c | t_ip6_unit, t_ip_tap | full | |
| 4330, 5905 | SNTP / NTP client mode | ntp.c | t_ntp_tun, t_netsvc_unit | partial | step only (AmigaOS cannot slew) |
| 8439 | ChaCha20 (RNG) | random.c | t_random_unit | full | |
| 9293 (793), 896, 5961 | TCP, Nagle, blind attacks | tcp_*.c | t_tcp_unit, t_tcp_loop, t_tcp_edge_unit | full | challenge ACKs incl. SYN-RECEIVED, ACK > SND.NXT and old ACKs beyond the bytes ACKed (ISS) |
| 7323 | Timestamps, window scaling | tcp_input.c, tcp_main.c | t_tcp_unit, t_tcp_edge_unit | full | offsets per 4-tuple |
| 6298 | RTO | tcp_input.c, tcp_timer.c | t_tcp_wire, t_tcp_edge_unit | full | samples clamped to 120 s; RTO never 0 |
| 5681, 6582 | Congestion control, NewReno | tcp_recovery.c | t_tcp_wire, t_tcp_edge_unit | full | |
| 2018, 2883, 6675 | SACK, D-SACK, SACK recovery | tcp_recovery.c | t_tcp_wire | full | |
| 5682 | F-RTO | tcp_recovery.c | t_tcp_wire | full | |
| 8985 | RACK-TLP | tcp_recovery.c, tcp_timer.c | t_tcp_wire | full | |
| 9937 | PRR | tcp_recovery.c | t_tcp_unit | full | |
| 9438, 9406 | CUBIC, HyStart++ | tcp_cubic.c | t_cubic_unit | full | |
| 6928, 7661 | IW10, cwnd validation | tcp_main.c, tcp_cong.c | t_tcp_wire | full | |
| 6817, 9840 | LEDBAT, rLEDBAT | tcp_ledbat.c | t_ledbat_unit, t_ledbat_tun | full | |
| 7413 | TCP Fast Open | tcp_fastopen.c | t_tcpopt_tun | partial | client only |
| 6528, 6056, 6191 | ISNs, port randomisation, TIME-WAIT reuse | tcp_main.c, tcp_minisocks.c | t_tcp_loop | full | |
| 4987 | SYN cookies | tcp_minisocks.c | t_tcp_unit | full | |
| IEEE 802.1Q | VLANs | vlan.c | t_vlan_unit, t_vlan_wire | full | |
| 6535 | Bump-in-the-Host | branch p27-bih | — | not in main | |
| 9768 | AccECN | — | — | not done | see open items |
| 8781 | PREF64 in router advertisements | nd6.c, ip6_if.c | t_ip6_unit | full (host) | used for DNS server order; RFC 9872 and CLAT (RFC 6877) not done |
| 10055 | UDP ECN socket options | inet.c, socket_api.c | t_udp_recvctl | full | IP_RECVTOS, IPV6_RECVTCLASS, IPV6_RECVPKTINFO, IP_RECVDSTADDR in recvmsg() |
| 8032, 180-4 | Ed25519, SHA-2 (rtupdate) | src/apps/update | t_update, run_fsuae_rtupdate.sh | verify only | release signatures; nothing secret on the Amiga |
| 9110, 9112 | HTTP/1.1 GET (rtupdate) | src/apps/update/up_http.c | t_update, run_fsuae_rtupdate_https.sh | client, GET only | TLS is AmiSSL's; chunked, redirects to https only, limits on everything |

## Review log

### 2026-12-30 (main, for 0.43)

**Reviewed up to:** the open items of the 2026-12-28 entries; RFC index
10107 and Linux v7.4 (`tools/check-upstreams.sh`: nothing newer). The
per-file Linux logs were not checked again: git.kernel.org can't be
reached from the build machine, so they stay at their recorded dates.

**Taken in:**

| Change | Source | Commit |
|---|---|---|
| Data ending beyond the offered window dropped while unread data waits | Linux 9ca48d616ed7, 1e3bb184e941 | 81cc288 |
| In SYN-RECEIVED the ACK's TSecr must be one of our SYN-ACK TSvals | Linux 3ba075278c11 | 1002ce7 |
| ARP probe of the DHCP address before use, DECLINE on conflict; the lease kept across restarts | RFC 5227, RFC 2131 4.4.1 | 90d79a2 |
| recvmsg() control messages for TOS/traffic class, packet info, destination address | RFC 10055, RFC 3542 6 | 0aab614 |
| Source selection rule 5.5: prefer addresses from the next hop's prefixes | RFC 6724 5, RFC 10076 (MUST) | 163e174 |
| PREF64 from router advertisements; DNS servers inside it asked last | RFC 8781, RFC 10001 4.3 | f9c02fc |

**Not relevant:**
* RFC 9872 (PREF64 by other means): routers here announce it in RAs, and
  it only matters with CLAT.

**Open items:**

| Item | Why | Effort |
|---|---|---|
| CLAT (RFC 6877) | IPv4-only programs on IPv6-only networks; rare for an Amiga | 3-5 days |
| Stateful DHCPv6 IA_NA (RFC 9915) | networks without SLAAC | 3-5 days |
| AccECN (RFC 9768) | better ECN feedback; Linux has it off by default for active opens | 5+ days |
| Careful Resume (RFC 9959) | faster start on repeat connections over long paths | 2-3 days |

### 2026-12-28, security audit (after 0.40 was packaged)

**Reviewed:** every path that parses what arrives from the network, read
against Linux and the RFCs, with ASan/UBSan host tests for each finding:
link layer and IPv4 (ip.c, ip_frag.c, icmp.c, arp.c, igmp.c, vlan.c,
netif.c, buf.c); IPv6 (ip6.c, ip6_frag.c, icmp6.c, nd6.c, ip6_if.c,
route6.c); TCP (tcp_input.c, tcp_minisocks.c, tcp_main.c, tcp_output.c,
tcp_recovery.c, tcp_mtup.c); UDP services and filters (udp.c, dhcp.c,
dhcp6.c, resolv.c, mdns.c, ntp.c, raw.c, bpf.c, capture.c, random.c).

**Taken in (each with a test that fails without it):**

| Problem | Reach | Commit |
|---|---|---|
| IPv6 reassembly walked the datagram with the last fragment's header offsets: past the buffer, a 4 GB length wrap | anyone, two fragments | adcf0f5 |
| Nested priority tags (VID 0) recursed once per tag: ~360 levels on an Amiga stack | LAN, no VLAN needed | 37727f9 |
| SNTP's name lookup took an answer from any address with port 53: the clock could be set by anyone | anyone, no spoofing | 08e20a9 |
| A refused Redirect still taught its target link-layer address (router entry hijacked) | link | 3b205b7 |
| RA prefix options deleted other routers' routes and ::/0; RDNSS lifetime 0 removed configured servers | link | f4e7101 |
| ICMPv6 error about an ICMPv6 error behind 17-31 extension headers (RFC 4443 2.4 e.1) | link, multicast | 2387a8c |
| res_send() with a 1-2 byte answer buffer: heap overflow on the TCP path | application | 0ae83a7 |
| DNS name decompression followed any number of pointers: quadratic CPU per message | link (mDNS), DNS over TCP | f9c97c9 |
| ARP replies created entries for any address; forced GC evicted entries being resolved | LAN | f6e1eae |
| Our own address or a broadcast accepted as IPv4 source from the wire (Linux fib_validate_source) | LAN | 1a40c7f, 301b68d |
| MTU probing's u16 search_high wrapped for a peer MSS near 65535 (MSS 48) | peer | 10100dd |
| SYN-RECEIVED answered every duplicate SYN and out-of-window segment (Linux 4fb17a609167) | anyone | 6b34dc6 |
| Path MTU lowered by "frag needed"/Packet Too Big with no matching socket | anyone | db3d18f |
| DHCPNAK accepted in BOUND (RFC 2131 4.4) | LAN | b43a5cb |
| .local resolver took answers from off-link sources (RFC 6762 11) | anyone, guessing port and ID | 830c0e9 |
| A host name starting with a dot gave mDNS an empty label (malformed probes) | LAN (DHCP option 12) | ddcefaa |

**Checked and sound (one line each, do not re-check):**

* IPv4: header checks, options never parsed on input, reassembly (RFC
  5722-style overlaps, 65535 bounds, RFC 1858, 64 queues/64 fragments/
  256 KB), smurf and ICMP error suppression, ICMP rate limits, IGMP
  parsing, IP ID per RFC 6864/7739 (keyed buckets as Linux ip_idents).
* IPv6: options and action bits, routing headers refused, RFC 5722/7112/
  6946 reassembly rules and limits, ND validation (hop limit 255, option
  lengths, DAD rules, RFC 6980), caps on neighbours, routes, addresses
  (two-hour rule), redirects and PMTU entries; MLD parsing.
* TCP: option parsing (MSS, wscale <= 14, SACK blocks, TFO cookie), data
  offset, out-of-order queue pruning, SACK scoreboard (no splitting, so
  not the CVE-2019-11477 class), RFC 5961, PAWS, SYN cookies, ISN per
  RFC 6528 (SipHash), timestamp offsets, ports per RFC 6056 algorithm 4
  (the 2026-12-02 entry says 3; it is 4), urgent pointer, TIME_WAIT
  limits, persist and keepalive.
* UDP services: BPF validator (forward jumps, division by zero, scratch
  index, packet bounds) reachable only from applications; capture ring
  bounds; DHCPv4 options 119/121/overload; DNS: ID, source address and
  port, fresh random port per lookup (RFC 5452), CNAME chain limits,
  RFC 9715 no fragmented answers; SNTP answer checks (nonce, mode,
  stratum, KoD after the nonce); ChaCha20 RNG with fast key erasure.

**Not relevant / kept as is:**

* RFC 1337 (RST in TIME_WAIT): Linux's default tcp_rfc1337=0 too; a
  blind attacker needs the exact sequence number.
* Linux 79e3602caa6f (no global challenge ACK limit by default):
  Riptide keeps it, randomised to 500-1500/s behind the per-connection
  500 ms limit; reading it needs about a thousand connections of one's
  own to the host.

**Open items (effort):**

| Item | Why | Effort |
|---|---|---|
| Mac: seed the RNG with more than Ticks/Microseconds/Time (save a seed file; fold in frame timing before the TCP keys are drawn) | ISN, port and cookie keys are drawn at start from perhaps 30-40 bits | 0.5 day; needs a Mac to check |
| DHCPv6: compare the Reply's Client ID (RFC 8415 16.10); refuse ::, multicast and ::1 as DNS servers; reject spaces and control bytes in option 24 | spoofed replies on the link | 0.5 day |
| DHCPv4: ACK in REQUESTING must come from the chosen server identifier | spoofed ACK on the link | 0.5 hour |
| mDNS: rate limit unicast (QU and legacy) answers | 3-5x amplification on the link | 0.5 day |
| ARP: 1 s lock time before a request overwrites a REACHABLE entry (Linux locktime) | makes poisoning races harder | 0.5 hour |
| RA: floors for retransmit timer (10 ms) and reachable time (100 ms); rate limit the "duplicate address" warning | probe bursts, log flooding from the link | 1 hour |
| DNSSL: a 63-character label is refused (off by one) | correctness | 10 min |
| MLDv2 report cut at 50 groups, no second report | only with many local joins | 1 hour |

### 2026-12-28, second pass (after 0.40 was packaged)

**Reviewed up to:** the same releases and RFCs; the commits that the
first pass's paths missed because they arrived through later merges
(9cecd5856d2c, cafe142a7222). Nothing to take in.

**Not relevant (one line each, do not re-check):**

* 1c634da101e3 tcp_v6_err() looks the connection up with inet6_iif():
  Linux's error path now uses the arrival interface as its receive path
  does; Riptide's tcp_lookup_established() takes no interface in either
  path, so they already agree (two connections to one link-local peer
  and port pair on two interfaces would clash in both: a known limit).
* a4a304f126da BPF syncookie helpers: no BPF.
* 3ab5aae0eb60 conntrack defrag forwarding: no conntrack, no forwarding.
* 322fe17ee64e, 173237d180cf RPL source routing header (unclone, csum)
  and 47f89dfc930b SRv6 Hop Limit checksum: a host processes no routing
  header type (ip6.c refuses segments left).
* 098c4ae912cd, b9fe7a5d3164 ICMP/ICMPv6 errors quoting decrypted
  payload: no IPsec.

### 2026-12-28 (branch p30-upstream, for 0.40)

**Reviewed up to:** Linux v7.4 (released) and commits to 2026-12-12 on
the paths in `tools/upstreams.tsv` (now also tcp_ipv6.c, tcp_cong.c,
syncookies.c, ip_fragment.c, exthdrs.c, icmp.c of IPv4 and IPv6, udp.c);
RFCs up to 10107 (10104-10106 not yet published); RFC errata submitted
from 2026-11-01 for the RFCs in the table; IANA TCP, DHCP, DHCPv6,
ICMPv6 and special-address registries (updates to 2026-12-18); Kernel
Newbies' Linux 7.4 page.

**Taken in:**

| Change | Upstream | Commit |
|---|---|---|
| RTT samples clamped to 120 s (send and receive estimators), none from a TSecr older than 120 s, RTO never 0 | Linux fa472d53d9b7, f22d5042faa6, 3d7d0b7b0471, 1b91d9c09aa7, 5d2a5ad03677 | 40fb6fc |
| ACK sequence rounding uses the peer's window scale | Linux 16b0459c5be9 | 9339d8e |
| Old ACKs only as far back as the bytes ACKed; ACK of the ISS gets a challenge ACK | Linux 3d501dd326fb, a25df726c715 (RFC 5961 5.2) | 1dc3c59 |
| ICMP errors (not "fragmentation needed") end a pending passive open | Linux ad7facefcdf1 (RFC 5461 4.1) | 7c2b504 |

Tests: `t_tcp_edge_unit` (cases `test_rtt_clamps`,
`test_acceptable_seq_wscale`, `test_ack_of_iss`, `test_synack_icmp`; 10
checks fail on the old code).

**Already in (checked, nothing to do):** 6bde47e9c04a (MTU probing set
up before the first MSS sync: `tcp_mtup_init()` precedes `tcp_sync_mss()`
in both setup paths); 9f2264b0730a (SYN-ACK backoff shift: Riptide caps
the shift at 7 and compares a u32 counter); 19727ac1afda
(`tcp_cong_avoid_ai()` with w 0: already treated as 1); bef93023805f
(Fast Open blackhole time: the sysctl is capped at 86400 s and the
doubling at 64, no wrap in u32 seconds); 71fd3a0dd8ec (prefix route of
an address with infinite lifetime: Riptide keeps "infinite" as 0 =
forever, never multiplies it); 6d6bdc1b943c (MLD QRV: 3 bits from the
query, stored in a u8); 7382c17cf306 (unreadable urgent byte: Riptide's
buffers are contiguous, the read cannot fail). From before the last review's
boundary dates, not recorded then: 1c46780dec48 (no coalescing after a
FIN: the out-of-order queue already refuses it, the reader's queue holds
payload only); c1df9c0c0536 (MTU probe size overflow: reordering is
capped at 300, no route metric sets it).

**Not relevant (one line each, do not re-check):**

* Linux tcp_collapse() series (0a3f65cdf433 ... 16f67342f619),
  TCPRcvCollapseSkipped, drop reasons, MEMCG accounting: skb memory
  internals.
* Linux GTSM/IP_MINTTL fixes (9fdd3fac63fb, 817b41f5ebaf, d988860c9329):
  Riptide has no IP_MINTTL/IPV6_MINHOPCOUNT.
* Linux a5da643d2a8a (IP_PMTUDISC_INTERFACE vs ICMP): Riptide has no
  per-socket PMTU discovery modes.
* Linux 7e11cfaed2bd, 5fa1d7b4f529, f46dd14ffd96, 431f957cb67c,
  e50436deae92, lookup/refcount fixes: SMP races, listener backlog,
  zerocopy, CA module refcounts.
* Linux a315bda185d4 (passive TFO and the blackhole check): Riptide's
  Fast Open is client only.
* Linux 3c6e29760c13 (PSP overhead), MPTCP, BPF, AccECN syncookie init,
  devmem, RPL/SRv6/CALIPSO/Home Address, UDP GSO, IPv6 forwarding and
  VRF, nexthop objects, route serials, IGMP source-filter RCU: not in a
  host stack this size.
* Linux 7.4 TCP ROCCET congestion control: for cellular links; CUBIC and
  LEDBAT cover Amiga and Mac links.
* RFC 10103 (SCITT), 10107 (text in RFCs); IANA TCP experiment ID 0x4349
  (TCP-CID, experimental); RFC 9776 errata 9297 and 9382 (editorial).

**Open items:** unchanged from 2026-12-02 (table below).

### 2026-12-02 (branch p29-upstream)

**Reviewed up to:** Linux mainline commits to 2026-11-17 (v7.4-rc5 is
the newest tag; the TCP/IPv4/IPv6 paths listed under Sources, from
2024-11-01); RFCs up to RFC 10102 (November 2026); IANA RA flags.

**Taken in:**

| Change | Upstream | Commit |
|---|---|---|
| Non-SACK duplicate ACKs while the peer also sends data | Linux 11140c51df12 (RFC 5681 2) | 5d5c263 |
| Challenge ACK for SEG.ACK > SND.NXT | Linux 42726ec644cb (RFC 9293 3.10.7.4, RFC 5961 5.2) | 5d5c263 |
| Header prediction only for ACKs in [SND.UNA, SND.NXT] | Linux f81e6c3fb063 | 5d5c263 |
| TS.Recent from old ACKs with data | Linux 1b92780ae4fc (RFC 7323 4.3) | 5d5c263 |
| Challenge ACK for a non-exact RST in SYN-RECEIVED | Linux a28c4fcbf774 (RFC 9293) | 5d5c263 |
| TCP timestamp offset per 4-tuple | Linux 165573e41f2f | c9c7909 |
| Classic HyStart round tracking below cwnd 16 | Linux 25c1a9ca53db | f9d2c78 |
| IGMP/MLD Older Version Querier Present interval | RFC 9776 8.12, RFC 9777 9.12 (erratum 4375) | 58d2e82 |
| Policy table update, known-local ULAs, SNAC flag | RFC 10076, RFC 10075 | 1831a27 |
| DNS servers in RFC 6724 order | RFC 10001 4.3 | eb96d49 |
| DHCPv6 INF_MAX_RT in the ORO and honoured | RFC 9915 21.25, 18.2.10 | 95c9a16 |

**Already in (checked, nothing to do):** Linux d1ad8fb2ac6a (RIO length
validation: nd6.c already requires 16/24 bytes); c3e67bd82b9b and
e20d8922aa8f (temporary address lifetimes: `temp_create()` clamps and
cannot wrap; regeneration is not latched); 1e3bb184e941 (bare FIN into
a zero window is accepted in `tcp_data_queue()`); 7d52b5d16afc (CUBIC
module parameter checks: Riptide exposes no such parameters);
9ff2d2a98370 (malformed fragment queues: RFC 5722/7112 drop already);
75fa9caeb8aa (MLD join delay: Riptide reports at once, then within
1 s); 870a9e42ecc6 (advmss clamp: the MSS comes from the route MTU, whose
learned value has the 552-byte floor of `route.c`); 8c670bdfa58e (memory squeeze zero window: Riptide
never shrinks the window and keeps rcv_wnd consistent).
19ec8416a76c (IGMP leave on the joined device: `inet_mc_group()` matches
memberships by group and interface index, so nothing leaks).

**Not relevant (one line each, do not re-check):**

* Linux 0e24d17bd966, 91934d44468d (receiver after window retraction):
  Riptide never retracts its window (`tcp_select_window()`).
* Linux tcp_rmem[2] 32 MB (572be9bf9d0d), rmem/wmem_max 4 MB,
  tcp_rcvbuf_low_rtt, comp_sack_rtt_percent, rcvbuf autotuning
  tweaks (ea33537d8292, 63ad7dfedfae, 65c5287892e9, aa251c84636c),
  tcp_limit_output_bytes 4 MB: sized for 100 Gbit servers; Riptide's
  buffers are bounded by Amiga memory.
* Linux tcp_rto_max_ms (54a378f43425): datacenter tuning; Riptide keeps
  RFC 6298's 120 s maximum.
* Linux 658eb696544c (ECMP rehash on RTO), PLB, TCP_TX_DELAY, BPF,
  MPTCP, TCP-AO, PSP, devmem/zerocopy, TSQ/GSO/TSO changes, locking
  and data-race annotations: server or kernel-internal features.
* Linux AccECN series (2025-2026): see open items; not a fix.
* Linux 7da62262ec96 (ip_local_port_step_width), d4d8c6e6fd2a (ehash
  secrets at connect): hashing internals; Riptide's port choice is
  RFC 6056 algorithm 4 with its own secret.
* Linux 24717a02aee4 (NUD_FAILED from NA, routers with
  accept_untracked_na): router behaviour.
* RFC 10049 Roughtime (experimental), 10030 NTP over PTP: SNTP client
  is enough for a desktop.
* RFC 10055 (UDP ECN socket options, informational): only QUIC-style
  applications need IP_RECVTOS/IPV6_RECVTCLASS; see open items.
* RFC 10094 (SRv6), 10069 (multipath QUIC), 10020/10021 (CoAP),
  10053/10054 (CATS), 10078 (SAV), YANG, PCEP, BGP, RPKI, OAuth, EPP,
  LISP, OSPF, PQC signature RFCs of September-November 2026: not host
  networking or not for this stack.

**Open items (effort):**

| Item | Why | Effort |
|---|---|---|
| RFC 5227 ACD for DHCP: probe the offered address, DECLINE on conflict | RFC 2131 SHOULD; avoids taking an address in use. Probing adds 1-7 s to bring-up, so likely a short probe by default | 1 day |
| DHCP lease kept across restarts (INIT-REBOOT at boot) | faster boot, same address | 1 day (Amiga: ENVARC file) |
| RFC 6724 rule 5.5 (RFC 10076 makes it MUST) | remember which router advertised each prefix; matters only with several routers | 0.5 day |
| Linux 9ca48d616ed7 (+1e3bb184e941): do not accept data beyond the window unless the queue is empty | memory robustness against peers overrunning the window | 0.5 day |
| Linux 3ba075278c11: SYN-RECEIVED TSEcr must match a SYN-ACK TSval | stricter 3WHS with timestamps | 0.5 day |
| PREF64 (RFC 8781 RA option, RFC 9872), then RFC 10001's "no IPv4-embedded DNS servers" | IPv6-only networks with NAT64 | 1 day; CLAT (RFC 6877) 3-5 days |
| Stateful DHCPv6 IA_NA (RFC 9915) | networks without SLAAC | 3-5 days |
| AccECN (RFC 9768) | better ECN feedback; Linux has it off by default for active opens | 5+ days |
| Careful Resume (RFC 9959) | faster start on repeat connections over long paths | 2-3 days |
| IP_RECVTOS / IPV6_RECVTCLASS on UDP (RFC 10055) | ECN for UDP applications | 0.5 day |

### 2026-11 (early November; recorded afterwards)

**Reviewed up to:** RFCs published June 2024 - October 2026 (up to RFC
~10055), Linux behaviour as modelled in src/core.

**Taken in:** RFC 9715 (EDNS size from the route MTU, no fragmented
answers, cf72191), RFC 7559 (RS backoff, f86c202), RFC 6980 (no
fragmented ND, 60c7cc6), RFC 7217 random secret (a1fda45), mDNS local
link only (RFC 6762 11, 7cd625c), ChaCha20 RNG (RFC 8439, 2616b58);
RFC 9937 PRR, RFC 9406 HyStart++, RFC 9840 rLEDBAT and RFC 9131 were
in already. RFC 6535 went to branch p27-bih.

**Judged then, leftovers now handled:** RFC 10001, 9776/9777, INF_MAX_RT
(this review). **Still open:** DHCP INIT-REBOOT/ACD, stateful DHCPv6,
PREF64/CLAT, AccECN, Careful Resume (table above).

**RFCs of June 2024 - October 2026 in the watched working groups that
need nothing (do not re-check):** 9599, 9601 (ECN in tunnels), 9602,
9631, 9637, 9812, 9837, 10094 (SRv6, CRH, documentation and
allocation policy), 9606, 9704 (resolver information, split horizon:
no stub requirement), 9609, 9615, 9619, 9660, 9718, 9824, 9859, 9904,
9905, 9906, 9975, 10026 (authoritative/recursive/DNSSEC operations;
Riptide does not validate), 9648 (TCP YANG), 9653, 9897 (SCTP, DCCP),
9663, 9818, 9762 (DHCPv6-PD for routers and CE devices), 9664, 9665,
10029 (DNS-SD update leases, SRP, multiple QTYPEs: no DNS-SD),
9673 (hop-by-hop processing: Riptide skips unknown options per action
bits), 9685, 9926, 9927 (6lo registration), 9686 (DHCPv6 registration
of SLAAC addresses: optional, rarely deployed), 9739, 9798, 9860,
9960, 9961, 10019, 10028 (PIM, router side), 9743 (how to specify
CC), 9748, 9769 (NTP registries, interleaved mode: servers), 9805
(Router Alert deprecation for new protocols: MLD/IGMP keep it), 9844
(zone IDs in UIs: `%ifname` already accepted), 9868, 9869 (UDP
options: no user), 9872 (PREF64 recommendations: open item), 9898 (ND
considerations, informational), 9928 (DHCPv4 over DHCPv6), 9956 (NQB
PHB: DSCP 45 can be set by `qos rule`), 9959 (Careful Resume: open
item), 9768 (AccECN: open item).
