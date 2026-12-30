# Riptide — plans

Designs for larger features that are agreed but not built yet. Each has
what it is for, what it is not, how it fits the code, and the effort.
Smaller open items from upstream reviews are in `UPSTREAM.md`.

## 1. Security policy (a host firewall)

### What it is

A firewall for the Amiga itself, as a workstation: which programs may
connect out, to where, and what may reach the Amiga's own services. It
is called the **security policy**, and is modelled on Palo Alto's
security policy rulebase (top-down rules, first match wins, default
rules at the bottom, per-rule logging, rule usage), cut down to what a
single machine needs.

### What it is not

* No forwarding, NAT, or anything about traffic between other machines:
  Riptide does not route for others (`net.inet.ip.forwarding` stays 0).
* No eBPF or other bytecode: an interpreter per packet costs too much on
  a 68020, and rules this simple don't need it.
* No intrusion prevention (IDP/IPS), no content inspection, no URL
  categories, no TLS inspection: too heavy, and not what a workstation
  needs.
* No App-ID by traffic signature. "Application" means the **Amiga
  program** that owns the socket, which the stack already knows exactly
  (`struct rt_socket.prog`, the name the background and QoS rules use).

### Rules

One rulebase per family, each in two sections, evaluated top to bottom,
first match wins:

| | Outbound (the Amiga starts it) | Inbound (someone else starts it) |
|---|---|---|
| IPv4 | rules, then the outbound default | rules, then the inbound default |
| IPv6 | rules, then the outbound default | rules, then the inbound default |

A rule:

| Field | Values | Notes |
|---|---|---|
| Name | up to 31 characters | shown in logs and reports |
| Enabled | yes/no | a disabled rule is kept but skipped |
| Program | any, or names with `*`/`?` (`IBrowse`, `wget*`) | outbound only; inbound rules match the listening program |
| Zone | any, or a zone name | see zones below |
| Remote address | any, addresses, prefixes, ranges, a host name (resolved when the policy loads and on DNS change) | |
| Protocol | any, TCP, UDP, ICMP/ICMPv6 | |
| Remote port (outbound) / local port (inbound) | any, ports, ranges | services by name from `inet:db/services` |
| Action | allow, deny (TCP reset / ICMP administratively prohibited), drop (silent) | Palo Alto's allow/deny/drop |
| Log | off, denied only, all | per rule |
| Hits | count and last hit time | rule usage; zeroed on demand |

Default rules, at the bottom of each section, read-only except action
and logging: **outbound allow**, **inbound deny** (with the usual
exceptions as built-in rules above it that the user can switch off:
DHCP replies, ICMP errors and echo replies, neighbour discovery, mDNS).
With no rules at all the Amiga behaves as now, except that inbound
connections to listening programs are refused unless a rule allows
them: so the first version ships with the inbound default set to
**allow** and a one-click "Protect my Amiga" that switches it to deny.

### Stateful, without a connection table

A host firewall does not need a separate state table: the sockets are
the state.

* **Outbound** is checked once, when a program connects (`connect()`,
  the first `sendto()` to a new address on UDP, `sendmsg()`), and the
  result is cached on the socket. A denied connect fails with
  `EACCES` (Linux's error for a policy refusal), a dropped one with
  `ETIMEDOUT` after the normal SYN timeout.
* **Inbound** is checked where a packet would create something new: a
  SYN to a listening socket (`tcp_input`, before the SYN cache), a UDP
  datagram to a bound socket (once per remote address and port, cached
  on the socket), an ICMP echo request. Replies to our own connections
  match their socket and are never checked again: that is the
  "stateful" part, and it costs nothing per packet.
* Packets with no socket are already answered with a reset or an ICMP
  port unreachable; with an inbound drop default they are dropped
  silently instead (stealth).

The checks go in `src/core/policy.c` (new, host-independent, tested on
the PC like the rest of `src/core`), called from `tcp_input.c`,
`udp.c`, `icmp.c`/`icmp6.c` and the socket layer. Rules are compiled
into a flat array per section when the policy loads; matching is a
linear walk with prefix and port range compares, which for a few dozen
rules is far below the cost of the packet itself. Program names are
matched once per socket, not per packet.

### Zones

A zone is a name for a set of interfaces. By default every interface
is in one zone, `Amiga`, and nobody needs to think about zones. A
second card or a VLAN can be put in its own zone (`Lab` for `eth0.20`),
and a rule can then name it (allow the Lab zone to reach the FTP
server, nothing else). Most users will only ever have the one zone, so
the rule window hides the Zone field until a second zone exists.

### Configuration

In `riptide.conf`, so it survives restarts and RiptidePrefs can edit it
line by line like everything else:

```
zone Lab eth0.20
policy ipv4 out allow name="Web" program=IBrowse,AWeb port=80,443 log=off
policy ipv4 out deny  name="No telemetry" address=203.0.113.0/24 log=all
policy ipv4 in  allow name="FTP server" program=ftpd port=21 zone=Lab
policy ipv4 in  default deny log=denied
policy ipv6 in  default deny log=denied
```

Order in the file is the evaluation order. `Riptide RESTART` (or Apply)
loads a changed policy without dropping existing connections; an
existing connection a new rule would deny is left alone (as on Palo
Alto, policy is applied at session start), and `Riptide POLICY RESET`
closes them if wanted.

### RiptidePrefs: the Security policy page

* Tabs **IPv4** and **IPv6**; on each, the **Inbound** and **Outbound**
  sections as two lists with columns: number, name, program, address,
  port, action, log, hits.
* **New rule** opens the rule window (all the fields above, with help
  bubbles). **Insert above** / **Insert below** the selected rule,
  **Edit**, **Duplicate**, **Delete**, **Move up**, **Move down**, and
  drag to move in the MUI editor. Disable/enable with a check box in the
  list.
* Rule numbers follow the order, as on Palo Alto.
* Warnings when a rule can never match because one above it covers it
  (shadowed rules), shown in the list.
* The GadTools editor gets the same lists and window, without drag.

### Logging

Each rule's log setting decides what is recorded. A log entry: time,
rule, action, direction, program, protocol, local and remote address
and port, interface. For example:

```
2026-12-29 21:14:03 deny out "No telemetry" IBrowse TCP 10.0.2.15:49233 -> 203.0.113.7:443 eth0
```

The log is a ring in memory (default 64 KB, `policy log size=`), with
repeats folded ("... and 37 more in 10 s") and a rate limit so a flood
cannot slow the machine. `Riptide POLICY LOG` shows it, `Riptide POLICY
LOG SAVE file` writes it. Programs can read it through
`net.riptide.policylog` like the other `net.riptide.*` tables.

Done: a zone's `log=` for its rules and defaults without one;
`policy logfile PATH size= keep=` (rotated at start and on size) and
`policy syslog ADDRESS[:PORT] facility=` (RFC 5424, a `key=value`
message), both on RiptidePrefs' Security log page. Still to do: `LOG
SAVE`, `net.riptide.policylog`.

### The report page

A **Security report** page in RiptidePrefs, drawn from the log and the
rule hit counts:

* top programs denied and allowed, as horizontal bars;
* hits by rule;
* top remote addresses (with their names when the cache has them);
* events over time: the last hour by minute, the last day by hour;
* a list under the charts that filters to whatever bar was clicked.

The MUI editor draws the charts with the same custom area class as the
Status graphs; the GadTools editor shows the same figures as text
tables.

### Command line

```
Riptide POLICY [STATUS]                  the rules, with hit counts
Riptide POLICY LOG [SAVE file|CLEAR]
Riptide POLICY ZERO                      hit counts to 0
Riptide POLICY TEST out IBrowse 1.2.3.4 443/tcp   which rule would match
Riptide POLICY OFF|ON                    everything allowed / the policy
```

`netstat -T` gains the rule each connection matched.

### Tests

* Host (`tests/t_policy_unit.c`): parsing, order, first match, each
  field, defaults, shadow detection, the log ring and rate limit.
* Loopback system tests: connect allowed and denied (`EACCES`), drop,
  inbound to a listener, UDP, ICMP echo, replies not blocked, Apply with
  live connections.
* FS-UAE: the Prefs page buttons (new, insert above/below, move, delete)
  end in the expected `riptide.conf`, as the fields test does now.

### Effort

| Part | Effort |
|---|---|
| `policy.c`: rules, matching, defaults, hooks in TCP/UDP/ICMP and sockets | 4-5 days |
| Configuration, `Riptide POLICY` commands, sysctl tables, log ring | 2-3 days |
| RiptidePrefs page and rule window (MUI and GadTools) | 4-5 days |
| Report page with charts | 3-4 days |
| Zones | 1 day |
| Tests and docs | 3 days |
| **Total** | **about 3-4 weeks** |

## 2. One-click upgrade

**Status (0.43):** steps 1-5 are done. `rtupdate` (or `CHECK`) asks
GitHub's release API over HTTPS through AmiSSL 6.x or 5.1+
(`src/amiga/cmd/rt_https.c`, our own declarations in `amissl_lvos.txt`,
checked against AmiSSL's SFD files by `tests/amiga/check_layouts.py`);
`INSTALL` downloads the three files and goes on as `FILE=`: signature,
checksum, own LHA reader, installer. The HTTP parts are portable
(`src/apps/update/up_http.c`, `t_update`); the TLS run is
`tests/amiga/run_fsuae_rtupdate_https.sh` (Kickstart 3.1.4, both AmiSSL
versions, a test CA, refused names, CAs and redirects). Still open: the
restart in step 6, a progress percentage, and the RiptidePrefs button.
The unpacker's -lh6-/-lh7- path is untested: nothing here writes those.

### What it is

A **Check for update** button on RiptidePrefs' About page and a command
line tool, `rtupdate`, that find out whether a newer Riptide is out,
fetch it from GitHub, check it, and install it with the installer's
upgrade path, which keeps `riptide.conf`.

### How

1. **Ask GitHub.** `GET https://api.github.com/repos/farsonic/riptide/releases/latest`
   over HTTPS. TLS comes from **AmiSSL** (assumed installed, v5 API
   through `amisslmaster.library`); without it the tool says so and
   points at the release page. The answer's `tag_name` (`v0.41`) is
   compared with `RIPTIDE_VERSION_STRING`. A small JSON reader picks out
   `tag_name`, `body` (the notes, shown to the user) and the asset URLs.
2. **Download** `riptide-X.lha` and `SHA256SUMS` from the release's
   assets to `T:` (redirects to the CDN followed), with a progress bar in
   RiptidePrefs and a percentage from `rtupdate`.
3. **Check** the archive's SHA-256 against `SHA256SUMS`. That catches a
   broken download, but both files come from the same place, so the
   release also carries `SHA256SUMS.sig`, an Ed25519 signature made with
   a key kept off GitHub; the public key is built into Riptide. A bad
   signature stops the upgrade. (Ed25519 verification is about 500
   lines of portable C; see the status above for how long it takes.)
4. **Unpack** with Riptide's own small LHA (lh5) reader, so no `lha`
   command is needed, into `T:Riptide-update/`.
5. **Install** by running the archive's `Install_Riptide` with the
   Novice level and the upgrade path (`Installer ... MINUSER NOVICE`):
   it keeps `riptide.conf`, moves the startup block to the end if
   needed, and replaces the programs.
6. **Switch over.** The running stack keeps the old code until it
   stops. If no program has the network open, `rtupdate` does
   `Riptide QUIT` and starts the new one; otherwise it says which
   programs to close, or to reboot. RiptidePrefs offers **Restart
   Riptide now** / **Later**.

`rtupdate CHECK` only reports; `rtupdate` (or `INSTALL`) does it all;
`rtupdate FILE=riptide-X.lha` installs an archive already on disk, with
the same checks. An optional weekly check at start
(`update check=weekly`, off by default) only prints a line and never
installs by itself.

### Release side

`tools/mkpackage.sh` writes `SHA256SUMS`; a new `tools/sign-release.sh`
signs it with the offline key. Both files are attached to each GitHub
release next to the `.lha` and `.hdf`.

### Effort

| Part | Effort |
|---|---|
| HTTPS client on AmiSSL (GET, redirects, progress), JSON fields | 2-3 days |
| SHA-256 and Ed25519 verification, signing script | 1-2 days |
| LHA (lh5) unpacker | 1-2 days |
| `rtupdate`, installer hand-off, stack switch-over | 2 days |
| RiptidePrefs button, progress and notes window | 1-2 days |
| Tests (host: parsers, hashes, signatures, unpacker; FS-UAE against a local HTTPS server) and docs | 2 days |
| **Total** | **about 2 weeks** |
