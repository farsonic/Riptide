# LisaTCP: TCP/IP for Lisa programs

Specification, version 1 (draft), 15 December 2026. Step 1 of the plan (section 15) is done: the codec,
the card's provider and the conformance script are in Riptide.

Licence: MIT (docs/LISATCP-LICENSE.txt), for this document, the exchange's codec
(src/lisa/ltcp.h, ltcp.c) and the Pascal unit; the providers, Riptide among them, stay
GPL-2.0-only. Section 16 says why.

LisaTCP is a programming interface through which any Apple Lisa program uses TCP/IP. It is meant to
outlive any one machine or network card. The same program, unchanged, runs on any of these:

- Aurora68 (a Raspberry Pi as the Lisa), where TCP/IP is Riptide on the Pi's ARM;
- an FPGA Lisa with a network card of its own design;
- a Lisa whose own 68000 runs the TCP/IP stack, over any card that can send and receive Ethernet frames.

This document is for three kinds of reader. Lisa programmers need sections 3 to 7. People building
network cards or providers need sections 8 to 11. Anyone checking an implementation needs sections 13
and 14.

Contents: 1 Why; 2 Precedents; 3 The model; 4 Addresses; 5 The interface (Pascal); 6 Sockets, states
and the event loop; 7 Result codes; 8 The exchange; 9 Transports; 10 The frame interface; 11 The native
provider: Riptide on the 68000; 12 Secure connections (optional); 13 Versions and capabilities;
14 Conformance; 15 Status and plan; 16 A file service (FILES); 17 Open questions.

## 1 Why

On 15 December 2026 Aurora68's Lisa had a network, through Riptide running on the Pi's ARM as the
"network card's program" (docs/LISA.md). Two Lisa programs reached it, each in its own way:

- Aurora68 Network is a terminal: keys go in, screen text comes out.
- Lagoon uses a file mailbox made for it alone.

Both work only on Aurora68. The owner asked three things the same day:

- whether Riptide gives Lisa programs a standard way to use TCP, "our chance to set the standard";
- that it should also serve an FPGA Lisa, which would have a different network card;
- that a TCP/IP stack running on the Lisa's own 68000, with no ARM, must work with it too.

The goals that follow from that:

1. **One interface, wherever TCP/IP runs.** A program does not know whether the stack is on a card's
   processor or on the Lisa's 68000.
2. **Made for the Lisa's event loop.** No call waits for the network. The stack runs by itself: a
   program never has to keep calling just to keep connections alive.
3. **Several programs at once.** The Office System runs several tools at a time, so the interface does
   too, and each program's sockets are its own.
4. **Small on the 68000.** The library a program links is a few kilobytes. The heavy work (TCP, names,
   optionally encryption) is the provider's.
5. **Lisa conventions.** Calls are Pascal procedures with the error code first, as in Lisa OS's SysCall
   unit. Data is passed by address as a LONGINT, as READ_DATA and WRITE_DATA take it. Names are unique in
   their first eight characters, which is all Lisa Pascal reads. Errors are positive numbers and warnings
   negative ones.
6. **IPv4 and IPv6** through one address type, and names resolved by the provider, including
   connecting to a host by name in a single call.

Left out of version 1: raw IP and access to the link for programs (except the echo of section 5.9),
joining multicast groups, and acting as a TLS server.

## 2 Precedents

Each line says what LisaTCP takes from a design that came before it, and what it avoids.

| Precedent | What it was | What LisaTCP takes, or avoids |
|---|---|---|
| BSD sockets (4.2BSD, 1983) | The socket calls: socket, bind, listen, accept, connect, send, recv | The vocabulary and the life of a socket, so anyone who knows sockets knows LisaTCP. Avoided: blocking by default, and `select` over file descriptors, which Lisa OS does not have. |
| MacTCP (Apple, from 1988) | A driver called with parameter blocks; asynchronous calls with completion routines | One record carrying every call (the exchange, section 8), and calls that return at once. Avoided: completion routines at interrupt time, which have no safe equivalent for a Lisa program, and name lookup as a separate add-on (MacTCP's DNR). |
| Riptide's .IPP6 (docs/IPP6.md) | MacTCP's model with one address type for IPv4 and IPv6, names resolved by the driver, connect by name with Happy Eyeballs (RFC 8305) | All three: one 20-byte address, lookup in the provider, `NetConnName`. |
| WinSock 1.1 (1993) | One interface written so that many vendors' stacks could sit under the same programs; `WSAAsyncSelect` posted network events into a GUI's message loop | The point of it: a published interface that independent stacks implement, so programs are not tied to one. Also the shape of event-loop use (section 6). |
| Open Transport (Apple, 1995) | XTI endpoints, providers chosen at run time | Providers found at run time, and capabilities that a provider states rather than a program guessing them (section 13). |
| AmiTCP's bsdsocket.library (1993) | The socket interface as one shared library, used by every Amiga stack since | A library whose interface stays the same whatever stack sits under it. Riptide implements bsdsocket.library on the Amiga (docs/AMIGA.md). |
| Packet Driver Specification (FTP Software, 1986) | One interface for Ethernet cards under DOS, so one stack ran on any card | The frame interface of section 10: the native stack runs on any card that moves frames. |
| SANA-II (Commodore, 1992) | The Amiga's standard for network device drivers | The same role as the Packet Driver. Riptide runs over SANA-II drivers on the Amiga. |
| WIZnet's hardwired TCP/IP chips (W5100 and successors) | TCP/IP in the chip: the host reads and writes socket registers | The offload card: a provider that runs TCP itself, so a slow processor only moves data. |
| ESP8266 and ESP32 "AT" firmware (from 2014) | A co-processor that does TCP, and also TLS, for a small host | The case for optional TLS on cards (section 12): a 68000 cannot do today's encryption at a usable speed; a card's processor can. |
| uIP and lwIP (2001 onwards) | TCP/IP for small processors | Evidence that a stack fits a small machine. The native provider (section 11) uses Riptide itself, measured for the 68000. |

## 3 The model

```
  Lisa program ──► LisaTCP unit ──► exchange (section 8) ──► provider
                   (linked in;       over a transport        │
                    a few KB)        (section 9)             ├─ card provider: the card runs TCP/IP
                                                             │   Aurora68 (Riptide on the Pi's ARM),
                                                             │   an FPGA card, a future slot card
                                                             └─ native provider: the network service
                                                                 process runs Riptide on the 68000,
                                                                 over a frame card (section 10)
```

**The program** links the LisaTCP unit and calls the procedures of section 5. It sees sockets, as
small integers, and addresses.

**The provider** owns the network: the link, the addresses, DHCP, DNS, TCP and UDP. There are two kinds.

- A **card provider** runs TCP/IP on the card's own processor and keeps running whatever the Lisa does,
  as a hardware card would. Examples:
  - Aurora68's card: Riptide on the Pi's ARM;
  - an FPGA card with a soft processor or a hardwired TCP/IP chip;
  - any future card in a Lisa expansion slot.
- A **native provider** is a Lisa process, the network service. It runs a TCP/IP stack on the Lisa's own
  68000 (section 11) and reaches the network through a card that only sends and receives frames
  (section 10). The frame card can be:
  - Aurora68's frame path;
  - an FPGA Ethernet controller;
  - a real Ethernet card for a Lisa slot.

**The exchange** is one record: a request written by the library, then the provider's answer written
into the same record. It is the same bytes for every provider. Only the way it travels, the
**transport**, differs:

- **T1, the Aurora68 call:** the instruction only Aurora68's 68000 has. Aurora68 only.
- **T2, device control:** Lisa OS's DEVICE_CONTROL on a device whose driver passes the exchange to a
  card. Real and FPGA cards need this, since a Lisa program cannot reach input and output addresses itself.
- **T3, the service:** a shared data segment and event channels to the network service process.

So one library supports every provider. A new card needs its provider and, for T2, a small driver.
No program changes.

Rules every provider keeps:

1. **No exchange waits for the network.** Every answer comes at once: done, an error, or the warning
   `nwWait` ("not yet; ask again"). Waiting is the library's job (section 6.3), using whatever the
   transport offers to wait without spinning.
2. **The provider runs by itself.** Retransmissions, keepalives, DHCP renewals and incoming data are
   handled while no program is calling.
3. **Each program is a client.** `NetStart` makes the program a client. Its sockets are numbered from 1
   within it, and no other client can use them.
4. **A client's sockets end with it.** The library declares a handler for Lisa OS's `SYS_TERMINATE`
   exception and sends BYE from it, so a program that ends for any reason closes its sockets. A provider
   that can see Lisa processes (T3) also frees the clients of processes that no longer exist.

## 4 Addresses

```pascal
NetAddr = RECORD
            family : INTEGER;                     { nfNone 0, nfIPv4 4, nfIPv6 6 }
            port   : LONGINT;                     { 0..65535 (a Lisa INTEGER stops at 32767) }
            bytes  : PACKED ARRAY [0..15] OF 0..255;  { IPv4 in bytes 0..3 }
          END;
```

On the wire an address is 20 bytes: the family (1 byte), a flags byte (0), the port (2 bytes), then 16
address bytes. An IPv6 address with a zone (a link-local `fe80::`) belongs to the provider's one
interface; version 1 has no zone field.

`NetParse` turns text into an address (`192.0.2.10`, `2001:db8::1`, or with a port: `192.0.2.10:80`,
`[2001:db8::1]:80`). `NetForm` turns an address into text, using RFC 5952's form for IPv6. Both run in
the library, so they need no provider.

## 5 The interface (Pascal)

The unit is `LisaTCP`. Its interface part, normative for version 1:

```pascal
UNIT LisaTCP;

INTERFACE

CONST
  { kinds, families }
  nkTCP = 1;  nkUDP = 2;
  nfNone = 0; nfIPv4 = 4; nfIPv6 = 6;
  nfAny = 0;                                     { for a preference: either }

  { socket states (NetState) }
  nsClosed = 0;  nsLookup = 1;  nsConnect = 2;  nsOpen = 3;  nsListen = 4;
  nsClosing = 5; nsFailed = 6;  nsTLS = 7;

  { options (NetSetOpt, NetGetOpt) }
  noNoDelay = 1; noKeepAl = 2; noRcvBuf = 3; noSndBuf = 4; noLinger = 5;
  noReuse = 6;   noBcast = 7;  noTTL = 8;

  { capabilities (NetStatus.caps) }
  ncIPv4 = 1;  ncIPv6 = 2;  ncTCP = 4;  ncUDP = 8;  ncDNS = 16;  ncByName = 32;
  ncEcho = 64; ncListen = 128; ncTLS = 256; ncWait = 512; ncLocal = 1024;
  ncConfig = 2048; ncFiles = 4096;

  { how the IPv4 address was set (NetStatus.how), and what NetConfig asks for }
  nhUnknown = 0; nhDHCP = 1; nhHand = 2; nhSerial = 3;

  { warnings (negative) and errors (positive): section 7 }
  nwWait = -8650;  nwClosed = -8651;
  neNoProv = 8601; neVers = 8602;   neNoSock = 8603;  neBadSock = 8604; neBadAddr = 8605;
  neRefused = 8606; neReset = 8607; neTimeout = 8608; neUnreach = 8609; neNoName = 8610;
  neNoDNS = 8611;  neInUse = 8612;  neNotConn = 8613; neShut = 8614;   neNoCap = 8615;
  neCert = 8616;   neNoMem = 8617;  neBusy = 8618;    neProto = 8619;  neBadArg = 8620;
  neNoNet = 8621;  neGone = 8622;   neTooBig = 8623;

TYPE
  NetText  = STRING[255];
  NetShort = STRING[63];
  NetAddr  = RECORD
               family : INTEGER;
               port   : LONGINT;
               bytes  : PACKED ARRAY [0..15] OF 0..255;
             END;
  NetAList = ARRAY [1..8] OF NetAddr;
  NetStatus = RECORD
                link     : INTEGER;              { 0 no link, 1 up }
                medium   : INTEGER;              { 0 unknown, 1 Ethernet, 2 WiFi, 3 serial }
                hw       : PACKED ARRAY [0..5] OF 0..255;
                v4, mask, router, dns : NetAddr;
                nv6      : INTEGER;              { 0..4 IPv6 addresses in v6 }
                v6       : ARRAY [1..4] OF NetAddr;
                host     : NetShort;             { the name the provider answers to (mDNS) }
                provider : NetShort;             { its own name and version, for people }
                caps     : LONGINT;              { nc... bits }
                version  : LONGINT;              { the provider's LisaTCP version: 1 }
                maxSock  : INTEGER;              { sockets a client may have }
                how      : INTEGER;              { nh...: how the IPv4 address was set }
              END;
  NetSock  = RECORD                              { NetState }
               state    : INTEGER;               { ns... }
               readable : LONGINT;               { bytes waiting (TCP) or the next datagram's size (UDP) }
               room     : LONGINT;               { bytes NetSend would take now }
               error    : INTEGER;               { why nsFailed, else 0 }
               peer     : NetAddr;
             END;

{ the library and its provider }
PROCEDURE NetStart  (VAR err: INTEGER; progName: NetShort);
PROCEDURE NetStop   (VAR err: INTEGER);
PROCEDURE NetInfo   (VAR err: INTEGER; VAR st: NetStatus);
{ the IPv4 address by DHCP (nhDHCP), or by hand (nhHand: address, mask, router, name server; family
  nfNone for none), for every program on the provider }
PROCEDURE NetConfig (VAR err: INTEGER; how: INTEGER; addr, mask, router, dns: NetAddr);

{ sockets }
PROCEDURE NetSocket (VAR err: INTEGER; kind, family: INTEGER; VAR s: INTEGER);
PROCEDURE NetBind   (VAR err: INTEGER; s: INTEGER; local: NetAddr);
PROCEDURE NetListen (VAR err: INTEGER; s: INTEGER; backlog: INTEGER);
PROCEDURE NetAccept (VAR err: INTEGER; s: INTEGER; VAR newS: INTEGER; VAR peer: NetAddr);
PROCEDURE NetConnect(VAR err: INTEGER; s: INTEGER; remote: NetAddr);
PROCEDURE NetConnName(VAR err: INTEGER; s: INTEGER; name: NetText; port: LONGINT; family: INTEGER);
PROCEDURE NetSend   (VAR err: INTEGER; s: INTEGER; data, count: LONGINT; VAR done: LONGINT);
PROCEDURE NetRecv   (VAR err: INTEGER; s: INTEGER; data, count: LONGINT; VAR done: LONGINT);
PROCEDURE NetSendTo (VAR err: INTEGER; s: INTEGER; data, count: LONGINT; remote: NetAddr;
                     VAR done: LONGINT);
PROCEDURE NetRecvFr (VAR err: INTEGER; s: INTEGER; data, count: LONGINT; VAR remote: NetAddr;
                     VAR done: LONGINT);
PROCEDURE NetShut   (VAR err: INTEGER; s: INTEGER);
PROCEDURE NetClose  (VAR err: INTEGER; s: INTEGER; abort: BOOLEAN);
PROCEDURE NetState  (VAR err: INTEGER; s: INTEGER; VAR st: NetSock);
PROCEDURE NetMyAddr (VAR err: INTEGER; s: INTEGER; VAR local: NetAddr);
PROCEDURE NetSetOpt (VAR err: INTEGER; s: INTEGER; opt: INTEGER; value: LONGINT);
PROCEDURE NetGetOpt (VAR err: INTEGER; s: INTEGER; opt: INTEGER; VAR value: LONGINT);

{ waiting: until something happens to any of this program's sockets, or ms pass }
PROCEDURE NetWait   (VAR err: INTEGER; ms: LONGINT; VAR changed: BOOLEAN);

{ names }
PROCEDURE NetLookup (VAR err: INTEGER; name: NetText; family: INTEGER; VAR q: INTEGER);
PROCEDURE NetFound  (VAR err: INTEGER; q: INTEGER; VAR list: NetAList; VAR n: INTEGER);

{ the echo (ping), IPv4 and IPv6 }
PROCEDURE NetPing   (VAR err: INTEGER; remote: NetAddr; size: INTEGER; VAR q: INTEGER);
PROCEDURE NetPingRes(VAR err: INTEGER; q: INTEGER; VAR ms: LONGINT; VAR ttl: INTEGER);

{ optional: a secure connection on a connected TCP socket (section 12) }
PROCEDURE NetSecure (VAR err: INTEGER; s: INTEGER; serverName: NetText; flags: LONGINT);

{ text, in the library alone }
PROCEDURE NetParse  (VAR err: INTEGER; text: NetText; VAR a: NetAddr);
PROCEDURE NetForm   (a: NetAddr; VAR text: NetShort);
{ Lisa OS's error when the library last failed to open the serial line it was set to use (section 11.2),
  0 if it did not }
FUNCTION  NetLinkOS : INTEGER;
{ milliseconds, never going back: the library's own clock, for a program's timeouts and intervals }
FUNCTION  NetMillis : LONGINT;

IMPLEMENTATION
...
```

Every name above differs from every other within its first eight characters, whatever the case of the
letters (Riptide's `tests/lisa/names8.py` checks a listing).

### 5.1 NetStart, NetStop, NetInfo

- **NetStart** finds a provider (section 9.4) and makes the program its client. Call it once, before any
  other call except NetParse and NetForm. `progName` is shown in the provider's list of clients.
  - With no provider anywhere: `neNoProv`.
  - With a provider of another major version: `neVers`.
- **NetStop** closes every socket the program has and ends its client. Ending the program does the same
  (section 3, rule 4).
- **NetInfo** fills a `NetStatus`. A program shows the address from it, or "no network" while `link` is
  0 or there is no address. `how` says where the IPv4 address came from: `nhDHCP`, `nhHand`, `nhSerial` (a
  serial line's settings, section 11.2) or `nhUnknown` (no address, or a provider older than CONFIG).
- **NetConfig** (16 December 2026) sets the provider's IPv4 address for every program on it: `nhDHCP`, or
  `nhHand` with the address, the mask (8 to 30 bits), the router (in the address's network, or none) and the
  name server (or none). A provider without `ncConfig` answers `neNoCap`, and so does a serial line, whose
  addresses are its settings. A refused setting changes nothing (`neBadAddr`). It is meant for a settings
  program such as Aurora68 Network; the address is not kept by the provider across its own restarts, which
  is what the file of section 11.3 is for.

### 5.2 NetSocket, NetBind, NetListen, NetAccept

- **NetSocket** makes a TCP (`nkTCP`) or UDP (`nkUDP`) socket. `family` says which family the socket
  takes: `nfAny` takes both, and an IPv4 peer is then given as an `nfIPv4` address.
- **NetBind** gives the socket a local port, or a local address and port. Port 0 means any free port.
- **NetListen** makes a bound TCP socket wait for connections.
- **NetAccept** returns the next waiting connection as a new socket, or `nwWait` when there is none.

### 5.3 NetConnect and NetConnName

- **NetConnect** starts a TCP connection to an address. It answers at once: 0 if already connected
  (rare), or `nwWait` while the connection is being made.
  - The socket's state goes from `nsConnect` to `nsOpen`, or to `nsFailed` with the reason in `error`:
    `neRefused`, `neTimeout`, `neUnreach`.
  - On UDP it sets the default destination.
- **NetConnName** does the same with a name and a port. The provider looks the name up (A and AAAA
  records) and connects, trying IPv6 and IPv4 as RFC 8305 describes. Meanwhile the state is `nsLookup`,
  then `nsConnect`. Most programs need nothing else.

### 5.4 NetSend and NetRecv

- `data` is the address of the program's bytes, for example `ORD4(@buffer)`, and `count` how many.
- **NetSend** takes what the provider has room for: `done` can be less than `count`, or 0 with
  `nwWait`. The program sends the rest later.
- **NetRecv** gives up to `count` bytes that have arrived. With none it gives 0 and `nwWait`. Once the
  peer has closed and everything has been read, it gives `nwClosed`.
- A provider takes or gives at most its exchange size at a time (section 8). The library loops for
  larger counts and stops at the first `nwWait`, so a program's large send is one call.

### 5.5 NetSendTo and NetRecvFr

These carry UDP datagrams to and from an address.

- A datagram larger than the exchange's data area gives `neTooBig`.
- **NetRecvFr** gives one whole datagram. If it is larger than `count`, the rest is dropped, as with
  sockets.

### 5.6 NetShut, NetClose

- **NetShut** ends the sending half of a TCP connection; the program can still read.
- **NetClose** ends a socket:
  - With `abort` false, data already given is still sent, and the socket is then freed by the provider.
  - With `abort` true the connection is reset.

### 5.7 NetState, NetMyAddr, NetSetOpt, NetGetOpt

- **NetState** returns a `NetSock`: the state, the bytes waiting to be read, the room to send, the last
  error and the peer.
- **NetMyAddr** gives the socket's own address.
- Options:
  - `noNoDelay` (1 sends small segments at once);
  - `noKeepAl` (seconds between keepalives, 0 off);
  - `noRcvBuf` and `noSndBuf` (bytes; the provider may round them);
  - `noLinger` (seconds);
  - `noReuse` (1 allows binding a port in TIME-WAIT);
  - `noBcast` (UDP: 1 allows broadcast);
  - `noTTL` (the hop limit).
- A provider that lacks an option answers `neNoCap`.

### 5.8 NetWait

**NetWait** returns when anything has happened to one of the program's sockets (data arrived, room to
send, a connection made or failed, a lookup or echo answered), or after `ms` milliseconds.

- `changed` says which of the two it was. With `ms` 0 it only looks.
- It waits without using the processor: the program's process sleeps (section 6.3).

### 5.9 NetLookup, NetFound; NetPing, NetPingRes

- **NetLookup** starts looking up a name and returns a query number. **NetFound** gives the addresses
  (up to 8, in the order RFC 6724 prefers), `nwWait` while the answer is still coming, or `neNoName`.
- With `ncLocal` the provider also resolves `.local` names by mDNS.
- **NetPing** sends an ICMP or ICMPv6 echo request. **NetPingRes** gives the round trip in milliseconds
  and the hop limit of the answer, `nwWait` while none has come, or `neTimeout` after 5 seconds.
- Query numbers are the client's own; finished queries are forgotten after they are read.

## 6 Sockets, states and the event loop

### 6.1 States

```
NetSocket ──► nsClosed ──NetConnect────────► nsConnect ──► nsOpen ──peer closes──► nsClosing
                 │      ──NetConnName─► nsLookup ──┘          │                       │
                 │                                            └─NetSecure─► nsTLS ─► nsOpen
                 └─NetBind, NetListen──► nsListen             any failure ──► nsFailed (error says why)
```

- `nsClosing`: the peer has finished sending. The data already waiting can still be read.
- `nsFailed`: the socket is dead. NetClose frees it.

### 6.2 A Lisa tool's loop

A Lisa tool spends its life in the window manager's event loop. LisaTCP fits there without a thread or
an interrupt routine:

```pascal
REPEAT
  IF EventAvail THEN
    BEGIN GetEvent (event); DoEvent (event) END           { the mouse, keys, menus, the Filer }
  ELSE
    BEGIN
      NetWait (err, 100, changed);                       { sleeps up to 0.1 s, at once if anything happens }
      IF changed THEN DoNetwork;                         { NetState / NetRecv on the sockets it has }
    END;
UNTIL quitting;
```

- `DoNetwork` reads what has arrived with NetRecv until `nwWait`, sends what it can, and acts on state
  changes.
- A tool with no socket open does not call NetWait and waits for events as usual.
- 100 ms keeps the tool's response to the mouse quick. While NetWait sleeps, other processes run.

### 6.3 How NetWait waits

| Transport | How the library waits |
|---|---|
| T3, the service | Sends the provider a WAIT exchange and waits on its own event channel (`wait_event_chn`). The service answers when something happens or the time is up. No polling. |
| T1, T2 | If the provider offers `ncWait` and the transport can block the process alone, as T2 can inside a driver, as for WAIT. Otherwise the library asks POLL, and if nothing has changed sleeps with `delay_time` in steps of 20 ms, asking again after each, until the time is up. |

A T1 exchange runs while the 68000 is stopped, so it must never wait: the whole Lisa would stop with it.
Hence `delay_time`, which lets other processes run.

## 7 Result codes

Lisa OS's convention: 0 is success, positive numbers are errors, negative numbers are warnings (the call
did something, or nothing yet, and nothing is wrong). LisaTCP uses 8601 to 8699. No number in that range
appears in Lisa OS's sources.

| Code | Name | Meaning |
|---|---|---|
| -8650 | nwWait | Not yet: no data, no room, still connecting, the answer still coming. Ask again (or NetWait). |
| -8651 | nwClosed | The peer has closed and everything it sent has been read. |
| 8601 | neNoProv | No provider: no card, no service, or LisaTCP not started. |
| 8602 | neVers | The provider speaks another major version. |
| 8603 | neNoSock | No more sockets for this program (NetStatus.maxSock). |
| 8604 | neBadSock | No such socket, or not one of this program's. |
| 8605 | neBadAddr | An address of no family, or one this provider cannot use (for example IPv6 without ncIPv6). |
| 8606 | neRefused | The peer refused the connection. |
| 8607 | neReset | The peer reset the connection. |
| 8608 | neTimeout | No answer in time (a connection, a lookup, an echo). |
| 8609 | neUnreach | No route to the address. |
| 8610 | neNoName | No such name. |
| 8611 | neNoDNS | No name server known, or none answered. |
| 8612 | neInUse | The local address and port are taken. |
| 8613 | neNotConn | The socket is not connected. |
| 8614 | neShut | Sending after NetShut, or on a closing socket. |
| 8615 | neNoCap | The provider does not have this (an option, TLS, IPv6, listening). |
| 8616 | neCert | The secure connection's certificate could not be trusted (section 12). |
| 8617 | neNoMem | The provider is out of memory for this. |
| 8618 | neBusy | The provider cannot take more clients or queries now. |
| 8619 | neProto | The exchange came back damaged: a library or provider fault. |
| 8620 | neBadArg | An argument out of range. |
| 8621 | neNoNet | No link, or no address yet. |
| 8622 | neGone | The provider restarted: this program's sockets are gone; NetStart again. |
| 8623 | neTooBig | A datagram larger than the exchange carries. |

## 8 The exchange

The exchange is the only thing that passes between the library and a provider. Its layout is normative.

- Byte order is big-endian, as the 68000's. Every field is aligned to its size, up to 2.
- The header is 64 bytes. The data area follows, of the size the provider gives in HELLO: at least 1024
  bytes, and at most 4096 in version 1.

| Offset | Size | Field | Request | Answer |
|---|---|---|---|---|
| 0 | 4 | magic | `LTCP` ($4C544350) | the same |
| 4 | 2 | version | 1 | the provider's |
| 6 | 2 | op | the operation | the same |
| 8 | 4 | client | 0 in HELLO, then the provider's number | the same |
| 12 | 2 | seq | the library's count, +1 each exchange | the same |
| 14 | 2 | result | 0 | 0, an error, or a warning |
| 16 | 2 | sock | the socket, or 0 | the socket (ACCEPT: the listener) |
| 18 | 2 | count | data bytes in the request | data bytes in the answer |
| 20 | 24 | a[0..5] | six 32-bit arguments | six 32-bit results |
| 44 | 20 | addr | an address (section 4) | an address |
| 64 | count | data | the request's bytes | the answer's bytes |

The provider answers every exchange before the transport returns it (T1, T2) or with one answer event
(T3). An exchange whose magic, version or client is wrong is answered with `neProto`, `neVers` or
`neGone`.

### 8.1 Operations

| op | Name | Request | Answer |
|---|---|---|---|
| 1 | HELLO | a0 the library's version (1); a1 the process id (Lisa OS `My_ID`); a2 the data size wanted; data: the program's name | client; a0 the provider's version; a1 capabilities; a2 the data size used; a3 sockets a client may have; data: the provider's name |
| 2 | BYE | | |
| 3 | INFO | | data: the status record (8.2) |
| 4 | SOCKET | a0 kind (1 TCP, 2 UDP); a1 family | sock |
| 5 | BIND | sock; addr | |
| 6 | LISTEN | sock; a0 backlog | |
| 7 | ACCEPT | sock | a0 the new socket; addr the peer; or nwWait |
| 8 | CONNECT | sock; addr | 0 or nwWait |
| 9 | CONNNAME | sock; a0 port; a1 family; data: the name | nwWait |
| 10 | SEND | sock; data | a0 bytes taken; nwWait if none |
| 11 | RECV | sock; a0 most wanted | data; nwWait; nwClosed |
| 12 | SENDTO | sock; addr; data | a0 bytes taken |
| 13 | RECVFROM | sock; a0 most wanted | addr; data (one datagram) |
| 14 | SHUTDOWN | sock | |
| 15 | CLOSE | sock; a0 1 to abort | |
| 16 | STATE | sock | a0 state; a1 readable; a2 room; a3 error; addr the peer |
| 17 | POLL | data: sockets, 2 bytes each, or none for all | a0 records; a1 the client's event count; data: records of 12 bytes: socket (2), state (2), readable (4), room (4) |
| 18 | SETOPT | sock; a0 option; a1 value | |
| 19 | GETOPT | sock; a0 option | a1 value |
| 20 | LOOKUP | a0 family; data: the name | a0 query |
| 21 | FOUND | a0 query | a0 count; data: count addresses of 20 bytes; nwWait; neNoName |
| 22 | PING | addr; a0 size (8 to 1024) | a0 query |
| 23 | PINGRES | a0 query | a0 milliseconds; a1 hop limit; nwWait; neTimeout |
| 24 | SECURE | sock; a0 flags; data: the server's name | nwWait while the handshake runs (state nsTLS) |
| 25 | WAIT | a0 milliseconds; a1 the event count last seen | a1 the event count now (answered when it differs or the time is up) |
| 26 | MYADDR | sock | addr |
| 27 | CONFIG | a0 0 for DHCP, 1 by hand; data (by hand): address, mask, router, name server, 20 bytes each (family 0: none) | |

Operation 64, FILES, is an addition of 28 December 2026 outside these numbers: a file service that a provider
may carry (section 16).

**The event count** is a 32-bit number per client. The provider adds one whenever anything that POLL or
STATE would show changes for one of the client's sockets or queries. POLL, and NetWait through it, need
only compare it.

### 8.2 The status record (INFO)

All fields are big-endian. A field that is unknown is zero.

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | link (0, 1) |
| 2 | 2 | medium (0 unknown, 1 Ethernet, 2 WiFi, 3 a serial line: SLIP) |
| 4 | 6 | hardware address |
| 10 | 2 | number of IPv6 addresses (0 to 4) |
| 12 | 20 | IPv4 address |
| 32 | 20 | IPv4 mask (as an address) |
| 52 | 20 | router |
| 72 | 20 | name server |
| 92 | 80 | four IPv6 addresses |
| 172 | 64 | host name, a Pascal string (length byte first) |
| 236 | 64 | provider's name and version, a Pascal string |
| 300 | 4 | capabilities |
| 304 | 4 | version |
| 308 | 2 | sockets a client may have |
| 310 | 2 | how the IPv4 address was set (0 unknown, 1 DHCP, 2 by hand, 3 a serial line's settings) |

The record was 310 bytes until 16 December 2026; a provider older than CONFIG answers INFO with a count of
310, and the library then gives `how` as 0.

## 9 Transports

### 9.1 T1: the Aurora68 call

Aurora68's 68000 has one instruction more than a Lisa's ($71A6). With it a Lisa program calls the
emulator (Aurora68's `tools/lisa/a68info/a68call.asm`), and Lisa OS ends a program that uses it on a
real Lisa (an illegal instruction). The library therefore asks first, with an instruction that is safe
on every Lisa (`A68There`), as Aurora68's tools already do.

What T1 must provide:

- **One call that carries an exchange:** the address and length of the exchange in the caller's memory.
  It returns when the card has answered.
- **A card that keeps running between calls**, run by the Pi itself and not by the calling program.
- **Several callers,** told apart by the client number in the exchange.

How Aurora68 does it (since 15 December 2026, section 15.3):

- **The call.** The information register `LISA_CALL_LTCP` (22, Aurora68's `emu68/src/lisa/lisa_board.h`;
  the register level is 5 or more). Read, it is 1 when the exchange call is offered. Written with
  `D0.W = $8016`, `A0` = the exchange and `D1.W` = its length (64 to 4160 bytes), it carries one
  exchange and returns in `D0.L`:

  | D0 | Meaning |
  |---|---|
  | 0 | answered: the answer is in the exchange |
  | -1 | not offered here (no card program on this machine) |
  | -2 | the address or the length is wrong |
  | -3 | a tool has the card to itself (the terminal before step 3, Lagoon's tool): `neBusy` |
  | -4 | the card did not answer, or stopped; it starts afresh at the next call: `neGone` |

- **The card.** The kernel loads the card's program at the first exchange and keeps it, with its block in
  memory no Lisa program can reach. It runs a turn for each exchange and, between exchanges, one every
  10 ms (at once while the card or the network has more), so connections go on while no program asks.
- **Several callers** are told apart by the client number, as the exchange says.

A tool that opens the card for itself (Lagoon's, until its file service moves into LisaTCP's card)
takes the card back: the kernel stops its own copy first, LisaTCP's callers get -3 while the tool has the
card, and their clients are gone afterwards (`neGone`; a program says HELLO again).

### 9.2 T2: device control

A program on a real Lisa runs in its own memory space and cannot reach the input and output addresses
of an expansion slot. A card for a real or FPGA Lisa is therefore reached through a Lisa OS configurable
driver, set up with the Preferences tool like any other device. The library calls:

```
DEVICE_CONTROL (err, devicePath, dc)   with dc.dcversion = 2, dc.dccode = 100 (EXCHANGE),
                                       dc.dcdata[0] = the exchange's address, dc.dcdata[1] = its length
```

The driver copies the exchange to the card and the answer back, as Lisa OS's drivers copy the data of
READ_DATA and WRITE_DATA. dccode 101 is WAIT; a driver may block the calling process in it, so NetWait
uses it when the provider offers `ncWait`.

The card's own interface is the card designer's. A suggestion, not part of this standard:

- a shared memory window holding one exchange (64 + 4096 bytes);
- a doorbell register the driver writes;
- a done bit the card sets, with an interrupt.

The card's identification follows the Lisa's slot conventions.

### 9.3 T3: the service

The network service is a Lisa process that hosts a provider: the native provider of section 11, or a
card provider for a card that has no clients of its own.

**Names.** The service makes the event channel `LisaTCP` and receives on it. Each client makes:

- a data segment `LisaTCP.<id>`, holding its exchange (8 KB);
- an event channel of the same name, on which it receives its answers.

`<id>` is the client's process id in hexadecimal.

**An exchange:**

1. The client writes the request into its segment.
2. It sends an event on `LisaTCP` whose text is the client's process id and the exchange's seq.
3. It waits on its own channel.

The service answers in the segment and sends an event on the client's channel.

**WAIT** is answered only when the client's event count changes or the time is up, so a client in
NetWait sleeps in `wait_event_chn` and uses no processor time.

**Who starts the service.** Lisa OS ends a process's sons when the process ends, so the service must not
be the son of a short-lived program. Two ways:

1. A Lisa OS built by Aurora68's one-command build starts it at boot, beside the shell. This is one more
   patch in the patch set (docs/28-lisa.md, the patches' reference).
2. On an unchanged Lisa OS, a tool that stays open starts it, for example Aurora68 Network with its
   window open or set aside. The tool's process lives while it has a document, and its son, the
   service, with it.

### 9.4 How NetStart finds its provider

NetStart tries each transport in this order. The first that answers HELLO is used for the rest of the
program's life.

1. **T1,** if `A68There` says this is Aurora68.
2. **T3,** if the event channel `LisaTCP` exists. A service is chosen over a device because a service
   may itself hold the device.
3. **T2,** for each device path in the text file `LisaTCP.devices` in the boot volume's catalog. The file
   is written when the card's driver is installed, one path a line.

4. **The native provider** (section 11): the file `LisaTCP.n68` in the program's working directory
   (the startup volume for the Office System's tools), loaded into the program itself; if it is not
   there or not sound, `{T71}LisaTCP.n68` (section 11.2). It takes
   Aurora68's frames (register 23) when they are offered, and otherwise runs with no link, so that a
   program behaves on any Lisa as it does on a network with nothing on it.

If none answers, NetStart gives `neNoProv`.

As built on 15 December 2026 the unit tries T1 and then the native provider; T2 and T3 come later.

## 10 The frame interface

A native provider needs a card that moves Ethernet frames and does no more. The frame interface is
small, so that any card can offer it: an FPGA Ethernet controller, a real slot card, Aurora68's frame
path. The Packet Driver and SANA-II did the same for DOS and the Amiga.

The frame interface is itself an exchange, with the magic `LFRM` and its own operations:

| op | Name | Request | Answer |
|---|---|---|---|
| 1 | OPEN | | a0 capabilities (1 multicast filter, 2 promiscuous); a1 largest frame; data: the hardware address (6 bytes) |
| 2 | STATUS | | a0 link (0, 1); a1 medium; a2 frames dropped by the card |
| 3 | FRAMES | data: frames to send, each a 2-byte length and the frame (14-byte header, no check sequence), padded to even | data: frames received, the same layout; a0 1 if more wait |
| 4 | FILTER | data: multicast hardware addresses, 6 bytes each (up to 32) | |
| 5 | CLOSE | | |

FRAMES both sends and receives, so a provider that polls moves traffic both ways in one exchange. The
transports are T1 and T2, as in section 9.

Aurora68 already moves frames this way: the Lisa card's exchange block carries frame records each way
(`emu68/src/lisa/lisacard.h`, `LISACARD_FRAMES`). The frame interface makes that path, or a slot card's,
available to a stack on the 68000.

## 11 The native provider: Riptide on the 68000

**It fits.** On 15 December 2026 the whole of Riptide's core (`src/core`, the same C that runs on the
Amiga, the Macintosh and the Lisa's card) was compiled for a plain 68000 (`m68k-linux-gnu-gcc -m68000
-Os`). Every file compiled without an error. The measured sizes:

| Build | Code | Initialised data | Zeroed data |
|---|---|---|---|
| All of `src/core` | 300,591 bytes | 504 | 46,168 |
| Without the parts a Lisa does without: capture, packet filter, diagnostics, statistics, the control interface, CUBIC, LEDBAT, TCP Fast Open, path MTU probing, VLANs, priority bands, Happy Eyeballs | 234,935 | 428 | 36,208 |
| ... and without IPv6 | 201,061 | 384 | 34,400 |

Add the buffers, set by the provider: 64 to 128 KB is enough for a few TCP connections with windows of 8
to 16 KB.

- **2 MB Lisa:** comfortable.
- **1 MB Lisa:** possible, with IPv4 only and small windows.
- **Aurora68's larger memories:** no constraint.

Speed has not been measured. On a 5 MHz 68000 it is bounded by copying and checksumming every byte.

**How it is built and run:**

1. Riptide is compiled by gcc for the 68000 as one position-independent image, as Riptide's ARM image
   for the card is built today.
2. The network service, a small Lisa Pascal program, loads the image into a private data segment and
   calls into it. This is the way Aurora68's tools already carry ARM images (`tools/lisa/lisaarm.py`),
   except that this image runs on the 68000 itself.
3. The image reaches Lisa OS through a table of procedures the service hands it: the time, the event
   channels, and the frame interface's exchange.

Lisa OS's code segments are not involved, since the image is data to Lisa OS. Riptide's 68020
assembly (`RT_ARCH_M68K_ASM`) is not used; its C versions are.

**Timers.** The service sends itself a timed event every 20 ms (`send_event_chn` with an interval),
polls the frame card on each, runs Riptide's timers, and answers clients' exchanges as they come. Between
events it sleeps.

### 11.1 As built, 15 December 2026

The provider was built and run the same day, in the program rather than as a service: a Lisa program that
uses LisaTCP and finds no card runs Riptide itself (step 4a, section 15.5). The service of section 9.3
(T3) is still the way for several programs to share one stack; until it exists, one program at a time
holds the frames.

**The image.** `make -f Makefile.lisa native` builds `build/lisa/LisaTCP.n68` (`src/lisa/lisa68.c`,
`lisa68s.S`, `lisa68.ld`, `tools/mkn68.py`). The file is a 32-byte header (`L68N`, version 1, the image's,
the zeroed data's and the relocation table's lengths, and the memory it needs), the image, and a table
of the longs to relocate. The unit reads it into a private data segment, calls the image's relocation
entry, and then five entries at the image's start, 8 bytes apart, with C's calling convention: relocate,
start (flags, the time in ms, the process), exchange (the exchange, its length, the time), idle (the
time) and stop. The image switches to a stack of its own (12 KB) for each call.

| | |
|---|---|
| Code and initialised data | 210,886 bytes |
| Zeroed data (pool of 96 KB, sockets, stack) | 133,574 bytes |
| Relocations | 5,817 longs, a table of 5,834 bytes |
| Memory in all | 336 KB: three of Lisa OS's 128 KB segment numbers |
| Clients, sockets, queries | 4, 8 each, 4 |

Left out of the core for the 68000: start-up by sysctl tables, the control interface, diagnostics,
priority bands, the packet filter and capture, VLANs, NTP, mDNS, the benchmark and BSD's statistics
(`N68_LEAVE`; `lisa68_lean.c` stands in for what the rest calls). IPv6 stays: it costs little and
`ping6 ::1` works.

**The compiler.** Debian's `m68k-linux-gnu-gcc` 13 is built for a 68020 and up, which read a word or a
long at any address; `-mstrict-align` does not change that. Three things made address errors on a
68000 and are switched off: small `memcpy`s inlined as word moves (`RT_LIBC_CALLS` keeps them calls),
byte stores merged into words (`-fno-store-merging`) and byte loads merged into words by the
byte-swap pass (`-fno-expensive-optimizations`).

**Where the frames come from.** On Aurora68 the kernel offers the Pi's network as frames through
information register 23 (Aurora68's docs/28-lisa.md, section 54). The image claims them with a token of
its own; while it holds them another program's stack is answered "taken", and its start returns 1, which
the unit gives as `neBusy`. A claim lapses when its owner has not called for ten seconds, so a program
that ends without NetStop frees the network. Without register 23 (a real Lisa, or a Pi with no network)
the stack starts with no link.

**The time.** Aurora68's millisecond registers (17 and 18) when the probe answers; otherwise Lisa OS's
`Get_Time`, kept from going back.

**The segment.** Its name is `LisaTCP` and the process's number in hexadecimal; one left by a program
that ended is killed first. The segment numbers are found, not fixed: the highest run of three free
ones (`INFO_LDSN`). A fixed 13 to 15 was tried first and taken under the Office System, whose desktop
libraries bind more numbers than a Workshop program's.

**Measured.** In Aurora68's `n68run` (`tools/lisa/n68run.c`: the image on the emulated board's 68000,
cycle counted, speaking the card's block to `tests/lisa/ltcpterm.py`), the whole conformance test passed
on the 68000: TCP both ways, 100,000 bytes echoed, DNS, UDP, listening, ping, IPv6 to itself, four
clients and then `neBusy`. Cycles for each call (a 5 MHz 68000 does 5,000 a millisecond):

| Call | Cycles | At 5 MHz |
|---|---|---|
| relocate, once | 779,916 | 156 ms |
| start, once | 1,113,984 | 223 ms |
| idle, nothing to do | 7,091 | 1.4 ms |
| idle, on average in the test | 12,531 | 2.5 ms |
| Send of about 4 KB | 266,714 | 53 ms |
| Recv | 171,926 | 34 ms |
| Connect | 205,269 | 41 ms |
| Lookup | 163,792 | 33 ms |
| Info | 90,635 | 18 ms |

Start-up was 8.9 million cycles before two changes: the check for duplicate names when sysctl entries
are registered (72% of it) is left out with `RT_NO_DIAG`, and the zeroed data is cleared 52 bytes at a
time.

In `lisarun`, Aurora68 Network (the unit as built) loaded `LisaTCP.n68` from the startup volume:

- with the Pi's frames on a TAP (no card): the address by DHCP, ping 3 of 3, `ping6 ::1`, a lookup and a
  telnet session to a line server on the PC;
- with no network: "no link", and ping says so;
- with `--stock` (a 68000 and 2 MB, no Aurora68 instruction, the kernel built for the 68000): the
  stack started, said where it runs, and reported no link.

Not measured: speed on a real Lisa, and a 1 MB Lisa (the 336 KB may not be there; the unit then gives
`neNoMem`).

### 11.2 SLIP, as built on 15 December 2026

A Lisa with no card reaches a network through a serial port: SLIP (RFC 1055) to a computer that routes,
such as Linux with `slattach`. The owner asked for it ("might need to add SLIP to riptide", then "back this
up to a linux machine with serial interface to test SLIP also. might need a menu option or settings").

**Riptide** (`src/lisa/slip.c`, `slip.h`): the framing (END `$C0`, ESC `$DB`, and the two escapes `$DC`
and `$DD`) both ways, a frame at a time out and a byte at a time in, so the bytes may arrive in pieces of
any size. A frame longer than the MTU, or an ESC followed by anything but the two escapes, is dropped
up to the next END. `tests/lisa/t_slip.c` (in `make -f Makefile.lisa check`) frames and unframes every
byte value, packets split at every place, frames of Linux's own SLIP and the faults: 15,243 checks.

**The provider** (`src/lisa/lisa68.c`): with `L68_F_SLIP` (2) in `l68_start`'s flags, the fourth argument
is the settings (`struct l68_slip`: the Lisa's address, the other end's, a name server, the MTU, 296 to
1,500, 0 for 1,006), and the link is the point-to-point interface `sl0`: those two addresses, no ARP and no
DHCP, the default route by the other end, IPv4 only. INFO says medium 3 and the other end as the router.
Lisa OS's serial driver can only be called by the program, so the image has a sixth entry, at offset 40:

```
l68_serial(in, inlen, out, room)    the bytes that came in; gives back up to room bytes to send
```

The stack's packets wait framed in the image's own buffer (6 KB, three seconds at 19,200 baud) until the
unit asks. An image that has the entry says so in its header (`tools/mkn68.py`: flags bit 0); the unit does
not call it in an older one.

**The unit** (`tools/lisa/lisatcp/lisatcp.pas` in Aurora68): the settings are the file `LisaTCP.slip`
beside `LisaTCP.n68`, nine big-endian longs:

| Offset | Field |
|---|---|
| 0 | `'LSLP'` |
| 4 | version, 1 |
| 8 | on (1) or off (0) |
| 12 | the port: 1 Serial A, 2 Serial B |
| 16 | the baud rate: 300, 600, 1,200, 2,400, 4,800, 9,600 or 19,200 |
| 20 | the Lisa's IPv4 address |
| 24 | the other end's |
| 28 | the name server's, or 0 |
| 32 | the MTU, or 0 for 1,006 |

When it is there and on, NetStart mounts the port (`#10#1` or `#10#2`; already mounted is no fault), opens
it, and sets it with DEVICE_CONTROL: no parity, no handshake on output, the baud rate, reads that do not
wait, and a type-ahead buffer of 512 bytes. Before and after every exchange it reads what has come, hands it
to the image's serial entry and writes what that gives back (`LtPump`). If the port cannot be opened the
stack runs with no link, and `NetLinkOS` gives Lisa OS's error. NetStop closes the port.

**The stack's file goes with the tool.** The Office System's desktop copies a tool together with every
file whose name begins with the tool's own prefix, and shows nothing else. So a program that ships the
stack names it `{Tnn}LisaTCP.n68` with its own tool number (Aurora68 Network: `{T71}`), and the unit loads
that when there is no plain `LisaTCP.n68`. Dragging the tool from a diskette to the ProFile then brings the
stack along.

**The serial line comes first** (16 December 2026). When `LisaTCP.slip` is there and on, NetStart does not
try T1 and goes to the native provider, so that a Lisa with a card can still be set to use its serial port.

**A clock.** Lisa OS's `Get_Time` gives whole seconds (its milliseconds are always 0), so timeouts and ping
times measured with it were wrong on a Lisa that is not Aurora68's: ping said 0 ms and waited for ever for its
second answer. The unit now takes Lisa OS's own millisecond counter (`Timer`, in the system library), and
gives it to programs as `NetMillis`.

**Aurora68 Network** has a command, `serial a|b BAUD LISA PEER [DNS]` (`serial off`, and `serial` alone to show
them), and Serial Line Settings in its Network menu, which puts that command on the line to be edited. The
command writes the file and starts the network again with it.

**What was run** (Aurora68's `lisarun`, Serial B on a pseudo-terminal at 19,200 baud, joined to a TUN on the
PC by a small SLIP peer, with a line server and an SNTP server on the PC):

- the Office System on the built 68020 kernel: the address set, ping 3 of 3 at about 95 ms, a telnet session,
  and Aurora68 Clock's network time through a name lookup of `pool.ntp.org`;
- the Office System as Apple made it on a stock Lisa (`--stock`, 68000, 2 MB): ping 3 of 3 at 132 to 158 ms,
  telnet, and the Clock's time;
- the same stock Lisa, both tools installed by dragging them from a 400 KB diskette, the stack coming with
  Aurora68 Network as `{T71}LisaTCP.n68`, then set up, ping and telnet, and the Clock: the same results.

Not run: Linux's own `slattach` (the peer was a SLIP framer of our own on a TUN, written to RFC 1055), a real
Lisa, a 1 MB Lisa.

### 11.3 An address by hand, 16 December 2026

The owner asked for the network's settings to be a tool of their own: "a tool that just shows the IP address
details from DHCP or allow static assignment and device, SLIP or Aurora NIC and another app for the terminal
interactivity". The provider takes the address by CONFIG (section 8.1), and the settings are kept in a file
beside `LisaTCP.slip`, `LisaTCP.addr`, seven big-endian longs:

| Offset | Field |
|---|---|
| 0 | `'LADR'` |
| 4 | version, 1 |
| 8 | how: 1 DHCP, 2 by hand |
| 12 | the IPv4 address |
| 16 | the mask |
| 20 | the router, or 0 |
| 24 | the name server, or 0 |

When it says "by hand" and the provider has `ncConfig`, NetStart sends CONFIG after HELLO. Every program does,
because a native provider is each program's own stack; on a card the second and later CONFIGs that change
nothing are taken without touching the interface. With no file, or "DHCP", NetStart sends nothing and the
provider keeps what it has, which after its start is DHCP. A refused setting does not stop NetStart; the
program finds the address missing in NetInfo, as it would on a network without DHCP.

**Riptide** (`src/lisa/ltcp_prov.c`, `op_config`): by hand, the DHCP client is stopped (its lease released),
the interface's IPv4 addresses and its default routes go, the address and mask are set, a static default route
by the router is added, and the name servers are those given; DHCP again starts the client when it is not
running, after taking away what was set by hand. A serial line answers `neNoCap`. Riptide's
`tests/lisa/ltcp_run.sh` sets an address by hand on its TAP, pings and looks a name up with it, refuses six
bad settings (a mask with a hole, a router outside the network, the network's first and last address, the
loopback network, a mask of 32 bits) and goes back to DHCP.

## 12 Secure connections (optional)

TLS needs public-key operations (elliptic curves or RSA) and fast ciphers. On a 68000 a handshake would
take a long time. A card with its own processor does it in a moment: Aurora68's ARM, or an FPGA card
with a soft core or a crypto block. So a card provider may offer `ncTLS`:

- **NetSecure** on a connected TCP socket starts a TLS client handshake. `serverName` is used for SNI
  and for checking the certificate. The state is `nsTLS` until it ends in `nsOpen`, or in `nsFailed`
  with `neCert` or `neReset`.
- **The certificate is always checked** against the provider's trusted roots, with no way to turn the
  check off in version 1. A connection that cannot be trusted fails; it never silently goes ahead
  unprotected.
- After the handshake NetSend and NetRecv carry plain text, which the card encrypts and decrypts.

A native provider does not offer `ncTLS` in version 1.

## 13 Versions and capabilities

- **The version** in the exchange is LisaTCP's major version (1).
  - A provider answers an exchange of another major version with `neVers` and nothing else.
  - Minor additions within version 1 add new operations and capability bits. They never change an
    existing one.
- **Unknown operations** are answered with `neNoCap`.
- **A program checks NetStatus.caps** before using an optional part:
  - IPv6;
  - listening;
  - connecting by name;
  - echo;
  - TLS;
  - WAIT;
  - `.local` names;
  - a file service (`ncFiles`, FILES, section 16).

  Without `ncByName` the library itself does NetLookup, then NetConnect to the first address.

## 14 Conformance

Riptide will carry these, so that anyone building a provider or a card can check theirs:

- **The exchange's codec** in C (`src/lisa/ltcp.h`, `ltcp.c`), with host tests of every operation's
  layout against this document.
- **A reference provider on the host:** Riptide's host build answering exchanges over a pipe. This is
  `riptide-lisacard`'s way today (tests/lisa/cardterm.py, filesterm.py).
- **A test script** that drives any provider through the transport-independent part. It covers:
  - HELLO and BYE;
  - sockets up to the limit;
  - a TCP connection to a host test server, both ways, with partial sends;
  - UDP;
  - a lookup;
  - an echo;
  - a refused connection;
  - closing while data waits;
  - a client that disappears.
- **A Lisa tool** that runs the same tests from a Lisa through the real library, built by the Workshop
  like Aurora68's other tools.

## 15 Status and plan

The order of work, as proposed when this document was written:

1. **The codec and the card provider in Riptide.** The card's program answers LisaTCP exchanges beside
   its terminal and Lagoon's file service. Host tests and the reference provider.
2. **T1 in Aurora68's kernel:** the card program kept by the kernel and run on its own, and the
   exchange call for any number of Lisa programs.
3. **The LisaTCP unit,** in Lisa Pascal with a little assembly for T1, built by the Workshop. Aurora68
   Network's ping and telnet move onto it, with `ping` for IPv6 (owner's request of 15 December) coming
   with it.
4. **The native provider:**
   - Riptide's image for the 68000;
   - the network service program;
   - T3;
   - Aurora68's frame path as its frame card.

   Tried in Aurora68's emulator with a 68000 at the Lisa's own speed.
5. **T2,** with the first FPGA or slot card's designers.

### 15.1 Step 1, done on 15 December 2026

- **The codec:** `src/lisa/ltcp.h` and `ltcp.c`: the header, addresses, the status record, POLL's
  records, the names of operations and results. `tests/lisa/t_ltcp.c` checks every offset, and also
  reads this document: the Pascal constants of section 5, the rows of section 7, the operations of
  section 8.1 and the layout tables of sections 8 and 8.2 must match the header (234 checks).
- **The card provider:** `src/lisa/ltcp_prov.c`, in the card's program on the Pi's ARM and in the card
  as a process (`riptide-lisacard`).
  - Every operation of section 8.1 except SECURE and WAIT, which answer `neNoCap`. The capabilities it
    gives are `ncIPv4`, `ncIPv6`, `ncTCP`, `ncUDP`, `ncDNS`, `ncByName`, `ncEcho` and `ncListen`.
  - 8 clients, 16 sockets each, 8 lookups and echoes going at once for each.
  - Sockets reach both families, as the Mac's `.IPP6` does: an IPv4 peer is an IPv4-mapped address inside
    the card and family 4 on the wire. A socket made for one family refuses the other's addresses
    (`neBadAddr`).
  - Connecting by name uses Riptide's Happy Eyeballs (RFC 8305). Lookups give IPv6 addresses first when
    IPv6 reaches beyond the link, else IPv4 first: a short form of RFC 6724's order. A literal address
    is its own answer at once.
  - A client ends with BYE, when the same process says HELLO again, or when the transport ends. A
    client number from before a restart is answered with `neGone`.
- **The conformance script:** `tests/lisa/ltcpterm.py`, run by `tests/lisa/ltcp_run.sh` (and by
  `make -f Makefile.lisa check`). The tests know only the exchange: a provider on another card needs
  only another transport class. They cover the list of section 14, and also:
  - a damaged exchange, another version, and an unknown client;
  - INFO's addresses;
  - options read back;
  - listening, with the PC connecting to the card;
  - a datagram longer than asked for;
  - a refused connection and a name that does not exist;
  - echoes over IPv4 and over IPv6 (`::1`), and TCP over IPv6;
  - 8 clients side by side, each numbering its own sockets, and a ninth refused with `neBusy`.

  All of them pass on the PC (Linux, a TAP interface). That PC had no IPv6, so IPv6 to another machine
  was not tried there; the script tries it wherever the PC's interface has an IPv6 link-local address.
- **An interim transport** until T1 exists (section 15.2).

The provider has not yet run on a Pi: the card's ARM image is built with it (3.2 MiB with Lagoon's file
service, within the 4 MiB the kernel gives native images), but only the process form was tested.

### 15.2 The interim transport: the card's block

Not part of this standard, and since step 2 not needed by Lisa programs (T1 is there); the kernel itself
reaches the card this way. Before step 2 the card ran only during the calls of the one Lisa program that
loaded it (docs/LISA.md), and a Lisa program could still reach LisaTCP that way, as the only client: it opens the card as Lagoon's tool does, with a
version-3 block (`LISACARD_VERSION_LTCP` in `src/lisa/lisacard.h`). The block's extension holds one
exchange (`struct lisacard_ltcp`):

- the program writes a request and adds one to `req_seq`;
- the card answers in that turn and sets `ans_seq` to `req_seq`;
- between exchanges the program keeps calling for turns, so the card keeps working.

When the program ends, the card's turns end, and so do its sockets.

### 15.3 Step 2, done on 15 December 2026: T1 in Aurora68's kernel

In Aurora68 (branch `lisa`), `emu68/src/lisa/lisa_board.c` and `lisa_board.h`, `lisacard.h` and the two
hosts, the Pi kernel (`emu68/src/psmac/psmac_lisa.c`) and `lisarun`:

- The kernel keeps 16 KB after the Lisa's RAM for the card's block (`LISACARD_SERVICE_BYTES`), where no
  Lisa program can reach it, and runs the card's program on it as a version-3 tool would. The card is
  given the block at a made-up address (`LISACARD_SERVICE`) that the kernel maps to the hidden block
  only during the card's own turns.
- The exchange call of section 9.1: the card is loaded at the first exchange; each exchange is copied into
  the block, answered in the card's next turns and copied back (the header and the data the answer
  carries, no more than the caller's length).
- Between exchanges the kernel runs a turn every 10 ms, and at once while the card or the network has
  more to do, from the 68000's own loop on the Pi and from lisarun's.
- A tool that loads the card itself stops the kernel's copy first; exchanges answer -3 while it holds the
  card. A Lisa program's own native calls cannot touch the kernel's copy.
- The kernel's own users of the card (network time, the remote control) work with either copy.

`tools/lisa/cardtest.c` there runs 68000 code against a stand-in card and checks the call: not offered,
wrong lengths and addresses, the first exchange loading the card, answers copied back, turns while
idle and while more is waiting, a tool taking the card and giving it back, a card that stops, and a reset
(67 checks).

### 15.4 Step 3, done on 15 December 2026: the unit and Aurora68 Network

- **The unit** is in Aurora68's `tools/lisa/lisatcp/`: `lisatcp.pas` (UNIT LisaTCP, section 5's interface
  word for word, with T1 as its transport) and `ltcpcall.asm` (the exchange call and a byte copy). The
  Workshop builds both, as `tools/lisa/lisa-a68tools.sh` does; a program says
  `USES {$U A68/LTCP.OBJ} LisaTCP` after SysCall and is linked with `LTCP` and `LTCA`. Every name is
  unique within Lisa Pascal's eight characters. Only T1 is there: T2 and T3 come with steps 4 and 5.
- **Aurora68 Network** (`tools/lisa/a68net/a68net.pas`) no longer shows the card's terminal. Its commands
  are its own, on the unit:

  | Command | What it does |
  |---|---|
  | `ping NAME [COUNT]` | echoes over either family, 4 unless COUNT says |
  | `ping6 NAME [COUNT]` | the same over IPv6 only (the owner's request of 15 December) |
  | `telnet NAME [PORT]` | a session (port 23); options answered as a plain terminal's, escape sequences left out, Apple with a letter sends that control character |
  | `lookup NAME` | the addresses a name has |
  | `info` | the provider, the addresses, the router and the name server |
  | `clear`, `help` | |

  Apple-period stops a ping or a lookup and ends a session.

Run in `lisarun` with this repository's card as a process on a TAP interface (the Office System on the
built 68020 kernel with 15 MB): the tool opened from the disk's window, `ping` of the PC (3 sent,
3 answered), `ping6 ::1` (2 answered), a literal looked up, an unknown command, and a telnet session to
a line server on the PC: the server's WILL ECHO and WILL SGA answered DO, its DO TTYPE answered WONT,
its escape sequences left out, a line sent and answered, and the server's close reported.

Not run: the Pi kernel with `lisa-net.a68`, IPv6 to another machine (the PC had none), and two Lisa
programs using LisaTCP at once (the provider's eight clients were tested in step 1 through the block).

### 15.5 Step 4a, done on 15 December 2026: Riptide on the Lisa's own 68000

- **Riptide:** the 68000 build (`make -f Makefile.lisa native`), the entries and the frame call
  (`src/lisa/lisa68.c`, `lisa68s.S`), the provider's name saying where it runs (`LP_WHERE`), and
  `tests/lisa/ltcp_run.sh [CARD [CLIENTS]]` so the test runs the image through Aurora68's `n68run`.
- **Aurora68:** register 23's claim and release with a lease (`emu68/src/lisa/lisa_board.c`), frames
  offered on the Pi without `lisa-net.a68`, `n68run`, the unit's native path (`LTNCALL` in
  `ltcpcall.asm`), Aurora68 Network's messages, and `build-lisa-os.sh --native-net FILE` (or
  `DIR/LisaTCP.n68` with `--home DIR`) to put the image on the disk.

Section 11.1 has the sizes, the cycles and what was run.

### 15.6 Step 4b, done on 15 December 2026: SLIP, a link for a Lisa with no card

As built, section 11.2. What was planned:

A real Lisa has two serial ports and nothing else to reach a network with. SLIP (RFC 1055) carries IP
over a serial line to a machine that routes: a Linux PC with `slattach`, or a USB serial adapter on one.

- **Riptide:** a SLIP interface for the native build: framing and unframing (END, ESC and their two
  escapes), point-to-point addresses set by hand (no ARP, no DHCP), MTU 1006. It is small and host-tested
  with frames from Linux's own SLIP.
- **The unit:** the bytes come and go through Lisa OS's serial driver, the port opened as a file
  (`-RS232B` or `-RS232A`), in the same calls that run the stack.
- **The settings:** the port, the speed and the two addresses, kept in a small file beside
  `LisaTCP.n68`, set from a dialog box of the program's menu (Aurora68 Network's Network menu). The
  port must not be one Preferences has given to a printer or modem.
- **Testing:** `lisarun` with Serial B on a pseudo-terminal (the SCC model has the hook), `slattach` on
  the other side; on the Pi, Serial B to a UART or USB adapter; on a real Lisa, a null-modem cable.
- **Speed:** 19,200 bits a second is about 1.9 KB a second at best, enough for telnet, mail and small
  files.

## 16 A file service (FILES), 28 December 2026

**Why.** Aurora68's Lisa has a Lagoon tool for SMB, AFP and NFS shares. Lagoon's protocols run on the card,
in the card's program built with Lagoon (docs/LISA.md, "With Lagoon"). Until this day the Lagoon tool loaded
the card's program for itself, as a terminal with a file-service block of version 2 (lisacard.h's
`struct lisacard_files`), and while it did the kernel answered every other LisaTCP program with neBusy.
The owner asked "why can our TCP stack only support one tool at a time?" and then "Share Lagoon's card".
So the card that serves every LisaTCP program now carries the file service too, and the Lagoon tool is a
LisaTCP client like the others.

**The capability.** A provider with a file service has `ncFiles` (4096) in its capabilities. Riptide's
card built with Lagoon has it; the card without Lagoon and the native provider do not, and answer FILES with
neNoCap.

### 16.1 One owner at a time

- The service's state (the server it is connected to, the folder open) is one, so one client at a time has
  it: **the owner**. A client becomes the owner with its first FILES when nobody is. Any other client's FILES
  is answered with neBusy, and its sockets work as before.
- **The owner goes** with BYE, or when its program ends (the kernel forgets its client), or when it has sent
  no FILES for ten seconds and another client asks.
- When the owner goes, the provider puts an ask of its own into the service (lisacard.h's
  `LISACARD_FILES_GONE`): the service stops what it was doing and forgets its server. Until it has answered,
  a FILES from a new client is answered with nwWait.
- Each new owner is a new **session**: a number in every answer. A client that sees the number change knows
  that another program had the service meanwhile and starts again at its beginning (Lagoon: HELLO).

### 16.2 The exchange

The asks and says are the service's own: for Lagoon, its `src/lisa/lisa_share.h`. FILES carries them.

| | Request | Answer |
|---|---|---|
| a0 | the client's number for its ask; a new number is a new ask, 0 none | the service's number for its last say, 0 none yet in this session |
| a1 | the ask | the say |
| a2 | the ask's argument | the client's number of the ask the say answers, 0 for one not asked for |
| a3 | the say number the client last took | the say's argument |
| a4 | bit 0: stop what the service is doing (as Apple-period) | the session |
| data | the ask's bytes, taken only with a new ask | the say's bytes, only when a3 of the request was another number |

- The answer to a FILES exchange is made at the end of the card's turn in which it came, after the service
  has worked on the ask. A client polls with the same ask number until a say answers it; a poll costs one
  exchange and sends no data.
- The service keeps only its latest say. Says that nobody asked for ("busy: looking for servers") may be
  missed by a client that polls slowly; answers are not, because the service says nothing more after an
  answer until it is asked again.

### 16.3 In the unit

```pascal
NetFBox = RECORD
            askSeq, ask: INTEGER; askArg: LONGINT; askLen: INTEGER; stop: BOOLEAN;
            saySeq: LONGINT; say, sayAns: INTEGER; sayArg: LONGINT; sayLen: INTEGER; session: LONGINT;
          END;
PROCEDURE NetFiles (VAR err: INTEGER; VAR box: NetFBox; data: LONGINT);
```

`data` is the address of 4,096 bytes: the ask's bytes (`askLen` of them) before the call, the say's after it
(`sayLen`, 0 if they came before). After a call with no error `askLen` and `stop` are cleared.

### 16.4 In Riptide's card

- `ltcp_prov.c`, under `CARD_FILES`: the mailboxes (`struct lisacard_files`, kept in the provider instead of
  a tool's block), the owner, the lease, the session, GONE, and FILES itself.
- `card_os.c`: since this change every turn answers the LisaTCP exchange, at its start (FILES: at its end),
  wherever the turn is ended from. The file service waits for its servers in turns of its own, and the other
  programs' exchanges are answered in them. With `CARD_FILES` the card's main loop on a LisaTCP block is
  Lagoon's `files_main()`; without, it only takes turns.
- `tests/lisa/ltcpterm.py`: FILES checks in `files_tests()`; with a card without the service, neNoCap.

## 17 Open questions

- **The licence of the library** (settled 15 December 2026). Riptide is GPL-2.0-only, and a program
  that links a GPL library is bound by the GPL, which would keep LisaTCP out of programs whose authors
  choose otherwise. Most interfaces meant as standards have published their headers and libraries
  under permissive terms; WinSock is an example. Riptide's owner chose MIT for this document, the
  exchange's codec and the LisaTCP unit (docs/LISATCP-LICENSE.txt); the providers, Riptide among
  them, stay GPL-2.0-only. A program links only the unit; a provider is a separate program or card.
- **An intrinsic unit.** Lisa OS's shared libraries are intrinsic units. As one, LisaTCP could be
  updated without relinking programs. Version 1 is a unit linked into each program; the interface stays
  the same if it becomes intrinsic.
- **T2's device paths** and the card identification, to be settled with the first card.
- **Whether an Office System tool's process lives on while its documents are set aside,** which
  section 9.3's second way relies on. To be checked in the emulator.
