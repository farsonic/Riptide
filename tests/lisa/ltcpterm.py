#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# ltcpterm.py - LisaTCP's conformance test (docs/LISATCP.md, section 14), driving a provider through the
# exchange alone, for tests/lisa/ltcp_run.sh (15 December 2026).
#
# The tests know nothing of the transport: they hand a Provider 64-byte headers and data and get
# answers back. The one transport here is the interim one of Riptide's card (a version-3 block, whose
# extension carries one exchange: lisacard.h's struct lisacard_ltcp), played as cardterm.py plays the
# Lisa's terminal and host, with frames on a TAP. A provider on another card needs only another
# Provider class.
#
#   ltcpterm.py CARD --tap IF --mac M --peer A.B.C.D --me A.B.C.D [--clients N] [--verbose]
#     the peer is tests/lisa/testpeer.py's address (DHCP, names, TCP echo 2327, UDP echo 2328);
#     the card is given the address --me by its DHCP
import argparse
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cardterm  # noqa: E402

LTCP_MAGIC, EXT_MAGIC = 0x4C544350, 0x4C544358
EXCH = 64 + 4096
HEAD = '>IHHIHhHH6I'                # magic version op client seq result sock count a0..a5: 44 bytes, then addr

OPS = dict(HELLO=1, BYE=2, INFO=3, SOCKET=4, BIND=5, LISTEN=6, ACCEPT=7, CONNECT=8, CONNNAME=9, SEND=10, RECV=11,
           SENDTO=12, RECVFROM=13, SHUTDOWN=14, CLOSE=15, STATE=16, POLL=17, SETOPT=18, GETOPT=19, LOOKUP=20,
           FOUND=21, PING=22, PINGRES=23, SECURE=24, WAIT=25, MYADDR=26, CONFIG=27, FILES=64)
NW_WAIT, NW_CLOSED = -8650, -8651
NE = dict(NOPROV=8601, VERS=8602, NOSOCK=8603, BADSOCK=8604, BADADDR=8605, REFUSED=8606, RESET=8607,
          TIMEOUT=8608, UNREACH=8609, NONAME=8610, NODNS=8611, INUSE=8612, NOTCONN=8613, SHUT=8614, NOCAP=8615,
          CERT=8616, NOMEM=8617, BUSY=8618, PROTO=8619, BADARG=8620, NONET=8621, GONE=8622, TOOBIG=8623)
CLOSED, LOOKUP, CONNECT, OPEN, LISTEN, CLOSING, FAILED = range(7)
TCP, UDP = 1, 2


def addr(text='', port=0):
    """an address on the wire: 20 bytes"""
    if not text:
        return struct.pack('>BBH16s', 0, 0, port, b'')
    if ':' in text:
        return struct.pack('>BBH16s', 6, 0, port, socket.inet_pton(socket.AF_INET6, text))
    return struct.pack('>BBH16s', 4, 0, port, socket.inet_aton(text))


def addr_text(a):
    fam, _, port, b = struct.unpack('>BBH16s', a)
    if fam == 4:
        return '%s:%d' % (socket.inet_ntoa(b[:4]), port)
    if fam == 6:
        return '[%s]:%d' % (socket.inet_ntop(socket.AF_INET6, b), port)
    return '-:%d' % port


def result_name(r):
    if r == 0:
        return 'done'
    if r == NW_WAIT:
        return 'nwWait'
    if r == NW_CLOSED:
        return 'nwClosed'
    for k, v in NE.items():
        if v == r:
            return 'ne' + k.capitalize()
    return str(r)


class Answer:
    def __init__(self, x):
        f = struct.unpack(HEAD, x[:44])
        self.magic, self.version, self.op, self.client, self.seq, self.result, self.sock, self.count = f[:8]
        self.a = list(f[8:14])
        self.addr = x[44:64]
        self.data = x[64:64 + self.count]

    def __repr__(self):
        return '%s a=%s count=%d addr=%s' % (result_name(self.result), self.a[:4], self.count, addr_text(self.addr))


class BlockProvider(cardterm.Card):
    """the transport: Riptide's card as a process, a version-3 block (lisacard.h, struct lisacard_ltcp)"""

    def __init__(self, args):
        super().__init__(args)
        self.req_seq = 0
        self.ans_seq = 0
        self.exch = bytes(EXCH)

    def extend(self, block):
        block = block[:4] + struct.pack('>H', 3) + block[6:]
        ext = struct.pack('>IHHI', EXT_MAGIC, self.req_seq, self.ans_seq, 0) + self.exch
        return block + ext.ljust(cardterm.ALL - cardterm.BYTES, b'\0')

    def taken(self, ext):
        magic, _, ans, _ = struct.unpack('>IHHI', ext[:12])
        if magic == EXT_MAGIC and ans != self.ans_seq:
            self.ans_seq = ans
            self.exch = ext[12:12 + EXCH]

    def exchange(self, x):
        self.req_seq = (self.req_seq + 1) & 0xFFFF
        self.exch = x.ljust(EXCH, b'\0')
        end = time.time() + 5
        while time.time() < end:
            if not self.turn():
                raise RuntimeError('the card has gone')
            if self.ans_seq == self.req_seq:
                return self.exch
        raise RuntimeError('no answer to an exchange in 5 s')

    def pause(self):
        """a turn and the time between turns: the card works meanwhile"""
        if not self.turn():
            raise RuntimeError('the card has gone')
        self.idle()


class Client:
    """the library's side, as the LisaTCP unit will be on a Lisa"""

    def __init__(self, prov):
        self.p = prov
        self.client = 0
        self.seq = 0
        self.data = 1024

    def x(self, op, sock=0, a=(), ad=None, data=b'', version=1, magic=LTCP_MAGIC, client=None):
        self.seq = (self.seq + 1) & 0xFFFF
        args = (list(a) + [0] * 6)[:6]
        head = struct.pack(HEAD, magic, version, OPS[op], self.client if client is None else client, self.seq, 0,
                           sock, len(data), *args)
        ans = Answer(self.p.exchange(head + (ad or addr()) + data))
        if ans.magic != LTCP_MAGIC or ans.op != OPS[op] or ans.seq != self.seq:
            raise RuntimeError('a damaged answer to %s: %r' % (op, ans))
        return ans

    def until(self, op, secs=10, **kw):
        """ask again while the answer is nwWait, letting the card work between"""
        end = time.time() + secs
        while True:
            ans = self.x(op, **kw)
            if ans.result != NW_WAIT or time.time() > end:
                return ans
            self.p.pause()

    def hello(self, name='ltcpterm', pid=0x1234, size=4096):
        ans = self.x('HELLO', a=(1, pid, size), data=name.encode())
        if ans.result == 0:
            self.client, self.data = ans.client, ans.a[2]
        return ans

    def send_all(self, s, data, secs=20):
        at, end = 0, time.time() + secs
        while at < len(data) and time.time() < end:
            ans = self.x('SEND', sock=s, data=data[at:at + self.data])
            if ans.result not in (0, NW_WAIT):
                raise RuntimeError('SEND: %r' % ans)
            at += ans.a[0]
            if ans.result == NW_WAIT or ans.a[0] < min(self.data, len(data) - at):
                self.p.pause()
        return at

    def recv_n(self, s, n, secs=20):
        got, end = b'', time.time() + secs
        while len(got) < n and time.time() < end:
            ans = self.x('RECV', sock=s, a=(self.data,))
            if ans.result == 0:
                got += ans.data
            elif ans.result == NW_WAIT:
                self.p.pause()
            else:
                break
        return got

    def state(self, s):
        ans = self.x('STATE', sock=s)
        return ans.a[0], ans.a[1], ans.a[2], ans.a[3] - (1 << 32 if ans.a[3] >= 1 << 31 else 0), ans

    def wait_state(self, s, states, secs=15):
        end = time.time() + secs
        while True:
            st = self.state(s)
            if st[0] in states or time.time() > end:
                return st
            self.p.pause()


failures = 0


def check(cond, what):
    global failures
    print(('ok    ' if cond else 'FAILED') + ' ' + what)
    sys.stdout.flush()
    if not cond:
        failures += 1


def peer_log(path):
    try:
        return open(path).read().split('\n')
    except OSError:
        return []


def tests(prov, args):
    c = Client(prov)
    # ---- the exchange itself ----
    ans = c.x('INFO', magic=0x12345678)
    check(ans.result == NE['PROTO'], 'a wrong magic: %s' % result_name(ans.result))
    ans = c.x('HELLO', version=2, a=(2, 1, 4096))
    check(ans.result == NE['VERS'], 'another major version: %s' % result_name(ans.result))
    ans = c.x('INFO', client=0x7777)
    check(ans.result == NE['GONE'], 'a client that never was: %s' % result_name(ans.result))
    ans = c.hello()
    check(ans.result == 0 and ans.a[0] == 1 and ans.a[2] == 4096 and ans.a[3] >= 1 and ans.client,
          'HELLO: client %08x, caps %04x, data %d, sockets %d, "%s"' % (ans.client, ans.a[1], ans.a[2], ans.a[3],
                                                                       ans.data.decode('latin-1')))
    caps, maxsock = ans.a[1], ans.a[3]
    # ---- INFO, once the card has its address ----
    end = time.time() + 20
    while True:
        ans = c.x('INFO')
        v4 = ans.data[12:32]
        if v4[0] == 4 or time.time() > end:
            break
        prov.pause()
    link, medium = struct.unpack('>HH', ans.data[:4])
    hw, n6 = ans.data[4:10], struct.unpack('>H', ans.data[10:12])[0]
    mask, router, dns = ans.data[32:52], ans.data[52:72], ans.data[72:92]
    host = ans.data[173:173 + ans.data[172]].decode('latin-1')
    pcaps, version, ms = struct.unpack('>IIH', ans.data[300:310])
    how = struct.unpack('>H', ans.data[310:312])[0]
    check(ans.count == 312 and how == 1 and link == 1 and hw == bytes(int(x, 16) for x in args.mac.split(':')),
          'INFO: link %d, medium %d, hardware %s, host "%s"' % (link, medium, hw.hex(':'), host))
    check(addr_text(v4) == args.me + ':0' and addr_text(mask) == '255.255.255.0:0' and
          addr_text(router) == args.peer + ':0' and addr_text(dns) == args.peer + ':0',
          'INFO: %s mask %s router %s name server %s' % (addr_text(v4), addr_text(mask), addr_text(router),
                                                        addr_text(dns)))
    v6s = [addr_text(ans.data[92 + 20 * i:112 + 20 * i]) for i in range(n6)]
    check(pcaps == caps and version == 1 and ms == maxsock, 'INFO: caps, version, sockets as HELLO said; IPv6 %s' %
          ', '.join(v6s))
    # ---- sockets up to the limit ----
    socks = []
    while True:
        ans = c.x('SOCKET', a=(TCP, 0))
        if ans.result:
            break
        socks.append(ans.sock)
    check(len(socks) == maxsock and ans.result == NE['NOSOCK'] and socks == list(range(1, maxsock + 1)),
          'sockets 1 to %d, then %s' % (len(socks), result_name(ans.result)))
    for s in socks:
        c.x('CLOSE', sock=s)
    ans = c.x('STATE', sock=3)
    check(ans.result == NE['BADSOCK'], 'a closed socket: %s' % result_name(ans.result))
    ans = c.x('SOCKET', a=(3, 0))
    check(ans.result == NE['BADARG'], 'a kind that is not: %s' % result_name(ans.result))
    # ---- TCP: connect, options, both ways with partial sends ----
    s = c.x('SOCKET', a=(TCP, 0)).sock
    ev0 = c.x('POLL').a[1]
    ans = c.x('CONNECT', sock=s, ad=addr(args.peer, 2327))
    check(ans.result in (0, NW_WAIT), 'CONNECT %s:2327: %s' % (args.peer, result_name(ans.result)))
    st = c.wait_state(s, (OPEN, FAILED))
    check(st[0] == OPEN and addr_text(st[4].addr) == '%s:2327' % args.peer and st[2] > 0,
          'connected: state %d, room %d, peer %s' % (st[0], st[2], addr_text(st[4].addr)))
    ev1 = c.x('POLL').a[1]
    check(ev1 != ev0, 'the event count moved: %d to %d' % (ev0, ev1))
    ans = c.x('MYADDR', sock=s)
    check(addr_text(ans.addr).startswith(args.me + ':') and struct.unpack('>H', ans.addr[2:4])[0] > 0,
          'MYADDR: %s' % addr_text(ans.addr))
    ans = c.x('SETOPT', sock=s, a=(1, 1))
    g = c.x('GETOPT', sock=s, a=(1,))
    check(ans.result == 0 and g.result == 0 and g.a[1] == 1, 'noNoDelay set and read back: %d' % g.a[1])
    c.x('SETOPT', sock=s, a=(8, 33))
    g = c.x('GETOPT', sock=s, a=(8,))
    check(g.a[1] == 33, 'noTTL 33 read back: %d' % g.a[1])
    ans = c.x('SETOPT', sock=s, a=(99, 1))
    check(ans.result == NE['NOCAP'], 'an option that is not: %s' % result_name(ans.result))
    big = os.urandom(100000)
    sent, got, at, end = 0, b'', 0, time.time() + 30
    partial = 0
    while (sent < len(big) or len(got) < len(big)) and time.time() < end:
        busy = False
        if sent < len(big):
            ans = c.x('SEND', sock=s, data=big[sent:sent + c.data])
            if ans.result == 0:
                sent += ans.a[0]
                busy = True
                if ans.a[0] < min(c.data, len(big) - sent + ans.a[0]):
                    partial += 1
            elif ans.result == NW_WAIT:
                partial += 1
            else:
                check(False, 'SEND: %r' % ans)
                break
        ans = c.x('RECV', sock=s, a=(c.data,))
        if ans.result == 0:
            got += ans.data
            busy = True
        elif ans.result != NW_WAIT:
            check(False, 'RECV: %r' % ans)
            break
        if not busy:
            prov.pause()
    check(sent == len(big) and got == big, '100,000 bytes there and back (%d sends short or nwWait)' % partial)
    ans = c.x('SHUTDOWN', sock=s)
    check(ans.result == 0, 'SHUTDOWN: %s' % result_name(ans.result))
    ans = c.x('SEND', sock=s, data=b'x')
    check(ans.result == NE['SHUT'], 'sending after SHUTDOWN: %s' % result_name(ans.result))
    ans = c.until('RECV', sock=s, a=(100,))
    check(ans.result == NW_CLOSED, 'the echo closed too: %s' % result_name(ans.result))
    st = c.state(s)
    check(st[0] == CLOSING, 'the state is nsClosing: %d' % st[0])
    c.x('CLOSE', sock=s)
    # ---- closing while data waits ----
    s = c.x('SOCKET', a=(TCP, 4)).sock
    c.x('CONNECT', sock=s, ad=addr(args.peer, 2327))
    c.wait_state(s, (OPEN, FAILED))
    c.send_all(s, b'waiting data ' * 20)
    end = time.time() + 10
    while c.state(s)[1] < 260 and time.time() < end:
        prov.pause()
    st = c.state(s)
    ans = c.x('CLOSE', sock=s)
    check(st[1] == 260 and ans.result == 0, 'CLOSE with %d bytes waiting: %s' % (st[1], result_name(ans.result)))
    # ---- a refused connection ----
    s = c.x('SOCKET', a=(TCP, 0)).sock
    c.x('CONNECT', sock=s, ad=addr(args.peer, 2399))
    st = c.wait_state(s, (OPEN, FAILED))
    check(st[0] == FAILED and st[3] == NE['REFUSED'], 'port 2399: state %d, %s' % (st[0], result_name(st[3])))
    ans = c.x('RECV', sock=s, a=(10,))
    check(ans.result == NE['REFUSED'], 'RECV on it: %s' % result_name(ans.result))
    c.x('CLOSE', sock=s)
    # ---- a connection by name ----
    s = c.x('SOCKET', a=(TCP, 0)).sock
    ans = c.x('CONNNAME', sock=s, a=(2324, 0), data=b'pc.lisa.test')
    check(ans.result == NW_WAIT, 'CONNNAME pc.lisa.test 2324: %s' % result_name(ans.result))
    st = c.wait_state(s, (OPEN, FAILED))
    check(st[0] == OPEN and addr_text(st[4].addr) == '%s:2324' % args.peer, 'connected by name to %s' %
          addr_text(st[4].addr))
    line = c.recv_n(s, 14)
    c.send_all(s, b'abc\r\n')
    reply = c.recv_n(s, 8)
    check(line == b'plain service\n' and reply == b'got abc\n', 'the plain service: %r, %r' % (line, reply))
    c.x('CLOSE', sock=s)
    s = c.x('SOCKET', a=(TCP, 0)).sock
    c.x('CONNNAME', sock=s, a=(80, 0), data=b'nothing.lisa.test')
    st = c.wait_state(s, (OPEN, FAILED))
    check(st[0] == FAILED and st[3] == NE['NONAME'], 'by a name that is not: %s' % result_name(st[3]))
    c.x('CLOSE', sock=s)
    # ---- UDP ----
    u = c.x('SOCKET', a=(UDP, 0)).sock
    ans = c.x('SENDTO', sock=u, ad=addr(args.peer, 2328), data=b'a datagram from the Lisa')
    check(ans.result == 0 and ans.a[0] == 24, 'SENDTO: %s, %d' % (result_name(ans.result), ans.a[0]))
    ans = c.until('RECVFROM', sock=u, a=(100,))
    check(ans.result == 0 and ans.data == b'a datagram from the Lisa' and addr_text(ans.addr) == '%s:2328' % args.peer,
          'RECVFROM: %r from %s' % (ans.data, addr_text(ans.addr)))
    c.x('SENDTO', sock=u, ad=addr(args.peer, 2328), data=b'0123456789')
    c.until('STATE', sock=u)
    end = time.time() + 5
    while c.state(u)[1] == 0 and time.time() < end:
        prov.pause()
    ans = c.x('RECVFROM', sock=u, a=(4,))
    check(ans.result == 0 and ans.data == b'0123', 'a datagram longer than asked: %r, the rest dropped' % ans.data)
    ans = c.x('RECVFROM', sock=u, a=(100,))
    check(ans.result == NW_WAIT, 'and then nothing: %s' % result_name(ans.result))
    c.x('CLOSE', sock=u)
    # ---- listening: the PC connects to the card ----
    l = c.x('SOCKET', a=(TCP, 0)).sock
    ans = c.x('BIND', sock=l, ad=addr('', 5555))
    ans2 = c.x('LISTEN', sock=l, a=(2,))
    check(ans.result == 0 and ans2.result == 0 and c.state(l)[0] == LISTEN, 'BIND port 5555 and LISTEN')
    ans = c.x('ACCEPT', sock=l)
    check(ans.result == NW_WAIT, 'ACCEPT with nobody: %s' % result_name(ans.result))
    pc = socket.socket()
    pc.setblocking(False)
    pc.connect_ex((args.me, 5555))
    ans = c.until('ACCEPT', sock=l)
    n = ans.a[0]
    check(ans.result == 0 and n and addr_text(ans.addr).startswith(args.peer + ':'),
          'ACCEPT: socket %d from %s' % (n, addr_text(ans.addr)))
    pc.setblocking(True)
    pc.settimeout(5)
    if n:
        c.send_all(n, b'hello from the Lisa')
        got = b''
        end = time.time() + 5
        while len(got) < 19 and time.time() < end:
            prov.pause()
            try:
                got += pc.recv(100)
            except socket.timeout:
                pass
            except BlockingIOError:
                pass
        pc.sendall(b'and back')
        back = c.recv_n(n, 8)
        check(got == b'hello from the Lisa' and back == b'and back', 'both ways: %r, %r' % (got, back))
        c.x('CLOSE', sock=n)
    pc.close()
    c.x('CLOSE', sock=l)
    # ---- names ----
    ans = c.x('LOOKUP', a=(0,), data=b'pc.lisa.test')
    q = ans.a[0]
    ans = c.until('FOUND', a=(q,))
    check(ans.result == 0 and ans.a[0] >= 1 and addr_text(ans.data[:20]) == args.peer + ':0',
          'LOOKUP pc.lisa.test: %s' % ', '.join(addr_text(ans.data[i:i + 20]) for i in range(0, ans.count, 20)))
    ans = c.x('FOUND', a=(q,))
    check(ans.result == NE['BADARG'], 'a query read is forgotten: %s' % result_name(ans.result))
    q = c.x('LOOKUP', a=(0,), data=b'nothing.lisa.test').a[0]
    ans = c.until('FOUND', a=(q,))
    check(ans.result == NE['NONAME'], 'LOOKUP nothing.lisa.test: %s' % result_name(ans.result))
    q = c.x('LOOKUP', a=(0,), data=b'2001:db8::7').a[0]
    ans = c.x('FOUND', a=(q,))
    check(ans.result == 0 and addr_text(ans.data[:20]) == '[2001:db8::7]:0', 'a literal answers at once: %s' %
          addr_text(ans.data[:20]))
    # ---- echoes ----
    q = c.x('PING', ad=addr(args.peer), a=(64,)).a[0]
    ans = c.until('PINGRES', a=(q,))
    check(ans.result == 0 and ans.a[1] == 64, 'PING %s: %d ms, hop limit %d' % (args.peer, ans.a[0], ans.a[1]))
    ll = [v for v in peer_log(args.peer_log) if v.startswith('ipv6 ')]
    if ll:
        pc6 = ll[0][5:]
        q = c.x('PING', ad=addr(pc6), a=(56,)).a[0]
        ans = c.until('PINGRES', a=(q,))
        check(ans.result == 0, 'PING %s (IPv6): %s, %d ms' % (pc6, result_name(ans.result), ans.a[0]))
        s = c.x('SOCKET', a=(TCP, 6)).sock
        c.x('CONNECT', sock=s, ad=addr(pc6, 2327))
        st = c.wait_state(s, (OPEN, FAILED))
        c.send_all(s, b'over IPv6')
        back = c.recv_n(s, 9)
        check(st[0] == OPEN and back == b'over IPv6', 'TCP over IPv6 to [%s]:2327: %r' % (pc6, back))
        c.x('CLOSE', sock=s)
        ans = c.x('CONNECT', sock=c.x('SOCKET', a=(TCP, 4)).sock, ad=addr(pc6, 2327))
        check(ans.result == NE['BADADDR'], 'an IPv6 address on an IPv4 socket: %s' % result_name(ans.result))
    elif os.path.exists('/proc/net/if_inet6'):
        check(False, 'the PC has no IPv6 link-local address on the TAP')
    else:
        print('skip   IPv6: this PC has no IPv6 (no /proc/net/if_inet6)')
    # IPv6 inside the card, whatever the PC has: an echo of ::1 and a TCP connection to itself
    q = c.x('PING', ad=addr('::1'), a=(56,)).a[0]
    ans = c.until('PINGRES', a=(q,))
    check(ans.result == 0, 'PING ::1 (ICMPv6): %s' % result_name(ans.result))
    l6 = c.x('SOCKET', a=(TCP, 6)).sock
    c.x('BIND', sock=l6, ad=addr('::1', 6006))
    c.x('LISTEN', sock=l6, a=(1,))
    s = c.x('SOCKET', a=(TCP, 6)).sock
    ans = c.x('CONNECT', sock=s, ad=addr('::1', 6006))
    st = c.wait_state(s, (OPEN, FAILED))
    acc = c.until('ACCEPT', sock=l6)
    n = acc.a[0]
    c.send_all(s, b'IPv6 to itself')
    back = c.recv_n(n, 14) if n else b''
    my = c.x('MYADDR', sock=s)
    check(st[0] == OPEN and back == b'IPv6 to itself' and addr_text(acc.addr).startswith('[::1]:') and
          addr_text(my.addr).startswith('[::1]:'), 'TCP over IPv6 to [::1]:6006: %r, from %s' %
          (back, addr_text(acc.addr)))
    for k in (n, s, l6):
        if k:
            c.x('CLOSE', sock=k)
    q = c.x('PING', ad=addr('198.18.99.99'), a=(64,)).a[0]
    ans = c.until('PINGRES', a=(q,), secs=8)
    check(ans.result in (NE['TIMEOUT'], NE['UNREACH']), 'PING an address nobody has: %s' % result_name(ans.result))
    ans = c.x('INFO')
    n6 = struct.unpack('>H', ans.data[10:12])[0]
    v6s = [addr_text(ans.data[92 + 20 * i:112 + 20 * i]) for i in range(n6)]
    check(any(v.startswith('[fe80:') for v in v6s), 'INFO later: the card\'s IPv6 addresses %s' % ', '.join(v6s))
    # ---- CONFIG: the address by hand, and back to DHCP (16 December 2026) ----
    def config(how, a, m, r, d):
        return c.x('CONFIG', a=(how,), data=addr(a) + addr(m) + addr(r) + addr(d))

    def info4():
        i = c.x('INFO')
        return (addr_text(i.data[12:32]), addr_text(i.data[32:52]), addr_text(i.data[52:72]),
                addr_text(i.data[72:92]), struct.unpack('>H', i.data[310:312])[0])
    check(caps & 0x800, 'HELLO offers ncConfig')
    net = args.me.rsplit('.', 1)[0]
    for bad in (('%s.60' % net, '255.0.255.0', args.peer, args.peer), ('%s.60' % net, '255.255.255.0', '10.9.9.9', ''),
                ('%s.0' % net, '255.255.255.0', '', ''), ('%s.255' % net, '255.255.255.0', '', ''),
                ('127.0.0.5', '255.0.0.0', '', ''), ('%s.60' % net, '255.255.255.255', '', '')):
        ans = config(1, *bad)
        check(ans.result == NE['BADADDR'], 'CONFIG by hand %s: %s' % ('/'.join(b or '-' for b in bad),
                                                                     result_name(ans.result)))
    check(info4()[0] == args.me + ':0', 'a refused CONFIG changes nothing')
    ans = c.x('CONFIG', a=(1,), data=addr(args.me))
    check(ans.result == NE['BADARG'], 'CONFIG by hand with one address: %s' % result_name(ans.result))
    ans = c.x('CONFIG', a=(2,))
    check(ans.result == NE['BADARG'], 'CONFIG 2: %s' % result_name(ans.result))
    ans = config(1, '%s.60' % net, '255.255.255.0', args.peer, args.peer)
    got = info4()
    check(ans.result == 0 and got == ('%s.60:0' % net, '255.255.255.0:0', args.peer + ':0', args.peer + ':0', 2),
          'CONFIG by hand: INFO %s' % ', '.join(map(str, got)))
    s = c.x('SOCKET', a=(TCP, 4)).sock
    c.x('CONNECT', sock=s, ad=addr(args.peer, 2327))
    st = c.wait_state(s, (OPEN, FAILED))
    ans = config(1, '%s.60' % net, '255.255.255.0', args.peer, args.peer)
    c.send_all(s, b'still here')
    check(ans.result == 0 and st[0] == OPEN and c.recv_n(s, 10) == b'still here',
          'the same CONFIG again leaves a connection as it was')
    c.x('CLOSE', sock=s)
    q = c.x('PING', ad=addr(args.peer), a=(64,)).a[0]
    ans = c.until('PINGRES', a=(q,))
    check(ans.result == 0, 'PING %s from the address by hand: %s' % (args.peer, result_name(ans.result)))
    q = c.x('LOOKUP', a=(4,), data=b'pc.lisa.test').a[0]
    ans = c.until('FOUND', a=(q,))
    check(ans.result == 0 and addr_text(ans.data[:20]) == args.peer + ':0', 'LOOKUP with the name server by hand: %s' %
          result_name(ans.result))
    ans = config(1, '%s.61' % net, '255.255.255.0', '', '')
    got = info4()
    check(ans.result == 0 and got == ('%s.61:0' % net, '255.255.255.0:0', '-:0', '-:0', 2),
          'CONFIG by hand, no router, no name server: INFO %s' % ', '.join(map(str, got)))
    ans = c.x('CONFIG', a=(0,))
    end = time.time() + 20
    while True:
        got = info4()
        if got[0] == args.me + ':0' or time.time() > end:
            break
        prov.pause()
    check(ans.result == 0 and got == (args.me + ':0', '255.255.255.0:0', args.peer + ':0', args.peer + ':0', 1),
          'CONFIG DHCP: INFO %s' % ', '.join(map(str, got)))
    ans = c.x('CONFIG', a=(0,))
    check(ans.result == 0 and info4()[0] == args.me + ':0', 'CONFIG DHCP while DHCP runs keeps the lease')
    q = c.x('PING', ad=addr(args.peer), a=(64,)).a[0]
    ans = c.until('PINGRES', a=(q,))
    check(ans.result == 0, 'PING %s after DHCP again: %s' % (args.peer, result_name(ans.result)))
    # ---- what the provider does not have ----
    ans = c.x('WAIT', a=(100, 0))
    check(ans.result == NE['NOCAP'] and not caps & 512, 'WAIT without ncWait: %s' % result_name(ans.result))
    # ---- BYE, and a client that disappears ----
    s = c.x('SOCKET', a=(TCP, 0)).sock
    c.x('CONNECT', sock=s, ad=addr(args.peer, 2327))
    c.wait_state(s, (OPEN, FAILED))
    old = c.client
    before = sum(1 for v in peer_log(args.peer_log) if v.startswith('echo closed'))
    ans = c.hello(pid=0x1234)                           # the same process again: the old client is over
    check(ans.result == 0 and c.client != old, 'the same process says HELLO again: client %08x' % c.client)
    ans = c.x('STATE', sock=s, client=old)
    check(ans.result == NE['GONE'], 'the old client: %s' % result_name(ans.result))
    end = time.time() + 5
    while time.time() < end and sum(1 for v in peer_log(args.peer_log) if v.startswith('echo closed')) == before:
        prov.pause()
    check(sum(1 for v in peer_log(args.peer_log) if v.startswith('echo closed')) > before,
          'its connection was closed (the echo server saw it)')
    s = c.x('SOCKET', a=(UDP, 0)).sock
    ans = c.x('BYE')
    check(ans.result == 0, 'BYE: %s' % result_name(ans.result))
    ans = c.x('SOCKET', a=(TCP, 0))
    check(ans.result == NE['GONE'], 'after BYE: %s' % result_name(ans.result))
    # ---- clients side by side ----
    n = args.clients        # 8 on a card; 4 in the Lisa's own 68000 (src/lisa/lisa68.c)
    cs = [Client(prov) for _ in range(n + 1)]
    res = [k.hello(name='c%d' % i, pid=100 + i).result for i, k in enumerate(cs)]
    check(res[:n] == [0] * n and res[n] == NE['BUSY'], '%d clients, then %s' % (n, result_name(res[n])))
    a = cs[0].x('SOCKET', a=(UDP, 0))
    b = cs[1].x('SOCKET', a=(UDP, 0))
    ans = cs[1].x('CLOSE', sock=a.sock + 1)
    check(a.sock == 1 and b.sock == 1 and ans.result == NE['BADSOCK'], 'each client numbers its own sockets')
    for k in cs[:n]:
        k.x('BYE')
    files_tests(prov)


def files_tests(prov):
    """FILES (section 16, 28 December 2026): the file service carried by LisaTCP, one owner at a time, while
    every client keeps the network; on a card without one, neNoCap"""
    a, b = Client(prov), Client(prov)
    caps = a.hello(name='lagoon-a', pid=201).a[1]
    b.hello(name='lagoon-b', pid=202)

    def files(k, seq, kind=0, arg=0, seen=0, data=b''):
        return k.x('FILES', a=(seq, kind, arg, seen, 0), data=data)

    def say_for(k, seq, kind, arg=0, secs=30, between=None):
        """the ask, then polls until the say that answers it"""
        ans, seen, end = files(k, seq, kind, arg), 0, time.time() + secs
        while time.time() < end:
            if ans.result == 0 and ans.a[0] and ans.a[2] == seq:
                return ans
            if ans.result == 0 and ans.a[0]:
                seen = ans.a[0]
            if between:
                between()
            prov.pause()
            ans = files(k, seq, kind, arg, seen)
        return ans

    if not caps & 0x1000:
        ans = files(a, 1, 1, 10)
        check(ans.result == NE['NOCAP'], 'FILES on a card without a file service: %s' % result_name(ans.result))
    else:
        others = []

        def meanwhile():
            if not others:
                others.append(files(b, 1, 1, 10).result)
                others.append(b.x('SOCKET', a=(UDP, 0)).result)
        ans = say_for(a, 1, 1, 10, between=meanwhile)      # HELLO with 10 rows: VIEW, the servers looked for
        check(ans.result == 0 and ans.a[1] == 1 and ans.count >= 2,
              'FILES: HELLO answered with VIEW, %d rows (%s)' % (ans.a[3], result_name(ans.result)))
        sess = ans.a[4]
        check(others[:1] == [NE['BUSY']], 'FILES: a second program while the first has it: %s' %
              (result_name(others[0]) if others else 'not asked'))
        check(others[1:] == [0], 'the second program has the network all the same, while the service works')
        ans = files(a, 1, 1, 10, ans.a[0])
        check(ans.result == 0 and ans.count == 0, 'FILES: a say already taken comes without its data again')
        a.x('BYE')
        ans = b.until('FILES', a=(1, 1, 10, 0, 0), secs=30)
        check(ans.result == 0 and ans.a[4] != sess, 'FILES: after BYE the second program has it, a new session')
        ans = say_for(b, 1, 1, 10)
        check(ans.result == 0 and ans.a[1] == 1 and ans.a[2] == 1, 'FILES: its HELLO is answered, not the first\'s')
    b.x('BYE')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('card')
    ap.add_argument('--tap', required=True)
    ap.add_argument('--tap-addr')
    ap.add_argument('--mac', required=True)
    ap.add_argument('--log')
    ap.add_argument('--peer', required=True)
    ap.add_argument('--me', required=True)
    ap.add_argument('--peer-log', required=True)
    ap.add_argument('--verbose', action='store_true')
    ap.add_argument('--clients', type=int, default=8)
    args = ap.parse_args()
    args.cols, args.rows, args.script = 80, 24, None
    prov = BlockProvider(args)
    try:
        tests(prov, args)
    except RuntimeError as e:
        check(False, str(e))
        if prov.screen:
            print('--- the card\'s screen\n' + prov.screen.decode('latin-1'))
    finally:
        prov.close()
    print('ltcpterm: %d turns, %s' % (prov.turns, 'FAILED' if failures else 'all passed'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
