#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# testpeer.py - the other end of tests/lisa/run.sh (14 December 2026): what the card's commands
# talk to, on the PC's end of the test's TAP interface.
#
#   a DHCP server      one lease, LEASE, with the PC's end as router and name server
#   a name server      pc.lisa.test is the PC's end; every other name does not exist
#   port 2323          a telnet server: asks for the terminal type and the window size, offers to
#                      echo, sends a banner with an escape sequence in it, echoes what is typed and
#                      answers the line "hello"
#   port 2324          no telnet at all: a line in, "got LINE" and a bare line feed out
#
#   testpeer.py IFNAME ADDR LEASE LOG      LOG gets what the telnet client negotiated; runs until killed
import socket
import struct
import sys
import threading

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
log_lock = threading.Lock()


def log(path, text):
    with log_lock:
        with open(path, 'a') as f:
            f.write(text + '\n')


def telnet_conn(c, path):
    c.sendall(bytes([IAC, DO, 24, IAC, DO, 31, IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 39]))
    c.sendall(b'Lisa test server \x1b[1mBOLD\x1b[0m\x1b]0;title\x07 caf\xc3\xa9\r\nlogin: ')
    state, verb, sb, line = 0, 0, b'', b''
    while True:
        data = c.recv(256)
        if not data:
            log(path, 'closed')
            return
        for b in data:
            if state == 0:
                if b == IAC:
                    state = 1
                elif b == 0:
                    pass
                else:
                    c.sendall(b'\r\n' if b == 13 else bytes([b]))
                    if b == 13:
                        log(path, 'line %s' % line.decode('latin-1'))
                        if line == b'hello':
                            c.sendall(b'you said hello\r\n')
                        line = b''
                    else:
                        line += bytes([b])
            elif state == 1:
                if b in (DO, DONT, WILL, WONT):
                    verb, state = b, 2
                elif b == SB:
                    sb, state = b'', 3
                else:
                    state = 0
            elif state == 2:
                log(path, '%s %d' % ({DO: 'DO', DONT: 'DONT', WILL: 'WILL', WONT: 'WONT'}[verb], b))
                if verb == WILL and b == 24:
                    c.sendall(bytes([IAC, SB, 24, 1, IAC, SE]))
                state = 0
            elif state == 3:
                if b == IAC:
                    state = 4
                else:
                    sb += bytes([b])
            elif state == 4:
                if b == SE:
                    if sb[:1] == b'\x18':
                        log(path, 'ttype %s' % sb[2:].decode('latin-1'))
                    elif sb[:1] == b'\x1f' and len(sb) == 5:
                        log(path, 'naws %dx%d' % struct.unpack('>HH', sb[1:]))
                    state = 0
                else:
                    sb += bytes([b])
                    state = 3


def plain_conn(c, path):
    buf = b''
    c.sendall(b'plain service\n')
    while True:
        data = c.recv(256)
        if not data:
            return
        buf += data
        while b'\r\n' in buf:
            line, buf = buf.split(b'\r\n', 1)
            log(path, 'plain %s' % line.decode('latin-1'))
            c.sendall(b'got ' + line + b'\n')


def serve(addr, port, fn, path):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(4)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda: (fn(c, path), c.close()), daemon=True).start()


def dns(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 53))
    while True:
        q, who = s.recvfrom(512)
        if len(q) < 12:
            continue
        at, labels = 12, []
        while at < len(q) and q[at]:
            labels.append(q[at + 1:at + 1 + q[at]].decode('latin-1').lower())
            at += 1 + q[at]
        qtype = struct.unpack('>H', q[at + 1:at + 3])[0] if at + 5 <= len(q) else 0
        question = q[12:at + 5]
        known = '.'.join(labels) == 'pc.lisa.test'
        if known and qtype == 1:
            ans = b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + socket.inet_aton(addr)
            s.sendto(q[:2] + struct.pack('>HHHHH', 0x8580, 1, 1, 0, 0) + question + ans, who)
        else:
            s.sendto(q[:2] + struct.pack('>HHHHH', 0x8580 if known else 0x8583, 1, 0, 0, 0) + question, who)


def dhcp(ifname, addr, lease, path):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, 25, ifname.encode() + b'\0')       # SO_BINDTODEVICE
    s.bind(('0.0.0.0', 67))
    me = socket.inet_aton(addr)
    while True:
        p, _ = s.recvfrom(1500)
        if len(p) < 240 or p[0] != 1 or p[236:240] != b'\x63\x82\x53\x63':
            continue
        at, kind = 240, 0
        while at + 1 < len(p) and p[at] != 255:
            if p[at] == 0:
                at += 1
                continue
            if p[at] == 53:
                kind = p[at + 2]
            at += 2 + p[at + 1]
        if kind not in (1, 3):
            continue
        log(path, 'dhcp %s' % ('discover' if kind == 1 else 'request'))
        opts = bytes([53, 1, 2 if kind == 1 else 5, 54, 4]) + me + bytes([51, 4]) + struct.pack('>I', 3600) + \
            bytes([1, 4, 255, 255, 255, 0, 3, 4]) + me + bytes([6, 4]) + me + bytes([255])
        r = bytes([2, 1, 6, 0]) + p[4:8] + b'\0\0' + p[10:12] + b'\0\0\0\0' + socket.inet_aton(lease) + me + \
            b'\0\0\0\0' + p[28:44] + b'\0' * 192 + b'\x63\x82\x53\x63' + opts
        s.sendto(r.ljust(300, b'\0'), ('255.255.255.255', 68))


def main(argv):
    if len(argv) != 5:
        sys.stderr.write('usage: testpeer.py IFNAME ADDR LEASE LOG\n')
        return 2
    ifname, addr, lease, path = argv[1:]
    open(path, 'w').close()
    threads = [threading.Thread(target=serve, args=(addr, 2323, telnet_conn, path), daemon=True),
               threading.Thread(target=serve, args=(addr, 2324, plain_conn, path), daemon=True),
               threading.Thread(target=dns, args=(addr,), daemon=True),
               threading.Thread(target=dhcp, args=(ifname, addr, lease, path), daemon=True)]
    for t in threads:
        t.start()
    log(path, 'ready')
    for t in threads:
        t.join()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
