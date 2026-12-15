#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# cardterm.py - the Lisa's terminal and its host, played on a PC, for Riptide's network card as a
# process (build/lisa/riptide-lisacard, src/lisa/port_host.c).
#
# Backstory (14 December 2026). On the Lisa the card's terminal is a window of a Lisa program and
# its host is Aurora68 (the Pi kernel, or lisarun on a PC), which carries the card's Ethernet
# frames. To test the card without either, and to try it by hand, this plays both: it hands the
# card the exchange block turn by turn (src/lisa/lisacard.h), shows the screen's bytes, sends
# keys, and with --tap moves the frames to and from a Linux TAP interface it makes.
#
#   cardterm.py CARD                      a terminal on this tty (Control-\ ends it)
#   cardterm.py CARD --script FILE        the script's lines in the terminal's place; exit 0 if
#                                         every expect was met
#   --tap NAME [--tap-addr A.B.C.D/BITS]  make the TAP interface NAME (needs root), give the PC's
#                                         end that address and bring it up; without --tap the
#                                         card is told that no network is attached
#   --mac XX:XX:XX:XX:XX:XX               the card's Ethernet address (one is made up otherwise)
#   --cols N --rows N                     the terminal's size as the card is told it (80, 24)
#   --log FILE                            the card's log (standard error otherwise)
#
# A script's lines:  send TEXT (typed, then Return) | type TEXT | key N (a byte) | break
#                    expect SECONDS TEXT | absent TEXT (not on the screen since the last expect)
#                    sleep SECONDS | link up|down | # a comment
import argparse
import fcntl
import os
import select
import socket
import struct
import subprocess
import sys
import time

MAGIC, VERSION, BYTES = 0x4C4E4554, 1, 7264
ALL = 15484          # the block and the file service's extension after it (lisacard.h): the process takes both
IN_MAX, OUT_MAX, FRAMES = 64, 1024, 3072
T_BREAK = 1
H_NET, H_LINK, H_MORE = 1, 2, 4
C_MORE, C_RAW = 1, 2
HEAD = '>IHHHHHH6sHHHHH'            # magic .. spare: 32 bytes
OFF_IN, OFF_OUT, OFF_RX, OFF_TX = 32, 96, 1120, 4192

TUNSETIFF, IFF_TAP, IFF_NO_PI = 0x400454CA, 0x0002, 0x1000
SIOCSIFADDR, SIOCSIFNETMASK, SIOCGIFFLAGS, SIOCSIFFLAGS = 0x8916, 0x891C, 0x8913, 0x8914


def tap_open(name, addr):
    fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH22x', name.encode(), IFF_TAP | IFF_NO_PI))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ifn = name.encode().ljust(16, b'\0')
    if addr:
        ip, bits = addr.split('/')
        mask = socket.inet_ntoa(struct.pack('>I', (0xFFFFFFFF << (32 - int(bits))) & 0xFFFFFFFF))
        for req, a in ((SIOCSIFADDR, ip), (SIOCSIFNETMASK, mask)):
            fcntl.ioctl(s, req, ifn + struct.pack('H2x4s8x', socket.AF_INET, socket.inet_aton(a)))
    flags = struct.unpack('16sH', fcntl.ioctl(s, SIOCGIFFLAGS, ifn + b'\0' * 16)[:18])[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, ifn + struct.pack('H14x', flags | 1))      # IFF_UP
    s.close()
    return fd


class Card:
    def __init__(self, args):
        self.args = args
        err = open(args.log, 'wb') if args.log else None
        self.proc = subprocess.Popen([args.card] + (['-v'] if args.verbose else []), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=err, bufsize=0)
        self.tap = tap_open(args.tap, args.tap_addr) if args.tap else -1
        self.mac = bytes(int(x, 16) for x in args.mac.split(':')) if args.mac else b'\x02' + os.urandom(5)
        self.link = True
        self.keys = b''
        self.brk = False
        self.rxq = []
        self.screen = b''           # every screen byte so far
        self.raw = False
        self.more = False
        self.turns = 0

    def extend(self, block):
        """the block as the process takes it: a terminal of version 1 has zeros in the extension's place"""
        return block + bytes(ALL - BYTES)

    def taken(self, ext):
        """the extension as the card left it (a file-service terminal looks at it)"""
        pass

    def turn(self):
        """one turn: the block to the card and back; False when the card has gone"""
        if self.tap >= 0:
            while len(self.rxq) < 64:
                try:
                    self.rxq.append(os.read(self.tap, 2048))
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    break
        rx = b''
        while self.rxq and self.link:
            f = self.rxq[0]
            rec = struct.pack('>H', len(f)) + f + (b'\0' if len(f) & 1 else b'')
            if len(f) > 1514:
                self.rxq.pop(0)
                continue
            if len(rx) + len(rec) > FRAMES:
                break
            rx += rec
            self.rxq.pop(0)
        if not self.link:
            self.rxq = []
        keys, self.keys = self.keys[:IN_MAX], self.keys[IN_MAX:]
        hflags = 0
        if self.tap >= 0:
            hflags = H_NET | (H_LINK if self.link else 0) | (H_MORE if self.rxq else 0)
        head = struct.pack(HEAD, MAGIC, VERSION, T_BREAK if self.brk else 0, self.args.cols, self.args.rows,
                           len(keys), hflags, self.mac, len(rx), 0, 0, 0, 0)
        self.brk = False
        block = head + keys.ljust(IN_MAX, b'\0') + b'\0' * OUT_MAX + rx.ljust(FRAMES, b'\0') + b'\0' * FRAMES
        assert len(block) == BYTES
        block = self.extend(block)
        assert len(block) == ALL
        try:
            self.proc.stdin.write(block)
            back = b''
            while len(back) < ALL:
                part = self.proc.stdout.read(ALL - len(back))
                if not part:
                    return False
                back += part
        except (BrokenPipeError, OSError):
            return False
        self.turns += 1
        self.taken(back[BYTES:])
        back = back[:BYTES]
        f = struct.unpack(HEAD, back[:32])
        cflags, out_len, tx_len = f[9], f[10], f[11]
        out = back[OFF_OUT:OFF_OUT + min(out_len, OUT_MAX)]
        self.screen += out
        if out:
            self.show(out)
        at, tx = 0, back[OFF_TX:OFF_TX + min(tx_len, FRAMES)]
        while at + 2 <= len(tx):
            n = struct.unpack('>H', tx[at:at + 2])[0]
            if n < 14 or at + 2 + n > len(tx):
                sys.stderr.write('cardterm: a bad frame record from the card (length %d)\n' % n)
                break
            if self.tap >= 0 and self.link:
                try:
                    os.write(self.tap, tx[at + 2:at + 2 + n])
                except OSError:
                    pass
            at += 2 + ((n + 1) & ~1)
        self.raw = bool(cflags & C_RAW)
        self.more = bool(cflags & C_MORE) or bool(self.rxq) or bool(self.keys)
        return True

    def show(self, out):
        sys.stdout.buffer.write(out.replace(b'\r\n', b'\n') if not sys.stdout.isatty() else out)
        sys.stdout.buffer.flush()

    def idle(self, fds=()):
        """wait for the next turn's time: at once when there is more, else a hundredth of a second"""
        if self.more:
            return []
        want = list(fds) + ([self.tap] if self.tap >= 0 else [])
        r, _, _ = select.select(want, [], [], 0.01)
        return r

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
        if self.tap >= 0:
            os.close(self.tap)


def run_script(card, path):
    mark, failed = 0, 0
    for raw in open(path):
        line = raw.rstrip('\n')
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        verb, _, rest = line.strip().partition(' ')
        if verb == 'send':
            card.keys += rest.encode() + b'\r'
        elif verb == 'type':
            card.keys += rest.encode()
        elif verb == 'key':
            card.keys += bytes([int(rest, 0)])
        elif verb == 'break':
            card.brk = True
        elif verb == 'link':
            card.link = rest.strip() == 'up'
        elif verb == 'sleep':
            end = time.time() + float(rest)
            while time.time() < end:
                if not card.turn():
                    break
                card.idle()
        elif verb == 'expect':
            secs, _, text = rest.partition(' ')
            end, want, found = time.time() + float(secs), text.encode(), -1
            while True:
                found = card.screen.find(want, mark)
                if found >= 0 or time.time() >= end:
                    break
                if not card.turn():
                    break
                card.idle()
            if found < 0:
                sys.stderr.write('\ncardterm: FAILED: expected "%s" within %s s\n' % (text, secs))
                failed += 1
                break
            card.last_mark, mark = mark, found + len(want)
        elif verb == 'absent':
            if card.screen.find(rest.encode(), getattr(card, 'last_mark', 0)) >= 0:
                sys.stderr.write('\ncardterm: FAILED: "%s" is on the screen\n' % rest)
                failed += 1
                break
        else:
            sys.stderr.write('cardterm: %s: not a script line\n' % verb)
            failed += 1
            break
    for _ in range(3):
        card.turn()
    return failed


def run_tty(card):
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd) if os.isatty(fd) else None
    if old:
        tty.setraw(fd)
    try:
        while True:
            if not card.turn():
                break
            if fd in card.idle([fd]):
                data = os.read(fd, 64)
                if not data or b'\x1c' in data:         # Control-\
                    break
                card.keys += data.replace(b'\n', b'\r')
    finally:
        if old:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
            sys.stdout.write('\r\n')


def main():
    ap = argparse.ArgumentParser(description="The Lisa's terminal and host for Riptide's network card, on a PC.")
    ap.add_argument('card')
    ap.add_argument('--script')
    ap.add_argument('--tap')
    ap.add_argument('--tap-addr')
    ap.add_argument('--mac')
    ap.add_argument('--cols', type=int, default=80)
    ap.add_argument('--rows', type=int, default=24)
    ap.add_argument('--log')
    ap.add_argument('--verbose', action='store_true', help="the card's log at its fullest")
    args = ap.parse_args()
    try:
        card = Card(args)
    except OSError as e:
        sys.stderr.write('cardterm: %s\n' % e)
        return 77 if args.tap else 1
    try:
        if args.script:
            failed = run_script(card, args.script)
            sys.stderr.write('cardterm: %d turns, %s\n' % (card.turns, 'FAILED' if failed else 'every expect met'))
            return 1 if failed else 0
        run_tty(card)
        return 0
    finally:
        card.close()


if __name__ == '__main__':
    sys.exit(main())
