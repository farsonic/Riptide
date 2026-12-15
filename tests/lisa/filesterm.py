#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# filesterm.py - the Lisa's Lagoon tool, played on a PC against the card built with Lagoon
# (make -f Makefile.lisa host LAGOON=DIR), for tests/lisa/files_run.sh (15 December 2026).
#
# The card is cardterm.py's (the block on the process's standard input and output, frames on a
# TAP); this terminal is a file-service one: version 2, and the mailboxes of lisacard.h's struct
# lisacard_files after the block. It asks what the Lisa's tool asks, writes and reads "the Lisa's
# files" in memory as the tool would on its disk, and checks each answer.
#   filesterm.py CARD --tap IF --mac M --url smb://HOST:PORT/SHARE --user U --password P --dir SHAREDIR
import argparse
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cardterm  # noqa: E402

FILES_MAGIC = 0x4C46494C
DATA = 4096
EXT_HEAD = '>IHHiHHHHiHH'           # magic ask_seq ask ask_arg ask_len say_seq say ask_answer say_arg say_len spare
ASK = dict(HELLO=1, ROWS=2, OPEN=3, BACK=4, CONNECT=5, FIND=6, GET=7, WROTE=8, PUT=9, DATA=10, CLOSE=11)
SAY = {1: 'VIEW', 2: 'ROWS', 3: 'WRITE', 4: 'READ', 5: 'DONE', 6: 'FAILED', 7: 'BUSY', 8: 'LOGIN'}


def lstr(s):
    b = s.encode('mac_roman')
    return bytes([len(b)]) + b


def take_str(d, at):
    n = d[at]
    return d[at + 1:at + 1 + n].decode('mac_roman'), at + 1 + n


class FilesCard(cardterm.Card):
    def __init__(self, args):
        super().__init__(args)
        self.ask_seq = 0
        self.ask = (0, 0, b'')
        self.say_seen = 0
        self.says = []
        self.card_part = bytes(14)          # say_seq .. spare and say_data: the card's, written back as it left them
        self.card_data = bytes(DATA)

    def extend(self, block):
        block = block[:4] + struct.pack('>H', 2) + block[6:]
        kind, arg, data = self.ask
        head = struct.pack('>IHHiH', FILES_MAGIC, self.ask_seq, kind, arg, len(data)) + self.card_part
        ext = head + data.ljust(DATA, b'\0') + self.card_data
        return block + ext

    def taken(self, ext):
        f = struct.unpack(EXT_HEAD, ext[:28])
        self.card_part, self.card_data = ext[14:28], ext[28 + DATA:28 + 2 * DATA]
        seq, kind, answer, arg, n = f[5], f[6], f[7], f[8], f[9]
        if seq != self.say_seen:
            self.say_seen = seq
            self.says.append((SAY.get(kind, str(kind)), answer, arg, ext[28 + DATA:28 + DATA + n]))

    def send(self, kind, arg=0, data=b''):
        self.ask_seq = (self.ask_seq + 1) & 0xFFFF
        self.ask = (ASK[kind], arg, data)
        return self.ask_seq

    def answer(self, seq, secs=30):
        """turns until the say that answers ask seq; the BUSY lines go to the log"""
        end = time.time() + secs
        while time.time() < end:
            if not self.turn():
                raise RuntimeError('the card has gone')
            while self.says:
                s = self.says.pop(0)
                if s[0] == 'BUSY':
                    print('  busy: %s' % take_str(s[3], 0)[0])
                elif s[1] == seq:
                    return s
            self.idle()
        raise RuntimeError('no answer to ask %d in %d s' % (seq, secs))


def view(s):
    title, at = take_str(s[3], 2)
    status, _ = take_str(s[3], at)
    return s[3][0], title, status


def rows(card, first, count):
    s = card.answer(card.send('ROWS', first, bytes([count])))
    d, at, out = s[3], 1, []
    for _ in range(d[0]):
        kind = d[at]
        name, at = take_str(d, at + 1)
        info, at = take_str(d, at)
        out.append((kind, name, info))
    return out


failures = 0


def check(cond, what):
    global failures
    print(('ok    ' if cond else 'FAILED') + ' ' + what)
    if not cond:
        failures += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('card')
    ap.add_argument('--tap')
    ap.add_argument('--tap-addr')
    ap.add_argument('--mac')
    ap.add_argument('--log')
    ap.add_argument('--url', required=True)
    ap.add_argument('--user', default='')
    ap.add_argument('--password', default='')
    ap.add_argument('--dir', required=True)
    ap.add_argument('--verbose', action='store_true')
    args = ap.parse_args()
    args.cols, args.rows, args.script = 80, 24, None
    card = FilesCard(args)
    try:
        # the start: servers looked for (none answer on the test's network); the address comes meanwhile
        s = card.answer(card.send('HELLO', 20))
        lv, title, status = view(s)
        check(s[0] == 'VIEW' and lv == 0 and title == 'Servers on the network', 'the start: %s' % title)
        # the share by its address, guest first: the server wants a name
        conn = lstr(args.url) + lstr('') + lstr('')
        s = card.answer(card.send('CONNECT', 0, conn))
        check(s[0] == 'LOGIN', 'a guest is asked for a name (%s)' % s[0])
        s = card.answer(card.send('CONNECT', 0, lstr('') + lstr(args.user) + lstr(args.password)))
        if s[0] != 'VIEW':
            print('  %s: %s' % (s[0], take_str(s[3], 0)[0]))
        lv, title, status = view(s) if s[0] == 'VIEW' else (None, '', '')
        check(s[0] == 'VIEW' and lv == 2, 'the share opened with a name and password: %s, %s' % (title, status))
        r = rows(card, 0, 20)
        names = [x[1] for x in r]
        check('hello.txt' in names and 'Sub' in names and names.index('Sub') < names.index('hello.txt'),
              'the rows: %s' % ', '.join('%s (%s)' % (x[1], x[2]) for x in r))
        # Copy to the Lisa as text
        got = bytearray()
        seq = card.send('GET', names.index('hello.txt'), bytes([1]))
        while True:
            s = card.answer(seq)
            if s[0] != 'WRITE':
                break
            if s[2] != len(got):
                check(False, 'a piece at %d, after %d bytes' % (s[2], len(got)))
            got += s[3]
            seq = card.send('WROTE', 0)
        check(s[0] == 'DONE', 'Copy to the Lisa: %s' % take_str(s[3], 0)[0])
        check(len(got) == 2048 and got[1024:1024 + 21] == b'From the PC.\r\x10\x22caf\x8e\r\r', 'the .TEXT file')
        # Copy from the Lisa as text, to the open folder
        lisa = bytearray(2048)
        lisa[1024:1024 + 21] = b'Written on a Lisa.\r\x10\x24'
        lisa[1045:1045 + 3] = b'ok\r'
        seq = card.send('PUT', len(lisa), bytes([1]) + lstr('from-lisa.txt'))
        while True:
            s = card.answer(seq)
            if s[0] != 'READ':
                break
            at = s[2]
            n = min(struct.unpack('>H', s[3][:2])[0], len(lisa) - at)
            seq = card.send('DATA', at, bytes(lisa[at:at + n]))
        check(s[0] == 'DONE', 'Copy from the Lisa: %s' % take_str(s[3], 0)[0])
        path = os.path.join(args.dir, 'from-lisa.txt')
        text = open(path, 'rb').read() if os.path.exists(path) else b''
        check(text == b'Written on a Lisa.\n    ok\n', 'the file on the server: %r' % text)
        # a larger file as it is, in pieces
        big = os.urandom(50000)
        with open(os.path.join(args.dir, 'big.bin'), 'wb') as f:
            f.write(big)
        s = card.answer(card.send('HELLO', 20))
        s = card.answer(card.send('BACK'))
        lv, title, status = view(s)
        check(lv == 1, 'back to the shares: %s, %s' % (title, status))
        s = card.answer(card.send('OPEN', [x[1] for x in rows(card, 0, 20)].index(args.url.rsplit('/', 1)[1])))
        names = [x[1] for x in rows(card, 0, 20)]
        got = bytearray()
        t0 = time.time()
        seq = card.send('GET', names.index('big.bin'), bytes([0]))
        while True:
            s = card.answer(seq)
            if s[0] != 'WRITE':
                break
            got += s[3]
            seq = card.send('WROTE', 0)
        check(s[0] == 'DONE' and bytes(got) == big, 'a 50,000-byte file as it is (%d turns so far, %.1f s)' %
              (card.turns, time.time() - t0))
        s = card.answer(card.send('CLOSE'))
        check(s[0] == 'VIEW' and view(s)[0] == 0, 'disconnected')
    except RuntimeError as e:
        check(False, str(e))
        if card.screen:
            print('--- the card\'s screen\n' + card.screen.decode('latin-1'))
    finally:
        card.close()
    print('filesterm: %d turns, %s' % (card.turns, 'FAILED' if failures else 'all passed'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
