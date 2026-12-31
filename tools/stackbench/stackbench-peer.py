#!/usr/bin/env python3
# Riptide - the PC half of the stack comparison kit (tools/stackbench).
# Run it on a PC on the Amiga's network, then start the run on the Amiga
# (the kit's Install icon). It serves everything the Amiga's tests talk
# to and collects their results:
#
#   TCP 7900   netbench downloads and uploads ("D n", "U n"), and the
#              Amiga's stackbench: "H stack" (this stack starts), "F
#              stack/file n" + n bytes (a result file), "P" (ping me now,
#              I am idle), "E" (all done: write the report)
#   UDP 7901   udpblast's datagrams, counted per burst
#   TCP/UDP 7007 echo, TCP 7009 discard, TCP 7019 chargen (stackprobe
#              PEER=); 7099 stays closed
#
#   stackbench-peer.py [--bind ADDR] [--out DIR] [--once]
#   stackbench-peer.py --report DIR     the report again from DIR (also
#                                       for results copied off the Amiga
#                                       by hand: DIR/<stack>/...)
#
# The report: DIR/REPORT.md (speed table, stackprobe tables) and
# DIR/summary.json. Python 3 standard library only; no root needed (the
# ping uses the system's ping command). Keep it running for the whole
# run: about 5 minutes per stack plus the reboots.
# SPDX-License-Identifier: GPL-2.0-only
import argparse
import json
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
CHUNK = bytes((ord('a') + i % 26) for i in range(65536))
PATTERN = bytes(range(32, 127)) * 100
NAME = re.compile(r'^[A-Za-z0-9_-]{1,40}$')
FILE = re.compile(r'^[A-Za-z0-9_.-]{1,60}$')
MAXFILE = 1 << 20

state = {'stack': None, 'out': None, 'done': threading.Event(), 'lock': threading.Lock()}


def log(msg):
    print(time.strftime('%H:%M:%S ') + msg, flush=True)


def stack_dir(stack):
    d = os.path.join(state['out'], stack)
    os.makedirs(d, exist_ok=True)
    return d


def readline(conn, limit=128):
    line = b''
    while not line.endswith(b'\n') and len(line) < limit:
        c = conn.recv(1)
        if not c:
            break
        line += c
    return line.decode('latin-1').strip()


class Control(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(600)
        try:
            self.serve(conn, readline(conn))
        except (OSError, ValueError) as e:
            log('connection from %s: %s' % (self.client_address[0], e))

    def serve(self, conn, line):
        w = line.split()
        if not w:
            return
        if w[0] == 'D' and len(w) == 2:              # netbench download
            n = int(w[1])
            t0 = time.time()
            left = n
            while left > 0:
                k = conn.send(CHUNK[:min(left, len(CHUNK))])
                left -= k
            conn.shutdown(socket.SHUT_WR)
            while conn.recv(4096):
                pass
            log('download %d bytes %.1f KB/s' % (n, n / 1024 / max(time.time() - t0, 1e-6)))
        elif w[0] == 'U' and len(w) == 2:            # netbench upload
            n = int(w[1])
            got = 0
            t0 = time.time()
            while got < n:
                d = conn.recv(65536)
                if not d:
                    break
                got += len(d)
            conn.sendall(b'OK %d\n' % got)
            log('upload %d bytes %.1f KB/s' % (got, got / 1024 / max(time.time() - t0, 1e-6)))
        elif w[0] == 'H' and len(w) == 2 and NAME.match(w[1]):
            with state['lock']:
                state['stack'] = w[1]
            stack_dir(w[1])
            log('=== %s is running on %s' % (w[1], self.client_address[0]))
            conn.sendall(b'OK\n')
        elif w[0] == 'F' and len(w) == 3:
            stack, _, name = w[1].partition('/')
            n = int(w[2])
            if not NAME.match(stack) or not FILE.match(name) or name.startswith('.') or not 0 <= n <= MAXFILE:
                conn.sendall(b'ERR bad name or size\n')
                return
            data = b''
            while len(data) < n:
                d = conn.recv(min(65536, n - len(data)))
                if not d:
                    break
                data += d
            if len(data) != n:
                conn.sendall(b'ERR short\n')
                return
            with open(os.path.join(stack_dir(stack), name), 'wb') as f:
                f.write(data)
            log('%s: got %s (%d bytes)' % (stack, name, n))
            conn.sendall(b'OK %d\n' % n)
        elif w[0] == 'P':
            stack = state['stack'] or 'unknown'
            addr = self.client_address[0]
            r = subprocess.run(['ping', '-c', '10', '-i', '0.2', addr], capture_output=True, text=True)
            with open(os.path.join(stack_dir(stack), 'ping.txt'), 'w') as f:
                f.write(r.stdout + r.stderr)
            m = re.search(r'= ([\d.]+)/([\d.]+)', r.stdout)
            log('%s: ping %s ms' % (stack, m.group(2) if m else 'failed'))
            conn.sendall(b'OK\n')
        elif w[0] == 'E':
            conn.sendall(b'OK\n')
            log('the Amiga says all stacks are done')
            state['done'].set()
        else:
            conn.sendall(b'ERR what?\n')


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d = self.request.recv(65536)
            if not d:
                return
            self.request.sendall(d)


class Discard(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(65536):
            pass


class Chargen(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            while True:
                self.request.sendall(PATTERN)
        except OSError:
            pass


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class UServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def udp_sink(bind, port, gap=2.0):
    """udpblast's datagrams: one sink.log line per burst, in the current stack's drawer"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((bind, port))
    s.settimeout(gap)
    bursts, count, nbytes, t0, t1 = {}, 0, 0, 0.0, 0.0
    while True:
        try:
            d, _ = s.recvfrom(65536)
        except socket.timeout:
            if count:
                stack = state['stack'] or 'unknown'
                bursts[stack] = bursts.get(stack, 0) + 1
                line = 'burst %d: %d datagrams, %d payload bytes, 0 without checksum, %.2f s\n' % (
                    bursts[stack], count, nbytes, t1 - t0)
                with open(os.path.join(stack_dir(stack), 'sink.log'), 'a') as f:
                    f.write(line)
                log('%s: UDP %s' % (stack, line.strip()))
                count, nbytes = 0, 0
            continue
        if not count:
            t0 = time.time()
        count += 1
        nbytes += len(d)
        t1 = time.time()


def serve(bind, out):
    state['out'] = out
    os.makedirs(out, exist_ok=True)
    servers = [Server((bind, 7900), Control), Server((bind, 7007), Echo), Server((bind, 7009), Discard),
               Server((bind, 7019), Chargen), UServer((bind, 7007), UdpEcho)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    threading.Thread(target=udp_sink, args=(bind, 7901), daemon=True).start()
    log('stackbench-peer: listening on %s (TCP 7900, UDP 7901, 7007/7009/7019); results in %s' % (bind or 'all addresses', out))
    log('now double-click Install in the StackBench drawer on the Amiga')


# ---- the report ----

def kit_params():
    try:
        with open(os.path.join(HERE, 'kit.json')) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def report(out):
    import speedcmp_report
    import speedcmp_table
    import stackprobe_compare
    kp = kit_params()
    nbytes, repeat, udpcount = kp.get('bytes', 2097152), kp.get('repeat', 3), kp.get('udpcount', 3000)
    order = kp.get('stacks') or sorted(os.listdir(out))
    speeds, probes, labels, missing = [], [], [], []
    for st in order:
        d = os.path.join(out, st)
        if not os.path.isdir(d):
            missing.append(st)
            continue
        r = speedcmp_report.report(d, d, st, nbytes, repeat, udpcount, None)
        # the emulator's script pings while the stack starts; here the PC
        # pings once at the end (ping.txt), so that note does not apply
        r['notes'] = [n for n in r['notes'] if 'answered a ping' not in n]
        if r['ping_ms'] is None and os.path.exists(os.path.join(d, 'up')):
            r['notes'].append('no answer to the pings')
        if not os.path.exists(os.path.join(d, 'nb.txt')):
            r['notes'].append('no results came back (did it start?)')
        with open(os.path.join(d, 'speed.json'), 'w') as f:
            json.dump(r, f, indent=1)
        speeds.append(r)
        sp = os.path.join(d, 'stackprobe.json')
        if os.path.exists(sp):
            try:
                probes.append(stackprobe_compare.load(sp))
                labels.append(st)
            except ValueError:
                pass
    lines = ['# Stack comparison', '',
             'Made by the Riptide stack comparison kit on %s. Machine: %s. Each stack ran alone, after a '
             'fresh boot, with the same tests: %d x %d KB download and upload (medians), %d UDP datagrams '
             'of 1400 bytes, a loopback transfer and 10 pings from the PC while the Amiga was idle.' % (
                 time.strftime('%Y-%m-%d %H:%M'), kp.get('machine', 'not given'), repeat, nbytes // 1024, udpcount),
             '', '## Speed', '']
    if speeds:
        lines += speedcmp_table.table(speeds, {str(i): '%s (%s)' % (s['stack'], speedcmp_table.label(s)) if s.get('id') else s['stack'] for i, s in enumerate(speeds)})
    for st in missing:
        why = 'not set up: double-click Setup-Miami on the Amiga once' if st == 'miami' else \
            'it never got as far as the network (see StackBench:results/%s on the Amiga)' % st
        lines += ['', 'Nothing came back from %s: %s.' % (st, why)]
    versions = kp.get('versions') or {}
    if versions:
        lines += ['', '## Versions', '', '| Stack | From |', '|---|---|']
        lines += ['| %s | %s |' % (st, versions[st]) for st in order if st in versions]
    if probes:
        lines += ['', '## Features and behaviour (stackprobe)', '']
        lines += stackprobe_compare.compare(probes, {str(i): n for i, n in enumerate(labels)}).rstrip('\n').split('\n')
    text = '\n'.join(lines) + '\n'
    with open(os.path.join(out, 'REPORT.md'), 'w') as f:
        f.write(text)
    with open(os.path.join(out, 'summary.json'), 'w') as f:
        json.dump(speeds, f, indent=1)
    for r in speeds:
        print(speedcmp_report.summary(r))
    print('stackbench-peer: report in %s' % os.path.join(out, 'REPORT.md'))


def main():
    ap = argparse.ArgumentParser(description='PC side of the Riptide stack comparison kit')
    ap.add_argument('--bind', default='', help='address to listen on (default: all)')
    ap.add_argument('--out', default=os.path.join(HERE, 'results'), help='results drawer')
    ap.add_argument('--report', metavar='DIR', help='only write the report from DIR')
    a = ap.parse_args()
    if a.report:
        report(a.report)
        return 0
    try:
        serve(a.bind, a.out)
    except OSError as e:
        print('stackbench-peer: cannot listen (%s): is something else using TCP 7900, UDP 7901 or 7007/7009/7019?' % e)
        return 1
    try:
        while not state['done'].wait(1):
            pass
    except KeyboardInterrupt:
        log('stopped; writing the report from what came back')
    time.sleep(1)
    report(a.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
