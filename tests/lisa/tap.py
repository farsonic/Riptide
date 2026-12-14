#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# tap.py - make or remove a Linux TAP interface that stays when no program holds it, for
# tests/lisa/run.sh (14 December 2026): the test's servers bind to its address before the card's
# terminal (cardterm.py --tap) attaches to it.
#
#   tap.py make NAME A.B.C.D/BITS      exit 77 when this machine or this user cannot
#   tap.py remove NAME
import fcntl
import os
import socket
import struct
import sys

TUNSETIFF, TUNSETPERSIST, IFF_TAP, IFF_NO_PI = 0x400454CA, 0x400454CB, 0x0002, 0x1000
SIOCSIFADDR, SIOCSIFNETMASK, SIOCGIFFLAGS, SIOCSIFFLAGS = 0x8916, 0x891C, 0x8913, 0x8914


def main(argv):
    if len(argv) < 3 or argv[1] not in ('make', 'remove') or (argv[1] == 'make' and len(argv) != 4):
        sys.stderr.write('usage: tap.py make NAME A.B.C.D/BITS | tap.py remove NAME\n')
        return 2
    name = argv[2]
    try:
        fd = os.open('/dev/net/tun', os.O_RDWR)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH22x', name.encode(), IFF_TAP | IFF_NO_PI))
        fcntl.ioctl(fd, TUNSETPERSIST, 1 if argv[1] == 'make' else 0)
        if argv[1] == 'make':
            ip, bits = argv[3].split('/')
            mask = socket.inet_ntoa(struct.pack('>I', (0xFFFFFFFF << (32 - int(bits))) & 0xFFFFFFFF))
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ifn = name.encode().ljust(16, b'\0')
            for req, a in ((SIOCSIFADDR, ip), (SIOCSIFNETMASK, mask)):
                fcntl.ioctl(s, req, ifn + struct.pack('H2x4s8x', socket.AF_INET, socket.inet_aton(a)))
            flags = struct.unpack('16sH', fcntl.ioctl(s, SIOCGIFFLAGS, ifn + b'\0' * 16)[:18])[1]
            fcntl.ioctl(s, SIOCSIFFLAGS, ifn + struct.pack('H14x', flags | 1))
        os.close(fd)
    except OSError as e:
        sys.stderr.write('tap.py: %s: %s\n' % (name, e))
        return 77
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
