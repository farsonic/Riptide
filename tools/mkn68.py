#!/usr/bin/env python3
# Riptide - LisaTCP's native provider: the linked ELF (Makefile.lisa, target native) to the image
# the LisaTCP unit loads, LisaTCP.n68 (docs/LISATCP.md, section 11; src/lisa/lisa68s.S).
#
# Backstory (15 December 2026): the owner asked for LisaTCP's provider on the Lisa's own 68000, "highly
# optimised for use on stock Lisa". The image is linked at 0; a Lisa program puts it wherever its data
# segment is, so every absolute long in it is listed here and the image's own relocator adds the
# address. The list is a byte per long (the distance from the last in words), which keeps it about a
# quarter of a list of offsets.
#
# LisaTCP.n68, big-endian:
#   0  'L68N'
#   4  version (1), a word; flags, a word: bit 0 the table has the serial entry at +40 (SLIP, 15 December
#      2026; an image without it has only relocate, start, exchange, idle and stop)
#   8  image bytes: code, constants and initial data, from address 0
#   12 zeroed bytes after the image (bss)
#   16 table bytes (after the image in the file)
#   20 memory the image needs: image + the larger of the zeroed bytes and the table, rounded to 512
#   24 longs to relocate
#   28 0
#   32 the image, then the table
#
# SPDX-License-Identifier: GPL-2.0-only
import struct
import sys

R_68K_NONE, R_68K_32, R_68K_16, R_68K_8, R_68K_PC32, R_68K_PC16, R_68K_PC8 = range(7)
SHT_PROGBITS, SHT_RELA, SHT_NOBITS = 1, 4, 8
SHF_ALLOC = 2


def die(msg):
    sys.stderr.write('mkn68: %s\n' % msg)
    sys.exit(1)


def main():
    if len(sys.argv) != 3:
        die('usage: mkn68.py IN.elf OUT.n68')
    elf = open(sys.argv[1], 'rb').read()
    if elf[:4] != b'\x7fELF' or elf[4] != 1 or elf[5] != 2:
        die('not a 32-bit big-endian ELF file')
    if struct.unpack_from('>H', elf, 18)[0] != 4:
        die('not for the m68k')
    shoff, = struct.unpack_from('>I', elf, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('>HHH', elf, 46)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = \
            struct.unpack_from('>IIIIIIIIII', elf, shoff + i * shentsize)
        secs.append(dict(name=name, type=typ, flags=flags, addr=addr, off=off, size=size, info=info))
    strtab = secs[shstrndx]

    def secname(s):
        o = strtab['off'] + s['name']
        return elf[o:elf.index(b'\0', o)].decode()

    image_end = bss_end = 0
    for s in secs:
        if not (s['flags'] & SHF_ALLOC) or s['size'] == 0:
            continue
        if s['type'] == SHT_NOBITS:
            bss_end = max(bss_end, s['addr'] + s['size'])
        else:
            image_end = max(image_end, s['addr'] + s['size'])
    image = bytearray(image_end)
    for s in secs:
        if s['flags'] & SHF_ALLOC and s['type'] == SHT_PROGBITS and s['size']:
            image[s['addr']:s['addr'] + s['size']] = elf[s['off']:s['off'] + s['size']]
    bss = max(bss_end - image_end, 0)

    fix = []
    for s in secs:
        if s['type'] != SHT_RELA:
            continue
        target = secs[s['info']]
        if not (target['flags'] & SHF_ALLOC) or target['type'] != SHT_PROGBITS:
            continue
        for k in range(s['size'] // 12):
            r_offset, r_info, r_addend = struct.unpack_from('>IIi', elf, s['off'] + k * 12)
            t = r_info & 0xff
            where = r_offset                     # a linked file's offsets are addresses
            if t == R_68K_32:
                fix.append(where)
            elif t in (R_68K_NONE, R_68K_PC32, R_68K_PC16, R_68K_PC8):
                pass
            else:
                die('%s: relocation type %d at %#x: only absolute longs can be moved' % (secname(target), t, where))
    fix = sorted(set(fix))
    table = bytearray()
    last = 0
    for f in fix:
        if f & 1:
            die('an absolute long at an odd address (%#x): a 68000 cannot reach it' % f)
        if f + 4 > image_end:
            die('a relocation past the image (%#x)' % f)
        d = (f - last) // 2
        if 1 <= d <= 255:
            table.append(d)
        else:
            table += b'\0' + struct.pack('>I', d)
        last = f
    table += b'\0\0\0\0\0'
    need = image_end + max(bss, len(table))
    need = (need + 511) & ~511
    head = struct.pack('>4sHHIIIIII', b'L68N', 1, 1, image_end, bss, len(table), need, len(fix), 0)
    open(sys.argv[2], 'wb').write(head + bytes(image) + bytes(table))
    print('mkn68: %s: %d bytes of image, %d zeroed, %d longs relocated (a table of %d bytes); '
          '%d KiB of memory in all' % (sys.argv[2], image_end, bss, len(fix), len(table), need // 1024))


if __name__ == '__main__':
    main()
