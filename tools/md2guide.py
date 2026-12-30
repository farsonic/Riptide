#!/usr/bin/env python3
# Riptide - turn docs/GUIDE.md into an AmigaGuide database.
#
#   tools/md2guide.py docs/GUIDE.md build/Riptide.guide
#
# Handles the Markdown GUIDE.md uses: a YAML-ish front block (title,
# version), "#" chapters and "##" sections (each its own node; a chapter's
# node lists its sections), paragraphs, "*" and "1." lists, ``` blocks,
# tables, **bold**, *italic*, `code` and images (named, not shown: an
# AmigaGuide cannot show a PNG). Text is wrapped at 76 columns, @ and \
# are escaped, and everything is plain ASCII.
# SPDX-License-Identifier: GPL-2.0-only
import re
import sys
import textwrap

WIDTH = 76


def ascii_only(s):
    rep = {'\u2013': '-', '\u2014': '-', '\u2018': "'", '\u2019': "'", '\u201c': '"', '\u201d': '"',
           '\u2026': '...', '\u00a0': ' ', '\u00b5': 'u', '\u2192': '->', '\u00bb': '>>'}
    for k, v in rep.items():
        s = s.replace(k, v)
    bad = [c for c in s if ord(c) > 126]
    if bad:
        raise SystemExit('md2guide: non-ASCII character %r' % bad[0])
    return s


def esc(s):
    return s.replace('\\', '\\\\').replace('@', '\\@')


def inline(s):
    """Markdown inline marks to AmigaGuide attributes (s already escaped)"""
    s = re.sub(r'!\[([^\]]*)\]\([^)]*\)', r'[Picture: \1 - in the PDF]', s)
    # links: an RFC's own number is enough (AmigaGuide cannot open web
    # pages); any other link keeps its address after the text
    s = re.sub(r'\[([^\]]+)\]\(([^)]*)\)',
               lambda m: m.group(1) if 'rfc-editor.org' in m.group(2) or not m.group(2).startswith('http')
               else '%s (%s)' % (m.group(1), m.group(2)), s)
    s = re.sub(r'`([^`]+)`', r'@{fg highlight}\1@{fg text}', s)
    s = re.sub(r'\*\*([^*]+)\*\*', r'@{b}\1@{ub}', s)
    s = re.sub(r'(?<![\w*])\*([^*\s][^*]*)\*(?![\w*])', r'@{i}\1@{ui}', s)
    return s


def visible(s):
    """the length of s on screen (without the attribute commands)"""
    return len(re.sub(r'@\{[^}]*\}', '', s))


def wrap(text, indent='', first=None):
    """wrap a paragraph by its visible width, attributes kept"""
    first = indent if first is None else first
    words = text.split()
    lines, cur, pre = [], '', first
    for w in words:
        if cur and visible(pre + cur + ' ' + w) > WIDTH:
            lines.append(pre + cur)
            cur, pre = w, indent
        else:
            cur = w if not cur else cur + ' ' + w
    if cur:
        lines.append(pre + cur)
    return lines


def node_name(title):
    n = re.sub(r'[^A-Za-z0-9]+', '-', title).strip('-').lower()
    return n or 'node'


def table(rows):
    cells = [[inline(esc(c.strip())) for c in r.strip().strip('|').split('|')] for r in rows]
    cells = [r for r in cells if not all(re.fullmatch(r'-+', re.sub(r'@\{[^}]*\}', '', c).replace(':', '')) for c in r)]
    ncol = max(len(r) for r in cells)
    width = [0] * ncol
    for r in cells:
        for i, c in enumerate(r):
            width[i] = max(width[i], visible(c))
    # the first column as wide as it needs (up to 28), the last wraps
    width[0] = min(width[0], 28)
    out = []
    for k, r in enumerate(cells):
        r = r + [''] * (ncol - len(r))
        if ncol == 2:
            first = '  ' + r[0] + ' ' * max(1, width[0] - visible(r[0]) + 2)
            if visible(first) > 32:
                out.append('  ' + r[0])
                out += wrap(r[1], ' ' * 32, ' ' * 32)
            else:
                out += wrap(r[1], ' ' * visible(first), first)
        else:
            out.append('  ' + '  '.join(c + ' ' * (width[i] - visible(c)) for i, c in enumerate(r)).rstrip())
        if k == 0:
            out[-1] = '@{b}' + out[-1] + '@{ub}'
    return out


def body(lines):
    """Markdown block lines to guide lines"""
    out, para, i = [], [], 0

    def flush():
        if para:
            out.extend(wrap(inline(esc(' '.join(para)))))
            out.append('')
            para.clear()

    while i < len(lines):
        ln = lines[i]
        if ln.startswith('```'):
            flush()
            i += 1
            while i < len(lines) and not lines[i].startswith('```'):
                out.append('    ' + esc(lines[i]))
                i += 1
            out.append('')
        elif ln.startswith('|'):
            flush()
            rows = []
            while i < len(lines) and lines[i].startswith('|'):
                rows.append(lines[i])
                i += 1
            out += table(rows)
            out.append('')
            continue
        elif re.match(r'\s*(\*|\d+\.) ', ln):
            flush()
            m = re.match(r'(\s*)(\*|\d+\.) (.*)', ln)
            depth = len(m.group(1)) // 2
            mark = '*' if m.group(2) == '*' else m.group(2)
            item = [m.group(3)]
            i += 1
            # continuation lines (indented, not a new item or block)
            while i < len(lines) and lines[i].startswith('  ') and not re.match(r'\s*(\*|\d+\.) ', lines[i]) \
                    and not lines[i].strip().startswith('```'):
                item.append(lines[i].strip())
                i += 1
            pre = '  ' * (depth + 1)
            cont = pre + ' ' * (len(mark) + 1)
            out += wrap(inline(esc(' '.join(item))), cont, pre + mark + ' ')
            # what else belongs to the item: indented code blocks and
            # paragraphs, right after it or after a blank line
            while True:
                j = i
                while j < len(lines) and not lines[j].strip():
                    j += 1
                if j >= len(lines) or not lines[j].startswith('   ') \
                        or re.match(r'\s*(\*|\d+\.) ', lines[j]):
                    break
                if j > i:
                    out.append('')
                i = j
                if lines[i].strip().startswith('```'):
                    ind = len(lines[i]) - len(lines[i].lstrip())
                    i += 1
                    while i < len(lines) and not lines[i].strip().startswith('```'):
                        out.append(cont + '  ' + esc(lines[i][ind:] if lines[i][:ind].strip() == '' else lines[i].strip()))
                        i += 1
                    i += 1
                else:
                    text = []
                    while i < len(lines) and lines[i].startswith('   ') and lines[i].strip() \
                            and not lines[i].strip().startswith('```') \
                            and not re.match(r'\s*(\*|\d+\.) ', lines[i]):
                        text.append(lines[i].strip())
                        i += 1
                    out += wrap(inline(esc(' '.join(text))), cont, cont)
            if i < len(lines) and not lines[i].strip():
                out.append('')
            continue
        elif not ln.strip():
            flush()
        else:
            para.append(ln.strip())
        i += 1
    flush()
    while out and not out[-1]:
        out.pop()
    return out


def main():
    src, dst = sys.argv[1], sys.argv[2]
    text = ascii_only(open(src, encoding='utf-8').read())
    meta = {}
    if text.startswith('---\n'):
        head, text = text[4:].split('\n---\n', 1)
        for ln in head.splitlines():
            k, _, v = ln.partition(':')
            meta[k.strip()] = v.strip()
    title = meta.get('title', 'Guide')
    ver = meta.get('version', '')
    # split into chapters and sections
    chapters = []
    incode = False
    for ln in text.splitlines():
        if ln.strip().startswith('```'):
            incode = not incode
        if not incode and ln.startswith('# '):
            chapters.append({'title': ln[2:].strip(), 'lines': [], 'sections': []})
        elif not incode and ln.startswith('## ') and chapters:
            chapters[-1]['sections'].append({'title': ln[3:].strip(), 'lines': []})
        elif chapters:
            (chapters[-1]['sections'][-1] if chapters[-1]['sections'] else chapters[-1])['lines'].append(ln)
    used = set()

    def uniq(t):
        n = node_name(t)
        k, b = 2, n
        while n in used:
            n = '%s-%d' % (b, k)
            k += 1
        used.add(n)
        return n

    for c in chapters:
        c['node'] = uniq(c['title'])
        for s in c['sections']:
            s['node'] = uniq(c['title'] + ' ' + s['title'])
    o = ['@database Riptide.guide', '@$VER: Riptide.guide %s' % ver, '@author %s' % meta.get('author', 'Francois Prowse'),
         '@(c) GPL-2.0', '@font topaz.font 8', '@width %d' % WIDTH, '@index main', '']
    o += ['@node main "%s %s"' % (title, ver), '', '@{b}%s@{ub}' % esc(title).center(WIDTH).rstrip(),
          ('Version %s' % ver).center(WIDTH).rstrip(), '']
    if meta.get('subtitle'):
        o += [esc(meta['subtitle']).center(WIDTH).rstrip(), '']
    for c in chapters:
        o.append('  @{" %s " link %s}' % (esc(c['title']), c['node']))
    o += ['', '@endnode', '']
    for ci, c in enumerate(chapters):
        o += ['@node %s "%s"' % (c['node'], esc(c['title'])), '@toc main', '',
              '@{b}%s@{ub}' % esc(c['title']), '']
        o += body(c['lines'])
        if c['sections']:
            if o[-1]:
                o.append('')
            for s in c['sections']:
                o.append('  @{" %s " link %s}' % (esc(s['title']), s['node']))
        o += ['', '@endnode', '']
        for s in c['sections']:
            o += ['@node %s "%s: %s"' % (s['node'], esc(c['title']), esc(s['title'])), '@toc %s' % c['node'], '',
                  '@{b}%s@{ub}' % esc(s['title']), '']
            o += body(s['lines'])
            o += ['', '@endnode', '']
    out = '\n'.join(o) + '\n'
    for n, ln in enumerate(out.splitlines(), 1):
        if not ln.startswith('@') and visible(ln.replace('\\@', '@').replace('\\\\', '\\')) > WIDTH + 4:
            print('md2guide: line %d is %d columns: %s' % (n, visible(ln), ln[:60]), file=sys.stderr)
    open(dst, 'w', encoding='latin-1', newline='\n').write(out)


if __name__ == '__main__':
    main()
