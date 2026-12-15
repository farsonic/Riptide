#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# names8.py FILE - Lisa Pascal reads only the first eight characters of a name, and not their case: two
# names that differ only after the eighth are the same name to it. This finds such pairs in a Pascal
# source or an interface listing (comments and quoted strings left out). 15 December 2026, for
# docs/LISATCP.md's interface and Aurora68's Lisa tools. Exit status 1 if any pair is found.
import re
import sys

text = open(sys.argv[1]).read()
text = re.sub(r'\{[^}]*\}', '', text, flags=re.S)
text = re.sub(r"'[^']*'", '', text)
names = set(re.findall(r'[A-Za-z_][A-Za-z0-9_]*', text))
by_prefix = {}
for name in names:
    by_prefix.setdefault(name[:8].lower(), set()).add(name)
bad = 0
for prefix, group in sorted(by_prefix.items()):
    if len({n.lower() for n in group}) > 1:
        print('clash', prefix, sorted(group))
        bad = 1
print('names checked:', len(names))
sys.exit(bad)
