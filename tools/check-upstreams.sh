#!/bin/sh
# Riptide - which upstream sources have something newer than tools/upstreams.tsv
# records. Prints per source "ok", "NEW ..." with a link, or "??" for those
# checked by hand (see docs/UPSTREAM.md). Needs curl and python3 only.
# Usage: tools/check-upstreams.sh [upstreams.tsv]
# SPDX-License-Identifier: GPL-2.0-only

TSV=${1:-$(dirname "$0")/upstreams.tsv}
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT INT TERM

cat > "$TMP/check.py" <<'EOF'
import json, re, subprocess, sys
import xml.etree.ElementTree as ET

WGS = {"tcpm", "tsvwg", "6man", "v6ops", "intarea", "dnsop", "add", "dnssd", "dhc",
       "ntp", "ccwg", "pim", "6lo", "snac", "iccrg"}

def fetch(url):
    r = subprocess.run(["curl", "-sfL", "--max-time", "60", url], capture_output=True)
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None

def rfc(name, url, reviewed):
    t = fetch(url)
    if t is None:
        return "?? %s: cannot fetch %s" % (name, url)
    ns = {"r": "https://www.rfc-editor.org/rfc-index"}
    root = ET.fromstring(t)
    last = int(reviewed)
    new, newest = [], last
    for e in root.findall("r:rfc-entry", ns):
        n = int(e.find("r:doc-id", ns).text[3:])
        if n <= last:
            continue
        newest = max(newest, n)
        wg = e.find("r:wg_acronym", ns)
        wg = wg.text if wg is not None else ""
        stream = e.find("r:stream", ns)
        stream = stream.text if stream is not None else ""
        if wg in WGS or (stream == "IRTF" and "congestion" in e.find("r:title", ns).text.lower()):
            new.append("    RFC %d (%s) %s https://www.rfc-editor.org/rfc/rfc%d" %
                       (n, wg or stream, e.find("r:title", ns).text, n))
    if newest == last:
        return "ok  %s: nothing after RFC %d" % (name, last)
    head = "NEW %s: RFCs %d..%d published, %d in watched groups" % (name, last + 1, newest, len(new))
    return "\n".join([head] + new)

def linux_tag(name, url, reviewed):
    t = fetch(url)
    if t is None:
        return "?? %s: cannot fetch %s" % (name, url)
    rel = json.loads(t)["releases"]
    main = [r for r in rel if r["moniker"] == "mainline"]
    tag = "v" + main[0]["version"] if main else "?"
    if tag == reviewed:
        return "ok  %s: %s" % (name, tag)
    return ("NEW %s: mainline %s (reviewed %s) "
            "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/log/net?h=%s"
            % (name, tag, reviewed, tag))

def linux_path(name, url, reviewed):
    t = fetch(url)
    if t is None:
        return "?? %s: cannot fetch %s" % (name, url)
    dates = re.findall(r"<tr><td><span title='([0-9-]+) ", t)
    if not dates:
        return "?? %s: no log entries at %s" % (name, url)
    newer = [d for d in dates if d > reviewed]
    if not newer:
        return "ok  %s: last commit %s" % (name, dates[0])
    more = "+" if len(newer) == len(dates) else ""
    return "NEW %s: %d%s commit(s) since %s, newest %s %s" % (name, len(newer), more, reviewed,
                                                            dates[0], url)

for line in open(sys.argv[1], encoding="utf-8"):
    if not line.strip() or line.startswith("#"):
        continue
    f = line.rstrip("\n").split("\t")
    if len(f) < 4:
        continue
    name, kind, url, reviewed = f[:4]
    if kind == "rfc":
        print(rfc(name, url, reviewed))
    elif kind == "linux-tag":
        print(linux_tag(name, url, reviewed))
    elif kind == "linux-path":
        print(linux_path(name, url, reviewed))
    else:
        print("??  %s: check by hand (reviewed %s) %s" % (name, reviewed, url))
EOF

python3 -I "$TMP/check.py" "$TSV"
