#!/usr/bin/env python3
"""Test vectors from RFC 8448 (Example Handshake Traces for TLS 1.3), section 3 (the
simple 1-RTT handshake) and section 5 (HelloRetryRequest), extracted from the RFC's text
into tests/vectors/rfc8448-*.txt, one step per line:

    step <section> <who> <title> | <field>=<hex> ...

    python3 -I tests/rfc8448.py RFC8448.TXT OUTDIR

The RFC text is from https://www.rfc-editor.org/rfc/rfc8448.txt (the IETF Trust's terms
allow its reproduction); only the hex values and step titles are kept.
"""
import re
import sys

src, outdir = sys.argv[1], sys.argv[2]
lines = open(src).read().split("\n")
# drop page breaks: the footer line, form feed, header line
clean = [l for l in lines if not re.match(r"^(Thomson\s+Informational|RFC 8448\s+TLS 1.3 Traces|\f)", l)]

def section(title):
    start = next(i for i, l in enumerate(clean) if l.strip() == title)
    end = next(i for i in range(start + 1, len(clean)) if re.match(r"^\d+\.\s", clean[i]))
    return clean[start:end]

def steps(body):
    out, cur, field = [], None, None
    for l in body:
        m = re.match(r"^   \{(client|server)\}\s+(.*?):\s*$", l)
        if m:
            cur = {"who": m[1], "title": m[2], "fields": []}
            out.append(cur)
            field = None
            continue
        if cur is None:
            continue
        m = re.match(r"^      ([A-Za-z][\w \-]*?) \((\d+) octets?\):\s+(.*)$", l)
        if m:
            field = [m[1].strip(), int(m[2]), [] if m[3].strip() == "(empty)" else m[3].split()]
            cur["fields"].append(field)
            continue
        m = re.match(r"^      ([A-Za-z][\w \-]*?):\s+(.*)$", l)
        if m:
            field = None
            continue
        if field is not None and re.match(r"^         [0-9a-f]{2}( [0-9a-f]{2})*\s*$", l):
            field[2] += l.split()
            continue
        if l.strip() == "":
            continue
        field = None
    return out

for sec, title, name in [(3, "3.  Simple 1-RTT Handshake", "simple"), (5, "5.  HelloRetryRequest", "hrr")]:
    rows = []
    for st in steps(section(title)):
        fs = []
        for fname, n, hexes in st["fields"]:
            if len(hexes) != n:
                sys.exit(f"section {sec}, {st['title']}: field {fname} has {len(hexes)} octets, not {n}")
            fs.append(f"{fname.replace(' ', '_')}={''.join(hexes)}")
        if fs:
            rows.append(f"step {sec} {st['who']} {st['title']} | " + " ".join(fs))
    with open(f"{outdir}/rfc8448-{name}.txt", "w") as f:
        f.write(f"# RFC 8448 section {sec} ({title.split('  ')[1]}): every step with octet fields, in order\n")
        f.write("\n".join(rows) + "\n")
    print(f"rfc8448-{name}.txt: {len(rows)} steps")
