#!/usr/bin/env python3
"""The trap sites `clever checks` keeps in a package build, with source locations.

`clever checks F` reports lines of the package's concatenated source (`clever expand F`);
this maps each back to `file:line` and prints one line per site (deduplicated across the
functions it was inlined into), grouped by file. Exit 2 when the package does not compile:

    tools/sites.py zstd/zstd.clvr [--target c|wasm]
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLEVER = [os.path.join(ROOT, "tools", "clever.sh")]


def main(argv):
    src = argv[1]
    target = argv[argv.index("--target") + 1] if "--target" in argv else "c"
    env = dict(os.environ, CLEVER_TV=os.environ.get("CLEVER_TV", "strict"))
    ex = subprocess.run(CLEVER + ["expand", src], capture_output=True, text=True, env=env)
    if ex.returncode != 0:
        sys.stderr.write(ex.stdout + ex.stderr)
        sys.exit(2)
    expand = ex.stdout
    marks = [(i + 1, m.group(1)) for i, line in enumerate(expand.split("\n"))
             if (m := re.match(r"// ---- clever (?:file|entry) .* path=(\S+) ----", line))]
    out = subprocess.run(CLEVER + ["checks", src, "--target", target], capture_output=True, text=True, env=env)
    text = out.stdout + out.stderr
    if out.returncode != 0 and not re.search(r"\S+:\d+:\d+\s+\S+\s+.*?\s+in \S+", text):
        sys.stderr.write(text)
        sys.exit(2)
    seen = {}
    lines = text.split("\n")
    for i, line in enumerate(lines):
        m = re.match(r"\S+:(\d+):(\d+)\s+(\S+)\s+(.*?)\s+in (\S+)", line)
        if not m:
            continue
        n, col, kind, what, fn = int(m.group(1)), m.group(2), m.group(3), m.group(4), m.group(5)
        why = lines[i + 1].strip() if i + 1 < len(lines) else ""
        path, base = "?", 0
        for at, p in marks:
            if at <= n:
                path, base = p, at
        key = (path, n - base, col, kind)
        seen.setdefault(key, (what, fn, why))
    for (path, ln, col, kind), (what, fn, why) in sorted(seen.items()):
        print(f"{path}:{ln}:{col}  {kind:9} {what}  [{fn}; {why}]")
    print(f"{len(seen)} distinct sites" if seen else "no trap sites", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
