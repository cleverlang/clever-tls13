#!/usr/bin/env python3
"""Every `declassify` in the package's sources, by function: the places where a
`Secret<..>` value becomes public. tests/run.sh compares the list with
tests/declassify.expect, so a new declassification is a reviewed change.

    python3 -I tools/declassify.py src
"""
import os
import re
import sys


def main():
    root = sys.argv[1]
    files = []
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            if name.endswith(".clvr"):
                files.append((name, os.path.join(dirpath, name)))
    rows = []
    for name, path in sorted(files):
        fn = "(top level)"
        counts = {}
        for line in open(path):
            code = line.split("//", 1)[0]
            m = re.match(r"\s*(?:private\s+)?(?:inline\s+)?(?:export\s+)?fun\s+(\w+)", code)
            if m:
                fn = m.group(1)
            n = len(re.findall(r"\bdeclassify\(", code))
            if n:
                counts[fn] = counts.get(fn, 0) + n
        for f, n in counts.items():
            rows.append(f"{name} {f} {n}")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
