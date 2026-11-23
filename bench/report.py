#!/usr/bin/env python3
"""BENCHMARKS.md's tables from bench/run.sh's logs.

    python3 -I bench/report.py bench/results/native.txt bench/results/wasm.txt

native.txt (bench/c/bench.c): per workload the median of each implementation (handshake:
microseconds per handshake; records: MB/s of application data) and the median per-round
ratio other time / Clever time. Above 1.05 Clever wins, below 0.95 it loses, between is a
tie. wasm.txt (bench/wasm/bench.mjs): the two routes and llvm/direct (above 1: --direct
faster). Prints Markdown.
"""
import collections
import re
import sys

HS = re.compile(r"^handshake (\S+)\s+clever\s+([\d.]+)\s+openssl\s+([\d.]+)\s+rustls\s+([\d.]+)\s+us \| openssl/clever ([\d.]+) rustls/clever ([\d.]+)\s+\(clever: client ([\d.]+) us, server ([\d.]+) us\)")
REC = re.compile(r"^records\s+(\d+) B\s+clever\s+([\d.]+)\s+openssl\s+([\d.]+)\s+rustls\s+([\d.]+)\s+MB/s \| openssl/clever ([\d.]+) rustls/clever ([\d.]+)")
WASM = re.compile(r"^(.*?)\s+direct\s+([\d.]+)\s+llvm\s+([\d.]+) (us|MB/s) \| llvm/direct ([\d.]+)")


def verdict(r):
    return "win" if r > 1.05 else "loss" if r < 0.95 else "tie"


def size(n):
    n = int(n)
    return f"{n >> 20} MiB" if n >= 1 << 20 else f"{n >> 10} KiB" if n >= 1024 else f"{n} B"


def main():
    tally = {"openssl": collections.Counter(), "rustls": collections.Counter()}
    hs, rec = [], []
    for line in open(sys.argv[1]):
        m = HS.match(line)
        if m:
            hs.append(m.groups())
        m = REC.match(line)
        if m:
            rec.append(m.groups())
    print("### Handshakes (one complete handshake in memory, both sides; microseconds, lower is better)\n")
    print("| group | Clever | OpenSSL 4.1.0 | OpenSSL / Clever | rustls 0.23.46 | rustls / Clever | Clever's client / server |")
    print("|---|---:|---:|---|---:|---|---|")
    for g, c, o, r, ro, rr, cc, cs in hs:
        ro, rr = float(ro), float(rr)
        tally["openssl"][verdict(ro)] += 1
        tally["rustls"][verdict(rr)] += 1
        print(f"| {g} + Ed25519 | {float(c):.1f} | {float(o):.1f} | **{ro:.3f}** ({verdict(ro)}) | {float(r):.1f} | **{rr:.3f}** ({verdict(rr)}) | {float(cc):.1f} / {float(cs):.1f} |")
    print()
    print("### Records (client writes, server reads; ChaCha20-Poly1305; MB/s of application data, higher is better)\n")
    print("| data | Clever | OpenSSL 4.1.0 | OpenSSL / Clever | rustls 0.23.46 | rustls / Clever |")
    print("|---|---:|---:|---|---:|---|")
    for n, c, o, r, ro, rr in rec:
        ro, rr = float(ro), float(rr)
        tally["openssl"][verdict(ro)] += 1
        tally["rustls"][verdict(rr)] += 1
        print(f"| {size(n)} | {float(c):,.0f} | {float(o):,.0f} | **{ro:.3f}** ({verdict(ro)}) | {float(r):,.0f} | **{rr:.3f}** ({verdict(rr)}) |")
    print()
    for k, t in tally.items():
        print(f"Against {k}: {t['win']} wins, {t['tie']} ties, {t['loss']} losses.  ")
    print()
    if len(sys.argv) > 2:
        wt = collections.Counter()
        print("### WebAssembly: `clever wasm --direct` against the LLVM route (Node)\n")
        print("| workload | --direct | LLVM route | LLVM / --direct |")
        print("|---|---:|---:|---|")
        for line in open(sys.argv[2]):
            m = WASM.match(line.rstrip("\n"))
            if not m:
                continue
            what, d, l, unit, r = m.groups()
            r = float(r)
            v = verdict(r)
            wt[v] += 1
            print(f"| {what.strip()} | {float(d):,.1f} {unit} | {float(l):,.1f} {unit} | **{r:.3f}** ({'--direct faster' if v == 'win' else 'LLVM faster' if v == 'loss' else 'tie'}) |")
        print()
        print(f"--direct against the LLVM route: faster on {wt['win']}, a tie on {wt['tie']}, slower on {wt['loss']}.")


if __name__ == "__main__":
    main()
