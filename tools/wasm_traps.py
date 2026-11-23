#!/usr/bin/env python3
"""The trap instructions a wasm module can reach from its exports.

    python3 -I tools/wasm_traps.py MODULE.wasm

Disassembles with wasm2wat, builds the call graph (direct calls; the engine makes no
indirect calls: any `call_indirect` is reported), and classifies every `unreachable` in a
function reachable from an export: after a `return` (dead code the emitter leaves), the
stack-limit guard at a function's entry (`global.get 0 ... i32.lt_u if unreachable`: the
shadow stack is exhausted; no recursion, so its depth is bounded), or a check (a bounds,
overflow, division or shift trap). Prints the counts and every check; exit 1 when a
reachable function keeps a check or an indirect call. Unreachable functions are listed
with their checks for information (the direct emitter keeps every function of the
package and its dependencies, called or not).
"""
import collections
import re
import subprocess
import sys


def main():
    wat = subprocess.run(["wasm2wat", sys.argv[1]], capture_output=True, text=True, check=True).stdout
    lines = wat.split("\n")
    funcs = {}          # name -> (start, end)
    exports = set()
    order = []
    cur = None
    for i, l in enumerate(lines):
        m = re.match(r"\s*\(func (\$\S+)", l)
        if m:
            cur = m.group(1)
            order.append(cur)
            funcs[cur] = [i, len(lines)]
            if len(order) > 1:
                funcs[order[-2]][1] = i
        m = re.match(r'\s*\(export "[^"]+" \(func (\$\S+)\)\)', l)
        if m:
            exports.add(m.group(1))
    calls = collections.defaultdict(set)
    indirect = set()
    checks = collections.defaultdict(list)
    kinds = collections.Counter()
    for f, (a, b) in funcs.items():
        for i in range(a, b):
            l = lines[i].strip()
            m = re.match(r"call (\$\S+)", l)
            if m:
                calls[f].add(m.group(1))
            if l.startswith("call_indirect"):
                indirect.add(f)
            if l != "unreachable" and not l.startswith("unreachable"):
                continue
            prev = [x.strip() for x in lines[max(a, i - 6):i]]
            if prev and prev[-1].startswith("return"):
                kinds[(f, "after return")] += 1
            elif any(p.startswith("global.get 0") for p in prev[-5:-1]) and len(prev) >= 2 and prev[-2] == "i32.lt_u":
                kinds[(f, "stack guard")] += 1
            else:
                kinds[(f, "check")] += 1
                checks[f].append(i + 1)
    reach = set()
    todo = list(exports)
    while todo:
        f = todo.pop()
        if f in reach:
            continue
        reach.add(f)
        todo.extend(calls[f])
    total = collections.Counter()
    for (f, k), n in kinds.items():
        total[(f in reach, k)] += n
    print(f"{len(funcs)} functions, {len(exports)} exports, {len(reach)} reachable from an export")
    for live in (True, False):
        for k in ("check", "stack guard", "after return"):
            print(f"  {'reachable' if live else 'unreachable'} functions: {total[(live, k)]} {k}")
    bad = sorted(f for f in checks if f in reach) + sorted(indirect & reach)
    for f in sorted(checks):
        tag = "REACHABLE" if f in reach else "never called"
        print(f"  {tag:12} {f}: {len(checks[f])} check(s) at wat lines {checks[f][:6]}")
    for f in sorted(indirect & reach):
        print(f"  REACHABLE    {f}: call_indirect")
    if bad:
        print("trap checks reachable from an export")
        sys.exit(1)
    print("no trap check reachable from an export")


if __name__ == "__main__":
    main()
