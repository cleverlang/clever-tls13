#!/usr/bin/env python3
"""The fixed-base table of Ed25519 signing (src/edbase.clvr): for i = 0..31 and j = 1..8,
j * 256^i * B in the affine "Niels" form (y + x, y - x, 2 d x y) mod p, each as five
51-bit limbs. Exact integer arithmetic (RFC 8032's curve and base point); printed as a
Clever constant. Run: python3 -I tools/edbase.py > table.txt
"""
p = 2**255 - 19
d = (-121665 * pow(121666, p - 2, p)) % p
By = 4 * pow(5, p - 2, p) % p
Bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202


def add(P, Q):
    (x1, y1), (x2, y2) = P, Q
    t = d * x1 * x2 * y1 * y2 % p
    x3 = (x1 * y2 + y1 * x2) * pow(1 + t, p - 2, p) % p
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, p - 2, p) % p
    return (x3, y3)


def limbs(v):
    return [(v >> (51 * k)) & ((1 << 51) - 1) for k in range(5)]


assert (-Bx * Bx + By * By - 1 - d * Bx * Bx * By * By) % p == 0
rows = []
base = (Bx, By)
for i in range(32):
    P = base
    for j in range(1, 9):
        x, y = P
        rows.append(limbs((y + x) % p) + limbs((y - x) % p) + limbs(2 * d * x * y % p))
        P = add(P, base)
    for _ in range(8):           # base <- 256 * base
        base = add(base, base)
flat = [v for r in rows for v in r]
assert len(flat) == 32 * 8 * 15
print(f"// {len(flat)} limbs: j * 256^i * B (i = 0..31, j = 1..8) as (y + x, y - x, 2 d x y), 5 limbs each")
print("private const EDB: Array<U64, 3840> = [")
for k in range(0, len(flat), 4):
    print("  " + ", ".join(f"0x{v:013x}u64" for v in flat[k:k + 4]) + ("," if k + 4 < len(flat) else ""))
print("]")
