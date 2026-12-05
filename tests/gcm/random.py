# random AES-128-GCM cases: gcmtest (tls13's gcm.clvr) against OpenSSL (ref.c); run with -I
import os, random, subprocess, sys
g, r = sys.argv[1], sys.argv[2]
rnd = random.Random(1301)
lens = list(range(0, 300)) + [383, 384, 385, 1024, 4095, 4096, 16383, 16384, 16385, 16640]
bad = 0
for n in lens:
    for aadn in ([0, 5, 13] if n < 300 else [5]):
        k, iv = os.urandom(16).hex(), os.urandom(12).hex()
        aad = os.urandom(aadn).hex() or "-"
        pt = os.urandom(n).hex() or "-"
        a = subprocess.run([g, k, iv, aad, pt], capture_output=True, text=True).stdout.strip()
        b = subprocess.run([r, k, iv, aad, pt], capture_output=True, text=True).stdout.strip()
        if a != b:
            bad += 1
            if bad < 5: print("MISMATCH n=%d aad=%d\n %s\n %s" % (n, aadn, a[:80], b[:80]))
print("cases:", sum(3 if n < 300 else 1 for n in lens), "mismatches:", bad)
