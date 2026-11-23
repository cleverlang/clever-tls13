// The fuzz cases of tests/c/fuzz.c (written with -d), replayed in WebAssembly: each case's
// outcome (status, bytes taken, the output's and the application data's length and FNV-1a
// hash) must be native Clever's, in every module given (the LLVM route and `clever wasm
// --direct`). A trap would throw: it counts as a difference.
//
//   node tests/wasm/fuzz.mjs CERTDIR CASES.bin MODULE.wasm...
//
// The scenarios and the replay mirror tests/c/fuzz.c exactly (fixed entropy, the case's
// own chunking generator). ABI: a `&Bytes` is an (i32 pointer, i64 length) pair into the
// exported memory above __heap_base; U64 is i64.
import { readFileSync } from "node:fs";
import { basename } from "node:path";

const [dir, casesPath, ...mods] = process.argv.slice(2);
const file = (n) => readFileSync(`${dir}/${n}`);
const ca = file("ca.der"), caP256 = file("ca-p256.der"), cert = file("ed25519.der");
const certByP256 = file("ed25519-by-p256.der"), seed = file("ed25519.seed");
const entC = Buffer.alloc(160), entS = Buffer.alloc(160);
for (let i = 0; i < 160; i++) { entC[i] = (i * 7 + 1) & 255; entS[i] = (i * 13 + 5) & 255; }
// name, client target, client groups, client shares, server groups, P-256 chain
const scenarios = [
  ["client, X25519MLKEM768", 1, 3, 3, 3, 0], ["server, X25519MLKEM768", 0, 3, 3, 3, 0],
  ["client, X25519", 1, 1, 1, 1, 0], ["server, X25519", 0, 1, 1, 1, 0],
  ["client, HelloRetryRequest", 1, 3, 1, 2, 0], ["server, HelloRetryRequest", 0, 3, 1, 2, 0],
  ["client, ECDSA P-256 chain", 1, 3, 3, 3, 1],
];
const ERR = 0xFFFFFFFFFFFFFF00n, FAILED = 8n, CLOSED_RECV = 2n, M64 = (1n << 64n) - 1n;

// the cases
const raw = readFileSync(casesPath);
const cases = [];
for (let o = 0; o < raw.length;) {
  const s = raw.readUInt32LE(o), n = raw.readUInt32LE(o + 4), cseed = raw.readBigUInt64LE(o + 8);
  const p = raw.subarray(o + 16, o + 16 + n);
  const w = raw.subarray(o + 16 + n, o + 16 + n + 48);
  const want = [0, 1, 2, 3, 4, 5].map((i) => w.readBigUInt64LE(8 * i));
  cases.push({ s, p, cseed, want });
  o += 16 + n + 48;
}

// FNV-1a 64 on two 32-bit halves (prime 2^40 + 0x1b3)
function fnv(h, bytes) {
  let lo = Number(h & 0xFFFFFFFFn), hi = Number(h >> 32n);
  for (const b of bytes) {
    lo = (lo ^ b) >>> 0;
    const l = lo * 0x1b3, carry = Math.floor(l / 4294967296);
    const nlo = l >>> 0;
    hi = (hi * 0x1b3 + carry + ((lo << 8) >>> 0)) % 4294967296;
    lo = nlo;
  }
  return (BigInt(hi) << 32n) | BigInt(lo);
}

let bad = 0;
for (const path of mods) {
  const mod = new WebAssembly.Module(readFileSync(path));
  const imports = {};
  for (const imp of WebAssembly.Module.imports(mod)) {
    imports[imp.module] ??= {};
    imports[imp.module][imp.name] = () => { throw new Error(`import ${imp.name} called`); };
  }
  const ex = new WebAssembly.Instance(mod, imports).exports;
  const mem = ex.memory;
  const align = (x) => Math.ceil(x / 16) * 16;
  const SL = Number(ex.tls13_state_size()), WL = Number(ex.tls13_work_size()), KL = Number(ex.tls13_keys_size());
  let p = Math.ceil(Number(ex.__heap_base.value) / 16) * 16;
  const at = {};
  for (const [k, size] of [["st", SL], ["wk", WL], ["ks", KL], ["in", 1 << 18], ["out", 1 << 16], ["app", 8192],
    ["ent", 160], ["name", 16], ["anchor", 4096], ["cert", 4096], ["seed", 32], ["key", 64]]) { at[k] = p; p = align(p + size + 16); }
  const need = Math.ceil(p / 65536) - mem.buffer.byteLength / 65536;
  if (need > 0) mem.grow(need);
  const u8 = () => new Uint8Array(mem.buffer);
  const put = (k, b) => u8().set(b, at[k]);
  put("name", Buffer.from("localhost")); put("seed", seed);
  ex.tls13_server_key(at.key, at.seed);
  // each scenario's fresh target, kept as a snapshot of its three buffers
  const fresh = scenarios.map(([, client, cg, cs, sg, p256]) => {
    let r;
    if (client) {
      put("ent", entC);
      const a = p256 ? caP256 : ca;
      put("anchor", a);
      r = ex.tls13_client_new(at.st, BigInt(SL), at.wk, BigInt(WL), at.ks, at.ent, 160n, at.name, 9n, at.anchor,
        BigInt(a.length), BigInt(cg | cs), BigInt(cs), 0n);
    } else {
      put("ent", entS);
      const c = p256 ? certByP256 : cert;
      put("cert", c);
      r = ex.tls13_server_new(at.st, BigInt(SL), at.wk, BigInt(WL), at.ks, at.ent, 160n, at.cert, BigInt(c.length), at.key,
        BigInt(sg));
    }
    if (r !== 0n) throw new Error(`${path}: cannot make a target (${r})`);
    return [u8().slice(at.st, at.st + SL), u8().slice(at.wk, at.wk + WL), u8().slice(at.ks, at.ks + KL)];
  });
  const status = () => ex.tls13_status(at.st, BigInt(SL), at.wk, BigInt(WL));
  let same = 0, hs = 0;
  const t0 = Date.now();
  for (const c of cases) {
    const [fs, fw, fk] = fresh[c.s];
    u8().set(fs, at.st); u8().set(fw, at.wk); u8().set(fk, at.ks);
    put("in", c.p);
    const n = c.p.length;
    let r = c.cseed | 1n, off = 0, taken = 0n, outN = 0n, outH = 0xcbf29ce484222325n, appN = 0n, appH = 0xcbf29ce484222325n;
    let err = null;
    try {
      for (let guard = 0; guard < 100000; guard++) {
        r ^= (r << 13n) & M64; r ^= r >> 7n; r ^= (r << 17n) & M64;
        let chunk = (r & 7n) === 0n ? n - off : 1 + Number((r >> 8n) % 3000n);
        if (chunk > n - off) chunk = n - off;
        const u = ex.tls13_feed(at.st, BigInt(SL), at.wk, BigInt(WL), at.ks, at.in + off, BigInt(chunk));
        if (u >= ERR) { err = "feed error"; break; }
        off += Number(u); taken += u;
        let moved = u > 0n;
        for (;;) {
          const k = ex.tls13_output(at.st, BigInt(SL), at.wk, BigInt(WL), at.out, 65536n);
          if (k >= ERR) { err = "output error"; break; }
          if (k === 0n) break;
          outN += k; outH = fnv(outH, u8().subarray(at.out, at.out + Number(k))); moved = true;
        }
        for (;;) {
          const k = ex.tls13_read(at.st, BigInt(SL), at.wk, BigInt(WL), at.app, 1n + (r >> 20n) % 5000n);
          if (k >= ERR) { err = "read error"; break; }
          if (k === 0n) break;
          appN += k; appH = fnv(appH, u8().subarray(at.app, at.app + Number(k))); moved = true;
        }
        const s = status();
        if ((s & (FAILED | CLOSED_RECV)) !== 0n) break;
        if (off >= n || !moved) break;
      }
    } catch (e) { err = `trap: ${e.message}`; }
    const got = [status(), taken, outN, outH, appN, appH];
    if (err || got.some((v, i) => v !== c.want[i])) {
      if (bad < 20) console.log(`DIFF ${basename(path)} scenario ${scenarios[c.s][0]}: ${err ?? ""} got ${got.map((v) => v.toString(16))} want ${c.want.map((v) => v.toString(16))}`);
      bad++;
    } else same++;
    if ((got[0] & 1n) !== 0n) hs++;
  }
  console.log(`${basename(path)}: ${same}/${cases.length} cases as native (${hs} completed handshakes), ${((Date.now() - t0) / 1000).toFixed(1)} s`);
}
process.exit(bad ? 1 : 0);
