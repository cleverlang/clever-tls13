// The engine in WebAssembly: `clever wasm --direct` against the LLVM route (`clever wasm`),
// the same exports, in Node. Workloads as bench/c/bench.c: a complete handshake in memory
// (X25519 and X25519MLKEM768, Ed25519 certificate) and records of 64 B, 1 KiB, 16 KiB and
// 1 MiB from client to server. Every result is checked first (handshake done, bytes read =
// bytes written); then ROUNDS rounds, the modules alternating, each running back to back
// for about MS milliseconds. Figures are medians over rounds; the ratio is the median of
// LLVM time / direct time (above 1: --direct faster).
//
//   node bench/wasm/bench.mjs DIRECT.wasm LLVM.wasm CERTDIR ROUNDS MS
import { readFileSync } from "node:fs";
import { randomFillSync } from "node:crypto";
import { performance } from "node:perf_hooks";

const [directPath, llvmPath, dir, roundsArg, msArg] = process.argv.slice(2);
const rounds = Number(roundsArg ?? 15), ms = Number(msArg ?? 150);
const file = (n) => readFileSync(`${dir}/${n}`);
const ca = file("ca.der"), cert = file("ed25519.der"), seed = file("ed25519.seed");
const ERR = 0xFFFFFFFFFFFFFF00n;

function load(path) {
  const mod = new WebAssembly.Module(readFileSync(path));
  const imports = {};
  for (const imp of WebAssembly.Module.imports(mod)) {
    imports[imp.module] ??= {};
    imports[imp.module][imp.name] = () => { throw new Error(`import ${imp.name} called`); };
  }
  const ex = new WebAssembly.Instance(mod, imports).exports;
  const mem = ex.memory;
  const SL = BigInt(ex.tls13_state_size()), WL = BigInt(ex.tls13_work_size()), KL = Number(ex.tls13_keys_size());
  const align = (x) => Math.ceil(x / 16) * 16;
  let p = Math.ceil(Number(ex.__heap_base.value) / 16) * 16;
  const at = {};
  for (const [k, size] of [["cst", SL], ["cwk", WL], ["cks", KL], ["sst", SL], ["swk", WL], ["sks", KL],
    ["xfer", 1 << 17], ["msg", 1 << 20], ["out", 1 << 20], ["ent", 320], ["name", 16], ["ca", 4096], ["cert", 4096],
    ["seed", 32], ["key", 64]]) { at[k] = p; p = align(p + Number(size) + 16); }
  const need = Math.ceil(p / 65536) - mem.buffer.byteLength / 65536;
  if (need > 0) mem.grow(need);
  const u8 = () => new Uint8Array(mem.buffer);
  u8().set(Buffer.from("localhost"), at.name); u8().set(ca, at.ca); u8().set(cert, at.cert); u8().set(seed, at.seed);
  ex.tls13_server_key(at.key, at.seed);

  const msg = randomFillSync(Buffer.alloc(1 << 20));
  u8().set(msg, at.msg);
  const C = [at.cst, SL, at.cwk, WL], S = [at.sst, SL, at.swk, WL];
  const status = (c) => ex.tls13_status(...c);
  // a's output to b; b's application data read into out (got counts it)
  function move(a, aks, b, bks, read) {
    let moved = false;
    for (;;) {
      const n = ex.tls13_output(...a, at.xfer, BigInt(1 << 17));
      if (n === 0n || n >= ERR) return moved;
      moved = true;
      for (let off = 0n; off < n;) {
        const u = ex.tls13_feed(...b, bks, at.xfer + Number(off), n - off);
        if (u >= ERR) throw new Error("feed");
        off += u;
        if (read) {
          for (;;) {
            const k = ex.tls13_read(...b, at.out + read.got, BigInt(read.cap - read.got));
            if (k === 0n || k >= ERR) break;
            read.got += Number(k);
          }
        }
      }
    }
  }
  function handshake(groups) {
    randomFillSync(u8().subarray(at.ent, at.ent + 320));
    if (ex.tls13_server_new(...S, at.sks, at.ent + 160, 160n, at.cert, BigInt(cert.length), at.key, groups) !== 0n) throw new Error("server_new");
    if (ex.tls13_client_new(...C, at.cks, at.ent, 160n, at.name, 9n, at.ca, BigInt(ca.length), groups, groups, 0n) !== 0n) throw new Error("client_new");
    for (let i = 0; i < 8; i++) {
      const a = move(C, at.cks, S, at.sks, null), b = move(S, at.sks, C, at.cks, null);
      if (!a && !b) break;
    }
    return (status(C) & status(S) & 1n) === 1n;
  }
  function records(n) {
    const read = { got: 0, cap: n };
    let sent = 0n;
    while (read.got < n) {
      if (sent < BigInt(n)) sent += ex.tls13_write(...C, at.cks, at.msg + Number(sent), BigInt(n) - sent);
      move(C, at.cks, S, at.sks, read);
    }
    return Buffer.compare(Buffer.from(u8().subarray(at.out, at.out + n)), msg.subarray(0, n)) === 0;
  }
  return { handshake, records };
}

const direct = load(directPath), llvm = load(llvmPath);
const median = (v) => { const s = [...v].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };

function bench(what, unit, scale, fns) {
  for (const f of fns) if (!f()) { console.log(`${what}: FAILED (check)`); return; }
  const per = [[], []], ratio = [];
  for (let rd = 0; rd < rounds; rd++) {
    const t = [0, 0];
    for (let s = 0; s < 2; s++) {
      const i = (s + rd) % 2;
      let calls = 0;
      const t0 = performance.now();
      let t1;
      do { fns[i](); calls++; t1 = performance.now(); } while (t1 - t0 < ms);
      t[i] = (t1 - t0) / calls;
    }
    per[0].push(t[0]); per[1].push(t[1]); ratio.push(t[1] / t[0]);
  }
  const fig = (x) => scale(median(x));
  const r = median(ratio);
  console.log(`${what.padEnd(28)} direct ${fig(per[0]).toFixed(1).padStart(9)}  llvm ${fig(per[1]).toFixed(1).padStart(9)} ${unit} | llvm/direct ${r.toFixed(3)}`);
}

const us = (msPer) => msPer * 1000;
bench("handshake X25519", "us", us, [() => direct.handshake(1n), () => llvm.handshake(1n)]);
bench("handshake X25519MLKEM768", "us", us, [() => direct.handshake(2n), () => llvm.handshake(2n)]);
direct.handshake(2n); llvm.handshake(2n);   // the records pair: the last handshake's connections
for (const n of [64, 1024, 16384, 1 << 20]) {
  const mbs = (msPer) => n / (msPer / 1000) / 1e6;
  bench(`records ${n} B`, "MB/s", mbs, [() => direct.records(n), () => llvm.records(n)]);
}
