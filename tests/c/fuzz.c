/* Adversarial and mutation fuzzing of the engine, client and server.
 *
 * Every scenario is a target (a client or a server at the start of its handshake, made with
 * fixed entropy) and the bytes its peer really sent in a recorded in-memory run (the
 * handshake, application data both ways, KeyUpdate asking for an answer, close_notify).
 * A case mutates that stream (bit flips, interesting bytes, 16/24-bit length fields,
 * truncation, insertion, deletion, duplication, swapped ranges, a record's type or length,
 * an extra random record, a record split in two) and feeds it in random chunk sizes,
 * draining the output and reading application data in between. Checked on every case:
 *   - no crash, no sanitizer report (build with -fsanitize=address,undefined);
 *   - no call returns an error on a live connection;
 *   - authentication: a target that completes its handshake was given exactly the
 *     handshake records of the run (legacy record versions and ChangeCipherSpec records
 *     aside, both of which TLS 1.3 ignores), and every application byte it read is a
 *     byte the peer sent.
 *
 *   fuzz [-n CASES] [-s SEED] CERTDIR             run CASES cases (default 10000)
 *   fuzz -d N -s SEED CERTDIR OUT.bin              write N cases with their outcome, for
 *                                                  the wasm replay (tests/wasm/fuzz.mjs)
 *
 * A case's outcome (status, bytes taken, bytes and FNV-1a hash of the output and of the
 * application data) depends only on the case, so the wasm modules must reproduce it.
 */
#include "conn.h"

static uint64_t rng;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static uint64_t below(uint64_t n) { return n ? rnd() % n : 0; }

static uint8_t *ca, *ca_p256, *srv_cert, *srv_by_p256, *seed;
static size_t ca_n, ca_p256_n, srv_n, srv_by_p256_n, seed_n;
static uint8_t skey[64];

/* ---- scenarios ---- */

enum { MAXS = 1 << 17 };
typedef struct {
  const char *name;
  int client;                   /* the target is the client */
  unsigned cgroups, cshares, sgroups;
  int p256_chain;
  uint8_t stream[MAXS];         /* what the peer sent */
  size_t n;
  size_t hs_records;            /* records (CCS aside) of the stream that are the handshake */
  uint8_t sent_app[4096];       /* application data the peer wrote */
  size_t sent_n;
} scenario;

static uint8_t ent_c[160], ent_s[160];

static void make_target(const scenario *sc, conn *t) {
  uint64_t r;
  if (sc->client)
    r = tls13_client_new(t->st, t->sl, t->wk, t->wl, t->ks, ent_c, 160, (const uint8_t *)"localhost", 9,
                         sc->p256_chain ? ca_p256 : ca, sc->p256_chain ? ca_p256_n : ca_n,
                         sc->cgroups | sc->cshares, sc->cshares, 0);
  else
    r = tls13_server_new(t->st, t->sl, t->wk, t->wl, t->ks, ent_s, 160, sc->p256_chain ? srv_by_p256 : srv_cert,
                         sc->p256_chain ? srv_by_p256_n : srv_n, skey, sc->sgroups);
  if (r) { fprintf(stderr, "fuzz: cannot make the target of %s\n", sc->name); exit(2); }
}

/* moves a's output to b (and records it when rec is set) until neither moves */
static void shuttle(conn *a, conn *b, scenario *rec_into, int a_is_peer) {
  uint8_t buf[1 << 16];
  for (int k = 0; k < 1000; k++) {
    uint64_t n = conn_output(a, buf, sizeof buf);
    if (n == 0 || n >= TLS13_ERR) break;
    if (a_is_peer && rec_into) { memcpy(rec_into->stream + rec_into->n, buf, n); rec_into->n += n; }
    for (uint64_t off = 0; off < n;) {
      uint64_t u = conn_feed(b, buf + off, n - off);
      if (u >= TLS13_ERR) return;
      off += u;
      uint8_t tmp[20000];
      if (!u && !conn_read(b, tmp, sizeof tmp)) break;
      while (conn_read(b, tmp, sizeof tmp)) {}
    }
  }
}

static size_t count_records(const uint8_t *p, size_t n) {
  size_t k = 0;
  for (size_t i = 0; i + 5 <= n;) {
    size_t l = (size_t)p[i + 3] << 8 | p[i + 4];
    if (p[i] != 20) k++;
    i += 5 + l;
  }
  return k;
}

static void record(scenario *sc) {
  conn c, s;
  conn_alloc(&c); conn_alloc(&s);
  scenario tmp = *sc;
  /* the peer of the target: the other side, with the same fixed entropy */
  tmp.client = 0; make_target(&tmp, &s);
  tmp.client = 1; make_target(&tmp, &c);
  conn *peer = sc->client ? &s : &c, *tgt = sc->client ? &c : &s;
  sc->n = 0;
  for (int i = 0; i < 20; i++) { shuttle(&c, &s, sc, !sc->client); shuttle(&s, &c, sc, sc->client); }
  if (!(conn_status(&c) & conn_status(&s) & ST_HS_DONE)) { fprintf(stderr, "fuzz: %s: no handshake\n", sc->name); exit(2); }
  sc->hs_records = count_records(sc->stream, sc->n);
  /* application data, a KeyUpdate asking for one back, more data, close_notify */
  const char *m1 = "application data before the key update", *m2 = "and after it";
  sc->sent_n = 0;
  memcpy(sc->sent_app, m1, strlen(m1)); sc->sent_n += strlen(m1);
  conn_write(peer, (const uint8_t *)m1, strlen(m1));
  conn_key_update(peer, 1);
  memcpy(sc->sent_app + sc->sent_n, m2, strlen(m2)); sc->sent_n += strlen(m2);
  conn_write(peer, (const uint8_t *)m2, strlen(m2));
  conn_close(peer);
  shuttle(peer, tgt, sc, 1);
  conn_free(&c); conn_free(&s);
}

/* ---- the semantic view: records with CCS dropped, legacy versions ignored, adjacent
 * plaintext handshake records merged ---- */

typedef struct { uint8_t type; const uint8_t *p; size_t n; } rec;

static size_t view(const uint8_t *p, size_t n, rec *out, size_t max, uint8_t *merge_buf) {
  size_t k = 0, mb = 0;
  int prev_plain_hs = 0;
  for (size_t i = 0; i + 5 <= n && k < max;) {
    size_t l = (size_t)p[i + 3] << 8 | p[i + 4];
    if (i + 5 + l > n) { out[k++] = (rec){255, p + i, n - i}; break; }
    uint8_t t = p[i];
    if (t == 20) { i += 5 + l; continue; }
    int plain_hs = t == 22;
    if (plain_hs && prev_plain_hs && k > 0) {
      /* merge into the previous item, which already lives in merge_buf */
      memcpy(merge_buf + mb, p + i + 5, l); mb += l;
      out[k - 1].n += l;
    } else if (plain_hs) {
      memcpy(merge_buf + mb, p + i + 5, l);
      out[k++] = (rec){t, merge_buf + mb, l};
      mb += l;
    } else {
      out[k++] = (rec){t, p + i + 5, l};
    }
    prev_plain_hs = plain_hs;
    i += 5 + l;
  }
  return k;
}

/* ---- mutation ---- */

static size_t record_start(const uint8_t *p, size_t n, size_t which) {
  size_t i = 0;
  for (size_t k = 0; i + 5 <= n; k++) {
    if (k == which) return i;
    i += 5 + ((size_t)p[i + 3] << 8 | p[i + 4]);
  }
  return n;
}

static size_t mutate(uint8_t *p, size_t n, size_t cap) {
  static const uint8_t interesting[] = {0, 1, 0x7f, 0x80, 0xff, 20, 21, 22, 23, 0x03, 0x04, 0x13, 0x11, 0xec, 0x1d};
  int rounds = 1 + (int)below(4);
  for (int r = 0; r < rounds; r++) {
    switch (below(13)) {
    case 0: case 1: /* bit flips */
      for (int k = 1 + (int)below(8); k > 0 && n; k--) p[below(n)] ^= (uint8_t)(1u << below(8));
      break;
    case 2: /* an interesting byte */
      if (n) p[below(n)] = interesting[below(sizeof interesting)];
      break;
    case 3: { /* a 16- or 24-bit length field */
      if (n < 3) break;
      size_t at = below(n - 2);
      uint32_t v = below(4) == 0 ? (uint32_t)rnd() : (uint32_t)(((at < n ? p[at] : 0) << 8 | p[at + 1]) + (int)below(9) - 4);
      p[at] = (uint8_t)(v >> 8); p[at + 1] = (uint8_t)v;
      if (below(3) == 0) { p[at] = (uint8_t)(v >> 16); p[at + 1] = (uint8_t)(v >> 8); p[at + 2] = (uint8_t)v; }
      break;
    }
    case 4: /* truncation */
      n = below(n + 1);
      break;
    case 5: { /* insertion */
      size_t at = below(n + 1), k = 1 + below(64);
      if (n + k > cap) break;
      memmove(p + at + k, p + at, n - at);
      for (size_t i = 0; i < k; i++) p[at + i] = (uint8_t)rnd();
      n += k;
      break;
    }
    case 6: { /* deletion */
      if (!n) break;
      size_t at = below(n), k = 1 + below(n - at < 64 ? n - at : 64);
      memmove(p + at, p + at + k, n - at - k);
      n -= k;
      break;
    }
    case 7: { /* duplication */
      if (!n) break;
      size_t at = below(n), k = 1 + below(n - at < 2000 ? n - at : 2000);
      if (n + k > cap) break;
      memmove(p + at + k, p + at, n - at);
      n += k;
      break;
    }
    case 8: { /* swap two ranges of equal length */
      if (n < 4) break;
      size_t k = 1 + below(n / 4), a = below(n - k), b = below(n - k);
      if ((a < b && a + k > b) || (b < a && b + k > a)) break;
      for (size_t i = 0; i < k; i++) { uint8_t t = p[a + i]; p[a + i] = p[b + i]; p[b + i] = t; }
      break;
    }
    case 9: { /* a record's type */
      size_t at = record_start(p, n, below(12));
      if (at < n) p[at] = interesting[below(sizeof interesting)];
      break;
    }
    case 10: { /* a record's length */
      size_t at = record_start(p, n, below(12));
      if (at + 5 > n) break;
      uint32_t l = (uint32_t)p[at + 3] << 8 | p[at + 4];
      l = below(3) == 0 ? (uint32_t)below(0x10000) : l + (uint32_t)below(33) - 16;
      p[at + 3] = (uint8_t)(l >> 8); p[at + 4] = (uint8_t)l;
      break;
    }
    case 11: { /* an extra record of random contents */
      size_t at = record_start(p, n, below(12)), l = below(300);
      if (n + 5 + l > cap) break;
      memmove(p + at + 5 + l, p + at, n - at);
      p[at] = (uint8_t)(20 + below(4)); p[at + 1] = 3; p[at + 2] = 3;
      p[at + 3] = (uint8_t)(l >> 8); p[at + 4] = (uint8_t)l;
      for (size_t i = 0; i < l; i++) p[at + 5 + i] = (uint8_t)rnd();
      n += 5 + l;
      break;
    }
    default: { /* a record split in two (same type) */
      size_t at = record_start(p, n, below(12));
      if (at + 5 > n || n + 5 > cap) break;
      size_t l = (size_t)p[at + 3] << 8 | p[at + 4];
      if (l < 2 || at + 5 + l > n) break;
      size_t first = 1 + below(l - 1);
      memmove(p + at + 5 + first + 5, p + at + 5 + first, n - at - 5 - first);
      memcpy(p + at + 5 + first, p + at, 3);
      p[at + 5 + first + 3] = (uint8_t)((l - first) >> 8); p[at + 5 + first + 4] = (uint8_t)(l - first);
      p[at + 3] = (uint8_t)(first >> 8); p[at + 4] = (uint8_t)first;
      n += 5;
      break;
    }
    }
  }
  return n;
}

/* ---- one case ---- */

typedef struct { uint64_t status, taken, out_n, out_h, app_n, app_h; } outcome;

static uint64_t fnv(uint64_t h, const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ull; }
  return h;
}

static int failures;

/* feeds p[0, n) in chunks drawn from the case's own generator (seeded by cseed) */
static outcome run_case(conn *t, const uint8_t *p, size_t n, uint64_t cseed, uint8_t *app, size_t appcap) {
  outcome o = {0, 0, 0, 0xcbf29ce484222325ull, 0, 0xcbf29ce484222325ull};
  uint64_t r = cseed | 1;
  uint8_t buf[1 << 16];
  size_t off = 0;
  for (int guard = 0; guard < 100000; guard++) {
    r ^= r << 13; r ^= r >> 7; r ^= r << 17;
    size_t chunk = (r & 7) == 0 ? n - off : 1 + (size_t)(r >> 8) % 3000;
    if (chunk > n - off) chunk = n - off;
    uint64_t u = conn_feed(t, p + off, chunk);
    if (u >= TLS13_ERR) { fprintf(stderr, "FAIL feed returned an error\n"); failures++; break; }
    off += u;
    o.taken += u;
    int moved = u > 0;
    for (;;) {
      uint64_t k = conn_output(t, buf, sizeof buf);
      if (k >= TLS13_ERR) { fprintf(stderr, "FAIL output returned an error\n"); failures++; break; }
      if (!k) break;
      o.out_n += k; o.out_h = fnv(o.out_h, buf, k); moved = 1;
    }
    for (;;) {
      uint64_t k = conn_read(t, buf, 1 + (r >> 20) % 5000);
      if (k >= TLS13_ERR) { fprintf(stderr, "FAIL read returned an error\n"); failures++; break; }
      if (!k) break;
      if (o.app_n + k <= appcap) memcpy(app + o.app_n, buf, k);
      o.app_n += k; o.app_h = fnv(o.app_h, buf, k); moved = 1;
    }
    uint64_t s = conn_status(t);
    if (s & (ST_FAILED | ST_CLOSED_RECV)) break;
    if (off >= n || !moved) break;
  }
  o.status = conn_status(t);
  return o;
}

static int check_case(const scenario *sc, const uint8_t *p, size_t n, const outcome *o, const uint8_t *app, int quiet) {
  static rec a[256], b[256];
  static uint8_t ma[MAXS], mb[MAXS];
  int bad = 0;
  if ((o->status & ST_HS_DONE)) {
    /* the handshake's records of the run (the first hs_records that are not CCS), in the
     * semantic view, must open the case's stream */
    size_t i = 0, k = 0;
    while (i + 5 <= sc->n && k < sc->hs_records) {
      size_t l = (size_t)sc->stream[i + 3] << 8 | sc->stream[i + 4];
      if (sc->stream[i] != 20) k++;
      i += 5 + l;
    }
    size_t need = view(sc->stream, i, a, 256, ma), kb = view(p, n, b, 256, mb);
    if (kb < need) bad = 1;
    for (size_t j = 0; j < need && !bad; j++)
      if (a[j].type != b[j].type || a[j].n != b[j].n || memcmp(a[j].p, b[j].p, a[j].n) != 0) bad = 1;
    if (bad && !quiet) fprintf(stderr, "FAIL %s: handshake completed on altered handshake records\n", sc->name);
  }
  /* application data read: a prefix of what the peer sent */
  if (o->app_n > sc->sent_n || (o->app_n && memcmp(app, sc->sent_app, o->app_n) != 0)) {
    if (!quiet) fprintf(stderr, "FAIL %s: application data not sent by the peer (%llu bytes)\n", sc->name, (unsigned long long)o->app_n);
    bad = 1;
  }
  return bad;
}

int main(int argc, char **argv) {
  long cases = 10000, dump = -1;
  uint64_t seed0 = 1;
  const char *dir = NULL, *dump_path = NULL;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-n") && i + 1 < argc) cases = atol(argv[++i]);
    else if (!strcmp(argv[i], "-s") && i + 1 < argc) seed0 = strtoull(argv[++i], NULL, 10);
    else if (!strcmp(argv[i], "-d") && i + 1 < argc) dump = atol(argv[++i]);
    else if (!dir) dir = argv[i];
    else dump_path = argv[i];
  }
  if (!dir || (dump >= 0 && !dump_path)) { fprintf(stderr, "usage: fuzz [-n CASES] [-s SEED] CERTDIR | fuzz -d N -s SEED CERTDIR OUT.bin\n"); return 2; }
  char path[1024];
  snprintf(path, sizeof path, "%s/ca.der", dir); ca = read_file(path, &ca_n);
  snprintf(path, sizeof path, "%s/ca-p256.der", dir); ca_p256 = read_file(path, &ca_p256_n);
  snprintf(path, sizeof path, "%s/ed25519.der", dir); srv_cert = read_file(path, &srv_n);
  snprintf(path, sizeof path, "%s/ed25519-by-p256.der", dir); srv_by_p256 = read_file(path, &srv_by_p256_n);
  snprintf(path, sizeof path, "%s/ed25519.seed", dir); seed = read_file(path, &seed_n);
  tls13_server_key(skey, seed);
  for (int i = 0; i < 160; i++) { ent_c[i] = (uint8_t)(i * 7 + 1); ent_s[i] = (uint8_t)(i * 13 + 5); }

  static scenario sc[] = {
    {"client, X25519MLKEM768", 1, 3, 3, 3, 0},
    {"server, X25519MLKEM768", 0, 3, 3, 3, 0},
    {"client, X25519", 1, 1, 1, 1, 0},
    {"server, X25519", 0, 1, 1, 1, 0},
    {"client, HelloRetryRequest", 1, 3, 1, 2, 0},
    {"server, HelloRetryRequest", 0, 3, 1, 2, 0},
    {"client, ECDSA P-256 chain", 1, 3, 3, 3, 1},
  };
  const int ns = (int)(sizeof sc / sizeof *sc);
  for (int i = 0; i < ns; i++) record(&sc[i]);

  /* each scenario's fresh target, kept as a snapshot */
  static conn fresh[16], t;
  conn_alloc(&t);
  uint64_t ksz = tls13_keys_size();
  for (int i = 0; i < ns; i++) { conn_alloc(&fresh[i]); make_target(&sc[i], &fresh[i]); }

  /* the checker's own test: every unmutated stream completes and passes; the same outcome
   * against an original with one handshake byte changed (or one application byte) fails */
  {
    static uint8_t q[MAXS], ap[8192];
    for (int i = 0; i < ns; i++) {
      memcpy(t.st, fresh[i].st, t.sl); memcpy(t.wk, fresh[i].wk, t.wl); memcpy(t.ks, fresh[i].ks, ksz);
      outcome o = run_case(&t, sc[i].stream, sc[i].n, 12345, ap, sizeof ap);
      int ok = (o.status & ST_HS_DONE) && !(o.status & ST_FAILED) && o.app_n == sc[i].sent_n &&
               !check_case(&sc[i], sc[i].stream, sc[i].n, &o, ap, 0);
      memcpy(q, sc[i].stream, sc[i].n);
      scenario *alt = malloc(sizeof *alt);
      *alt = sc[i];
      alt->stream[5 + 10] ^= 1;                      /* inside the first handshake record */
      ok = ok && check_case(alt, q, sc[i].n, &o, ap, 1);
      *alt = sc[i];
      alt->sent_app[3] ^= 1;
      ok = ok && check_case(alt, q, sc[i].n, &o, ap, 1);
      free(alt);
      if (!ok) { fprintf(stderr, "FAIL the checker's self-test on %s (status %llx)\n", sc[i].name, (unsigned long long)o.status); return 1; }
    }
  }

  FILE *df = NULL;
  if (dump >= 0) {
    df = fopen(dump_path, "wb");
    if (!df) { perror(dump_path); return 2; }
    cases = dump;
  }
  rng = seed0 * 0x9e3779b97f4a7c15ull + 1;
  static uint8_t p[MAXS + 8192], app[8192];
  long done[16] = {0}, hs_done[16] = {0}, bad_total = 0;
  for (long c = 0; c < cases; c++) {
    int s = (int)below((uint64_t)ns);
    memcpy(p, sc[s].stream, sc[s].n);
    size_t n = sc[s].n;
    if (c % 50 != 0) n = mutate(p, n, sizeof p);   /* one case in 50 unmutated (re-chunked only) */
    uint64_t cseed = rnd();
    memcpy(t.st, fresh[s].st, t.sl); memcpy(t.wk, fresh[s].wk, t.wl); memcpy(t.ks, fresh[s].ks, ksz);
    outcome o = run_case(&t, p, n, cseed, app, sizeof app);
    if (check_case(&sc[s], p, n, &o, app, 0)) {
      bad_total++;
      fprintf(stderr, "  case %ld (seed %llu), scenario %d, %zu bytes, status %llx\n", c, (unsigned long long)seed0, s, n,
              (unsigned long long)o.status);
    }
    done[s]++;
    if (o.status & ST_HS_DONE) hs_done[s]++;
    if (df) {
      uint32_t hdr[2] = {(uint32_t)s, (uint32_t)n};
      fwrite(hdr, 4, 2, df); fwrite(&cseed, 8, 1, df); fwrite(p, 1, n, df);
      fwrite(&o, sizeof o, 1, df);
    }
  }
  if (df) fclose(df);
  for (int i = 0; i < ns; i++)
    printf("  %-28s %7ld cases, handshake completed in %ld\n", sc[i].name, done[i], hs_done[i]);
  printf("fuzz: %ld cases (seed %llu), %ld failures\n", cases, (unsigned long long)seed0, bad_total + failures);
  return (bad_total + failures) != 0;
}
