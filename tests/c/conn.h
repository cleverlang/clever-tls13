/* A connection of the engine (dist/ or out/tls13.c) with its three buffers, and helpers
 * the C tests, the interop tool and the benchmark share. Header-only. */
#ifndef CLEVER_TLS13_CONN_H
#define CLEVER_TLS13_CONN_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tls13.h"

#define TLS13_ERR ((uint64_t)0xFFFFFFFFFFFFFF00ull)
#define ST_HS_DONE 1u
#define ST_CLOSED_RECV 2u
#define ST_CLOSED_SENT 4u
#define ST_FAILED 8u
#define ST_HRR 16u
#define ST_APP_WAITING 32u

typedef struct {
  uint8_t *st, *wk, *ks;
  uint64_t sl, wl;
} conn;

static inline void conn_alloc(conn *c) {
  c->sl = tls13_state_size();
  c->wl = tls13_work_size();
  c->st = calloc(1, c->sl);
  c->wk = calloc(1, c->wl);
  c->ks = calloc(1, tls13_keys_size());
  if (!c->st || !c->wk || !c->ks) { fprintf(stderr, "out of memory\n"); exit(2); }
}

static inline void conn_free(conn *c) { free(c->st); free(c->wk); free(c->ks); }

static inline uint64_t conn_status(const conn *c) { return tls13_status(c->st, c->sl, c->wk, c->wl); }
static inline uint64_t conn_feed(conn *c, const uint8_t *p, uint64_t n) { return tls13_feed(c->st, c->sl, c->wk, c->wl, c->ks, p, n); }
static inline uint64_t conn_output(conn *c, uint8_t *p, uint64_t n) { return tls13_output(c->st, c->sl, c->wk, c->wl, p, n); }
static inline uint64_t conn_read(conn *c, uint8_t *p, uint64_t n) { return tls13_read(c->st, c->sl, c->wk, c->wl, p, n); }
static inline uint64_t conn_write(conn *c, const uint8_t *p, uint64_t n) { return tls13_write(c->st, c->sl, c->wk, c->wl, c->ks, p, n); }
static inline uint64_t conn_key_update(conn *c, uint64_t req) { return tls13_key_update(c->st, c->sl, c->wk, c->wl, c->ks, req); }
static inline uint64_t conn_close(conn *c) { return tls13_close(c->st, c->sl, c->wk, c->wl, c->ks); }

/* the alert in a status: sent (0..255) or received (256 + description), 0 when none
 * (close_notify is not recorded) */
static inline unsigned status_alert(uint64_t s) { return (unsigned)((s >> 8) & 0x1FF); }
static inline unsigned status_group(uint64_t s) { return (unsigned)((s >> 24) & 0xFFFF); }

static uint8_t *read_file(const char *path, size_t *n) {
  FILE *f = fopen(path, "rb");
  if (!f) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
  fseek(f, 0, SEEK_END);
  long len = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *p = malloc(len > 0 ? (size_t)len : 1);
  if (!p || fread(p, 1, (size_t)len, f) != (size_t)len) { fprintf(stderr, "cannot read %s\n", path); exit(2); }
  fclose(f);
  *n = (size_t)len;
  return p;
}

#endif
