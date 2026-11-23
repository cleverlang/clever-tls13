/* Known-answer tests of the key schedule's building blocks (tests/unit/unit.clv):
 *   SHA-256 and SHA-512 over secret data (FIPS 180-4 examples), HMAC-SHA256 (RFC 4231),
 *   HKDF (RFC 5869, cases 1-3), and every HKDF-Extract, Derive-Secret, finished-key and
 *   traffic-key step of RFC 8448's traces (tests/vectors/rfc8448-*.txt): each step's
 *   output from its inputs, HkdfLabel's bytes included.
 *
 *   vectors FILE...      exit 1 on any difference
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"

static int bad = 0, checks = 0;

static size_t unhex(const char *h, uint8_t *out, size_t cap) {
  size_t n = 0;
  while (h[0] && h[1] && n < cap) {
    unsigned v;
    if (sscanf(h, "%2x", &v) != 1) break;
    out[n++] = (uint8_t)v;
    h += 2;
  }
  return n;
}

static void expect(const char *what, const uint8_t *got, const uint8_t *want, size_t n) {
  checks++;
  if (memcmp(got, want, n) != 0) {
    bad++;
    printf("FAIL %s\n  got  ", what);
    for (size_t i = 0; i < n; i++) printf("%02x", got[i]);
    printf("\n  want ");
    for (size_t i = 0; i < n; i++) printf("%02x", want[i]);
    printf("\n");
  }
}

static void kat_sha_hmac_hkdf(void) {
  uint8_t out[255], want[255], key[200], msg[200];
  /* FIPS 180-4 examples: "abc" */
  unit_sha256(out, (const uint8_t *)"abc", 3);
  unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", want, 32);
  expect("sha256(abc)", out, want, 32);
  unit_sha512(out, (const uint8_t *)"a", 1, (const uint8_t *)"bc", 2);
  unhex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", want, 64);
  expect("sha512(a, bc)", out, want, 64);
  /* 112 bytes: the padding needs a second block */
  const char *m112 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
  unit_sha512(out, (const uint8_t *)m112, 112, (const uint8_t *)"", 0);
  unhex("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909", want, 64);
  expect("sha512(112 bytes)", out, want, 64);
  const char *m56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  unit_sha256(out, (const uint8_t *)m56, 56);
  unhex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", want, 32);
  expect("sha256(56 bytes)", out, want, 32);

  /* RFC 4231 */
  struct { const char *key, *msg, *mac; } h[] = {
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "4869205468657265", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
    {"4a656665", "7768617420646f2079612077616e7420666f72206e6f7468696e673f", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
    {"0102030405060708090a0b0c0d0e0f10111213141516171819", "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
  };
  for (int i = 0; i < 4; i++) {
    size_t kn = unhex(h[i].key, key, sizeof key), mn = unhex(h[i].msg, msg, sizeof msg);
    unit_hmac(out, key, kn, msg, mn);
    unhex(h[i].mac, want, 32);
    char what[32]; snprintf(what, sizeof what, "RFC 4231 case %d", i + 1);
    expect(what, out, want, 32);
  }
  /* cases 6 and 7: a 131-byte key, hashed first */
  memset(key, 0xaa, 131);
  const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
  unit_hmac(out, key, 131, (const uint8_t *)m6, strlen(m6));
  unhex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", want, 32);
  expect("RFC 4231 case 6", out, want, 32);
  const char *m7 = "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
  unit_hmac(out, key, 131, (const uint8_t *)m7, strlen(m7));
  unhex("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", want, 32);
  expect("RFC 4231 case 7", out, want, 32);

  /* RFC 5869 */
  struct { const char *ikm, *salt, *info, *prk, *okm; } k[] = {
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9",
     "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
     "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
     "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
     "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
     "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"},
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
     "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
     "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
  };
  for (int i = 0; i < 3; i++) {
    uint8_t ikm[100], salt[100], info[100], prk[32];
    size_t in = unhex(k[i].ikm, ikm, 100), sn = unhex(k[i].salt, salt, 100), fn = unhex(k[i].info, info, 100);
    unit_hkdf_extract(prk, salt, sn, ikm, in);
    unhex(k[i].prk, want, 32);
    char what[48]; snprintf(what, sizeof what, "RFC 5869 case %d PRK", i + 1);
    expect(what, prk, want, 32);
    size_t on = unhex(k[i].okm, want, 255);
    checks++;
    if (!unit_hkdf_expand(out, on, prk, 32, info, fn)) { bad++; printf("FAIL RFC 5869 case %d: expand refused\n", i + 1); }
    snprintf(what, sizeof what, "RFC 5869 case %d OKM", i + 1);
    expect(what, out, want, on);
  }
}

/* one RFC 8448 step: its fields by name */
typedef struct { char name[32]; uint8_t v[2048]; size_t n; } field_t;
static field_t F[16];
static int nf;
static field_t *get(const char *name) {
  for (int i = 0; i < nf; i++) if (!strcmp(F[i].name, name)) return &F[i];
  return NULL;
}

static void rfc8448(const char *path) {
  FILE *f = fopen(path, "r");
  if (!f) { printf("FAIL cannot open %s\n", path); bad++; return; }
  static char line[16384];
  uint8_t out[255];
  int steps = 0;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "step ", 5)) continue;
    char *bar = strstr(line, " | ");
    if (!bar) continue;
    *bar = 0;
    char *title = line + 5;
    nf = 0;
    for (char *t = strtok(bar + 3, " \n"); t && nf < 16; t = strtok(NULL, " \n")) {
      char *eq = strchr(t, '=');
      if (!eq) continue;
      *eq = 0;
      snprintf(F[nf].name, sizeof F[nf].name, "%s", t);
      F[nf].n = unhex(eq + 1, F[nf].v, sizeof F[nf].v);
      nf++;
    }
    char what[256];
    snprintf(what, sizeof what, "%s: %s", path, title);
    field_t *prk = get("PRK"), *hash = get("hash"), *info = get("info"), *exp = get("expanded");
    if (strstr(title, "extract secret")) {
      field_t *salt = get("salt"), *ikm = get("IKM"), *sec = get("secret");
      uint8_t zero[32] = {0}, s[32];
      unit_hkdf_extract(s, salt ? salt->v : zero, salt ? salt->n : 32, ikm->v, ikm->n);
      expect(what, s, sec->v, 32);
      steps++;
    } else if (prk && hash && info && exp) {
      /* derive / finished / resumption: the label from HkdfLabel (after "tls13 ") */
      size_t ll = info->v[2];
      if (ll < 6 || 3 + ll > info->n) { bad++; printf("FAIL %s: bad info\n", what); continue; }
      checks++;
      if (!unit_expand_label(out, exp->n, prk->v, prk->n, info->v + 3 + 6, ll - 6, hash->v, hash->n)) { bad++; printf("FAIL %s: refused\n", what); continue; }
      expect(what, out, exp->v, exp->n);
      steps++;
    } else if (strstr(title, "traffic keys") && prk) {
      field_t *key = get("key_expanded"), *iv = get("iv_expanded");
      if (!key || !iv) continue;
      static const uint8_t K[] = "key", IV[] = "iv";
      unit_expand_label(out, key->n, prk->v, prk->n, K, 3, (const uint8_t *)"", 0);
      expect(what, out, key->v, key->n);
      unit_expand_label(out, iv->n, prk->v, prk->n, IV, 2, (const uint8_t *)"", 0);
      expect(what, out, iv->v, iv->n);
      steps++;
    }
  }
  fclose(f);
  printf("%s: %d key schedule steps\n", path, steps);
}

int main(int argc, char **argv) {
  kat_sha_hmac_hkdf();
  for (int i = 1; i < argc; i++) rfc8448(argv[i]);
  printf("vectors: %d checks, %d failures\n", checks, bad);
  return bad != 0;
}
