// ref KEY IV AAD PT (hex, "-" empty) -> CT TAG with OpenSSL EVP AES-128-GCM
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int unhex(const char *s, unsigned char *o) { if (!strcmp(s, "-")) return 0; int n = strlen(s) / 2; for (int i = 0; i < n; i++) sscanf(s + 2 * i, "%2hhx", o + i); return n; }
int main(int c, char **v) {
  static unsigned char k[16], iv[12], aad[1 << 16], pt[1 << 17], ct[1 << 17], tag[16];
  unhex(v[1], k); unhex(v[2], iv); int na = unhex(v[3], aad), np = unhex(v[4], pt), l;
  EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
  EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), 0, k, iv);
  if (na) EVP_EncryptUpdate(x, 0, &l, aad, na);
  int nc = 0; if (np) { EVP_EncryptUpdate(x, ct, &l, pt, np); nc = l; }
  EVP_EncryptFinal_ex(x, ct + nc, &l);
  EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_GET_TAG, 16, tag);
  for (int i = 0; i < np; i++) printf("%02x", ct[i]); printf(" ");
  for (int i = 0; i < 16; i++) printf("%02x", tag[i]); printf("\n");
  return 0;
}
