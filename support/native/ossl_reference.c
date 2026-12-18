
/* Independent reference from the cryptographic library installed on the board (OpenSSL).
 * vectors <n>   key agreement on the 256-bit curve of GOST R 34.10-2012 computed by the library's generic curve
 *               arithmetic from explicit parameters: lines "ecdh <scalar> <point> <x of the product>", little-endian
 * cost <n>      processor cycles of the library's own key encapsulation mechanisms and key agreements */
#define _GNU_SOURCE
#include <inttypes.h>
#include <linux/perf_event.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed: %s line %d\n", #x, __LINE__); exit(1); } } while (0)
static int perf_fd = -1;
static void cycles_open(void) {
  struct perf_event_attr pe;
  memset(&pe, 0, sizeof pe); pe.type = PERF_TYPE_HARDWARE; pe.size = sizeof pe; pe.config = PERF_COUNT_HW_CPU_CYCLES; pe.exclude_kernel = 1; pe.exclude_hv = 1;
  perf_fd = (int)syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0);
  CHECK(perf_fd >= 0);
}
static uint64_t cycles(void) { uint64_t v; CHECK(read(perf_fd, &v, 8) == 8); return v; }
static int cmp_u64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
#define COST(label, ...) do { for (int i_ = 0; i_ < iterations + 100; i_++) { uint64_t a_ = cycles(); __VA_ARGS__; uint64_t b_ = cycles(); if (i_ >= 100) c[i_ - 100] = b_ - a_; } \
  double sum_ = 0; for (int i_ = 0; i_ < iterations; i_++) sum_ += (double)c[i_]; \
  qsort(c, (size_t)iterations, 8, cmp_u64); printf("\"%s\",%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%.1f\n", label, iterations, c[iterations / 2], c[iterations / 4], c[3 * iterations / 4], sum_ / iterations); } while (0)

/* the curve from explicit parameters: the library has no built-in entry for it */
static EC_GROUP *gost_curve(BN_CTX *ctx, BIGNUM **order) {
  BIGNUM *p = NULL, *a = NULL, *b = NULL, *gx = NULL, *gy = NULL, *q = NULL;
  CHECK(BN_hex2bn(&p, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97"));
  CHECK(BN_hex2bn(&a, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94"));
  CHECK(BN_hex2bn(&b, "A6"));
  CHECK(BN_hex2bn(&gx, "1"));
  CHECK(BN_hex2bn(&gy, "8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14"));
  CHECK(BN_hex2bn(&q, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893"));
  EC_GROUP *group = EC_GROUP_new_curve_GFp(p, a, b, ctx);
  CHECK(group != NULL);
  EC_POINT *g = EC_POINT_new(group);
  CHECK(g && EC_POINT_set_affine_coordinates(group, g, gx, gy, ctx) && EC_GROUP_set_generator(group, g, q, BN_value_one()));
  CHECK(EC_GROUP_check(group, ctx));
  *order = q;
  return group;
}
static void print_le(const BIGNUM *v) { unsigned char buf[32]; CHECK(BN_bn2lebinpad(v, buf, 32) == 32); for (int i = 0; i < 32; i++) printf("%02x", buf[i]); }

static void kem_cost(const char *name, const char *label, int iterations, uint64_t *c) {
  static unsigned char ct[4096], ss[128], ss2[128];
  char text[160];
  size_t ctlen = sizeof ct, sslen = sizeof ss, ss2len = sizeof ss2;
  EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, name);
  CHECK(key != NULL);
  EVP_PKEY_CTX *enc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL), *dec = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
  CHECK(enc && dec && EVP_PKEY_encapsulate_init(enc, NULL) > 0 && EVP_PKEY_decapsulate_init(dec, NULL) > 0);
  CHECK(EVP_PKEY_encapsulate(enc, ct, &ctlen, ss, &sslen) > 0);
  snprintf(text, sizeof text, "%s: key generation", label);
  COST(text, { EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, name); CHECK(k2 != NULL); EVP_PKEY_free(k2); });
  snprintf(text, sizeof text, "%s: encapsulation", label);
  COST(text, { ctlen = sizeof ct; sslen = sizeof ss; CHECK(EVP_PKEY_encapsulate(enc, ct, &ctlen, ss, &sslen) > 0); });
  snprintf(text, sizeof text, "%s: decapsulation", label);
  COST(text, { ss2len = sizeof ss2; CHECK(EVP_PKEY_decapsulate(dec, ss2, &ss2len, ct, ctlen) > 0); });
  CHECK(sslen == ss2len && !memcmp(ss, ss2, sslen));
  EVP_PKEY_CTX_free(enc); EVP_PKEY_CTX_free(dec); EVP_PKEY_free(key);
}
static void dh_cost(EVP_PKEY *own, EVP_PKEY *peer, const char *label, int iterations, uint64_t *c) {
  static unsigned char secret[128];
  size_t len;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, own, NULL);
  CHECK(own && peer && ctx);
  COST(label, { len = sizeof secret; CHECK(EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, peer) > 0 && EVP_PKEY_derive(ctx, secret, &len) > 0); });
  EVP_PKEY_CTX_free(ctx);
}

int main(int argc, char **argv) {
  BN_CTX *ctx = BN_CTX_new();
  BIGNUM *q = NULL, *k = BN_new(), *e = BN_new(), *x = BN_new(), *y = BN_new();
  CHECK(ctx && k && e && x && y);
  EC_GROUP *group = gost_curve(ctx, &q);
  EC_POINT *P = EC_POINT_new(group), *S = EC_POINT_new(group);
  CHECK(P && S);
  if (argc == 3 && !strcmp(argv[1], "vectors")) {
    for (int i = 0; i < atoi(argv[2]); i++) {
      do CHECK(BN_rand_range(k, q)); while (BN_is_zero(k));
      do CHECK(BN_rand_range(e, q)); while (BN_is_zero(e));
      CHECK(EC_POINT_mul(group, P, e, NULL, NULL, ctx) && EC_POINT_mul(group, S, NULL, P, k, ctx));
      fputs("ecdh ", stdout); print_le(k); putchar(' ');
      CHECK(EC_POINT_get_affine_coordinates(group, P, x, y, ctx)); print_le(x); print_le(y); putchar(' ');
      CHECK(EC_POINT_get_affine_coordinates(group, S, x, y, ctx)); print_le(x); putchar('\n');
    }
    return 0;
  }
  if (argc == 3 && !strcmp(argv[1], "cost")) {
    int iterations = atoi(argv[2]);
    uint64_t *c = malloc((size_t)iterations * 8);
    CHECK(c != NULL && iterations >= 100);
    cycles_open();
    puts("operation,iterations,median_cycles,p25_cycles,p75_cycles,mean_cycles");
    kem_cost("ML-KEM-768", "ML-KEM-768", iterations, c);
    kem_cost("X25519MLKEM768", "Hybrid X25519 with ML-KEM-768", iterations, c);
    kem_cost("SecP256r1MLKEM768", "Hybrid P-256 with ML-KEM-768", iterations, c);
    { EVP_PKEY *a = EVP_PKEY_Q_keygen(NULL, NULL, "X25519"), *b = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
      dh_cost(a, b, "Key agreement on X25519", iterations, c); EVP_PKEY_free(a); EVP_PKEY_free(b); }
    { EVP_PKEY *a = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"), *b = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
      dh_cost(a, b, "Key agreement on P-256", iterations, c); EVP_PKEY_free(a); EVP_PKEY_free(b); }
    CHECK(BN_rand_range(k, q) && BN_rand_range(e, q) && EC_POINT_mul(group, P, e, NULL, NULL, ctx));
    COST("Scalar multiplication on the GOST curve, generic arithmetic of the library", CHECK(EC_POINT_mul(group, S, NULL, P, k, ctx)));
    return 0;
  }
  fprintf(stderr, "usage: ossl_reference vectors <n> | cost <iterations>\n");
  return 2;
}
