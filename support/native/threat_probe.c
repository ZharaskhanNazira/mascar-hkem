
/* Dependency probes for the unprotected ML-KEM-768 backend: stage costs, input-dependent timing,
 * key-state timing seen by a local observer, and class-structured load for telemetry comparisons. */
#define _GNU_SOURCE
#include "mlkem_native.c"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <math.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#undef mlk_polyvec_ntt
#undef mlk_polyvec_mulcache_compute
#undef mlk_polyvec_basemul_acc_montgomery_cached
#undef mlk_poly_invntt_tomont
#undef mlk_polyvec_invntt_tomont
#undef mlk_poly_sub
#undef mlk_poly_add
#undef mlk_polyvec_add
#undef mlk_poly_reduce
#undef mlk_polyvec_reduce
#undef mlk_poly_tomsg
#undef mlk_poly_frommsg
#undef mlk_gen_matrix
#undef mlk_sha3_512
#undef mlk_sha3_256
#undef mlk_shake256
#define NS(s) mlkem_##s
#define mlk_polyvec_ntt NS(polyvec_ntt)
#define mlk_polyvec_mulcache_compute NS(polyvec_mulcache_compute)
#define mlk_polyvec_basemul_acc_montgomery_cached NS(polyvec_basemul_acc_montgomery_cached)
#define mlk_poly_invntt_tomont NS(poly_invntt_tomont)
#define mlk_polyvec_invntt_tomont NS(polyvec_invntt_tomont)
#define mlk_poly_sub NS(poly_sub)
#define mlk_poly_add NS(poly_add)
#define mlk_polyvec_add NS(polyvec_add)
#define mlk_poly_reduce NS(poly_reduce)
#define mlk_polyvec_reduce NS(polyvec_reduce)
#define mlk_poly_tomsg NS(poly_tomsg)
#define mlk_poly_frommsg NS(poly_frommsg)
#define mlk_gen_matrix NS(gen_matrix)
#define mlk_sha3_512 NS(sha3_512)
#define mlk_sha3_256 NS(sha3_256)
#define mlk_shake256 NS(shake256)

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed: %s line %d errno %d\n", #x, __LINE__, errno); exit(1); } } while (0)
static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint64_t rnd(void) { uint64_t x = rng_state; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; rng_state = x; return x * 2685821657736338717ULL; }
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(rnd() >> 56); }
static uint64_t now_ns(clockid_t id) { struct timespec t; clock_gettime(id, &t); return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec; }
static int cmp_u64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
static int perf_fd = -1;
static void cycles_open(void) {
  struct perf_event_attr pe;
  memset(&pe, 0, sizeof pe);
  pe.type = PERF_TYPE_HARDWARE; pe.size = sizeof pe; pe.config = PERF_COUNT_HW_CPU_CYCLES; pe.exclude_kernel = 1; pe.exclude_hv = 1;
  perf_fd = (int)syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0);
  CHECK(perf_fd >= 0);
}
static inline uint64_t cycles(void) { uint64_t v; CHECK(read(perf_fd, &v, 8) == 8); return v; }
static void pin(int core) { cpu_set_t set; CPU_ZERO(&set); CPU_SET(core, &set); CHECK(sched_setaffinity(0, sizeof set, &set) == 0); }
static void wait_until(uint64_t target) {
  struct timespec ts = {(time_t)(target / 1000000000ULL), (long)(target % 1000000000ULL)};
  int r;
  do { r = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL); } while (r == EINTR);
}
static uint8_t differ(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t r = 0; for (size_t i = 0; i < n; i++) r |= a[i] ^ b[i]; return (uint8_t)((0u - (uint32_t)r) >> 31); }
static void select_bytes(uint8_t *r, const uint8_t *x, size_t n, uint8_t keep_r) { uint8_t m = (uint8_t)(0u - keep_r); for (size_t i = 0; i < n; i++) r[i] = (uint8_t)((r[i] & m) | (x[i] & (uint8_t)~m)); }

/* ------------------------------------------------------------------ stage costs of one decapsulation */
enum { ST_RECON, ST_KEYCHECK, ST_PUBLIC_IN, ST_INNER, ST_DECODE, ST_HASH_G, ST_MATRIX, ST_NOISE, ST_REENC, ST_COMPARE, ST_HASH_J, ST_COUNT };
static const char *stage_name[ST_COUNT] = {
  "Reconstruction of the key pair from the seed", "Hash check of the decapsulation key", "Ciphertext decoding and forward transform", "Inner product with the secret vector and inverse transform",
  "Message decoding", "Hash G of message and key hash", "Expansion of the public matrix", "Noise sampling (PRF and binomial sampler)",
  "Matrix-vector products, additions and message embedding", "Compression and ciphertext comparison", "Rejection hash J and selection"};
static const char *stage_dep[ST_COUNT] = {
  "secret, non-linear (seed expansion)", "public", "public", "secret, linear", "secret, non-linear", "secret, non-linear", "public",
  "secret, non-linear", "secret, linear", "secret, non-linear", "secret, non-linear"};
static void mode_stages(size_t n) {
  static uint8_t pk[1184], sk[2400], ct[1088], ss[32], ref[32], seed[64], coins[32];
  uint64_t *d[ST_COUNT], a, b;
  mlk_polyvec bv, skpv, sp, ep, bb, pkpv; mlk_poly v, sb, k, epp, vv; mlk_polyvec_mulcache bc, spc; mlk_polymat at;
  uint8_t buf[64], kr[64], rho[32], ct2[1088], tmp[32 + 1088];
  for (int s = 0; s < ST_COUNT; s++) CHECK((d[s] = malloc(n * 8)) != NULL);
  for (size_t i = 0; i < n + 500; i++) {
    size_t j = i < 500 ? 0 : i - 500;
    fill(seed, 64); fill(coins, 32);
    a = cycles(); CHECK(mlkem_keypair_derand(pk, sk, seed) == 0); b = cycles(); d[ST_RECON][j] = b - a;
    CHECK(mlkem_enc_derand(ct, ref, pk, coins) == 0);
    a = cycles(); mlk_sha3_256(buf, sk + 1152, 1184); CHECK(differ(buf, sk + 2400 - 64, 32) == 0); b = cycles(); d[ST_KEYCHECK][j] = b - a;
    a = cycles(); mlk_unpack_ciphertext(&bv, &v, ct); mlk_polyvec_ntt(&bv); mlk_polyvec_mulcache_compute(&bc, &bv); b = cycles(); d[ST_PUBLIC_IN][j] = b - a;
    a = cycles(); mlk_unpack_sk(&skpv, sk); mlk_polyvec_basemul_acc_montgomery_cached(&sb, &skpv, &bv, &bc); mlk_poly_invntt_tomont(&sb); mlk_poly_sub(&v, &sb); mlk_poly_reduce(&v); b = cycles(); d[ST_INNER][j] = b - a;
    a = cycles(); mlk_poly_tomsg(buf, &v); b = cycles(); d[ST_DECODE][j] = b - a;
    a = cycles(); memcpy(buf + 32, sk + 2400 - 64, 32); mlk_sha3_512(kr, buf, 64); b = cycles(); d[ST_HASH_G][j] = b - a;
    a = cycles(); mlk_unpack_pk(&pkpv, rho, sk + 1152); mlk_gen_matrix(&at, rho, 1); b = cycles(); d[ST_MATRIX][j] = b - a;
    a = cycles(); mlk_enc_getnoise_eta1_eta2(&sp, &ep, &epp, kr + 32); b = cycles(); d[ST_NOISE][j] = b - a;
    a = cycles(); mlk_poly_frommsg(&k, buf); mlk_polyvec_ntt(&sp); mlk_polyvec_mulcache_compute(&spc, &sp); mlk_matvec_mul(&bb, &at, &sp, &spc);
    mlk_polyvec_basemul_acc_montgomery_cached(&vv, &pkpv, &sp, &spc); mlk_polyvec_invntt_tomont(&bb); mlk_poly_invntt_tomont(&vv);
    mlk_polyvec_add(&bb, &ep); mlk_poly_add(&vv, &epp); mlk_poly_add(&vv, &k); mlk_polyvec_reduce(&bb); mlk_poly_reduce(&vv); b = cycles(); d[ST_REENC][j] = b - a;
    a = cycles(); mlk_pack_ciphertext(ct2, &bb, &vv); uint8_t fail = differ(ct, ct2, 1088); b = cycles(); d[ST_COMPARE][j] = b - a;
    a = cycles(); memcpy(tmp, sk + 2400 - 32, 32); memcpy(tmp + 32, ct, 1088); mlk_shake256(ss, 32, tmp, sizeof tmp); select_bytes(ss, kr, 32, fail); b = cycles(); d[ST_HASH_J][j] = b - a;
    CHECK(memcmp(ss, ref, 32) == 0);
  }
  puts("stage,dependence,median_cycles,p25_cycles,p75_cycles");
  for (int s = 0; s < ST_COUNT; s++) {
    qsort(d[s], n, 8, cmp_u64);
    printf("\"%s\",\"%s\",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n", stage_name[s], stage_dep[s], d[s][n / 2], d[s][n / 4], d[s][3 * n / 4]);
  }
}

/* ------------------------------------------------------------------ input-dependent timing of decapsulation */
typedef struct { double n, mean, m2; } moments;
static void push(moments *m, double x) { m->n += 1; double d = x - m->mean; m->mean += d / m->n; m->m2 += d * (x - m->mean); }
static double welch(const moments *a, const moments *b) { return (a->mean - b->mean) / sqrt(a->m2 / (a->n - 1) / a->n + b->m2 / (b->n - 1) / b->n); }
static volatile uint64_t sink;
static void mode_inputs(size_t n) {
  static uint8_t pk[1184], sk[2400], fixed[1088], fixed2[1088], ct[1088], ss[32], seed[64], coins[32];
  const char *names[6] = {"Identical classes, one fixed ciphertext (A/A control)", "Fixed versus random valid ciphertexts",
                          "Two different fixed valid ciphertexts", "Random versus random valid ciphertexts (A/A control)",
                          "Valid versus invalid ciphertexts", "Positive control: a chain of eight multiplications added to one class"};
  uint64_t *t[2];
  CHECK((t[0] = malloc(n * 8)) && (t[1] = malloc(n * 8)));
  fill(seed, 64); fill(coins, 32);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0 && mlkem_enc_derand(fixed, ss, pk, coins) == 0);
  fill(coins, 32);
  CHECK(mlkem_enc_derand(fixed2, ss, pk, coins) == 0);
  puts("test,n_per_class,mean_class0_cycles,mean_class1_cycles,difference_cycles,t_all,t_cropped,crop_cycles,sd_cropped_cycles");
  for (int test = 0; test < 6; test++) {
    size_t c[2] = {0, 0};
    for (size_t i = 0; i < 2 * n + 1000; i++) {
      int cls = (int)(rnd() >> 63);
      if (i >= 1000 && c[cls] == n) cls ^= 1;
      /* both classes do the same preparatory work, so that only the ciphertext differs */
      uint8_t fresh[1088];
      size_t position = rnd() % 1088;
      uint8_t bit = (uint8_t)(1u << (rnd() % 8));
      fill(coins, 32);
      CHECK(mlkem_enc_derand(fresh, ss, pk, coins) == 0);
      const uint8_t *source = fixed;
      if ((test == 1 && cls) || test == 3 || test == 4) source = fresh;
      if (test == 2 && cls) source = fixed2;
      memcpy(ct, fresh, 1088);
      memcpy(ct, source, 1088);
      ct[position] ^= bit;
      if (!(test == 4 && cls)) ct[position] ^= bit;
      uint64_t a = cycles();
      CHECK(mlkem_dec(ss, ct, sk) == 0);
      if (test == 5 && cls) { uint64_t x = ss[0]; for (int k = 0; k < 8; k++) x = (x ^ (x >> 7)) * 0x9E3779B97F4A7C15ULL; sink = x; }
      uint64_t b = cycles();
      if (i >= 1000) t[cls][c[cls]++] = b - a;
    }
    uint64_t *all = malloc(2 * n * 8);
    CHECK(all != NULL);
    memcpy(all, t[0], n * 8); memcpy(all + n, t[1], n * 8);
    qsort(all, 2 * n, 8, cmp_u64);
    uint64_t crop = all[(size_t)(0.95 * (double)(2 * n - 1))];
    moments m[2] = {{0, 0, 0}, {0, 0, 0}}, mc[2] = {{0, 0, 0}, {0, 0, 0}};
    for (int k = 0; k < 2; k++) for (size_t i = 0; i < n; i++) { push(&m[k], (double)t[k][i]); if (t[k][i] <= crop) push(&mc[k], (double)t[k][i]); }
    printf("\"%s\",%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%" PRIu64 ",%.3f\n", names[test], n, m[0].mean, m[1].mean, m[1].mean - m[0].mean, welch(&m[1], &m[0]), welch(&mc[1], &mc[0]), crop, sqrt(mc[0].m2 / (mc[0].n - 1)));
    free(all);
  }
}

/* the same question with every input prepared before the timed loop: both classes are read from one large array
 * in the same order, so that nothing but the content of the ciphertext differs between the classes */
static void mode_inputs_prepared(size_t n) {
  static uint8_t pk[1184], sk[2400], fixed[1088], ss[32], seed[64], coins[32];
  const char *names[4] = {"Identical classes, copies of one fixed ciphertext (A/A control)", "Fixed versus random valid ciphertexts",
                          "Valid versus invalid ciphertexts", "Positive control: a chain of eight multiplications added to one class"};
  uint8_t (*in)[1088] = malloc(2 * n * 1088), *cls = malloc(2 * n);
  uint64_t *t[2], *all = malloc(2 * n * 8);
  CHECK(in && cls && all && (t[0] = malloc(n * 8)) && (t[1] = malloc(n * 8)));
  fill(seed, 64); fill(coins, 32);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0 && mlkem_enc_derand(fixed, ss, pk, coins) == 0);
  puts("test,n_per_class,mean_class0_cycles,mean_class1_cycles,difference_cycles,t_all,t_cropped,crop_cycles,sd_cropped_cycles");
  for (int test = 0; test < 4; test++) {
    size_t left[2] = {n, n}, c[2] = {0, 0};
    for (size_t i = 0; i < 2 * n; i++) {
      cls[i] = (uint8_t)((rnd() % (left[0] + left[1])) < left[1]);
      left[cls[i]]--;
      if (test == 0 || test == 3 || (test == 1 && !cls[i])) memcpy(in[i], fixed, 1088);
      else { fill(coins, 32); CHECK(mlkem_enc_derand(in[i], ss, pk, coins) == 0); }
      if (test == 2 && cls[i]) in[i][rnd() % 1088] ^= (uint8_t)(1u << (rnd() % 8));
    }
    for (int i = 0; i < 1000; i++) CHECK(mlkem_dec(ss, fixed, sk) == 0);
    for (size_t i = 0; i < 2 * n; i++) {
      uint64_t a = cycles();
      CHECK(mlkem_dec(ss, in[i], sk) == 0);
      if (test == 3 && cls[i]) { uint64_t x = ss[0]; for (int k = 0; k < 8; k++) x = (x ^ (x >> 7)) * 0x9E3779B97F4A7C15ULL; sink = x; }
      uint64_t b = cycles();
      t[cls[i]][c[cls[i]]++] = b - a;
    }
    memcpy(all, t[0], n * 8); memcpy(all + n, t[1], n * 8);
    qsort(all, 2 * n, 8, cmp_u64);
    uint64_t crop = all[(size_t)(0.95 * (double)(2 * n - 1))];
    moments m[2] = {{0, 0, 0}, {0, 0, 0}}, mc[2] = {{0, 0, 0}, {0, 0, 0}};
    for (int k = 0; k < 2; k++) for (size_t i = 0; i < n; i++) { push(&m[k], (double)t[k][i]); if (t[k][i] <= crop) push(&mc[k], (double)t[k][i]); }
    printf("\"%s\",%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%" PRIu64 ",%.3f\n", names[test], n, m[0].mean, m[1].mean, m[1].mean - m[0].mean,
           welch(&m[1], &m[0]), welch(&mc[1], &mc[0]), crop, sqrt(mc[0].m2 / (mc[0].n - 1)));
  }
}

/* ------------------------------------------------------------------ key-state timing seen by a local observer */
/* responder on one core serves requests either with a retained decapsulation key or after reconstruction from the
 * seed; an observer on another core measures the response time through a pipe and does not know the class */
static void mode_state(size_t n, int responder_core, int observer_core, const char *hist_path) {
  static uint8_t pk[1184], sk[2400], work[2400], ct[1088], ss[32], ref[32], seed[64], coins[32];
  int to_child[2], to_parent[2];
  uint8_t *cls = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(cls != MAP_FAILED && pipe(to_child) == 0 && pipe(to_parent) == 0);
  fill(seed, 64); fill(coins, 32);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0 && mlkem_enc_derand(ct, ref, pk, coins) == 0);
  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    pin(responder_core);
    uint8_t byte;
    for (size_t i = 0; i < n; i++) {
      CHECK(read(to_child[0], &byte, 1) == 1);
      cls[i] = (uint8_t)(rnd() >> 63);
      if (cls[i]) { CHECK(mlkem_keypair_derand(pk, work, seed) == 0); CHECK(mlkem_dec(ss, ct, work) == 0); explicit_bzero(work, sizeof work); }
      else CHECK(mlkem_dec(ss, ct, sk) == 0);
      CHECK(memcmp(ss, ref, 32) == 0 && write(to_parent[1], &byte, 1) == 1);
    }
    _exit(0);
  }
  pin(observer_core);
  uint64_t *t = malloc(n * 8), *sorted[2];
  size_t count[2] = {0, 0};
  uint8_t byte = 1;
  CHECK(t != NULL);
  for (size_t i = 0; i < n; i++) {
    uint64_t a = now_ns(CLOCK_MONOTONIC_RAW);
    CHECK(write(to_child[1], &byte, 1) == 1 && read(to_parent[0], &byte, 1) == 1);
    t[i] = now_ns(CLOCK_MONOTONIC_RAW) - a;
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  for (int k = 0; k < 2; k++) CHECK((sorted[k] = malloc(n * 8)) != NULL);
  for (size_t i = 0; i < n; i++) sorted[cls[i]][count[cls[i]]++] = t[i];
  for (int k = 0; k < 2; k++) qsort(sorted[k], count[k], 8, cmp_u64);
  /* probability that a reconstruction response is slower than a retained-key response (rank statistic) */
  double wins = 0;
  size_t j = 0;
  for (size_t i = 0; i < count[1]; i++) { while (j < count[0] && sorted[0][j] < sorted[1][i]) j++; wins += (double)j; }
  double auc = wins / ((double)count[0] * (double)count[1]);
  /* best single threshold: largest balanced accuracy */
  double best = 0; uint64_t best_thr = 0; size_t i0 = 0, i1 = 0;
  while (i0 < count[0] || i1 < count[1]) {
    uint64_t thr = (i1 == count[1] || (i0 < count[0] && sorted[0][i0] <= sorted[1][i1])) ? sorted[0][i0] : sorted[1][i1];
    while (i0 < count[0] && sorted[0][i0] <= thr) i0++;
    while (i1 < count[1] && sorted[1][i1] <= thr) i1++;
    double acc = 0.5 * ((double)i0 / (double)count[0] + (double)(count[1] - i1) / (double)count[1]);
    if (acc > best) { best = acc; best_thr = thr; }
  }
  puts("class,n,p01_ns,p25_ns,median_ns,p75_ns,p99_ns,auc_slower_than_retained,best_threshold_ns,best_balanced_accuracy");
  const char *names[2] = {"Retained key", "Reconstruction from the seed"};
  for (int k = 0; k < 2; k++)
    printf("%s,%zu,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%.6f,%" PRIu64 ",%.6f\n", names[k], count[k],
           sorted[k][count[k] / 100], sorted[k][count[k] / 4], sorted[k][count[k] / 2], sorted[k][3 * count[k] / 4],
           sorted[k][(size_t)(0.99 * (double)(count[k] - 1))], auc, best_thr, best);
  FILE *f = fopen(hist_path, "w");
  CHECK(f != NULL);
  fputs("class,bin_start_us,count\n", f);
  for (int k = 0; k < 2; k++) {
    size_t bins[200] = {0};
    for (size_t i = 0; i < count[k]; i++) { uint64_t bin = sorted[k][i] / 1000; bins[bin < 199 ? bin : 199]++; }
    for (int b = 0; b < 200; b++) if (bins[b]) fprintf(f, "%s,%d,%zu\n", names[k], b, bins[b]);
  }
  fclose(f);
}

/* ------------------------------------------------------------------ class-structured load for telemetry comparisons */
/* comparison "aa": two labels, identical work; "data": fixed ciphertext versus a pool of random valid ciphertexts,
 * both at full speed; "data_eq": the same with the fixed ciphertext stored 256 times, so that both classes walk
 * through the same amount of memory; "state": retained key versus reconstruction from the seed at a fixed rate */
static void mode_load(const char *comparison, int blocks_per_class, double block_s, uint64_t seed_value, double rate_hz) {
  static uint8_t pk[1184], sk[2400], work[2400], ss[32], seed[64], coins[32], pool[256][1088], copies[256][1088];
  int total = 2 * blocks_per_class, remaining[2] = {blocks_per_class, blocks_per_class};
  int is_state = !strcmp(comparison, "state"), is_data = !strcmp(comparison, "data"), is_equal = !strcmp(comparison, "data_eq");
  CHECK(is_state || is_data || is_equal || !strcmp(comparison, "aa"));
  fill(seed, 64);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0);
  for (int i = 0; i < 256; i++) { fill(coins, 32); CHECK(mlkem_enc_derand(pool[i], ss, pk, coins) == 0); }
  for (int i = 0; i < 256; i++) memcpy(copies[i], pool[0], 1088);
  rng_state = seed_value;
  puts("block,class,start_ns,end_ns,operations");
  for (int blk = 0; blk < total; blk++) {
    int cls = (int)(rnd() % (uint64_t)(remaining[0] + remaining[1])) < remaining[1];
    remaining[cls]--;
    uint64_t start = now_ns(CLOCK_MONOTONIC), end = start + (uint64_t)(block_s * 1e9), ops = 0, next = start;
    uint64_t period = rate_hz > 0 ? (uint64_t)(1e9 / rate_hz) : 0;
    while (now_ns(CLOCK_MONOTONIC) < end) {
      if (is_state) {
        if (cls) { CHECK(mlkem_keypair_derand(pk, work, seed) == 0); CHECK(mlkem_dec(ss, pool[0], work) == 0); explicit_bzero(work, sizeof work); }
        else CHECK(mlkem_dec(ss, pool[0], sk) == 0);
        next += period;
        wait_until(next);
      } else {
        const uint8_t *input = pool[0];
        if (is_data && cls) input = pool[ops & 255];
        if (is_equal) input = cls ? pool[ops & 255] : copies[ops & 255];
        CHECK(mlkem_dec(ss, input, sk) == 0);
      }
      ops++;
    }
    printf("%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n", blk, cls, start, now_ns(CLOCK_MONOTONIC), ops);
    fflush(stdout);
  }
}

/* ------------------------------------------------------------------ telemetry sampler */
#define IOCTL_MBOX_PROPERTY _IOWR(100, 0, char *)
#define GET_GENCMD_RESULT 0x00030080
#define MAX_STRING 1024
static int gencmd(int fd, const char *command, char *result, size_t len) {
  uint32_t p[(MAX_STRING >> 2) + 7];
  int i = 0;
  memset(p, 0, sizeof p);
  p[i++] = 0; p[i++] = 0; p[i++] = GET_GENCMD_RESULT; p[i++] = MAX_STRING; p[i++] = 0; p[i++] = 0;
  memcpy(p + i, command, strlen(command) + 1);
  i += MAX_STRING >> 2;
  p[i++] = 0;
  p[0] = (uint32_t)((size_t)i * sizeof *p);
  if (ioctl(fd, IOCTL_MBOX_PROPERTY, p) < 0) return -1;
  snprintf(result, len, "%s", (const char *)(p + 6));
  return (int)p[5];
}
static double after_equals(const char *s) { const char *e = strchr(s, '='); return e ? strtod(e + 1, NULL) : NAN; }
static void mode_sample(double seconds) {
  char reply[MAX_STRING + 8];
  int fd = open("/dev/vcio", O_RDONLY);
  CHECK(fd >= 0);
  uint64_t start = now_ns(CLOCK_MONOTONIC);
  puts("t_ns,core_current_a,core_voltage_v,soc_temp_mc");
  while ((double)(now_ns(CLOCK_MONOTONIC) - start) < seconds * 1e9) {
    uint64_t t0 = now_ns(CLOCK_MONOTONIC);
    CHECK(gencmd(fd, "pmic_read_adc VDD_CORE_A", reply, sizeof reply) >= 0);
    double current = after_equals(reply);
    CHECK(gencmd(fd, "pmic_read_adc VDD_CORE_V", reply, sizeof reply) >= 0);
    double voltage = after_equals(reply), temp = NAN;
    FILE *f = fopen("/sys/class/thermal/thermal_zone0/temp", "r");
    if (f) { if (fscanf(f, "%lf", &temp) != 1) temp = NAN; fclose(f); }
    printf("%" PRIu64 ",%.8f,%.8f,%.0f\n", t0, current, voltage, temp);
  }
}

int main(int argc, char **argv) {
  CHECK(argc >= 2);
  if (!strcmp(argv[1], "sample")) { CHECK(argc == 3); mode_sample(atof(argv[2])); return 0; }
  if (!strcmp(argv[1], "load")) { CHECK(argc == 7); mode_load(argv[2], atoi(argv[3]), atof(argv[4]), strtoull(argv[5], NULL, 10), atof(argv[6])); return 0; }
  if (!strcmp(argv[1], "state")) { CHECK(argc == 6); mode_state((size_t)strtoull(argv[2], NULL, 10), atoi(argv[3]), atoi(argv[4]), argv[5]); return 0; }
  cycles_open();
  if (!strcmp(argv[1], "stages")) { CHECK(argc == 3); mode_stages((size_t)strtoull(argv[2], NULL, 10)); return 0; }
  if (!strcmp(argv[1], "inputs")) { CHECK(argc == 3); mode_inputs((size_t)strtoull(argv[2], NULL, 10)); return 0; }
  if (!strcmp(argv[1], "inputs_prepared")) { CHECK(argc == 3); mode_inputs_prepared((size_t)strtoull(argv[2], NULL, 10)); return 0; }
  return 2;
}
