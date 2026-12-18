

/* One service session under one key-handling scheme, and the single-purpose measurement modes of the study.
 * All schemes share the schedule generator, the measurement code and the arithmetic backend.
 * Session output: one summary row on standard output; optionally one row per request in a log file. */
#define _GNU_SOURCE
#include "mlkem_native.c"
#include "mascar_core.h"
#define EC_RANDOM(p, n) mc_bytes((p), (n))
#define EC_WIPE(p, n) explicit_bzero((p), (n))
#define EC_SHA3_256(o, i, n) mlk_sha3_256((o), (i), (n))
#define EC_MARK(v) mc_mark(v)
#include "mascar_ec.h"
#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#undef mlk_polyvec_ntt
#undef mlk_poly_sub
#undef mlk_poly_tomsg
#undef mlk_poly_frommsg
#define mlk_polyvec_ntt MC_NS(polyvec_ntt)
#define mlk_poly_sub MC_NS(poly_sub)
#define mlk_poly_tomsg MC_NS(poly_tomsg)
#define mlk_poly_frommsg MC_NS(poly_frommsg)
#ifndef SYS_memfd_secret
#define SYS_memfd_secret 447
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed: %s line %d errno %d\n", #x, __LINE__, errno); exit(1); } } while (0)
#define MAXKEYS 256
#define MAXREQ 10000
#define PREKEY_BYTES 16384

enum { SEED_ONLY, EXPANDED_API, EXPANDED_CACHED, PLAIN_RETENTION, SHIELDED, SECRET_MAPPING, MASKED_SEED, MASKED_SEED_FULL,
       MASKED_RETENTION, SCHEMES };
static const char *scheme_name[SCHEMES] = {"seed_only", "expanded_api", "expanded_cached", "plain_retention", "shielded",
                                           "secret_mapping", "masked_seed", "masked_seed_full", "masked_retention"};
enum { REFRESH_NONE, REFRESH_USE, REFRESH_USE_PERIODIC, REFRESH_PERIODIC };
static const char *refresh_name[4] = {"none", "use", "use_periodic", "periodic"};

/* ------------------------------------------------------------------ parameters */
static int scheme = SEED_ONLY, n_req = 1000, n_keys = 64, shares = 2, refresh = REFRESH_USE, sliding = 0, busy_wait = 0,
           encaps_mode = 0, retain_secret = 1, density_policy = 0, compressed = 0;
static int hybrid = 0, ec_split = 0, kdf_sha3 = 0, load_hybrid = 0;   /* hybrid profile: curve component and combiner */
static const char *family = "uniform", *log_path = NULL;
static uint64_t seed_value = 1, arena_bytes = 0, lifetime_ns = 0, period_ns = 0, release_ns = 0;
static double interval_us = 500, halflife = 32;

/* ------------------------------------------------------------------ per-key state */
typedef struct {
  uint8_t ek[1184];                 /* enrolled encapsulation key: public, permanent */
  uint8_t seed[64];                 /* unprotected schemes that store the seed (d, z) */
  uint8_t d_sh[3][32], z_sh[3][32]; /* share-based schemes: Boolean shares of d and of z */
  uint8_t *dk;                      /* expanded key, secret mapping: the key; encrypted key: its ciphertext */
  uint8_t *prekey;                  /* encrypted key */
  int has_public, has_secret;
  mc_public pub;
  mlk_polyvec s[3];                 /* unprotected retention: s[0]; share retention: the stored shares */
  uint8_t sigma[32];                /* share retention with a compressed third share: its seed */
  uint8_t z_plain[32];
  uint64_t birth, last_use, last_refresh, seed_refresh;
  double count;                     /* decayed number of requests for this key (public metadata) */
  uint64_t count_stamp;             /* request index of the last update of the count */
  uint8_t ecq[64];                  /* hybrid profile: public point of the curve key, permanent */
  ec_sc ecx;                        /* unprotected schemes: the scalar; encrypted key: its ciphertext */
  ec_sc ecx_sh[3];                  /* share-based schemes: additive shares of the scalar modulo the group order */
  ec_chain chain;                   /* encapsulating side: doubling chain of the recipient's point, part of its public record */
} key_slot;
static key_slot *slots;
static uint8_t (*ciphertexts)[1088], (*expected)[32], (*messages)[32];
static int req_key[MAXREQ];
static uint8_t (*ec_points)[64];                /* hybrid profile: ephemeral point of every request */
static ec_sc (*ec_eph)[3];                      /* its scalar as two shares and as their sum */
static ec_chain g_chain;                        /* doubling chain of the base point: a public constant */
static uint64_t req_due[MAXREQ];

/* ------------------------------------------------------------------ counters */
static uint64_t hits, misses, public_builds, expirations, evictions, refreshes_use, refreshes_periodic, ticks, zero_failures,
    release_misses, mismatches, retained_bytes, peak_retained, max_age, age_sum, age_count, max_refresh_late,
    max_expiry_late, unshared_now, exposure_byte_ns, retained_byte_ns, integral_stamp, stored_bytes, tick_due,
    request_index, declined;
static double cost_public = 1, cost_secret = 1;   /* measured rebuild costs of the two tiers, in nanoseconds */

static uint64_t rng_state;
static uint64_t rnd(void) { uint64_t x = rng_state; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; rng_state = x; return x * 2685821657736338717ULL; }
static double uniform(void) { return ((double)(rnd() >> 11) + 0.5) / 9007199254740992.0; }
static uint64_t now_ns(clockid_t id) { struct timespec t; clock_gettime(id, &t); return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec; }
static uint64_t mono(void) { return now_ns(CLOCK_MONOTONIC); }
static void entropy(void *p, size_t n) { uint8_t *b = p; while (n) { ssize_t r = getrandom(b, n, 0); if (r < 0 && errno == EINTR) continue; CHECK(r > 0); n -= (size_t)r; b += r; } }
static int cmp_u64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
static void sleep_until(uint64_t target) {
  struct timespec ts = {(time_t)(target / 1000000000ULL), (long)(target % 1000000000ULL)};
  int r;
  do { r = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL); } while (r == EINTR);
}
static uint8_t differ(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t r = 0; for (size_t i = 0; i < n; i++) r |= a[i] ^ b[i]; return (uint8_t)((0u - (uint32_t)r) >> 31); }
static void select_bytes(uint8_t *r, const uint8_t *x, size_t n, uint8_t keep_r) { uint8_t m = (uint8_t)(0u - keep_r); for (size_t i = 0; i < n; i++) r[i] = (uint8_t)((r[i] & m) | (x[i] & (uint8_t)~m)); }
/* zeroization with read-back: counts a failure if any byte is not zero afterwards */
static void wipe(void *p, size_t n) {
  volatile uint8_t *v = p;
  uint8_t acc = 0;
  explicit_bzero(p, n);
  for (size_t i = 0; i < n; i++) acc |= v[i];
  zero_failures += acc != 0;
}
/* time integrals of the unshared long-term secret and of the retained state; called before either quantity changes */
static void integrate(uint64_t now) {
  if (now <= integral_stamp) return;
  exposure_byte_ns += unshared_now * (now - integral_stamp);
  retained_byte_ns += retained_bytes * (now - integral_stamp);
  integral_stamp = now;
}
static void note_age(uint64_t age) { if (age > max_age) max_age = age; }

/* ------------------------------------------------------------------ schedule (families of the first work) */
static int choose_key(const char *kind, int i, int n, int k, double *gap) {
  double u = uniform();
  int v = 0;
  if (!strcmp(kind, "uniform") || !strcmp(kind, "poisson")) v = (int)(u * k);
  else if (!strcmp(kind, "zipf") || !strcmp(kind, "nonstationary")) {
    double total = 0;
    for (int j = 1; j <= k; j++) total += 1.0 / pow(j, 1.2);
    double target = u * total, acc = 0;
    for (v = 0; v < k - 1; v++) { acc += 1.0 / pow(v + 1, 1.2); if (acc >= target) break; }
    if (!strcmp(kind, "nonstationary")) v = (v + i * k / n) % k;
  } else if (!strcmp(kind, "bursty")) { v = (i / 40 + (int)(u * 4)) % k; *gap *= i % 80 < 64 ? 0.15 : 4.4; }
  else if (!strcmp(kind, "periodic")) { v = (i % 24 < 20 ? i % 5 : 5 + (int)(u * (k - 5))); }
  else if (!strcmp(kind, "abrupt")) { v = (u < 0.9 ? (int)(uniform() * 8) : (int)(uniform() * k)); if (i >= n / 2) v = (v + k / 2) % k; }
  else if (!strcmp(kind, "thrashing")) { v = i % 17; }
  else if (!strcmp(kind, "hotcold")) { v = u < 0.9 ? (int)(uniform() * 8) : (int)(uniform() * k); }
  else if (!strcmp(kind, "varying_contexts")) { int active = 8 + (i / (n / 4)) * (k - 8) / 3; if (active > k) active = k; v = (int)(u * active); }
  else if (!strcmp(kind, "dutycycle")) {         /* groups of 40 requests to four active keys, separated by silences */
    static const double silence_ms[4] = {30, 60, 120, 240};
    v = ((i / 200) * 4 + (int)(u * 4)) % k;
    if (i && i % 40 == 0) *gap += 1000.0 * silence_ms[(i / 40) % 4];
  }
  else { fprintf(stderr, "unknown family\n"); exit(2); }
  if (!strcmp(kind, "poisson")) *gap *= -log(uniform());
  return v;
}

/* ------------------------------------------------------------------ unprotected decapsulation with a cached public record */
static void plain_decaps(uint8_t ss[32], const uint8_t *ct, const mc_public *p, const mlk_polyvec *s, const uint8_t z[32]) {
  mlk_polyvec b, y, e1, u;
  mlk_poly vp, sb, k, e2, v;
  mlk_polyvec_mulcache cache;
  uint8_t buf[64], kr[64], ct2[1088], tmp[32 + 1088];
  mlk_unpack_ciphertext(&b, &vp, ct);
  mlk_polyvec_ntt(&b); mlk_polyvec_mulcache_compute(&cache, &b);
  mlk_polyvec_basemul_acc_montgomery_cached(&sb, s, &b, &cache);
  mlk_poly_invntt_tomont(&sb); mlk_poly_sub(&vp, &sb); mlk_poly_reduce(&vp); mlk_poly_tomsg(buf, &vp);
  memcpy(buf + 32, p->h, 32); mlk_sha3_512(kr, buf, 64);
  mlk_poly_frommsg(&k, buf); mlk_enc_getnoise_eta1_eta2(&y, &e1, &e2, kr + 32);
  mlk_polyvec_ntt(&y); mlk_polyvec_mulcache_compute(&cache, &y);
  mlk_matvec_mul(&u, &p->at, &y, &cache); mlk_polyvec_basemul_acc_montgomery_cached(&v, &p->t, &y, &cache);
  mlk_polyvec_invntt_tomont(&u); mlk_poly_invntt_tomont(&v);
  mlk_polyvec_add(&u, &e1); mlk_poly_add(&v, &e2); mlk_poly_add(&v, &k);
  mlk_polyvec_reduce(&u); mlk_poly_reduce(&v); mlk_pack_ciphertext(ct2, &u, &v);
  uint8_t fail = differ(ct, ct2, 1088);
  memcpy(tmp, z, 32); memcpy(tmp + 32, ct, 1088); mlk_shake256(ss, 32, tmp, sizeof tmp);
  select_bytes(ss, kr, 32, fail);
  explicit_bzero(&sb, sizeof sb); explicit_bzero(&y, sizeof y); explicit_bzero(&e1, sizeof e1); explicit_bzero(&e2, sizeof e2);
  explicit_bzero(&k, sizeof k); explicit_bzero(buf, sizeof buf); explicit_bzero(kr, sizeof kr); explicit_bzero(tmp, sizeof tmp);
  explicit_bzero(&vp, sizeof vp); explicit_bzero(&cache, sizeof cache);
}

/* unprotected encapsulation with a retained public record of the recipient */
static void plain_encaps(uint8_t ct[1088], uint8_t ss[32], const mc_public *p, const uint8_t m[32]) {
  mlk_polyvec y, e1, u;
  mlk_poly k, e2, v;
  mlk_polyvec_mulcache cache;
  uint8_t buf[64], kr[64];
  memcpy(buf, m, 32); memcpy(buf + 32, p->h, 32); mlk_sha3_512(kr, buf, 64);
  mlk_poly_frommsg(&k, m); mlk_enc_getnoise_eta1_eta2(&y, &e1, &e2, kr + 32);
  mlk_polyvec_ntt(&y); mlk_polyvec_mulcache_compute(&cache, &y);
  mlk_matvec_mul(&u, &p->at, &y, &cache); mlk_polyvec_basemul_acc_montgomery_cached(&v, &p->t, &y, &cache);
  mlk_polyvec_invntt_tomont(&u); mlk_poly_invntt_tomont(&v);
  mlk_polyvec_add(&u, &e1); mlk_poly_add(&v, &e2); mlk_poly_add(&v, &k);
  mlk_polyvec_reduce(&u); mlk_poly_reduce(&v); mlk_pack_ciphertext(ct, &u, &v);
  memcpy(ss, kr, 32);
  explicit_bzero(&y, sizeof y); explicit_bzero(&e1, sizeof e1); explicit_bzero(&e2, sizeof e2); explicit_bzero(&k, sizeof k);
  explicit_bzero(buf, sizeof buf); explicit_bzero(kr, sizeof kr); explicit_bzero(&cache, sizeof cache);
}

/* ------------------------------------------------------------------ retained state under a byte budget */
/* the encapsulating side may keep the doubling chain of a recipient's point with its public record */
static int chain_records(void) { return hybrid && encaps_mode && scheme != SEED_ONLY && !(scheme >= MASKED_SEED && ec_split); }
static size_t public_bytes(void) { return sizeof(mc_public) + (chain_records() ? sizeof(ec_chain) : 0); }
static void build_chain(key_slot *k) {
  ec_pt Q;
  CHECK(ec_from_bytes(&Q, k->ecq));
  ec_chain_build(&k->chain, &Q);
}
static size_t secret_bytes(void) {
  if (scheme == PLAIN_RETENTION) return sizeof(mlk_polyvec) + 32;
  return compressed ? 2 * sizeof(mlk_polyvec) + 32 : (size_t)shares * sizeof(mlk_polyvec);
}
static void drop_secret(key_slot *k, uint64_t now) {
  if (!k->has_secret) return;
  note_age(now - k->last_refresh);
  wipe(k->s, sizeof k->s); wipe(k->z_plain, sizeof k->z_plain); wipe(k->sigma, sizeof k->sigma);
  k->has_secret = 0;
  retained_bytes -= secret_bytes();
  if (scheme == PLAIN_RETENTION) unshared_now -= sizeof(mlk_polyvec) + 32;
}
static void drop_public(key_slot *k);
static void drop_all(key_slot *k, uint64_t now) {
  drop_secret(k, now);
  drop_public(k);
}
static void drop_public(key_slot *k) {
  if (k->has_public) { memset(&k->pub, 0, sizeof k->pub); memset(&k->chain, 0, sizeof k->chain); k->has_public = 0; retained_bytes -= public_bytes(); }
}
/* least-recently-used rule: make room by dropping the whole state of the least recently used other keys */
static void make_room(key_slot *keep, size_t need, uint64_t now) {
  while (arena_bytes && retained_bytes + need > arena_bytes) {
    key_slot *victim = NULL;
    for (int i = 0; i < n_keys; i++) {
      key_slot *k = &slots[i];
      if (k != keep && (k->has_public || k->has_secret) && (!victim || k->last_use < victim->last_use)) victim = k;
    }
    if (!victim) return;
    drop_all(victim, now);
    evictions++;
  }
}
/* value-density rule. The value of a retained item is the decayed request count of its key times the cost of
 * rebuilding the item, per byte it occupies. A new item is retained only if room can be made by dropping items of
 * other keys whose density is lower; the requesting key is judged by its count before the current request. */
static double decayed_count(const key_slot *k) { return k->count * exp2(-(double)(request_index - k->count_stamp) / halflife); }
static double density(const key_slot *k, int secret) {
  return decayed_count(k) * (secret ? cost_secret / (double)secret_bytes() : cost_public / (double)public_bytes());
}
static int admit(key_slot *keep, int secret, size_t need, uint64_t now) {
  double value = density(keep, secret);
  size_t freeable = 0;
  if (need > arena_bytes) return 0;
  for (int i = 0; i < n_keys; i++) {
    key_slot *k = &slots[i];
    if (k == keep) continue;
    if (k->has_public && density(k, 0) < value) freeable += public_bytes();
    if (k->has_secret && density(k, 1) < value) freeable += secret_bytes();
  }
  if (retained_bytes - freeable + need > arena_bytes) { declined++; return 0; }
  while (retained_bytes + need > arena_bytes) {
    key_slot *victim = NULL;
    int victim_secret = 0;
    double lowest = value;
    for (int i = 0; i < n_keys; i++) {
      key_slot *k = &slots[i];
      if (k == keep) continue;
      if (k->has_public && density(k, 0) < lowest) { lowest = density(k, 0); victim = k; victim_secret = 0; }
      if (k->has_secret && density(k, 1) < lowest) { lowest = density(k, 1); victim = k; victim_secret = 1; }
    }
    CHECK(victim != NULL);
    if (victim_secret) drop_secret(victim, now); else drop_public(victim);
    evictions++;
  }
  return 1;
}
/* decide whether `need` bytes of the given tier of key k are retained under the byte budget */
static int reserve(key_slot *k, int secret, size_t need, uint64_t now) {
  if (!arena_bytes) return 1;
  if (density_policy) return admit(k, secret, need, now);
  make_room(k, need, now);
  return retained_bytes + need <= arena_bytes;
}
static void count_request(key_slot *k) { k->count = decayed_count(k) + 1; k->count_stamp = request_index; request_index++; }
/* the public record is built in place; it counts as retained only if the controller admits it */
static void ensure_public(key_slot *k, uint64_t now) {
  if (k->has_public) return;
  mc_public_from_ek(&k->pub, k->ek);
  if (public_bytes() > sizeof(mc_public)) build_chain(k);
  public_builds++;
  if (reserve(k, 0, public_bytes(), now)) { k->has_public = 1; retained_bytes += public_bytes(); }
  if (retained_bytes > peak_retained) peak_retained = retained_bytes;
}
static uint64_t expiry_deadline(const key_slot *k) { return (sliding ? k->last_use : k->birth) + lifetime_ns; }
static int expired(const key_slot *k, uint64_t now) { return lifetime_ns && now >= expiry_deadline(k); }
static int periodic(void) { return !encaps_mode && scheme == MASKED_RETENTION && (refresh == REFRESH_USE_PERIODIC || refresh == REFRESH_PERIODIC) && period_ns; }
static int at_use(void) { return refresh == REFRESH_USE || refresh == REFRESH_USE_PERIODIC; }
static void refresh_stored(key_slot *k) {
  if (compressed) mc_refresh3c(k->s, k->sigma);
  else if (shares == 3) mc_refresh3(k->s);
  else mc_refresh2(k->s);
}

/* one tick of the refresh period: every stored representation of every long-term secret is replaced, and retained
 * share states whose lifetime has ended are destroyed */
static void tick(uint64_t now) {
  if (now - tick_due > max_refresh_late) max_refresh_late = now - tick_due;
  for (int i = 0; i < n_keys; i++) {
    key_slot *k = &slots[i];
    note_age(now - k->seed_refresh);
    mc_refresh_bytes(k->d_sh, shares); mc_refresh_bytes(k->z_sh, shares);
      if (hybrid) ec_sc_refresh(k->ecx_sh, shares);
    k->seed_refresh = now;
    if (!k->has_secret) continue;
    if (expired(k, now)) {
      if (now - expiry_deadline(k) > max_expiry_late) max_expiry_late = now - expiry_deadline(k);
      drop_secret(k, now);
      expirations++;
      continue;
    }
    note_age(now - k->last_refresh);
    refresh_stored(k);
    k->last_refresh = now;
    refreshes_periodic++;
  }
  ticks++;
  mc_flush_masks();                              /* no mask of this tick outlives it */
  do tick_due += period_ns; while (tick_due <= now);
}
/* timers between requests; returns the next deadline */
static uint64_t maintain(uint64_t now) {
  uint64_t next = UINT64_MAX;
  integrate(now);
  if (periodic()) { if (now >= tick_due) tick(now); return tick_due; }
  if (!lifetime_ns) return next;
  for (int i = 0; i < n_keys; i++) {
    key_slot *k = &slots[i];
    if (!k->has_secret) continue;
    uint64_t deadline = expiry_deadline(k);
    if (now >= deadline) {
      if (now - deadline > max_expiry_late) max_expiry_late = now - deadline;
      drop_secret(k, now);
      expirations++;
    } else if (deadline < next) next = deadline;
  }
  return next;
}
/* wait for the next request while serving timers */
static void wait_for(uint64_t due) {
  for (;;) {
    uint64_t next = maintain(mono());
    if (next >= due) break;
    sleep_until(next);
  }
  sleep_until(due);
}

/* ------------------------------------------------------------------ classical part of the hybrid profile */
/* decapsulating side: shared secret of the curve from the stored scalar and the received point, then the combiner.
 * Every scheme treats the scalar as it treats the lattice secret: in the clear, under the pre-key, or in shares. */
static __attribute__((noinline)) void hybrid_decaps_inner(key_slot *k, uint8_t ss[32], const uint8_t *epoint, const ec_sc *shielded) {
  static ec_chain ch;                           /* multiples of the received point: public */
  ec_pt E, S;
  ec_sc w[2];
  uint8_t s[64];
  CHECK(ec_from_bytes(&E, epoint));
  if (scheme == SHIELDED) ec_mul_plain(&S, shielded, &E);
  else if (scheme < MASKED_SEED) ec_mul_plain(&S, &k->ecx, &E);
  else {
    /* the product is always computed on two working shares; three stored shares are folded into a pair under a fresh mask */
    if (scheme == MASKED_RETENTION && (shares == 3 || refresh == REFRESH_PERIODIC)) ec_sc_working(w, k->ecx_sh, shares);
    else { w[0] = k->ecx_sh[0]; w[1] = k->ecx_sh[1]; }
    if (ec_split) ec_mul_split(&S, w, 2, &E);
    else { ec_randomize(&E); ec_chain_build(&ch, &E); ec_mul_shared(&S, &ch, w, 2); }
  }
  CHECK(ec_to_bytes(s, &S));
  ec_combine(ss, ss, s, epoint, k->ecq, kdf_sha3);
  explicit_bzero(&S, sizeof S); explicit_bzero(w, sizeof w); explicit_bzero(s, sizeof s);
  mc_mark(0);
}
static void hybrid_decaps(key_slot *k, uint8_t ss[32], const uint8_t *epoint, const ec_sc *shielded) {
  hybrid_decaps_inner(k, ss, epoint, shielded);
  if (scheme >= MASKED_SEED) mc_burn();
}
/* encapsulating side: ephemeral point E = e G and the shared secret from e Q. Share-based schemes never form e: its
 * two shares are drawn independently (eph[0], eph[1]) and both products are evaluated share-wise; eph[2] is the sum,
 * used by the unprotected schemes only. qchain, if given, is the retained doubling chain of the recipient's point.
 * The point E is public; the mark set by its evaluation is cleared by the next evaluation. */
static __attribute__((noinline)) void hybrid_encaps_inner(key_slot *k, uint8_t ss[32], uint8_t eout[64], const ec_sc *eph, const ec_chain *qchain) {
  static ec_chain local;
  ec_pt E, S, Q;
  uint8_t s[64];
  CHECK(ec_from_bytes(&Q, k->ecq));
  if (scheme < MASKED_SEED) {                    /* unprotected: the same chains, one unshared scalar */
    ec_mul_shared(&E, &g_chain, &eph[2], 1);
    if (qchain) ec_mul_shared(&S, qchain, &eph[2], 1); else ec_mul_plain(&S, &eph[2], &Q);
  }
  else if (ec_split) { ec_mul_split(&E, eph, 2, &EC_G); ec_mul_split(&S, eph, 2, &Q); }
  else {
    ec_mul_shared(&E, &g_chain, eph, 2);
    if (!qchain) { ec_chain_build(&local, &Q); qchain = &local; }
    ec_mul_shared(&S, qchain, eph, 2);
  }
  CHECK(ec_to_bytes(eout, &E) && ec_to_bytes(s, &S));
  ec_combine(ss, ss, s, eout, k->ecq, kdf_sha3);
  explicit_bzero(&S, sizeof S); explicit_bzero(s, sizeof s);
  mc_mark(0);
}
static void hybrid_encaps(key_slot *k, uint8_t ss[32], uint8_t eout[64], const ec_sc *eph, const ec_chain *qchain) {
  hybrid_encaps_inner(k, ss, eout, eph, qchain);
  if (scheme >= MASKED_SEED) mc_burn();
}

/* ------------------------------------------------------------------ one decapsulation request; returns 1 on a hit */
static int serve(key_slot *k, const uint8_t *ct, uint8_t ss[32], const uint8_t *epoint) {
  uint64_t now = mono();
  int hit = 0;
  ec_sc xs = {{0, 0, 0, 0}};                     /* encrypted key: the scalar while it is in use */
  integrate(now);
  switch (scheme) {
  case SEED_ONLY: {
    uint8_t pk[1184], sk[2400];
    CHECK(mlkem_keypair_derand(pk, sk, k->seed) == 0 && mlkem_dec(ss, ct, sk) == 0);
    explicit_bzero(sk, sizeof sk);
    exposure_byte_ns += 2400 * (mono() - now);
    break;
  }
  case EXPANDED_API:
  case SECRET_MAPPING:
    CHECK(mlkem_dec(ss, ct, k->dk) == 0);
    hit = 1;
    break;
  case SHIELDED: {                               /* decrypt the key, use it, encrypt it under a fresh pre-key */
    uint8_t key[32], stream[2432], sk[2400];
    uint64_t pad[4];
    mlk_sha3_256(key, k->prekey, PREKEY_BYTES);
    mlk_shake256(stream, sizeof stream, key, 32);
    for (int i = 0; i < 2400; i++) sk[i] = k->dk[i] ^ stream[i];
    memcpy(pad, stream + 2400, 32);
    for (int i = 0; i < 4; i++) xs.v[i] = k->ecx.v[i] ^ pad[i];
    CHECK(mlkem_dec(ss, ct, sk) == 0);
    mc_bytes(k->prekey, PREKEY_BYTES);
    mlk_sha3_256(key, k->prekey, PREKEY_BYTES);
    mlk_shake256(stream, sizeof stream, key, 32);
    for (int i = 0; i < 2400; i++) k->dk[i] = sk[i] ^ stream[i];
    memcpy(pad, stream + 2400, 32);
    for (int i = 0; i < 4; i++) k->ecx.v[i] = xs.v[i] ^ pad[i];
    explicit_bzero(pad, sizeof pad);
    explicit_bzero(sk, sizeof sk); explicit_bzero(stream, sizeof stream); explicit_bzero(key, sizeof key);
    exposure_byte_ns += 2400 * (mono() - now);
    hit = 1;
    break;
  }
  case EXPANDED_CACHED:
    plain_decaps(ss, ct, &k->pub, &k->s[0], k->z_plain);
    hit = 1;
    break;
  case PLAIN_RETENTION: {
    ensure_public(k, now);
    if (k->has_secret && expired(k, now)) { drop_secret(k, now); expirations++; }
    hit = k->has_secret;
    if (!hit) {
      uint8_t pk[1184], sk[2400];
      CHECK(mlkem_keypair_derand(pk, sk, k->seed) == 0);
      mlk_unpack_sk(&k->s[0], sk); memcpy(k->z_plain, sk + 2368, 32);
      explicit_bzero(sk, sizeof sk);
      exposure_byte_ns += 2400 * (mono() - now);
      if (retain_secret && reserve(k, 1, secret_bytes(), now)) { k->has_secret = 1; k->birth = k->last_refresh = now; retained_bytes += secret_bytes(); unshared_now += secret_bytes(); }
    }
    plain_decaps(ss, ct, &k->pub, &k->s[0], k->z_plain);
    if (!k->has_secret) { explicit_bzero(k->s, sizeof k->s); explicit_bzero(k->z_plain, 32); }
    if (!k->has_public) memset(&k->pub, 0, sizeof k->pub);
    break;
  }
  case MASKED_SEED:
  case MASKED_SEED_FULL: {                       /* Boolean shares of the seed, refreshed at every use */
    mlk_polyvec w[2];
    mc_public p;
    uint8_t rho[32], sigma[2][32], ek[1184];
    note_age(now - k->seed_refresh);
    mc_refresh_bytes2(k->d_sh); mc_refresh_bytes2(k->z_sh);
    if (hybrid) ec_sc_refresh(k->ecx_sh, 2);
    k->seed_refresh = now;
    if (scheme == MASKED_SEED_FULL) { mc_keygen(w, ek, (const uint8_t (*)[32])k->d_sh); mc_public_from_ek(&p, ek); }
    else { mc_secret_from_seed(w, rho, sigma, (const uint8_t (*)[32])k->d_sh); explicit_bzero(sigma, sizeof sigma); }
    mc_decaps(ss, ct, scheme == MASKED_SEED_FULL ? &p : &k->pub, w, (const uint8_t (*)[32])k->z_sh);
    explicit_bzero(w, sizeof w);
    break;
  }
  case MASKED_RETENTION: {
    mlk_polyvec w[2];
    uint8_t rho[32], sigma[2][32], dw[2][32], zw[2][32];
    ensure_public(k, now);
    if (k->has_secret && expired(k, now)) { drop_secret(k, now); expirations++; }
    hit = k->has_secret;
    if (at_use()) {                              /* the stored seed shares are replaced before they are used */
      note_age(now - k->seed_refresh);
      mc_refresh_bytes(k->d_sh, shares); mc_refresh_bytes(k->z_sh, shares);
      if (hybrid) ec_sc_refresh(k->ecx_sh, shares);
      k->seed_refresh = now;
    }
    mc_working_bytes(zw, k->z_sh, shares);
    if (hit) {
      uint64_t age = now - k->last_refresh;
      note_age(age);
      age_sum += age; age_count++;
      if (at_use()) { refresh_stored(k); k->last_refresh = now; refreshes_use++; }
      if (compressed) mc_working_from3c(w, k->s, k->sigma);
      else if (shares == 3) mc_working_from3(w, k->s);
      else if (refresh == REFRESH_PERIODIC) mc_working_from2(w, k->s);
      else { w[0] = k->s[0]; w[1] = k->s[1]; }   /* two stored shares used directly */
    } else {                                     /* the secret vector is derived from the shared seed */
      mc_working_bytes(dw, k->d_sh, shares);
      mc_secret_from_seed(w, rho, sigma, (const uint8_t (*)[32])dw);
      explicit_bzero(sigma, sizeof sigma); explicit_bzero(dw, sizeof dw);
      if (retain_secret && reserve(k, 1, secret_bytes(), now)) { /* the stored representation differs from the pair used in this call */
        if (compressed) mc_store3c(k->s, k->sigma, w);
        else if (shares == 3) mc_store3(k->s, w);
        else { k->s[0] = w[0]; k->s[1] = w[1]; if (refresh != REFRESH_NONE) mc_refresh2(k->s); }
        k->has_secret = 1; k->birth = k->last_refresh = now; retained_bytes += secret_bytes();
      }
    }
    mc_decaps(ss, ct, &k->pub, w, (const uint8_t (*)[32])zw);
    explicit_bzero(w, sizeof w); explicit_bzero(zw, sizeof zw);
    if (!k->has_public) memset(&k->pub, 0, sizeof k->pub);
    break;
  }
  }
  if (hybrid) hybrid_decaps(k, ss, epoint, &xs);
  explicit_bzero(&xs, sizeof xs);
  if (retained_bytes > peak_retained) peak_retained = retained_bytes;
  k->last_use = now;
  count_request(k);
  return hit;
}

/* ------------------------------------------------------------------ one encapsulation request; returns 1 if the public record was retained */
static int serve_encaps(key_slot *k, const uint8_t m[32], uint8_t ct[1088], uint8_t ss[32], uint8_t eout[64], const ec_sc *eph) {
  uint64_t now = mono();
  int hit = 0;
  uint8_t msh[2][32];
  mc_public local;
  integrate(now);
  switch (scheme) {
  case SEED_ONLY:                                /* library call: the public matrix is expanded in every call */
    CHECK(mlkem_enc_derand(ct, ss, k->ek, m) == 0);
    break;
  case EXPANDED_CACHED:
    plain_encaps(ct, ss, &k->pub, m);
    hit = 1;
    break;
  case PLAIN_RETENTION:
    hit = k->has_public;
    ensure_public(k, now);
    plain_encaps(ct, ss, &k->pub, m);
    break;
  case MASKED_SEED_FULL:                         /* share-based, no retained record */
    mc_split_bytes(msh, 2, m);
    mc_public_from_ek(&local, k->ek);
    mc_encaps(ct, ss, &local, (const uint8_t (*)[32])msh);
    break;
  case MASKED_SEED:                              /* share-based, permanent records */
    mc_split_bytes(msh, 2, m);
    mc_encaps(ct, ss, &k->pub, (const uint8_t (*)[32])msh);
    hit = 1;
    break;
  case MASKED_RETENTION:                         /* share-based, records under the byte budget */
    hit = k->has_public;
    mc_split_bytes(msh, 2, m);
    ensure_public(k, now);
    mc_encaps(ct, ss, &k->pub, (const uint8_t (*)[32])msh);
    break;
  default:
    CHECK(!"this scheme has no encapsulation mode");
  }
  explicit_bzero(msh, sizeof msh);
  if (hybrid) hybrid_encaps(k, ss, eout, eph, public_bytes() > sizeof(mc_public) && scheme != MASKED_SEED_FULL ? &k->chain : NULL);
  if (!k->has_public && (scheme == PLAIN_RETENTION || scheme == MASKED_RETENTION)) { memset(&k->pub, 0, sizeof k->pub); memset(&k->chain, 0, sizeof k->chain); }
  if (retained_bytes > peak_retained) peak_retained = retained_bytes;
  k->last_use = now;
  count_request(k);
  return hit;
}

/* ------------------------------------------------------------------ enrolment of one key under the current scheme */
/* `store` is the long-term storage of schemes that keep the 2400-byte key; `patterns`, if given, receives the unshared
 * secrets of this key for the memory search (seed d, rejection value z, encoded and decoded secret vector) */
static void enrol(key_slot *k, uint8_t *store, uint8_t *patterns) {
  uint8_t seed[64], sk[2400];
  int seed_shares = scheme == MASKED_RETENTION ? shares : 2;
  ec_sc x = {{0, 0, 0, 0}};
  entropy(seed, 64);
  CHECK(mlkem_keypair_derand(k->ek, sk, seed) == 0);
  if (hybrid) {                                  /* an independent key of the curve component */
    ec_pt Q;
    do entropy(x.v, 32); while (!ec_sc_below_q(&x) || !(x.v[0] | x.v[1] | x.v[2] | x.v[3]));
    ec_mul_plain(&Q, &x, &EC_G);
    CHECK(ec_to_bytes(k->ecq, &Q));
    if (patterns) memcpy(patterns + 256, x.v, 32);
  }
  if (patterns) {
    mlk_polyvec plain;
    mlk_unpack_sk(&plain, sk);
    memcpy(patterns, seed, 32); memcpy(patterns + 64, seed + 32, 32); memcpy(patterns + 128, sk, 48); memcpy(patterns + 192, plain.vec[0].coeffs, 64);
    explicit_bzero(&plain, sizeof plain);
  }
  if (encaps_mode) {                             /* the encapsulating side holds no long-term secret */
    if (scheme == EXPANDED_CACHED || scheme == MASKED_SEED) { mc_public_from_ek(&k->pub, k->ek); stored_bytes += public_bytes(); }
    if ((scheme == EXPANDED_CACHED || scheme == MASKED_SEED) && public_bytes() > sizeof(mc_public)) build_chain(k);
    explicit_bzero(seed, sizeof seed); explicit_bzero(sk, sizeof sk); explicit_bzero(&x, sizeof x);
    return;
  }
  if (scheme == SEED_ONLY || scheme == PLAIN_RETENTION) { memcpy(k->seed, seed, 64); unshared_now += 64; stored_bytes += 64; }
  if (scheme >= MASKED_SEED) { mc_split_bytes(k->d_sh, seed_shares, seed); mc_split_bytes(k->z_sh, seed_shares, seed + 32); stored_bytes += 64 * (uint64_t)seed_shares; }
  if (scheme == EXPANDED_API || scheme == SECRET_MAPPING) { k->dk = store; memcpy(k->dk, sk, 2400); unshared_now += 2400; stored_bytes += 2400; }
  if (scheme == SHIELDED) {
    uint8_t key[32], stream[2432];
    uint64_t pad[4];
    k->dk = store;
    CHECK((k->prekey = malloc(PREKEY_BYTES)) != NULL);
    mc_bytes(k->prekey, PREKEY_BYTES); mlk_sha3_256(key, k->prekey, PREKEY_BYTES); mlk_shake256(stream, sizeof stream, key, 32);
    for (int i = 0; i < 2400; i++) k->dk[i] = sk[i] ^ stream[i];
    memcpy(pad, stream + 2400, 32);
    for (int i = 0; i < 4; i++) k->ecx.v[i] = x.v[i] ^ pad[i];
    if (hybrid) stored_bytes += 32;
    explicit_bzero(pad, sizeof pad);
    explicit_bzero(stream, sizeof stream); explicit_bzero(key, sizeof key);
    stored_bytes += 2400 + PREKEY_BYTES;
  }
  if (scheme == EXPANDED_CACHED) {
    mc_public_from_ek(&k->pub, k->ek); mlk_unpack_sk(&k->s[0], sk); memcpy(k->z_plain, sk + 2368, 32);
    unshared_now += sizeof(mlk_polyvec) + 32; stored_bytes += public_bytes() + sizeof(mlk_polyvec) + 32;
  }
  if (scheme == MASKED_SEED) { mc_public_from_ek(&k->pub, k->ek); stored_bytes += public_bytes(); }
  if (hybrid && scheme >= MASKED_SEED) { ec_sc_split(k->ecx_sh, seed_shares, &x); stored_bytes += 32 * (uint64_t)seed_shares; }
  else if (hybrid && scheme != SHIELDED) { k->ecx = x; unshared_now += 32; stored_bytes += 32; }
  explicit_bzero(seed, sizeof seed); explicit_bzero(sk, sizeof sk); explicit_bzero(&x, sizeof x);
}
static uint8_t *key_storage(size_t keys) {
  uint8_t *store = NULL;
  if (encaps_mode) return NULL;
  if (scheme == EXPANDED_API || scheme == SHIELDED) { store = mmap(NULL, 2400 * keys, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); CHECK(store != MAP_FAILED && mlock(store, 2400 * keys) == 0); }
  if (scheme == SECRET_MAPPING) {
    int fd = (int)syscall(SYS_memfd_secret, 0);
    CHECK(fd >= 0 && ftruncate(fd, (off_t)(2400 * keys)) == 0);
    store = mmap(NULL, 2400 * keys, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(store != MAP_FAILED);
  }
  return store;
}

/* ------------------------------------------------------------------ known-answer tests */
static int hex(const char *s, uint8_t *out, size_t n) {
  if (strlen(s) != 2 * n) return 0;
  for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0; out[i] = (uint8_t)v; }
  return 1;
}
/* every decapsulation path of the study must give the expected shared secret */
static int decaps_paths(const uint8_t *dk, const uint8_t *ct, const uint8_t *K) {
  mc_public p;
  mlk_polyvec plain, s2[2], s3[3], w[2];
  uint8_t z2[2][32], z3[3][32], zw[2][32], out[32];
  int bad = 0;
  mc_public_from_ek(&p, dk + 1152); mlk_unpack_sk(&plain, dk);
  CHECK(mlkem_dec(out, ct, dk) == 0); bad |= memcmp(K, out, 32) != 0;                     /* library */
  plain_decaps(out, ct, &p, &plain, dk + 2368); bad |= memcmp(K, out, 32) != 0;            /* retained record, unprotected */
  mc_split(s2, 2, &plain); mc_split_bytes(z2, 2, dk + 2368); mc_refresh2(s2); mc_refresh_bytes2(z2);
  mc_decaps(out, ct, &p, s2, (const uint8_t (*)[32])z2); bad |= memcmp(K, out, 32) != 0;   /* two stored shares, used directly */
  mc_working_from2(w, s2); mc_working_bytes(zw, z2, 2);
  mc_decaps(out, ct, &p, w, (const uint8_t (*)[32])zw); bad |= memcmp(K, out, 32) != 0;    /* two stored shares, masked copy */
  mc_split(s3, 3, &plain); mc_split_bytes(z3, 3, dk + 2368); mc_refresh3(s3); mc_refresh_bytes3(z3);
  mc_working_from3(w, s3); mc_working_bytes(zw, z3, 3);
  mc_decaps(out, ct, &p, w, (const uint8_t (*)[32])zw); bad |= memcmp(K, out, 32) != 0;    /* three stored shares */
  return bad;
}
/* the complete share-based path from a stored seed: derivation, storage in three shares, refresh, working pair */
static int seed_path(const uint8_t seed[64], const uint8_t *ek, const uint8_t *ct, const uint8_t *K) {
  mc_public p;
  mlk_polyvec a[2], s3[3], w[2];
  uint8_t d3[3][32], z3[3][32], dw[2][32], zw[2][32], rho[32], sigma[2][32], out[32];
  int bad = 0;
  mc_public_from_ek(&p, ek);
  mc_split_bytes(d3, 3, seed); mc_split_bytes(z3, 3, seed + 32);
  mc_refresh_bytes3(d3); mc_refresh_bytes3(z3);
  mc_working_bytes(dw, d3, 3); mc_working_bytes(zw, z3, 3);
  mc_secret_from_seed(a, rho, sigma, (const uint8_t (*)[32])dw);
  mc_store3(s3, a);
  mc_decaps(out, ct, &p, a, (const uint8_t (*)[32])zw); bad |= memcmp(K, out, 32) != 0;    /* call that derives the state */
  mc_refresh3(s3); mc_working_from3(w, s3); mc_working_bytes(zw, z3, 3);
  mc_decaps(out, ct, &p, w, (const uint8_t (*)[32])zw); bad |= memcmp(K, out, 32) != 0;    /* later call on the stored state */
  {                                              /* the same with the third share kept as a seed */
    mlk_polyvec c2[2];
    uint8_t sg[32];
    mc_working_bytes(dw, d3, 3);
    mc_secret_from_seed(a, rho, sigma, (const uint8_t (*)[32])dw);
    mc_store3c(c2, sg, a);
    mc_refresh3c(c2, sg); mc_refresh3c(c2, sg); mc_working_from3c(w, c2, sg); mc_working_bytes(zw, z3, 3);
    mc_decaps(out, ct, &p, w, (const uint8_t (*)[32])zw); bad |= memcmp(K, out, 32) != 0;
  }
  return bad;
}
/* lines: "keygen d z ek dk" | "encaps ek m c K" | "decaps dk c K" | "decaps_seed seed c K" |
 * "input_ek|input_dk|input_ct|input_seed hex expected" */
static int run_kat(const char *path) {
  static char line[16384], f[5][8192];
  static uint8_t d[64], z[32], ek[1184], dk[2400], ct[1088], K[32], m[32], out[32], ct2[1088], ek2[1184], any[4096];
  FILE *file = fopen(path, "r");
  long total[4] = {0, 0, 0, 0}, failed[4] = {0, 0, 0, 0};
  CHECK(file != NULL);
  while (fgets(line, sizeof line, file)) {
    int fields = sscanf(line, "%8191s %8191s %8191s %8191s %8191s", f[0], f[1], f[2], f[3], f[4]);
    if (fields == 5 && !strcmp(f[0], "keygen")) {
      mlk_polyvec s[2], s3[3], w[2], plain;
      uint8_t d3[3][32], dw[2][32];
      int bad = 0;
      CHECK(hex(f[1], d, 32) && hex(f[2], z, 32) && hex(f[3], ek, 1184) && hex(f[4], dk, 2400));
      mc_split_bytes(d3, 3, d); mc_refresh_bytes3(d3); mc_working_bytes(dw, d3, 3);
      mc_keygen(s, ek2, (const uint8_t (*)[32])dw);
      mc_store3(s3, s); mc_refresh3(s3); mc_working_from3(w, s3);
      mlk_unpack_sk(&plain, dk);
      bad |= memcmp(ek, ek2, 1184) != 0;
      for (int j = 0; j < MC_K; j++) for (int i = 0; i < MC_N; i++) {
        bad |= (s[0].vec[j].coeffs[i] + s[1].vec[j].coeffs[i]) % MC_Q != plain.vec[j].coeffs[i];
        bad |= (w[0].vec[j].coeffs[i] + w[1].vec[j].coeffs[i]) % MC_Q != plain.vec[j].coeffs[i];
        bad |= (s3[0].vec[j].coeffs[i] + s3[1].vec[j].coeffs[i] + s3[2].vec[j].coeffs[i]) % MC_Q != plain.vec[j].coeffs[i];
      }
      bad |= memcmp(dk + 1152, ek, 1184) != 0 || memcmp(dk + 2368, z, 32) != 0;
      total[0]++; failed[0] += bad;
    } else if (fields == 5 && !strcmp(f[0], "encaps")) {
      mc_public p;
      uint8_t msh[2][32];
      int bad = 0;
      CHECK(hex(f[1], ek, 1184) && hex(f[2], m, 32) && hex(f[3], ct, 1088) && hex(f[4], K, 32));
      mc_public_from_ek(&p, ek); mc_split_bytes(msh, 2, m);
      mc_encaps(ct2, out, &p, (const uint8_t (*)[32])msh);
      bad |= memcmp(ct, ct2, 1088) != 0 || memcmp(K, out, 32) != 0;
      plain_encaps(ct2, out, &p, m);
      bad |= memcmp(ct, ct2, 1088) != 0 || memcmp(K, out, 32) != 0;
      total[1]++; failed[1] += bad;
    } else if (fields == 4 && !strcmp(f[0], "decaps")) {
      CHECK(hex(f[1], dk, 2400) && hex(f[2], ct, 1088) && hex(f[3], K, 32));
      total[2]++; failed[2] += decaps_paths(dk, ct, K);
    } else if (fields == 4 && !strcmp(f[0], "decaps_seed")) {
      CHECK(hex(f[1], d, 64) && hex(f[2], ct, 1088) && hex(f[3], K, 32));
      CHECK(mlkem_keypair_derand(ek, dk, d) == 0);
      total[2]++; failed[2] += decaps_paths(dk, ct, K) | seed_path(d, ek, ct, K);
    } else if (fields == 3 && !strncmp(f[0], "input_", 6)) {
      size_t bytes = strlen(f[1]) / 2;
      int expected_valid = atoi(f[2]), valid = 0;
      CHECK(strlen(f[1]) % 2 == 0 && bytes <= sizeof any && hex(f[1], any, bytes));
      if (!strcmp(f[0], "input_ek")) valid = bytes == 1184 && mlkem_check_pk(any) == 0;
      else if (!strcmp(f[0], "input_dk")) valid = bytes == 2400 && mlkem_check_sk(any) == 0;
      else if (!strcmp(f[0], "input_ct")) valid = bytes == 1088;
      else if (!strcmp(f[0], "input_seed")) valid = bytes == 64;
      else CHECK(!"unknown input line");
      total[3]++; failed[3] += valid != expected_valid;
    } else CHECK(line[0] == '\n' || line[0] == '#');
  }
  fclose(file);
  puts("function,tests,failed");
  printf("Key generation,%ld,%ld\nEncapsulation,%ld,%ld\nDecapsulation,%ld,%ld\nInput checking,%ld,%ld\n", total[0], failed[0], total[1], failed[1],
         total[2], failed[2], total[3], failed[3]);
  return 0;
}

/* ------------------------------------------------------------------ cost of single operations */
static int perf_fd = -1;
static void cycles_open(void) {
  struct perf_event_attr pe;
  memset(&pe, 0, sizeof pe); pe.type = PERF_TYPE_HARDWARE; pe.size = sizeof pe; pe.config = PERF_COUNT_HW_CPU_CYCLES; pe.exclude_kernel = 1; pe.exclude_hv = 1;
  perf_fd = (int)syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0);
  CHECK(perf_fd >= 0);
}
static uint64_t cycles(void) { uint64_t v; CHECK(read(perf_fd, &v, 8) == 8); return v; }
#define COST(label, ...) do { for (int i_ = 0; i_ < iterations + 200; i_++) { uint64_t r0_ = mc_drawn, a_ = cycles(); __VA_ARGS__; uint64_t b_ = cycles(); if (i_ >= 200) { c[i_ - 200] = b_ - a_; drawn += mc_drawn - r0_; } } \
  double sum_ = 0; for (int i_ = 0; i_ < iterations; i_++) sum_ += (double)c[i_]; \
  qsort(c, (size_t)iterations, 8, cmp_u64); printf("\"%s\",%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%.1f,%.1f\n", label, iterations, c[iterations / 2], c[iterations / 4], c[3 * iterations / 4], sum_ / iterations, (double)drawn / iterations); drawn = 0; } while (0)
static int run_cost(int iterations) {
  static uint8_t pk[1184], pk2[1184], sk[2400], ct[1088], ct2[1088], s1[32], s2[32], seed[64], coins[32], m[32];
  static mc_public P;
  static int16_t masks[MC_K * MC_N];
  mlk_polyvec plain, sh2[2], sh3[3], w[2], sd[2];
  uint8_t z2[2][32], z3[3][32], d2[2][32], d3[3][32], m2[2][32], zw[2][32], rho[32], sig[2][32];
  uint64_t *c = malloc((size_t)iterations * 8), drawn = 0;
  CHECK(c != NULL);
  cycles_open();
  entropy(seed, 64); entropy(coins, 32); entropy(m, 32);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0 && mlkem_enc_derand(ct, s1, pk, coins) == 0);
  mc_public_from_ek(&P, pk); mlk_unpack_sk(&plain, sk); mc_split(sh2, 2, &plain); mc_split(sh3, 3, &plain);
  mc_split_bytes(z2, 2, sk + 2368); mc_split_bytes(z3, 3, sk + 2368); mc_split_bytes(d2, 2, seed); mc_split_bytes(d3, 3, seed); mc_split_bytes(m2, 2, m);
  puts("operation,iterations,median_cycles,p25_cycles,p75_cycles,mean_cycles,random_bytes");
  COST("Unprotected key generation", CHECK(mlkem_keypair_derand(pk2, sk, seed) == 0));
  COST("Unprotected encapsulation", CHECK(mlkem_enc_derand(ct2, s2, pk, coins) == 0));
  COST("Unprotected decapsulation", CHECK(mlkem_dec(s2, ct, sk) == 0));
  COST("Unprotected decapsulation with a retained public record", plain_decaps(s2, ct, &P, &plain, sk + 2368));
  COST("Unprotected encapsulation with a retained public record", plain_encaps(ct2, s2, &P, m));
  COST("Public record from the encapsulation key", mc_public_from_ek(&P, pk));
  COST("Masked decapsulation", mc_decaps(s2, ct, &P, sh2, (const uint8_t (*)[32])z2));
  COST("Masked encapsulation", mc_encaps(ct2, s2, &P, (const uint8_t (*)[32])m2));
  COST("Masked derivation of the secret vector from the seed", mc_secret_from_seed(sd, rho, sig, (const uint8_t (*)[32])d2));
  COST("Masked key generation", mc_keygen(sd, pk2, (const uint8_t (*)[32])d2));
  COST("Refresh of two stored shares", mc_refresh2(sh2));
  COST("Refresh of three stored shares", mc_refresh3(sh3));
  COST("Working pair from two stored shares", mc_working_from2(w, sh2));
  COST("Working pair from three stored shares", mc_working_from3(w, sh3));
  COST("Storing a derived pair as three shares", mc_store3(sh3, sd));
  { static mlk_polyvec c2[2], ex; static uint8_t sg[32];
    mc_store3c(c2, sg, sd);
    COST("Expansion of the third share from its seed", mc_expand(&ex, sg));
    COST("Refresh of two stored shares and the seed of the third", mc_refresh3c(c2, sg));
    COST("Working pair from two stored shares and the seed of the third", mc_working_from3c(w, c2, sg));
    COST("Storing a derived pair as two shares and a seed", mc_store3c(c2, sg, sd)); }
  COST("Refresh of the stored seed and rejection value, three shares", { mc_refresh_bytes3(d3); mc_refresh_bytes3(z3); });
  COST("Working pair of 32 shared bytes", mc_working_bytes(zw, z3, 3));
  COST("Uniform masks modulo q for one secret vector", mc_modq(masks, MC_K * MC_N));
  COST("Masked permutation", { static mc_sponge sp; mc_permute(&sp); });
  COST("Masked binomial sampling of one polynomial", { static uint8_t b[2][128]; int16_t r0[256], r1[256]; mc_cbd2(r0, r1, (const uint8_t (*)[128])b); });
  COST("Masked interval test of one polynomial", { static int16_t a1[256], a2[256]; mc_range(a1, a2, mc_lo_msg, mc_len_msg); });
  { ec_sc x, e2[2], e3[3], w2[3];
    ec_pt Pp, Pr, R;
    static ec_chain ch;
    uint8_t enc[64], enc2[64], kk[32], k1[32], k2[32];
    ec_fe fa, fb;
    volatile uint64_t keep = 0;
    ec_sc_random(&x); ec_mul_plain(&Pp, &x, &EC_G); CHECK(ec_to_bytes(enc, &Pp) && ec_from_bytes(&Pp, enc));
    ec_sc_random(&x); ec_sc_split(e2, 2, &x); ec_sc_split(e3, 3, &x);
    mc_bytes(fa.v, 32); mc_bytes(fb.v, 32); mc_bytes(k1, 32); mc_bytes(k2, 32);
    ec_chain_build(&ch, &Pp); ec_mul_plain(&R, &x, &Pp);
    COST("Curve: 100 field multiplications", { for (int q_ = 0; q_ < 100; q_++) ec_fe_mul(&fa, &fa, &fb); keep = fa.v[0]; });
    COST("Curve: validation of a received point", CHECK(ec_from_bytes(&Pr, enc)));
    COST("Curve: unprotected scalar multiplication", ec_mul_plain(&R, &x, &Pp));
    COST("Curve: scalar blinded by a 128-bit multiple of the group order", ec_mul_blinded(&R, &x, &Pp));
    COST("Curve: additive splitting with independent passes, two shares", ec_mul_split(&R, e2, 2, &Pp));
    COST("Curve: additive splitting with independent passes, three shares", ec_mul_split(&R, e3, 3, &Pp));
    COST("Curve: doubling chain of a point", ec_chain_build(&ch, &Pp));
    COST("Curve: share-wise evaluation on a chain, two shares", ec_mul_shared(&R, &ch, e2, 2));
    COST("Curve: share-wise evaluation on a chain, three shares", ec_mul_shared(&R, &ch, e3, 3));
    COST("Curve: share-wise scalar multiplication, two shares", { Pr = Pp; ec_randomize(&Pr); ec_chain_build(&ch, &Pr); ec_mul_shared(&R, &ch, e2, 2); });
    COST("Curve: share-wise scalar multiplication, three shares", { Pr = Pp; ec_randomize(&Pr); ec_chain_build(&ch, &Pr); ec_mul_shared(&R, &ch, e3, 3); });
    COST("Curve: affine coordinates of the result", CHECK(ec_to_bytes(enc2, &R)));
    COST("Curve: refresh of two stored scalar shares", ec_sc_refresh(e2, 2));
    COST("Curve: refresh of three stored scalar shares", ec_sc_refresh(e3, 3));
    COST("Curve: working pair from two stored scalar shares", ec_sc_working(w2, e2, 2));
    COST("Curve: working pair from three stored scalar shares", ec_sc_working(w2, e3, 3));
    COST("Combiner with the hash function of GOST R 34.11-2012", ec_combine(kk, k1, k2, enc, enc2, 0));
    COST("Combiner with SHA3-256", ec_combine(kk, k1, k2, enc, enc2, 1));
    (void)keep; }
  return 0;
}

/* ------------------------------------------------------------------ input-dependent timing of one operation */
typedef struct { double n, mean, m2; } moments;
static void push(moments *m, double x) { m->n += 1; double d = x - m->mean; m->mean += d / m->n; m->m2 += d * (x - m->mean); }
static double welch(const moments *a, const moments *b) { return (a->mean - b->mean) / sqrt(a->m2 / (a->n - 1) / a->n + b->m2 / (b->n - 1) / b->n); }
static volatile uint64_t sink;
/* stored share format selected by a variant name: "masked" (three shares), "masked3c" (third share as a seed),
 * "masked2" (two shares) */
static int share_format(const char *variant) { return !strncmp(variant, "masked3c", 8) ? 2 : !strncmp(variant, "masked2", 7) ? 1 : 0; }
/* every input is prepared before the timed loop and both classes are read from one array in the same order;
 * variants: plain, masked, masked3c, masked2 (decapsulation), plain_enc, masked_enc (encapsulation, the input is the message) */
static int run_timing(const char *variant, size_t n) {
  static uint8_t pk[1184], sk[2400], fixed[1088], out[1088], ss[32], seed[64], coins[32];
  static mc_public P;
  mlk_polyvec plain, s3[3], w[2];
  uint8_t z3[3][32], zw[2][32], msh[2][32], sg[32];
  int masked = !strncmp(variant, "masked", 6), enc = strstr(variant, "_enc") != NULL, format = share_format(variant);
  size_t width = enc ? 32 : 1088;
  const char *names[4] = {enc ? "Identical classes, copies of one fixed message (A/A control)" : "Identical classes, copies of one fixed ciphertext (A/A control)",
                          enc ? "Fixed versus random messages" : "Fixed versus random valid ciphertexts",
                          "Valid versus invalid ciphertexts", "Positive control: a chain of multiplications added to one class"};
  uint8_t *in = malloc(2 * n * width), *cls = malloc(2 * n);
  uint64_t *t[2], *all = malloc(2 * n * 8);
  CHECK(!strcmp(variant, "plain") || !strcmp(variant, "masked") || !strcmp(variant, "masked3c") || !strcmp(variant, "masked2") ||
        !strcmp(variant, "plain_enc") || !strcmp(variant, "masked_enc"));
  CHECK(in && cls && all && (t[0] = malloc(n * 8)) && (t[1] = malloc(n * 8)));
  cycles_open();
  rng_state = 0x9E3779B97F4A7C15ULL;
  entropy(seed, 64); entropy(coins, 32);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0 && mlkem_enc_derand(fixed, ss, pk, coins) == 0);
  if (enc) memcpy(fixed, coins, 32);
  mc_public_from_ek(&P, pk); mlk_unpack_sk(&plain, sk); mc_split_bytes(z3, 3, sk + 2368);
  if (format == 0) mc_split(s3, 3, &plain);
  else { mc_split(s3, 2, &plain); if (format == 2) { mlk_polyvec a[2] = {s3[0], s3[1]}; mc_store3c(s3, sg, a); } }
  puts("test,n_per_class,mean_class0_cycles,mean_class1_cycles,difference_cycles,t_all,t_cropped,crop_cycles,sd_cropped_cycles");
  for (int test = 0; test < 4; test++) {
    size_t left[2] = {n, n}, c[2] = {0, 0};
    if (enc && test == 2) continue;
    for (size_t i = 0; i < 2 * n; i++) {
      uint8_t *x = in + i * width;
      cls[i] = (uint8_t)((rnd() % (left[0] + left[1])) < left[1]);
      left[cls[i]]--;
      if (test == 0 || test == 3 || (test == 1 && !cls[i])) memcpy(x, fixed, width);
      else if (enc) entropy(x, 32);
      else { entropy(coins, 32); CHECK(mlkem_enc_derand(x, ss, pk, coins) == 0); }
      if (test == 2 && cls[i]) x[rnd() % 1088] ^= (uint8_t)(1u << (rnd() % 8));
    }
    for (size_t i = 0; i < 2 * n + 300; i++) {  /* the first 300 calls are a warm-up on the fixed input */
      const uint8_t *x = i < 300 ? fixed : in + (i - 300) * width;
      int klass = i < 300 ? 0 : cls[i - 300];
      if (masked && enc) mc_split_bytes(msh, 2, x);
      if (masked && !enc) {
        if (format == 0) mc_working_from3(w, s3); else if (format == 2) mc_working_from3c(w, s3, sg); else mc_working_from2(w, s3);
        mc_working_bytes(zw, z3, 3);
      }
      uint64_t a = cycles();
      if (enc) { if (masked) mc_encaps(out, ss, &P, (const uint8_t (*)[32])msh); else plain_encaps(out, ss, &P, x); }
      else if (masked) mc_decaps(ss, x, &P, w, (const uint8_t (*)[32])zw);
      else plain_decaps(ss, x, &P, &plain, sk + 2368);
      if (test == 3 && klass) { uint64_t v = ss[0]; for (int k = 0; k < (masked ? 64 : 8); k++) v = (v ^ (v >> 7)) * 0x9E3779B97F4A7C15ULL; sink = v; }
      uint64_t b = cycles();
      if (i >= 300) t[klass][c[klass]++] = b - a;
    }
    memcpy(all, t[0], n * 8); memcpy(all + n, t[1], n * 8);
    qsort(all, 2 * n, 8, cmp_u64);
    uint64_t crop = all[(size_t)(0.95 * (double)(2 * n - 1))];
    moments m[2] = {{0, 0, 0}, {0, 0, 0}}, mc[2] = {{0, 0, 0}, {0, 0, 0}};
    for (int k = 0; k < 2; k++) for (size_t i = 0; i < n; i++) { push(&m[k], (double)t[k][i]); if (t[k][i] <= crop) push(&mc[k], (double)t[k][i]); }
    printf("\"%s\",%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%" PRIu64 ",%.3f\n", names[test], n, m[0].mean, m[1].mean, m[1].mean - m[0].mean,
           welch(&m[1], &m[0]), welch(&mc[1], &mc[0]), crop, sqrt(mc[0].m2 / (mc[0].n - 1)));
  }
  return 0;
}

/* ------------------------------------------------------------------ class-structured load for telemetry comparisons */
/* comparison "aa": identical work; "data": 256 copies of one ciphertext versus 256 random valid ciphertexts, at full
 * speed; "state": retained state versus derivation from the seed at a fixed request rate. With hold_ns > 0 every
 * reply is held until hold_ns after the start of its processing, by sleeping or by busy waiting.
 * variant "plain": unprotected with a retained public record; "masked", "masked3c", "masked2": share-based. */
static int run_load(const char *variant, const char *comparison, int blocks_per_class, double block_s, uint64_t seed_value_,
                    double rate_hz, uint64_t hold_ns, int busy) {
  static uint8_t pk[1184], sk[2400], ss[32], seed[64], coins[32], pool[256][1088], copies[256][1088];
  static mc_public P;
  mlk_polyvec plain, s3[3], tmp3[3], w[2];
  uint8_t z3[3][32], d3[3][32], zw[2][32], dw[2][32], rho[32], sigma[2][32], sg[32], sg2[32];
  int masked = !strncmp(variant, "masked", 6), is_state = !strcmp(comparison, "state"), is_data = !strcmp(comparison, "data");
  int format = share_format(variant);
  int total = 2 * blocks_per_class, remaining[2] = {blocks_per_class, blocks_per_class};
  CHECK((masked || !strcmp(variant, "plain")) && (is_state || is_data || !strcmp(comparison, "aa")));
  entropy(seed, 64);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0);
  mc_public_from_ek(&P, pk); mlk_unpack_sk(&plain, sk); mc_split_bytes(z3, 3, sk + 2368); mc_split_bytes(d3, 3, seed);
  if (format == 0) mc_split(s3, 3, &plain);
  else { mc_split(s3, 2, &plain); if (format == 2) { mlk_polyvec a[2] = {s3[0], s3[1]}; mc_store3c(s3, sg, a); } }
  for (int i = 0; i < 256; i++) { entropy(coins, 32); CHECK(mlkem_enc_derand(pool[i], ss, pk, coins) == 0); }
  for (int i = 0; i < 256; i++) memcpy(copies[i], pool[0], 1088);
  static uint8_t epool[256][64];                 /* hybrid variants: received points, own point, scalar and its shares */
  static ec_chain lch;
  uint8_t lq[64], ls[64];
  ec_sc lx, lsh[2], lw[2];
  if (load_hybrid) {
    ec_pt T;
    ec_sc e;
    ec_sc_random(&lx); ec_mul_plain(&T, &lx, &EC_G); CHECK(ec_to_bytes(lq, &T)); ec_sc_split(lsh, 2, &lx);
    for (int i = 0; i < 256; i++) { ec_sc_random(&e); ec_mul_plain(&T, &e, &EC_G); CHECK(ec_to_bytes(epool[i], &T)); }
  }
  rng_state = seed_value_;
  puts("block,class,start_ns,end_ns,operations");
  for (int blk = 0; blk < total; blk++) {
    int cls = (int)(rnd() % (uint64_t)(remaining[0] + remaining[1])) < remaining[1];
    remaining[cls]--;
    uint64_t start = mono(), end = start + (uint64_t)(block_s * 1e9), ops = 0, next = start;
    uint64_t period = rate_hz > 0 ? (uint64_t)(1e9 / rate_hz) : 0;
    while (mono() < end) {
      const uint8_t *input = is_data && cls ? pool[ops & 255] : copies[ops & 255];
      uint64_t began = mono();
      int derive = is_state && cls;
      if (masked) {
        mc_working_bytes(zw, z3, 3);
        if (derive) {
          mc_working_bytes(dw, d3, 3); mc_secret_from_seed(w, rho, sigma, (const uint8_t (*)[32])dw);
          if (format == 0) mc_store3(tmp3, w); else if (format == 2) mc_store3c(tmp3, sg2, w); else { tmp3[0] = w[0]; tmp3[1] = w[1]; mc_refresh2(tmp3); }
        } else if (format == 0) mc_working_from3(w, s3);
        else if (format == 2) mc_working_from3c(w, s3, sg);
        else mc_working_from2(w, s3);
        mc_decaps(ss, input, &P, w, (const uint8_t (*)[32])zw);
      } else if (derive) {
        uint8_t pk2[1184], work[2400];
        mlk_polyvec s2;
        CHECK(mlkem_keypair_derand(pk2, work, seed) == 0);
        mlk_unpack_sk(&s2, work); plain_decaps(ss, input, &P, &s2, work + 2368);
        explicit_bzero(work, sizeof work); explicit_bzero(&s2, sizeof s2);
      } else plain_decaps(ss, input, &P, &plain, sk + 2368);
      if (load_hybrid) {
        const uint8_t *ep = is_data && cls ? epool[ops & 255] : epool[0];
        ec_pt E, S;
        CHECK(ec_from_bytes(&E, ep));
        if (masked) { ec_sc_working(lw, lsh, 2); ec_randomize(&E); ec_chain_build(&lch, &E); ec_mul_shared(&S, &lch, lw, 2); mc_burn(); }
        else ec_mul_plain(&S, &lx, &E);
        CHECK(ec_to_bytes(ls, &S));
        ec_combine(ss, ss, ls, ep, lq, 0);
      }
      if (hold_ns) { uint64_t target = began + hold_ns; if (busy) { while (mono() < target) { } } else sleep_until(target); }
      if (period) { next += period; sleep_until(next); }
      ops++;
    }
    printf("%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n", blk, cls, start, mono(), ops);
    fflush(stdout);
  }
  return 0;
}

/* ------------------------------------------------------------------ search of the process memory for unshared secrets */
/* after enrolment and use of one key under the current scheme, every writable region of the process is searched for
 * four unshared encodings of its long-term secret; the reference patterns live in one page excluded from the search */
static int run_scan(void) {
  uint8_t *ref = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  static uint8_t ct[1088], ss[32], expect[32], coins[32], epoint[64], shared[64];
  const size_t length[5] = {32, 32, 48, 64, 32};
  const char *what[5] = {"Seed d", "Rejection value z", "Encoded secret vector", "Decoded secret vector", "Scalar of the curve key"};
  long found[5] = {0, 0, 0, 0, 0};
  int kinds = hybrid ? 5 : 4;
  CHECK(ref != MAP_FAILED && !encaps_mode);
  n_keys = 1;
  slots = mmap(NULL, sizeof(key_slot), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(slots != MAP_FAILED && mlock(slots, sizeof(key_slot)) == 0);
  key_slot *k = &slots[0];
  enrol(k, key_storage(1), ref);
  entropy(coins, 32);
  CHECK(mlkem_enc_derand(ct, expect, k->ek, coins) == 0);
  if (hybrid) {
    ec_sc e;
    ec_pt E, S, Q;
    ec_sc_random(&e); CHECK(ec_from_bytes(&Q, k->ecq));
    ec_mul_plain(&E, &e, &EC_G); ec_mul_plain(&S, &e, &Q);
    CHECK(ec_to_bytes(epoint, &E) && ec_to_bytes(shared, &S));
    ec_combine(expect, expect, shared, epoint, k->ecq, kdf_sha3);
    explicit_bzero(&e, sizeof e); explicit_bzero(&S, sizeof S); explicit_bzero(shared, sizeof shared);
  }
  tick_due = mono();
  for (int i = 0; i < n_req; i++) {
    serve(k, ct, ss, hybrid ? epoint : NULL);
    CHECK(memcmp(ss, expect, 32) == 0);
    if (periodic() && i % 10 == 9) tick(mono());
  }
  FILE *maps = fopen("/proc/self/maps", "r");
  char line[512];
  CHECK(maps != NULL);
  while (fgets(line, sizeof line, maps)) {
    unsigned long lo, hi;
    char perms[8];
    if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3 || perms[0] != 'r' || perms[1] != 'w') continue;
    if (strstr(line, "[vvar]") || strstr(line, "[vsyscall]") || lo == (unsigned long)ref) continue;
    for (int j = 0; j < kinds; j++) {
      const uint8_t *at = (const uint8_t *)lo;
      size_t left = hi - lo;
      while (left >= length[j]) {
        const uint8_t *hit = memmem(at, left, ref + 64 * j, length[j]);
        if (!hit) break;
        found[j]++;
        left -= (size_t)(hit - at) + 1; at = hit + 1;
      }
    }
  }
  fclose(maps);
  for (int j = 0; j < kinds; j++) printf("%s,%s,%s,%s,%d,%ld\n", scheme_name[scheme], refresh_name[refresh], compressed ? "3c" : shares == 3 ? "3" : "2", what[j], n_req, found[j]);
  return 0;
}

/* ------------------------------------------------------------------ stack use of the share-based operations and its erasure */
/* mode 0 fills the stack region below the caller with a marker; mode 1 returns how far below the caller the marker was
 * overwritten; mode 2 returns the number of non-zero bytes between `skip` and `extent` bytes below the caller */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"   /* the region is read on purpose after other functions used it */
static __attribute__((noinline)) size_t stack_region(int mode, size_t size, size_t extent, size_t skip) {
  volatile uint8_t pad[size];
  size_t i, count = 0;
  if (mode == 0) { for (i = 0; i < size; i++) pad[i] = 0xA5; return 0; }
  if (mode == 1) { for (i = 0; i < size && pad[i] == 0xA5; i++) { } return size - i; }
  for (i = size - extent; i < size - skip; i++) count += pad[i] != 0;
  return count;
}
#pragma GCC diagnostic pop
/* for each large operation: the stack it uses, and what is left of it after the entry point has scrubbed the stack;
 * the first 128 bytes below the caller hold the frame header of the scrub function and are not counted */
static int run_stack(void) {
  enum { REGION = 262144, HEADER = 128 };
  static uint8_t pk[1184], pk2[1184], sk[2400], ct[1088], ct2[1088], ss[32], seed[64], coins[32], m[32];
  static mc_public P;
  static mlk_polyvec plain, sh2[2], sd[2];
  static uint8_t z2[2][32], d2[2][32], m2[2][32], rho[32], sig[2][32];
  entropy(seed, 64); entropy(coins, 32); entropy(m, 32);
  CHECK(mlkem_keypair_derand(pk, sk, seed) == 0 && mlkem_enc_derand(ct, ss, pk, coins) == 0);
  mc_public_from_ek(&P, pk); mlk_unpack_sk(&plain, sk); mc_split(sh2, 2, &plain);
  mc_split_bytes(z2, 2, sk + 2368); mc_split_bytes(d2, 2, seed); mc_split_bytes(m2, 2, m);
  puts("operation,stack_bytes_used,bytes_scrubbed,nonzero_bytes_left");
#define STACK(label, inner, outer) do { \
    stack_region(0, REGION, 0, 0); inner; size_t used_ = stack_region(1, REGION, 0, 0); \
    stack_region(0, REGION, 0, 0); outer; size_t left_ = stack_region(2, REGION, used_, HEADER); \
    CHECK(used_ < REGION); printf("\"%s\",%zu,%d,%zu\n", label, used_, MC_BURN_BYTES, left_); } while (0)
  STACK("Masked decapsulation", mc_decaps_inner(ss, ct, &P, sh2, (const uint8_t (*)[32])z2), mc_decaps(ss, ct, &P, sh2, (const uint8_t (*)[32])z2));
  STACK("Masked encapsulation", mc_encaps_inner(ct2, ss, &P, (const uint8_t (*)[32])m2), mc_encaps(ct2, ss, &P, (const uint8_t (*)[32])m2));
  STACK("Masked derivation of the secret vector from the seed", mc_secret_from_seed_inner(sd, rho, sig, (const uint8_t (*)[32])d2),
        mc_secret_from_seed(sd, rho, sig, (const uint8_t (*)[32])d2));
  STACK("Masked key generation", mc_keygen_inner(sd, pk2, (const uint8_t (*)[32])d2), mc_keygen(sd, pk2, (const uint8_t (*)[32])d2));
  { static key_slot slot;                        /* classical part of one share-based hybrid decapsulation */
    static uint8_t epoint[64];
    ec_sc x, e;
    ec_pt T;
    scheme = MASKED_RETENTION; refresh = REFRESH_PERIODIC; shares = 2; hybrid = 1;
    ec_sc_random(&x); ec_mul_plain(&T, &x, &EC_G); CHECK(ec_to_bytes(slot.ecq, &T)); ec_sc_split(slot.ecx_sh, 2, &x);
    ec_sc_random(&e); ec_mul_plain(&T, &e, &EC_G); CHECK(ec_to_bytes(epoint, &T));
    STACK("Share-wise product on the curve and combiner", hybrid_decaps_inner(&slot, ss, epoint, NULL), hybrid_decaps(&slot, ss, epoint, NULL));
    ec_split = 1;
    STACK("Product on the curve by independent passes and combiner", hybrid_decaps_inner(&slot, ss, epoint, NULL), hybrid_decaps(&slot, ss, epoint, NULL));
  }
  return 0;
}

/* ------------------------------------------------------------------ known-answer tests of the classical component */
/* records: fe a b a*b a+b a-b 1/a | sc a b a+b a-b | mul shares point result-or-O | ecdh scalar point x |
 * bad point | sb message digest. Every multiplication record is checked on every evaluation path. */
static int hex_part(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0; out[i] = (uint8_t)v; } return 1; }
static int run_eckat(const char *path) {
  static char line[8192], f[8][2100];
  static uint8_t m[1024];
  static ec_chain ch;
  const char *group[6] = {"Field arithmetic", "Scalar arithmetic and sharings", "Scalar multiplication, exact reference",
                          "Key agreement, industrial library", "Rejection of invalid points", "Hash function"};
  long ok[6] = {0, 0, 0, 0, 0, 0}, bad[6] = {0, 0, 0, 0, 0, 0};
  FILE *in = fopen(path, "r");
  CHECK(in != NULL);
#define KAT(g, cond) do { if (cond) ok[g]++; else bad[g]++; } while (0)
  while (fgets(line, sizeof line, in)) {
    int n = sscanf(line, "%2099s %2099s %2099s %2099s %2099s %2099s %2099s %2099s", f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
    if (n < 2) continue;
    if (!strcmp(f[0], "fe") && n == 7) {
      ec_fe a, b, r; uint8_t x[32], e[32];
      CHECK(hex(f[1], (uint8_t *)a.v, 32) && hex(f[2], (uint8_t *)b.v, 32));
      ec_fe_mul(&r, &a, &b); ec_fe_to_bytes(x, &r); CHECK(hex(f[3], e, 32)); KAT(0, !memcmp(x, e, 32));
      ec_fe_add(&r, &a, &b); ec_fe_to_bytes(x, &r); CHECK(hex(f[4], e, 32)); KAT(0, !memcmp(x, e, 32));
      ec_fe_sub(&r, &a, &b); ec_fe_to_bytes(x, &r); CHECK(hex(f[5], e, 32)); KAT(0, !memcmp(x, e, 32));
      ec_fe_inv(&r, &a); ec_fe_to_bytes(x, &r); CHECK(hex(f[6], e, 32)); KAT(0, !memcmp(x, e, 32));
    } else if (!strcmp(f[0], "sc") && n == 5) {
      ec_sc a, b, r, s3[3], w[3], sum = {{0, 0, 0, 0}}; uint8_t e[32];
      CHECK(hex(f[1], (uint8_t *)a.v, 32) && hex(f[2], (uint8_t *)b.v, 32));
      ec_sc_add(&r, &a, &b); CHECK(hex(f[3], e, 32)); KAT(1, !memcmp(r.v, e, 32));
      ec_sc_sub(&r, &a, &b); CHECK(hex(f[4], e, 32)); KAT(1, !memcmp(r.v, e, 32));
      int same = 1;
      for (int d = 2; d <= 3; d++) {              /* both formats: the refresh keeps the sum, the working pair has the same sum */
        ec_sc_split(s3, d, &a); ec_sc_refresh(s3, d);
        sum = s3[0]; for (int i = 1; i < d; i++) ec_sc_add(&sum, &sum, &s3[i]);
        same &= !memcmp(sum.v, a.v, 32);
        ec_sc_working(w, s3, d); ec_sc_add(&sum, &w[0], &w[1]);
        same &= !memcmp(sum.v, a.v, 32);
      }
      KAT(1, same);
    } else if ((!strcmp(f[0], "mul") || !strcmp(f[0], "ecdh")) && n == 4) {
      uint8_t p[64], e[64], o[64]; ec_sc sh[3]; ec_pt P, R;
      int ecdh = f[0][0] == 'e', g = ecdh ? 3 : 2, ns = (int)strlen(f[1]) / 64, neutral = !strcmp(f[3], "O");
      size_t width = ecdh ? 32 : 64;
      CHECK(strlen(f[1]) == 64 * (size_t)ns && ns >= 1 && ns <= 3);
      for (int i = 0; i < ns; i++) CHECK(hex_part(f[1] + 64 * i, (uint8_t *)sh[i].v, 32));
      CHECK(hex(f[2], p, 64) && (neutral || hex(f[3], e, width)));
      if (!ec_from_bytes(&P, p)) { bad[g]++; continue; }
      if (ns == 1 && !neutral) { ec_sc one = sh[0]; ec_sc_split(sh, 2, &one); ns = -2; sh[2] = one; }   /* an unshared scalar is also split afresh */
      for (int mode = 0; mode < 4; mode++) {
        int nz, shares_here = ns < 0 ? 2 : ns;
        if (mode == 0) { if (ns > 0 && ns != 1) continue; ec_mul_plain(&R, ns < 0 ? &sh[2] : &sh[0], &P); }
        else if (mode == 3) { if (ns > 0 && ns != 1) continue; ec_mul_blinded(&R, ns < 0 ? &sh[2] : &sh[0], &P); }
        else if (mode == 1) { if (ns == 1) continue; ec_mul_split(&R, sh, shares_here, &P); }
        else { if (ns == 1) continue; ec_pt Pr = P; ec_randomize(&Pr); ec_chain_build(&ch, &Pr); ec_mul_shared(&R, &ch, sh, shares_here); }
        nz = ec_to_bytes(o, &R);
        KAT(g, neutral ? !nz : (nz && !memcmp(o, e, width)));
      }
    } else if (!strcmp(f[0], "bad") && n == 2) {
      uint8_t p[64]; ec_pt P;
      CHECK(hex(f[1], p, 64)); KAT(4, !ec_from_bytes(&P, p));
    } else if (!strcmp(f[0], "sb") && n == 3) {
      uint8_t d[32], e[32]; size_t len = !strcmp(f[1], "-") ? 0 : strlen(f[1]) / 2;
      CHECK(len <= sizeof m && (len == 0 || hex(f[1], m, len)) && hex(f[2], e, 32));
      sb_hash256(d, m, len); KAT(5, !memcmp(d, e, 32));
    } else CHECK(!"unknown record");
  }
  fclose(in);
  puts("group,passed,failed");
  long failed = 0;
  for (int g = 0; g < 6; g++) { printf("\"%s\",%ld,%ld\n", group[g], ok[g], bad[g]); failed += bad[g]; }
  return failed != 0;
}

/* ------------------------------------------------------------------ input-dependent timing of the classical component */
/* variants: plain (unshared scalar), split (independent passes per share), shared (common doubling chain). The timed
 * region is the complete operation: validation of the point, scalar multiplication, affine output. Scalars of the
 * share-based variants are split afresh before every call, outside the timed region. */
static int run_ectiming(const char *variant, size_t n) {
  int mode = !strcmp(variant, "plain") ? 0 : !strcmp(variant, "split") ? 1 : !strcmp(variant, "shared") ? 2 : -1;
  const char *names[4] = {"Identical classes, one fixed point and one fixed scalar (A/A control)", "Fixed versus random valid points",
                          "Fixed versus random scalars", "Positive control: a chain of multiplications added to one class"};
  static ec_chain ch;
  uint8_t (*pts)[64] = malloc(2 * n * 64), *cls = malloc(2 * n), efix[64], out[64];
  ec_sc *ks = malloc(2 * n * sizeof(ec_sc)), kfix, e, sh[2];
  uint64_t *t[2], *all = malloc(2 * n * 8);
  ec_pt E, S;
  CHECK(mode >= 0 && pts && cls && ks && all && (t[0] = malloc(n * 8)) && (t[1] = malloc(n * 8)));
  cycles_open();
  rng_state = 0x9E3779B97F4A7C15ULL;
  ec_sc_random(&kfix); ec_sc_random(&e); ec_mul_plain(&E, &e, &EC_G); CHECK(ec_to_bytes(efix, &E));
  puts("test,n_per_class,mean_class0_cycles,mean_class1_cycles,difference_cycles,t_all,t_cropped,crop_cycles,sd_cropped_cycles");
  for (int test = 0; test < 4; test++) {
    size_t left[2] = {n, n}, c[2] = {0, 0};
    for (size_t i = 0; i < 2 * n; i++) {
      cls[i] = (uint8_t)((rnd() % (left[0] + left[1])) < left[1]);
      left[cls[i]]--;
      memcpy(pts[i], efix, 64); ks[i] = kfix;
      if (test == 1 && cls[i]) { ec_sc_random(&e); ec_mul_plain(&E, &e, &EC_G); CHECK(ec_to_bytes(pts[i], &E)); }
      if (test == 2 && cls[i]) ec_sc_random(&ks[i]);
    }
    for (size_t i = 0; i < 2 * n + 300; i++) {  /* the first 300 calls are a warm-up on the fixed input */
      const uint8_t *x = i < 300 ? efix : pts[i - 300];
      const ec_sc *k = i < 300 ? &kfix : &ks[i - 300];
      int klass = i < 300 ? 0 : cls[i - 300];
      if (mode) ec_sc_split(sh, 2, k);
      uint64_t a = cycles();
      CHECK(ec_from_bytes(&E, x));
      if (mode == 0) ec_mul_plain(&S, k, &E);
      else if (mode == 1) ec_mul_split(&S, sh, 2, &E);
      else { ec_randomize(&E); ec_chain_build(&ch, &E); ec_mul_shared(&S, &ch, sh, 2); }
      CHECK(ec_to_bytes(out, &S));
      if (test == 3 && klass) { uint64_t v = out[0]; for (int q_ = 0; q_ < 64; q_++) v = (v ^ (v >> 7)) * 0x9E3779B97F4A7C15ULL; sink = v; }
      uint64_t b = cycles();
      if (i >= 300) t[klass][c[klass]++] = b - a;
    }
    memcpy(all, t[0], n * 8); memcpy(all + n, t[1], n * 8);
    qsort(all, 2 * n, 8, cmp_u64);
    uint64_t crop = all[(size_t)(0.95 * (double)(2 * n - 1))];
    moments mo[2] = {{0, 0, 0}, {0, 0, 0}}, mc[2] = {{0, 0, 0}, {0, 0, 0}};
    for (int q_ = 0; q_ < 2; q_++) for (size_t i = 0; i < n; i++) { push(&mo[q_], (double)t[q_][i]); if (t[q_][i] <= crop) push(&mc[q_], (double)t[q_][i]); }
    printf("\"%s\",%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%" PRIu64 ",%.3f\n", names[test], n, mo[0].mean, mo[1].mean, mo[1].mean - mo[0].mean,
           welch(&mo[1], &mo[0]), welch(&mc[1], &mc[0]), crop, sqrt(mc[0].m2 / (mc[0].n - 1)));
  }
  return 0;
}

/* ------------------------------------------------------------------ leakage simulation on the compiled program */
/* A child process executes one operation per trial; the parent runs it one instruction at a time and reads the
 * architectural registers after every instruction. Leakage of an instruction: Hamming weight of the new contents of
 * the registers it changed (value model) and Hamming distance to their previous contents (transition model; a register
 * counts from the first value that the traced operation itself writes into it, because what it held before belongs to
 * the preparation of the trial). Samples
 * are aligned by instruction address and by the number of earlier executions of that address within the trial.
 * Addresses whose number of executions differs between trials (rejection loops over mask randomness, refills of the
 * mask generator) cannot be aligned and are counted separately. The two classes differ in the secret only: every
 * public input is the same in both. Trial 0 fixes the alignment and is not part of the statistics. The operations
 * announce through mc_mark where their designated output is handled in the clear; these samples are counted apart. */
typedef struct { uint64_t pc; uint32_t base, cap, seen, variable; } tr_site;
#define TR_SLOTS (1u << 21)
static tr_site *tr_sites;
static uint32_t *tr_used, tr_n_used, tr_points, *tr_seq, tr_steps;
static uint8_t *tr_clear;                       /* per point: 1 if a designated output is being handled in the clear */
static double *tr_s1[2][2], *tr_s2[2][2];       /* [class][model]: sums and sums of squares per aligned point */
static volatile int trace_class;
int main(int argc, char **argv);
static tr_site *tr_find(uint64_t pc, int insert) {
  uint32_t h = (uint32_t)((pc >> 2) * 0x9E3779B1u) & (TR_SLOTS - 1);
  for (;; h = (h + 1) & (TR_SLOTS - 1)) {
    if (tr_sites[h].pc == pc) return &tr_sites[h];
    if (!tr_sites[h].pc) {
      if (!insert) return NULL;
      tr_sites[h].pc = pc; tr_used[tr_n_used++] = h;
      CHECK(tr_n_used < TR_SLOTS / 2);
      return &tr_sites[h];
    }
  }
}
static inline int tr_weight(uint64_t x) { return __builtin_popcountll(x); }
static double tr_welch(int model, uint32_t p, const double n[2]) {
  double mean[2], var[2];
  for (int c = 0; c < 2; c++) { mean[c] = tr_s1[c][model][p] / n[c]; var[c] = (tr_s2[c][model][p] - n[c] * mean[c] * mean[c]) / (n[c] - 1); if (var[c] < 0) var[c] = 0; }
  double se = sqrt(var[0] / n[0] + var[1] / n[1]);
  if (se == 0) return mean[0] == mean[1] ? 0.0 : (mean[1] > mean[0] ? 999.0 : -999.0);   /* a deterministic difference */
  return (mean[1] - mean[0]) / se;
}
/* Before the trace starts, every register the traced operation can read is set to zero. What the preparation of the two
 * classes left in the registers would otherwise show as a difference at the first instruction that writes one of them:
 * the classes are prepared by different code, and that difference says nothing about the operation. */
#define TR_CLEAR_REGISTERS() __asm__ volatile( \
  "mov x0, #0\nmov x1, #0\nmov x2, #0\nmov x3, #0\nmov x4, #0\nmov x5, #0\nmov x6, #0\n" \
  "mov x7, #0\nmov x8, #0\nmov x9, #0\nmov x10, #0\nmov x11, #0\nmov x12, #0\nmov x13, #0\n" \
  "mov x14, #0\nmov x15, #0\nmov x16, #0\nmov x17, #0\nmov x19, #0\nmov x20, #0\nmov x21, #0\n" \
  "mov x22, #0\nmov x23, #0\nmov x24, #0\nmov x25, #0\nmov x26, #0\nmov x27, #0\nmov x28, #0\n" \
  "movi v0.16b, #0\nmovi v1.16b, #0\nmovi v2.16b, #0\nmovi v3.16b, #0\nmovi v4.16b, #0\nmovi v5.16b, #0\n" \
  "movi v6.16b, #0\nmovi v7.16b, #0\nmovi v8.16b, #0\nmovi v9.16b, #0\nmovi v10.16b, #0\nmovi v11.16b, #0\n" \
  "movi v12.16b, #0\nmovi v13.16b, #0\nmovi v14.16b, #0\nmovi v15.16b, #0\nmovi v16.16b, #0\nmovi v17.16b, #0\n" \
  "movi v18.16b, #0\nmovi v19.16b, #0\nmovi v20.16b, #0\nmovi v21.16b, #0\nmovi v22.16b, #0\nmovi v23.16b, #0\n" \
  "movi v24.16b, #0\nmovi v25.16b, #0\nmovi v26.16b, #0\nmovi v27.16b, #0\nmovi v28.16b, #0\nmovi v29.16b, #0\n" \
  "movi v30.16b, #0\nmovi v31.16b, #0\n" \
  : : : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "cc")
/* the traced operations; everything before the first signal is preparation outside the trace */
static void trace_child(const char *target, int trials, uint64_t seed) {
  static uint8_t pk[1184], sk[2400], pk2[1184], sk2[2400], ct[1088], ss[32], seedbuf[64], coins[32], out[64], efix[64];
  static mc_public P;
  static mlk_polyvec plain, fixed_vec, sh[2], sh3[3], shc[2], w[2];
  static ec_chain ch;
  uint8_t z[32], zfix[32], d[32], dfix[32], zsh[2][32], dsh[2][32], zsh3[3][32], zw[2][32], rho[32], sigma[2][32], sigc[32];
  ec_sc x, xfix, e, xs[2], xs3[3], xw[2];
  ec_pt E, S, Pr;
  int left[2] = {trials / 2, trials - trials / 2};
  entropy(seedbuf, 64); CHECK(mlkem_keypair_derand(pk, sk, seedbuf) == 0);
  entropy(seedbuf, 64); CHECK(mlkem_keypair_derand(pk2, sk2, seedbuf) == 0);
  entropy(coins, 32); CHECK(mlkem_enc_derand(ct, ss, pk2, coins) == 0);   /* a ciphertext that none of the tested secrets validates */
  mc_public_from_ek(&P, pk);
  mc_modq((int16_t *)&fixed_vec, MC_K * MC_N); entropy(zfix, 32); entropy(dfix, 32);
  ec_sc_random(&xfix); ec_sc_random(&e); ec_mul_plain(&E, &e, &EC_G); CHECK(ec_to_bytes(efix, &E) && ec_from_bytes(&E, efix));
  rng_state = seed;
  for (int trial = 0; trial <= trials; trial++) {
    int cls = trial == 0 ? 1 : (int)(rnd() % (uint64_t)(left[0] + left[1])) < left[1];
    if (trial) left[cls]--;
    if (cls) { mc_modq((int16_t *)&plain, MC_K * MC_N); entropy(z, 32); entropy(d, 32); ec_sc_random(&x); }
    else { plain = fixed_vec; memcpy(z, zfix, 32); memcpy(d, dfix, 32); x = xfix; }
    mc_split(sh, 2, &plain); mc_split_bytes(zsh, 2, z); mc_split_bytes(dsh, 2, d); ec_sc_split(xs, 2, &x);
    mc_split(sh3, 3, &plain); mc_split_bytes(zsh3, 3, z); ec_sc_split(xs3, 3, &x);
    if (!strcmp(target, "refresh3c")) mc_store3c(shc, sigc, sh);     /* two shares and the seed of a third, from a pair */
    trace_class = cls;
    TR_CLEAR_REGISTERS();
    raise(SIGUSR1);
    if (!strcmp(target, "refresh")) { mc_refresh2(sh); mc_working_from2(w, sh); }
    else if (!strcmp(target, "refresh3")) { mc_refresh3(sh3); mc_working_from3(w, sh3); mc_refresh_bytes(zsh3, 3); mc_working_bytes(zw, zsh3, 3); }
    else if (!strcmp(target, "refresh3c")) { mc_refresh3c(shc, sigc); mc_working_from3c(w, shc, sigc); mc_refresh_bytes(zsh3, 3); mc_working_bytes(zw, zsh3, 3); }
    else if (!strcmp(target, "scalar3")) { ec_sc_refresh(xs3, 3); ec_sc_working(xw, xs3, 3); }
    else if (!strcmp(target, "derive")) mc_secret_from_seed(w, rho, sigma, (const uint8_t (*)[32])dsh);
    else if (!strcmp(target, "decaps")) mc_decaps(ss, ct, &P, sh, (const uint8_t (*)[32])zsh);
    else if (!strcmp(target, "decaps_plain")) plain_decaps(ss, ct, &P, &plain, z);
    else if (!strcmp(target, "ec")) { Pr = E; ec_randomize(&Pr); ec_chain_build(&ch, &Pr); ec_mul_shared(&S, &ch, xs, 2); ec_to_bytes(out, &S); }
    else if (!strcmp(target, "ec_split")) { ec_mul_split(&S, xs, 2, &E); ec_to_bytes(out, &S); }
    else if (!strcmp(target, "ec_plain")) { ec_mul_plain(&S, &x, &E); ec_to_bytes(out, &S); }
    else if (!strcmp(target, "scalar")) { ec_sc_refresh(xs, 2); ec_sc_working(xw, xs, 2); }
    else CHECK(!"unknown target");
    raise(SIGUSR2);
  }
}
static int run_trace(const char *target, int trials, uint64_t seed, const char *series_path) {
  struct user_regs_struct gp, gp0;
  static struct user_fpsimd_struct fp, fp0;
  struct iovec iov;
  int status;
  double n[2] = {0, 0};
  CHECK(trials >= 20 && (tr_sites = calloc(TR_SLOTS, sizeof *tr_sites)) && (tr_used = malloc(TR_SLOTS / 2 * 4)));
  CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);         /* the parent reads the class label from the child; the keys of this mode are synthetic */
  fflush(stdout);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) { CHECK(ptrace(PTRACE_TRACEME, 0, 0, 0) == 0); raise(SIGSTOP); trace_child(target, trials, seed); _exit(0); }
  CHECK(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
  CHECK(ptrace(PTRACE_CONT, pid, 0, 0) == 0);
  for (int trial = 0; trial <= trials; trial++) {
    CHECK(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status) && WSTOPSIG(status) == SIGUSR1);
    errno = 0;
    int cls = (int)(ptrace(PTRACE_PEEKDATA, pid, (void *)&trace_class, 0) & 1);
    CHECK(errno == 0);
    iov.iov_base = &gp0; iov.iov_len = sizeof gp0; CHECK(ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) == 0);
    iov.iov_base = &fp0; iov.iov_len = sizeof fp0; CHECK(ptrace(PTRACE_GETREGSET, pid, (void *)NT_FPREGSET, &iov) == 0);
    uint32_t step = 0;
    uint64_t written_gp = 0, written_fp = 0;     /* registers that the operation has written in this trial */
    int clear = 0;
    for (;;) {
      CHECK(ptrace(PTRACE_SINGLESTEP, pid, 0, 0) == 0 && waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
      if (WSTOPSIG(status) == SIGUSR2) break;
      CHECK(WSTOPSIG(status) == SIGTRAP);
      iov.iov_base = &gp; iov.iov_len = sizeof gp; CHECK(ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) == 0);
      uint32_t insn = *(const uint32_t *)gp0.pc;               /* the child is a copy of this process: same code, same addresses */
      int simd = ((insn >> 25) & 7) == 7 || (((insn >> 25) & 5) == 4 && ((insn >> 26) & 1));
      int hw = 0, hd = 0;
      for (int r = 0; r < 31; r++) if (gp.regs[r] != gp0.regs[r]) {
        hw += tr_weight(gp.regs[r]);
        if ((written_gp >> r) & 1) hd += tr_weight(gp.regs[r] ^ gp0.regs[r]);
        written_gp |= (uint64_t)1 << r;
      }
      if (simd) {
        iov.iov_base = &fp; iov.iov_len = sizeof fp; CHECK(ptrace(PTRACE_GETREGSET, pid, (void *)NT_FPREGSET, &iov) == 0);
        for (int r = 0; r < 32; r++) {
          uint64_t lo = (uint64_t)fp.vregs[r], hi = (uint64_t)(fp.vregs[r] >> 64), lo0 = (uint64_t)fp0.vregs[r], hi0 = (uint64_t)(fp0.vregs[r] >> 64);
          if (lo != lo0 || hi != hi0) {
            hw += tr_weight(lo) + tr_weight(hi);
            if ((written_fp >> r) & 1) hd += tr_weight(lo ^ lo0) + tr_weight(hi ^ hi0);
            written_fp |= (uint64_t)1 << r;
          }
        }
        fp0 = fp;
      }
      tr_site *site = tr_find(gp0.pc, trial == 0);
      if (trial == 0) {
        site->cap++;
        if (!(step & 0xfffff)) CHECK((tr_seq = realloc(tr_seq, ((size_t)step + 0x100000) * 4)) != NULL);
        tr_seq[step] = (uint32_t)(site - tr_sites) | ((uint32_t)clear << 31);   /* resolved to a point number after the calibration */
      } else if (site) {
        uint32_t k = site->seen++;
        if (k < site->cap) {
          uint32_t p = site->base + k;
          tr_s1[cls][0][p] += hw; tr_s2[cls][0][p] += (double)hw * hw; tr_s1[cls][1][p] += hd; tr_s2[cls][1][p] += (double)hd * hd;
        } else site->variable = 1;
      }
      if (gp.pc == (uint64_t)(uintptr_t)&mc_mark) clear = (int)(gp.regs[0] & 1);
      step++;
      gp0 = gp;
    }
    if (trial == 0) {                             /* point numbers in order of first appearance; storage for the statistics */
      uint32_t *count = calloc(TR_SLOTS, 4);
      CHECK(count != NULL);
      tr_steps = step;
      for (uint32_t i = 0; i < tr_n_used; i++) { tr_site *s = &tr_sites[tr_used[i]]; s->base = tr_points; tr_points += s->cap; }
      CHECK((tr_clear = calloc(tr_points, 1)) != NULL);
      for (uint32_t i = 0; i < step; i++) {
        uint32_t slot = tr_seq[i] & 0x7fffffffu, in_clear = tr_seq[i] >> 31;
        tr_seq[i] = tr_sites[slot].base + count[slot]++;
        tr_clear[tr_seq[i]] = (uint8_t)in_clear;
      }
      free(count);
      for (int c = 0; c < 2; c++) for (int mdl = 0; mdl < 2; mdl++) CHECK((tr_s1[c][mdl] = calloc(tr_points, 8)) && (tr_s2[c][mdl] = calloc(tr_points, 8)));
    } else {
      n[cls] += 1;
      for (uint32_t i = 0; i < tr_n_used; i++) { tr_site *s = &tr_sites[tr_used[i]]; if (s->seen != s->cap) s->variable = 1; s->seen = 0; }
    }
    CHECK(ptrace(PTRACE_CONT, pid, 0, 0) == 0);
  }
  CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

  uint64_t variable_sites = 0, variable_steps = 0, flagged[2][2] = {{0, 0}, {0, 0}}, points[2] = {0, 0}, listed = 0;
  double peak[2][2] = {{0, 0}, {0, 0}};          /* [handled in the clear][model] */
  double *tval[2];
  CHECK((tval[0] = calloc(tr_points, 8)) && (tval[1] = calloc(tr_points, 8)));
  for (uint32_t i = 0; i < tr_n_used; i++) {
    tr_site *s = &tr_sites[tr_used[i]];
    if (s->variable) { variable_sites++; variable_steps += s->cap; continue; }
    for (uint32_t k = 0; k < s->cap; k++) {
      int c = tr_clear[s->base + k];
      points[c]++;
      for (int mdl = 0; mdl < 2; mdl++) {
        double t = fabs(tr_welch(mdl, s->base + k, n));
        tval[mdl][s->base + k] = t;
        if (t > peak[c][mdl]) peak[c][mdl] = t;
        if (t > 4.5) flagged[c][mdl]++;
      }
    }
  }
  puts("record,target,trials_fixed,trials_random,steps,sites,variable_sites,variable_steps,points_secret,points_output,"
       "max_t_value_secret,max_t_transition_secret,flagged_value_secret,flagged_transition_secret,"
       "max_t_value_output,max_t_transition_output,flagged_value_output,flagged_transition_output,address_of_main");
  printf("summary,%s,%.0f,%.0f,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%.3f,%.3f,%" PRIu64 ",%" PRIu64 ",%.3f,%.3f,%" PRIu64 ",%" PRIu64 ",%lx\n",
         target, n[0], n[1], tr_steps, tr_n_used, variable_sites, variable_steps, points[0], points[1], peak[0][0], peak[0][1], flagged[0][0], flagged[0][1],
         peak[1][0], peak[1][1], flagged[1][0], flagged[1][1], (unsigned long)(uintptr_t)&main);
  /* flagged samples of instructions that must not depend on a secret: address, occurrence, both statistics; at most 20000 lines */
  for (uint32_t i = 0; i < tr_n_used && listed < 20000; i++) {
    tr_site *s = &tr_sites[tr_used[i]];
    if (s->variable) continue;
    for (uint32_t k = 0; k < s->cap && listed < 20000; k++)
      if (!tr_clear[s->base + k] && (tval[0][s->base + k] > 4.5 || tval[1][s->base + k] > 4.5)) {
        printf("point,%lx,%u,%.3f,%.3f\n", (unsigned long)s->pc, k, tval[0][s->base + k], tval[1][s->base + k]);
        listed++;
      }
  }
  if (series_path) {                              /* largest |t| in consecutive windows of the execution order */
    FILE *out = fopen(series_path, "w");
    uint32_t width = tr_steps / 2000 + 1;
    CHECK(out != NULL);
    fputs("window_start_step,steps,max_abs_t_value,max_abs_t_transition,output_in_window\n", out);
    for (uint32_t a = 0; a < tr_steps; a += width) {
      double top[2] = {0, 0};
      uint32_t b = a + width < tr_steps ? a + width : tr_steps;
      int in_clear = 0;
      for (uint32_t i = a; i < b; i++) {
        in_clear |= tr_clear[tr_seq[i]];
        for (int mdl = 0; mdl < 2; mdl++) if (tval[mdl][tr_seq[i]] > top[mdl]) top[mdl] = tval[mdl][tr_seq[i]];
      }
      fprintf(out, "%u,%u,%.3f,%.3f,%d\n", a, b - a, top[0], top[1], in_clear);
    }
    fclose(out);
  }
  return 0;
}

/* ------------------------------------------------------------------ main */
static void parse(int argc, char **argv) {
  for (int i = 0; i < argc; i++) {
    char *eq = strchr(argv[i], '=');
    CHECK(eq != NULL);
    *eq = 0;
    const char *key = argv[i], *val = eq + 1;
    if (!strcmp(key, "scheme")) { scheme = -1; for (int s = 0; s < SCHEMES; s++) if (!strcmp(val, scheme_name[s])) scheme = s; CHECK(scheme >= 0); }
    else if (!strcmp(key, "op")) { CHECK(!strcmp(val, "encaps") || !strcmp(val, "decaps")); encaps_mode = !strcmp(val, "encaps"); }
    else if (!strcmp(key, "family")) family = val;
    else if (!strcmp(key, "seed")) seed_value = strtoull(val, NULL, 10);
    else if (!strcmp(key, "requests")) n_req = atoi(val);
    else if (!strcmp(key, "keys")) n_keys = atoi(val);
    else if (!strcmp(key, "interval_us")) interval_us = atof(val);
    else if (!strcmp(key, "arena")) arena_bytes = strtoull(val, NULL, 10);
    else if (!strcmp(key, "lifetime_ms")) lifetime_ns = (uint64_t)(atof(val) * 1e6);
    else if (!strcmp(key, "rule")) { CHECK(!strcmp(val, "sliding") || !strcmp(val, "fixed")); sliding = !strcmp(val, "sliding"); }
    else if (!strcmp(key, "refresh")) { refresh = -1; for (int r = 0; r < 4; r++) if (!strcmp(val, refresh_name[r])) refresh = r; CHECK(refresh >= 0); }
    else if (!strcmp(key, "period_ms")) period_ns = (uint64_t)(atof(val) * 1e6);
    else if (!strcmp(key, "shares")) { compressed = !strcmp(val, "3c"); shares = atoi(val); }
    else if (!strcmp(key, "release_us")) release_ns = (uint64_t)(atof(val) * 1e3);
    else if (!strcmp(key, "wait")) { CHECK(!strcmp(val, "busy") || !strcmp(val, "sleep")); busy_wait = !strcmp(val, "busy"); }
    else if (!strcmp(key, "tiers")) { CHECK(!strcmp(val, "public") || !strcmp(val, "all")); retain_secret = !strcmp(val, "all"); }
    else if (!strcmp(key, "policy")) { CHECK(!strcmp(val, "density") || !strcmp(val, "lru")); density_policy = !strcmp(val, "density"); }
    else if (!strcmp(key, "halflife")) { halflife = atof(val); CHECK(halflife > 0); }
    else if (!strcmp(key, "log")) log_path = val;
    else if (!strcmp(key, "profile")) { CHECK(!strcmp(val, "pq") || !strcmp(val, "hybrid")); hybrid = !strcmp(val, "hybrid"); }
    else if (!strcmp(key, "ecmode")) { CHECK(!strcmp(val, "shared") || !strcmp(val, "split")); ec_split = !strcmp(val, "split"); }
    else if (!strcmp(key, "kdf")) { CHECK(!strcmp(val, "streebog") || !strcmp(val, "sha3")); kdf_sha3 = !strcmp(val, "sha3"); }
    else CHECK(!"unknown parameter");
  }
  CHECK(seed_value && n_req >= 1 && n_req <= MAXREQ && n_keys >= 1 && n_keys <= MAXKEYS && (shares == 2 || shares == 3));
  CHECK(!((refresh == REFRESH_USE_PERIODIC || refresh == REFRESH_PERIODIC) && !period_ns));
}

int main(int argc, char **argv) {
  uint8_t rng_key[32], rng_nonce[16];
  struct rlimit lim = {0, 0};
  CHECK(setrlimit(RLIMIT_CORE, &lim) == 0 && prctl(PR_SET_DUMPABLE, 0) == 0 && prctl(PR_SET_TIMERSLACK, 1UL) == 0);
  entropy(rng_key, 32); entropy(rng_nonce, 16);
  mc_rng_init(rng_key, rng_nonce);
  mc_tables_init();
  sb_init();
  ec_chain_build(&g_chain, &EC_G);
  if (argc == 3 && !strcmp(argv[1], "kat")) return run_kat(argv[2]);
  if (argc == 3 && !strcmp(argv[1], "cost")) return run_cost(atoi(argv[2]));
  if (argc == 2 && !strcmp(argv[1], "stack")) return run_stack();
  if (argc == 4 && !strcmp(argv[1], "timing")) return run_timing(argv[2], (size_t)strtoull(argv[3], NULL, 10));
  if (argc == 3 && !strcmp(argv[1], "eckat")) return run_eckat(argv[2]);
  if (argc == 4 && !strcmp(argv[1], "ectiming")) return run_ectiming(argv[2], (size_t)strtoull(argv[3], NULL, 10));
  if ((argc == 5 || argc == 6) && !strcmp(argv[1], "trace")) return run_trace(argv[2], atoi(argv[3]), strtoull(argv[4], NULL, 10), argc == 6 ? argv[5] : NULL);
  if (argc == 10 && !strcmp(argv[1], "load")) load_hybrid = argv[2][0] == 'h';   /* hplain, hmasked: the hybrid operation */
  if (argc == 10 && !strcmp(argv[1], "load"))
    return run_load(argv[2] + load_hybrid, argv[3], atoi(argv[4]), atof(argv[5]), strtoull(argv[6], NULL, 10), atof(argv[7]), (uint64_t)(atof(argv[8]) * 1e3), !strcmp(argv[9], "busy"));
  if (argc >= 2 && !strcmp(argv[1], "scan")) { parse(argc - 2, argv + 2); return run_scan(); }
  parse(argc - 1, argv + 1);
  CHECK(n_req >= 100 && n_keys >= 32);

  /* all key state lives in one locked region that is excluded from core dumps */
  size_t region = sizeof(key_slot) * (size_t)n_keys;
  slots = mmap(NULL, region, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(slots != MAP_FAILED && mlock(slots, region) == 0 && madvise(slots, region, MADV_DONTDUMP) == 0);
  ciphertexts = malloc((size_t)n_req * 1088); expected = malloc((size_t)n_req * 32); messages = malloc((size_t)n_req * 32);
  ec_points = malloc((size_t)n_req * 64); ec_eph = malloc((size_t)n_req * sizeof *ec_eph);
  CHECK(ciphertexts && expected && messages && ec_points && ec_eph);

  /* enrolment of the keys and preparation of the requests; not part of the measured phase */
  uint8_t *key_store = key_storage((size_t)n_keys);
  for (int j = 0; j < n_keys; j++) enrol(&slots[j], key_store ? key_store + 2400 * (size_t)j : NULL, NULL);
  ec_chain *prepared = NULL;                     /* chains of the enrolled points, used only to prepare the requests */
  if (hybrid) {
    CHECK((prepared = malloc((size_t)n_keys * sizeof *prepared)) != NULL);
    for (int j = 0; j < n_keys; j++) { ec_pt Q; CHECK(ec_from_bytes(&Q, slots[j].ecq)); ec_chain_build(&prepared[j], &Q); }
  }
  rng_state = seed_value;
  int permutation[MAXKEYS];
  for (int i = 0; i < n_keys; i++) permutation[i] = i;
  for (int i = n_keys - 1; i > 0; i--) { int j = (int)(rnd() % (uint64_t)(i + 1)); int t = permutation[i]; permutation[i] = permutation[j]; permutation[j] = t; }
  uint64_t relative = 0;
  for (int i = 0; i < n_req; i++) {
    double gap = interval_us;
    req_key[i] = permutation[choose_key(family, i, n_req, n_keys, &gap)];
    relative += (uint64_t)(gap * 1000.0);
    req_due[i] = relative;
    entropy(messages[i], 32);
    CHECK(mlkem_enc_derand(ciphertexts[i], expected[i], slots[req_key[i]].ek, messages[i]) == 0);
    if (hybrid) {                                /* ephemeral scalar as two independent shares; expected values by the unprotected path */
      ec_pt E, S, Q;
      uint8_t s[64];
      ec_sc_random(&ec_eph[i][0]); ec_sc_random(&ec_eph[i][1]); ec_sc_add(&ec_eph[i][2], &ec_eph[i][0], &ec_eph[i][1]);
      ec_mul_shared(&E, &g_chain, &ec_eph[i][2], 1); ec_mul_shared(&S, &prepared[req_key[i]], &ec_eph[i][2], 1);
      CHECK(ec_to_bytes(ec_points[i], &E) && ec_to_bytes(s, &S));
      if (i < 16) {                              /* the first requests are also computed by the plain pass */
        uint8_t check[64];
        CHECK(ec_from_bytes(&Q, slots[req_key[i]].ecq));
        ec_mul_plain(&S, &ec_eph[i][2], &Q);
        CHECK(ec_to_bytes(check, &S) && !memcmp(check, s, 64));
        ec_mul_plain(&E, &ec_eph[i][2], &EC_G);
        CHECK(ec_to_bytes(check, &E) && !memcmp(check, ec_points[i], 64));
      }
      ec_combine(expected[i], expected[i], s, ec_points[i], slots[req_key[i]].ecq, kdf_sha3);
    }
  }
  if (prepared) { explicit_bzero(prepared, (size_t)n_keys * sizeof *prepared); free(prepared); }
  uint8_t ct_out[1088], ss[32], e_out[64];
  for (int r = 0; r < 5; r++) {                  /* rebuild costs of the two tiers as seen by this process */
    static mc_public scratch;
    mlk_polyvec a[2], s3[3];
    uint8_t dw[2][32], rho[32], sigma[2][32], pk[1184], sk[2400];
    uint64_t t0 = mono();
    mc_public_from_ek(&scratch, slots[0].ek);
    if (public_bytes() > sizeof(mc_public)) { static ec_chain trial; ec_pt Q; CHECK(ec_from_bytes(&Q, slots[0].ecq)); ec_chain_build(&trial, &Q); }
    uint64_t t1 = mono();
    if (scheme == PLAIN_RETENTION && !encaps_mode) { CHECK(mlkem_keypair_derand(pk, sk, slots[0].seed) == 0); mlk_unpack_sk(&a[0], sk); }
    if (scheme == MASKED_RETENTION && !encaps_mode) {
      mc_working_bytes(dw, slots[0].d_sh, shares); mc_secret_from_seed(a, rho, sigma, (const uint8_t (*)[32])dw);
      if (compressed) mc_store3c(s3, pk, a); else if (shares == 3) mc_store3(s3, a); else mc_refresh2(a);
    }
    uint64_t t2 = mono();
    if (!r || (double)(t1 - t0) < cost_public) cost_public = (double)(t1 - t0);
    if (!r || (double)(t2 - t1) < cost_secret) cost_secret = (double)(t2 - t1);
    explicit_bzero(a, sizeof a); explicit_bzero(s3, sizeof s3); explicit_bzero(sk, sizeof sk); explicit_bzero(sigma, sizeof sigma);
  }
  for (int i = 0; i < 50; i++) {                 /* warm-up on the first request */
    if (encaps_mode) serve_encaps(&slots[req_key[0]], messages[0], ct_out, ss, e_out, ec_eph[0]); else serve(&slots[req_key[0]], ciphertexts[0], ss, ec_points[0]);
  }
  for (int j = 0; j < n_keys; j++) if (scheme == PLAIN_RETENTION || scheme == MASKED_RETENTION) drop_all(&slots[j], mono());
  hits = misses = public_builds = expirations = evictions = refreshes_use = refreshes_periodic = ticks = zero_failures = 0;
  release_misses = mismatches = peak_retained = max_age = age_sum = age_count = max_refresh_late = max_expiry_late = 0;
  exposure_byte_ns = retained_byte_ns = request_index = declined = 0;
  for (int j = 0; j < n_keys; j++) { slots[j].count = 0; slots[j].count_stamp = 0; }

  /* measured request phase */
  uint64_t *service = malloc((size_t)n_req * 8), *response = malloc((size_t)n_req * 8), *begun = malloc((size_t)n_req * 8);
  uint8_t *hit_log = malloc((size_t)n_req);
  CHECK(service && response && begun && hit_log);
  uint64_t random_start = mc_drawn, start = mono() + 10000000ULL, cpu_start = now_ns(CLOCK_THREAD_CPUTIME_ID);
  integral_stamp = start;
  tick_due = start + period_ns;
  for (int j = 0; j < n_keys; j++) { slots[j].last_use = 0; slots[j].seed_refresh = start; }
  for (int i = 0; i < n_req; i++) {
    key_slot *k = &slots[req_key[i]];
    uint64_t due = start + req_due[i];
    wait_for(due);
    uint64_t t0 = mono();
    int hit;
    if (encaps_mode) {
      hit = serve_encaps(k, messages[i], ct_out, ss, e_out, ec_eph[i]);
      mismatches += memcmp(ct_out, ciphertexts[i], 1088) != 0;
      if (hybrid) mismatches += memcmp(e_out, ec_points[i], 64) != 0;
    } else hit = serve(k, ciphertexts[i], ss, ec_points[i]);
    uint64_t t1 = mono(), released = t1;
    if (release_ns) {                            /* the reply leaves a fixed time after processing began, whatever the key state */
      uint64_t target = t0 + release_ns;
      if (t1 > target) { release_misses++; target = t0 + ((t1 - t0) / release_ns + 1) * release_ns; }
      if (busy_wait) { while (mono() < target) { } } else sleep_until(target);
      released = mono();
    }
    hits += (uint64_t)hit; misses += (uint64_t)!hit;
    mismatches += memcmp(ss, expected[i], 32) != 0;
    service[i] = t1 - t0; response[i] = released - due; begun[i] = t0 - start; hit_log[i] = (uint8_t)hit;
  }
  uint64_t end = mono(), cpu = now_ns(CLOCK_THREAD_CPUTIME_ID) - cpu_start, random_bytes = mc_drawn - random_start;
  integrate(end);
  for (int j = 0; j < n_keys; j++) {
    if (slots[j].has_secret) note_age(end - slots[j].last_refresh);
    if (!encaps_mode && scheme >= MASKED_SEED) note_age(end - slots[j].seed_refresh);
  }
  if (log_path) {
    FILE *f = fopen(log_path, "w");
    CHECK(f != NULL);
    fputs("request,key,hit,begun_ns,service_ns,response_ns\n", f);
    for (int i = 0; i < n_req; i++) fprintf(f, "%d,%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n", i, req_key[i], hit_log[i], begun[i], service[i], response[i]);
    fclose(f);
  }
  qsort(service, (size_t)n_req, 8, cmp_u64); qsort(response, (size_t)n_req, 8, cmp_u64);
  struct rusage usage;
  getrusage(RUSAGE_SELF, &usage);
  printf("%s,%s,%s,%" PRIu64 ",%d,%d,%" PRIu64 ",%" PRIu64 ",%s,%s,%" PRIu64 ",%s,%s,%s,%.0f,%" PRIu64 ",%s,", scheme_name[scheme], encaps_mode ? "encaps" : "decaps", family,
         seed_value, n_req, n_keys, arena_bytes, lifetime_ns / 1000, sliding ? "sliding" : "fixed", refresh_name[refresh], period_ns / 1000, compressed ? "3c" : shares == 3 ? "3" : "2",
         retain_secret ? "all" : "public", density_policy ? "density" : "lru", halflife, release_ns / 1000, busy_wait ? "busy" : "sleep");
  printf("%.1f,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",", (double)cpu / n_req, service[n_req / 2], service[(int)(0.95 * (n_req - 1))],
         service[(int)(0.99 * (n_req - 1))], response[n_req / 2], response[(int)(0.95 * (n_req - 1))], response[(int)(0.99 * (n_req - 1))]);
  printf("%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%.1f,%" PRIu64 ",%" PRIu64 ",%.1f,%.1f,%" PRIu64 ",%.1f,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%ld,%s,%s,%s\n",
         hits, misses, public_builds, expirations, evictions, declined, refreshes_use, refreshes_periodic, ticks, (double)random_bytes / n_req, stored_bytes, peak_retained,
         (double)retained_byte_ns / (double)(end - start), (double)exposure_byte_ns / (double)(end - start), max_age,
         age_count ? (double)age_sum / (double)age_count : 0.0, max_refresh_late, max_expiry_late, zero_failures, release_misses, mismatches, end - start,
         usage.ru_maxrss, hybrid ? "hybrid" : "pq", ec_split ? "split" : "shared", kdf_sha3 ? "sha3" : "streebog");
  return mismatches != 0;
}
