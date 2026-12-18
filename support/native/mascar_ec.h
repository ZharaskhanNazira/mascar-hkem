
/* Classical component of the hybrid profile. Curve: 256-bit curve of GOST R 34.10-2012 with a prime group order
 * (p = 2^256 - 617, a = -3, b = 166; the parameter set published as CryptoPro-A and as TC26 256-bit set B). Hash:
 * GOST R 34.11-2012 with a 256-bit digest. Written for this work from the published standards. Every function that
 * touches a secret runs a fixed sequence of operations: no branch, table index or loop bound depends on secret data. */
#ifndef MASCAR_EC_H
#define MASCAR_EC_H
#include <stdint.h>
#include <string.h>

#ifndef EC_MARK                                 /* marks where the result of a share-wise product is formed */
#define EC_MARK(v) ((void)0)
#endif
typedef unsigned __int128 ec_u128;
typedef struct { uint64_t v[4]; } ec_fe;        /* element of F_p, any representative in [0, 2^256) */
typedef struct { uint64_t v[4]; } ec_sc;        /* scalar in [0, q) */
typedef struct { ec_fe X, Y, Z; } ec_pt;        /* projective point (X : Y : Z); the neutral element is (0 : 1 : 0) */
#define EC_FOLD 617u                            /* 2^256 = 617 (mod p) */
#define EC_B3 498u                              /* 3 b */
#define EC_WINDOWS 64                           /* 4-bit digits of a 256-bit scalar */
typedef struct { ec_pt c[EC_WINDOWS]; } ec_chain;   /* c[j] = 16^j P: depends on the public point only */

static const ec_sc EC_Q = {{0x45841B09B761B893ULL, 0x6C611070995AD100ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}};
static const ec_pt EC_G = {{{1, 0, 0, 0}}, {{0x22ACC99C9E9F1E14ULL, 0x35294F2DDF23E3B1ULL, 0x27DF505A453F2B76ULL, 0x8D91E471E0989CDAULL}}, {{1, 0, 0, 0}}};
static const ec_pt EC_NEUTRAL = {{{0, 0, 0, 0}}, {{1, 0, 0, 0}}, {{0, 0, 0, 0}}};

/* ------------------------------------------------------------------ field arithmetic modulo p */
/* Values are four 64-bit words; every result is folded with 2^256 = 617 and stays below 2^256. The five routines are
 * written as carry chains of the AArch64 instruction set: the sequence of instructions is fixed, so their running
 * time does not depend on the operands. */
static inline void ec_fe_add(ec_fe *r, const ec_fe *a, const ec_fe *b) {
  uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3];
  uint64_t o0, o1, o2, o3, x, k = EC_FOLD;
  __asm__("adds %[o0], %[a0], %[b0]\n adcs %[o1], %[a1], %[b1]\n adcs %[o2], %[a2], %[b2]\n adcs %[o3], %[a3], %[b3]\n"
          "csel %[x], %[k], xzr, cs\n"
          "adds %[o0], %[o0], %[x]\n adcs %[o1], %[o1], xzr\n adcs %[o2], %[o2], xzr\n adcs %[o3], %[o3], xzr\n"
          "csel %[x], %[k], xzr, cs\n"          /* after a second wrap the value is below 617 */
          "add %[o0], %[o0], %[x]\n"
          : [o0] "=&r"(o0), [o1] "=&r"(o1), [o2] "=&r"(o2), [o3] "=&r"(o3), [x] "=&r"(x)
          : [a0] "r"(a0), [a1] "r"(a1), [a2] "r"(a2), [a3] "r"(a3), [b0] "r"(b0), [b1] "r"(b1), [b2] "r"(b2), [b3] "r"(b3), [k] "r"(k)
          : "cc");
  r->v[0] = o0; r->v[1] = o1; r->v[2] = o2; r->v[3] = o3;
}
static inline void ec_fe_sub(ec_fe *r, const ec_fe *a, const ec_fe *b) {
  uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3];
  uint64_t o0, o1, o2, o3, x, k = EC_FOLD;
  __asm__("subs %[o0], %[a0], %[b0]\n sbcs %[o1], %[a1], %[b1]\n sbcs %[o2], %[a2], %[b2]\n sbcs %[o3], %[a3], %[b3]\n"
          "csel %[x], %[k], xzr, cc\n"          /* a borrow wrapped the value by 2^256 = 617 */
          "subs %[o0], %[o0], %[x]\n sbcs %[o1], %[o1], xzr\n sbcs %[o2], %[o2], xzr\n sbcs %[o3], %[o3], xzr\n"
          "csel %[x], %[k], xzr, cc\n"          /* after a second wrap the low word is at least 2^64 - 617 */
          "sub %[o0], %[o0], %[x]\n"
          : [o0] "=&r"(o0), [o1] "=&r"(o1), [o2] "=&r"(o2), [o3] "=&r"(o3), [x] "=&r"(x)
          : [a0] "r"(a0), [a1] "r"(a1), [a2] "r"(a2), [a3] "r"(a3), [b0] "r"(b0), [b1] "r"(b1), [b2] "r"(b2), [b3] "r"(b3), [k] "r"(k)
          : "cc");
  r->v[0] = o0; r->v[1] = o1; r->v[2] = o2; r->v[3] = o3;
}
#define EC_ROW(i, lo0, lo1, lo2, lo3, top) \
  "mul %[x], %[a" #i "], %[b0]\n adds %[" #lo0 "], %[" #lo0 "], %[x]\n" \
  "mul %[x], %[a" #i "], %[b1]\n adcs %[" #lo1 "], %[" #lo1 "], %[x]\n" \
  "mul %[x], %[a" #i "], %[b2]\n adcs %[" #lo2 "], %[" #lo2 "], %[x]\n" \
  "mul %[x], %[a" #i "], %[b3]\n adcs %[" #lo3 "], %[" #lo3 "], %[x]\n" \
  "cset %[" #top "], cs\n" \
  "umulh %[x], %[a" #i "], %[b0]\n adds %[" #lo1 "], %[" #lo1 "], %[x]\n" \
  "umulh %[x], %[a" #i "], %[b1]\n adcs %[" #lo2 "], %[" #lo2 "], %[x]\n" \
  "umulh %[x], %[a" #i "], %[b2]\n adcs %[" #lo3 "], %[" #lo3 "], %[x]\n" \
  "umulh %[x], %[a" #i "], %[b3]\n adc %[" #top "], %[" #top "], %[x]\n"
/* the high half of the product times 617 is added to the low half, then the small overflow is folded twice. Each
 * 64-bit word times 617 is assembled from two 32-by-32-bit products: (lo, hi) of word t is left in (t, h_t). */
#define EC_TIMES_FOLD(t, hi) \
  "lsr %[" #hi "], %[" #t "], #32\n umull %[" #hi "], %w[" #hi "], %w[k]\n umull %[" #t "], %w[" #t "], %w[k]\n" \
  "adds %[" #t "], %[" #t "], %[" #hi "], lsl #32\n lsr %[" #hi "], %[" #hi "], #32\n adc %[" #hi "], %[" #hi "], xzr\n"
#define EC_REDUCE \
  EC_TIMES_FOLD(t4, h4) EC_TIMES_FOLD(t5, h5) EC_TIMES_FOLD(t6, h6) EC_TIMES_FOLD(t7, h7) \
  "adds %[t0], %[t0], %[t4]\n adcs %[t1], %[t1], %[t5]\n adcs %[t2], %[t2], %[t6]\n adcs %[t3], %[t3], %[t7]\n" \
  "cset %[x], cs\n" \
  "adds %[t1], %[t1], %[h4]\n adcs %[t2], %[t2], %[h5]\n adcs %[t3], %[t3], %[h6]\n adc %[x], %[x], %[h7]\n" \
  "umull %[x], %w[x], %w[k]\n" \
  "adds %[t0], %[t0], %[x]\n adcs %[t1], %[t1], xzr\n adcs %[t2], %[t2], xzr\n adcs %[t3], %[t3], xzr\n" \
  "csel %[x], %[k], xzr, cs\n" \
  "add %[t0], %[t0], %[x]\n"
static inline void ec_fe_mul(ec_fe *r, const ec_fe *a, const ec_fe *b) {
  uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3];
  uint64_t t0, t1, t2, t3, t4, t5, t6, t7, x, h4, h5, h6, h7, k = EC_FOLD;
  __asm__("mul %[t0], %[a0], %[b0]\n umulh %[t1], %[a0], %[b0]\n"
          "mul %[x], %[a0], %[b1]\n adds %[t1], %[t1], %[x]\n umulh %[t2], %[a0], %[b1]\n"
          "mul %[x], %[a0], %[b2]\n adcs %[t2], %[t2], %[x]\n umulh %[t3], %[a0], %[b2]\n"
          "mul %[x], %[a0], %[b3]\n adcs %[t3], %[t3], %[x]\n umulh %[t4], %[a0], %[b3]\n"
          "adc %[t4], %[t4], xzr\n"
          EC_ROW(1, t1, t2, t3, t4, t5) EC_ROW(2, t2, t3, t4, t5, t6) EC_ROW(3, t3, t4, t5, t6, t7)
          EC_REDUCE
          : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
            [x] "=&r"(x), [h4] "=&r"(h4), [h5] "=&r"(h5), [h6] "=&r"(h6), [h7] "=&r"(h7)
          : [a0] "r"(a0), [a1] "r"(a1), [a2] "r"(a2), [a3] "r"(a3), [b0] "r"(b0), [b1] "r"(b1), [b2] "r"(b2), [b3] "r"(b3), [k] "r"(k)
          : "cc");
  r->v[0] = t0; r->v[1] = t1; r->v[2] = t2; r->v[3] = t3;
}
static inline void ec_fe_sqr(ec_fe *r, const ec_fe *a) { ec_fe_mul(r, a, a); }
/* word times a constant below 2^32 from two 32-by-32-bit products: (lo, hi) in (t, hi) */
#define EC_TIMES_SMALL(t, hi) \
  "lsr %[" #hi "], %[" #t "], #32\n umull %[" #hi "], %w[" #hi "], %w[c]\n umull %[" #t "], %w[" #t "], %w[c]\n" \
  "adds %[" #t "], %[" #t "], %[" #hi "], lsl #32\n lsr %[" #hi "], %[" #hi "], #32\n adc %[" #hi "], %[" #hi "], xzr\n"
static inline void ec_fe_muls(ec_fe *r, const ec_fe *a, uint64_t c) {     /* c below 2^32 */
  uint64_t o0 = a->v[0], o1 = a->v[1], o2 = a->v[2], o3 = a->v[3], h0, h1, h2, h3, x, k = EC_FOLD;
  __asm__(EC_TIMES_SMALL(o0, h0) EC_TIMES_SMALL(o1, h1) EC_TIMES_SMALL(o2, h2) EC_TIMES_SMALL(o3, h3)
          "adds %[o1], %[o1], %[h0]\n adcs %[o2], %[o2], %[h1]\n adcs %[o3], %[o3], %[h2]\n adc %[h3], %[h3], xzr\n"
          "mul %[h3], %[h3], %[k]\n"                 /* the overflow is below 2^33 */
          "adds %[o0], %[o0], %[h3]\n adcs %[o1], %[o1], xzr\n adcs %[o2], %[o2], xzr\n adcs %[o3], %[o3], xzr\n"
          "csel %[x], %[k], xzr, cs\n"
          "add %[o0], %[o0], %[x]\n"
          : [o0] "+&r"(o0), [o1] "+&r"(o1), [o2] "+&r"(o2), [o3] "+&r"(o3), [h0] "=&r"(h0), [h1] "=&r"(h1), [h2] "=&r"(h2), [h3] "=&r"(h3), [x] "=&r"(x)
          : [c] "r"(c), [k] "r"(k)
          : "cc");
  r->v[0] = o0; r->v[1] = o1; r->v[2] = o2; r->v[3] = o3;
}
static inline void ec_fe_canon(ec_fe *a) {      /* the representative in [0, p) */
  uint64_t o[4], mask;
  ec_u128 t = EC_FOLD;
  for (int i = 0; i < 4; i++) { t += a->v[i]; o[i] = (uint64_t)t; t >>= 64; }
  mask = (uint64_t)0 - (uint64_t)t;             /* carry out: the value was at least p */
  for (int i = 0; i < 4; i++) a->v[i] = (a->v[i] & ~mask) | (o[i] & mask);
}
static inline uint64_t ec_fe_nonzero(const ec_fe *a) {   /* 1 if a != 0 (mod p), else 0 */
  ec_fe t = *a;
  ec_fe_canon(&t);
  uint64_t x = t.v[0] | t.v[1] | t.v[2] | t.v[3];
  return (x | ((uint64_t)0 - x)) >> 63;
}
static void ec_fe_sqrn(ec_fe *r, const ec_fe *a, int n) { *r = *a; for (int i = 0; i < n; i++) ec_fe_sqr(r, r); }
/* a^(p - 2): p - 2 = (2^246 - 1) * 2^10 + 405, the exponent is public and the chain is fixed */
static void ec_fe_inv(ec_fe *r, const ec_fe *a) {
  ec_fe f2, f4, f8, f16, f32, f64, f128, t;
  ec_fe_sqr(&t, a); ec_fe_mul(&f2, &t, a);
  ec_fe_sqrn(&t, &f2, 2); ec_fe_mul(&f4, &t, &f2);
  ec_fe_sqrn(&t, &f4, 4); ec_fe_mul(&f8, &t, &f4);
  ec_fe_sqrn(&t, &f8, 8); ec_fe_mul(&f16, &t, &f8);
  ec_fe_sqrn(&t, &f16, 16); ec_fe_mul(&f32, &t, &f16);
  ec_fe_sqrn(&t, &f32, 32); ec_fe_mul(&f64, &t, &f32);
  ec_fe_sqrn(&t, &f64, 64); ec_fe_mul(&f128, &t, &f64);
  ec_fe_sqrn(&t, &f128, 64); ec_fe_mul(&t, &t, &f64);      /* 2^192 - 1 */
  ec_fe_sqrn(&t, &t, 32); ec_fe_mul(&t, &t, &f32);         /* 2^224 - 1 */
  ec_fe_sqrn(&t, &t, 16); ec_fe_mul(&t, &t, &f16);         /* 2^240 - 1 */
  ec_fe_sqrn(&t, &t, 4); ec_fe_mul(&t, &t, &f4);           /* 2^244 - 1 */
  ec_fe_sqrn(&t, &t, 2); ec_fe_mul(&t, &t, &f2);           /* 2^246 - 1 */
  for (int i = 9; i >= 0; i--) { ec_fe_sqr(&t, &t); if ((405u >> i) & 1) ec_fe_mul(&t, &t, a); }
  *r = t;
}
static void ec_fe_from_bytes(ec_fe *r, const uint8_t in[32]) { memcpy(r->v, in, 32); }   /* little-endian, as in the standard */
static void ec_fe_to_bytes(uint8_t out[32], const ec_fe *a) { ec_fe t = *a; ec_fe_canon(&t); memcpy(out, t.v, 32); }

/* ------------------------------------------------------------------ group law: complete formulas for a = -3 */
/* Bosma-Lenstra addition in the arrangement of Renes, Costello and Batina: valid for every pair of points of a curve of
 * odd order, including equal, opposite and neutral operands, so that no case distinction is ever taken. */
static inline void ec_tail(ec_pt *R, const ec_fe *t0, const ec_fe *t1, const ec_fe *t2, const ec_fe *t3, const ec_fe *t4, const ec_fe *t5) {
  ec_fe u, v, w, A1, A2, A3, A4;
  ec_pt out;
  ec_fe_muls(&u, t5, 3); ec_fe_muls(&v, t2, EC_B3);
  ec_fe_add(&A1, t1, &u); ec_fe_sub(&A1, &A1, &v);         /* Y1Y2 + 3(X1Z2 + X2Z1) - 3b Z1Z2 */
  ec_fe_sub(&A4, t1, &u); ec_fe_add(&A4, &A4, &v);         /* Y1Y2 - 3(X1Z2 + X2Z1) + 3b Z1Z2 */
  ec_fe_muls(&u, t0, 3); ec_fe_muls(&v, t2, 3);
  ec_fe_sub(&A3, &u, &v);                                  /* 3 X1X2 - 3 Z1Z2 */
  ec_fe_muls(&A2, t5, EC_B3); ec_fe_sub(&A2, &A2, &u); ec_fe_muls(&v, t2, 9); ec_fe_sub(&A2, &A2, &v);   /* 3b(X1Z2 + X2Z1) - 3 X1X2 - 9 Z1Z2 */
  ec_fe_mul(&u, t3, &A1); ec_fe_mul(&v, t4, &A2); ec_fe_sub(&out.X, &u, &v);
  ec_fe_mul(&u, &A3, &A2); ec_fe_mul(&v, &A4, &A1); ec_fe_add(&out.Y, &u, &v);
  ec_fe_mul(&u, t4, &A4); ec_fe_mul(&w, t3, &A3); ec_fe_add(&out.Z, &u, &w);
  *R = out;
}
static void ec_add(ec_pt *R, const ec_pt *P, const ec_pt *Q) {
  ec_fe t0, t1, t2, t3, t4, t5, u, v;
  ec_fe_mul(&t0, &P->X, &Q->X); ec_fe_mul(&t1, &P->Y, &Q->Y); ec_fe_mul(&t2, &P->Z, &Q->Z);
  ec_fe_add(&u, &P->X, &P->Y); ec_fe_add(&v, &Q->X, &Q->Y); ec_fe_mul(&t3, &u, &v); ec_fe_sub(&t3, &t3, &t0); ec_fe_sub(&t3, &t3, &t1);
  ec_fe_add(&u, &P->Y, &P->Z); ec_fe_add(&v, &Q->Y, &Q->Z); ec_fe_mul(&t4, &u, &v); ec_fe_sub(&t4, &t4, &t1); ec_fe_sub(&t4, &t4, &t2);
  ec_fe_add(&u, &P->X, &P->Z); ec_fe_add(&v, &Q->X, &Q->Z); ec_fe_mul(&t5, &u, &v); ec_fe_sub(&t5, &t5, &t0); ec_fe_sub(&t5, &t5, &t2);
  ec_tail(R, &t0, &t1, &t2, &t3, &t4, &t5);
}
static void ec_dbl(ec_pt *R, const ec_pt *P) {
  ec_fe t0, t1, t2, t3, t4, t5;
  ec_fe_sqr(&t0, &P->X); ec_fe_sqr(&t1, &P->Y); ec_fe_sqr(&t2, &P->Z);
  ec_fe_mul(&t3, &P->X, &P->Y); ec_fe_add(&t3, &t3, &t3);
  ec_fe_mul(&t4, &P->Y, &P->Z); ec_fe_add(&t4, &t4, &t4);
  ec_fe_mul(&t5, &P->X, &P->Z); ec_fe_add(&t5, &t5, &t5);
  ec_tail(R, &t0, &t1, &t2, &t3, &t4, &t5);
}
static inline uint64_t ec_mask_eq(uint64_t a, uint64_t b) { uint64_t x = a ^ b; return ((x | ((uint64_t)0 - x)) >> 63) - 1; }   /* all ones iff a == b */
static inline void ec_cmov(ec_pt *r, const ec_pt *a, uint64_t mask) {
  uint64_t *x = (uint64_t *)r;
  const uint64_t *y = (const uint64_t *)a;
  for (int i = 0; i < 12; i++) x[i] ^= (x[i] ^ y[i]) & mask;
}
static inline void ec_select(ec_pt *r, const ec_pt *table, int n, uint64_t index) {      /* every entry is read */
  *r = table[0];
  for (int i = 1; i < n; i++) ec_cmov(r, &table[i], ec_mask_eq((uint64_t)i, index));
}
static inline uint64_t ec_digit(const ec_sc *k, int j) { return (k->v[j >> 4] >> (4 * (j & 15))) & 15; }

/* ------------------------------------------------------------------ scalars modulo the group order q */
static inline void ec_sc_add(ec_sc *r, const ec_sc *a, const ec_sc *b) {
  uint64_t s[4], d[4], bw = 0, mask;
  ec_u128 t = 0;
  for (int i = 0; i < 4; i++) { t += (ec_u128)a->v[i] + b->v[i]; s[i] = (uint64_t)t; t >>= 64; }
  for (int i = 0; i < 4; i++) { ec_u128 u = (ec_u128)s[i] - EC_Q.v[i] - bw; d[i] = (uint64_t)u; bw = (uint64_t)(u >> 64) & 1; }
  mask = (uint64_t)0 - ((uint64_t)t | (1 - bw));           /* subtract q if the sum reached it */
  for (int i = 0; i < 4; i++) r->v[i] = (s[i] & ~mask) | (d[i] & mask);
}
static inline void ec_sc_sub(ec_sc *r, const ec_sc *a, const ec_sc *b) {
  uint64_t d[4], bw = 0, mask;
  ec_u128 t = 0;
  for (int i = 0; i < 4; i++) { ec_u128 u = (ec_u128)a->v[i] - b->v[i] - bw; d[i] = (uint64_t)u; bw = (uint64_t)(u >> 64) & 1; }
  mask = (uint64_t)0 - bw;
  for (int i = 0; i < 4; i++) { t += (ec_u128)d[i] + (EC_Q.v[i] & mask); r->v[i] = (uint64_t)t; t >>= 64; }
}
static inline uint64_t ec_sc_below_q(const ec_sc *a) {     /* 1 if a < q */
  uint64_t bw = 0;
  for (int i = 0; i < 4; i++) { ec_u128 u = (ec_u128)a->v[i] - EC_Q.v[i] - bw; bw = (uint64_t)(u >> 64) & 1; }
  return bw;
}
/* uniform scalar: rejection of 256-bit candidates; the number of candidates depends on the mask randomness only */
static void ec_sc_random(ec_sc *r) { do EC_RANDOM(r->v, 32); while (!ec_sc_below_q(r)); }

/* ------------------------------------------------------------------ stored sharings of a scalar: x = x_1 + ... + x_n (mod q) */
static void ec_sc_split(ec_sc *sh, int n, const ec_sc *x) {
  ec_sc rest = *x;
  for (int i = 0; i < n - 1; i++) { ec_sc_random(&sh[i]); ec_sc_sub(&rest, &rest, &sh[i]); }
  sh[n - 1] = rest;
  EC_WIPE(&rest, sizeof rest);
}
/* refresh of a stored sharing; each share is replaced once and no sum of two shares is ever formed */
static void ec_sc_refresh(ec_sc *sh, int n) {
  ec_sc a, b, m;
  ec_sc_random(&a);
  ec_sc_add(&sh[0], &sh[0], &a);
  if (n == 2) ec_sc_sub(&sh[1], &sh[1], &a);
  else {                                        /* three shares: the sum of the two masks is formed before it meets a share; */
    ec_sc_random(&b);                           /* subtracting them one after another would leave a value that, read with  */
    ec_sc_add(&m, &a, &b);                      /* two values of the neighbouring periods, reveals the scalar              */
    ec_sc_add(&sh[1], &sh[1], &b);
    ec_sc_sub(&sh[2], &sh[2], &m);
    EC_WIPE(&b, sizeof b); EC_WIPE(&m, sizeof m);
  }
  EC_WIPE(&a, sizeof a);
}
/* working pair for one operation from two or three stored shares, with a fresh mask g: w0 = x0 + g, w1 = (x1 - g) [+ x2].
 * The stored shares are not modified, and no value is the sum of two stored shares. */
static void ec_sc_working(ec_sc w[2], const ec_sc *sh, int n) {
  ec_sc g;
  ec_sc_random(&g);
  ec_sc_add(&w[0], &sh[0], &g);
  ec_sc_sub(&w[1], &sh[1], &g);
  if (n == 3) ec_sc_add(&w[1], &w[1], &sh[2]);
  EC_WIPE(&g, sizeof g);
}

/* ------------------------------------------------------------------ scalar multiplication */
/* unprotected reference: one fixed-window pass over an unshared scalar */
static void ec_mul_words(ec_pt *R, const uint64_t *k, int windows, const ec_pt *P) {
  ec_pt T[16], S = EC_NEUTRAL, U;
  T[0] = EC_NEUTRAL; T[1] = *P;
  for (int i = 2; i < 16; i++) ec_add(&T[i], &T[i - 1], P);
  for (int j = windows - 1; j >= 0; j--) {
    for (int d = 0; d < 4; d++) ec_dbl(&S, &S);
    ec_select(&U, T, 16, (k[j >> 4] >> (4 * (j & 15))) & 15);
    ec_add(&S, &S, &U);
  }
  *R = S;
  EC_WIPE(T, sizeof T); EC_WIPE(&S, sizeof S); EC_WIPE(&U, sizeof U);
}
static void ec_mul_plain(ec_pt *R, const ec_sc *k, const ec_pt *P) { ec_mul_words(R, k->v, EC_WINDOWS, P); }
/* scalar blinding as described in the literature: k' = k + r q with a fresh 128-bit r, one pass over 388 bits */
static void ec_mul_blinded(ec_pt *R, const ec_sc *k, const ec_pt *P) {
  uint64_t r[2], w[7] = {0, 0, 0, 0, 0, 0, 0}, c;
  ec_u128 m;
  EC_RANDOM(r, sizeof r);
  for (int i = 0; i < 2; i++) {
    c = 0;
    for (int j = 0; j < 4; j++) { m = (ec_u128)r[i] * EC_Q.v[j] + w[i + j] + c; w[i + j] = (uint64_t)m; c = (uint64_t)(m >> 64); }
    w[i + 4] = c;
  }
  m = 0;
  for (int i = 0; i < 7; i++) { m += (ec_u128)w[i] + (i < 4 ? k->v[i] : 0); w[i] = (uint64_t)m; m >>= 64; }
  ec_mul_words(R, w, 97, P);
  EC_WIPE(r, sizeof r); EC_WIPE(w, sizeof w);
}
/* additive splitting as described in the literature: one independent fixed-window pass per share over a common public
 * table, the partial results are added at the end */
static void ec_mul_split(ec_pt *R, const ec_sc *sh, int n, const ec_pt *P) {
  ec_pt T[16], S, U, total = EC_NEUTRAL;
  EC_MARK(0);
  T[0] = EC_NEUTRAL; T[1] = *P;
  for (int i = 2; i < 16; i++) ec_add(&T[i], &T[i - 1], P);
  for (int s = 0; s < n; s++) {
    S = EC_NEUTRAL;
    for (int j = EC_WINDOWS - 1; j >= 0; j--) {
      for (int d = 0; d < 4; d++) ec_dbl(&S, &S);
      ec_select(&U, T, 16, ec_digit(&sh[s], j));
      ec_add(&S, &S, &U);
    }
    if (s == n - 1) EC_MARK(1);                   /* the last addition joins the partial results */
    ec_add(&total, &total, &S);
  }
  *R = total;
  EC_WIPE(T, sizeof T); EC_WIPE(&S, sizeof S); EC_WIPE(&U, sizeof U); EC_WIPE(&total, sizeof total);
}
/* the projective representative of a point is multiplied by a random non-zero field element */
static void ec_randomize(ec_pt *P) {
  ec_fe l;
  do EC_RANDOM(l.v, 32); while (!ec_fe_nonzero(&l));
  ec_fe_mul(&P->X, &P->X, &l); ec_fe_mul(&P->Y, &P->Y, &l); ec_fe_mul(&P->Z, &P->Z, &l);
  EC_WIPE(&l, sizeof l);
}
/* doubling chain of a point: 252 doublings that involve no secret */
static void ec_chain_build(ec_chain *ch, const ec_pt *P) {
  ch->c[0] = *P;
  for (int j = 1; j < EC_WINDOWS; j++) {
    ch->c[j] = ch->c[j - 1];
    for (int d = 0; d < 4; d++) ec_dbl(&ch->c[j], &ch->c[j]);
  }
}
/* share-wise evaluation on a common doubling chain. For every share separately: digit d_j selects the bucket that
 * receives 16^j P, and sum_v v B_v is formed by two running sums. Every accumulator depends on one share only; the
 * partial results meet in the last addition. All sixteen buckets are read and written in every step. */
static void ec_mul_shared(ec_pt *R, const ec_chain *ch, const ec_sc *sh, int n) {
  ec_pt B[16], t, run, acc, total = EC_NEUTRAL;
  EC_MARK(0);
  for (int s = 0; s < n; s++) {
    for (int v = 0; v < 16; v++) B[v] = EC_NEUTRAL;
    for (int j = 0; j < EC_WINDOWS; j++) {
      uint64_t d = ec_digit(&sh[s], j);
      ec_select(&t, B, 16, d);
      ec_add(&t, &t, &ch->c[j]);
      for (int v = 0; v < 16; v++) ec_cmov(&B[v], &t, ec_mask_eq((uint64_t)v, d));
    }
    run = EC_NEUTRAL; acc = EC_NEUTRAL;
    for (int v = 15; v >= 1; v--) { ec_add(&run, &run, &B[v]); ec_add(&acc, &acc, &run); }
    if (s == n - 1) EC_MARK(1);                   /* the last addition joins the partial results */
    ec_add(&total, &total, &acc);
  }
  *R = total;
  EC_WIPE(B, sizeof B); EC_WIPE(&t, sizeof t); EC_WIPE(&run, sizeof run); EC_WIPE(&acc, sizeof acc); EC_WIPE(&total, sizeof total);
}

/* ------------------------------------------------------------------ encodings and validation */
/* affine coordinates as 64 bytes, x then y, little-endian; returns 0 for the neutral element */
static int ec_to_bytes(uint8_t out[64], const ec_pt *P) {
  ec_fe zi, x, y;
  ec_fe_inv(&zi, &P->Z);
  ec_fe_mul(&x, &P->X, &zi); ec_fe_mul(&y, &P->Y, &zi);
  ec_fe_to_bytes(out, &x); ec_fe_to_bytes(out + 32, &y);
  EC_WIPE(&zi, sizeof zi); EC_WIPE(&x, sizeof x); EC_WIPE(&y, sizeof y);
  return (int)ec_fe_nonzero(&P->Z);
}
/* a received point is accepted only if both coordinates are reduced and satisfy the curve equation; the group has
 * prime order, so every accepted point generates it */
static int ec_from_bytes(ec_pt *P, const uint8_t in[64]) {
  ec_fe x, y, l, r, t;
  ec_fe_from_bytes(&x, in); ec_fe_from_bytes(&y, in + 32);
  l = x; ec_fe_canon(&l); if (memcmp(l.v, x.v, 32)) return 0;
  l = y; ec_fe_canon(&l); if (memcmp(l.v, y.v, 32)) return 0;
  ec_fe_sqr(&l, &y);
  ec_fe_sqr(&r, &x); ec_fe_mul(&r, &r, &x);
  ec_fe_muls(&t, &x, 3); ec_fe_sub(&r, &r, &t);
  memset(&t, 0, sizeof t); t.v[0] = 166; ec_fe_add(&r, &r, &t);
  ec_fe_sub(&l, &l, &r);
  if (ec_fe_nonzero(&l)) return 0;
  P->X = x; P->Y = y; memset(&P->Z, 0, sizeof P->Z); P->Z.v[0] = 1;
  return 1;
}

/* ------------------------------------------------------------------ GOST R 34.11-2012, 256-bit digest */
static const uint8_t sb_pi[256] = {
  252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77, 233, 119, 240, 219,
  147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193, 249, 24, 101, 90, 226, 92, 239, 33,
  129, 28, 60, 66, 139, 1, 142, 79, 5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152,
  127, 212, 211, 31, 235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
  181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135, 21, 161, 150, 41,
  16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177, 50, 117, 25, 61, 255, 53, 138, 126,
  109, 84, 198, 128, 195, 189, 13, 87, 223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246,
  124, 34, 185, 3, 224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
  167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65, 173, 69, 70, 146,
  39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59, 7, 88, 179, 64, 134, 172, 29, 247,
  48, 55, 107, 228, 136, 217, 231, 137, 225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144,
  202, 216, 133, 97, 32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
  89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
};
static const uint64_t sb_a[64] = {
  0x8e20faa72ba0b470ULL, 0x47107ddd9b505a38ULL, 0xad08b0e0c3282d1cULL, 0xd8045870ef14980eULL,
  0x6c022c38f90a4c07ULL, 0x3601161cf205268dULL, 0x1b8e0b0e798c13c8ULL, 0x83478b07b2468764ULL,
  0xa011d380818e8f40ULL, 0x5086e740ce47c920ULL, 0x2843fd2067adea10ULL, 0x14aff010bdd87508ULL,
  0x0ad97808d06cb404ULL, 0x05e23c0468365a02ULL, 0x8c711e02341b2d01ULL, 0x46b60f011a83988eULL,
  0x90dab52a387ae76fULL, 0x486dd4151c3dfdb9ULL, 0x24b86a840e90f0d2ULL, 0x125c354207487869ULL,
  0x092e94218d243cbaULL, 0x8a174a9ec8121e5dULL, 0x4585254f64090fa0ULL, 0xaccc9ca9328a8950ULL,
  0x9d4df05d5f661451ULL, 0xc0a878a0a1330aa6ULL, 0x60543c50de970553ULL, 0x302a1e286fc58ca7ULL,
  0x18150f14b9ec46ddULL, 0x0c84890ad27623e0ULL, 0x0642ca05693b9f70ULL, 0x0321658cba93c138ULL,
  0x86275df09ce8aaa8ULL, 0x439da0784e745554ULL, 0xafc0503c273aa42aULL, 0xd960281e9d1d5215ULL,
  0xe230140fc0802984ULL, 0x71180a8960409a42ULL, 0xb60c05ca30204d21ULL, 0x5b068c651810a89eULL,
  0x456c34887a3805b9ULL, 0xac361a443d1c8cd2ULL, 0x561b0d22900e4669ULL, 0x2b838811480723baULL,
  0x9bcf4486248d9f5dULL, 0xc3e9224312c8c1a0ULL, 0xeffa11af0964ee50ULL, 0xf97d86d98a327728ULL,
  0xe4fa2054a80b329cULL, 0x727d102a548b194eULL, 0x39b008152acb8227ULL, 0x9258048415eb419dULL,
  0x492c024284fbaec0ULL, 0xaa16012142f35760ULL, 0x550b8e9e21f7a530ULL, 0xa48b474f9ef5dc18ULL,
  0x70a6a56e2440598eULL, 0x3853dc371220a247ULL, 0x1ca76e95091051adULL, 0x0edd37c48a08a6d8ULL,
  0x07e095624504536cULL, 0x8d70c431ac02a736ULL, 0xc83862965601dd1bULL, 0x641c314b2b8ee083ULL,
};
static const uint64_t sb_c[12][8] = {   /* iteration constants as eight little-endian words */
  {0xdd806559f2a64507ULL, 0x05767436cc744d23ULL, 0xa2422a08a460d315ULL, 0x4b7ce09192676901ULL, 0x714eb88d7585c4fcULL, 0x2f6a76432e45d016ULL, 0xebcb2f81c0657c1fULL, 0xb1085bda1ecadae9ULL},
  {0xe679047021b19bb7ULL, 0x55dda21bd7cbcd56ULL, 0x5cb561c2db0aa7caULL, 0x9ab5176b12d69958ULL, 0x61d55e0f16b50131ULL, 0xf3feea720a232b98ULL, 0x4fe39d460f70b5d7ULL, 0x6fa3b58aa99d2f1aULL},
  {0x991e96f50aba0ab2ULL, 0xc2b6f443867adb31ULL, 0xc1c93a376062db09ULL, 0xd3e20fe490359eb1ULL, 0xf2ea7514b1297b7bULL, 0x06f15e5f529c1f8bULL, 0x0a39fc286a3d8435ULL, 0xf574dcac2bce2fc7ULL},
  {0x220cbebc84e3d12eULL, 0x3453eaa193e837f1ULL, 0xd8b71333935203beULL, 0xa9d72c82ed03d675ULL, 0x9d721cad685e353fULL, 0x488e857e335c3c7dULL, 0xf948e1a05d71e4ddULL, 0xef1fdfb3e81566d2ULL},
  {0x601758fd7c6cfe57ULL, 0x7a56a27ea9ea63f5ULL, 0xdfff00b723271a16ULL, 0xbfcd1747253af5a3ULL, 0x359e35d7800fffbdULL, 0x7f151c1f1686104aULL, 0x9a3f410c6ca92363ULL, 0x4bea6bacad474799ULL},
  {0xfa68407a46647d6eULL, 0xbf71c57236904f35ULL, 0x0af21f66c2bec6b6ULL, 0xcffaa6b71c9ab7b4ULL, 0x187f9ab49af08ec6ULL, 0x2d66c4f95142a46cULL, 0x6fa4c33b7a3039c0ULL, 0xae4faeae1d3ad3d9ULL},
  {0x8886564d3a14d493ULL, 0x3517454ca23c4af3ULL, 0x06476983284a0504ULL, 0x0992abc52d822c37ULL, 0xd3473e33197a93c9ULL, 0x399ec6c7e6bf87c9ULL, 0x51ac86febf240954ULL, 0xf4c70e16eeaac5ecULL},
  {0xa47f0dd4bf02e71eULL, 0x36acc2355951a8d9ULL, 0x69d18d2bd1a5c42fULL, 0xf4892bcb929b0690ULL, 0x89b4443b4ddbc49aULL, 0x4eb7f8719c36de1eULL, 0x03e7aa020c6e4141ULL, 0x9b1f5b424d93c9a7ULL},
  {0x7261445183235adbULL, 0x0e38dc92cb1f2a60ULL, 0x7b2b8a9aa6079c54ULL, 0x800a440bdbb2ceb1ULL, 0x3cd955b7e00d0984ULL, 0x3a7d3a1b25894224ULL, 0x944c9ad8ec165fdeULL, 0x378f5a541631229bULL},
  {0x74b4c7fb98459cedULL, 0x3698fad1153bb6c3ULL, 0x7a1e6c303b7652f4ULL, 0x9fe76702af69334bULL, 0x1fffe18a1b336103ULL, 0x8941e71cff8a78dbULL, 0x382ae548b2e4f3f3ULL, 0xabbedea680056f52ULL},
  {0x6bcaa4cd81f32d1bULL, 0xdea2594ac06fd85dULL, 0xefbacd1d7d476e98ULL, 0x8a1d71efea48b9caULL, 0x2001802114846679ULL, 0xd8fa6bbbebab0761ULL, 0x3002c6cd635afe94ULL, 0x7bcd9ed0efc889fbULL},
  {0x48bc924af11bd720ULL, 0xfaf417d5d9b21b99ULL, 0xe71da4aa88e12852ULL, 0x5d80ef9d1891cc86ULL, 0xf82012d430219f9bULL, 0xcda43c32bcdf1d77ULL, 0xd21380b00449b17aULL, 0x378ee767f11631baULL},
};
static uint64_t sb_t[8][256];                   /* substitution followed by the linear map, per byte position */
static void sb_init(void) {
  for (int j = 0; j < 8; j++)
    for (int b = 0; b < 256; b++) {
      uint64_t v = (uint64_t)sb_pi[b] << (8 * j), t = 0;
      for (int bit = 0; bit < 64; bit++) if ((v >> bit) & 1) t ^= sb_a[63 - bit];
      sb_t[j][b] = t;
    }
}
static inline void sb_lps(uint64_t out[8], const uint64_t in[8]) {       /* the byte transposition is in the indexing */
  uint64_t r[8];
  for (int i = 0; i < 8; i++) {
    uint64_t t = 0;
    for (int j = 0; j < 8; j++) t ^= sb_t[j][(in[j] >> (8 * i)) & 0xff];
    r[i] = t;
  }
  memcpy(out, r, sizeof r);
}
static void sb_g(uint64_t h[8], const uint64_t n[8], const uint64_t m[8]) {
  uint64_t k[8], t[8];
  for (int i = 0; i < 8; i++) k[i] = h[i] ^ n[i];
  sb_lps(k, k);
  for (int i = 0; i < 8; i++) t[i] = m[i];
  for (int round = 0; round < 12; round++) {
    for (int i = 0; i < 8; i++) t[i] ^= k[i];
    sb_lps(t, t);
    for (int i = 0; i < 8; i++) k[i] ^= sb_c[round][i];
    sb_lps(k, k);
  }
  for (int i = 0; i < 8; i++) h[i] ^= t[i] ^ k[i] ^ m[i];
}
static inline void sb_add512(uint64_t a[8], const uint64_t b[8]) {
  uint64_t c = 0;
  for (int i = 0; i < 8; i++) { ec_u128 t = (ec_u128)a[i] + b[i] + c; a[i] = (uint64_t)t; c = (uint64_t)(t >> 64); }
}
static void sb_hash256(uint8_t out[32], const uint8_t *in, size_t len) {
  uint64_t h[8], n[8] = {0}, sigma[8] = {0}, m[8], zero[8] = {0}, bits[8] = {0};
  uint8_t last[64];
  for (int i = 0; i < 8; i++) h[i] = 0x0101010101010101ULL;
  while (len >= 64) {
    memcpy(m, in, 64);
    sb_g(h, n, m);
    bits[0] = 512; sb_add512(n, bits); sb_add512(sigma, m);
    in += 64; len -= 64;
  }
  memset(last, 0, sizeof last); memcpy(last, in, len); last[len] = 1;
  memcpy(m, last, 64);
  sb_g(h, n, m);
  bits[0] = 8 * len; sb_add512(n, bits); sb_add512(sigma, m);
  sb_g(h, zero, n);
  sb_g(h, zero, sigma);
  memcpy(out, h + 4, 32);
  EC_WIPE(m, sizeof m); EC_WIPE(last, sizeof last); EC_WIPE(h, sizeof h); EC_WIPE(sigma, sizeof sigma);
}

/* ------------------------------------------------------------------ key combiner of the hybrid profile */
/* K = H(K_pq || K_ec || E || Q || label): both shared secrets, the ephemeral point and the static public point */
#define EC_LABEL "MaSCAR-HKEM/ML-KEM-768+GC256B/v1"
static void ec_combine(uint8_t out[32], const uint8_t kpq[32], const uint8_t kec[32], const uint8_t e[64], const uint8_t q[64], int sha3) {
  uint8_t buf[32 + 32 + 64 + 64 + sizeof EC_LABEL - 1];
  memcpy(buf, kpq, 32); memcpy(buf + 32, kec, 32); memcpy(buf + 64, e, 64); memcpy(buf + 128, q, 64);
  memcpy(buf + 192, EC_LABEL, sizeof EC_LABEL - 1);
  if (sha3) EC_SHA3_256(out, buf, sizeof buf); else sb_hash256(out, buf, sizeof buf);
  EC_WIPE(buf, sizeof buf);
}
#endif
