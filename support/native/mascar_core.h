

/* First-order masked ML-KEM-768 building blocks on top of the internal arithmetic of the lattice library.
 * Include after "mlkem_native.c" compiled with MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS and a static internal API.
 * Secret values are processed as two shares: arithmetic shares modulo q for polynomials, Boolean shares for bits.
 * Every masked AND and every conversion consumes fresh randomness from an AES-256 counter-mode generator. */
#ifndef MASCAR_CORE_H
#define MASCAR_CORE_H

#include <arm_neon.h>
#include <stdint.h>
#include <string.h>

#undef mlk_polyvec_ntt
#undef mlk_polyvec_mulcache_compute
#undef mlk_polyvec_basemul_acc_montgomery_cached
#undef mlk_poly_invntt_tomont
#undef mlk_polyvec_invntt_tomont
#undef mlk_poly_reduce
#undef mlk_polyvec_reduce
#undef mlk_polyvec_tomont
#undef mlk_polyvec_add
#undef mlk_poly_add
#undef mlk_gen_matrix
#undef mlk_sha3_512
#undef mlk_sha3_256
#undef mlk_shake256
#undef mlk_poly_cbd2
#define MC_NS(s) mlkem_##s
#define mlk_polyvec_ntt MC_NS(polyvec_ntt)
#define mlk_polyvec_mulcache_compute MC_NS(polyvec_mulcache_compute)
#define mlk_polyvec_basemul_acc_montgomery_cached MC_NS(polyvec_basemul_acc_montgomery_cached)
#define mlk_poly_invntt_tomont MC_NS(poly_invntt_tomont)
#define mlk_polyvec_invntt_tomont MC_NS(polyvec_invntt_tomont)
#define mlk_poly_reduce MC_NS(poly_reduce)
#define mlk_polyvec_reduce MC_NS(polyvec_reduce)
#define mlk_polyvec_tomont MC_NS(polyvec_tomont)
#define mlk_polyvec_add MC_NS(polyvec_add)
#define mlk_poly_add MC_NS(poly_add)
#define mlk_gen_matrix MC_NS(gen_matrix)
#define mlk_sha3_512 MC_NS(sha3_512)
#define mlk_sha3_256 MC_NS(sha3_256)
#define mlk_shake256 MC_NS(shake256)
#define mlk_poly_cbd2 MC_NS(poly_cbd2)

#define MC_Q 3329
#define MC_N 256
#define MC_K 3

/* Erasure that the compiler may not remove. */
#define mc_wipe(p, n) explicit_bzero((p), (n))
/* Scrub the part of the stack that a completed share-based operation used: this function is not inlined, so its
 * frame lies where the frames of the operation lay. MC_BURN_BYTES exceeds the measured stack use of every operation. */
#ifndef MC_BURN_BYTES
#define MC_BURN_BYTES 40960
#endif
static __attribute__((noinline)) void mc_burn(void) {
  uint8_t pad[MC_BURN_BYTES];
  explicit_bzero(pad, sizeof pad);
}
/* The share-based operations call this function where a value that the specification makes public, or that is the
 * designated output of the operation, starts (1) or stops (0) being handled in the clear. The function does nothing;
 * the leakage simulation reads its argument to tell these instructions from those that must not depend on a secret. */
static __attribute__((noinline, noclone)) void mc_mark(int in_the_clear) { __asm__ volatile("" : : "r"(in_the_clear)); }

/* ------------------------------------------------------------------ mask generator: AES-256 in counter mode */
static uint8x16_t mc_rk[15];
static uint64_t mc_ctr[2];
static uint8_t mc_buf[4096];
static size_t mc_pos = sizeof mc_buf;
static uint64_t mc_drawn;                       /* bytes of mask randomness consumed since start */

static uint32_t mc_subword(uint32_t w) {
  uint8x16_t v = vreinterpretq_u8_u32(vdupq_n_u32(w));
  v = vaeseq_u8(v, vdupq_n_u8(0));              /* SubBytes; ShiftRows is neutral on four equal columns */
  return vgetq_lane_u32(vreinterpretq_u32_u8(v), 0);
}
static void mc_key_schedule(uint8x16_t rk[15], const uint8_t key[32]) {
  uint32_t w[60], rcon = 1;
  memcpy(w, key, 32);
  for (int i = 8; i < 60; i++) {
    uint32_t t = w[i - 1];
    if (i % 8 == 0) { t = mc_subword((t >> 8) | (t << 24)) ^ rcon; rcon = (rcon << 1) ^ ((rcon >> 7) * 0x11b); }
    else if (i % 8 == 4) t = mc_subword(t);
    w[i] = w[i - 8] ^ t;
  }
  for (int i = 0; i < 15; i++) rk[i] = vreinterpretq_u8_u32(vld1q_u32(w + 4 * i));
  mc_wipe(w, sizeof w);
}
static void mc_rng_init(const uint8_t key[32], const uint8_t nonce[16]) {
  mc_key_schedule(mc_rk, key);
  memcpy(mc_ctr, nonce, 16);
  mc_pos = sizeof mc_buf;
  mc_drawn = 0;
}
static inline uint8x16_t mc_aes(uint8x16_t b) {
  for (int i = 0; i < 13; i++) b = vaesmcq_u8(vaeseq_u8(b, mc_rk[i]));
  return veorq_u8(vaeseq_u8(b, mc_rk[13]), mc_rk[14]);
}
static void mc_refill(void) {                   /* eight blocks at a time, so that the AES units stay busy */
  for (size_t i = 0; i < sizeof mc_buf; i += 128) {
    uint8x16_t b[8];
    for (int k = 0; k < 8; k++) { b[k] = vreinterpretq_u8_u64(vld1q_u64(mc_ctr)); if (!++mc_ctr[0]) mc_ctr[1]++; }
    for (int r = 0; r < 13; r++)
      for (int k = 0; k < 8; k++) b[k] = vaesmcq_u8(vaeseq_u8(b[k], mc_rk[r]));
    for (int k = 0; k < 8; k++) vst1q_u8(mc_buf + i + 16 * k, veorq_u8(vaeseq_u8(b[k], mc_rk[13]), mc_rk[14]));
  }
  mc_pos = 0;
}
/* discard every generated mask byte, used or not: called at the end of a period, so that no mask outlives it */
static void mc_flush_masks(void) { mc_wipe(mc_buf, sizeof mc_buf); mc_pos = sizeof mc_buf; }
static void mc_bytes(void *out, size_t n) {
  uint8_t *p = out;
  mc_drawn += n;
  while (n) {
    if (mc_pos == sizeof mc_buf) mc_refill();
    size_t take = sizeof mc_buf - mc_pos;
    if (take > n) take = n;
    memcpy(p, mc_buf + mc_pos, take);
    mc_pos += take; p += take; n -= take;
  }
}
/* n values uniform in [0, q), n a multiple of 256: rejection of 12-bit candidates with the sampler of the lattice
 * library, one polynomial at a time; the number of candidates consumed depends on mask randomness only */
static void mc_modq(int16_t *out, size_t n) {
  uint8_t buf[528];
  for (size_t done = 0; done < n; done += MC_N) {
    unsigned got;
    mc_bytes(buf, sizeof buf);
    got = mlk_rej_uniform(out + done, MC_N, 0, buf, sizeof buf);
    while (got < MC_N) { mc_bytes(buf, 48); got = mlk_rej_uniform(out + done, MC_N, got, buf, 48); }
  }
  mc_wipe(buf, sizeof buf);
}

/* ------------------------------------------------------------------ order of evaluation in masked gadgets */
/* A masked AND is secure only if the fresh mask is added before the two cross products meet. The compiler may
 * reorder exclusive-ors freely, and at high optimisation it does: it then adds the cross products to each other
 * first, which combines both shares of the operands in one register. The value returned here is opaque to the
 * optimiser, so the written order is the executed order. */
#ifdef MC_NO_BARRIER                            /* for the demonstration of the effect only: the optimiser sees through */
static inline uint64_t mc_barrier(uint64_t x) { return x; }
#else
static inline uint64_t mc_barrier(uint64_t x) { __asm__("" : "+r"(x)); return x; }
#endif

/* ------------------------------------------------------------------ Boolean-masked 256-bit vectors */
typedef struct { uint64_t w[4]; } mc_bv;
typedef struct { mc_bv s[2]; } mc_mbv;

static inline mc_bv mc_bxor(mc_bv a, mc_bv b) { for (int i = 0; i < 4; i++) a.w[i] ^= b.w[i]; return a; }
static inline mc_bv mc_band(mc_bv a, mc_bv b) { for (int i = 0; i < 4; i++) a.w[i] &= b.w[i]; return a; }
static inline mc_mbv mc_mxor(mc_mbv a, mc_mbv b) { a.s[0] = mc_bxor(a.s[0], b.s[0]); a.s[1] = mc_bxor(a.s[1], b.s[1]); return a; }
static inline mc_mbv mc_mxor_pub(mc_mbv a, mc_bv p) { a.s[0] = mc_bxor(a.s[0], p); return a; }
static inline mc_mbv mc_mand_pub(mc_mbv a, mc_bv p) { a.s[0] = mc_band(a.s[0], p); a.s[1] = mc_band(a.s[1], p); return a; }
/* masked AND with one fresh random vector; the cross terms are added to the randomness before they meet */
static mc_mbv mc_mand(mc_mbv x, mc_mbv y) {
  mc_bv r;
  mc_mbv z;
  mc_bytes(&r, sizeof r);
  for (int i = 0; i < 4; i++) {
    uint64_t t = mc_barrier(r.w[i] ^ (x.s[0].w[i] & y.s[1].w[i]));   /* the mask enters before the second cross product */
    t = mc_barrier(t ^ (x.s[1].w[i] & y.s[0].w[i]));
    z.s[0].w[i] = (x.s[0].w[i] & y.s[0].w[i]) ^ r.w[i];
    z.s[1].w[i] = (x.s[1].w[i] & y.s[1].w[i]) ^ t;
  }
  return z;
}
/* bit planes of 256 values below 8192: plane j holds bit j of every value */
static void mc_planes(mc_bv p[13], const int16_t *c) {
  static const uint8_t weight[8] = {1, 2, 4, 8, 16, 32, 64, 128};
  const uint8x8_t weights = vld1_u8(weight);
  for (int j = 0; j < 13; j++) {
    const uint16x8_t bit = vdupq_n_u16((uint16_t)(1u << j));
    uint8_t *out = (uint8_t *)&p[j];
    for (int i = 0; i < MC_N / 8; i++) {
      uint16x8_t v = vreinterpretq_u16_s16(vld1q_s16(c + 8 * i));
      out[i] = vaddv_u8(vand_u8(vmovn_u16(vtstq_u16(v, bit)), weights));
    }
  }
}
static inline mc_bv mc_const_plane(unsigned value, int j) {
  mc_bv p;
  uint64_t m = (uint64_t)0 - (uint64_t)((value >> j) & 1);
  for (int i = 0; i < 4; i++) p.w[i] = m;
  return p;
}
/* carry out of S + K for 13-bit operands: equals [S >= 8192 - K]; S masked, K public */
static mc_mbv mc_carry(const mc_mbv S[13], const mc_bv K[13]) {
  mc_mbv c;
  memset(&c, 0, sizeof c);
  for (int j = 0; j < 13; j++)
    c = mc_mxor(mc_mand_pub(S[j], K[j]), mc_mand(c, mc_mxor_pub(S[j], K[j])));
  return c;
}
/* bit i of the result is 1 iff (a1[i] + a2[i] mod q) lies in the cyclic interval [lo[i], lo[i] + len[i] - 1].
 * a1, a2 are arithmetic shares in [0, q); lo and len are public. Conversion: fresh Boolean masks, masked ripple-carry
 * addition of the two shares, then three masked comparisons with public thresholds. */
static mc_mbv mc_range(const int16_t *a1, const int16_t *a2, const int16_t *lo, const int16_t *len) {
  int16_t t[MC_N], k1[MC_N], k3[MC_N];
  mc_bv A[13], B[13], K1[13], K2[13], K3[13], r, ones;
  mc_mbv X, Y, S[13], c, g;
  for (int i = 0; i < MC_N; i++) {
    int16_t d = (int16_t)(a1[i] - lo[i]);
    t[i] = (int16_t)(d + ((d >> 15) & MC_Q));
    k1[i] = (int16_t)(8192 - len[i]);
    k3[i] = (int16_t)(8192 - MC_Q - len[i]);
  }
  mc_planes(A, t); mc_planes(B, a2); mc_planes(K1, k1); mc_planes(K3, k3);
  for (int j = 0; j < 13; j++) K2[j] = mc_const_plane(8192 - MC_Q, j);
  memset(&c, 0, sizeof c);
  for (int j = 0; j < 13; j++) {
    mc_bytes(&r, sizeof r); X.s[0] = mc_bxor(A[j], r); X.s[1] = r;
    mc_bytes(&r, sizeof r); Y.s[0] = r; Y.s[1] = mc_bxor(B[j], r);
    mc_mbv xc = mc_mxor(X, c), yc = mc_mxor(Y, c);
    S[j] = mc_mxor(xc, Y);
    if (j < 12) c = mc_mxor(mc_mand(xc, yc), c);
  }
  g = mc_mxor(mc_mxor(mc_carry(S, K1), mc_carry(S, K2)), mc_carry(S, K3));
  memset(&ones, 0xff, sizeof ones);
  return mc_mxor_pub(g, ones);
}
/* AND of all 256 bits, returned in bit 0 of word 0 */
static mc_mbv mc_all(mc_mbv a) {
  mc_mbv b;
  memset(&b, 0, sizeof b);                      /* unused positions of the second operand stay zero */
  for (int k = 0; k < 2; k++) { b.s[k].w[0] = a.s[k].w[2]; b.s[k].w[1] = a.s[k].w[3]; }
  a = mc_mand(a, b);
  memset(&b, 0, sizeof b);
  for (int k = 0; k < 2; k++) b.s[k].w[0] = a.s[k].w[1];
  a = mc_mand(a, b);
  for (int shift = 32; shift; shift >>= 1) {
    memset(&b, 0, sizeof b);
    for (int k = 0; k < 2; k++) b.s[k].w[0] = a.s[k].w[0] >> shift;
    a = mc_mand(a, b);
  }
  return a;
}

/* ------------------------------------------------------------------ Boolean-masked Keccak-f[1600], two shares */
static const uint64_t MC_RC[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
  0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
  0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
  0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
  0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const int MC_ROT[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int MC_PIL[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
typedef struct { uint64_t a[2][25]; } mc_sponge;
#define MC_ROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

/* straight-line round function: theta, rho and pi share by share, chi with one fresh random lane per AND */
static void mc_permute_sequential(mc_sponge *s) {
  uint64_t r[25], C0, C1, C2, C3, C4, D0, D1, D2, D3, D4;
  uint64_t P0, P1, P2, P3, P4, P5, P6, P7, P8, P9, P10, P11, P12, P13, P14, P15, P16, P17, P18, P19, P20, P21, P22, P23, P24;
  uint64_t Q0, Q1, Q2, Q3, Q4, Q5, Q6, Q7, Q8, Q9, Q10, Q11, Q12, Q13, Q14, Q15, Q16, Q17, Q18, Q19, Q20, Q21, Q22, Q23, Q24;
  uint64_t *a = s->a[0], *b = s->a[1];
  for (int round = 0; round < 24; round++) {
    C0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    C1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    C2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    C3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    C4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
    D0 = C4 ^ MC_ROL(C1, 1);
    D1 = C0 ^ MC_ROL(C2, 1);
    D2 = C1 ^ MC_ROL(C3, 1);
    D3 = C2 ^ MC_ROL(C4, 1);
    D4 = C3 ^ MC_ROL(C0, 1);
    P0 = a[0] ^ D0;
    P16 = MC_ROL(a[5] ^ D0, 36);
    P7 = MC_ROL(a[10] ^ D0, 3);
    P23 = MC_ROL(a[15] ^ D0, 41);
    P14 = MC_ROL(a[20] ^ D0, 18);
    P10 = MC_ROL(a[1] ^ D1, 1);
    P1 = MC_ROL(a[6] ^ D1, 44);
    P17 = MC_ROL(a[11] ^ D1, 10);
    P8 = MC_ROL(a[16] ^ D1, 45);
    P24 = MC_ROL(a[21] ^ D1, 2);
    P20 = MC_ROL(a[2] ^ D2, 62);
    P11 = MC_ROL(a[7] ^ D2, 6);
    P2 = MC_ROL(a[12] ^ D2, 43);
    P18 = MC_ROL(a[17] ^ D2, 15);
    P9 = MC_ROL(a[22] ^ D2, 61);
    P5 = MC_ROL(a[3] ^ D3, 28);
    P21 = MC_ROL(a[8] ^ D3, 55);
    P12 = MC_ROL(a[13] ^ D3, 25);
    P3 = MC_ROL(a[18] ^ D3, 21);
    P19 = MC_ROL(a[23] ^ D3, 56);
    P15 = MC_ROL(a[4] ^ D4, 27);
    P6 = MC_ROL(a[9] ^ D4, 20);
    P22 = MC_ROL(a[14] ^ D4, 39);
    P13 = MC_ROL(a[19] ^ D4, 8);
    P4 = MC_ROL(a[24] ^ D4, 14);
    C0 = b[0] ^ b[5] ^ b[10] ^ b[15] ^ b[20];
    C1 = b[1] ^ b[6] ^ b[11] ^ b[16] ^ b[21];
    C2 = b[2] ^ b[7] ^ b[12] ^ b[17] ^ b[22];
    C3 = b[3] ^ b[8] ^ b[13] ^ b[18] ^ b[23];
    C4 = b[4] ^ b[9] ^ b[14] ^ b[19] ^ b[24];
    D0 = C4 ^ MC_ROL(C1, 1);
    D1 = C0 ^ MC_ROL(C2, 1);
    D2 = C1 ^ MC_ROL(C3, 1);
    D3 = C2 ^ MC_ROL(C4, 1);
    D4 = C3 ^ MC_ROL(C0, 1);
    Q0 = b[0] ^ D0;
    Q16 = MC_ROL(b[5] ^ D0, 36);
    Q7 = MC_ROL(b[10] ^ D0, 3);
    Q23 = MC_ROL(b[15] ^ D0, 41);
    Q14 = MC_ROL(b[20] ^ D0, 18);
    Q10 = MC_ROL(b[1] ^ D1, 1);
    Q1 = MC_ROL(b[6] ^ D1, 44);
    Q17 = MC_ROL(b[11] ^ D1, 10);
    Q8 = MC_ROL(b[16] ^ D1, 45);
    Q24 = MC_ROL(b[21] ^ D1, 2);
    Q20 = MC_ROL(b[2] ^ D2, 62);
    Q11 = MC_ROL(b[7] ^ D2, 6);
    Q2 = MC_ROL(b[12] ^ D2, 43);
    Q18 = MC_ROL(b[17] ^ D2, 15);
    Q9 = MC_ROL(b[22] ^ D2, 61);
    Q5 = MC_ROL(b[3] ^ D3, 28);
    Q21 = MC_ROL(b[8] ^ D3, 55);
    Q12 = MC_ROL(b[13] ^ D3, 25);
    Q3 = MC_ROL(b[18] ^ D3, 21);
    Q19 = MC_ROL(b[23] ^ D3, 56);
    Q15 = MC_ROL(b[4] ^ D4, 27);
    Q6 = MC_ROL(b[9] ^ D4, 20);
    Q22 = MC_ROL(b[14] ^ D4, 39);
    Q13 = MC_ROL(b[19] ^ D4, 8);
    Q4 = MC_ROL(b[24] ^ D4, 14);
    mc_bytes(r, sizeof r);
    a[0] = P0 ^ ((~P1 & P2) ^ r[0]);
    b[0] = Q0 ^ ((Q1 & Q2) ^ mc_barrier(mc_barrier(r[0] ^ (~P1 & Q2)) ^ (Q1 & P2)));
    a[1] = P1 ^ ((~P2 & P3) ^ r[1]);
    b[1] = Q1 ^ ((Q2 & Q3) ^ mc_barrier(mc_barrier(r[1] ^ (~P2 & Q3)) ^ (Q2 & P3)));
    a[2] = P2 ^ ((~P3 & P4) ^ r[2]);
    b[2] = Q2 ^ ((Q3 & Q4) ^ mc_barrier(mc_barrier(r[2] ^ (~P3 & Q4)) ^ (Q3 & P4)));
    a[3] = P3 ^ ((~P4 & P0) ^ r[3]);
    b[3] = Q3 ^ ((Q4 & Q0) ^ mc_barrier(mc_barrier(r[3] ^ (~P4 & Q0)) ^ (Q4 & P0)));
    a[4] = P4 ^ ((~P0 & P1) ^ r[4]);
    b[4] = Q4 ^ ((Q0 & Q1) ^ mc_barrier(mc_barrier(r[4] ^ (~P0 & Q1)) ^ (Q0 & P1)));
    a[5] = P5 ^ ((~P6 & P7) ^ r[5]);
    b[5] = Q5 ^ ((Q6 & Q7) ^ mc_barrier(mc_barrier(r[5] ^ (~P6 & Q7)) ^ (Q6 & P7)));
    a[6] = P6 ^ ((~P7 & P8) ^ r[6]);
    b[6] = Q6 ^ ((Q7 & Q8) ^ mc_barrier(mc_barrier(r[6] ^ (~P7 & Q8)) ^ (Q7 & P8)));
    a[7] = P7 ^ ((~P8 & P9) ^ r[7]);
    b[7] = Q7 ^ ((Q8 & Q9) ^ mc_barrier(mc_barrier(r[7] ^ (~P8 & Q9)) ^ (Q8 & P9)));
    a[8] = P8 ^ ((~P9 & P5) ^ r[8]);
    b[8] = Q8 ^ ((Q9 & Q5) ^ mc_barrier(mc_barrier(r[8] ^ (~P9 & Q5)) ^ (Q9 & P5)));
    a[9] = P9 ^ ((~P5 & P6) ^ r[9]);
    b[9] = Q9 ^ ((Q5 & Q6) ^ mc_barrier(mc_barrier(r[9] ^ (~P5 & Q6)) ^ (Q5 & P6)));
    a[10] = P10 ^ ((~P11 & P12) ^ r[10]);
    b[10] = Q10 ^ ((Q11 & Q12) ^ mc_barrier(mc_barrier(r[10] ^ (~P11 & Q12)) ^ (Q11 & P12)));
    a[11] = P11 ^ ((~P12 & P13) ^ r[11]);
    b[11] = Q11 ^ ((Q12 & Q13) ^ mc_barrier(mc_barrier(r[11] ^ (~P12 & Q13)) ^ (Q12 & P13)));
    a[12] = P12 ^ ((~P13 & P14) ^ r[12]);
    b[12] = Q12 ^ ((Q13 & Q14) ^ mc_barrier(mc_barrier(r[12] ^ (~P13 & Q14)) ^ (Q13 & P14)));
    a[13] = P13 ^ ((~P14 & P10) ^ r[13]);
    b[13] = Q13 ^ ((Q14 & Q10) ^ mc_barrier(mc_barrier(r[13] ^ (~P14 & Q10)) ^ (Q14 & P10)));
    a[14] = P14 ^ ((~P10 & P11) ^ r[14]);
    b[14] = Q14 ^ ((Q10 & Q11) ^ mc_barrier(mc_barrier(r[14] ^ (~P10 & Q11)) ^ (Q10 & P11)));
    a[15] = P15 ^ ((~P16 & P17) ^ r[15]);
    b[15] = Q15 ^ ((Q16 & Q17) ^ mc_barrier(mc_barrier(r[15] ^ (~P16 & Q17)) ^ (Q16 & P17)));
    a[16] = P16 ^ ((~P17 & P18) ^ r[16]);
    b[16] = Q16 ^ ((Q17 & Q18) ^ mc_barrier(mc_barrier(r[16] ^ (~P17 & Q18)) ^ (Q17 & P18)));
    a[17] = P17 ^ ((~P18 & P19) ^ r[17]);
    b[17] = Q17 ^ ((Q18 & Q19) ^ mc_barrier(mc_barrier(r[17] ^ (~P18 & Q19)) ^ (Q18 & P19)));
    a[18] = P18 ^ ((~P19 & P15) ^ r[18]);
    b[18] = Q18 ^ ((Q19 & Q15) ^ mc_barrier(mc_barrier(r[18] ^ (~P19 & Q15)) ^ (Q19 & P15)));
    a[19] = P19 ^ ((~P15 & P16) ^ r[19]);
    b[19] = Q19 ^ ((Q15 & Q16) ^ mc_barrier(mc_barrier(r[19] ^ (~P15 & Q16)) ^ (Q15 & P16)));
    a[20] = P20 ^ ((~P21 & P22) ^ r[20]);
    b[20] = Q20 ^ ((Q21 & Q22) ^ mc_barrier(mc_barrier(r[20] ^ (~P21 & Q22)) ^ (Q21 & P22)));
    a[21] = P21 ^ ((~P22 & P23) ^ r[21]);
    b[21] = Q21 ^ ((Q22 & Q23) ^ mc_barrier(mc_barrier(r[21] ^ (~P22 & Q23)) ^ (Q22 & P23)));
    a[22] = P22 ^ ((~P23 & P24) ^ r[22]);
    b[22] = Q22 ^ ((Q23 & Q24) ^ mc_barrier(mc_barrier(r[22] ^ (~P23 & Q24)) ^ (Q23 & P24)));
    a[23] = P23 ^ ((~P24 & P20) ^ r[23]);
    b[23] = Q23 ^ ((Q24 & Q20) ^ mc_barrier(mc_barrier(r[23] ^ (~P24 & Q20)) ^ (Q24 & P20)));
    a[24] = P24 ^ ((~P20 & P21) ^ r[24]);
    b[24] = Q24 ^ ((Q20 & Q21) ^ mc_barrier(mc_barrier(r[24] ^ (~P20 & Q21)) ^ (Q20 & P21)));
    a[0] ^= MC_RC[round];
  }
}
/* the same permutation with both shares of a lane in one 128-bit register: half the linear work */
static inline uint64x2_t mc_rolv(uint64x2_t v, int n) {
  return vorrq_u64(vshlq_u64(v, vdupq_n_s64(n)), vshlq_u64(v, vdupq_n_s64(n - 64)));
}
static void mc_permute_parallel(mc_sponge *s) {
  static const int nx1[5] = {1, 2, 3, 4, 0}, nx2[5] = {2, 3, 4, 0, 1}, pv4[5] = {4, 0, 1, 2, 3};
  uint64x2_t st[25], bc[5], b[5], t;
  uint64_t r[25];
  const uint64x2_t not0 = vcombine_u64(vdup_n_u64(~(uint64_t)0), vdup_n_u64(0));
  for (int i = 0; i < 25; i++) st[i] = vcombine_u64(vcreate_u64(s->a[0][i]), vcreate_u64(s->a[1][i]));
  for (int round = 0; round < 24; round++) {
    for (int i = 0; i < 5; i++) bc[i] = veorq_u64(veorq_u64(veorq_u64(st[i], st[i + 5]), veorq_u64(st[i + 10], st[i + 15])), st[i + 20]);
    for (int i = 0; i < 5; i++) {
      t = veorq_u64(bc[pv4[i]], mc_rolv(bc[nx1[i]], 1));
      for (int j = 0; j < 25; j += 5) st[j + i] = veorq_u64(st[j + i], t);
    }
    t = st[1];
    for (int i = 0; i < 24; i++) { int j = MC_PIL[i]; bc[0] = st[j]; st[j] = mc_rolv(t, MC_ROT[i]); t = bc[0]; }
    mc_bytes(r, sizeof r);
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; i++) b[i] = st[j + i];
      for (int i = 0; i < 5; i++) {
        uint64x2_t n = veorq_u64(b[nx1[i]], not0), c = b[nx2[i]], m = vdupq_n_u64(r[j + i]);
        uint64x2_t prod = vandq_u64(n, c), cross = vandq_u64(n, vextq_u64(c, c, 1));
        uint64x2_t u = veorq_u64(veorq_u64(m, cross), vextq_u64(cross, cross, 1));
        st[j + i] = veorq_u64(veorq_u64(b[i], prod), vcombine_u64(vget_low_u64(m), vget_low_u64(u)));
      }
    }
    st[0] = veorq_u64(st[0], vcombine_u64(vcreate_u64(MC_RC[round]), vdup_n_u64(0)));
  }
  for (int i = 0; i < 25; i++) { s->a[0][i] = vgetq_lane_u64(st[i], 0); s->a[1][i] = vgetq_lane_u64(st[i], 1); }
}
#ifdef MC_SEQUENTIAL_SHARES
#define mc_permute mc_permute_sequential
#else
#define mc_permute mc_permute_parallel
#endif
/* SHA3-512 of a masked message of at most 71 bytes (one block) */
static void mc_sha3_512(uint8_t out[2][64], const uint8_t in[2][72], size_t len) {
  mc_sponge s;
  memset(&s, 0, sizeof s);
  for (int sh = 0; sh < 2; sh++) memcpy(s.a[sh], in[sh], len);
  ((uint8_t *)s.a[0])[len] ^= 0x06;
  ((uint8_t *)s.a[0])[71] ^= 0x80;
  mc_permute(&s);
  for (int sh = 0; sh < 2; sh++) memcpy(out[sh], s.a[sh], 64);
  mc_wipe(&s, sizeof s);
}
/* SHAKE256(key || nonce) with a masked 32-byte key, 128 output bytes (one block) */
static void mc_prf(uint8_t out[2][128], const uint8_t key[2][32], uint8_t nonce) {
  mc_sponge s;
  memset(&s, 0, sizeof s);
  for (int sh = 0; sh < 2; sh++) memcpy(s.a[sh], key[sh], 32);
  ((uint8_t *)s.a[0])[32] = nonce;
  ((uint8_t *)s.a[0])[33] ^= 0x1f;
  ((uint8_t *)s.a[0])[135] ^= 0x80;
  mc_permute(&s);
  for (int sh = 0; sh < 2; sh++) memcpy(out[sh], s.a[sh], 128);
  mc_wipe(&s, sizeof s);
}
/* SHAKE256(z || c) with masked z (32 bytes) and public c (1088 bytes), 32 output bytes: nine blocks */
static void mc_hash_j(uint8_t out[2][32], const uint8_t z[2][32], const uint8_t *c) {
  mc_sponge s;
  uint8_t *b = (uint8_t *)s.a[0];
  size_t done = 104;
  memset(&s, 0, sizeof s);
  for (int sh = 0; sh < 2; sh++) memcpy(s.a[sh], z[sh], 32);
  for (size_t i = 0; i < 104; i++) b[32 + i] ^= c[i];
  mc_permute(&s);
  for (int block = 0; block < 7; block++, done += 136) {
    for (size_t i = 0; i < 136; i++) b[i] ^= c[done + i];
    mc_permute(&s);
  }
  for (size_t i = 0; i < 32; i++) b[i] ^= c[done + i];
  b[32] ^= 0x1f;
  b[135] ^= 0x80;
  mc_permute(&s);
  for (int sh = 0; sh < 2; sh++) memcpy(out[sh], s.a[sh], 32);
  mc_wipe(&s, sizeof s);
}

/* ------------------------------------------------------------------ Boolean to arithmetic conversion of bits */
/* Boolean-shared bit x0 ^ x1 to arithmetic shares modulo q with a fresh uniform r in [0, q):
 * a0 = (x0 - r)(1 - 2 x1) + x1, a1 = r (1 - 2 x1). The difference x0 - r is reduced to [0, q) before the sign is
 * applied: it is then uniform for either value of x0, so that the signed value does not carry, at the ends of its
 * range, a trace of both shares. */
static inline void mc_bit(int32_t *a0, int32_t *a1, int32_t x0, int32_t x1, int32_t r) {
  int32_t t = x0 - r, neg = -x1;
  t += MC_Q & (t >> 31);
  *a0 = ((t ^ neg) - neg) + x1;
  *a1 = (r ^ neg) - neg;
}
/* centred binomial sampling with eta = 2 from 128 masked bytes: coefficient = b0 + b1 - b2 - b3 */
static void mc_cbd2(int16_t r0[MC_N], int16_t r1[MC_N], const uint8_t b[2][128]) {
  static const uint8_t weight[8] = {1, 2, 4, 8, 16, 32, 64, 128};
  const uint8x8_t weights = vld1_u8(weight), one = vdup_n_u8(1);
  int16_t rnd[4 * MC_N], a0[4 * MC_N], a1[4 * MC_N];
  mc_modq(rnd, 4 * MC_N);
  for (int k = 0; k < 128; k++) {               /* eight Boolean-shared bits at a time */
    int16x8_t x0 = vreinterpretq_s16_u16(vmovl_u8(vand_u8(vtst_u8(vdup_n_u8(b[0][k]), weights), one)));
    int16x8_t x1 = vreinterpretq_s16_u16(vmovl_u8(vand_u8(vtst_u8(vdup_n_u8(b[1][k]), weights), one)));
    int16x8_t r = vld1q_s16(rnd + 8 * k), neg = vnegq_s16(x1), t = vsubq_s16(x0, r);
    t = vaddq_s16(t, vandq_s16(vshrq_n_s16(t, 15), vdupq_n_s16(MC_Q)));   /* reduced to [0, q), as in mc_bit */
    vst1q_s16(a0 + 8 * k, vaddq_s16(vsubq_s16(veorq_s16(t, neg), neg), x1));
    vst1q_s16(a1 + 8 * k, vsubq_s16(veorq_s16(r, neg), neg));
  }
  for (int sh = 0; sh < 2; sh++) {              /* b0 + b1 - b2 - b3, reduced to [0, q) */
    const int16_t *a = sh ? a1 : a0;
    int16_t *out = sh ? r1 : r0;
    for (int i = 0; i < MC_N / 8; i++) {
      int16x8x4_t v = vld4q_s16(a + 32 * i);
      int16x8_t x = vaddq_s16(vsubq_s16(vsubq_s16(vaddq_s16(v.val[0], v.val[1]), v.val[2]), v.val[3]), vdupq_n_s16(4 * MC_Q));
      for (int16_t c = 4 * MC_Q; c >= MC_Q; c = (int16_t)(c / 2))
        x = vsubq_s16(x, vandq_s16(vreinterpretq_s16_u16(vcgeq_s16(x, vdupq_n_s16(c))), vdupq_n_s16(c)));
      vst1q_s16(out + 8 * i, x);
    }
  }
  mc_wipe(rnd, sizeof rnd); mc_wipe(a0, sizeof a0); mc_wipe(a1, sizeof a1);
}
/* message polynomial: coefficient i = 1665 * bit i, from a masked 32-byte message */
static void mc_frommsg(int16_t k0[MC_N], int16_t k1[MC_N], const uint8_t m[2][32]) {
  int16_t rnd[MC_N];
  mc_modq(rnd, MC_N);
  for (int i = 0; i < MC_N; i++) {
    int32_t a0, a1;
    mc_bit(&a0, &a1, (m[0][i >> 3] >> (i & 7)) & 1, (m[1][i >> 3] >> (i & 7)) & 1, rnd[i]);
    k0[i] = (int16_t)(((a0 + MC_Q) * 1665) % MC_Q);
    k1[i] = (int16_t)(((a1 + MC_Q) * 1665) % MC_Q);
  }
  mc_wipe(rnd, sizeof rnd);
}

/* ------------------------------------------------------------------ public record of a key and comparison tables */
typedef struct {
  mlk_polymat at;                               /* transposed public matrix, NTT domain */
  mlk_polyvec t;                                /* public vector, NTT domain */
  uint8_t h[32];                                /* hash of the encapsulation key */
} mc_public;

static int16_t mc_lo10[1024], mc_len10[1024], mc_lo4[16], mc_len4[16];
static const int16_t mc_lo_msg[MC_N] = {[0 ... MC_N - 1] = 833}, mc_len_msg[MC_N] = {[0 ... MC_N - 1] = 1664};

static unsigned mc_compress(unsigned x, int d) { return (((x << d) + MC_Q / 2) / MC_Q) & ((1u << d) - 1); }
static void mc_interval_table(int16_t *lo, int16_t *len, int d) {
  for (unsigned c = 0; c < (1u << d); c++) { lo[c] = -1; len[c] = 0; }
  for (unsigned x = 0; x < MC_Q; x++) {
    unsigned c = mc_compress(x, d);
    len[c]++;
    if (mc_compress((x + MC_Q - 1) % MC_Q, d) != c) lo[c] = (int16_t)x;
  }
}
static void mc_tables_init(void) { mc_interval_table(mc_lo10, mc_len10, 10); mc_interval_table(mc_lo4, mc_len4, 4); }

static void mc_public_from_ek(mc_public *p, const uint8_t ek[1184]) {
  uint8_t rho[32];
  mlk_unpack_pk(&p->t, rho, ek);
  mlk_gen_matrix(&p->at, rho, 1);
  mlk_sha3_256(p->h, ek, 1184);
}

/* ------------------------------------------------------------------ masked encryption core */
/* arithmetic shares of the uncompressed ciphertext (u, v) for a masked message and masked encryption randomness */
static void mc_encrypt(mlk_polyvec u[2], mlk_poly v[2], const mc_public *p, const uint8_t msg[2][32],
                       const uint8_t coins[2][32]) {
  mlk_polyvec y[2], e1[2];
  mlk_poly e2[2], k[2];
  mlk_polyvec_mulcache cache;
  uint8_t stream[2][128];
  for (int n = 0; n < MC_K; n++) { mc_prf(stream, coins, (uint8_t)n); mc_cbd2(y[0].vec[n].coeffs, y[1].vec[n].coeffs, stream); }
  for (int n = 0; n < MC_K; n++) { mc_prf(stream, coins, (uint8_t)(MC_K + n)); mc_cbd2(e1[0].vec[n].coeffs, e1[1].vec[n].coeffs, stream); }
  mc_prf(stream, coins, 2 * MC_K);
  mc_cbd2(e2[0].coeffs, e2[1].coeffs, stream);
  mc_frommsg(k[0].coeffs, k[1].coeffs, msg);
  for (int sh = 0; sh < 2; sh++) {              /* the linear layer is evaluated share by share */
    mlk_polyvec_ntt(&y[sh]);
    mlk_polyvec_mulcache_compute(&cache, &y[sh]);
    mlk_matvec_mul(&u[sh], &p->at, &y[sh], &cache);
    mlk_polyvec_basemul_acc_montgomery_cached(&v[sh], &p->t, &y[sh], &cache);
    mlk_polyvec_invntt_tomont(&u[sh]);
    mlk_poly_invntt_tomont(&v[sh]);
    mlk_polyvec_reduce(&u[sh]);
    mlk_poly_reduce(&v[sh]);
    mlk_polyvec_add(&u[sh], &e1[sh]);
    mlk_poly_add(&v[sh], &e2[sh]);
    mlk_poly_add(&v[sh], &k[sh]);
    mlk_polyvec_reduce(&u[sh]);
    mlk_poly_reduce(&v[sh]);
  }
  mc_wipe(y, sizeof y); mc_wipe(e1, sizeof e1); mc_wipe(e2, sizeof e2); mc_wipe(k, sizeof k);
  mc_wipe(stream, sizeof stream); mc_wipe(&cache, sizeof cache);
}

/* ------------------------------------------------------------------ masked decapsulation */
/* s: two arithmetic shares of the secret vector (NTT domain, canonical); z: two Boolean shares of the rejection value */
static __attribute__((noinline)) void mc_decaps_inner(uint8_t ss[32], const uint8_t *ct, const mc_public *p, const mlk_polyvec s[2],
                      const uint8_t z[2][32]) {
  mlk_polyvec b, u[2];
  mlk_poly vp, sb[2], v[2];
  mlk_polyvec_mulcache cache;
  int16_t w0[MC_N], w1[MC_N], lo[MC_N], len[MC_N];
  uint8_t msg[2][32], gin[2][72], kr[2][64], coins[2][32], kbar[2][32];
  mc_mbv bits, ok, sel, d, t;

  mlk_unpack_ciphertext(&b, &vp, ct);           /* public: decompressed u' and v' */
  mlk_polyvec_ntt(&b);
  mlk_polyvec_mulcache_compute(&cache, &b);
  for (int sh = 0; sh < 2; sh++) {
    mlk_polyvec_basemul_acc_montgomery_cached(&sb[sh], &s[sh], &b, &cache);
    mlk_poly_invntt_tomont(&sb[sh]);
    mlk_poly_reduce(&sb[sh]);
  }
  for (int i = 0; i < MC_N; i++) {              /* w = v' - s^T u', kept in shares */
    int32_t x = vp.coeffs[i] - sb[0].coeffs[i];
    w0[i] = (int16_t)(x + ((x >> 31) & MC_Q));
    x = -sb[1].coeffs[i];
    w1[i] = (int16_t)(x + ((x >> 31) & MC_Q));
  }
  bits = mc_range(w0, w1, mc_lo_msg, mc_len_msg);          /* masked message bits */
  memcpy(msg[0], &bits.s[0], 32); memcpy(msg[1], &bits.s[1], 32);
  memset(gin, 0, sizeof gin);
  memcpy(gin[0], msg[0], 32); memcpy(gin[1], msg[1], 32); memcpy(gin[0] + 32, p->h, 32);
  mc_sha3_512(kr, gin, 64);                     /* (K', r') = G(m' || h), masked */
  memcpy(coins[0], kr[0] + 32, 32); memcpy(coins[1], kr[1] + 32, 32);
  mc_encrypt(u, v, p, msg, coins);              /* re-encryption in shares */

  memset(&ok, 0xff, sizeof ok.s[0]); memset(&ok.s[1], 0, sizeof ok.s[1]);
  for (int j = 0; j < MC_K; j++) {              /* each coefficient must lie in the interval that compresses to c */
    const uint8_t *q = ct + 320 * j;
    for (int i = 0; i < MC_N / 4; i++, q += 5) {
      unsigned c0 = (unsigned)(q[0] | (q[1] << 8)) & 1023, c1 = (unsigned)((q[1] >> 2) | (q[2] << 6)) & 1023;
      unsigned c2 = (unsigned)((q[2] >> 4) | (q[3] << 4)) & 1023, c3 = (unsigned)((q[3] >> 6) | (q[4] << 2)) & 1023;
      lo[4 * i] = mc_lo10[c0]; len[4 * i] = mc_len10[c0]; lo[4 * i + 1] = mc_lo10[c1]; len[4 * i + 1] = mc_len10[c1];
      lo[4 * i + 2] = mc_lo10[c2]; len[4 * i + 2] = mc_len10[c2]; lo[4 * i + 3] = mc_lo10[c3]; len[4 * i + 3] = mc_len10[c3];
    }
    ok = mc_mand(ok, mc_range(u[0].vec[j].coeffs, u[1].vec[j].coeffs, lo, len));
  }
  for (int i = 0; i < MC_N; i++) {
    unsigned c = (unsigned)(ct[960 + (i >> 1)] >> (4 * (i & 1))) & 15;
    lo[i] = mc_lo4[c]; len[i] = mc_len4[c];
  }
  ok = mc_mand(ok, mc_range(v[0].coeffs, v[1].coeffs, lo, len));
  ok = mc_all(ok);                              /* one masked bit: ciphertexts equal */

  mc_hash_j(kbar, z, ct);                       /* implicit-rejection key, masked */
  for (int sh = 0; sh < 2; sh++) {
    uint64_t m = (uint64_t)0 - (ok.s[sh].w[0] & 1);
    for (int i = 0; i < 4; i++) sel.s[sh].w[i] = m;
    memcpy(&t.s[sh], kbar[sh], 32);
    memcpy(&d.s[sh], kr[sh], 32);
  }
  d = mc_mxor(d, t);                            /* K' xor K-bar */
  t = mc_mxor(t, mc_mand(sel, d));              /* K-bar xor (equal ? K' xor K-bar : 0) */
  mc_mark(1);
  t.s[0] = mc_bxor(t.s[0], t.s[1]);             /* the shared secret is the designated output */
  memcpy(ss, &t.s[0], 32);

  mc_wipe(sb, sizeof sb); mc_wipe(u, sizeof u); mc_wipe(v, sizeof v); mc_wipe(w0, sizeof w0); mc_wipe(w1, sizeof w1);
  mc_wipe(msg, sizeof msg); mc_wipe(gin, sizeof gin); mc_wipe(kr, sizeof kr); mc_wipe(coins, sizeof coins);
  mc_wipe(kbar, sizeof kbar); mc_wipe(&bits, sizeof bits); mc_wipe(&ok, sizeof ok); mc_wipe(&sel, sizeof sel);
  mc_wipe(&d, sizeof d); mc_wipe(&t, sizeof t);
  mc_mark(0);
}

/* ------------------------------------------------------------------ masked encapsulation (protection within the call) */
/* m: two Boolean shares of the 32 random bytes; the uncompressed ciphertext is unmasked only as a whole */
static __attribute__((noinline)) void mc_encaps_inner(uint8_t ct[1088], uint8_t ss[32], const mc_public *p, const uint8_t m[2][32]) {
  mlk_polyvec u[2];
  mlk_poly v[2];
  uint8_t gin[2][72], kr[2][64], coins[2][32];
  memset(gin, 0, sizeof gin);
  memcpy(gin[0], m[0], 32); memcpy(gin[1], m[1], 32); memcpy(gin[0] + 32, p->h, 32);
  mc_sha3_512(kr, gin, 64);
  memcpy(coins[0], kr[0] + 32, 32); memcpy(coins[1], kr[1] + 32, 32);
  mc_encrypt(u, v, p, m, coins);
  mc_mark(1);                                   /* ciphertext and shared secret are the outputs */
  mlk_polyvec_add(&u[0], &u[1]); mlk_polyvec_reduce(&u[0]);
  mlk_poly_add(&v[0], &v[1]); mlk_poly_reduce(&v[0]);
  mlk_pack_ciphertext(ct, &u[0], &v[0]);
  for (int i = 0; i < 32; i++) ss[i] = kr[0][i] ^ kr[1][i];
  mc_wipe(u, sizeof u); mc_wipe(v, sizeof v); mc_wipe(gin, sizeof gin); mc_wipe(kr, sizeof kr); mc_wipe(coins, sizeof coins);
  mc_mark(0);
}

/* ------------------------------------------------------------------ masked derivation of the secret vector from the seed */
/* d: two Boolean shares of the 32-byte seed d; output: arithmetic shares of the secret vector (NTT domain), rho public */
static __attribute__((noinline)) void mc_secret_from_seed_inner(mlk_polyvec s[2], uint8_t rho[32], uint8_t sigma[2][32], const uint8_t d[2][32]) {
  uint8_t gin[2][72], out[2][64], stream[2][128];
  memset(gin, 0, sizeof gin);
  memcpy(gin[0], d[0], 32); memcpy(gin[1], d[1], 32);
  gin[0][32] = MC_K;
  mc_sha3_512(out, gin, 33);
  mc_mark(1);                                   /* rho is part of the public key */
  for (int i = 0; i < 32; i++) rho[i] = out[0][i] ^ out[1][i];
  mc_mark(0);
  memcpy(sigma[0], out[0] + 32, 32); memcpy(sigma[1], out[1] + 32, 32);
  for (int n = 0; n < MC_K; n++) { mc_prf(stream, sigma, (uint8_t)n); mc_cbd2(s[0].vec[n].coeffs, s[1].vec[n].coeffs, stream); }
  for (int sh = 0; sh < 2; sh++) { mlk_polyvec_ntt(&s[sh]); mlk_polyvec_reduce(&s[sh]); }
  mc_wipe(gin, sizeof gin); mc_wipe(out, sizeof out); mc_wipe(stream, sizeof stream);
}
/* complete masked key generation from the seed: additionally rebuilds the encapsulation key (public output) */
static __attribute__((noinline)) void mc_keygen_inner(mlk_polyvec s[2], uint8_t ek[1184], const uint8_t d[2][32]) {
  mlk_polyvec e[2], t[2];
  mlk_polyvec_mulcache cache;
  mlk_polymat a;
  uint8_t rho[32], sigma[2][32], stream[2][128];
  mc_secret_from_seed_inner(s, rho, sigma, d);
  mc_mark(1);
  mlk_gen_matrix(&a, rho, 0);
  mc_mark(0);
  for (int n = 0; n < MC_K; n++) { mc_prf(stream, sigma, (uint8_t)(MC_K + n)); mc_cbd2(e[0].vec[n].coeffs, e[1].vec[n].coeffs, stream); }
  for (int sh = 0; sh < 2; sh++) {
    mlk_polyvec_ntt(&e[sh]);
    mlk_polyvec_mulcache_compute(&cache, &s[sh]);
    mlk_matvec_mul(&t[sh], &a, &s[sh], &cache);
    mlk_polyvec_tomont(&t[sh]);
    mlk_polyvec_reduce(&t[sh]); mlk_polyvec_reduce(&e[sh]);
    mlk_polyvec_add(&t[sh], &e[sh]);
    mlk_polyvec_reduce(&t[sh]);
  }
  mc_mark(1);
  mlk_polyvec_add(&t[0], &t[1]); mlk_polyvec_reduce(&t[0]);   /* the public vector may be unmasked */
  mlk_pack_pk(ek, &t[0], rho);
  mc_mark(0);
  mc_wipe(e, sizeof e); mc_wipe(t, sizeof t); mc_wipe(sigma, sizeof sigma); mc_wipe(stream, sizeof stream);
  mc_wipe(&cache, sizeof cache);
}

/* ------------------------------------------------------------------ entry points: the operation, then the stack scrub */
static void mc_decaps(uint8_t ss[32], const uint8_t *ct, const mc_public *p, const mlk_polyvec s[2], const uint8_t z[2][32]) {
  mc_decaps_inner(ss, ct, p, s, z);
  mc_burn();
}
static void mc_encaps(uint8_t ct[1088], uint8_t ss[32], const mc_public *p, const uint8_t m[2][32]) {
  mc_encaps_inner(ct, ss, p, m);
  mc_burn();
}
static void mc_secret_from_seed(mlk_polyvec s[2], uint8_t rho[32], uint8_t sigma[2][32], const uint8_t d[2][32]) {
  mc_secret_from_seed_inner(s, rho, sigma, d);
  mc_burn();
}
static void mc_keygen(mlk_polyvec s[2], uint8_t ek[1184], const uint8_t d[2][32]) {
  mc_keygen_inner(s, ek, d);
  mc_burn();
}

/* ------------------------------------------------------------------ share handling of a retained secret vector */
static inline int16_t mc_addq(int32_t a, int32_t b) { int32_t x = a + b; return (int16_t)(x - (MC_Q & -(int32_t)(x >= MC_Q))); }
static inline int16_t mc_subq(int32_t a, int32_t b) { int32_t x = a - b; return (int16_t)(x + ((x >> 31) & MC_Q)); }

/* two stored shares: (s0, s1) <- (s0 + r, s1 - r) with fresh uniform r */
static void mc_refresh2(mlk_polyvec s[2]) {
  int16_t r[MC_K * MC_N];
  mc_modq(r, MC_K * MC_N);
  for (int j = 0; j < MC_K; j++)
    for (int i = 0; i < MC_N; i++) {
      s[0].vec[j].coeffs[i] = mc_addq(s[0].vec[j].coeffs[i], r[MC_N * j + i]);
      s[1].vec[j].coeffs[i] = mc_subq(s[1].vec[j].coeffs[i], r[MC_N * j + i]);
    }
  mc_wipe(r, sizeof r);
}
/* three stored shares: (s0, s1, s2) <- (s0 + r1, s1 + r2, s2 - (r1 + r2)) with fresh uniform r1, r2.
 * The sum of the two masks is formed first, so that no intermediate value combines a stored share with only one
 * of the masks added to another share. */
static void mc_refresh3(mlk_polyvec s[3]) {
  int16_t r[2 * MC_K * MC_N], m[MC_K * MC_N];
  mc_modq(r, 2 * MC_K * MC_N);
  for (int i = 0; i < MC_K * MC_N; i++) m[i] = mc_addq(r[i], r[MC_K * MC_N + i]);
  for (int j = 0; j < MC_K; j++)
    for (int i = 0; i < MC_N; i++) {
      s[0].vec[j].coeffs[i] = mc_addq(s[0].vec[j].coeffs[i], r[MC_N * j + i]);
      s[1].vec[j].coeffs[i] = mc_addq(s[1].vec[j].coeffs[i], r[MC_K * MC_N + MC_N * j + i]);
      s[2].vec[j].coeffs[i] = mc_subq(s[2].vec[j].coeffs[i], m[MC_N * j + i]);
    }
  mc_wipe(r, sizeof r); mc_wipe(m, sizeof m);
}
/* store a fresh pair (a0, a1) as three shares: (a0 + r1, a1 + r2, -(r1 + r2)) */
static void mc_store3(mlk_polyvec s[3], const mlk_polyvec a[2]) {
  s[0] = a[0]; s[1] = a[1];
  memset(&s[2], 0, sizeof s[2]);
  mc_refresh3(s);
}
/* working pair for one call from three stored shares, with a fresh mask t used only in this call:
 * w0 = s0 + t, w1 = (s1 - t) + s2. The stored shares are not modified. */
static void mc_working_from3(mlk_polyvec w[2], const mlk_polyvec s[3]) {
  int16_t t[MC_K * MC_N];
  mc_modq(t, MC_K * MC_N);
  for (int j = 0; j < MC_K; j++)
    for (int i = 0; i < MC_N; i++) {
      int16_t masked = mc_subq(s[1].vec[j].coeffs[i], t[MC_N * j + i]);
      w[0].vec[j].coeffs[i] = mc_addq(s[0].vec[j].coeffs[i], t[MC_N * j + i]);
      w[1].vec[j].coeffs[i] = mc_addq(masked, s[2].vec[j].coeffs[i]);
    }
  mc_wipe(t, sizeof t);
}
/* working pair from two stored shares: a freshly masked copy, w0 = s0 + t, w1 = s1 - t */
static void mc_working_from2(mlk_polyvec w[2], const mlk_polyvec s[2]) {
  int16_t t[MC_K * MC_N];
  mc_modq(t, MC_K * MC_N);
  for (int j = 0; j < MC_K; j++)
    for (int i = 0; i < MC_N; i++) {
      w[0].vec[j].coeffs[i] = mc_addq(s[0].vec[j].coeffs[i], t[MC_N * j + i]);
      w[1].vec[j].coeffs[i] = mc_subq(s[1].vec[j].coeffs[i], t[MC_N * j + i]);
    }
  mc_wipe(t, sizeof t);
}
/* ------------------------------------------------------------------ third share kept as a 32-byte seed */
/* deterministic expansion of a seed into one vector of coefficients uniform modulo q: AES-256 in counter mode keyed by
 * the seed, rejection of 12-bit candidates; the same seed always gives the same vector */
static void mc_expand(mlk_polyvec *out, const uint8_t seed[32]) {
  uint8x16_t rk[15];
  uint8_t buf[640];
  uint64_t ctr[2] = {0, 0};
  mc_key_schedule(rk, seed);
  for (int j = 0; j < MC_K; j++) {
    unsigned got = 0;
    size_t used = sizeof buf;
    while (got < MC_N) {
      if (used == sizeof buf) {                  /* forty blocks, eight at a time */
        for (size_t i = 0; i < sizeof buf; i += 128) {
          uint8x16_t b[8];
          for (int k = 0; k < 8; k++) { b[k] = vreinterpretq_u8_u64(vld1q_u64(ctr)); ctr[0]++; }
          for (int r = 0; r < 13; r++)
            for (int k = 0; k < 8; k++) b[k] = vaesmcq_u8(vaeseq_u8(b[k], rk[r]));
          for (int k = 0; k < 8; k++) vst1q_u8(buf + i + 16 * k, veorq_u8(vaeseq_u8(b[k], rk[13]), rk[14]));
        }
        used = 0;
      }
      size_t take = got == 0 && used == 0 ? 528 : 48;
      if (take > sizeof buf - used) { used = sizeof buf; continue; }
      got = mlk_rej_uniform(out->vec[j].coeffs, MC_N, got, buf + used, (unsigned)take);
      used += take;
    }
  }
  mc_wipe(rk, sizeof rk); mc_wipe(buf, sizeof buf);
}
/* stored state (s0, s1, sigma) with s2 = expand(sigma). Refresh with fresh r and fresh sigma':
 * s0 <- s0 + r, s1 <- s1 + ((s2 - s2') - r), sigma <- sigma'. The difference of the two expanded vectors plays the
 * role of the sum of the two masks of the explicit refresh; no other combination of shares is formed. */
static void mc_refresh3c(mlk_polyvec s[2], uint8_t sigma[32]) {
  mlk_polyvec before, after;
  int16_t r[MC_K * MC_N];
  uint8_t fresh[32];
  mc_bytes(fresh, 32);
  mc_modq(r, MC_K * MC_N);
  mc_expand(&before, sigma); mc_expand(&after, fresh);
  for (int j = 0; j < MC_K; j++)
    for (int i = 0; i < MC_N; i++) {
      int16_t both = mc_subq(before.vec[j].coeffs[i], after.vec[j].coeffs[i]);
      int16_t second = mc_subq(both, r[MC_N * j + i]);
      s[0].vec[j].coeffs[i] = mc_addq(s[0].vec[j].coeffs[i], r[MC_N * j + i]);
      s[1].vec[j].coeffs[i] = mc_addq(s[1].vec[j].coeffs[i], second);
    }
  memcpy(sigma, fresh, 32);
  mc_wipe(&before, sizeof before); mc_wipe(&after, sizeof after); mc_wipe(r, sizeof r); mc_wipe(fresh, sizeof fresh);
}
/* store a fresh pair (a0, a1): s0 = a0 + r, s1 = a1 + ((0 - s2') - r), sigma = sigma' */
static void mc_store3c(mlk_polyvec s[2], uint8_t sigma[32], const mlk_polyvec a[2]) {
  mlk_polyvec after;
  int16_t r[MC_K * MC_N];
  mc_bytes(sigma, 32);
  mc_modq(r, MC_K * MC_N);
  mc_expand(&after, sigma);
  for (int j = 0; j < MC_K; j++)
    for (int i = 0; i < MC_N; i++) {
      int16_t both = mc_subq(0, after.vec[j].coeffs[i]);
      int16_t second = mc_subq(both, r[MC_N * j + i]);
      s[0].vec[j].coeffs[i] = mc_addq(a[0].vec[j].coeffs[i], r[MC_N * j + i]);
      s[1].vec[j].coeffs[i] = mc_addq(a[1].vec[j].coeffs[i], second);
    }
  mc_wipe(&after, sizeof after); mc_wipe(r, sizeof r);
}
/* working pair for one call: w0 = s0 + t, w1 = (s1 - t) + expand(sigma), with a fresh mask t */
static void mc_working_from3c(mlk_polyvec w[2], const mlk_polyvec s[2], const uint8_t sigma[32]) {
  mlk_polyvec third;
  int16_t t[MC_K * MC_N];
  mc_modq(t, MC_K * MC_N);
  mc_expand(&third, sigma);
  for (int j = 0; j < MC_K; j++)
    for (int i = 0; i < MC_N; i++) {
      int16_t masked = mc_subq(s[1].vec[j].coeffs[i], t[MC_N * j + i]);
      w[0].vec[j].coeffs[i] = mc_addq(s[0].vec[j].coeffs[i], t[MC_N * j + i]);
      w[1].vec[j].coeffs[i] = mc_addq(masked, third.vec[j].coeffs[i]);
    }
  mc_wipe(&third, sizeof third); mc_wipe(t, sizeof t);
}
/* split a plain secret vector (import of an existing decapsulation key) into d = 2 or 3 shares */
static void mc_split(mlk_polyvec *s, int d, const mlk_polyvec *plain) {
  s[d - 1] = *plain;
  for (int k = 0; k < d - 1; k++) {
    int16_t r[MC_K * MC_N];
    mc_modq(r, MC_K * MC_N);
    for (int j = 0; j < MC_K; j++)
      for (int i = 0; i < MC_N; i++) {
        s[k].vec[j].coeffs[i] = r[MC_N * j + i];
        s[d - 1].vec[j].coeffs[i] = mc_subq(s[d - 1].vec[j].coeffs[i], r[MC_N * j + i]);
      }
    mc_wipe(r, sizeof r);
  }
}

/* ------------------------------------------------------------------ Boolean shares of 32 secret bytes */
static void mc_split_bytes(uint8_t z[][32], int d, const uint8_t plain[32]) {
  memcpy(z[d - 1], plain, 32);
  for (int k = 0; k < d - 1; k++) { mc_bytes(z[k], 32); for (int i = 0; i < 32; i++) z[d - 1][i] ^= z[k][i]; }
}
/* two stored shares: (z0, z1) <- (z0 ^ r, z1 ^ r) */
static void mc_refresh_bytes2(uint8_t z[2][32]) {
  uint8_t r[32];
  mc_bytes(r, 32);
  for (int i = 0; i < 32; i++) { z[0][i] ^= r[i]; z[1][i] ^= r[i]; }
  mc_wipe(r, sizeof r);
}
/* three stored shares: (z0, z1, z2) <- (z0 ^ r1, z1 ^ r2, z2 ^ (r1 ^ r2)); the combined mask is formed first */
static void mc_refresh_bytes3(uint8_t z[3][32]) {
  uint8_t r[64], m[32];
  mc_bytes(r, 64);
  for (int i = 0; i < 32; i++) m[i] = r[i] ^ r[32 + i];
  for (int i = 0; i < 32; i++) { z[0][i] ^= r[i]; z[1][i] ^= r[32 + i]; z[2][i] ^= m[i]; }
  mc_wipe(r, sizeof r); mc_wipe(m, sizeof m);
}
/* working pair for one call from d = 2 or 3 stored shares with a fresh mask t: w0 = z0 ^ t, w1 = (z1 ^ t) [^ z2] */
static void mc_working_bytes(uint8_t w[2][32], uint8_t z[][32], int d) {
  uint8_t t[32];
  mc_bytes(t, 32);
  for (int i = 0; i < 32; i++) {
    uint8_t masked = (uint8_t)(z[1][i] ^ t[i]);
    w[0][i] = (uint8_t)(z[0][i] ^ t[i]);
    w[1][i] = d == 3 ? (uint8_t)(masked ^ z[2][i]) : masked;
  }
  mc_wipe(t, sizeof t);
}
static void mc_refresh_bytes(uint8_t z[][32], int d) { if (d == 3) mc_refresh_bytes3(z); else mc_refresh_bytes2(z); }

#endif
