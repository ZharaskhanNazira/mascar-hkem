
/* Exhaustive check of the stored-share handling in the one-value-per-period model.
 *
 * A long-term secret s is kept as additive shares over a prime field. Time is divided into periods; at the start of
 * a period the stored shares are refreshed, and during the period a working pair is derived from them for each use.
 * In every period an observer reads one value of its choice: a stored share before or after the refresh, a mask, an
 * intermediate value of the refresh, or a value of the working-pair derivation. Every such value is a linear form in
 * the secret and in independent uniform variables, so a set of readings is independent of the secret exactly when no
 * linear combination of the forms cancels all random variables and leaves a non-zero multiple of the secret.
 * The program enumerates every sequence of readings over a window of periods and tests this condition by elimination,
 * for an observer that reads in every period and for one that reads in every second period only.
 *
 * Output: variant, field, start, spacing, readings, values per period, sequences examined, revealing sequences, example. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXP 7             /* readings in one sequence */
#define MAXPER 13          /* periods in a window: readings in every second period span 2 * MAXP - 1 periods */
#define MAXV 42            /* the secret, two start variables, three random variables per period */
#define MAXVAL 16

typedef struct { int c[MAXV]; } form;
typedef struct { form f; const char *label; } value;
enum { THREE, THREE_SEQUENTIAL_MASKS, THREE_UNMASKED_PAIR, TWO_MASKED_COPY, TWO_DIRECT, THIRD_AS_SEED, VARIANTS };
static const char *variant_name[VARIANTS] = {
  "Three stored shares, sum of masks formed first, masked working pair",
  "Three stored shares, masks subtracted one after another",
  "Three stored shares, working pair without a fresh mask",
  "Two stored shares, masked working copy",
  "Two stored shares, used directly",
  "Two stored shares and the seed of a third, masked working pair"};

static int P, nvars;
static form fzero(void) { form z; memset(&z, 0, sizeof z); return z; }
static form fvar(int i) { form z = fzero(); z.c[i] = 1; return z; }
static form fadd(form a, form b) { for (int i = 0; i < MAXV; i++) a.c[i] = (a.c[i] + b.c[i]) % P; return a; }
static form fsub(form a, form b) { for (int i = 0; i < MAXV; i++) a.c[i] = ((a.c[i] - b.c[i]) % P + P) % P; return a; }
static int is_zero(form a) { for (int i = 0; i < MAXV; i++) if (a.c[i]) return 0; return 1; }
static int inverse(int a) { int r = 1, e = P - 2; long b = a; while (e) { if (e & 1) r = (int)(r * b % P); b = b * b % P; e >>= 1; } return P == 2 ? 1 : r; }

/* values readable in one period and the stored shares after it; `derive`: the period that creates the state from a
 * fresh pair (x[0], x[1]) and uses that pair directly */
static int period_values(int variant, int index, int derive, form x[3], value out[MAXVAL]) {
  int base = 3 + 3 * index, n = 0;
  form r1 = fvar(base), r2 = fvar(base + 1), t = fvar(base + 2), y[3] = {fzero(), fzero(), fzero()};
#define READ(expr, text) do { form f_ = (expr); if (!is_zero(f_)) { out[n].f = f_; out[n].label = (text); n++; } } while (0)
  READ(x[0], derive ? "derived share 1" : "stored share 1 before the refresh");
  READ(x[1], derive ? "derived share 2" : "stored share 2 before the refresh");
  if (variant == TWO_MASKED_COPY || variant == TWO_DIRECT) {
    READ(r1, "refresh mask");
    y[0] = fadd(x[0], r1); y[1] = fsub(x[1], r1);
    READ(y[0], "stored share 1 after the refresh"); READ(y[1], "stored share 2 after the refresh");
    if (variant == TWO_MASKED_COPY && !derive) {
      READ(t, "working mask"); READ(fadd(y[0], t), "working share 1"); READ(fsub(y[1], t), "working share 2");
    }
  } else if (variant == THIRD_AS_SEED) {
    form both, second;
    READ(x[2], "third share expanded from its seed, before the refresh");
    y[2] = r2;                                    /* the third share after the refresh is a fresh uniform vector */
    both = fsub(x[2], y[2]); second = fsub(both, r1);
    READ(r1, "refresh mask"); READ(y[2], "third share expanded from the fresh seed");
    READ(both, "difference of the two expanded third shares"); READ(second, "that difference minus the refresh mask");
    y[0] = fadd(x[0], r1); y[1] = fadd(x[1], second);
    READ(y[0], "stored share 1 after the refresh"); READ(y[1], "stored share 2 after the refresh");
    if (!derive) {
      READ(t, "working mask"); READ(fadd(y[0], t), "working share 1"); READ(fsub(y[1], t), "stored share 2 minus the working mask");
      READ(fadd(fsub(y[1], t), y[2]), "working share 2");
    }
  } else {
    READ(x[2], "stored share 3 before the refresh");
    READ(r1, "refresh mask 1"); READ(r2, "refresh mask 2");
    y[0] = fadd(x[0], r1); y[1] = fadd(x[1], r2);
    if (variant == THREE_SEQUENTIAL_MASKS) { form partial = fsub(x[2], r1); READ(partial, "stored share 3 minus refresh mask 1"); y[2] = fsub(partial, r2); }
    else { form both = fadd(r1, r2); READ(both, "sum of the two refresh masks"); y[2] = fsub(x[2], both); }
    READ(y[0], "stored share 1 after the refresh"); READ(y[1], "stored share 2 after the refresh"); READ(y[2], "stored share 3 after the refresh");
    if (!derive) {
      if (variant == THREE_UNMASKED_PAIR) READ(fadd(y[1], y[2]), "working share 2 (sum of stored shares 2 and 3)");
      else {
        READ(t, "working mask"); READ(fadd(y[0], t), "working share 1"); READ(fsub(y[1], t), "stored share 2 minus the working mask");
        READ(fadd(fsub(y[1], t), y[2]), "working share 2");
      }
    }
  }
  x[0] = y[0]; x[1] = y[1]; x[2] = y[2];
  return n;
}

/* incremental elimination on the random variables (columns 1..nvars-1); returns 1 if the secret is determined */
typedef struct { int rows; int pivot[MAXP]; form row[MAXP]; } basis;
static int add_reading(basis *b, form f) {
  for (int k = 0; k < b->rows; k++) {
    int p = b->pivot[k];
    if (f.c[p]) { int m = f.c[p]; for (int i = 0; i < nvars; i++) f.c[i] = ((f.c[i] - m * b->row[k].c[i]) % P + P) % P; }
  }
  for (int i = 1; i < nvars; i++)
    if (f.c[i]) {
      int inv = inverse(f.c[i]);
      for (int j = 0; j < nvars; j++) f.c[j] = f.c[j] * inv % P;
      b->pivot[b->rows] = i; b->row[b->rows] = f; b->rows++;
      return 0;
    }
  return f.c[0] != 0;
}

static value vals[MAXPER][MAXVAL];
static int count[MAXPER], readings, stride, pick[MAXP], example[MAXP], have_example;
static unsigned long long examined, revealing;
/* reading number `depth` is taken in period depth * stride */
static void walk(int depth, basis b) {
  if (depth == readings) { examined++; return; }
  for (int v = 0; v < count[depth * stride]; v++) {
    basis next = b;
    pick[depth] = v;
    if (add_reading(&next, vals[depth * stride][v].f)) {   /* every continuation of a revealing prefix is revealing */
      unsigned long long rest = 1;
      for (int d = depth + 1; d < readings; d++) rest *= (unsigned long long)count[d * stride];
      examined += rest; revealing += rest;
      if (!have_example) { have_example = 1; for (int d = 0; d < readings; d++) example[d] = d <= depth ? pick[d] : -1; }
      continue;
    }
    walk(depth + 1, next);
  }
}

int main(int argc, char **argv) {
  int max_readings = argc > 1 ? atoi(argv[1]) : 6;
  static const int fields[2] = {3329, 2};
  if (max_readings < 1 || max_readings > MAXP) return 2;
  puts("variant,field,start,spacing,readings,values_per_period,sequences,revealing,example");
  for (int fi = 0; fi < 2; fi++)
    for (int variant = 0; variant < VARIANTS; variant++)
      for (int start = 0; start < 2; start++)
        for (stride = 1; stride <= 2; stride++)
          for (readings = 1; readings <= max_readings; readings++) {
            form x[3];
            basis empty;
            int two = variant == TWO_MASKED_COPY || variant == TWO_DIRECT, most = 0, periods = (readings - 1) * stride + 1;
            P = fields[fi];
            if (P == 2 && variant == THIRD_AS_SEED) continue;        /* the seed format is used for the vector only */
            nvars = 3 + 3 * periods;
            if (start == 0) {                       /* an existing uniform sharing */
              x[0] = fvar(1);
              if (two) { x[1] = fsub(fvar(0), x[0]); x[2] = fzero(); }
              else { x[1] = fvar(2); x[2] = fsub(fsub(fvar(0), x[0]), x[1]); }
            } else { x[0] = fvar(1); x[1] = fsub(fvar(0), x[0]); x[2] = fzero(); }   /* a freshly derived pair */
            for (int k = 0; k < periods; k++) { count[k] = period_values(variant, k, start == 1 && k == 0, x, vals[k]); if (count[k] > most) most = count[k]; }
            examined = revealing = 0; have_example = 0;
            memset(&empty, 0, sizeof empty);
            walk(0, empty);
            printf("\"%s\",%d,%s,%s,%d,%d,%llu,%llu,\"", variant_name[variant], P, start ? "derived pair" : "uniform sharing",
                   stride == 1 ? "every period" : "every second period", readings, most, examined, revealing);
            if (have_example) {
              int first = 1;
              for (int d = 0; d < readings; d++) if (example[d] >= 0) { printf("%speriod %d: %s", first ? "" : "; ", d * stride + 1, vals[d * stride][example[d]].label); first = 0; }
            } else printf("none");
            puts("\"");
          }
  return 0;
}
