/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target, differential: every operation with a vector path
 * (src/core/cpu.h) runs twice on the same input, once as the CPU allows
 * and once forced to the portable C (nqcpuoff), and any difference in
 * output or return code aborts. The first byte picks the operation and
 * the parameter set; the rest is the seed, message, ciphertext or
 * signature: ML-KEM, FrodoKEM, ML-DSA, the transforms, SHAKE and the
 * bitslicing of the masked code: AVX2 on x86-64, NEON on AArch64. On
 * a machine without a vector unit both runs are the portable C and the
 * target checks only itself. */
#include "fz.h"

#include "core/cpu.h"
#include "frodo/frodo.h"
#include "hash/h.h"
#include "mldsa/md.h"
#include "mlkem/ring.h"
#include "msk/msk.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

/* the input stretched or cut to exactly n bytes */
static void take(uint8_t *o, size_t n, const uint8_t *d, size_t len) {
  size_t i;
  for (i = 0; i < n; i++) o[i] = (uint8_t)(len ? d[i % len] + i / len : 0);
}

static void same(const void *a, const void *b, size_t n, int ra, int rb) {
  if (ra != rb || memcmp(a, b, n) != 0) abort();
}

/* ML-KEM-512/768/1024 (k 0, 1, 2) and FrodoKEM-640/976/1344 with A
 * from SHAKE128 or AES (k 3 .. 8) */
static void kem(int k, const uint8_t *d, size_t len) {
  static const nqkalg alg[9] = {NQMLKEM512, NQMLKEM768, NQMLKEM1024,
                                NQFR640S, NQFR976S, NQFR1344S,
                                NQFR640A, NQFR976A, NQFR1344A};
  static uint8_t pk[2][NQFRPK], sk[2][NQFRSK], ct[2][NQFRCT],
      ss[2][32], ss2[2][32], seed[NQFRKS + NQFRES];
  const nqfrp *fp = nqfrpar(alg[k]);
  const size_t kl = fp ? (size_t)fp->sec + fp->se + 16 : 64;
  const size_t el = fp ? (size_t)fp->sec + fp->salt : 32;
  nqksz z;
  int v, r1[2], r2[2], r3[2], r4[2];
  if (nqksize(alg[k], &z) != NQOK) abort();
  take(seed, sizeof seed, d, len);
  for (v = 0; v < 2; v++) {
    nqcpuoff(v);
    r1[v] = nqkkgd(alg[k], seed, kl, pk[v], z.pk, sk[v], z.sk);
    r2[v] = nqencd(alg[k], pk[v], z.pk, seed + kl, el, ct[v], z.ct,
                   ss[v], z.ss);
    r3[v] = nqdec(alg[k], sk[v], z.sk, ct[v], z.ct, ss2[v], z.ss);
  }
  nqcpuoff(0);
  if (r1[0] != NQOK || r2[0] != NQOK) abort(); /* the seeds fit */
  same(pk[0], pk[1], z.pk, r1[0], r1[1]);
  same(sk[0], sk[1], z.sk, r1[0], r1[1]);
  same(ct[0], ct[1], z.ct, r2[0], r2[1]);
  same(ss[0], ss[1], z.ss, r2[0], r2[1]);
  same(ss2[0], ss2[1], z.ss, r3[0], r3[1]);
  if (r3[0] == NQOK && memcmp(ss[0], ss2[0], z.ss) != 0) abort();
  /* a ciphertext of the input's bytes: implicit rejection, mostly */
  take(ct[0], z.ct, d, len);
  memcpy(ct[1], ct[0], z.ct);
  for (v = 0; v < 2; v++) {
    nqcpuoff(v);
    r4[v] = nqdec(alg[k], sk[0], z.sk, ct[v], z.ct, ss2[v], z.ss);
  }
  nqcpuoff(0);
  same(ss2[0], ss2[1], z.ss, r4[0], r4[1]);
}

static void dsa(int k, const uint8_t *d, size_t len) {
  static const nqsalg alg[3] = {NQMLDSA44, NQMLDSA65, NQMLDSA87};
  static uint8_t pk[2][2592], sk[2][4896], sig[2][4627], seed[64];
  nqssz z;
  size_t ol[2] = {0, 0};
  int v, r1[2], r2[2], r3[2], r4[2];
  if (nqssize(alg[k], &z) != NQOK) abort();
  take(seed, sizeof seed, d, len);
  for (v = 0; v < 2; v++) {
    nqcpuoff(v);
    r1[v] = nqskgd(alg[k], seed, 32, pk[v], z.pk, sk[v], z.sk);
    r2[v] = nqsignd(alg[k], sk[v], z.sk, d, len, NULL, 0, 0, seed + 32,
                    32, sig[v], z.sig, &ol[v]);
    r3[v] = nqvrfy(alg[k], pk[v], z.pk, d, len, NULL, 0, 0, sig[v],
                   z.sig);
  }
  nqcpuoff(0);
  same(pk[0], pk[1], z.pk, r1[0], r1[1]);
  same(sk[0], sk[1], z.sk, r1[0], r1[1]);
  same(sig[0], sig[1], z.sig, r2[0], r2[1]);
  if (ol[0] != ol[1] || r3[0] != r3[1]) abort();
  /* a signature of the input's bytes */
  take(sig[0], z.sig, d, len);
  for (v = 0; v < 2; v++) {
    nqcpuoff(v);
    r4[v] = nqvrfy(alg[k], pk[0], z.pk, d, len, NULL, 0, 0, sig[0],
                   z.sig);
  }
  nqcpuoff(0);
  if (r4[0] != r4[1]) abort();
}

/* the transforms, the NTT-domain products and the reductions after
 * them, on coefficients of any size the callers can pass; and the
 * products alone on any 16- and 32-bit words, the most negative ones
 * among them (where a doubling multiply-high would saturate) */
static void ntt(const uint8_t *d, size_t len) {
  static nqmkpoly a[3], f[2][3], h[2];
  static nqmdpl b[3], g[2][3], e[2];
  int v, i;
  uint8_t raw[1024];
  take(raw, sizeof raw, d, len);
  for (i = 0; i < 256; i++) {
    a[2].c[i] = (int16_t)nqmkbr((int16_t)(raw[2 * i] | raw[2 * i + 1] << 8));
    b[2].c[i] = nqmdrd((int32_t)(nqld32l(raw + 4 * i) & 0x7fffffffu) >> 8);
    a[0].c[i] = (int16_t)(raw[2 * i] | raw[2 * i + 1] << 8);
    a[1].c[i] = (int16_t)(raw[512 + 2 * i] | raw[513 + 2 * i] << 8);
    b[0].c[i] = (int32_t)nqld32l(raw + 4 * i);
    b[1].c[i] = (int32_t)nqld32l(raw + 4 * ((i + 7) % 256));
  }
  a[0].c[0] = a[1].c[0] = INT16_MIN;
  b[0].c[0] = b[1].c[0] = INT32_MIN;
  for (v = 0; v < 2; v++) {
    nqcpuoff(v);
    f[v][0] = a[2];
    nqmkntt(&f[v][0]);
    f[v][1] = f[v][0];
    nqmkdot(&f[v][2], f[v], f[v], 2);
    nqmkint(&f[v][2]);
    nqmkint(&f[v][1]);
    g[v][0] = b[2];
    nqmdntt(g[v][0].c);
    nqmdpw(g[v][1].c, g[v][0].c, g[v][0].c);
    nqmdpwa(g[v][1].c, g[v][0].c, b[2].c);
    nqmdred(g[v][1].c);
    g[v][2] = g[v][1];
    nqmdint(g[v][2].c);
    nqmkdot(&h[v], &a[0], &a[1], 1);
    nqmdpw(e[v].c, b[0].c, b[1].c);
  }
  nqcpuoff(0);
  same(f[0], f[1], sizeof f[0], 0, 0);
  same(g[0], g[1], sizeof g[0], 0, 0);
  same(&h[0], &h[1], sizeof h[0], 0, 0);
  same(&e[0], &e[1], sizeof e[0], 0, 0);
}

/* Keccak: SHAKE128 and SHAKE256 absorbed and squeezed a byte at a time
 * against whole lanes at once, and four sponges at once against one at
 * a time, at the rate boundaries (rate - 1, rate, rate + 1, two rates
 * and one) and at a length the input picks. (The four sponges of nqk4
 * always take inputs of one length.) */
static void shk(const uint8_t *d, size_t len) {
  static uint8_t m[4][400], o1[512], o2[512];
  size_t ls[5], i, n;
  unsigned bits;
  int l;
  nqkctx c;
  take(m[0], sizeof m, d, len);
  for (bits = 128; bits <= 256; bits += 128) {
    const size_t rate = 200 - bits / 4;
    ls[0] = rate - 1;
    ls[1] = rate;
    ls[2] = rate + 1;
    ls[3] = 2 * rate + 1;
    ls[4] = len % sizeof m[0];
    for (l = 0; l < 5; l++) {
      n = ls[l];
      nqshk(bits, m[0], n, o1, sizeof o1);
      nqshkini(&c, bits);
      for (i = 0; i < n; i++) nqkabs(&c, m[0] + i, 1);
      for (i = 0; i < sizeof o2; i++) nqksqz(&c, o2 + i, 1);
      same(o1, o2, sizeof o1, 0, 0);
#ifdef NQK4
      if (nqk4ok()) {
        static uint8_t o4[4][3 * 168];
        const uint8_t *in[4];
        uint8_t *op[4];
        nqk4ctx c4;
        size_t b;
        int t;
        for (t = 0; t < 4; t++) in[t] = m[t];
        nqk4abs(&c4, bits, in, n);
        for (b = 0; b + rate <= sizeof o4[0]; b += rate) {
          for (t = 0; t < 4; t++) op[t] = o4[t] + b;
          nqk4sqz(&c4, op);
        }
        for (t = 0; t < 4; t++) {
          nqshk(bits, m[t], n, o1, b);
          same(o1, o4[t], b, 0, 0);
        }
      }
#endif
    }
  }
}

/* the bitslicing of the masked code, there and back */
static void slc(const uint8_t *d, size_t len) {
  uint32_t v[32], o[2][32], u[2][32];
  uint8_t raw[129];
  int bits, s;
  take(raw, sizeof raw, d, len);
  bits = 1 + raw[128] % 32;
  for (s = 0; s < 32; s++) v[s] = nqld32l(raw + 4 * s);
  for (s = 0; s < 2; s++) {
    memset(o[s], 0, sizeof o[s]);
    nqcpuoff(s);
    nqmbs(o[s], v, bits);
    nqmub(u[s], o[s], bits);
  }
  nqcpuoff(0);
  same(o[0], o[1], sizeof o[0], 0, 0);
  same(u[0], u[1], sizeof u[0], 0, 0);
  for (s = 0; s < 32; s++) {
    if (u[0][s] != (bits == 32 ? v[s] : v[s] & ((1u << bits) - 1))) abort();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  unsigned op;
  if (size < 1) return 0;
  op = data[0];
  data++;
  size--;
  switch (op % 5) {
  case 0: kem((int)(op / 5 % 9), data, size); break;
  case 1: dsa((int)(op / 5 % 3), data, size); break;
  case 2: ntt(data, size); break;
  case 3: shk(data, size); break;
  default: slc(data, size); break;
  }
  return 0;
}
