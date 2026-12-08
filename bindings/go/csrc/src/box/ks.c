/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* One message sealed to a KEM public key (noqtis-kseal-1, noqtis.h):
 * the KEM's encapsulation (ML-KEM, FrodoKEM, X-Wing or a FrodoKEM
 * hybrid), HKDF-SHA-256 of the shared secret bound to the
 * recipient's key, the context and the KEM ciphertext, and
 * ChaCha20-Poly1305 with the header, the KEM ciphertext and the context
 * as associated data. Nothing else: no padding, no compression, no
 * second recipient. */
#include <string.h>

#include "aead/aead.h"
#include "core/int.h"
#include "box/box.h"
#include "hash/h.h"

#define HDR 6
#define LAB "noqtis-kseal-1"
#define CTMAX NQBXCT
#define CTXMAX NQBXCTX
#define KN 44

int nqbxkem(nqkalg alg) {
  return (alg >= NQMLKEM512 && alg <= NQMLKEM1024) ||
         (alg >= NQFR640A && alg <= NQFR1344S) ||
         (alg >= NQXWING && alg <= NQXFR1344) ||
         (alg >= NQKCSTD && alg <= NQKCMAXH);
}

int nqbxhek(nqkalg alg, const uint8_t *sk, size_t sklen, uint8_t hek[32]) {
  nqksz z;
  uint8_t *pk, *s2;
  int rc;
  if (!nqbxkem(alg) || nqksize(alg, &z) != NQOK || sklen != z.sk) {
    return NQEARG;
  }
  if (alg <= NQMLKEM1024) {
    /* H(ek), which ML-KEM's secret key holds before z (FIPS 203) */
    memcpy(hek, sk + sklen - 64, 32);
    return NQOK;
  }
  if (alg <= NQFR1344S) {
    /* s || pk || S^T || pkh, s as long as the shared secret */
    return nqhash(NQS3256, sk + z.ss, z.pk, hek, 32);
  }
  /* a hybrid's key is a seed: derive the key pair again */
  pk = (uint8_t *)nqmal(z.pk);
  s2 = (uint8_t *)nqmal(z.sk);
  rc = pk == NULL || s2 == NULL ? NQEMEM : NQOK;
  if (rc == NQOK) rc = nqkkgd(alg, sk, sklen, pk, z.pk, s2, z.sk);
  if (rc == NQOK) rc = nqhash(NQS3256, pk, z.pk, hek, 32);
  if (pk != NULL) nqfree(pk, z.pk);
  if (s2 != NULL) nqfree(s2, z.sk);
  return rc;
}

/* the checks both directions make; z gets alg's sizes */
static int args(nqkalg alg, const uint8_t *key, const uint8_t *ctx,
                size_t ctxlen, nqksz *z) {
  if (!nqbxkem(alg)) return nqksize(alg, z) == NQOK ? NQENOSUP : NQEARG;
  if (key == NULL || (ctx == NULL && ctxlen > 0) || ctxlen > CTXMAX) {
    return NQEARG;
  }
  return nqksize(alg, z);
}

int nqbxkd(const char *lab, const uint8_t *ss, size_t sl,
           const uint8_t hek[32], const uint8_t *ctx, size_t ctxlen,
           const uint8_t *hdr, size_t hl, const uint8_t *ct, size_t cl,
           uint8_t *okm, size_t on) {
  const size_t isz = 16 + 32 + 1 + CTXMAX + 17 + CTMAX;
  uint8_t *info, prk[32];
  size_t i = strlen(lab);
  int rc;
  if (i > 16 || ctxlen > CTXMAX || hl + cl > 17 + CTMAX) return NQEARG;
  info = (uint8_t *)nqmal(isz);
  if (info == NULL) return NQEMEM;
  memcpy(info, lab, i);
  memcpy(info + i, hek, 32);
  i += 32;
  info[i++] = (uint8_t)ctxlen;
  if (ctxlen > 0) memcpy(info + i, ctx, ctxlen);
  i += ctxlen;
  memcpy(info + i, hdr, hl);
  i += hl;
  if (cl > 0) memcpy(info + i, ct, cl);
  i += cl;
  rc = nqhkx(NQS256, NULL, 0, ss, sl, prk);
  if (rc == NQOK) rc = nqhke(NQS256, prk, sizeof prk, info, i, okm, on);
  nqwipe(prk, sizeof prk);
  nqfree(info, isz);
  return rc;
}

/* the AEAD's key and nonce, and its associated data (aad, *alen) */
static int derive(const uint8_t *ss, size_t sl, const uint8_t hek[32],
                  const uint8_t *ctx, size_t ctxlen, const uint8_t *hdr,
                  const uint8_t *ct, size_t ctlen, uint8_t *kn,
                  uint8_t *aad, size_t *alen) {
  int rc = nqbxkd(LAB, ss, sl, hek, ctx, ctxlen, hdr, HDR, ct, ctlen, kn,
                  KN);
  /* header || KEM ciphertext || ctxlen || ctx */
  memcpy(aad, hdr, HDR);
  memcpy(aad + HDR, ct, ctlen);
  aad[HDR + ctlen] = (uint8_t)ctxlen;
  if (ctxlen > 0) memcpy(aad + HDR + ctlen + 1, ctx, ctxlen);
  *alen = HDR + ctlen + 1 + ctxlen;
  return rc;
}

int nqkseal(nqkalg alg, const uint8_t *pk, size_t pklen, const uint8_t *ctx,
            size_t ctxlen, const uint8_t *msg, size_t n, uint8_t *out,
            size_t cap, size_t *outlen) {
  nqksz z;
  uint8_t ss[32], hek[32], kn[KN], *aad = NULL;
  size_t need, al = 0;
  int rc = args(alg, pk, ctx, ctxlen, &z);
  if (outlen != NULL) *outlen = 0;
  if (rc != NQOK) return rc;
  if (out == NULL || (msg == NULL && n > 0)) return NQEARG;
  if (n > NQKSMAX) return NQELIM;
  if (pklen != z.pk) return NQEDEC;
  need = NQKSOVH + z.ct + n;
  if (outlen != NULL) *outlen = need;
  if (cap < need) return NQEBUF;
  out[0] = 'N';
  out[1] = 'Q';
  out[2] = 'K';
  out[3] = 'S';
  out[4] = 1;
  out[5] = (uint8_t)alg;
  aad = (uint8_t *)nqmal(HDR + z.ct + 1 + CTXMAX);
  rc = aad == NULL ? NQEMEM : NQOK;
  if (rc == NQOK) rc = nqenc(alg, pk, pklen, out + HDR, z.ct, ss, z.ss);
  if (rc == NQOK) rc = nqhash(NQS3256, pk, pklen, hek, sizeof hek);
  if (rc == NQOK) {
    rc = derive(ss, z.ss, hek, ctx, ctxlen, out, out + HDR, z.ct, kn, aad,
                &al);
  }
  if (rc == NQOK) {
    rc = nqccpe(kn, 32, kn + 32, 12, aad, al, msg, n, out + HDR + z.ct,
                out + HDR + z.ct + n);
  }
  if (aad != NULL) nqfree(aad, HDR + z.ct + 1 + CTXMAX);
  nqwipe(ss, sizeof ss);
  nqwipe(kn, sizeof kn);
  if (rc != NQOK) {
    nqwipe(out, need);
    if (outlen != NULL) *outlen = 0;
  }
  return rc;
}

int nqkopen(nqkalg alg, const uint8_t *sk, size_t sklen, const uint8_t *ctx,
            size_t ctxlen, const uint8_t *in, size_t n, uint8_t *msg,
            size_t cap, size_t *outlen) {
  nqksz z;
  uint8_t ss[32], hek[32], kn[KN], *aad = NULL;
  size_t len = 0, al = 0;
  int rc = args(alg, sk, ctx, ctxlen, &z);
  if (outlen != NULL) *outlen = 0;
  if (rc == NQOK && (in == NULL || (msg == NULL && cap > 0))) rc = NQEARG;
  if (rc == NQOK && sklen != z.sk) rc = NQEDEC;
  if (rc == NQOK &&
      (n < NQKSOVH + z.ct || in[0] != 'N' || in[1] != 'Q' || in[2] != 'K' ||
       in[3] != 'S' || in[4] != 1 || in[5] != (uint8_t)alg)) {
    rc = NQEDEC;
  }
  if (rc == NQOK) {
    len = n - NQKSOVH - z.ct;
    if (cap < len) {
      if (outlen != NULL) *outlen = len;
      rc = NQEBUF;
    }
  }
  if (rc == NQOK) {
    aad = (uint8_t *)nqmal(HDR + z.ct + 1 + CTXMAX);
    if (aad == NULL) rc = NQEMEM;
  }
  if (rc == NQOK) rc = nqdec(alg, sk, sklen, in + HDR, z.ct, ss, z.ss);
  if (rc == NQOK) {
    rc = nqbxhek(alg, sk, sklen, hek);
    if (rc == NQOK) {
      rc = derive(ss, z.ss, hek, ctx, ctxlen, in, in + HDR, z.ct, kn, aad,
                  &al);
    }
    if (rc == NQOK) {
      rc = nqccpd(kn, 32, kn + 32, 12, aad, al, in + HDR + z.ct, len,
                  in + HDR + z.ct + len, NQAEADTAG, msg);
    }
    nqwipe(ss, sizeof ss);
    nqwipe(kn, sizeof kn);
  }
  if (aad != NULL) nqfree(aad, HDR + z.ct + 1 + CTXMAX);
  if (rc == NQOK) {
    if (outlen != NULL) *outlen = len;
  } else if (msg != NULL && cap > 0) {
    /* nothing of a message that did not open is left */
    nqwipe(msg, cap);
  }
  return rc;
}
