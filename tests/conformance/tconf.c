/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Conformance: noqtis against vectors it did not produce.
 *
 * tests/conformance/mlkem-external.txt holds records converted from
 * NIST's ACVP vector sets by tools/acvp2txt.py, one field per line (the
 * format is in that script's header). Every record is answered through
 * the public interface (noqtis.h), so the sizes, the length checks and
 * the dispatch are the ones a caller meets, not the ones the modules
 * beneath them make.
 *
 * For each record the test also checks the numbers against the record:
 * a key, a ciphertext or a signature that is meant to work is the size
 * FIPS 203, 204 or 205 gives it, the size the vector set states as well.
 * A library that agreed with itself but not with the standard fails
 * here.
 *
 * The misuse checks beside each record are the ones a round trip cannot
 * make: a key or a ciphertext one byte short or long, a key of one
 * parameter set under another, randomness of the wrong length. They must
 * fail. A tampered ciphertext must not yield the vector's secret either
 * (FIPS 203 section 7.3 gives the implicit-rejection secret instead, so
 * that call succeeds with another value).
 *
 *   tconf <file>          the records, and every check
 *   tconf flip <file>     the same with one expected byte changed: the
 *                         run must fail, which says the file is read and
 *                         compared rather than loaded and ignored
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/json.h"
#include "nqt.h"

#define MAXEK 1600
#define MAXDK 3200
#define MAXCT 1600
#define MAXPK 2600
#define MAXSK 5000
#define MAXMSG 102400
#define MAXSIG 50000
#define MAXLINE (2 * MAXMSG + 64)
#define NKEM 3

typedef struct {
  char kind[20];
  char alg[24];
  long tc;
  int pass;
  uint8_t d[64], z[64], seed[96], m[64];
  uint8_t ek[MAXEK], dk[MAXDK], c[MAXCT], k[64];
  uint8_t pk[MAXPK], sk[MAXSK], msg[MAXMSG], ctx[256], sig[MAXSIG];
  size_t nd, nz, nseed, nm, nek, ndk, nc, nk, npk, nsk, nmsg, nctx, nsig;
} rec;

static rec R;    /* the record being read */
static rec X;    /* buffers for the library's answers */
static int nrec; /* records run */
static int flip; /* one expected byte to change, in the first record */

/* ---- the library against one record ---- */

static int kemsz(const char *n, nqkalg *a, nqksz *z) {
  if (nqkfind(n, a) != NQOK || nqksize(*a, z) != NQOK) {
    fprintf(stderr, "tconf: no KEM algorithm with sizes named %s\n", n);
    return -1;
  }
  return 0;
}

static int sigsz(const char *n, nqsalg *a, nqssz *z) {
  if (nqsfind(n, a) != NQOK || nqssize(*a, z) != NQOK) {
    fprintf(stderr, "tconf: no signature algorithm with sizes named %s\n",
            n);
    return -1;
  }
  return 0;
}

/* The other ML-KEM sets take neither this key nor this ciphertext: their
 * lengths are different, and the library may not read one as another. */
static void nother(nqkalg a, const char *an, const uint8_t *key, size_t kn,
                   const uint8_t *ct, size_t cn) {
  static const nqkalg all[NKEM] = {NQMLKEM512, NQMLKEM768, NQMLKEM1024};
  size_t i;
  for (i = 0; i < NKEM; i++) {
    nqksz b;
    uint8_t o[MAXCT], ss[32];
    if (all[i] == a || nqksize(all[i], &b) != NQOK) continue;
    nqtn++;
    if (nqenc(all[i], key, kn, o, sizeof o, ss, sizeof ss) == NQOK) {
      nqtfail++;
      fprintf(stderr, "tconf: %s: a key of %zu bytes sealed as %s\n", an, kn,
              nqkname(all[i]));
    }
    if (ct != NULL) {
      nqtn++;
      if (nqdec(all[i], key, kn, ct, cn, ss, sizeof ss) == NQOK) {
        nqtfail++;
        fprintf(stderr, "tconf: %s: a ciphertext of %zu bytes opened as "
                "%s\n", an, cn, nqkname(all[i]));
      }
    }
  }
}

static void rkeygen(void) {
  nqkalg a;
  nqksz z;
  uint8_t seed[64], ek[MAXEK], dk[MAXDK];
  if (kemsz(R.alg, &a, &z) != 0) return;
  /* FIPS 203 table 3, in the vector set's own lengths */
  NQTEQI(R.nd, 32);
  NQTEQI(R.nz, 32);
  NQTEQI(R.nek, z.pk);
  NQTEQI(R.ndk, z.sk);
  memcpy(seed, R.d, 32);
  memcpy(seed + 32, R.z, 32);
  NQTEQI(nqkkgd(a, seed, 64, ek, z.pk, dk, z.sk), NQOK);
  NQTEQM(ek, R.ek, z.pk);
  NQTEQM(dk, R.dk, z.sk);
  /* the key the library made seals, and one byte more or less does not */
  NQTEQI(nqkkgd(a, seed, 63, ek, z.pk, dk, z.sk), NQEARG);
  NQTEQI(nqkkgd(a, seed, 65, ek, z.pk, dk, z.sk), NQEARG);
}

static void rencap(void) {
  nqkalg a;
  nqksz z;
  uint8_t ct[MAXCT], ss[32];
  if (kemsz(R.alg, &a, &z) != 0) return;
  NQTEQI(R.nm, 32);
  NQTEQI(R.nek, z.pk);
  NQTEQI(R.nc, z.ct);
  NQTEQI(nqencd(a, R.ek, R.nek, R.m, 32, ct, z.ct, ss, 32), NQOK);
  NQTEQM(ct, R.c, z.ct);
  NQTEQM(ss, R.k, 32);
  /* the same record with one byte too few, one too many */
  NQTEQI(nqencd(a, R.ek, R.nek - 1, R.m, 32, X.c, z.ct, X.k, 32), NQEDEC);
  NQTEQI(nqencd(a, R.ek, R.nek + 1, R.m, 32, X.c, z.ct, X.k, 32), NQEDEC);
  /* the randomness: 32 bytes, no other length */
  NQTEQI(nqencd(a, R.ek, R.nek, R.m, 31, X.c, z.ct, X.k, 32), NQEARG);
  NQTEQI(nqencd(a, R.ek, R.nek, R.m, 33, X.c, z.ct, X.k, 32), NQEARG);
  nother(a, R.alg, R.ek, R.nek, NULL, 0);
  /* the same randomness again: encapsulation is a function of the key
   * and m, so a second call gives the vector's ciphertext back */
  NQTEQI(nqencd(a, R.ek, R.nek, R.m, 32, ct, z.ct, ss, 32), NQOK);
  NQTEQM(ct, R.c, z.ct);
  NQTEQM(ss, R.k, 32);
}

static void rdecap(void) {
  nqkalg a;
  nqksz z;
  uint8_t ss[32], ct[MAXCT];
  if (kemsz(R.alg, &a, &z) != 0) return;
  NQTEQI(R.ndk, z.sk);
  NQTEQI(R.nc, z.ct);
  NQTEQI(nqdec(a, R.dk, R.ndk, R.c, R.nc, ss, 32), NQOK);
  NQTEQM(ss, R.k, 32);
  /* a secret key or ciphertext of the wrong length, either way */
  NQTEQI(nqdec(a, R.dk, R.ndk - 1, R.c, R.nc, X.k, 32), NQEDEC);
  NQTEQI(nqdec(a, R.dk, R.ndk + 1, R.c, R.nc, X.k, 32), NQEDEC);
  NQTEQI(nqdec(a, R.dk, R.ndk, R.c, R.nc - 1, X.k, 32), NQEDEC);
  NQTEQI(nqdec(a, R.dk, R.ndk, R.c, R.nc + 1, X.k, 32), NQEDEC);
  nother(a, R.alg, R.dk, R.ndk, R.c, R.nc);
  /* a tampered ciphertext: FIPS 203's implicit rejection gives the
   * caller another secret and no error, never the vector's secret */
  memcpy(ct, R.c, R.nc);
  ct[0] ^= 0x80;
  NQTEQI(nqdec(a, R.dk, R.ndk, ct, R.nc, ss, 32), NQOK);
  NQTCHK(memcmp(ss, R.k, 32) != 0);
}

static void rekcheck(void) {
  nqkalg a;
  nqksz z;
  uint8_t ct[MAXCT], ss[32];
  if (kemsz(R.alg, &a, &z) != 0) return;
  NQTEQI(R.nek, z.pk);
  NQTCHK((nqenc(a, R.ek, R.nek, ct, z.ct, ss, 32) == NQOK) == (R.pass != 0));
}

static void rdkcheck(void) {
  nqkalg a;
  nqksz z;
  uint8_t ct[MAXCT], ss[32];
  if (kemsz(R.alg, &a, &z) != 0) return;
  NQTEQI(R.ndk, z.sk);
  memset(ct, 0, z.ct);
  NQTCHK((nqdec(a, R.dk, R.ndk, ct, z.ct, ss, 32) == NQOK) == (R.pass != 0));
}

static void rskgen(void) {
  nqsalg a;
  nqssz z;
  uint8_t pk[MAXPK], sk[MAXSK];
  if (sigsz(R.alg, &a, &z) != 0) return;
  /* FIPS 204: the seed is xi; FIPS 205: SK.seed || SK.prf || PK.seed */
  if (a <= NQMLDSA87) {
    NQTEQI(R.nseed, 32);
  } else {
    NQTEQI(R.nseed, 3 * (z.pk / 2));
  }
  NQTEQI(R.npk, z.pk);
  NQTEQI(R.nsk, z.sk);
  NQTEQI(nqskgd(a, R.seed, R.nseed, pk, z.pk, sk, z.sk), NQOK);
  NQTEQM(pk, R.pk, z.pk);
  NQTEQM(sk, R.sk, z.sk);
}

static void rsigver(void) {
  nqsalg a;
  nqssz z;
  int rc;
  if (sigsz(R.alg, &a, &z) != 0) return;
  NQTEQI(R.npk, z.pk);
  /* a signature that is to verify is the size FIPS 204 or 205 gives it;
   * one of another size is a vector of its own, and must not verify */
  if (R.pass) NQTEQI(R.nsig, z.sig);
  rc = nqvrfy(a, R.pk, R.npk, R.msg, R.nmsg, R.ctx, R.nctx, 0, R.sig,
              R.nsig);
  NQTCHK((rc == NQOK) == (R.pass != 0));
  /* a signature that does not decode is NQEDEC, one that does is
   * NQEVRFY; either is a failure, and no other code may stand in */
  if (rc != NQOK) NQTCHK(rc == NQEVRFY || rc == NQEDEC);
  if (R.nsig > 1) {
    /* one byte changed: never NQOK */
    memcpy(X.sig, R.sig, R.nsig);
    X.sig[R.nsig / 2] ^= 0x01;
    NQTCHK(nqvrfy(a, R.pk, R.npk, R.msg, R.nmsg, R.ctx, R.nctx, 0, X.sig,
                  R.nsig) != NQOK);
  }
  if (R.nsig == z.sig && R.nsig > 1) {
    /* one byte short of the standard's length: never NQOK */
    NQTCHK(nqvrfy(a, R.pk, R.npk, R.msg, R.nmsg, R.ctx, R.nctx, 0, R.sig,
                  R.nsig - 1) != NQOK);
  }
}

/* nqkseal's tag and ciphertext: one changed byte anywhere fails the
 * open. The key here is the library's own, since the vector sets carry
 * no sealed messages; what is checked is the API's rejection, not a
 * known answer. */
static void rtag(void) {
  nqkalg a = NQMLKEM768;
  nqksz z;
  uint8_t pk[MAXEK], sk[MAXDK], out[4096], back[64];
  size_t on = 0, bn = 0;
  if (nqksize(a, &z) != NQOK) return;
  NQTEQI(nqkkg(a, pk, z.pk, sk, z.sk), NQOK);
  NQTEQI(nqkseal(a, pk, z.pk, NULL, 0, (const uint8_t *)"tag", 3, out,
                 sizeof out, &on),
         NQOK);
  NQTEQI(on, NQKSOVH + z.ct + 3);
  NQTEQI(nqkopen(a, sk, z.sk, NULL, 0, out, on, back, sizeof back, &bn),
         NQOK);
  NQTEQM(back, "tag", 3);
  out[on - 1] ^= 0x01; /* the tag */
  NQTEQI(nqkopen(a, sk, z.sk, NULL, 0, out, on, back, sizeof back, &bn),
         NQEVRFY);
  out[on - 1] ^= 0x01;
  out[NQKSOVH] ^= 0x01; /* the ciphertext */
  NQTEQI(nqkopen(a, sk, z.sk, NULL, 0, out, on, back, sizeof back, &bn),
         NQEVRFY);
}

static void runrec(void) {
  nrec++;
  if (strcmp(R.kind, "mlkem-keygen") == 0) {
    rkeygen();
  } else if (strcmp(R.kind, "mlkem-encap") == 0) {
    rencap();
  } else if (strcmp(R.kind, "mlkem-decap") == 0) {
    rdecap();
  } else if (strcmp(R.kind, "mlkem-ekcheck") == 0) {
    rekcheck();
  } else if (strcmp(R.kind, "mlkem-dkcheck") == 0) {
    rdkcheck();
  } else if (strcmp(R.kind, "mldsa-keygen") == 0 ||
             strcmp(R.kind, "slhdsa-keygen") == 0) {
    rskgen();
  } else if (strcmp(R.kind, "mldsa-sigver") == 0 ||
             strcmp(R.kind, "slhdsa-sigver") == 0) {
    rsigver();
  } else {
    fprintf(stderr, "tconf: the record at tc %ld is a \"%s\", which this "
            "harness does not read\n", R.tc, R.kind);
    exit(1);
  }
}

/* ---- the file ---- */

static int hexf(uint8_t *b, size_t cap, size_t *n, const char *v) {
  if (nqunhex(v, strlen(v), b, cap, n) != NQOK) {
    fprintf(stderr, "tconf: %s: \"%s\" is not a value of %zu bytes or less "
            "in hex\n", R.kind, v, cap);
    return -1;
  }
  return 0;
}

static int setf(const char *k, const char *v) {
  if (strcmp(k, "alg") == 0) {
    if (strlen(v) >= sizeof R.alg) return -1;
    memcpy(R.alg, v, strlen(v) + 1);
    return 0;
  }
  if (strcmp(k, "tc") == 0) {
    R.tc = strtol(v, NULL, 10);
    return 0;
  }
  if (strcmp(k, "pass") == 0) {
    R.pass = strcmp(v, "1") == 0;
    return 0;
  }
  if (strcmp(k, "d") == 0) return hexf(R.d, sizeof R.d, &R.nd, v);
  if (strcmp(k, "z") == 0) return hexf(R.z, sizeof R.z, &R.nz, v);
  if (strcmp(k, "seed") == 0) {
    return hexf(R.seed, sizeof R.seed, &R.nseed, v);
  }
  if (strcmp(k, "m") == 0) return hexf(R.m, sizeof R.m, &R.nm, v);
  if (strcmp(k, "ek") == 0) return hexf(R.ek, sizeof R.ek, &R.nek, v);
  if (strcmp(k, "dk") == 0) return hexf(R.dk, sizeof R.dk, &R.ndk, v);
  if (strcmp(k, "c") == 0) return hexf(R.c, sizeof R.c, &R.nc, v);
  if (strcmp(k, "k") == 0) return hexf(R.k, sizeof R.k, &R.nk, v);
  if (strcmp(k, "pk") == 0) return hexf(R.pk, sizeof R.pk, &R.npk, v);
  if (strcmp(k, "sk") == 0) return hexf(R.sk, sizeof R.sk, &R.nsk, v);
  if (strcmp(k, "msg") == 0) return hexf(R.msg, sizeof R.msg, &R.nmsg, v);
  if (strcmp(k, "ctx") == 0) return hexf(R.ctx, sizeof R.ctx, &R.nctx, v);
  if (strcmp(k, "sig") == 0) return hexf(R.sig, sizeof R.sig, &R.nsig, v);
  fprintf(stderr, "tconf: %s: no field named \"%s\"\n", R.kind, k);
  return -1;
}

int main(int argc, char **argv) {
  char *line;
  const char *path;
  FILE *f;
  int inm = 0, r = 0, nflip = 0;

  if (argc == 3 && strcmp(argv[1], "flip") == 0) {
    flip = 1;
    path = argv[2];
  } else if (argc == 2) {
    path = argv[1];
  } else {
    fprintf(stderr, "usage: tconf [flip] <vectors>\n");
    return 2;
  }
  line = (char *)malloc(MAXLINE);
  if (line == NULL) {
    return 2;
  }
  f = fopen(path, "r");
  if (f == NULL) {
    fprintf(stderr, "tconf: %s: cannot be read\n", path);
    free(line);
    return 2;
  }
  while (fgets(line, MAXLINE, f) != NULL) {
    char *k, *v, *p = line;
    size_t n;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#' || *p == '\n' || *p == '\r' || *p == '\0') continue;
    k = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') p++;
    if (*p == '\0') {
      v = p; /* "end", or a field with no value at all */
    } else {
      *p++ = '\0';
      while (*p == ' ' || *p == '\t') p++;
      v = p;
    }
    n = strlen(v);
    while (n > 0 && (v[n - 1] == '\n' || v[n - 1] == '\r')) v[--n] = '\0';
    if (strcmp(k, "record") == 0) {
      if (inm) {
        fprintf(stderr, "tconf: a record starts before the one at tc %ld "
                "ends\n", R.tc);
        r = 2;
        break;
      }
      memset(&R, 0, sizeof R);
      if (strlen(v) >= sizeof R.kind) {
        r = 2;
        break;
      }
      memcpy(R.kind, v, strlen(v) + 1);
      inm = 1;
    } else if (strcmp(k, "end") == 0) {
      if (!inm) {
        r = 2;
        break;
      }
      /* the control: one expected byte changed, so this run must fail */
      if (flip && nflip == 0 && R.nek > 0) {
        R.ek[0] ^= 0x01;
        nflip = 1;
      }
      inm = 0;
      runrec();
    } else if (inm) {
      if (setf(k, v) != 0) {
        r = 2;
        break;
      }
    } else {
      fprintf(stderr, "tconf: \"%s\" outside a record\n", k);
      r = 2;
      break;
    }
  }
  fclose(f);
  free(line);
  if (r != 0) {
    return r;
  }
  if (inm) {
    fprintf(stderr, "tconf: %s ends inside a record\n", path);
    return 2;
  }
  if (flip && nflip == 0) {
    fprintf(stderr, "tconf: no record to change\n");
    return 2;
  }
  printf("%s: %d records\n", path, nrec);
  rtag();
  return nqtdone("tconf");
}
