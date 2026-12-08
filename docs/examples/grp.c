/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The example of nqgr(3), with its results checked: Alice adds Bob to a
 * group in the default suite (NQGRPQ) and sends him a message. */
#include <noqtis.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static uint8_t a[40000], b[40000], kp[60000], sec[60000], c[200000],
    w[200000], m[8000], o[8000];

int main(void) {
  size_t an, bn, kpn, secn, cn, wn, mn, on = 0;
  nqgr *ga = NULL, *gb = NULL;
  int kind = 0, rc;
  uint32_t from = 0;
  const uint8_t *kps[1] = {kp};
  rc = nqidkg(NQGRPQ, (const uint8_t *)"alice", 5, a, sizeof a, &an);
  if (rc == NQOK)
    rc = nqidkg(NQGRPQ, (const uint8_t *)"bob", 3, b, sizeof b, &bn);
  if (rc == NQOK)
    rc = nqidkp(b, bn, (uint64_t)time(NULL), 28, kp, sizeof kp, &kpn, sec,
                sizeof sec, &secn);
  if (rc == NQOK)
    rc = nqgrnew(&ga, a, an, (const uint8_t *)"team-1", 6);
  if (rc == NQOK)
    rc = nqgrcmt(ga, kps, &kpn, 1, NULL, 0, (uint64_t)time(NULL));
  if (rc == NQOK) rc = nqgrout(ga, NQGRCOMMIT, c, sizeof c, &cn);
  if (rc == NQOK) rc = nqgrout(ga, NQGRWELCOME, w, sizeof w, &wn);
  if (rc == NQOK) rc = nqgrmerge(ga);
  if (rc == NQOK) rc = nqgrjoin(&gb, b, bn, sec, secn, w, wn);
  if (rc == NQOK)
    rc = nqgrenc(ga, (const uint8_t *)"hi", 2, m, sizeof m, &mn);
  if (rc == NQOK)
    rc = nqgrdec(gb, m, mn, &kind, &from, o, sizeof o, &on);
  nqwipe(a, sizeof a);
  nqwipe(b, sizeof b);
  nqwipe(sec, sizeof sec);
  nqgrfree(ga);
  nqgrfree(gb);
  printf("%s: %s from leaf %u, \"%.*s\"\n", nqerr(rc),
         kind == NQGRAPP ? "a message" : "nothing", (unsigned)from,
         (int)on, (const char *)o);
  return rc == NQOK && kind == NQGRAPP && on == 2 && memcmp(o, "hi", 2) == 0
             ? 0
             : 1;
}
