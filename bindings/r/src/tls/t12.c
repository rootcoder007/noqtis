/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The TLS 1.2 client handshake (RFC 5246), for servers that do not speak
 * TLS 1.3, offered unless the caller refused it (NQTLV13). Kept to the
 * least that public servers need:
 *
 *   - ECDHE key exchange (RFC 8422) over X25519, P-256 or P-384, signed
 *     with the server certificate's key (ECDSA, RSA-PSS or RSA PKCS #1
 *     v1.5); no RSA key transport, no static or finite-field DH;
 *   - the AEAD suites alone: AES-128-GCM and AES-256-GCM (RFC 5288),
 *     ChaCha20-Poly1305 (RFC 7905); no CBC, no compression;
 *   - the server's certificate checked exactly as in TLS 1.3 (crt.c),
 *     its stapled OCSP response coming in CertificateStatus;
 *   - the extended master secret (RFC 7627) offered always and used
 *     whenever the server agrees; without it the handshake goes on only
 *     because this client never resumes a session (no session cache, no
 *     ticket: the extension is never offered, and a ServerHello that
 *     echoes the client's session id is refused), never renegotiates
 *     (renegotiation_info is sent empty and a HelloRequest ends the
 *     connection, hs.c), never sends a client certificate (a
 *     CertificateRequest is answered with an empty Certificate) and
 *     offers no channel binding (no tls-unique, no exporter): the triple
 *     handshake attack (RFC 7627 section 1) needs one of these. NQTLEMS
 *     refuses such a server;
 *   - the TLS 1.3 downgrade sentinel (RFC 8446 4.1.3) refused: a server
 *     that speaks TLS 1.3 but was made to answer in 1.2 is caught.
 *
 * Each message is parsed to its last byte and must come in its one
 * order: ServerHello, Certificate, CertificateStatus (when
 * status_request was acknowledged, and then optional), ServerKeyExchange,
 * CertificateRequest (optional), ServerHelloDone; then the client's
 * flight, the server's ChangeCipherSpec (rec.c) and its Finished. */
#include <string.h>
#include <time.h>

#include "cls/cls.h"
#include "core/int.h"
#include "tls/rw.h"
#include "tls/tls.h"
#include "xdh/xdh.h"

#define BAD(a, s) return nqtlfail(t, NQEDEC, (a), (s))

static const uint8_t dgrd[7] = {'D', 'O', 'W', 'N', 'G', 'R', 'D'};

nqhalg nqtl2h(uint16_t s) {
  switch (s) {
  case NQTL2EA128: case NQTL2RA128: case NQTL2EC20: case NQTL2RC20:
    return NQS256;
  case NQTL2EA256: case NQTL2RA256:
    return NQS384;
  default:
    return (nqhalg)0;
  }
}

/* 1 for the suites that authenticate with ECDSA */
static int ecs(uint16_t s) {
  return s == NQTL2EA128 || s == NQTL2EA256 || s == NQTL2EC20;
}

int nqtlprf(nqhalg h, const uint8_t *sec, size_t sn, const char *label,
            const uint8_t *seed, size_t sdn, uint8_t *out, size_t n) {
  uint8_t a[NQHMAX], b[NQHMAX];
  size_t hl = nqhlen(h), ll = strlen(label), k;
  nqmctx mc;
  int rc;
  if (hl == 0 || hl > NQHMAX) return NQEARG;
  /* A(1) = HMAC(sec, label || seed) */
  if ((rc = nqmini(&mc, h, sec, sn)) != NQOK) return rc;
  nqmupd(&mc, (const uint8_t *)label, ll);
  nqmupd(&mc, seed, sdn);
  nqmfin(&mc, a);
  while (n > 0) {
    /* HMAC(sec, A(i) || label || seed), then A(i+1) = HMAC(sec, A(i)) */
    if ((rc = nqmini(&mc, h, sec, sn)) != NQOK) break;
    nqmupd(&mc, a, hl);
    nqmupd(&mc, (const uint8_t *)label, ll);
    nqmupd(&mc, seed, sdn);
    nqmfin(&mc, b);
    k = n < hl ? n : hl;
    memcpy(out, b, k);
    out += k;
    n -= k;
    if ((rc = nqmini(&mc, h, sec, sn)) != NQOK) break;
    nqmupd(&mc, a, hl);
    nqmfin(&mc, a);
  }
  nqwipe(a, sizeof a);
  nqwipe(b, sizeof b);
  nqwipe(&mc, sizeof mc);
  return rc;
}

static void thadd(nqtls *t, const uint8_t *m, size_t n) {
  nqfupd(&t->th, m, n);
}

static void thnow(const nqtls *t, uint8_t *out) {
  nqfctx c = t->th;
  nqffin(&c, out);
}

/* ---- ServerHello ---- */

int nqtl2sh(nqtls *t, const uint8_t *m, size_t n) {
  cur c, v, x, e;
  unsigned u, suite, ty;
  const uint8_t *rnd;
  uint16_t seen[16];
  size_t ns = 0;
  c.p = m + 4;
  c.n = n - 4;
  if ((t->fl & NQTLV13) != 0) {
    return nqtlfail(t, NQENOSUP, 70, "the server does not speak TLS 1.3, "
                    "and TLS 1.2 was refused");
  }
  if (t->hrr) BAD(47, "a TLS 1.2 ServerHello after a HelloRetryRequest");
  if (!g16(&c, &u) || u != 0x0303 || !gb(&c, 32, &rnd) || !gv(&c, 1, &v) ||
      v.n > 32 || !g16(&c, &suite) || !g8(&c, &ty)) {
    BAD(50, "a malformed ServerHello");
  }
  /* RFC 8446 4.1.3: a TLS 1.3 server pushed down to 1.2 (or below) */
  if (memcmp(rnd + 24, dgrd, 7) == 0 && (rnd[31] == 0 || rnd[31] == 1)) {
    BAD(47, "the server's random says it speaks TLS 1.3: a downgrade");
  }
  /* a session id of the client's own: a resumption, never offered */
  if (v.n > 0 && v.n == t->off.sidn && memcmp(v.p, t->off.sid, v.n) == 0) {
    BAD(47, "the server resumes a session the client never had");
  }
  if (!has16(t->off.suites, t->off.nsuite, suite) ||
      nqtl2h((uint16_t)suite) == 0) {
    BAD(47, "the server chose a cipher suite it was not offered");
  }
  if (ty != 0) BAD(47, "the server chose a compression method");
  x.p = NULL;
  x.n = 0;
  if (c.n > 0 && (!gv(&c, 2, &x) || c.n != 0)) {
    BAD(50, "a malformed ServerHello");
  }
  while (x.n > 0) {
    cur l;
    if (!g16(&x, &ty) || !gv(&x, 2, &e)) BAD(50, "a malformed extension");
    if (ns == 16) BAD(50, "a ServerHello with over 16 extensions");
    if (has16(seen, ns, ty)) BAD(47, "an extension twice");
    seen[ns++] = (uint16_t)ty;
    if (!has16(t->off.ext, t->off.next, ty)) {
      BAD(110, "the ServerHello holds an extension that was not offered");
    }
    switch (ty) {
    case 0: /* server_name, acknowledged */
      if (e.n != 0) BAD(50, "a malformed server_name");
      break;
    case 5: /* status_request: a CertificateStatus may follow */
      if (e.n != 0) BAD(50, "a malformed status_request");
      t->stat = 1;
      break;
    case 11: /* ec_point_formats: must hold uncompressed */
      if (!gv(&e, 1, &l) || e.n != 0 || l.n == 0) {
        BAD(50, "a malformed ec_point_formats");
      }
      if (memchr(l.p, 0, l.n) == NULL) {
        BAD(47, "the server does not take uncompressed points");
      }
      break;
    case 16: /* application_layer_protocol_negotiation */
      if (!nqtlalpn(e.p, e.n)) {
        BAD(120, "the server chose an application protocol other than "
            "http/1.1");
      }
      break;
    case 23: /* extended_master_secret */
      if (e.n != 0) BAD(50, "a malformed extended_master_secret");
      t->ems = 1;
      break;
    case 0xff01: /* renegotiation_info: empty, as this is no renegotiation */
      if (e.n != 1 || e.p[0] != 0) {
        return nqtlfail(t, NQEVRFY, 40, "the server's renegotiation_info is "
                        "not empty");
      }
      break;
    case 18: /* signed_certificate_timestamp, kept for ct.c */
      if (e.n == 0) BAD(50, "a malformed signed_certificate_timestamp");
      if ((t->sct = (uint8_t *)nqmal(e.n)) == NULL) {
        return nqtlfail(t, NQEMEM, 80, "out of memory");
      }
      memcpy(t->sct, e.p, e.n);
      t->sctn = e.n;
      break;
    default:
      BAD(110, "the ServerHello holds an extension TLS 1.2 does not allow "
          "there");
    }
  }
  if (!t->ems && (t->fl & NQTLEMS) != 0) {
    return nqtlfail(t, NQENOSUP, 40, "the server does not use the extended "
                    "master secret (RFC 7627), which was required");
  }
  t->v12 = 1;
  t->st = NQTLSHS; /* records carry version 0x0303 from here on */
  t->suite = (uint16_t)suite;
  t->h = nqtl2h(t->suite);
  t->hl = nqhlen(t->h);
  memcpy(t->srnd, rnd, 32);
  /* the shares sent for TLS 1.3 are not used */
  nqwipe(t->xsk, sizeof t->xsk);
  nqwipe(t->esk, sizeof t->esk);
  if (t->kdk != NULL) nqwipe(t->kdk, NQHYBSK);
  nqfini(&t->th, t->h);
  t->thon = 1;
  thadd(t, t->ch, t->chn);
  thadd(t, m, n);
  return NQOK;
}

/* ---- the server's flight ---- */

static int cert(nqtls *t, const uint8_t *m, size_t n) {
  cur c, l, d;
  int rc;
  if ((t->cm = (uint8_t *)nqmal(n)) == NULL) {
    return nqtlfail(t, NQEMEM, 80, "out of memory");
  }
  memcpy(t->cm, m, n);
  t->cmn = n;
  c.p = t->cm + 4;
  c.n = n - 4;
  if (!gv(&c, 3, &l) || c.n != 0) BAD(50, "a malformed Certificate");
  if (l.n == 0) BAD(50, "the server sent no certificate");
  t->ncrt = 0;
  while (l.n > 0) {
    if (!gv(&l, 3, &d) || d.n == 0) BAD(50, "a malformed Certificate");
    if (t->ncrt == NQTLCMAX) {
      return nqtlfail(t, NQELIM, 42, "the server sent more than 10 "
                      "certificates");
    }
    rc = nqcprs(d.p, d.n, &t->crt[t->ncrt]);
    if (rc != NQOK) {
      if (t->ncrt == 0) {
        return nqtlfail(t, rc, rc == NQENOSUP ? 43 : 42,
                        "the server's certificate does not parse");
      }
      continue; /* not on any path */
    }
    t->ncrt++;
  }
  thadd(t, m, n);
  return NQOK;
}

static int cstat(nqtls *t, const uint8_t *m, size_t n) {
  cur c, v;
  unsigned u;
  if ((t->cs = (uint8_t *)nqmal(n)) == NULL) {
    return nqtlfail(t, NQEMEM, 80, "out of memory");
  }
  memcpy(t->cs, m, n);
  t->csn = n;
  c.p = t->cs + 4;
  c.n = n - 4;
  /* CertificateStatus: ocsp (1), an OCSPResponse (RFC 6066 8) */
  if (!g8(&c, &u) || u != 1 || !gv(&c, 3, &v) || v.n == 0 || c.n != 0) {
    BAD(50, "a malformed CertificateStatus");
  }
  t->ocsp.p = v.p;
  t->ocsp.n = v.n;
  thadd(t, m, n);
  return NQOK;
}

/* checks the ServerKeyExchange signature sig of scheme over the client
 * and server randoms and the parameters p (pn bytes) */
static int skesig(nqtls *t, unsigned sch, const uint8_t *p, size_t pn,
                  const uint8_t *sig, size_t sn) {
  uint8_t msg[64 + 4 + 97];
  size_t mn = 64 + pn;
  nqck k;
  nqpss pp;
  nqhalg h;
  int rc;
  const nqcert *leaf = &t->crt[0];
  if (pn > sizeof msg - 64) BAD(50, "a malformed ServerKeyExchange");
  memcpy(msg, t->off.rnd, 32);
  memcpy(msg + 32, t->srnd, 32);
  memcpy(msg + 64, p, pn);
  rc = nqckey(&k, leaf->key.spki.p, leaf->key.spki.n);
  if (rc != NQOK) {
    return nqtlfail(t, rc == NQENOSUP ? NQENOSUP : NQEVRFY, 43,
                    "the server's key is of a kind or size noqtis does "
                    "not verify");
  }
  if ((k.kind == NQKEC) != ecs(t->suite)) {
    return nqtlfail(t, NQEVRFY, 47, "the server's key does not fit its "
                    "cipher suite (ECDSA or RSA)");
  }
  h = (sch >> 8) == 4 || sch == 0x0804 ? NQS256
      : (sch >> 8) == 5 || sch == 0x0805 ? NQS384 : NQS512;
  switch (sch) {
  case 0x0403:
  case 0x0503:
    if (k.kind != NQKEC) break;
    rc = nqecv(&k, h, msg, mn, sig, sn, 0);
    goto done;
  case 0x0804:
  case 0x0805:
  case 0x0806:
    if (k.kind != NQKRSA || k.pss != 0) break;
    pp.h = h;
    pp.mgf = h;
    pp.slen = nqhlen(h);
    rc = nqpssv(&k, &pp, msg, mn, sig, sn);
    goto done;
  case 0x0401:
  case 0x0501:
  case 0x0601:
    if (k.kind != NQKRSA || k.pss != 0) break;
    rc = nqrsav(&k, h, msg, mn, sig, sn);
    goto done;
  default:
    break;
  }
  return nqtlfail(t, NQEVRFY, 47, "the ServerKeyExchange's signature "
                  "scheme does not fit the server's key");
done:
  return rc == NQOK ? NQOK
                    : nqtlfail(t, NQEVRFY, 51, "the server's "
                               "ServerKeyExchange signature does not "
                               "verify");
}

/* ServerKeyExchange: the server's share; the client's is made and the
 * premaster secret computed into pms (*pmn bytes), the client's share
 * into pub (*pbn bytes) */
static int ske(nqtls *t, const uint8_t *m, size_t n, uint8_t *pms,
               size_t *pmn, uint8_t *pub, size_t *pbn) {
  cur c, pt, s;
  unsigned ct, g, sch;
  const uint8_t *par = m + 4;
  size_t parn;
  int rc, crv;
  c.p = m + 4;
  c.n = n - 4;
  if (!g8(&c, &ct) || !g16(&c, &g) || !gv(&c, 1, &pt)) {
    BAD(50, "a malformed ServerKeyExchange");
  }
  parn = (size_t)(c.p - par);
  if (!g16(&c, &sch) || !gv(&c, 2, &s) || c.n != 0) {
    BAD(50, "a malformed ServerKeyExchange");
  }
  if (ct != 3) BAD(47, "a ServerKeyExchange that is not of a named curve");
  if (!has16(t->off.grp, t->off.ngrp, g) ||
      (g != NQTLX25519 && g != NQTLP256 && g != NQTLP384)) {
    BAD(47, "the server chose a group it was not offered");
  }
  if (!has16(t->off.sig, t->off.nsig, sch)) {
    BAD(47, "a ServerKeyExchange signature scheme that was not offered");
  }
  if (!NQTLHK(t)->nocv &&
      (rc = skesig(t, sch, par, parn, s.p, s.n)) != NQOK) {
    return rc;
  }
  t->grp = (uint16_t)g;
  if (g == NQTLX25519) {
    if (pt.n != 32) BAD(47, "the server's X25519 share is not 32 bytes");
    if (NQTLHK(t)->xsk != NULL) {
      memcpy(t->xsk, NQTLHK(t)->xsk, 32);
    } else if ((rc = nqrand(t->xsk, 32)) != NQOK) {
      return nqtlfail(t, rc, 80, "the random source failed");
    }
    rc = nqx25519b(pub, t->xsk);
    if (rc == NQOK) rc = nqx25519(pms, t->xsk, pt.p);
    nqwipe(t->xsk, sizeof t->xsk);
    if (rc != NQOK) BAD(47, "the server's X25519 share is of small order");
    *pmn = 32;
    *pbn = 32;
    return NQOK;
  }
  crv = g == NQTLP256 ? NQP256 : NQP384;
  *pbn = g == NQTLP256 ? 65 : 97;
  if (pt.n != *pbn) BAD(47, "the server's ECDHE share is not a valid point");
  if ((rc = nqeckg(crv, t->esk, pub)) != NQOK) {
    return nqtlfail(t, rc, 80, "the random source failed");
  }
  rc = nqecdh(crv, t->esk, pt.p, pt.n, pms);
  nqwipe(t->esk, sizeof t->esk);
  if (rc != NQOK) BAD(47, "the server's ECDHE share is not a valid point");
  *pmn = *pbn / 2;
  return NQOK;
}

static int creq(nqtls *t, const uint8_t *m, size_t n) {
  cur c, a, b, d;
  c.p = m + 4;
  c.n = n - 4;
  if (!gv(&c, 1, &a) || a.n == 0 || !gv(&c, 2, &b) || b.n == 0 ||
      b.n % 2 != 0 || !gv(&c, 2, &d) || c.n != 0) {
    BAD(50, "a malformed CertificateRequest");
  }
  t->creq = 1;
  thadd(t, m, n);
  return NQOK;
}

/* installs the key block's keys: the client's write key into wk, the
 * server's into rkn (in use after its ChangeCipherSpec) */
static int keys(nqtls *t, const uint8_t *kb, size_t kl, size_t il) {
  nqtlkey *k[2];
  int i, rc;
  k[0] = &t->wk;
  k[1] = &t->rkn;
  for (i = 0; i < 2; i++) {
    const uint8_t *key = kb + (size_t)i * kl, *iv = kb + 2 * kl +
                                                    (size_t)i * il;
    memset(k[i], 0, sizeof *k[i]);
    k[i]->suite = t->suite;
    memcpy(k[i]->iv, iv, il);
    if (il == 12) {
      memcpy(k[i]->ck, key, 32);
    } else if ((rc = nqgcmk(&k[i]->g, key, kl)) != NQOK) {
      return rc;
    }
    k[i]->on = 1;
  }
  return NQOK;
}

int nqtl2hs(nqtls *t) {
  const uint8_t *m;
  size_t n, pmn = 0, pbn = 0, kl, il;
  uint8_t pms[48], pub[97], ms[48], kb[2 * 32 + 2 * 12], th[NQHMAX];
  uint8_t seed[64], fin[4 + 12], cke[4 + 1 + 97];
  int rc;
  /* Certificate, then the path once a CertificateStatus may have come */
  if ((rc = nqtlmsg(t, &m, &n)) != NQOK) return rc;
  if (m[0] != NQTLCERT) BAD(10, "no Certificate from the server");
  if ((rc = cert(t, m, n)) != NQOK) return rc;
  if ((rc = nqtlmsg(t, &m, &n)) != NQOK) return rc;
  if (m[0] == 22) {
    if (!t->stat) BAD(10, "a CertificateStatus that was not agreed");
    if ((rc = cstat(t, m, n)) != NQOK) return rc;
    if ((rc = nqtlmsg(t, &m, &n)) != NQOK) return rc;
  }
  if (t->sct != NULL) {
    t->sctl.p = t->sct;
    t->sctl.n = t->sctn;
  }
  if (!NQTLHK(t)->nopath) {
    int64_t now = NQTLHK(t)->now != 0 ? NQTLHK(t)->now : (int64_t)time(NULL);
    if ((rc = nqtlpath(t, now)) != NQOK) return rc;
  }
  if (m[0] != 12) BAD(10, "no ServerKeyExchange from the server");
  rc = ske(t, m, n, pms, &pmn, pub, &pbn);
  if (rc != NQOK) {
    nqwipe(pms, sizeof pms);
    return rc;
  }
  thadd(t, m, n);
  if ((rc = nqtlmsg(t, &m, &n)) != NQOK) goto out;
  if (m[0] == NQTLCR) {
    if ((rc = creq(t, m, n)) != NQOK) goto out;
    if ((rc = nqtlmsg(t, &m, &n)) != NQOK) goto out;
  }
  if (m[0] != 14 || n != 4) {
    rc = nqtlfail(t, NQEDEC, m[0] == 14 ? 50 : 10, "no ServerHelloDone "
                  "from the server");
    goto out;
  }
  thadd(t, m, n);
  /* the server's flight ends here: nothing more may be buffered */
  if ((rc = nqtlflat(t)) != NQOK) goto out;
  /* the client's flight: an empty Certificate when asked, then
   * ClientKeyExchange */
  if (t->creq) {
    static const uint8_t ec[7] = {NQTLCERT, 0, 0, 3, 0, 0, 0};
    thadd(t, ec, sizeof ec);
    if ((rc = nqtlsend(t, NQTLHS, ec, sizeof ec)) != NQOK) goto out;
  }
  cke[0] = 16;
  cke[1] = 0;
  cke[2] = 0;
  cke[3] = (uint8_t)(1 + pbn);
  cke[4] = (uint8_t)pbn;
  memcpy(cke + 5, pub, pbn);
  thadd(t, cke, 5 + pbn);
  if ((rc = nqtlsend(t, NQTLHS, cke, 5 + pbn)) != NQOK) goto out;
  /* the master secret (RFC 7627 4, else RFC 5246 8.1) and the key block
   * (6.3): client key, server key, client IV, server IV */
  if (t->ems) {
    thnow(t, th);
    rc = nqtlprf(t->h, pms, pmn, "extended master secret", th, t->hl, ms,
                 48);
  } else {
    memcpy(seed, t->off.rnd, 32);
    memcpy(seed + 32, t->srnd, 32);
    rc = nqtlprf(t->h, pms, pmn, "master secret", seed, 64, ms, 48);
  }
  nqwipe(pms, sizeof pms);
  if (rc != NQOK) goto ks;
  kl = t->suite == NQTL2EA128 || t->suite == NQTL2RA128 ? 16 : 32;
  il = t->suite == NQTL2EC20 || t->suite == NQTL2RC20 ? 12 : 4;
  memcpy(seed, t->srnd, 32);
  memcpy(seed + 32, t->off.rnd, 32);
  rc = nqtlprf(t->h, ms, 48, "key expansion", seed, 64, kb, 2 * kl + 2 * il);
  if (rc == NQOK) rc = keys(t, kb, kl, il);
  nqwipe(kb, sizeof kb);
  if (rc != NQOK) goto ks;
  /* ChangeCipherSpec, then Finished under the new key */
  {
    static const uint8_t one = 1;
    nqtlkey wk = t->wk;
    t->wk.on = 0;
    rc = nqtlsend(t, NQTLCCS, &one, 1);
    t->wk = wk;
    nqwipe(&wk, sizeof wk);
    if (rc != NQOK) goto out;
  }
  thnow(t, th);
  fin[0] = NQTLFIN;
  fin[1] = 0;
  fin[2] = 0;
  fin[3] = 12;
  if ((rc = nqtlprf(t->h, ms, 48, "client finished", th, t->hl, fin + 4,
                    12)) != NQOK) {
    goto ks;
  }
  thadd(t, fin, sizeof fin);
  if ((rc = nqtlsend(t, NQTLHS, fin, sizeof fin)) != NQOK) goto out;
  /* the server's ChangeCipherSpec (rec.c switches to rkn), Finished */
  t->ccsok = 1;
  if ((rc = nqtlmsg(t, &m, &n)) != NQOK) goto out;
  if (!t->rk.on) {
    rc = nqtlfail(t, NQEDEC, 10, "a handshake message before the server's "
                  "ChangeCipherSpec");
    goto out;
  }
  if (m[0] != NQTLFIN || n != 16) {
    rc = nqtlfail(t, NQEDEC, m[0] == NQTLFIN ? 50 : 10, "no Finished from "
                  "the server");
    goto out;
  }
  thnow(t, th);
  if ((rc = nqtlprf(t->h, ms, 48, "server finished", th, t->hl, fin + 4,
                    12)) != NQOK) {
    goto ks;
  }
  if (!nqcteq(fin + 4, m + 4, 12)) {
    rc = nqtlfail(t, NQEVRFY, 51, "the server's Finished does not verify");
    goto out;
  }
  thadd(t, m, n);
  /* Finished ends its record: application data comes in the next */
  if ((rc = nqtlflat(t)) != NQOK) goto out;
  t->st = NQTLUP;
  rc = NQOK;
  goto out;
ks:
  rc = nqtlfail(t, rc, 80, "the key schedule failed");
out:
  nqwipe(pms, sizeof pms);
  nqwipe(ms, sizeof ms);
  nqwipe(seed, sizeof seed);
  return rc;
}
