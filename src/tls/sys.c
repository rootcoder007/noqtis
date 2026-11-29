/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* The system's trust anchors for nqtlnew with no bundle of the caller's:
 * the PEM file SSL_CERT_FILE names, else the first PEM bundle found at
 * the paths the Unix systems keep theirs, else on Windows the
 * certificates of the ROOT system store (crypt32, part of Windows),
 * written out as PEM. One file or one store, never a merge: a bundle the
 * administrator chose is the whole trust.
 *
 * Not read: the macOS Keychain (Security.framework; /etc/ssl/cert.pem,
 * which Apple ships, is read instead and does not follow trust settings
 * changed in Keychain Access), Android's and iOS's stores (no stable
 * PEM path; the caller gives a bundle there), certificate directories
 * (SSL_CERT_DIR), and Windows's Disallowed store or the roots Windows
 * fetches on demand (a root not yet in ROOT is not trusted). */
#if defined(_WIN32) && defined(NQTLSON)
#define NQWSTORE 1 /* crypt32 is linked only with NQTLS */
#endif
#ifdef NQWSTORE
#include <windows.h>
#include <wincrypt.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cap/cap.h"
#include "core/int.h"
#include "tls/tls.h"

#define SYSMAX ((size_t)16 << 20) /* the largest bundle read */

/* the whole file at p into a fresh buffer; NQOK, NQEIO or NQELIM */
static int slurp(const char *p, uint8_t **b, size_t *n, size_t *bc) {
  FILE *f = fopen(p, "rb");
  uint8_t *buf = NULL, *nb;
  size_t cap = 0, k;
  *b = NULL;
  *n = 0;
  if (f == NULL) return NQEIO;
  for (;;) {
    if (*n == cap) {
      size_t nc = cap == 0 ? 65536 : cap * 2;
      if (cap >= SYSMAX) {
        fclose(f);
        if (buf != NULL) nqfree(buf, cap);
        return NQELIM;
      }
      if ((nb = (uint8_t *)nqmal(nc)) == NULL) {
        fclose(f);
        if (buf != NULL) nqfree(buf, cap);
        return NQEMEM;
      }
      if (*n > 0) memcpy(nb, buf, *n);
      if (buf != NULL) nqfree(buf, cap);
      buf = nb;
      cap = nc;
    }
    k = fread(buf + *n, 1, cap - *n, f);
    if (k == 0) break;
    *n += k;
  }
  k = (size_t)ferror(f);
  fclose(f);
  if (k != 0 || *n == 0) {
    nqfree(buf, cap);
    *n = 0;
    return NQEIO;
  }
  *b = buf;
  *bc = cap;
  return NQOK;
}

#ifdef NQWSTORE
/* the ROOT store as one PEM text */
static int winroot(uint8_t **b, size_t *n, size_t *cap) {
  static const char beg[] = "-----BEGIN CERTIFICATE-----\n",
                    end[] = "\n-----END CERTIFICATE-----\n";
  HCERTSTORE st = CertOpenSystemStoreW(0, L"ROOT");
  PCCERT_CONTEXT c = NULL;
  size_t need = 0, k = 0;
  char *out;
  if (st == NULL) return NQENOSUP;
  /* two passes: the size, then the text */
  while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
    need += sizeof beg + sizeof end + nqb64n(c->cbCertEncoded);
  }
  if (need == 0 || need > SYSMAX) {
    CertCloseStore(st, 0);
    return need == 0 ? NQENOSUP : NQELIM;
  }
  if ((out = (char *)nqmal(need + 1)) == NULL) {
    CertCloseStore(st, 0);
    return NQEMEM;
  }
  while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
    size_t e = nqb64n(c->cbCertEncoded);
    if (k + sizeof beg + sizeof end + e > need) break; /* store grew */
    memcpy(out + k, beg, sizeof beg - 1);
    k += sizeof beg - 1;
    nqb64e(c->pbCertEncoded, c->cbCertEncoded, out + k);
    k += e;
    memcpy(out + k, end, sizeof end - 1);
    k += sizeof end - 1;
  }
  if (c != NULL) CertFreeCertificateContext(c);
  CertCloseStore(st, 0);
  *b = (uint8_t *)out;
  *n = k;
  *cap = need + 1;
  return k > 0 ? NQOK : NQENOSUP;
}
#endif

int nqtlsys(uint8_t **b, size_t *n, size_t *cap) {
  static const char *const sys[] = {
      "/etc/ssl/certs/ca-certificates.crt", /* Debian, Ubuntu, Alpine, Arch */
      "/etc/pki/tls/certs/ca-bundle.crt",   /* RHEL, Fedora */
      "/etc/ssl/certs/ca-bundle.crt",       /* older Fedora */
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", /* RHEL 9 */
      "/etc/ssl/ca-bundle.pem",             /* openSUSE */
      "/etc/ssl/cert.pem",                  /* macOS, OpenBSD, FreeBSD, Alpine */
      "/usr/local/share/certs/ca-root-nss.crt", /* FreeBSD ports */
      "/etc/openssl/certs/ca-certificates.crt", /* NetBSD */
      "/usr/share/certs/ca-root-nss.crt",   /* DragonFly */
  };
  const char *e = getenv("SSL_CERT_FILE");
  size_t i;
  int rc;
  *b = NULL;
  *n = 0;
  *cap = 0;
  if (e != NULL && *e != '\0') {
    /* a bundle named and not read is an error, not a fallback */
    rc = slurp(e, b, n, cap);
    return rc == NQOK || rc == NQEMEM ? rc : NQEIO;
  }
  for (i = 0; i < sizeof sys / sizeof sys[0]; i++) {
    if (slurp(sys[i], b, n, cap) == NQOK) return NQOK;
  }
#ifdef NQWSTORE
  return winroot(b, n, cap);
#else
  return NQENOSUP;
#endif
}
