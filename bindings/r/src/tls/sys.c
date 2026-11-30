/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* The system's trust anchors for nqtlnew with no bundle of the caller's:
 * the PEM file SSL_CERT_FILE names; else on macOS the roots the trust
 * settings of the system, admin and user domains make trusted for TLS
 * servers (Security.framework, read in plain C), with a root the user
 * or administrator marked "never trust" left out and one they added and
 * trusted taken in, and /etc/ssl/cert.pem only when those give none;
 * else the first PEM bundle found at the paths the Unix systems keep
 * theirs; else on Windows the certificates of the ROOT system store
 * (crypt32, part of Windows), written out as PEM. One source, never a
 * merge: a bundle the administrator chose is the whole trust. *src
 * names the source.
 *
 * Not read: iOS's and Android's stores (the trust settings API is
 * macOS's alone, and Android has no stable PEM path: the caller gives a
 * bundle there), certificate directories
 * (SSL_CERT_DIR), and the roots Windows fetches on demand (a root not
 * yet in ROOT is not trusted). On Windows a ROOT certificate that is
 * also in the Disallowed store, or whose enhanced key usage property
 * leaves out serverAuth, is left out.
 *
 * The first bundle found decides: one that cannot be read or is over
 * 16 MiB is an error (fail closed), never a reason to read the next.
 * SSL_CERT_FILE is not read in a set-user-ID or set-group-ID program
 * (secure_getenv on glibc, issetugid on macOS and the BSDs). */
#if defined(_WIN32) && defined(NQTLSON)
#define NQWSTORE 1 /* crypt32 is linked only with NQTLS */
#endif
#ifdef NQWSTORE
#include <windows.h>
#include <wincrypt.h>
#endif
#if defined(__APPLE__) && defined(NQTLSON)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
#define NQMSTORE 1 /* Security and CoreFoundation are linked with NQTLS */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#endif
#endif
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* secure_getenv, where the C library has it */
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
#include <unistd.h> /* issetugid */
#endif

#include "cap/cap.h"
#include "core/int.h"
#include "tls/tls.h"

#define SYSMAX ((size_t)16 << 20) /* the largest bundle read */

/* the whole file at p into a fresh buffer; NQOK, NQENOENT when there
 * is no such file, NQEIO (unreadable, empty), NQELIM (over SYSMAX) */
#define NQENOENT 1000
static int slurp(const char *p, uint8_t **b, size_t *n, size_t *bc) {
  FILE *f;
  uint8_t *buf = NULL, *nb;
  size_t cap = 0, k;
  *b = NULL;
  *n = 0;
  errno = 0;
  f = fopen(p, "rb");
  if (f == NULL) return errno == ENOENT || errno == ENOTDIR ? NQENOENT : NQEIO;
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
/* 1 when the ROOT certificate c may anchor a TLS server: not in the
 * Disallowed store, and without enhanced key usage properties set in
 * the store that leave out serverAuth */
static int winok(HCERTSTORE dis, PCCERT_CONTEXT c) {
  DWORD k = 0, i;
  PCERT_ENHKEY_USAGE u;
  int ok = 0;
  if (dis != NULL) {
    PCCERT_CONTEXT d = CertFindCertificateInStore(
        dis, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING,
        c, NULL);
    if (d != NULL) {
      CertFreeCertificateContext(d);
      return 0;
    }
  }
  if (!CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, NULL,
                               &k)) {
    return GetLastError() == (DWORD)CRYPT_E_NOT_FOUND; /* no property */
  }
  if ((u = (PCERT_ENHKEY_USAGE)nqmal(k)) == NULL) return 0;
  if (CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, u,
                              &k)) {
    /* an empty list: trusted for nothing */
    for (i = 0; i < u->cUsageIdentifier; i++) {
      if (strcmp(u->rgpszUsageIdentifier[i], szOID_PKIX_KP_SERVER_AUTH) == 0) {
        ok = 1;
      }
    }
  }
  nqfree(u, k);
  return ok;
}

/* the ROOT store as one PEM text */
static int winroot(uint8_t **b, size_t *n, size_t *cap) {
  static const char beg[] = "-----BEGIN CERTIFICATE-----\n",
                    end[] = "\n-----END CERTIFICATE-----\n";
  HCERTSTORE st = CertOpenSystemStoreW(0, L"ROOT"),
             dis = CertOpenSystemStoreW(0, L"Disallowed");
  PCCERT_CONTEXT c = NULL;
  size_t need = 0, k = 0;
  char *out;
  if (st == NULL) {
    if (dis != NULL) CertCloseStore(dis, 0);
    return NQENOSUP;
  }
  /* two passes: the size, then the text */
  while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
    need += sizeof beg + sizeof end + nqb64n(c->cbCertEncoded);
  }
  if (need == 0 || need > SYSMAX) {
    CertCloseStore(st, 0);
    if (dis != NULL) CertCloseStore(dis, 0);
    return need == 0 ? NQENOSUP : NQELIM;
  }
  if ((out = (char *)nqmal(need + 1)) == NULL) {
    CertCloseStore(st, 0);
    if (dis != NULL) CertCloseStore(dis, 0);
    return NQEMEM;
  }
  while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
    size_t e = nqb64n(c->cbCertEncoded);
    if (k + sizeof beg + sizeof end + e > need) break; /* store grew */
    if (!winok(dis, c)) continue;
    memcpy(out + k, beg, sizeof beg - 1);
    k += sizeof beg - 1;
    nqb64e(c->pbCertEncoded, c->cbCertEncoded, out + k);
    k += e;
    memcpy(out + k, end, sizeof end - 1);
    k += sizeof end - 1;
  }
  if (c != NULL) CertFreeCertificateContext(c);
  CertCloseStore(st, 0);
  if (dis != NULL) CertCloseStore(dis, 0);
  if (k == 0) {
    nqfree(out, need + 1);
    return NQENOSUP;
  }
  *b = (uint8_t *)out;
  *n = k;
  *cap = need + 1;
  return NQOK;
}
#endif

#ifdef NQMSTORE
/* ---- the macOS trust settings (Security.framework, plain C) ---- */

#define MACMAX 4096 /* certificates looked at, over the three domains */

enum { TUNSPEC, TTRUST, TDENY };

/* what the trust settings of c in domain d say for TLS servers: TTRUST,
 * TDENY or TUNSPEC; -1 when the API fails (fail closed) */
static int macres(SecCertificateRef c, SecTrustSettingsDomain d) {
  CFArrayRef ts = NULL;
  CFIndex i, n;
  int trust = 0, deny = 0;
  OSStatus st = SecTrustSettingsCopyTrustSettings(c, d, &ts);
  if (st == errSecItemNotFound) return TUNSPEC;
  if (st != errSecSuccess || ts == NULL) return -1;
  n = CFArrayGetCount(ts);
  /* an empty array: trusted as a root for every purpose */
  if (n == 0) trust = 1;
  for (i = 0; i < n; i++) {
    CFDictionaryRef e = (CFDictionaryRef)CFArrayGetValueAtIndex(ts, i);
    const void *pol, *num;
    SInt32 r = kSecTrustSettingsResultTrustRoot;
    if (e == NULL || CFGetTypeID(e) != CFDictionaryGetTypeID()) continue;
    /* a setting for one application or one host name is not one for
     * every TLS server: left aside */
    if (CFDictionaryContainsKey(e, kSecTrustSettingsApplication) ||
        CFDictionaryContainsKey(e, kSecTrustSettingsPolicyString)) {
      continue;
    }
    pol = CFDictionaryGetValue(e, kSecTrustSettingsPolicy);
    if (pol != NULL) {
      CFDictionaryRef pp;
      const void *oid;
      int ssl = 0;
      if (CFGetTypeID(pol) != SecPolicyGetTypeID()) continue;
      pp = SecPolicyCopyProperties((SecPolicyRef)(uintptr_t)pol);
      if (pp == NULL) continue;
      oid = CFDictionaryGetValue(pp, kSecPolicyOid);
      ssl = oid != NULL && CFEqual(oid, kSecPolicyAppleSSL);
      CFRelease(pp);
      if (!ssl) continue;
    }
    num = CFDictionaryGetValue(e, kSecTrustSettingsResult);
    if (num != NULL && (CFGetTypeID(num) != CFNumberGetTypeID() ||
                        !CFNumberGetValue((CFNumberRef)num,
                                          kCFNumberSInt32Type, &r))) {
      continue;
    }
    if (r == kSecTrustSettingsResultDeny) {
      deny = 1;
    } else if (r == kSecTrustSettingsResultTrustRoot ||
               r == kSecTrustSettingsResultTrustAsRoot) {
      trust = 1;
    }
  }
  CFRelease(ts);
  return deny ? TDENY : trust ? TTRUST : TUNSPEC;
}

/* appends one DER certificate to the PEM text at *b (n bytes of cap) */
static int pemadd(uint8_t **b, size_t *n, size_t *cap, const uint8_t *d,
                  size_t dn) {
  static const char beg[] = "-----BEGIN CERTIFICATE-----\n",
                    end[] = "\n-----END CERTIFICATE-----\n";
  size_t e = nqb64n(dn), need = *n + sizeof beg + sizeof end + e;
  if (need > SYSMAX) return NQELIM;
  if (need > *cap) {
    size_t nc = *cap == 0 ? 262144 : *cap;
    uint8_t *nb;
    while (nc < need) nc *= 2;
    if ((nb = (uint8_t *)nqmal(nc)) == NULL) return NQEMEM;
    if (*n > 0) memcpy(nb, *b, *n);
    if (*b != NULL) nqfree(*b, *cap);
    *b = nb;
    *cap = nc;
  }
  memcpy(*b + *n, beg, sizeof beg - 1);
  *n += sizeof beg - 1;
  nqb64e(d, dn, (char *)*b + *n);
  *n += e;
  memcpy(*b + *n, end, sizeof end - 1);
  *n += sizeof end - 1;
  return NQOK;
}

/* the roots the trust settings make trusted for TLS servers, as PEM:
 * every certificate with trust settings in the system, admin or user
 * domain, judged by the most specific domain that says something (user,
 * then admin, then system); one any domain denies is never taken from a
 * less specific one. NQOK (perhaps with none), or an error */
static int macroot(uint8_t **b, size_t *n, size_t *cap) {
  static const SecTrustSettingsDomain dom[3] = {
      kSecTrustSettingsDomainUser, kSecTrustSettingsDomainAdmin,
      kSecTrustSettingsDomainSystem};
  CFArrayRef all[3] = {NULL, NULL, NULL};
  CFIndex seen = 0;
  int k, rc = NQOK;
  *b = NULL;
  *n = 0;
  *cap = 0;
  for (k = 0; k < 3; k++) {
    OSStatus st = SecTrustSettingsCopyCertificates(dom[k], &all[k]);
    if (st == errSecNoTrustSettings || st == errSecItemNotFound) {
      all[k] = NULL;
    } else if (st != errSecSuccess) {
      rc = NQEIO;
      goto out;
    }
  }
  for (k = 0; k < 3 && rc == NQOK; k++) {
    CFIndex i, m = all[k] != NULL ? CFArrayGetCount(all[k]) : 0;
    for (i = 0; i < m && rc == NQOK; i++) {
      SecCertificateRef c =
          (SecCertificateRef)(uintptr_t)CFArrayGetValueAtIndex(all[k], i);
      CFDataRef der;
      int j, v = TUNSPEC, dup = 0;
      if (++seen > MACMAX) {
        rc = NQELIM;
        break;
      }
      /* a certificate listed by a more specific domain was judged there */
      for (j = 0; j < k && !dup; j++) {
        if (all[j] != NULL &&
            CFArrayContainsValue(all[j],
                                 CFRangeMake(0, CFArrayGetCount(all[j])),
                                 c)) {
          dup = 1;
        }
      }
      if (dup) continue;
      for (j = 0; j < 3 && v == TUNSPEC; j++) {
        v = macres(c, dom[j]);
        if (v < 0) rc = NQEIO;
      }
      /* the system domain's roots are trusted unless a setting says
       * otherwise; one only the user or administrator listed needs a
       * setting that trusts it */
      if (v == TUNSPEC && all[2] != NULL &&
          CFArrayContainsValue(all[2], CFRangeMake(0, CFArrayGetCount(all[2])),
                               c)) {
        v = TTRUST;
      }
      if (rc != NQOK || v != TTRUST) continue;
      if ((der = SecCertificateCopyData(c)) == NULL) {
        rc = NQEIO;
        break;
      }
      rc = pemadd(b, n, cap, CFDataGetBytePtr(der),
                  (size_t)CFDataGetLength(der));
      CFRelease(der);
    }
  }
out:
  for (k = 0; k < 3; k++) {
    if (all[k] != NULL) CFRelease(all[k]);
  }
  if (rc != NQOK && *b != NULL) {
    nqfree(*b, *cap);
    *b = NULL;
    *n = 0;
    *cap = 0;
  }
  return rc;
}
#endif

int nqtlsys(uint8_t **b, size_t *n, size_t *cap, const char **src) {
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
  /* not in a set-user-ID program, where the caller's environment must
   * not choose the trust anchors */
#if defined(__GLIBC__)
  const char *e = secure_getenv("SSL_CERT_FILE");
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
  const char *e = issetugid() ? NULL : getenv("SSL_CERT_FILE");
#else
  const char *e = getenv("SSL_CERT_FILE");
#endif
  size_t i;
  int rc;
  *b = NULL;
  *n = 0;
  *cap = 0;
  *src = "";
  if (e != NULL && *e != '\0') {
    /* a bundle named and not read is an error, not a fallback */
    *src = "SSL_CERT_FILE";
    rc = slurp(e, b, n, cap);
    return rc == NQOK || rc == NQEMEM || rc == NQELIM ? rc : NQEIO;
  }
#ifdef NQMSTORE
  /* the trust settings; an API error fails closed, none found falls to
   * /etc/ssl/cert.pem below */
  *src = "macOS trust settings";
  if ((rc = macroot(b, n, cap)) != NQOK) return rc;
  if (*n > 0) return NQOK;
#endif
  /* the first bundle there is decides: one that cannot be read, or is
   * too large, is an error, never a reason to trust another */
  for (i = 0; i < sizeof sys / sizeof sys[0]; i++) {
    *src = sys[i];
    rc = slurp(sys[i], b, n, cap);
    if (rc != NQENOENT) return rc;
  }
#ifdef NQWSTORE
  *src = "Windows ROOT store";
  return winroot(b, n, cap);
#else
  *src = "";
  return NQENOSUP;
#endif
}
