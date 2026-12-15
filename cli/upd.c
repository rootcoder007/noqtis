/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* `noqtis version --check`: whether a newer release exists.
 *
 * The page of the latest release answers with the address of its tag, and
 * nothing is sent but the request for it. Nothing is linked for that
 * request, and the library takes no part in it: Windows asks through
 * WinHTTP, which is part of it; elsewhere the libcurl of the system is
 * loaded when there is one, and the curl program is the last resort (the
 * tool's own HTTP client has TLS only in a build with NQTLS). The tool
 * asks only when told to, and keeps nothing. A build with NQNOUPD defined
 * cannot ask; a statically linked one (NQNODL) cannot load a library and
 * asks through the curl program alone. */
#define _POSIX_C_SOURCE 200809L
#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif
#include "cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(NQNOUPD) && (defined(_WIN32) || defined(__unix__) || \
                          defined(__APPLE__)) && !defined(__ANDROID__)
#define NCUPD 1
#endif

#ifdef NCUPD
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#else
#ifndef NQNODL
#include <dlfcn.h>
#endif
#include <unistd.h>
#include <limits.h>
#endif
#ifdef _WIN32
#include <process.h>
#endif

#define NCREL "https://github.com/rootcoder007/noqtis/releases/"
#define NCVMAX 24 /* bytes of a version */

/* the releases' address, NCREL; in a build with NQTEST (tests/cli/upd.sh)
 * NQTESTREL in its place, so that a local server answers */
static const char *relurl(void) {
#ifdef NQTEST
  const char *e = getenv("NQTESTREL");
  if (e != NULL)
    return e;
#endif
  return NCREL;
}

/* is version a later than version b (numbers between dots) */
static int later(const char *a, const char *b) {
  while (*a != '\0' || *b != '\0') {
    unsigned long x = 0, y = 0;
    while (*a >= '0' && *a <= '9') x = x * 10 + (unsigned long)(*a++ - '0');
    while (*b >= '0' && *b <= '9') y = y * 10 + (unsigned long)(*b++ - '0');
    if (x != y)
      return x > y;
    if (*a != '\0') a++;
    if (*b != '\0') b++;
  }
  return 0;
}

/* The address the page of the latest release redirects to, in buf (cap
 * bytes, ended with 0); the length, or 0 when it cannot be had within secs
 * seconds. Nothing is linked for this: Windows asks through WinHTTP, which
 * is part of it; elsewhere the libcurl of the system is loaded when there
 * is one, and the curl program is the last resort. */
#ifdef _WIN32
static size_t asknet(int secs, char *buf, size_t cap) {
  HINTERNET s, c = NULL, r = NULL;
  wchar_t w[200];
  DWORD n = sizeof w, nored = WINHTTP_DISABLE_REDIRECTS;
  size_t k = 0, i;
  const int ms = secs * 1000;
  s = WinHttpOpen(L"noqtis", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (s == NULL)
    return 0;
  WinHttpSetTimeouts(s, ms, ms, ms, ms);
  c = WinHttpConnect(s, L"github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
  if (c != NULL)
    r = WinHttpOpenRequest(c, L"HEAD", L"/rootcoder007/noqtis/releases/latest",
                           NULL, WINHTTP_NO_REFERER,
                           WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
  if (r != NULL &&
      WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &nored,
                       sizeof nored) &&
      WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                         WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
      WinHttpReceiveResponse(r, NULL) &&
      WinHttpQueryHeaders(r, WINHTTP_QUERY_LOCATION,
                          WINHTTP_HEADER_NAME_BY_INDEX, w, &n,
                          WINHTTP_NO_HEADER_INDEX)) {
    k = (size_t)n / sizeof w[0];
    if (k >= cap)
      k = 0;
    for (i = 0; i < k; i++) {
      /* an address is ASCII; anything else is not the answer looked for */
      if (w[i] < 0x21 || w[i] > 0x7e) {
        k = 0;
        break;
      }
      buf[i] = (char)w[i];
    }
  }
  if (r != NULL)
    WinHttpCloseHandle(r);
  if (c != NULL)
    WinHttpCloseHandle(c);
  WinHttpCloseHandle(s);
  buf[k] = '\0';
  return k;
}
#else
#ifndef NQNODL
/* libcurl, by the numbers of its stable interface (curl/curl.h):
 * CURLOPT_URL 10002, NOBODY 44, TIMEOUT 13, NOSIGNAL 99, USERAGENT 10018,
 * CURLINFO_REDIRECT_URL 0x100000 + 31. */
typedef void *(*askinit)(void);
typedef int (*askset)(void *, int, ...);
typedef int (*askrun)(void *);
typedef int (*askinfo)(void *, int, ...);
typedef void (*askend)(void *);

static size_t asklib(int secs, char *buf, size_t cap) {
  static const char *const names[] = {"libcurl.so.4", "libcurl-gnutls.so.4",
                                      "libcurl.4.dylib", "libcurl.so"};
  void *h = NULL, *p[5], *c;
  askinit finit;
  askset fset;
  askrun frun;
  askinfo finfo;
  askend fend;
  const char *url = NULL;
  char u[256];
  size_t i, k = 0;
  for (i = 0; h == NULL && i < sizeof names / sizeof names[0]; i++)
    h = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
  if (h == NULL)
    return 0;
  p[0] = dlsym(h, "curl_easy_init");
  p[1] = dlsym(h, "curl_easy_setopt");
  p[2] = dlsym(h, "curl_easy_perform");
  p[3] = dlsym(h, "curl_easy_getinfo");
  p[4] = dlsym(h, "curl_easy_cleanup");
  for (i = 0; i < 5; i++) {
    if (p[i] == NULL) {
      dlclose(h);
      return 0;
    }
  }
  /* an object pointer to a function pointer, as POSIX has dlsym give it */
  memcpy(&finit, &p[0], sizeof finit);
  memcpy(&fset, &p[1], sizeof fset);
  memcpy(&frun, &p[2], sizeof frun);
  memcpy(&finfo, &p[3], sizeof finfo);
  memcpy(&fend, &p[4], sizeof fend);
  c = finit();
  if (c == NULL) {
    dlclose(h);
    return 0;
  }
  snprintf(u, sizeof u, "%slatest", relurl());
  fset(c, 10002, u);
  fset(c, 44, 1L);
  fset(c, 13, (long)secs);
  fset(c, 99, 1L);
  fset(c, 10018, "noqtis");
  if (frun(c) == 0 && finfo(c, 0x100000 + 31, &url) == 0 && url != NULL) {
    k = strlen(url);
    if (k >= cap)
      k = 0;
    memcpy(buf, url, k);
  }
  fend(c);
  /* the library stays loaded: the program is about to end, and unloading
   * a TLS library is not safe everywhere */
  buf[k] = '\0';
  return k;
}
#endif

static size_t asknet(int secs, char *buf, size_t cap) {
  char cmd[256];
  size_t n = 0;
  FILE *f;
#ifndef NQNODL
  /* not in a statically linked program, which cannot load a library */
  n = asklib(secs, buf, cap);
  if (n > 0)
    return n;
#endif
  /* the curl program; the command is a constant but for the seconds (and
   * the test's address, which has no quote) */
  snprintf(cmd, sizeof cmd,
           "curl -fsS -m %d -o /dev/null -w \"%%{redirect_url}\" "
           "'%slatest' 2>/dev/null",
           secs, relurl());
  f = popen(cmd, "r");
  if (f == NULL)
    return 0;
  n = fread(buf, 1, cap - 1, f);
  pclose(f);
  buf[n] = '\0';
  return n;
}
#endif

/* The version of the latest release in v (NCVMAX + 1 bytes), or "" when
 * it cannot be had: no network within secs seconds, nothing to ask with,
 * an answer of another form. */
static void latest(int secs, char *v) {
  char buf[160], pre[160];
  size_t n = asknet(secs, buf, sizeof buf), k, i;
  snprintf(pre, sizeof pre, "%stag/v", relurl());
  k = strlen(pre);
  v[0] = '\0';
  if (n <= k || n - k > NCVMAX || memcmp(buf, pre, k) != 0)
    return;
  for (i = k; i < n; i++) {
    if ((buf[i] < '0' || buf[i] > '9') && buf[i] != '.')
      return;
  }
  memcpy(v, buf + k, n - k);
  v[n - k] = '\0';
}

int ncupdnow(void) {
  char v[NCVMAX + 1];
  latest(10, v);
  if (v[0] == '\0') {
    ncmsg("version", "the latest release could not be asked for (no "
                     "network, or nothing to ask with)");
    return NCBAD;
  }
  if (later(v, nqver()))
    printf("noqtis %s is available (this is %s): " NCREL "latest\n", v,
           nqver());
  else
    printf("noqtis %s is up to date\n", nqver());
  return NCOK;
}

/* `noqtis update`: the newest release, put where this copy is and the way
 * this copy came. A copy that a package manager owns (Homebrew, a system
 * package, Nix, Snap, winget, Scoop) is left to that manager: brew is run,
 * the others are named. A copy that install.sh or install.ps1 put in
 * PREFIX/bin is replaced by that release's own installer, taken from GitHub
 * or, when GitHub cannot be reached, from the copy kept at
 * noqtis.dev/rel. The installer runs only once it matches the
 * release's SHA256SUMS, and on Unix once SHA256SUMS matches its SSH
 * signature; the installer then checks the archive the same way. */
#define NCSIGNER "noqtis ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITExiNM+YezpSqyif5ZOhFb+abk4iy7CadyZnUMLRMj"
/* The release's post-quantum public keys (packaging/release-keys.asc,
 * built in by CMake): when there are any, a release's SHA256SUMS.asc
 * must carry good signatures of both, checked with this very program
 * (noqtis gpgv --signatures 2), before anything is installed. */
#include "relkeys.h"

/* the keys as text (a new string), or NULL when none are built in; in a
 * build with NQTEST (tests/cli/upd.sh), NQTESTRELKEYS names a file of the
 * test's own keys instead */
static char *relkeys(void) {
  char *k = NULL;
  size_t n = NCRELKN;
  const unsigned char *b = ncrelk;
#ifdef NQTEST
  const char *e = getenv("NQTESTRELKEYS");
  uint8_t *fb = NULL;
  size_t fn = 0;
  if (e != NULL) {
    if (ncrdx(e, 0, (size_t)1 << 20, &fb, &fn) != NQOK) return NULL;
    k = (char *)malloc(fn + 1);
    if (k != NULL) {
      memcpy(k, fb, fn);
      k[fn] = '\0';
    }
    free(fb);
    return k;
  }
#endif
  if (n == 0) return NULL;
  k = (char *)malloc(n + 1);
  if (k == NULL) return NULL;
  memcpy(k, b, n);
  k[n] = '\0';
  return k;
}
#define NCMIRROR "https://noqtis.dev/rel"
#define NCPATH 4096

#ifndef _WIN32
/* the mirror's address, NCMIRROR; NQTESTMIR in a build with NQTEST */
static const char *mirurl(void) {
#ifdef NQTEST
  const char *e = getenv("NQTESTMIR");
  if (e != NULL)
    return e;
#endif
  return NCMIRROR;
}
#endif

/* The coverage build only: a process that execs another writes no
 * counters, so they are written before, and set to zero for the rest of
 * a process whose exec failed. */
#ifdef NQCOV
void __gcov_dump(void);
void __gcov_reset(void);
#define COVOUT() __gcov_dump()
#define COVBACK() __gcov_reset()
#else
#define COVOUT() ((void)0)
#define COVBACK() ((void)0)
#endif

/* the path of this program in p (NCPATH bytes); 0 when it cannot be had */
static int selfpath(char *p) {
#ifdef NQTEST
  /* NQTESTEXE: where the test says this copy is ("" for nowhere) */
  const char *t = getenv("NQTESTEXE");
  if (t != NULL) {
    if (*t == '\0' || strlen(t) >= NCPATH)
      return 0;
    ncscpy(p, NCPATH, t);
    return 1;
  }
#endif
  return ncexe(p, NCPATH);
}

#ifdef _WIN32
/* PowerShell's -EncodedCommand: base64 of s in UTF-16LE, in a new buffer */
static char *b64u16(const char *s) {
  static const char a[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t n = strlen(s) * 2, i, k = 0;
  unsigned char *u = malloc(n + 1);
  char *o = malloc(n / 3 * 4 + 8);
  if (u == NULL || o == NULL) {
    free(u);
    free(o);
    return NULL;
  }
  for (i = 0; s[i] != '\0'; i++) {
    u[2 * i] = (unsigned char)s[i];
    u[2 * i + 1] = 0;
  }
  for (i = 0; i < n; i += 3) {
    unsigned v = ((unsigned)u[i] << 16) |
                 (i + 1 < n ? (unsigned)u[i + 1] << 8 : 0u) |
                 (i + 2 < n ? (unsigned)u[i + 2] : 0u);
    o[k++] = a[(v >> 18) & 63];
    o[k++] = a[(v >> 12) & 63];
    o[k++] = i + 1 < n ? a[(v >> 6) & 63] : '=';
    o[k++] = i + 2 < n ? a[v & 63] : '=';
  }
  o[k] = '\0';
  free(u);
  return o;
}
#endif

/* the release key, as an allowed-signers line: the one built in; in a
 * build with NQTEST (tests/cli/upd.sh) NOQTIS_SSHKEY may name another.
 * A release build never takes it from the environment, which would let
 * whatever set the environment choose who may sign an update. */
#ifndef _WIN32 /* the Windows update checks its key in install.ps1 */
static const char *signer(void) {
#ifdef NQTEST
  const char *e = getenv("NOQTIS_SSHKEY");
  if (e != NULL && *e != '\0')
    return e;
#endif
  return NCSIGNER;
}
#endif

int ncupdself(int insec) {
  char v[NCVMAX + 1], exe[NCPATH], prefix[NCPATH];
  char *e, *f;
  if (insec) {
#ifndef _WIN32
    /* never for root or a set-ID run: what installs as root is checked */
    if (geteuid() == 0 || getuid() != geteuid() || getgid() != getegid()) {
      ncmsg("update", "--insecure is refused when run as root or set-ID");
      return NCBAD;
    }
#endif
    fprintf(stderr, "noqtis: WARNING: --insecure: who signed the release "
            "is NOT checked; anyone who can answer for GitHub or the "
            "mirror can install a program in place of this one\n");
  }
  latest(10, v);
  if (v[0] != '\0' && !later(v, nqver())) {
    printf("noqtis %s is up to date\n", nqver());
    return NCOK;
  }
  if (!selfpath(exe)) {
    ncmsg("update", "cannot tell where this program is, so it cannot be replaced");
    return NCBAD;
  }
  if (strstr(exe, "/Cellar/") || strstr(exe, "/homebrew/") || strstr(exe, "/linuxbrew/")) {
    fprintf(stderr, "noqtis: installed by Homebrew; running brew upgrade noqtis\n");
#ifndef _WIN32
    COVOUT();
    execlp("brew", "brew", "upgrade", "noqtis", (char *)NULL);
    COVBACK();
#endif
    ncmsg("update", "brew could not be run; run brew upgrade noqtis yourself");
    return NCBAD;
  }
  if ((strncmp(exe, "/usr/", 5) == 0 && strncmp(exe, "/usr/local/", 11) != 0) ||
      strncmp(exe, "/nix/", 5) == 0 || strncmp(exe, "/snap/", 6) == 0) {
    ncmsg("update", "this copy (%s) belongs to a package manager (apt, dnf, zypper, pacman, apk, Nix, Snap, ...); update it with that", exe);
    return NCBAD;
  }
  if (strstr(exe, "\\WinGet\\")) {
    ncmsg("update", "installed by winget; run winget upgrade noqtis");
    return NCBAD;
  }
  if (strstr(exe, "\\scoop\\")) {
    ncmsg("update", "installed by Scoop; run scoop update noqtis");
    return NCBAD;
  }
  /* PREFIX/bin/noqtis, as the installers lay it out */
  ncscpy(prefix, sizeof prefix, exe);
  e = strrchr(prefix, '/');
  if (strrchr(prefix, '\\') > e) e = strrchr(prefix, '\\');
  if (e != NULL) *e = '\0';
  f = strrchr(prefix, '/');
  if (strrchr(prefix, '\\') > f) f = strrchr(prefix, '\\');
  if (e == NULL || f == NULL || strcmp(f + 1, "bin") != 0) {
    ncmsg("update", "this copy (%s) is not in a PREFIX/bin that an installer made; update it the way it was installed", exe);
    return NCBAD;
  }
  *f = '\0';
  if (v[0] != '\0')
    fprintf(stderr, "noqtis: %s -> %s\n", nqver(), v);
#ifdef _WIN32
  {
    /* A running program cannot be overwritten but can be renamed: the old
     * one steps aside for the installer and goes back if the installer
     * fails. */
    static const char ps[] =
        "$ErrorActionPreference='Stop';$t=Join-Path $env:TEMP ('noqtis-upd-'+[guid]::NewGuid());"
        "New-Item -ItemType Directory $t|Out-Null;$base=$null;"
        "foreach($b in 'https://github.com/rootcoder007/noqtis/releases','" NCMIRROR "'){"
        "try{Invoke-WebRequest -UseBasicParsing \"$b/latest/download/SHA256SUMS\" -OutFile \"$t\\S\";"
        "Invoke-WebRequest -UseBasicParsing \"$b/latest/download/install.ps1\" -OutFile \"$t\\i.ps1\";$base=$b;break}"
        "catch{Write-Host \"noqtis: $b did not answer; trying the next source\"}};"
        "if(-not $base){throw 'neither GitHub nor noqtis.dev could be reached'};"
        "$w=Get-Content \"$t\\S\"|ForEach-Object{$p=$_ -split '\\s+';if($p[1] -eq 'install.ps1' -or $p[1] -eq '*install.ps1'){$p[0]}}|Select-Object -First 1;"
        "if($w -ne (Get-FileHash \"$t\\i.ps1\" -Algorithm SHA256).Hash.ToLower()){throw 'install.ps1 does not match SHA256SUMS; nothing was changed'};"
        "if($env:NQUPDKEYS -and $env:NQUPDINSEC -ne '1'){"
        "try{Invoke-WebRequest -UseBasicParsing \"$base/latest/download/SHA256SUMS.asc\" -OutFile \"$t\\S.asc\"}"
        "catch{throw 'the release has no post-quantum signature (SHA256SUMS.asc); nothing was changed'};"
        "& $env:NQUPDEXE gpgv --signatures 2 --keyring $env:NQUPDKEYS \"$t\\S.asc\" \"$t\\S\"|Out-Null;"
        "if($LASTEXITCODE -ne 0){throw 'the post-quantum signatures of SHA256SUMS do not verify; nothing was changed'}};"
        "$env:NOQTIS_BASE=$base;& powershell -NoProfile -ExecutionPolicy Bypass -File \"$t\\i.ps1\";exit $LASTEXITCODE";
    char old[NCPATH + 8], kpath[NCPATH + 24], *enc;
    intptr_t rc;
    if (strlen(exe) + 5 >= sizeof old) {
      ncmsg("update", "the path of this program is too long");
      return NCBAD;
    }
    sprintf(old, "%s.old", exe);
    DeleteFileA(old);
    if (!MoveFileExA(exe, old, MOVEFILE_REPLACE_EXISTING)) {
      ncmsg("update", "cannot move %s aside to replace it", exe);
      return NCBAD;
    }
    enc = b64u16(ps);
    /* what the installer is told comes from the command line, never
     * from the environment this program was given */
    if (enc == NULL || _putenv_s("NOQTIS_PREFIX", prefix) != 0 ||
        _putenv_s("NQUPDINSEC", insec ? "1" : "") != 0 ||
        _putenv_s("NOQTIS_VERIFY", insec ? "0" : "") != 0 ||
        _putenv_s("NOQTIS_SSHKEY", "") != 0) {
      free(enc);
      MoveFileExA(old, exe, MOVEFILE_REPLACE_EXISTING);
      ncmsg("update", "out of memory");
      return NCBAD;
    }
    /* the post-quantum keys in a file for the check, by the copy moved
     * aside (it is the running one's bytes) */
    kpath[0] = '\0';
    {
      char *rk = relkeys();
      if (rk != NULL) {
        snprintf(kpath, sizeof kpath, "%s.relkeys.asc", old);
        if (ncwr(kpath, (const uint8_t *)rk, strlen(rk), 1, 0) != NQOK ||
            _putenv_s("NQUPDKEYS", kpath) != 0 ||
            _putenv_s("NQUPDEXE", old) != 0) {
          free(rk);
          free(enc);
          MoveFileExA(old, exe, MOVEFILE_REPLACE_EXISTING);
          ncmsg("update", "cannot write the release keys beside %s", exe);
          return NCBAD;
        }
        free(rk);
      }
    }
    {
      /* powershell.exe by its full path in System32: a bare name is looked
       * for in the current folder first, where anyone could have put one */
      char pw[MAX_PATH + 64];
      UINT sl = GetSystemDirectoryA(pw, MAX_PATH);
      if (sl == 0 || sl >= MAX_PATH) {
        /* a failed run: what follows puts the program moved aside back */
        ncmsg("update", "cannot find the Windows system folder");
        rc = -1;
      } else {
        ncscat(pw, sizeof pw, "\\WindowsPowerShell\\v1.0\\powershell.exe");
        rc = _spawnl(_P_WAIT, pw, "powershell.exe", "-NoProfile",
                     "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc,
                     (char *)NULL);
      }
    }
    free(enc);
    if (kpath[0] != '\0')
      DeleteFileA(kpath);
    if (rc != 0) {
      MoveFileExA(old, exe, MOVEFILE_REPLACE_EXISTING);
      ncmsg("update", "the update did not finish; this copy was put back");
      return NCBAD;
    }
    return NCOK;
  }
#else
  {
    static const char sh[] =
        "set -eu\n"
        "t=$(mktemp -d); trap 'rm -rf \"$t\"' EXIT\n"
        "base=\n"
        "for b in \"${4%/}\" \"$5\"; do\n"
        "  if curl -fsSL --connect-timeout 15 -o \"$t/S\" \"$b/latest/download/SHA256SUMS\" &&\n"
        "     curl -fsSL --connect-timeout 15 -o \"$t/S.sig\" \"$b/latest/download/SHA256SUMS.sig\" &&\n"
        "     curl -fsSL --connect-timeout 15 -o \"$t/i.sh\" \"$b/latest/download/install.sh\"; then base=$b; break; fi\n"
        "  echo \"noqtis: $b did not answer; trying the next source\" >&2\n"
        "done\n"
        "[ -n \"$base\" ] || { echo 'noqtis: neither GitHub nor noqtis.dev could be reached' >&2; exit 1; }\n"
        "if [ \"$8\" != 0 ]; then\n"
        "  if [ -n \"$6\" ]; then\n"
        "    curl -fsSL --connect-timeout 15 -o \"$t/S.asc\" \"$base/latest/download/SHA256SUMS.asc\" ||\n"
        "      { echo 'noqtis: the release has no post-quantum signature (SHA256SUMS.asc); nothing was changed' >&2; exit 1; }\n"
        "    printf '%s' \"$6\" > \"$t/k.asc\"\n"
        "    \"$7\" gpgv --signatures 2 --keyring \"$t/k.asc\" \"$t/S.asc\" \"$t/S\" >/dev/null 2>&1 ||\n"
        "      { echo 'noqtis: the post-quantum signatures of SHA256SUMS do not verify; nothing was changed' >&2; exit 1; }\n"
        "  fi\n"
        "  if command -v ssh-keygen >/dev/null 2>&1; then\n"
        "    printf '%s\\n' \"$2\" > \"$t/a\"\n"
        "    ssh-keygen -Y verify -f \"$t/a\" -I noqtis -n file -s \"$t/S.sig\" < \"$t/S\" >/dev/null 2>&1 ||\n"
        "      { echo 'noqtis: the signature of SHA256SUMS does not verify; nothing was changed' >&2; exit 1; }\n"
        "  elif [ -z \"$6\" ]; then\n"
        "    echo 'noqtis: ssh-keygen (OpenSSH) is needed to check who signed the release; install it, or run noqtis update --insecure' >&2; exit 1\n"
        "  fi\n"
        "fi\n"
        "w=$(awk '$2==\"install.sh\"||$2==\"*install.sh\"{print $1}' \"$t/S\")\n"
        "# sha256sum (GNU), shasum (macOS), sha256 (the BSDs), openssl\n"
        "f=$t/i.sh\n"
        "g=$( (sha256sum \"$f\" || shasum -a 256 \"$f\" || sha256 -q \"$f\" || openssl dgst -sha256 -r \"$f\") 2>/dev/null | cut -d' ' -f1)\n"
        "[ -n \"$w\" ] && [ \"$w\" = \"$g\" ] || { echo 'noqtis: install.sh does not match SHA256SUMS; nothing was changed' >&2; exit 1; }\n"
      "# the release SHA256SUMS names; never one older than this copy\n"
      "nv=$(sed -n 's/^[0-9a-f]* [ *]noqtis-\\([0-9][0-9.]*[0-9]\\)-.*/\\1/p' \"$t/S\" | head -n 1)\n"
      "if [ -n \"$nv\" ] && ! awk -v a=\"$nv\" -v b=\"$3\" 'BEGIN{n=split(a,x,\".\");m=split(b,y,\".\");for(i=1;i<=(n>m?n:m);i++){if(x[i]+0>y[i]+0)exit 0;if(x[i]+0<y[i]+0)exit 1};exit 1}'; then\n"
      "  echo \"noqtis $3 is up to date (the newest release found is $nv)\" >&2; exit 0\n"
      "fi\n"
        "# the installer checks the archive itself: with the key and the\n"
        "# choice this program made, not what its environment said\n"
        "unset NOQTIS_VERIFY NOQTIS_SSHKEY\n"
        "[ \"$8\" != 0 ] || export NOQTIS_VERIFY=0\n"
        "[ -z \"$9\" ] || export NOQTIS_SSHKEY=\"$9\"\n"
        "NOQTIS_BASE=$base sh \"$t/i.sh\" --prefix \"$1\"\n";
    const char *gh = relurl(), *mir = mirurl();
    char *rk = relkeys(), me[NCPATH];
    /* the program that checks the post-quantum signatures: this one, where
     * it really is (exe may be where a test says it is) */
    if (rk != NULL && !ncexe(me, NCPATH)) {
      free(rk);
      ncmsg("update", "cannot tell where this program is, to check the release's post-quantum signatures");
      return NCBAD;
    }
    COVOUT();
    execl("/bin/sh", "sh", "-c", sh, "sh", prefix, signer(), nqver(), gh,
          mir, rk != NULL ? rk : "", rk != NULL ? me : "", insec ? "0" : "1",
          strcmp(signer(), NCSIGNER) != 0 ? signer() : "", (char *)NULL);
    COVBACK();
    free(rk);
    ncmsg("update", "/bin/sh could not be run");
    return NCBAD;
  }
#endif
}
#else
int ncupdself(int insec) {
  (void)insec;
  ncmsg("update", "this build cannot update itself");
  return NCBAD;
}

int ncupdnow(void) {
  ncmsg("version", "this build cannot ask for the latest release");
  return NCBAD;
}
#endif
