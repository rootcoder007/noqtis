/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The environment snapshot, noqtis-env-1 (noqtis-env(5)): what machine a
 * capsule's files were made on, so that a reader can see it and compare
 * it with their own. On Linux it reads files: the host from
 * /proc/sys/kernel and os-release, packages from the dpkg and pacman
 * databases, sysctls from /proc/sys, listening sockets from /proc/net and
 * mounts from /proc/mounts; only rpm packages and systemd units come from
 * a program (rpm, systemctl), and only when no root folder is given.
 * On Windows the installed programs come from the registry's Uninstall
 * keys. Elsewhere it records what is portable (the system, its version,
 * the machine) and says in notes what it left out.
 * Nothing private unless asked: environment variables by name only, the
 * host name, units and listening sockets only with their flag, files as
 * their SHA-256 and size, never their bytes. With nqd/fs.c, the only
 * platform code of nqd. */
#ifndef _WIN32
#if defined(__linux__)
#define _GNU_SOURCE /* syscall(), for openat2 */
#endif
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE /* sysctlbyname */
#endif
#endif

#include "int.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h> /* close, read: WASI too */
#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif
#if !defined(__wasi__)
#include <sys/utsname.h>
#include <unistd.h>
#endif
#if defined(__APPLE__)
#include <sys/sysctl.h>
#include <sys/types.h>
#endif
#endif

/* programs are run only where there is a shell to run them */
#if !defined(_WIN32) && !defined(__wasi__)
#define QDRUN 1
#endif

/* the parts a config may skip, in the order they are collected */
enum {
  SPKG = 1, SSYS = 2, SCFG = 4, SENV = 8, SUNIT = 16, SNET = 32, SMNT = 64
};
static const char *const secn[] = {"packages", "sysctls", "configs", "env",
                                   "units", "listeners", "mounts"};
#define NSEC (sizeof secn / sizeof secn[0])

#define QDENVLIST 256 /* paths, or names, a config lists */

typedef struct {
  djs *t;            /* the config read, or one made (nqdenvlike) */
  const djs *paths;  /* config_paths, or NULL */
  const djs *keys;   /* env_keys, or NULL */
  unsigned skip;
} ecfg;

typedef struct {
  char root[4096]; /* "" for the system itself */
  int rfd;         /* root, open (POSIX); -1 for the system itself, or
                    * for a root that could not be opened */
  djs *notes;
  int err; /* NQEMEM once a value could not be made */
  int bad; /* text that was not UTF-8, left out */
} ectx;

static void rclose(ectx *e) {
#ifndef _WIN32
  if (e->rfd >= 0)
    close(e->rfd);
#endif
  e->rfd = -1;
}

/* ---- building ---- */

static void put(ectx *e, djs *o, const char *k, djs *v) {
  if (v == NULL || qdjset(o, k, v) != NQOK)
    e->err = NQEMEM;
}

static void add(ectx *e, djs *a, djs *v) {
  if (v == NULL || qdjadd(a, v) != NQOK)
    e->err = NQEMEM;
}

/* a string member, when s is UTF-8 (counted and left out otherwise) */
static void sput(ectx *e, djs *o, const char *k, const char *s) {
  if (!qdutf8(s, strlen(s)) || !qdutf8(k, strlen(k))) {
    e->bad++;
    return;
  }
  put(e, o, k, qdjstr(s));
}

static void note(ectx *e, const char *fmt, ...) QDFMT(2, 3);
static void note(ectx *e, const char *fmt, ...) {
  char b[600];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
  if (qdutf8(b, strlen(b)))
    add(e, e->notes, qdjstr(b));
}

/* ---- files of the system, or of the root folder ----
 *
 * A path is the system's (/etc/os-release); with a root folder it is
 * looked up inside that folder and never leaves it: on Linux openat2
 * resolves it with RESOLVE_IN_ROOT (an absolute link, or "..", stays in
 * the root, as it would in a chroot); elsewhere, or where openat2 is
 * refused, one component at a time from the root with O_NOFOLLOW, and a
 * link on the way is not followed at all. Only a regular file is read,
 * opened with O_NONBLOCK so a FIFO put there never holds the snapshot. */
#ifdef _WIN32
/* root + p into out; 0 when it does not fit */
static int at(const ectx *e, const char *p, char *out, size_t cap) {
  int k = snprintf(out, cap, "%s%s", e->root, p);
  return k > 0 && (size_t)k < cap;
}

static int rd(const ectx *e, const char *p, size_t max, char **b,
              size_t *n) {
  char path[4200];
  *b = NULL;
  *n = 0;
  return at(e, p, path, sizeof path) ? qdread(path, max, b, n) : NQEIO;
}
#else
static int ropen(const ectx *e, const char *p, int fl) {
  char nm[256];
  const char *x;
  int fd, nfd;
  fl |= O_CLOEXEC;
  if (e->root[0] == '\0')
    return open(p, fl);
  /* a root that could not be opened: nothing under it is read, and
   * never the system's file in its place */
  if (e->rfd < 0) {
    errno = ENOENT;
    return -1;
  }
  while (*p == '/')
    p++;
  if (*p == '\0')
    p = ".";
#if defined(__linux__) && defined(SYS_openat2)
  {
    struct {
      uint64_t flags, mode, resolve;
    } h;
    memset(&h, 0, sizeof h);
    h.flags = (uint64_t)(unsigned)fl;
    h.resolve = 0x10 | 0x02; /* RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS */
    fd = (int)syscall(SYS_openat2, e->rfd, p, &h, sizeof h);
    /* ENOSYS before Linux 5.6, EPERM under a filter that refuses it */
    if (fd >= 0 || (errno != ENOSYS && errno != EPERM))
      return fd;
  }
#endif
  /* the root again, as a new descriptor: openat of "." (WASI has no
   * F_DUPFD_CLOEXEC) */
  fd = openat(e->rfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  while (fd >= 0) {
    size_t k;
    int last;
    while (*p == '/')
      p++;
    x = strchr(p, '/');
    k = x != NULL ? (size_t)(x - p) : strlen(p);
    last = x == NULL || x[strspn(x, "/")] == '\0';
    if (k == 0 || k >= sizeof nm || (k == 2 && p[0] == '.' && p[1] == '.')) {
      close(fd);
      errno = EACCES;
      return -1;
    }
    memcpy(nm, p, k);
    nm[k] = '\0';
    nfd = openat(fd, nm, last ? fl | O_NOFOLLOW
                              : O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
                                    O_CLOEXEC);
    close(fd);
    if (last)
      return nfd;
    fd = nfd;
    p += k;
  }
  return -1;
}

/* the regular file p, open; -1 otherwise (sz: its size) */
static int rreg(const ectx *e, const char *p, uint64_t *sz) {
  struct stat st;
  int fd = ropen(e, p, O_RDONLY | O_NONBLOCK);
  if (fd < 0)
    return -1;
  /* O_NONBLOCK stays: reading a regular file never waits */
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return -1;
  }
  *sz = (uint64_t)st.st_size;
  return fd;
}

static FILE *rfile(const ectx *e, const char *p, uint64_t *sz) {
  int fd = rreg(e, p, sz);
  FILE *f = fd >= 0 ? fdopen(fd, "rb") : NULL;
  if (fd >= 0 && f == NULL)
    close(fd);
  return f;
}

static int rd(const ectx *e, const char *p, size_t max, char **b,
              size_t *n) {
  uint64_t sz;
  FILE *f = rfile(e, p, &sz);
  *b = NULL;
  *n = 0;
  return f != NULL ? qdreadf(f, max, b, n) : NQEIO;
}

static DIR *rdir(const ectx *e, const char *p) {
  int fd = ropen(e, p, O_RDONLY | O_DIRECTORY);
  DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
  if (fd >= 0 && d == NULL)
    close(fd);
  return d;
}
#endif

/* the first line of a small file, trailing space cut; 0 if unread */
static int line1(const ectx *e, const char *p, char *out, size_t cap) {
  char *b = NULL;
  size_t n = 0, i;
  out[0] = '\0';
  if (rd(e, p, 65536, &b, &n) != NQOK)
    return 0;
  for (i = 0; i < n && b[i] != '\n' && i + 1 < cap; i++)
    out[i] = b[i];
  while (i > 0 && (out[i - 1] == ' ' || out[i - 1] == '\r' ||
                   out[i - 1] == '\t'))
    i--;
  out[i] = '\0';
  qdfree(b, n + 1);
  return 1;
}

static void lower(char *s) {
  for (; *s; s++)
    if (*s >= 'A' && *s <= 'Z')
      *s = (char)(*s - 'A' + 'a');
}

/* the noqtis build's own machine, when the system does not say */
static const char *barch(void) {
#if defined(__x86_64__) || defined(_M_X64)
  return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
  return "aarch64";
#elif defined(__i386__) || defined(_M_IX86)
  return "i686";
#elif defined(__arm__)
  return "arm";
#elif defined(__s390x__)
  return "s390x";
#elif defined(__riscv)
  return "riscv";
#elif defined(__powerpc64__)
  return "ppc64";
#elif defined(__wasm__)
  return "wasm32";
#else
  return "other";
#endif
}

static const char *ccname(char *b, size_t cap) {
#if defined(__clang__)
  snprintf(b, cap, "clang %s", __clang_version__);
#elif defined(__GNUC__)
  snprintf(b, cap, "gcc %s", __VERSION__);
#elif defined(_MSC_VER)
  snprintf(b, cap, "msvc %d", (int)_MSC_VER);
#else
  snprintf(b, cap, "unknown");
#endif
  return b;
}

/* ---- host ---- */

/* os-release (os-release(5)): KEY=value lines, value maybe quoted */
static void osrel(ectx *e, djs *h, int onlx) {
  static const char *const want[][2] = {{"ID", "os_id"},
                                        {"VERSION_ID", "os_version"},
                                        {"PRETTY_NAME", "os_pretty"},
                                        {"NAME", "os_name"},
                                        {"ID_LIKE", "os_id_like"}};
  char *b = NULL, *p, *nl;
  size_t n = 0, i;
  if (rd(e, "/etc/os-release", 65536, &b, &n) != NQOK) {
    if (rd(e, "/usr/lib/os-release", 65536, &b, &n) != NQOK) {
      if (onlx)
        note(e, "host: no os-release file");
      return;
    }
  }
  for (p = b; p < b + n; p = nl + 1) {
    char *eq, *v, *w;
    if ((nl = memchr(p, '\n', (size_t)(b + n - p))) == NULL)
      nl = b + n;
    *nl = '\0';
    if ((eq = strchr(p, '=')) == NULL || *p == '#')
      continue;
    *eq = '\0';
    v = eq + 1;
    /* unquote: "..." with \", \\, \$, \` escapes, or '...' */
    if (*v == '"' || *v == '\'') {
      char q = *v++;
      for (w = v; *v && *v != q; v++) {
        if (q == '"' && *v == '\\' && v[1] != '\0' &&
            strchr("\"\\$`", v[1]) != NULL)
          v++;
        *w++ = *v;
      }
      *w = '\0';
      v = eq + 2;
    }
    for (i = 0; i < sizeof want / sizeof want[0]; i++) {
      if (strcmp(p, want[i][0]) != 0)
        continue;
      if (i == 0)
        lower(v);
      if (i < 4) {
        sput(e, h, want[i][1], v);
      } else {
        djs *a = qdjnew(DJARR);
        char *s = v, *t;
        lower(v);
        put(e, h, want[i][1], a);
        if (a == NULL)
          break;
        while (*s) {
          while (*s == ' ' || *s == '\t')
            s++;
          for (t = s; *t && *t != ' ' && *t != '\t'; t++)
            ;
          if (t > s) {
            if (qdutf8(s, (size_t)(t - s)))
              add(e, a, qdjstrn(s, (size_t)(t - s)));
            else
              e->bad++;
          }
          s = t;
        }
      }
    }
  }
  qdfree(b, n + 1);
}

#ifdef _WIN32
typedef LONG(WINAPI *rtlgv)(OSVERSIONINFOW *);
/* the version Windows reports to itself (GetVersionEx lies to programs
 * without a manifest) */
static void winver(char *out, size_t cap) {
  HMODULE m = GetModuleHandleW(L"ntdll.dll");
  OSVERSIONINFOW v;
  rtlgv fn;
  out[0] = '\0';
  if (m == NULL)
    return;
  fn = (rtlgv)(void (*)(void))GetProcAddress(m, "RtlGetVersion");
  memset(&v, 0, sizeof v);
  v.dwOSVersionInfoSize = sizeof v;
  if (fn != NULL && fn(&v) == 0)
    snprintf(out, cap, "%lu.%lu.%lu", (unsigned long)v.dwMajorVersion,
             (unsigned long)v.dwMinorVersion, (unsigned long)v.dwBuildNumber);
}
#endif

/* the os name of a kernel name */
static void osof(const char *k, char *out, size_t cap) {
  static const char *const m[][2] = {{"Linux", "linux"},
                                     {"Darwin", "macos"},
                                     {"Windows_NT", "windows"}};
  size_t i;
  for (i = 0; i < sizeof m / sizeof m[0]; i++)
    if (strcmp(k, m[i][0]) == 0) {
      snprintf(out, cap, "%s", m[i][1]);
      return;
    }
  snprintf(out, cap, "%s", k);
  lower(out);
}

/* 1 when the root holds a Linux /proc (the files the rest reads) */
static int host(ectx *e, djs *h, unsigned flags) {
  char k[256], r[256], m[256], hn[256], os[256] = "";
  int lx = line1(e, "/proc/sys/kernel/ostype", k, sizeof k) && k[0] != '\0';
  r[0] = m[0] = hn[0] = '\0';
  if (lx) {
    (void)line1(e, "/proc/sys/kernel/osrelease", r, sizeof r);
    (void)line1(e, "/proc/sys/kernel/arch", m, sizeof m);
    if (flags & NQDENVHOST)
      (void)line1(e, "/proc/sys/kernel/hostname", hn, sizeof hn);
  }
#if defined(_WIN32)
  else if (e->root[0] == '\0') {
    DWORD hl = (DWORD)sizeof hn;
    snprintf(k, sizeof k, "Windows_NT");
    winver(r, sizeof r);
    if ((flags & NQDENVHOST) && !GetComputerNameA(hn, &hl))
      hn[0] = '\0';
  }
#elif !defined(__wasi__)
  else if (e->root[0] == '\0') {
    struct utsname u;
    if (uname(&u) == 0) {
      snprintf(k, sizeof k, "%s", u.sysname);
      snprintf(r, sizeof r, "%s", u.release);
      snprintf(m, sizeof m, "%s", u.machine);
    }
    if ((flags & NQDENVHOST) && gethostname(hn, sizeof hn - 1) != 0)
      hn[0] = '\0';
    hn[sizeof hn - 1] = '\0';
  }
#endif
  if (k[0] == '\0') {
    note(e, "host: the system's name could not be read");
    put(e, h, "os", qdjstr("unknown"));
  } else {
    osof(k, os, sizeof os);
    sput(e, h, "os", os);
    sput(e, h, "kernel", k);
  }
  if (r[0] != '\0')
    sput(e, h, "kernel_release", r);
  if (m[0] == '\0') {
    snprintf(m, sizeof m, "%s", barch());
    note(e, "host: arch is the one noqtis was built for");
  }
  sput(e, h, "arch", m);
  if (flags & NQDENVHOST) {
    if (hn[0] != '\0')
      sput(e, h, "hostname", hn);
    else
      note(e, "host: the host name could not be read");
  }
  osrel(e, h, lx);
  if (qdjget(h, "os_id") == NULL && !lx) {
    char v[256] = "", p[600];
#if defined(__APPLE__)
    size_t vl = sizeof v - 1;
    if (e->root[0] == '\0' &&
        sysctlbyname("kern.osproductversion", v, &vl, NULL, 0) != 0)
      v[0] = '\0';
    v[sizeof v - 1] = '\0';
#else
    snprintf(v, sizeof v, "%s", r);
#endif
    if (k[0] != '\0') {
      sput(e, h, "os_id", os);
      if (v[0] != '\0') {
        sput(e, h, "os_version", v);
        snprintf(p, sizeof p, "%s %s",
                 strcmp(os, "macos") == 0     ? "macOS"
                 : strcmp(os, "windows") == 0 ? "Windows"
                                              : k,
                 v);
        sput(e, h, "os_pretty", p);
      }
    }
  }
  return lx;
}

/* ---- packages ---- */

static void pkadd(ectx *e, djs *a, const char *name, const char *ver,
                  const char *arch, const char *from) {
  djs *o;
  if (name[0] == '\0' || ver[0] == '\0')
    return;
  if (!qdutf8(name, strlen(name)) || !qdutf8(ver, strlen(ver)) ||
      !qdutf8(arch, strlen(arch))) {
    e->bad++;
    return;
  }
  if ((o = qdjnew(DJOBJ)) == NULL) {
    e->err = NQEMEM;
    return;
  }
  put(e, o, "name", qdjstr(name));
  put(e, o, "version", qdjstr(ver));
  if (arch[0] != '\0')
    put(e, o, "arch", qdjstr(arch));
  put(e, o, "from", qdjstr(from));
  add(e, a, o);
}

/* a field "Name: value" of a line into out */
static void field(const char *l, const char *name, char *out, size_t cap) {
  size_t n = strlen(name);
  if (strncmp(l, name, n) == 0 && l[n] == ':') {
    l += n + 1;
    while (*l == ' ' || *l == '\t')
      l++;
    snprintf(out, cap, "%s", l);
  }
}

/* /var/lib/dpkg/status: paragraphs, those whose Status ends "installed" */
static int dpkg(ectx *e, djs *a) {
  char *b = NULL, *p, *nl = NULL;
  char pk[256] = "", ver[256] = "", ar[64] = "", st[128] = "";
  size_t n = 0;
  if (rd(e, "/var/lib/dpkg/status", (size_t)64 << 20, &b, &n) != NQOK)
    return 0;
  for (p = b;; p = nl + 1) {
    int end = p >= b + n;
    nl = b + n;
    if (!end && (nl = memchr(p, '\n', (size_t)(b + n - p))) == NULL)
      nl = b + n;
    if (end || p == nl) {
      size_t sl = strlen(st);
      if (sl >= 10 && strcmp(st + sl - 10, " installed") == 0)
        pkadd(e, a, pk, ver, ar, "dpkg");
      pk[0] = ver[0] = ar[0] = st[0] = '\0';
      if (end)
        break;
      continue;
    }
    *nl = '\0';
    field(p, "Package", pk, sizeof pk);
    field(p, "Version", ver, sizeof ver);
    field(p, "Architecture", ar, sizeof ar);
    field(p, "Status", st, sizeof st);
  }
  qdfree(b, n + 1);
  return 1;
}

#ifndef _WIN32
/* /var/lib/pacman/local/<name-version>/desc: %NAME%, %VERSION%, %ARCH% */
static int pacman(ectx *e, djs *a) {
  static const char path[] = "/var/lib/pacman/local";
  char d[4600];
  DIR *dp;
  struct dirent *de;
  if ((dp = rdir(e, path)) == NULL)
    return 0;
  while ((de = readdir(dp)) != NULL) {
    char *b = NULL, *p, *nl, *want = NULL;
    char nm[256] = "", ver[256] = "", ar[64] = "";
    size_t n = 0;
    if (de->d_name[0] == '.')
      continue;
    if ((size_t)snprintf(d, sizeof d, "%s/%s/desc", path, de->d_name) >=
            sizeof d ||
        rd(e, d, (size_t)1 << 20, &b, &n) != NQOK)
      continue;
    for (p = b; p < b + n; p = nl + 1) {
      if ((nl = memchr(p, '\n', (size_t)(b + n - p))) == NULL)
        nl = b + n;
      *nl = '\0';
      if (want != NULL) {
        size_t cap = want == ar ? sizeof ar : sizeof nm;
        snprintf(want, cap, "%s", p);
        want = NULL;
      } else if (strcmp(p, "%NAME%") == 0) {
        want = nm;
      } else if (strcmp(p, "%VERSION%") == 0) {
        want = ver;
      } else if (strcmp(p, "%ARCH%") == 0) {
        want = ar;
      }
    }
    qdfree(b, n + 1);
    pkadd(e, a, nm, ver, ar, "pacman");
  }
  closedir(dp);
  return 1;
}
#endif

#ifdef QDRUN
/* the lines a fixed command prints, each to fn; 0 when it did not run */
static int run(ectx *e, djs *a, const char *cmd,
               void (*fn)(ectx *, djs *, char *)) {
  char l[1024];
  int st;
  FILE *f = popen(cmd, "r");
  if (f == NULL)
    return 0;
  while (fgets(l, sizeof l, f) != NULL) {
    size_t k = strlen(l);
    if (k > 0 && l[k - 1] == '\n')
      l[--k] = '\0';
    fn(e, a, l);
  }
  st = pclose(f);
  return st == 0;
}

static void rpml(ectx *e, djs *a, char *l) {
  char *v = strchr(l, '\t'), *r;
  if (v == NULL)
    return;
  *v++ = '\0';
  if ((r = strchr(v, '\t')) != NULL)
    *r++ = '\0';
  pkadd(e, a, l, v, r != NULL && strcmp(r, "(none)") != 0 ? r : "", "rpm");
}
#endif

static int pkcmp(const void *x, const void *y) {
  const djs *a = *(const djs *const *)x, *b = *(const djs *const *)y;
  const djs *na = qdjget(a, "name"), *nb = qdjget(b, "name");
  const djs *aa = qdjget(a, "arch"), *ab = qdjget(b, "arch");
  int c = strcmp(na->s, nb->s);
  if (c != 0)
    return c;
  c = strcmp(aa != NULL ? aa->s : "", ab != NULL ? ab->s : "");
  return c != 0 ? c : strcmp(qdjget(a, "from")->s, qdjget(b, "from")->s);
}

#ifdef _WIN32
/* a REG_SZ or REG_EXPAND_SZ value of k as UTF-8 into out; 0 when absent */
static int regstr(HKEY k, const wchar_t *name, char *out, int cap) {
  wchar_t w[512];
  DWORD n = (DWORD)sizeof w;
  if (RegGetValueW(k, NULL, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ |
                   RRF_NOEXPAND, NULL, w, &n) != ERROR_SUCCESS)
    return 0;
  if (WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL) <= 0)
    return 0;
  return out[0] != '\0';
}

/* the installed programs as Windows lists them: the Uninstall keys of the
 * machine, its 64-bit and 32-bit views, and of the user; system
 * components and updates are left out, as Windows leaves them out of its
 * list. Each is name and version, from "winreg". */
static int winprogs(ectx *e, djs *a) {
  static const wchar_t un[] =
      L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
  const struct {
    HKEY h;
    REGSAM v;
  } src[] = {{HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY},
             {HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY},
             {HKEY_CURRENT_USER, 0}};
  int got = 0;
  size_t i;
  for (i = 0; i < sizeof src / sizeof src[0] && e->err == NQOK; i++) {
    HKEY k;
    DWORD j;
    if (RegOpenKeyExW(src[i].h, un, 0, KEY_READ | src[i].v, &k) !=
        ERROR_SUCCESS)
      continue;
    got = 1;
    for (j = 0; e->err == NQOK; j++) {
      wchar_t sub[256];
      DWORD sn = (DWORD)(sizeof sub / sizeof sub[0]), sc = 0;
      DWORD sz = (DWORD)sizeof sc;
      HKEY s;
      char nm[512], ver[256];
      LONG r = RegEnumKeyExW(k, j, sub, &sn, NULL, NULL, NULL, NULL);
      if (r == ERROR_NO_MORE_ITEMS)
        break;
      if (r != ERROR_SUCCESS ||
          RegOpenKeyExW(k, sub, 0, KEY_READ | src[i].v, &s) != ERROR_SUCCESS)
        continue;
      if (RegGetValueW(s, NULL, L"SystemComponent", RRF_RT_REG_DWORD, NULL,
                       &sc, &sz) != ERROR_SUCCESS)
        sc = 0;
      if (sc == 0 && !regstr(s, L"ParentKeyName", nm, (int)sizeof nm) &&
          regstr(s, L"DisplayName", nm, (int)sizeof nm) &&
          regstr(s, L"DisplayVersion", ver, (int)sizeof ver))
        pkadd(e, a, nm, ver, "", "winreg");
      RegCloseKey(s);
    }
    RegCloseKey(k);
  }
  return got;
}
#endif

/* one entry of each name, version, arch and from: the machine's two views
 * of the registry list a program twice on a 32-bit Windows */
static void pkuniq(djs *a) {
  size_t i, w = 0;
  for (i = 0; i < a->n; i++) {
    if (w > 0 && pkcmp(&a->k[w - 1], &a->k[i]) == 0 &&
        strcmp(qdjget(a->k[w - 1], "version")->s,
               qdjget(a->k[i], "version")->s) == 0) {
      qdjfree(a->k[i]);
      continue;
    }
    a->k[w++] = a->k[i];
  }
  a->n = w;
}

static void packages(ectx *e, djs *a, int lx) {
  int got = dpkg(e, a);
#ifndef _WIN32
  got |= pacman(e, a);
#else
  if (e->root[0] == '\0')
    got |= winprogs(e, a);
#endif
  {
    int rpmdb = 0;
#ifndef _WIN32
    DIR *dp;
    if ((dp = rdir(e, "/var/lib/rpm")) != NULL) {
      rpmdb = 1;
      closedir(dp);
    }
#endif
    if (rpmdb) {
#ifdef QDRUN
      if (e->root[0] == '\0' &&
          run(e, a,
              "rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n' "
              "2>/dev/null",
              rpml))
        got = 1;
      else
#endif
        note(e, "packages: an rpm database is there but was not read "
                "(it needs the rpm program, and no root folder)");
    }
  }
  if (!got)
    note(e, lx ? "packages: no dpkg, pacman or rpm database found"
               : "packages: not read on this system");
  if (a->n > 1) {
    qsort(a->k, a->n, sizeof *a->k, pkcmp);
    pkuniq(a);
  }
}

/* ---- sysctls ---- */

#ifndef _WIN32
/* sysctls left out: they change by themselves (counters, random values)
 * or name the machine or its network interfaces */
static int sysout(const char *k) {
  static const char *const pre[] = {"kernel.random.", "fs.binfmt_misc",
                                    "fs.quota."};
  static const char *const eq[] = {
      "fs.dentry-state", "fs.file-nr", "fs.inode-nr", "fs.inode-state",
      "fs.aio-nr", "kernel.ns_last_pid", "kernel.pty.nr", "kernel.hostname",
      "kernel.domainname", "kernel.perf_event_max_sample_rate",
      "net.netfilter.nf_conntrack_count"};
  const char *p;
  size_t i, d;
  for (i = 0; i < sizeof pre / sizeof pre[0]; i++)
    if (strncmp(k, pre[i], strlen(pre[i])) == 0)
      return 1;
  for (i = 0; i < sizeof eq / sizeof eq[0]; i++)
    if (strcmp(k, eq[i]) == 0)
      return 1;
  /* net.<family>.conf.<interface>... and net.<family>.neigh.<interface>,
   * but for all and default */
  if (strncmp(k, "net.", 4) != 0 || (p = strchr(k + 4, '.')) == NULL)
    return 0;
  p++;
  if (strncmp(p, "conf.", 5) == 0)
    p += 5;
  else if (strncmp(p, "neigh.", 6) == 0)
    p += 6;
  else
    return 0;
  d = strcspn(p, ".");
  return !((d == 3 && strncmp(p, "all", 3) == 0) ||
           (d == 7 && strncmp(p, "default", 7) == 0));
}
#endif

#ifndef _WIN32
/* every readable file under path; key is its name with dots */
static void sysw(ectx *e, djs *o, char *path, char *key, int depth,
                 unsigned long *unread) {
  DIR *dp;
  struct dirent *de;
  size_t pl = strlen(path), kl = strlen(key);
  if (depth > 12 || (dp = rdir(e, path)) == NULL)
    return;
  while ((de = readdir(dp)) != NULL && !e->err) {
    DIR *sub;
    char *b = NULL;
    size_t n = 0, m, dl = strlen(de->d_name);
    if (de->d_name[0] == '.' || pl + dl + 2 > 4096 || kl + dl + 2 > 4096)
      continue;
    path[pl] = '/';
    memcpy(path + pl + 1, de->d_name, dl + 1);
    if (kl > 0)
      key[kl] = '.';
    memcpy(key + kl + (kl > 0), de->d_name, dl + 1);
    if (!sysout(key)) {
      if ((sub = rdir(e, path)) != NULL) {
        closedir(sub);
        sysw(e, o, path, key, depth + 1, unread);
      } else if (rd(e, path, 4096, &b, &n) != NQOK) {
        (*unread)++;
      } else {
        for (m = n; m > 0 && (b[m - 1] == '\n' || b[m - 1] == ' ');)
          b[--m] = '\0';
        sput(e, o, key, b);
        qdfree(b, n + 1);
      }
    }
    path[pl] = '\0';
    key[kl] = '\0';
  }
  closedir(dp);
}
#endif

static void sysctls(ectx *e, djs *o) {
#ifndef _WIN32
  char path[4200] = "/proc/sys", key[4200] = "";
  unsigned long un = 0;
  sysw(e, o, path, key, 0, &un);
  if (un > 0)
    note(e, "sysctls: %lu could not be read", un);
#else
  (void)e;
  (void)o;
#endif
}

/* ---- configs, env ---- */

/* the SHA-256 and size of p, a regular file of at most 1 GiB: a device,
 * a pipe or a folder is never read (it could block, or never end) */
static int rsha(const ectx *e, const char *p, uint8_t h[32], uint64_t *sz) {
#ifdef _WIN32
  char full[4200];
  return at(e, p, full, sizeof full) ? qdsha(full, h, sz) : NQEIO;
#else
  FILE *f = rfile(e, p, sz);
  if (f == NULL)
    return NQEIO;
  if (*sz > ((uint64_t)1 << 30)) {
    fclose(f);
    return NQEIO;
  }
  return qdshaf(f, h, sz);
#endif
}

static int cfcmp(const void *x, const void *y) {
  const djs *a = *(const djs *const *)x, *b = *(const djs *const *)y;
  return strcmp(qdjget(a, "path")->s, qdjget(b, "path")->s);
}

static void configs(ectx *e, djs *a, const djs *paths) {
  static const char *const dflt[] = {"/etc/os-release"};
  size_t i, nd = sizeof dflt / sizeof dflt[0];
  size_t np = paths != NULL ? paths->n : 0;
  for (i = 0; i < nd + np && !e->err; i++) {
    const char *p = i < nd ? dflt[i] : paths->k[i - nd]->s;
    char hx[65];
    uint8_t h[32];
    uint64_t sz = 0;
    djs *o;
    size_t j;
    int dup = 0;
    for (j = 0; i >= nd && j < nd; j++)
      dup |= strcmp(p, dflt[j]) == 0;
    if (dup)
      continue;
    if (rsha(e, p, h, &sz) != NQOK) {
      note(e, "configs: %s could not be read", p);
      continue;
    }
    qdhex(h, 32, hx);
    if ((o = qdjnew(DJOBJ)) == NULL) {
      e->err = NQEMEM;
      return;
    }
    put(e, o, "path", qdjstr(p));
    put(e, o, "sha256", qdjstr(hx));
    put(e, o, "size", qdjnum((double)sz));
    add(e, a, o);
  }
  if (!e->err && a->n > 1)
    qsort(a->k, a->n, sizeof *a->k, cfcmp);
}

static void envs(ectx *e, djs *o, const djs *keys) {
  size_t i;
  /* the variables are those of the process that runs, not of the copy
   * under the root: left out, as units and the host name are. Not under
   * WebAssembly (the npm package), which reads no machine of its own:
   * the root is how the caller gives the machine, and the variables are
   * the ones the caller set for it */
#ifndef __wasi__
  if (e->root[0] != '\0') {
    if (keys != NULL && keys->n > 0)
      note(e, "env: not read under a root folder (the variables would "
              "be this machine's)");
    return;
  }
#endif
  for (i = 0; keys != NULL && i < keys->n; i++) {
    const char *v = getenv(keys->k[i]->s);
    if (v == NULL)
      put(e, o, keys->k[i]->s, qdjnew(DJNULL));
    else
      sput(e, o, keys->k[i]->s, v);
  }
}

/* ---- units ---- */

#ifdef QDRUN
static void unitl(ectx *e, djs *a, char *l) {
  char *f[4], *s = l;
  djs *o;
  int i;
  for (i = 0; i < 4; i++) {
    while (*s == ' ')
      s++;
    if (*s == '\0')
      return;
    f[i] = s;
    s += strcspn(s, " ");
    if (*s)
      *s++ = '\0';
  }
  if (!qdutf8(f[0], strlen(f[0]))) {
    e->bad++;
    return;
  }
  if ((o = qdjnew(DJOBJ)) == NULL) {
    e->err = NQEMEM;
    return;
  }
  put(e, o, "unit", qdjstr(f[0]));
  sput(e, o, "load", f[1]);
  sput(e, o, "active", f[2]);
  sput(e, o, "sub", f[3]);
  add(e, a, o);
}
#endif

static void units(ectx *e, djs *a, int lx) {
#ifdef QDRUN
  if (lx && e->root[0] == '\0') {
    if (!run(e, a,
             "systemctl list-units --all --plain --no-legend --no-pager "
             "2>/dev/null",
             unitl))
      note(e, "units: systemctl did not run");
    return;
  }
#else
  (void)a;
#endif
  note(e, lx ? "units: not read under a root folder (needs systemctl)"
             : "units: not read on this system");
}

/* ---- listeners ---- */

/* the address of /proc/net/tcp's hex, 32-bit words in the host's order */
static int addr(const char *hx, char *out, size_t cap) {
  uint8_t b[16];
  size_t n = strlen(hx), w, i;
  const uint16_t one = 1;
  int le = *(const uint8_t *)&one;
  if (n != 8 && n != 32)
    return 0;
  for (w = 0; w < n / 8; w++) {
    char t[9];
    unsigned long v;
    memcpy(t, hx + 8 * w, 8);
    t[8] = '\0';
    v = strtoul(t, NULL, 16);
    for (i = 0; i < 4; i++)
      b[4 * w + i] = (uint8_t)(le ? v >> (8 * i) : v >> (24 - 8 * i));
  }
  if (n == 8) {
    snprintf(out, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return 1;
  }
  {
    /* RFC 5952: the longest run of two or more zero groups as :: */
    unsigned g[8];
    size_t bs = 8, bl = 0, k = 0;
    for (i = 0; i < 8; i++)
      g[i] = (unsigned)b[2 * i] << 8 | b[2 * i + 1];
    for (i = 0; i < 8;) {
      size_t j = i;
      while (j < 8 && g[j] == 0)
        j++;
      if (j - i > bl && j - i >= 2) {
        bs = i;
        bl = j - i;
      }
      i = j > i ? j : i + 1;
    }
    out[0] = '\0';
    for (i = 0; i < 8; i++) {
      int r;
      if (i == bs) {
        r = snprintf(out + k, cap - k, "::");
        i += bl - 1;
      } else {
        r = snprintf(out + k, cap - k, "%s%x",
                     k > 0 && out[k - 1] != ':' ? ":" : "", g[i]);
      }
      if (r < 0 || (size_t)r >= cap - k)
        return 0;
      k += (size_t)r;
    }
  }
  return 1;
}

static int lncmp(const void *x, const void *y) {
  const djs *a = *(const djs *const *)x, *b = *(const djs *const *)y;
  int c = strcmp(qdjget(a, "proto")->s, qdjget(b, "proto")->s);
  if (c == 0)
    c = strcmp(qdjget(a, "address")->s, qdjget(b, "address")->s);
  if (c == 0) {
    double pa = qdjget(a, "port")->d, pb = qdjget(b, "port")->d;
    c = pa < pb ? -1 : pa > pb;
  }
  return c;
}

static void listeners(ectx *e, djs *a) {
  static const char *const pr[] = {"tcp", "tcp6", "udp", "udp6"};
  size_t i, got = 0;
  for (i = 0; i < 4; i++) {
    char rel[32], *b = NULL, *p, *nl;
    size_t n = 0;
    snprintf(rel, sizeof rel, "/proc/net/%s", pr[i]);
    if (rd(e, rel, (size_t)16 << 20, &b, &n) != NQOK)
      continue;
    got++;
    /* the first line names the columns */
    for (p = b; p < b + n; p = nl + 1) {
      char ah[40], ph[8], st[4], ad[64];
      unsigned long port;
      int tcp = pr[i][0] == 't';
      djs *o;
      if ((nl = memchr(p, '\n', (size_t)(b + n - p))) == NULL)
        nl = b + n;
      *nl = '\0';
      if (p == b ||
          sscanf(p, " %*[^:]: %39[0-9A-Fa-f]:%7[0-9A-Fa-f] %*[0-9A-Fa-f]:"
                    "%*[0-9A-Fa-f] %3[0-9A-Fa-f]",
                 ah, ph, st) != 3)
        continue;
      if (strcmp(st, tcp ? "0A" : "07") != 0 || !addr(ah, ad, sizeof ad))
        continue;
      port = strtoul(ph, NULL, 16);
      if ((o = qdjnew(DJOBJ)) == NULL) {
        e->err = NQEMEM;
        break;
      }
      put(e, o, "proto", qdjstr(pr[i]));
      put(e, o, "address", qdjstr(ad));
      put(e, o, "port", qdjnum((double)port));
      put(e, o, "state", qdjstr(tcp ? "listen" : "unconn"));
      add(e, a, o);
    }
    qdfree(b, n + 1);
  }
  if (got == 0)
    note(e, "listeners: /proc/net could not be read");
  if (a->n > 1)
    qsort(a->k, a->n, sizeof *a->k, lncmp);
  /* one socket per address and port (SO_REUSEPORT lists it again) */
  for (i = 1; i < a->n;)
    if (lncmp(&a->k[i - 1], &a->k[i]) == 0)
      qdjrm(a, i);
    else
      i++;
}

/* ---- mounts ---- */

/* \ooo of /proc/mounts back to the byte */
static void unoct(char *s) {
  char *w = s;
  for (; *s; s++) {
    if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' &&
        s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
      *w++ = (char)((s[1] - '0') << 6 | (s[2] - '0') << 3 | (s[3] - '0'));
      s += 3;
    } else {
      *w++ = *s;
    }
  }
  *w = '\0';
}

static int mncmp(const void *x, const void *y) {
  const djs *a = *(const djs *const *)x, *b = *(const djs *const *)y;
  int c = strcmp(qdjget(a, "path")->s, qdjget(b, "path")->s);
  return c != 0 ? c
                : strcmp(qdjget(a, "device")->s, qdjget(b, "device")->s);
}

static void mounts(ectx *e, djs *a) {
  static const char *const nm[] = {"device", "path", "type", "options"};
  char *b = NULL, *p, *nl;
  size_t n = 0;
  if (rd(e, "/proc/mounts", (size_t)16 << 20, &b, &n) != NQOK) {
    note(e, "mounts: /proc/mounts could not be read");
    return;
  }
  for (p = b; p < b + n && !e->err; p = nl + 1) {
    char *f[4], *s = p;
    djs *o;
    int i;
    if ((nl = memchr(p, '\n', (size_t)(b + n - p))) == NULL)
      nl = b + n;
    *nl = '\0';
    for (i = 0; i < 4; i++) {
      while (*s == ' ')
        s++;
      if (*s == '\0')
        break;
      f[i] = s;
      s += strcspn(s, " ");
      if (*s)
        *s++ = '\0';
      unoct(f[i]);
    }
    if (i < 4)
      continue;
    if ((o = qdjnew(DJOBJ)) == NULL) {
      e->err = NQEMEM;
      break;
    }
    for (i = 0; i < 4; i++)
      sput(e, o, nm[i], f[i]);
    if (o->n == 4)
      add(e, a, o);
    else
      qdjfree(o);
  }
  qdfree(b, n + 1);
  if (a->n > 1)
    qsort(a->k, a->n, sizeof *a->k, mncmp);
}

/* ---- the config ---- */

static int secret(const char *k) {
  /* anywhere in the name */
  static const char *const w[] = {"PASS", "SECRET", "TOKEN", "KEY",
                                  "CRED", "AUTH", "COOKIE", "SESSION",
                                  "PRIVATE", "JWT", "DSN", "DATABASE_URL",
                                  "DB_URL", "CONNECTION_STRING", "CONN_STR",
                                  "WEBHOOK", "SIGNING", "SALT"};
  /* only as a whole word between underscores: PAT is in PATH, PW in PWD */
  static const char *const t[] = {"PAT", "PW", "PIN", "OTP", "MFA", "TOTP"};
  char u[300];
  size_t i, j;
  for (i = 0; k[i] && i + 1 < sizeof u; i++)
    u[i] = (char)(k[i] >= 'a' && k[i] <= 'z' ? k[i] - 'a' + 'A' : k[i]);
  u[i] = '\0';
  for (i = 0; i < sizeof w / sizeof w[0]; i++)
    if (strstr(u, w[i]) != NULL)
      return 1;
  for (i = 0; u[i] != '\0';) {
    size_t e = i;
    while (u[e] != '\0' && u[e] != '_')
      e++;
    for (j = 0; j < sizeof t / sizeof t[0]; j++)
      if (strlen(t[j]) == e - i && memcmp(u + i, t[j], e - i) == 0)
        return 1;
    i = u[e] == '_' ? e + 1 : e;
  }
  return 0;
}

/* an environment variable's name that may be recorded: NULL, or why not */
static const char *okkey(const char *s, size_t n) {
  size_t m;
  int ok = n > 0 && n <= 255 && (s[0] < '0' || s[0] > '9');
  for (m = 0; m < n && ok; m++)
    ok = s[m] == '_' || (s[m] >= '0' && s[m] <= '9') ||
         ((s[m] | 0x20) >= 'a' && (s[m] | 0x20) <= 'z');
  if (!ok)
    return "is not a variable name";
  return secret(s) ? "looks like it holds a secret and is never recorded"
                   : NULL;
}

/* a path that may be hashed: NULL, or why not. Never one that may hold a
 * secret (a digest of a short secret lets it be guessed), nor the
 * kernel's own files and devices */
static const char *okpath(const char *p0, size_t n) {
  static const char *const sys[] = {"/proc", "/sys", "/dev"};
  /* folders and file names that hold credentials (matched on the path
   * with / for \ and in lower case, so a Windows path is caught too) */
  static const char *const dir[] = {
      "/.ssh/", "/.gnupg/", "/private/", "/.aws/", "/.azure/", "/.kube/",
      "/.docker/", "/.config/gcloud/", "/.config/gh/", "/.password-store/",
      "/keyrings/", "/.local/share/keyrings/", "/microsoft/credentials/",
      "/microsoft/protect/"};
  static const char *const base[] = {
      "shadow", "gshadow", ".netrc", "_netrc", ".pgpass", ".git-credentials",
      ".npmrc", ".pypirc", ".my.cnf", "credentials", ".env", "id_rsa",
      "id_ed25519", "id_ecdsa", "id_dsa"};
  char p[4001];
  const char *b;
  size_t i;
  int abs;
  if (n > 4000)
    return "is not an absolute path";
  for (i = 0; i < n; i++)
    p[i] = p0[i] == '\\' ? '/'
           : (p0[i] >= 'A' && p0[i] <= 'Z') ? (char)(p0[i] - 'A' + 'a')
                                            : p0[i];
  p[n] = '\0';
  b = strrchr(p, '/');
  abs = p[0] == '/' ||
            (((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':' &&
             (p[2] == '\\' || p[2] == '/'));
  if (!abs || n > 4000)
    return "is not an absolute path";
  for (i = 0; i < sizeof sys / sizeof sys[0]; i++) {
    size_t l = strlen(sys[i]);
    if (strncmp(p, sys[i], l) == 0 && (p[l] == '/' || p[l] == '\0'))
      return "is a file of the kernel or a device, never hashed";
  }
  b = b != NULL ? b + 1 : p;
  for (i = 0; i < sizeof dir / sizeof dir[0]; i++)
    if (strstr(p, dir[i]) != NULL)
      return "may hold a secret and is never hashed";
  for (i = 0; i < sizeof base / sizeof base[0]; i++)
    if (strncmp(b, base[i], strlen(base[i])) == 0)
      return "may hold a secret and is never hashed";
  return NULL;
}

static int cfglist(const djs *v, const char *k, char *why, size_t cap) {
  size_t i, j;
  if (v->t != DJARR) {
    qdwhy(why, cap, "config: %s must be an array of strings", k);
    return NQEDEC;
  }
  if (v->n > QDENVLIST) {
    qdwhy(why, cap, "config: %s lists more than %d", k, QDENVLIST);
    return NQELIM;
  }
  for (i = 0; i < v->n; i++) {
    const djs *s = v->k[i];
    if (s->t != DJSTR || s->sl == 0) {
      qdwhy(why, cap, "config: %s[%lu] must be a string that is not empty",
            k, (unsigned long)i);
      return NQEDEC;
    }
    for (j = 0; j < i; j++)
      if (strcmp(v->k[j]->s, s->s) == 0) {
        qdwhy(why, cap, "config: %s lists \"%s\" twice", k, s->s);
        return NQEDEC;
      }
  }
  return NQOK;
}

/* the config, read strictly: c->t NULL for none. Unknown keys are told
 * in warn (an array of strings, may be NULL) */
static int cfgrd(const char *cfg, size_t n, ecfg *c, djs *warn, char *why,
                 size_t cap) {
  size_t i, j;
  int rc;
  memset(c, 0, sizeof *c);
  if (cfg == NULL)
    return n == 0 ? NQOK : NQEARG;
  if (n > NQDENVCMAX) {
    qdwhy(why, cap, "config: over %lu bytes", (unsigned long)NQDENVCMAX);
    return NQELIM;
  }
  if ((rc = qdjparse(cfg, n, &c->t, why, cap)) != NQOK)
    return rc;
  if (c->t->t != DJOBJ) {
    qdwhy(why, cap, "config: must be a JSON object");
    goto bad;
  }
  for (i = 0; i < c->t->n; i++) {
    const char *k = c->t->key[i];
    const djs *v = c->t->k[i];
    if (strcmp(k, "config_paths") == 0) {
      if ((rc = cfglist(v, k, why, cap)) != NQOK)
        goto out;
      for (j = 0; j < v->n; j++) {
        const char *no = okpath(v->k[j]->s, v->k[j]->sl);
        if (no != NULL) {
          qdwhy(why, cap, "config: config_paths: \"%s\" %s", v->k[j]->s, no);
          goto bad;
        }
      }
      c->paths = v;
    } else if (strcmp(k, "env_keys") == 0) {
      if ((rc = cfglist(v, k, why, cap)) != NQOK)
        goto out;
      for (j = 0; j < v->n; j++) {
        const char *no = okkey(v->k[j]->s, v->k[j]->sl);
        if (no != NULL) {
          qdwhy(why, cap, "config: env_keys: \"%s\" %s", v->k[j]->s, no);
          goto bad;
        }
      }
      c->keys = v;
    } else if (strcmp(k, "skip") == 0) {
      if ((rc = cfglist(v, k, why, cap)) != NQOK)
        goto out;
      for (j = 0; j < v->n; j++) {
        size_t s;
        for (s = 0; s < NSEC && strcmp(v->k[j]->s, secn[s]) != 0; s++)
          ;
        if (s == NSEC) {
          qdwhy(why, cap, "config: skip: \"%s\" is not one of packages, "
                "sysctls, configs, env, units, listeners, mounts",
                v->k[j]->s);
          goto bad;
        }
        c->skip |= 1u << s;
      }
    } else if (warn != NULL) {
      char w[300];
      qdwhy(w, sizeof w, "config: unknown key \"%s\" left out", k);
      if (qdjadd(warn, qdjstr(w)) != NQOK) {
        rc = NQEMEM;
        goto out;
      }
    }
  }
  return NQOK;
bad:
  rc = NQEDEC;
out:
  qdjfree(c->t);
  c->t = NULL;
  return rc;
}

/* ---- the snapshot ---- */

static int snap(const char *root, const ecfg *c, unsigned flags, djs *warn,
                djs **out) {
  ectx e;
  djs *t, *h, *nq;
  char cc[256];
  size_t i;
  int lx;
  unsigned skip = c->skip | ((flags >> 8) & 0x7fu), on;
#ifndef _WIN32
  int rer = 0; /* errno of the root's open */
#endif
  *out = NULL;
  if (flags & ~(unsigned)(NQDENVHOST | NQDENVUNITS | NQDENVNET | 0x7f00u))
    return NQEARG;
  on = (SPKG | SSYS | SCFG | SENV | SMNT) & ~skip;
  if (flags & NQDENVUNITS)
    on |= SUNIT & ~skip;
  if (flags & NQDENVNET)
    on |= SNET & ~skip;
  memset(&e, 0, sizeof e);
  if (root != NULL) {
    size_t rl = strlen(root);
    while (rl > 1 && root[rl - 1] == '/')
      rl--;
    if (rl == 1 && root[0] == '/')
      rl = 0;
    if (rl >= sizeof e.root - 200)
      return NQEARG;
    memcpy(e.root, root, rl);
    e.root[rl] = '\0';
  }
  e.rfd = -1;
#ifndef _WIN32
  /* the root itself, as named; nothing under it leaves it (ropen) */
  if (e.root[0] != '\0' &&
      (e.rfd = open(e.root, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0)
    rer = errno;
#endif
  if ((t = qdjnew(DJOBJ)) == NULL || (e.notes = qdjnew(DJARR)) == NULL) {
    qdjfree(t);
    rclose(&e);
    return NQEMEM;
  }
#ifndef _WIN32
  /* what could not be read is no error, but said in the notes (as on
   * Windows, where each file is opened under the root by name) */
  if (e.root[0] != '\0' && e.rfd < 0)
    note(&e, "the root folder cannot be opened: %s", strerror(rer));
#endif
  for (i = 0; warn != NULL && i < warn->n; i++)
    add(&e, e.notes, qdjcopy(warn->k[i]));
  put(&e, t, "format", qdjstr(NQDENVFMT));
  if ((nq = qdjnew(DJOBJ)) != NULL) {
    put(&e, nq, "version", qdjstr(nqver()));
    sput(&e, nq, "cc", ccname(cc, sizeof cc));
  }
  put(&e, t, "noqtis", nq);
  h = qdjnew(DJOBJ);
  put(&e, t, "host", h);
  lx = h != NULL ? host(&e, h, flags) : 0;
  for (i = 0; i < NSEC && !e.err; i++) {
    unsigned s = 1u << i;
    djs *v;
    if (skip & s)
      note(&e, "skipped: %s", secn[i]);
    if (!(on & s))
      continue;
    if (!lx && (s == SSYS || s == SNET || s == SMNT)) {
      note(&e, "%s: not read on this system", secn[i]);
      continue;
    }
    v = qdjnew(s == SSYS || s == SENV ? DJOBJ : DJARR);
    if (v == NULL) {
      e.err = NQEMEM;
      break;
    }
    put(&e, t, secn[i], v);
    if (e.err)
      break;
    switch (s) {
    case SPKG: packages(&e, v, lx); break;
    case SSYS: sysctls(&e, v); break;
    case SCFG: configs(&e, v, c->paths); break;
    case SENV: envs(&e, v, c->keys); break;
    case SUNIT: units(&e, v, lx); break;
    case SNET: listeners(&e, v); break;
    default: mounts(&e, v); break;
    }
  }
  if (e.bad > 0)
    note(&e, "%d values were not UTF-8 and were left out", e.bad);
  put(&e, t, "notes", e.notes);
  rclose(&e);
  if (e.err) {
    qdjfree(t);
    return e.err;
  }
  *out = t;
  return NQOK;
}

static int emit(const djs *t, char *out, size_t cap, size_t *outlen) {
  dbuf b;
  int rc;
  memset(&b, 0, sizeof b);
  qdjwrite(t, &b);
  rc = b.err ? b.err : qdbout(&b, out, cap, outlen);
  qdbfree(&b);
  return rc;
}

/* the config's warnings, "; " between, into why */
static void warns(const djs *w, char *why, size_t cap) {
  size_t i, k = 0;
  if (why == NULL || cap == 0)
    return;
  why[0] = '\0';
  for (i = 0; i < w->n; i++) {
    int r = snprintf(why + k, cap - k, "%s%s", i ? "; " : "", w->k[i]->s);
    if (r < 0 || (size_t)r >= cap - k)
      break; /* cut; what fits is kept */
    k += (size_t)r;
  }
}

int nqdenvcfg(const char *cfg, size_t n, char *why, size_t cap) {
  ecfg c;
  djs *w = qdjnew(DJARR);
  int rc;
  if (why != NULL && cap > 0)
    why[0] = '\0';
  if (w == NULL)
    return NQEMEM;
  if (cfg == NULL) {
    qdjfree(w);
    return NQEARG;
  }
  if ((rc = cfgrd(cfg, n, &c, w, why, cap)) == NQOK) {
    warns(w, why, cap);
    qdjfree(c.t);
  }
  qdjfree(w);
  return rc;
}

static int make(const char *root, const char *cfg, size_t n, unsigned flags,
                djs **t, char *why, size_t cap) {
  ecfg c;
  djs *w = qdjnew(DJARR);
  int rc;
  if (why != NULL && cap > 0)
    why[0] = '\0';
  if (w == NULL)
    return NQEMEM;
  if ((rc = cfgrd(cfg, n, &c, w, why, cap)) == NQOK) {
    rc = snap(root, &c, flags, w, t);
    qdjfree(c.t);
  }
  qdjfree(w);
  return rc;
}

int nqdenv(const char *root, const char *cfg, size_t n, unsigned flags,
           char *out, size_t cap, size_t *outlen, char *why, size_t wcap) {
  djs *t;
  int rc;
  if (outlen == NULL)
    return NQEARG;
  *outlen = 0;
  if ((rc = make(root, cfg, n, flags, &t, why, wcap)) != NQOK)
    return rc;
  rc = emit(t, out, cap, outlen);
  qdjfree(t);
  return rc;
}

int nqdenvput(const char *dir, const char *root, const char *cfg, size_t n,
              unsigned flags, char *why, size_t wcap) {
  djs *t;
  dbuf b;
  int rc;
  if (dir == NULL)
    return NQEARG;
  if ((rc = make(root, cfg, n, flags, &t, why, wcap)) != NQOK)
    return rc;
  memset(&b, 0, sizeof b);
  qdjwrite(t, &b);
  qdjfree(t);
  rc = b.err ? b.err : qdwriteat(dir, NQDENVFILE, b.b != NULL ? b.b : "",
                                  b.n);
  qdbfree(&b);
  return rc;
}

/* a recorded snapshot, read and its format checked */
static int rdsnap(const char *s, size_t n, djs **t, const char *who,
                  char *why, size_t cap) {
  const djs *f;
  int rc;
  char w[300];
  if (s == NULL)
    return NQEARG;
  if (n > NQDMAX) {
    qdwhy(why, cap, "%s: over %lu bytes", who, (unsigned long)NQDMAX);
    return NQELIM;
  }
  if ((rc = qdjparse(s, n, t, w, sizeof w)) != NQOK) {
    qdwhy(why, cap, "%s: %s", who, w);
    return rc;
  }
  if ((*t)->t != DJOBJ || (f = qdjget(*t, "format")) == NULL ||
      f->t != DJSTR || strcmp(f->s, NQDENVFMT) != 0) {
    qdwhy(why, cap, "%s: not a %s snapshot", who, NQDENVFMT);
    qdjfree(*t);
    *t = NULL;
    return NQEDEC;
  }
  return NQOK;
}

int nqdenvlike(const char *rec, size_t n, const char *root, char *out,
               size_t cap, size_t *outlen, char *why, size_t wcap) {
  djs *r, *t = NULL;
  const djs *v, *h;
  ecfg c;
  unsigned flags = 0;
  size_t i;
  int rc;
  if (outlen == NULL)
    return NQEARG;
  *outlen = 0;
  if (why != NULL && wcap > 0)
    why[0] = '\0';
  if ((rc = rdsnap(rec, n, &r, "the recorded snapshot", why, wcap)) != NQOK)
    return rc;
  memset(&c, 0, sizeof c);
  rc = NQEMEM;
  if ((c.t = qdjnew(DJOBJ)) == NULL)
    goto out;
  /* the same paths and names, and the same parts */
  if ((v = qdjget(r, "configs")) != NULL && v->t == DJARR) {
    djs *p = qdjnew(DJARR);
    if (p == NULL || qdjset(c.t, "config_paths", p) != NQOK)
      goto out;
    /* what a config could not name is not read for a record either */
    for (i = 0; i < v->n && i < QDENVLIST; i++) {
      const djs *s = v->k[i]->t == DJOBJ ? qdjget(v->k[i], "path") : NULL;
      if (s != NULL && s->t == DJSTR && okpath(s->s, s->sl) == NULL &&
          qdjadd(p, qdjcopy(s)) != NQOK)
        goto out;
    }
    c.paths = p;
  }
  if ((v = qdjget(r, "env")) != NULL && v->t == DJOBJ) {
    djs *k = qdjnew(DJARR);
    if (k == NULL || qdjset(c.t, "env_keys", k) != NQOK)
      goto out;
    for (i = 0; i < v->n && i < QDENVLIST; i++)
      if (okkey(v->key[i], v->kl[i]) == NULL &&
          qdjadd(k, qdjstrn(v->key[i], v->kl[i])) != NQOK)
        goto out;
    c.keys = k;
  }
  for (i = 0; i < NSEC; i++)
    if (qdjget(r, secn[i]) == NULL)
      c.skip |= 1u << i;
  if ((h = qdjget(r, "host")) != NULL && qdjget(h, "hostname") != NULL)
    flags |= NQDENVHOST;
  if (!(c.skip & SUNIT))
    flags |= NQDENVUNITS;
  if (!(c.skip & SNET))
    flags |= NQDENVNET;
  /* parts recorded as off are not notes of the new snapshot */
  c.skip &= ~(unsigned)((flags & NQDENVUNITS ? 0 : SUNIT) |
                        (flags & NQDENVNET ? 0 : SNET));
  if ((rc = snap(root, &c, flags, NULL, &t)) == NQOK)
    rc = emit(t, out, cap, outlen);
out:
  qdjfree(t);
  qdjfree(c.t);
  qdjfree(r);
  return rc;
}

/* ---- the difference ---- */

typedef struct {
  djs *rows;
  int err;
} dctx;

/* a value as a row shows it: a string as it is, anything else as JSON */
static char *show(const djs *v) {
  dbuf b;
  char *s;
  if (v == NULL)
    return NULL;
  if (v->t == DJSTR)
    return qddup(v->s, v->sl);
  memset(&b, 0, sizeof b);
  qdjwrite(v, &b);
  s = b.err ? NULL : qddup(b.b != NULL ? b.b : "", b.n);
  qdbfree(&b);
  return s;
}

static void row(dctx *d, const char *sec, const char *key, const djs *was,
                const djs *now) {
  djs *o;
  char *a, *b;
  /* a variable that is not set (null) shows as none */
  if (was != NULL && was->t == DJNULL)
    was = NULL;
  if (now != NULL && now->t == DJNULL)
    now = NULL;
  o = qdjnew(DJOBJ);
  a = show(was);
  b = show(now);
  if (o == NULL || (was != NULL && a == NULL) || (now != NULL && b == NULL) ||
      qdjset(o, "section", qdjstr(sec)) != NQOK ||
      qdjset(o, "key", qdjstr(key)) != NQOK ||
      qdjset(o, "was", a != NULL ? qdjstr(a) : qdjnew(DJNULL)) != NQOK ||
      qdjset(o, "now", b != NULL ? qdjstr(b) : qdjnew(DJNULL)) != NQOK) {
    qdjfree(o);
    d->err = NQEMEM;
  } else if (qdjadd(d->rows, o) != NQOK) { /* o is freed */
    d->err = NQEMEM;
  }
  if (a != NULL)
    qdfree(a, strlen(a) + 1);
  if (b != NULL)
    qdfree(b, strlen(b) + 1);
}

static int same(const djs *a, const djs *b) {
  char *x = show(a), *y = show(b);
  int r = x != NULL && y != NULL && a->t == b->t && strcmp(x, y) == 0;
  if (x != NULL)
    qdfree(x, strlen(x) + 1);
  if (y != NULL)
    qdfree(y, strlen(y) + 1);
  return r;
}

/* two objects, member by member, in key order */
static void dobj(dctx *d, const char *sec, const djs *a, const djs *b) {
  size_t i;
  qdsi *ka = (qdsi *)qdmal((a->n + b->n + 1) * sizeof *ka);
  size_t nk = 0;
  if (ka == NULL) {
    d->err = NQEMEM;
    return;
  }
  for (i = 0; i < a->n; i++) {
    ka[nk].s = a->key[i];
    ka[nk++].i = i;
  }
  for (i = 0; i < b->n; i++)
    if (qdjget(a, b->key[i]) == NULL) {
      ka[nk].s = b->key[i];
      ka[nk++].i = i;
    }
  qdsisort(ka, nk);
  for (i = 0; i < nk && !d->err; i++) {
    const djs *x = qdjget(a, ka[i].s), *y = qdjget(b, ka[i].s);
    if (x == NULL || y == NULL || !same(x, y))
      row(d, sec, ka[i].s, x, y);
  }
  qdfree(ka, (a->n + b->n + 1) * sizeof *ka);
}

static const struct {
  const char *sec;
  const char *k[3];
} keyed[] = {{"packages", {"name", "arch", "from"}},
             {"configs", {"path", NULL, NULL}},
             {"units", {"unit", NULL, NULL}},
             {"listeners", {"proto", "address", "port"}},
             {"mounts", {"path", "device", NULL}}};

/* element e's key fields, " " between, and the rest as a copy */
static char *ekey(const djs *e, const char *const *k, djs **rest) {
  dbuf b;
  size_t j;
  char *s;
  *rest = NULL;
  memset(&b, 0, sizeof b);
  for (j = 0; j < 3 && k[j] != NULL; j++) {
    const djs *v = e->t == DJOBJ ? qdjget(e, k[j]) : NULL;
    char *t = show(v);
    if (v == NULL)
      continue;
    if (t == NULL) {
      b.err = NQEMEM;
      break;
    }
    if (b.n > 0)
      qdbch(&b, ' ');
    qdbstr(&b, t);
    qdfree(t, strlen(t) + 1);
  }
  if (b.err || (*rest = qdjcopy(e)) == NULL) {
    qdbfree(&b);
    return NULL;
  }
  for (j = 0; j < 3 && k[j] != NULL; j++)
    if ((*rest)->t == DJOBJ)
      (void)qdjdel(*rest, k[j]);
  /* one member left: its value alone */
  if ((*rest)->t == DJOBJ && (*rest)->n == 1) {
    djs *one = qdjcopy((*rest)->k[0]);
    qdjfree(*rest);
    *rest = one;
  }
  s = qddup(b.b != NULL ? b.b : "", b.n);
  qdbfree(&b);
  if (s == NULL || *rest == NULL) {
    if (s != NULL)
      qdfree(s, strlen(s) + 1);
    qdjfree(*rest);
    *rest = NULL;
    return NULL;
  }
  return s;
}

typedef struct {
  char *key;
  djs *rest;
} kel;

static int kcmp(const void *x, const void *y) {
  const kel *a = (const kel *)x, *b = (const kel *)y;
  return strcmp(a->key, b->key);
}

static kel *klist(const djs *a, const char *const *k, int *err) {
  kel *l = (kel *)qdmal((a->n + 1) * sizeof *l);
  size_t i;
  if (l == NULL) {
    *err = NQEMEM;
    return NULL;
  }
  memset(l, 0, (a->n + 1) * sizeof *l);
  for (i = 0; i < a->n; i++)
    if ((l[i].key = ekey(a->k[i], k, &l[i].rest)) == NULL)
      *err = NQEMEM;
  if (!*err && a->n > 1)
    qsort(l, a->n, sizeof *l, kcmp);
  return l;
}

static void kfree(kel *l, size_t n) {
  size_t i;
  if (l == NULL)
    return;
  for (i = 0; i < n; i++) {
    if (l[i].key != NULL)
      qdfree(l[i].key, strlen(l[i].key) + 1);
    qdjfree(l[i].rest);
  }
  qdfree(l, (n + 1) * sizeof *l);
}

static void darr(dctx *d, const char *sec, const char *const *k,
                 const djs *a, const djs *b) {
  kel *x = klist(a, k, &d->err), *y = klist(b, k, &d->err);
  size_t i = 0, j = 0;
  while (!d->err && (i < a->n || j < b->n)) {
    int c = i == a->n ? 1 : j == b->n ? -1 : strcmp(x[i].key, y[j].key);
    if (c < 0) {
      row(d, sec, x[i].key, x[i].rest, NULL);
      i++;
    } else if (c > 0) {
      row(d, sec, y[j].key, NULL, y[j].rest);
      j++;
    } else {
      if (!same(x[i].rest, y[j].rest))
        row(d, sec, x[i].key, x[i].rest, y[j].rest);
      i++;
      j++;
    }
  }
  kfree(x, a->n);
  kfree(y, b->n);
}

int nqdenvdiff(const char *a, size_t an, const char *b, size_t bn,
               char *out, size_t cap, size_t *outlen, char *why,
               size_t wcap) {
  static const char *const obj[] = {"noqtis", "host", "sysctls", "env"};
  djs *ta = NULL, *tb = NULL;
  dctx d;
  size_t i, s;
  int rc;
  if (outlen == NULL)
    return NQEARG;
  *outlen = 0;
  if (why != NULL && wcap > 0)
    why[0] = '\0';
  if ((rc = rdsnap(a, an, &ta, "the first snapshot", why, wcap)) != NQOK)
    return rc;
  if ((rc = rdsnap(b, bn, &tb, "the second snapshot", why, wcap)) != NQOK) {
    qdjfree(ta);
    return rc;
  }
  memset(&d, 0, sizeof d);
  if ((d.rows = qdjnew(DJARR)) == NULL)
    d.err = NQEMEM;
  /* in the order the snapshot holds them: noqtis, host, then the parts */
  for (i = 0; i < 2 + NSEC && !d.err; i++) {
    const char *sec = NULL;
    const char *const *k = NULL;
    const djs *x, *y;
    int isobj = 0;
    if (i < 2) {
      sec = obj[i];
      isobj = 1;
    } else {
      /* packages, sysctls, configs, env, units, listeners, mounts */
      sec = secn[i - 2];
      isobj = strcmp(sec, "sysctls") == 0 || strcmp(sec, "env") == 0;
      for (s = 0; !isobj && s < sizeof keyed / sizeof keyed[0]; s++)
        if (strcmp(keyed[s].sec, sec) == 0)
          k = keyed[s].k;
    }
    x = qdjget(ta, sec);
    y = qdjget(tb, sec);
    if (x == NULL && y == NULL)
      continue;
    if (x != NULL && y != NULL &&
        (x->t != y->t || x->t != (isobj ? DJOBJ : DJARR))) {
      /* not of the format's type: compared whole */
      if (!same(x, y))
        row(&d, sec, "", x, y);
      continue;
    }
    if (x == NULL || y == NULL) {
      djs *rx = qdjstr(x != NULL ? "recorded" : "not recorded");
      djs *ry = qdjstr(y != NULL ? "recorded" : "not recorded");
      if (rx == NULL || ry == NULL)
        d.err = NQEMEM;
      else
        row(&d, sec, "", rx, ry);
      qdjfree(rx);
      qdjfree(ry);
      continue;
    }
    if (isobj)
      dobj(&d, sec, x, y);
    else
      darr(&d, sec, k, x, y);
  }
  rc = d.err ? d.err : emit(d.rows, out, cap, outlen);
  qdjfree(d.rows);
  qdjfree(ta);
  qdjfree(tb);
  return rc;
}
