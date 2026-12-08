/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis: where this program is, for noqtis update (which replaces it)
 * and noqtis apt and rpm (which name it to apt and rpm). Each system
 * has its own way. Plain POSIX would hide the sysctl names of the BSDs,
 * so only the systems that read /proc/self/exe ask for it. */
#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__FreeBSD__) && \
    !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L /* readlink */
#endif
#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif
#include "cli.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <limits.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#elif defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <sys/types.h>
#include <sys/sysctl.h>
#endif
#endif

#if defined(__APPLE__) || defined(__OpenBSD__)
/* the real path of f in p (cap bytes); 0 when there is none or it is
 * too long */
static int real(const char *f, char *p, size_t cap) {
  char *r = realpath(f, NULL);
  size_t n = r != NULL ? strlen(r) : 0;
  int ok = r != NULL && n < cap;
  if (ok) memcpy(p, r, n + 1);
  free(r);
  return ok;
}
#endif

#if defined(__OpenBSD__)
/* OpenBSD keeps no path of the program, only its argv: argv[0], found
 * as the shell found it (through PATH when it holds no slash).
 * argv[0] is what the parent chose, so a caller can point it
 * elsewhere; the callers check the file they get (apt: owned by root). */
static int argv0(char *p, size_t cap) {
  int mib[4] = {CTL_KERN, KERN_PROC_ARGS, 0, KERN_PROC_ARGV};
  size_t n = 0;
  char **av, *path, *s;
  int ok = 0;
  mib[2] = (int)getpid();
  if (sysctl(mib, 4, NULL, &n, NULL, 0) != 0 || n == 0) return 0;
  if ((av = malloc(n)) == NULL) return 0;
  if (sysctl(mib, 4, av, &n, NULL, 0) != 0 || av[0] == NULL ||
      av[0][0] == '\0') {
    free(av);
    return 0;
  }
  if (strchr(av[0], '/') != NULL) {
    ok = real(av[0], p, cap);
    free(av);
    return ok;
  }
  s = getenv("PATH");
  path = strdup(s != NULL ? s : "/usr/bin:/bin:/usr/sbin:/sbin");
  for (s = path; !ok && s != NULL;) {
    char f[PATH_MAX], *e = strchr(s, ':');
    int k;
    if (e != NULL) *e = '\0';
    k = snprintf(f, sizeof f, "%s/%s", *s != '\0' ? s : ".", av[0]);
    if (k > 0 && (size_t)k < sizeof f && access(f, X_OK) == 0 &&
        ncisreg(f))
      ok = real(f, p, cap);
    s = e != NULL ? e + 1 : NULL;
  }
  free(path);
  free(av);
  return ok;
}
#endif

/* the path of this program in p (cap bytes); 0 when it cannot be had */
int ncexe(char *p, size_t cap) {
#if defined(_WIN32)
  DWORD n = GetModuleFileNameA(NULL, p, (DWORD)cap);
  return n > 0 && n < cap;
#elif defined(__APPLE__)
  char b[PATH_MAX];
  uint32_t n = sizeof b;
  return _NSGetExecutablePath(b, &n) == 0 && real(b, p, cap);
#elif defined(__FreeBSD__) || defined(__NetBSD__)
  /* no /proc unless mounted */
#if defined(__FreeBSD__)
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1};
#else
  int mib[4] = {CTL_KERN, KERN_PROC_ARGS, -1, KERN_PROC_PATHNAME};
#endif
  size_t n = cap;
  return sysctl(mib, 4, p, &n, NULL, 0) == 0 && n > 1 && n <= cap &&
         p[n - 1] == '\0';
#elif defined(__OpenBSD__)
  return argv0(p, cap);
#else
  ssize_t n = readlink("/proc/self/exe", p, cap - 1);
  if (n <= 0 || (size_t)n >= cap - 1) return 0;
  p[n] = '\0';
  return 1;
#endif
}
