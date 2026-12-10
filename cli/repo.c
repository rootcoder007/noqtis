/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * noqtis apt and noqtis rpm: repositories signed with post-quantum
 * OpenPGP keys, through noqtis gpg (gpg.c). apt sign writes InRelease
 * and Release.gpg, apt hook makes apt check with noqtis gpgv; rpm sign
 * signs packages through rpmsign and a repository's repomd.xml.
 */
#ifndef _WIN32
#if defined(__linux__)
#define _GNU_SOURCE /* O_PATH, for hookdir */
#endif
#define _POSIX_C_SOURCE 200809L /* symlinkat, mkdtemp, setenv */
#define _XOPEN_SOURCE 700 /* realpath */
/* NetBSD hides POSIX 2008 calls (symlink) under that alone */
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE /* mkdtemp is hidden under plain POSIX */
#endif
#endif
#include "cli.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* the keys, as noqtis gpg takes them: every -k a key file (each read
 * as a keyring, its key named by its fingerprint) or every -k a name in
 * the keyring folder. v: --homedir and its folder, then four words for
 * each key (--keyring, the file, -u, the fingerprint) */
#define KARGV (4 * NCMAXV + 2)
typedef struct {
  char *v[KARGV];
  int n;
  char fp[NCMAXV][65];
  /* each key file as noqtis gpg must be given it: a name without a
   * slash gets ./, as gpg --keyring reads such a name in the keyring
   * folder */
  const char *kf[NCMAXV];
  char kp[NCMAXV][264];
} kargs;

static int keyargs(const char *cmd, const char **ks, int nk,
                   const char *home, kargs *a) {
  int i, files = 0;
  a->n = 0;
  if (nk == 0) {
    ncmsg(cmd, "give the keys with -k (two keys of different families, "
          "such as mldsa87-ed448 and slh-shake-256s)");
    return NCUSE;
  }
  for (i = 0; i < nk; i++) files += ncisreg(ks[i]);
  if (files != 0 && files != nk) {
    ncmsg(cmd, "give every -k as a key file, or every one as a name in the "
          "keyring folder, not some of each");
    return NCUSE;
  }
  if (home != NULL) {
    a->v[a->n++] = (char *)(uintptr_t)"--homedir";
    a->v[a->n++] = (char *)(uintptr_t)home;
  }
  for (i = 0; i < nk; i++) {
    if (files) {
      int j;
      if (ncgpgfp(cmd, ks[i], a->fp[i]) != NCOK) return NCUSE;
      for (j = 0; j < i; j++)
        if (strcmp(a->fp[j], a->fp[i]) == 0) {
          ncmsg(cmd, "-k %s is the key of -k %s again", ncesc(ks[i]),
                ncesc(ks[j]));
          return NCUSE;
        }
      a->kf[i] = ks[i];
      if (strchr(ks[i], '/') == NULL
#ifdef _WIN32
          && strchr(ks[i], '\\') == NULL
#endif
      ) {
        if (strlen(ks[i]) + 3 > sizeof a->kp[i]) {
          ncmsg(cmd, "-k %s: the name is too long", ncesc(ks[i]));
          return NCUSE;
        }
        snprintf(a->kp[i], sizeof a->kp[i], "./%s", ks[i]);
        a->kf[i] = a->kp[i];
      }
      a->v[a->n++] = (char *)(uintptr_t)"--keyring";
      a->v[a->n++] = (char *)(uintptr_t)a->kf[i];
      a->v[a->n++] = (char *)(uintptr_t)"-u";
      a->v[a->n++] = a->fp[i];
    } else {
      snprintf(a->fp[i], sizeof a->fp[i], "%s", ks[i]);
      a->v[a->n++] = (char *)(uintptr_t)"-u";
      a->v[a->n++] = (char *)(uintptr_t)ks[i];
    }
  }
  return NCOK;
}

/* runs noqtis gpg (or gpgv) with pre, then the key arguments, then
 * post */
static int rungpg(int isv, const char *const *pre, int np, const kargs *k,
                  int withkeys, const char *const *post, int npo) {
  char *v[KARGV + 16]; /* the program, pre (8 at most), post (2) */
  int n = 0, i;
  v[n++] = (char *)(uintptr_t)(isv ? "gpgv" : "gpg");
  for (i = 0; i < np; i++) v[n++] = (char *)(uintptr_t)pre[i];
  for (i = 0; i < k->n; i++) {
    /* gpgv takes the keyrings and the folder, not -u */
    if (!withkeys && strcmp(k->v[i], "-u") == 0) {
      i++;
      continue;
    }
    v[n++] = k->v[i];
  }
  for (i = 0; i < npo; i++) v[n++] = (char *)(uintptr_t)post[i];
  v[n] = NULL;
  return ncgpgrun(n, v, isv);
}

/* signs path detached (armored) into sig, and checks it */
static int sigfile(const kargs *k, int nk, const char *pwfd,
                   const char *path, const char *sig, int clear) {
  const char *pre[8];
  const char *post[2];
  char need[16];
  int np = 0, rc;
  pre[np++] = "--yes";
  pre[np++] = clear ? "--clearsign" : "-abs";
  pre[np++] = "-o";
  pre[np++] = sig;
  if (pwfd != NULL) {
    pre[np++] = "--passphrase-fd";
    pre[np++] = pwfd;
  }
  post[0] = path;
  rc = rungpg(0, pre, np, k, 1, post, 1);
  if (rc != NCOK) return rc;
  /* what was written verifies, with every key's signature */
  snprintf(need, sizeof need, "%d", nk);
  np = 0;
  pre[np++] = "-q";
  pre[np++] = "--signatures";
  pre[np++] = need;
  post[0] = sig;
  post[1] = path;
  rc = rungpg(1, pre, np, k, 0, post, clear ? 1 : 2);
  if (rc != NCOK)
    ncmsg(NULL, "%s was written but does not verify: do not publish it",
          ncesc(sig));
  return rc;
}

static int join2(char *o, size_t cap, const char *a, const char *b) {
  size_t x = strlen(a), y = strlen(b);
  if (x + y + 2 > cap) {
    ncmsg(NULL, "the path %s/%s is too long", ncesc(a), ncesc(b));
    return NCUSE;
  }
  memcpy(o, a, x);
  o[x] = '/';
  memcpy(o + x + 1, b, y + 1);
  return NCOK;
}

/* ---- apt ---- */

#define APTCONF "/etc/apt/apt.conf.d/50noqtis-gpgv"
#define APTLINK "/usr/lib/noqtis/apt-gpgv"

static int aptsign(const char *dir, const kargs *k, int nk,
                   const char *pwfd) {
  char rel[4200], inr[4200], gpg[4200];
  if (join2(rel, sizeof rel, dir, "Release") != NCOK ||
      join2(inr, sizeof inr, dir, "InRelease") != NCOK ||
      join2(gpg, sizeof gpg, dir, "Release.gpg") != NCOK)
    return NCUSE;
  if (!ncisreg(rel)) {
    ncmsg("apt", "%s: no Release file (give the dists/<suite> folder)",
          ncesc(dir));
    return NCUSE;
  }
  if (sigfile(k, nk, pwfd, rel, inr, 1) != NCOK ||
      sigfile(k, nk, pwfd, rel, gpg, 0) != NCOK)
    return NCUSE;
  printf("%s and %s: signed by %d keys, verified\n", inr, gpg, nk);
  return NCOK;
}

#ifndef _WIN32
static int selfexe(char *o, size_t cap) {
  if (!ncexe(o, cap)) {
    ncmsg("apt", "cannot tell where this program is");
    return NCUSE;
  }
  return NCOK;
}

/* path and every folder above it owned by root and writable by no
 * one else: apt runs the program of its GPGVCommand as root */
static int rootonly(const char *path) {
  char p[4200];
  size_t n = strlen(path);
  struct stat st;
  if (n == 0 || n >= sizeof p || path[0] != '/') return 0;
  memcpy(p, path, n + 1);
  for (;;) {
    char *s;
    if (stat(p, &st) != 0 || st.st_uid != 0 ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
      return 0;
    s = strrchr(p, '/');
    if (s == p && p[1] == '\0') return 1;
    if (s == p)
      p[1] = '\0';
    else
      *s = '\0';
  }
}

/* the uid taken for root's (0; in a build with test hooks, NQTESTROOT
 * when set, so tests/cli/hook.sh can be root without being it), and
 * whether this run is root's */
static int asroot(uid_t *ru) {
  *ru = 0;
#ifdef NQTEST
  {
    const char *t = getenv("NQTESTROOT");
    if (t != NULL && *t != '\0') {
      *ru = (uid_t)strtoul(t, NULL, 10);
      return 1;
    }
  }
#endif
  return geteuid() == 0;
}

/* how hookdir opens each folder on the way: to walk from, not to read.
 * O_PATH where there is one, as a sandbox may let a folder deep down be
 * written while / itself cannot be read (Homebrew's Landlock sandbox on
 * Linux grants reading beneath each folder in /, not / itself) */
#ifdef O_PATH
#define HKOPEN (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#else
#define HKOPEN (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#endif

/* The folder of the absolute path, its links resolved (realpath) and
 * then opened from / one component at a time with O_NOFOLLOW, so what
 * was looked at is what is held; with mk the last folder is made when it
 * is missing (0755). With root, / and every folder on the way must be
 * root's (or ru's) and writable by no group or others, else -1 with
 * errno EPERM. The descriptor, or -1 (errno); bn gets the last
 * component (bc bytes of room), and rp, when not NULL, the path through
 * the folder resolved, the one looked at (rc bytes of room). */
static int hookdir(const char *path, int mk, int root, uid_t ru, char *bn,
                   size_t bc, char *rp, size_t rc) {
  char d[4200], r[PATH_MAX + 4200], *s;
  const char *b = strrchr(path, '/'), *nm = b != NULL ? b + 1 : path;
  size_t n = b != NULL ? (size_t)(b - path) : 0;
  int fd;
  if (*nm == '\0' || strlen(nm) >= bc || n >= sizeof d) {
    errno = EINVAL;
    return -1;
  }
  ncscpy(bn, bc, nm);
  /* the folder: "." for a name alone, "/" for one in / */
  memcpy(d, path, n);
  ncscpy(d + n, sizeof d - n, b == NULL ? "." : n == 0 ? "/" : "");
  if (realpath(d, r) == NULL) {
    /* only the last folder may be missing, to be made */
    char *p = strrchr(d, '/');
    if (!mk || errno != ENOENT || p == NULL || p[1] == '\0')
      return -1;
    *p = '\0';
    if (realpath(*d != '\0' ? d : "/", r) == NULL)
      return -1;
    if (strlen(r) + 2 + strlen(p + 1) >= sizeof r) {
      errno = ENAMETOOLONG;
      return -1;
    }
    if (strcmp(r, "/") != 0) ncscat(r, sizeof r, "/");
    ncscat(r, sizeof r, p + 1);
  }
  if (rp != NULL &&
      snprintf(rp, rc, "%s%s%s", r, strcmp(r, "/") != 0 ? "/" : "", bn) >=
          (int)rc) {
    errno = ENAMETOOLONG;
    return -1;
  }
  fd = open("/", HKOPEN);
  s = r;
  for (;;) {
    struct stat st;
    char *e;
    int nfd;
    if (fd < 0) return -1;
    if (root && (fstat(fd, &st) != 0 || (st.st_uid != 0 && st.st_uid != ru) ||
                 (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)) {
      close(fd);
      errno = EPERM;
      return -1;
    }
    while (*s == '/') s++;
    if (*s == '\0') return fd;
    if ((e = strchr(s, '/')) != NULL) *e = '\0';
    nfd = openat(fd, s, HKOPEN);
    if (nfd < 0 && errno == ENOENT && mk && e == NULL &&
        mkdirat(fd, s, 0755) == 0)
      nfd = openat(fd, s, HKOPEN);
    if (nfd < 0) {
      int er = errno;
      close(fd);
      errno = er;
      return -1;
    }
    close(fd);
    fd = nfd;
    s = e != NULL ? e + 1 : s + strlen(s);
  }
}

static int hookno(const char *link, const char *conf) {
  ncmsg("apt", "the folder of %s or of %s, or a folder above it, is not "
        "root's alone (owned by another user, or writable by a group or "
        "others): apt would run as root what another user put there",
        ncesc(link), ncesc(conf));
  return NCUSE;
}

/* a path apt.conf can hold between quotes: nothing that would end or
 * escape them */
static int quotable(const char *p) {
  for (; *p != '\0'; p++)
    if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20 || *p == 0x7f)
      return 0;
  return 1;
}

static int hook(int on, const char *link, const char *conf) {
  char self[4200], line[PATH_MAX + 5600], bn[1024], tn[32];
  char rl[PATH_MAX + 5300], rcf[PATH_MAX + 5300];
  struct stat st;
  uid_t ru;
  int root = asroot(&ru), d;
  /* the link goes into apt.conf between quotes: an absolute path with
   * nothing that would end or escape them */
  if (link[0] != '/' || !quotable(link)) {
    ncmsg("apt", "--link %s: an absolute path without quotes, backslashes "
          "or control characters", ncesc(link));
    return NCUSE;
  }
  /* by that name gpgv knows that apt runs it, and takes nothing from
   * the environment that would lower what it asks (noqtis-gpg(1)) */
  if (strcmp(strrchr(link, '/'), "/apt-gpgv") != 0) {
    ncmsg("apt", "--link %s: the link must be named apt-gpgv, by which "
          "noqtis knows that apt runs it", ncesc(link));
    return NCUSE;
  }
  if (!on) {
    int rc = NCOK;
    struct stat ts, ss;
    if ((d = hookdir(link, 0, root, ru, bn, sizeof bn, NULL, 0)) < 0 &&
        errno == EPERM)
      return hookno(link, conf);
    /* the conf goes only with a link that is this program's, or none:
     * a link to another program that is there (a noqtis in
     * /usr/local/bin) is that program's hook, which its conf serves, and
     * both are left alone, as the package's removal scripts leave them */
    if (d < 0 && errno != ENOENT) {
      ncmsg("apt", "cannot remove %s: %s", ncesc(link), strerror(errno));
      return NCUSE;
    }
    if (d >= 0 && fstatat(d, bn, &st, AT_SYMLINK_NOFOLLOW) == 0) {
      if (!S_ISLNK(st.st_mode)) {
        ncmsg("apt", "%s is not a link: left alone, and so is %s",
              ncesc(link), ncesc(conf));
        rc = NCUSE;
      } else if (fstatat(d, bn, &ts, 0) == 0 &&
                 (!ncexe(self, sizeof self) || stat(self, &ss) != 0 ||
                  ts.st_dev != ss.st_dev || ts.st_ino != ss.st_ino)) {
        ssize_t k = readlinkat(d, bn, self, sizeof self - 1);
        self[k > 0 ? k : 0] = '\0';
        ncmsg("apt", "%s leads to %s, another program, whose hook it is: "
              "left alone, and so is %s (remove it with that program)",
              ncesc(link), ncesc(self), ncesc(conf));
        rc = NCUSE;
      } else if (unlinkat(d, bn, 0) != 0 && errno != ENOENT) {
        ncmsg("apt", "cannot remove %s: %s", ncesc(link), strerror(errno));
        rc = NCUSE;
      }
    }
    if (d >= 0)
      close(d);
    if (rc != NCOK) return rc;
    if ((d = hookdir(conf, 0, root, ru, bn, sizeof bn, NULL, 0)) < 0 &&
        errno == EPERM)
      return hookno(link, conf);
    if ((d < 0 && errno != ENOENT) ||
        (d >= 0 && unlinkat(d, bn, 0) != 0 && errno != ENOENT)) {
      ncmsg("apt", "cannot remove %s: %s", conf, strerror(errno));
      rc = NCUSE;
    }
    if (d >= 0)
      close(d);
    if (rc == NCOK) printf("removed %s and %s\n", conf, link);
    return rc;
  }
  /* sources not signed by noqtis keys go to the system's gpgv */
  if (access("/usr/bin/gpgv", X_OK) != 0 &&
      access("/usr/bin/gpgv-sq", X_OK) != 0) {
    ncmsg("apt", "/usr/bin/gpgv is missing: install the gpgv package "
          "first, which checks the sources signed by other keys (with "
          "the hook, apt no longer runs sqv)");
    return NCUSE;
  }
  if (selfexe(self, sizeof self) != NCOK) return NCUSE;
  /* run by root, the hook makes apt run this program as root: refused
   * when another user could replace it */
  if (geteuid() == 0 && !rootonly(self)) {
    ncmsg("apt", "%s, or a folder above it, is not root's alone (owned by "
          "another user, or writable by a group or others): apt would run "
          "it as root. Install noqtis where only root writes, such as "
          "/usr/bin or /usr/local/bin, and run the hook from there",
          ncesc(self));
    return NCUSE;
  }
  /* the conf's folder root's alone too, looked at before anything is
   * made */
  if ((d = hookdir(conf, 0, root, ru, bn, sizeof bn, rcf, sizeof rcf)) <
      0) {
    if (errno == EPERM) return hookno(link, conf);
    ncmsg("apt", "cannot write %s: %s", ncesc(conf), strerror(errno));
    return NCUSE;
  }
  close(d);
  /* the link is made beside its name and renamed over it, in its
   * folder held open: as root that folder and every one above it must
   * be root's alone, or another user could put another program there,
   * or a link in place of a folder, for apt to run as root */
  if ((d = hookdir(link, 1, root, ru, bn, sizeof bn, rl, sizeof rl)) < 0) {
    if (errno == EPERM) return hookno(link, conf);
    ncmsg("apt", "cannot make the folder of %s: %s", ncesc(link),
          strerror(errno));
    return NCUSE;
  }
  /* as root, apt.conf names the link, and the conf is written, by the
   * path looked at, its links resolved: a link on the path as given,
   * which may sit in a folder another user writes, could be pointed
   * elsewhere later, and apt would run what it then leads to as root */
  if (root) {
    if (!quotable(rl)) {
      ncmsg("apt", "--link %s: its folder resolves to a path with quotes, "
            "backslashes or control characters", ncesc(link));
      close(d);
      return NCUSE;
    }
    link = rl;
    conf = rcf;
  }
  if (fstatat(d, bn, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
      !S_ISLNK(st.st_mode)) {
    ncmsg("apt", "%s exists and is not a link: left alone", ncesc(link));
    close(d);
    return NCUSE;
  }
  {
    uint8_t rb[8];
    int k, rc = -1;
    for (k = 0; k < 4 && rc != 0; k++) {
      int j;
      if (nqrand(rb, sizeof rb) != NQOK) break;
      memcpy(tn, ".noqtis.", 8);
      for (j = 0; j < 8; j++) {
        tn[8 + 2 * j] = "0123456789abcdef"[rb[j] >> 4];
        tn[9 + 2 * j] = "0123456789abcdef"[rb[j] & 15];
      }
      memcpy(tn + 24, ".tmp", 5);
      rc = symlinkat(self, d, tn);
      if (rc != 0 && errno != EEXIST) break;
    }
    if (rc == 0 && renameat(d, tn, d, bn) != 0) {
      int e = errno;
      (void)unlinkat(d, tn, 0);
      errno = e;
      rc = -1;
    }
    if (rc != 0) {
      ncmsg("apt", "cannot make the link %s: %s", ncesc(link),
            strerror(errno));
      close(d);
      return NCUSE;
    }
  }
  close(d);
  /* apt 2.x hands it to apt-key, which reads it with apt-config; apt
   * 3.x runs it itself, and no longer sqv */
  snprintf(line, sizeof line,
           "// noqtis apt hook install: apt checks signatures with noqtis "
           "gpgv,\n// which hands sources signed by other keys to "
           "/usr/bin/gpgv.\nAPT::Key::GPGVCommand \"%s\";\n",
           link);
  if (ncwr(conf, (const uint8_t *)line, strlen(line), 1, 0) != NQOK) {
    ncwfail("apt", conf, 1);
    return NCUSE;
  }
  printf("%s -> %s\n%s: APT::Key::GPGVCommand \"%s\"\n", link, self, conf,
         link);
  return NCOK;
}
#endif

int ncapt(int argc, char **argv) {
  const char *ks[NCMAXV], *home = NULL, *pwfd = NULL, *link = APTLINK;
  const char *conf = APTCONF;
  int nk = 0, np, help = 0;
  kargs k;
  ncopt o[] = {{'k', "key", NCMANY, ks, &nk},
               {'\0', "homedir", 1, &home, NULL},
               {'\0', "passphrase-fd", 1, &pwfd, NULL},
               {'\0', "link", 1, &link, NULL},
               {'\0', "conf", 1, &conf, NULL}};
  if (ncargs("apt", argc, argv, o, sizeof o / sizeof o[0], &np, &help) !=
      NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "apt");
    return NCOK;
  }
  if (np == 2 && strcmp(argv[0], "sign") == 0) {
    if (keyargs("apt", ks, nk, home, &k) != NCOK) return NCUSE;
    return aptsign(argv[1], &k, nk, pwfd);
  }
  if (np == 2 && strcmp(argv[0], "hook") == 0 && nk == 0 && home == NULL &&
      (strcmp(argv[1], "install") == 0 || strcmp(argv[1], "remove") == 0)) {
#ifdef _WIN32
    ncmsg("apt", "apt hook is for Debian and Ubuntu systems");
    return NCUSE;
#else
    return hook(strcmp(argv[1], "install") == 0, link, conf);
#endif
  }
  ncuse(stderr, "apt");
  return NCUSE;
}

/* ---- rpm ---- */

#ifndef _WIN32
/* runs v (a NULL-terminated argument list) and waits: its exit status,
 * or -1 */
static int run(char *const *v) {
  pid_t p;
  int s;
  fflush(NULL);
  p = fork();
  if (p < 0) return -1;
  if (p == 0) {
    execvp(v[0], v);
    fprintf(stderr, "noqtis rpm: cannot run %s: %s\n", v[0],
            strerror(errno));
    _exit(127);
  }
  while (waitpid(p, &s, 0) < 0)
    if (errno != EINTR) return -1;
  return WIFEXITED(s) ? WEXITSTATUS(s) : -1;
}

/* s into o for an rpm macro's value: % doubled, so rpm expands
 * nothing in it; -1 when it does not fit or holds a character rpm would
 * split or end the value at (sp: spaces too, for a value rpm does not
 * quote) */
static int rpmval(char *o, size_t cap, const char *s, int sp) {
  size_t j = 0;
  for (; *s != '\0'; s++) {
    unsigned char c = (unsigned char)*s;
    if (c < 0x20 || c == 0x7f || c == '\\' || c == '"' || c == '\'' ||
        (sp && c == ' '))
      return -1;
    if (j + 3 > cap) return -1;
    if (c == '%') o[j++] = '%';
    o[j++] = (char)c;
  }
  o[j] = '\0';
  return 0;
}

/* every key adds its own version 6 signature to the package, made by
 * this program through a link named noqtis-gpg; the passphrase (pw, pn
 * bytes, or NULL) reaches it through a pipe, never the environment.
 * The first key's run is --resign, which drops the signatures the
 * package had (version 4 RSA ones too, which rpm 4 would still report),
 * unless keep */
static int rpmpkg(const char *path, const char **ks, int nk,
                  const kargs *k, const char *gl, const uint8_t *pw,
                  size_t pn, int keep) {
  int i, rc;
  for (i = 0; i < nk; i++) {
    char d1[4400], d2[4400], d3[4500], kr[4300], id[200];
    char *v[16];
    int n = 0, fd[2] = {-1, -1};
    if (rpmval(id, sizeof id, k->fp[i], 0) != 0 ||
        (ncisreg(ks[i]) && rpmval(kr, sizeof kr, k->kf[i], 1) != 0)) {
      ncmsg("rpm", "-k %s: rpmsign takes no key file or name with spaces, "
            "quotes, backslashes or control characters", ncesc(ks[i]));
      return NCUSE;
    }
    snprintf(d1, sizeof d1, "__gpg %s", gl);
    snprintf(d2, sizeof d2, "_openpgp_sign_id %s", id);
    d3[0] = '\0';
    if (ncisreg(ks[i]))
      snprintf(d3, sizeof d3, "--keyring %s", kr);
    if (pw != NULL) {
      size_t w = 0;
      if (pipe(fd) != 0) {
        ncmsg("rpm", "cannot make a pipe: %s", strerror(errno));
        return NCUSE;
      }
      /* the passphrase fits a pipe's buffer: written whole, then the
       * end, before rpmsign runs */
      while (w < pn) {
        ssize_t g = write(fd[1], pw + w, pn - w);
        if (g <= 0) break;
        w += (size_t)g;
      }
      close(fd[1]);
      if (w < pn) {
        close(fd[0]);
        ncmsg("rpm", "cannot write the passphrase to a pipe");
        return NCUSE;
      }
      snprintf(d3 + strlen(d3), sizeof d3 - strlen(d3),
               "%s--passphrase-fd %d", d3[0] != '\0' ? " " : "", fd[0]);
    }
    v[n++] = (char *)(uintptr_t)"rpmsign";
    v[n++] = (char *)(uintptr_t)"--rpmv6";
    v[n++] = (char *)(uintptr_t)"--define";
    v[n++] = d1;
    v[n++] = (char *)(uintptr_t)"--define";
    v[n++] = d2;
    if (d3[0] != '\0') {
      memmove(d3 + 25, d3, strlen(d3) + 1);
      memcpy(d3, "_gpg_sign_cmd_extra_args ", 25);
      v[n++] = (char *)(uintptr_t)"--define";
      v[n++] = d3;
    }
    v[n++] = (char *)(uintptr_t)(i == 0 && !keep ? "--resign"
                                                 : "--addsign");
    v[n++] = (char *)(uintptr_t)path;
    v[n] = NULL;
    rc = run(v);
    if (fd[0] >= 0) close(fd[0]);
    if (rc != 0) {
      ncmsg("rpm", "rpmsign %s with %s: %s", ncesc(path), ncesc(k->fp[i]),
            rc < 0 ? "did not run" : "failed");
      return NCUSE;
    }
  }
  return NCOK;
}
#endif

int ncrpm(int argc, char **argv) {
  const char *ks[NCMAXV], *home = NULL, *pwfd = NULL;
  int nk = 0, np, help = 0, i, ret = NCOK, keep = 0;
  kargs k;
  ncopt o[] = {{'k', "key", NCMANY, ks, &nk},
               {'\0', "homedir", 1, &home, NULL},
               {'\0', "passphrase-fd", 1, &pwfd, NULL},
               {'\0', "keep-signatures", 0, NULL, &keep}};
#ifndef _WIN32
  char tmp[64] = "", gl[128] = "", self[4200];
  uint8_t *pw = NULL;
  size_t pn = 0;
#endif
  if (ncargs("rpm", argc, argv, o, sizeof o / sizeof o[0], &np, &help) !=
      NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "rpm");
    return NCOK;
  }
  if (np < 2 || strcmp(argv[0], "sign") != 0) {
    ncuse(stderr, "rpm");
    return NCUSE;
  }
  ncnocore();
  if (keyargs("rpm", ks, nk, home, &k) != NCOK) return NCUSE;
  for (i = 1; i < np && ret == NCOK; i++) {
    const char *p = argv[i];
    size_t l = strlen(p);
    if (ncisdir(p)) {
      char rd[4200], md[4200], asc[4200];
      if (join2(rd, sizeof rd, p, "repodata") != NCOK ||
          join2(md, sizeof md, rd, "repomd.xml") != NCOK ||
          join2(asc, sizeof asc, rd, "repomd.xml.asc") != NCOK) {
        ret = NCUSE;
        break;
      }
      if (!ncisreg(md)) {
        ncmsg("rpm", "%s: no repodata/repomd.xml (run createrepo_c "
              "first)", ncesc(p));
        ret = NCUSE;
        break;
      }
      ret = sigfile(&k, nk, pwfd, md, asc, 0);
      if (ret == NCOK) printf("%s: signed by %d keys, verified\n", asc, nk);
      continue;
    }
    if (l < 4 || strcmp(p + l - 4, ".rpm") != 0 || !ncisreg(p)) {
      ncmsg("rpm", "%s is neither a .rpm file nor a repository folder",
            ncesc(p));
      ret = NCUSE;
      break;
    }
#ifdef _WIN32
    ncmsg("rpm", "packages are signed through rpmsign, on Linux");
    return NCUSE;
#else
    if (gl[0] == '\0') {
      /* rpm runs %__gpg: a link named noqtis-gpg makes this program
       * noqtis gpg */
      if (selfexe(self, sizeof self) != NCOK) {
        ret = NCUSE;
        break;
      }
      ncscpy(tmp, sizeof tmp, "/tmp/noqtis-rpm.XXXXXX");
      if (mkdtemp(tmp) == NULL) {
        ncmsg("rpm", "cannot make a temporary folder: %s", strerror(errno));
        tmp[0] = '\0';
        ret = NCUSE;
        break;
      }
      snprintf(gl, sizeof gl, "%s/noqtis-gpg", tmp);
      if (symlink(self, gl) != 0) {
        ncmsg("rpm", "cannot make %s: %s", gl, strerror(errno));
        gl[0] = '\0';
        ret = NCUSE;
        break;
      }
      if (home != NULL) setenv("NOQTIS_PGP_HOME", home, 1);
      if (pwfd != NULL) {
        ncpw po = {NULL, NULL};
        po.fd = pwfd;
        if (ncpwget("rpm", &po, &pw, &pn) != NCOK) {
          ret = NCUSE;
          break;
        }
      }
    }
    ret = rpmpkg(p, ks, nk, &k, gl, pw, pn, keep);
    if (ret == NCOK) printf("%s: signed by %d keys\n", p, nk);
#endif
  }
#ifndef _WIN32
  if (gl[0] != '\0') (void)ncrmfile(gl);
  if (tmp[0] != '\0') (void)ncrmdir(tmp);
  if (pw != NULL) ncfree(pw, NQPWLEN, 1);
#endif
  return ret;
}
