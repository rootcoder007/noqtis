/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * noqtis apt and noqtis rpm: repositories signed with post-quantum
 * OpenPGP keys, through noqtis gpg (gpg.c). apt sign writes InRelease
 * and Release.gpg, apt hook makes apt check with noqtis gpgv; rpm sign
 * signs packages through rpmsign and a repository's repomd.xml.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L /* symlink, mkdtemp, setenv */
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

static int hook(int on, const char *link, const char *conf) {
  char self[4200], line[4400];
  struct stat st;
  const char *c;
  /* the link goes into apt.conf between quotes: an absolute path with
   * nothing that would end or escape them */
  for (c = link; *c != '\0'; c++)
    if (*c == '"' || *c == '\\' || (unsigned char)*c < 0x20 || *c == 0x7f)
      break;
  if (link[0] != '/' || *c != '\0') {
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
    if (lstat(link, &st) == 0 && !S_ISLNK(st.st_mode)) {
      ncmsg("apt", "%s is not a link: left alone", ncesc(link));
      rc = NCUSE;
    } else if (ncrmfile(link) != 0 && errno != ENOENT) {
      ncmsg("apt", "cannot remove %s: %s", ncesc(link), strerror(errno));
      rc = NCUSE;
    }
    if (ncrmfile(conf) != 0 && errno != ENOENT) {
      ncmsg("apt", "cannot remove %s: %s", conf, strerror(errno));
      rc = NCUSE;
    }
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
  {
    char d[4200];
    size_t l = strlen(link);
    char *s;
    if (l >= sizeof d) return NCUSE;
    memcpy(d, link, l + 1);
    s = strrchr(d, '/');
    if (s != NULL && s != d) {
      *s = '\0';
      if (mkdir(d, 0755) != 0 && errno != EEXIST) {
        ncmsg("apt", "cannot make %s: %s", d, strerror(errno));
        return NCUSE;
      }
    }
  }
  if (lstat(link, &st) == 0) {
    if (!S_ISLNK(st.st_mode)) {
      ncmsg("apt", "%s exists and is not a link: left alone",
            ncesc(link));
      return NCUSE;
    }
    (void)ncrmfile(link);
  }
  if (symlink(self, link) != 0) {
    ncmsg("apt", "cannot make the link %s: %s", ncesc(link),
          strerror(errno));
    return NCUSE;
  }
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
      strcpy(tmp, "/tmp/noqtis-rpm.XXXXXX");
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
