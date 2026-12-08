/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over noqtis gpg and gpgv (cli/gpg.c): their command
 * line and the files they read, in a sandbox folder holding an Ed25519
 * key in the keyring folder h (h/k, its certificate h/k.pub: fast, as
 * the parsing here does not depend on the algorithm; fpq87 has
 * ML-DSA-87+Ed448), a file d, its detached signature d.asc and its
 * cleartext signature c.asc. The first byte of an input picks how the
 * rest is used:
 *   0  as the signature file of gpg --verify s d (armored or binary
 *      packets: the packet reader, the armor, the status lines)
 *   1  as the file of gpgv s alone (a cleartext signature, a signed
 *      message)
 *   2  as the keyring of gpgv --keyring r d.asc d
 *   3  cut at NUL bytes into the arguments of gpg (the option reader,
 *      signing and verifying with the sandbox's files)
 *   4  the same for gpgv
 * The verdict must hold: a file the key did not sign never verifies.
 * Arguments may not hold "://", "..", "fd" (no descriptor of the
 * fuzzer's is written or read) or start with "/"; a run that changed
 * the sandbox is followed by a fresh one. Built with the CLI's sources
 * under -Dmain=nqclimain (fuzz/build.sh). */
#define _POSIX_C_SOURCE 200809L
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int nqclimain(int argc, char **argv);
int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define MAXA 16
#define MAXL 512

static char box[512], home[1024];
/* the input's files, beside the sandbox: writing them changes nothing
 * the snapshot covers */
static char fs[600], fr[600], fe[600];
static int nul = -1, keep[2] = {-1, -1};
static unsigned long snap;

static void quiet(int on) {
  fflush(stdout);
  fflush(stderr);
  if (on) {
    keep[0] = dup(1);
    keep[1] = dup(2);
    dup2(nul, 1);
    dup2(nul, 2);
  } else {
    dup2(keep[0], 1);
    dup2(keep[1], 2);
    close(keep[0]);
    close(keep[1]);
  }
}

static void rmtree(const char *p) {
  struct stat st;
  if (lstat(p, &st) != 0) return;
  if (S_ISDIR(st.st_mode)) {
    DIR *d = opendir(p);
    struct dirent *e;
    char q[1024];
    if (d != NULL) {
      while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
          continue;
        snprintf(q, sizeof q, "%s/%s", p, e->d_name);
        rmtree(q);
      }
      closedir(d);
    }
    rmdir(p);
  } else {
    unlink(p);
  }
}

static unsigned long walk(const char *p, unsigned long h) {
  struct stat st;
  DIR *d;
  struct dirent *e;
  char q[1024];
  const char *c;
  if (lstat(p, &st) != 0) return h * 31u + 7u;
  for (c = p; *c; c++) h = h * 131u + (unsigned char)*c;
  h = h * 31u + (unsigned long)st.st_size;
  h = h * 31u + (unsigned long)st.st_mode;
  h = h * 31u + (unsigned long)st.st_ino;
  h = h * 31u + (unsigned long)st.st_ctime;
  if (!S_ISDIR(st.st_mode) || (d = opendir(p)) == NULL) return h;
  while ((e = readdir(d)) != NULL) {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
      continue;
    snprintf(q, sizeof q, "%s/%s", p, e->d_name);
    h ^= walk(q, 0);
  }
  closedir(d);
  return h;
}

static void put(const char *name, const uint8_t *b, size_t n) {
  FILE *f = fopen(name, "wb");
  if (f == NULL) abort();
  if (n > 0 && fwrite(b, 1, n, f) != n) abort();
  fclose(f);
}

/* runs the tool with a NULL-terminated list of arguments */
static int cli(const char *a0, ...) {
  char *v[MAXA + 2];
  int n = 0;
  va_list ap;
  const char *a;
  v[n++] = (char *)"noqtis";
  v[n++] = (char *)a0;
  va_start(ap, a0);
  while ((a = va_arg(ap, const char *)) != NULL && n < MAXA + 1)
    v[n++] = (char *)a;
  va_end(ap);
  v[n] = NULL;
  return nqclimain(n, v);
}

static void make(void) {
  rmtree(box);
  if (mkdir(box, 0700) != 0 || chdir(box) != 0 || mkdir("h", 0700) != 0)
    abort();
  if (cli("pgp", "keygen", "-a", "ed25519", "--sign-only", "-n",
          "Fuzz <f@example.org>", "-o", "h/k", NULL) != 0)
    abort();
  put("d", (const uint8_t *)"Origin: fuzz\n- dash\n", 20);
  if (cli("gpg", "-u", "Fuzz", "-ab", "-o", "d.asc", "d", NULL) != 0 ||
      cli("gpg", "-u", "Fuzz", "--clearsign", "-o",
          "c.asc", "d", NULL) != 0)
    abort();
  snap = walk(".", 0);
  if (chdir(home) != 0) abort();
}

static void done(void) {
  rmtree(box);
  unlink(fs);
  unlink(fr);
  unlink(fe);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  const char *t = getenv("TMPDIR");
  (void)argc;
  (void)argv;
  snprintf(box, sizeof box, "%s/nqfgpg.%ld", t != NULL && *t ? t : "/tmp",
           (long)getpid());
  snprintf(fs, sizeof fs, "%s.s", box);
  snprintf(fr, sizeof fr, "%s.r", box);
  snprintf(fe, sizeof fe, "%s.e", box);
  put(fe, (const uint8_t *)"Origin: other\n", 14);
  if (getcwd(home, sizeof home) == NULL) abort();
  /* the keyring folder is in the sandbox, never the user's */
  {
    char h[600];
    snprintf(h, sizeof h, "%s/h", box);
    setenv("NOQTIS_PGP_HOME", h, 1);
  }
  unsetenv("NOQTIS_PGP_PASS");
  unsetenv("NOQTIS_GPG_SIGNATURES");
  /* gpgv hands a keyring without a key of noqtis to the system gpgv by
   * exec, which would replace the fuzzer: this says it is noqtis */
  setenv("NOQTIS_GPGV_SYSTEM", "1", 1);
  if (freopen("/dev/null", "r", stdin) == NULL) abort();
  nul = open("/dev/null", O_WRONLY);
  if (nul < 0) abort();
  quiet(1);
  make();
  quiet(0);
  atexit(done);
  return 0;
}

static int allowed(const char *a) {
  return strstr(a, "://") == NULL && strstr(a, "..") == NULL &&
         strstr(a, "fd") == NULL && a[0] != '/';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char *v[MAXA + 3], buf[MAXA][MAXL + 1];
  size_t i = 1, k;
  int n = 0, rc, mode;
  if (size == 0 || size > 65536) return 0;
  mode = data[0] % 5;
  if (mode >= 3) {
    v[n++] = (char *)"noqtis";
    v[n++] = (char *)(mode == 3 ? "gpg" : "gpgv");
    while (i < size && n < MAXA + 2) {
      k = 0;
      while (i < size && data[i] != 0 && k < MAXL)
        buf[n - 2][k++] = (char)data[i++];
      buf[n - 2][k] = '\0';
      while (i < size && data[i] != 0) i++;
      i++;
      if (!allowed(buf[n - 2])) return 0;
      v[n] = buf[n - 2];
      n++;
    }
    v[n] = NULL;
  }
  quiet(1);
  if (chdir(box) != 0) abort();
  switch (mode) {
  case 0:
    put(fs, data + 1, size - 1);
    rc = cli("gpg", "--keyring", "./h/k.pub", "--status-fd", "1", "--verify",
             fs, "d", NULL);
    (void)rc;
    break;
  case 1:
    put(fs, data + 1, size - 1);
    rc = cli("gpgv", "--keyring", "./h/k.pub", "--status-fd", "1", fs, NULL);
    (void)rc;
    break;
  case 2:
    put(fr, data + 1, size - 1);
    rc = cli("gpgv", "--keyring", fr, "--status-fd", "1", "d.asc", "d",
             NULL);
    (void)rc;
    break;
  default:
    (void)nqclimain(n, v);
    break;
  }
  /* the verdict: the key signed only d, so no input verifies other
   * text under it */
  if (mode <= 1 &&
      cli("gpg", "--keyring", "./h/k.pub", "--verify", fs, fe, NULL) == 0) {
    quiet(0);
    abort();
  }
  if (chdir(box) != 0 || walk(".", 0) != snap) make();
  if (chdir(home) != 0) abort();
  quiet(0);
  return 0;
}
