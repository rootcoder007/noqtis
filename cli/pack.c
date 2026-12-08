/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis pack: reproducibility bundles. A bundle is a capsule whose data
 * record holds the environment and its lock files: `pack init` starts
 * one from a template, `pack build` records the environment, seals and
 * writes the single file (noqtis-bundle-1), `pack check` checks it
 * before it is shipped, `pack unpack` opens one. Each step is a command
 * the tool already has; this file only puts them in order. */
#include "cli.h"

#include <stdlib.h>
#include <string.h>

/* the templates: the code folder, the lock file and how it is made */
static const struct {
  const char *name;
  const char *code;
  const char *lock;
  const char *how;
} tmpl[] = {
    {"plain", "code", "the lock file of your language",
     "the package manager's lock command"},
    {"r", "R", "renv.lock", "renv::snapshot()"},
    {"python", "src", "uv.lock (or requirements.txt)",
     "uv lock (or pip freeze > requirements.txt)"}};

#define NTMPL (sizeof tmpl / sizeof tmpl[0])

/* an argument for a command run from here: the commands take argv as
 * main gives it, and none writes its strings */
static char *arg(const char *s) {
  union {
    const char *c;
    char *m;
  } u;
  u.c = s;
  return u.m;
}

static int pinit(int argc, char **argv) {
  const char *tn = "plain";
  const char *sub[3];
  char p[4200], rd[2048];
  int np, help, rc, n;
  size_t t, i;
  nqdrec *r;
  ncopt o[] = {{'t', "template", 1, &tn, NULL}};
  if (ncargs("pack init", argc, argv, o, 1, &np, &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "pack");
    return NCOK;
  }
  if (np != 1) {
    ncmsg("pack init", "give one folder (see `noqtis help pack`)");
    return NCUSE;
  }
  for (t = 0; t < NTMPL && strcmp(tn, tmpl[t].name) != 0; t++)
    ;
  if (t == NTMPL) {
    ncmsg("pack init", "--template %s: give plain, r or python", tn);
    return NCUSE;
  }
  snprintf(p, sizeof p, "%s/%s", argv[0], NQDFILE);
  if (ncexist(p)) {
    ncmsg("pack init", "%s already has a data record: it is started", argv[0]);
    return NCUSE;
  }
  if (!ncisdir(argv[0]) && ncmkdir(argv[0]) != NCOK) {
    ncmsg("pack init", "cannot make the folder %s%s", argv[0], ncwhy());
    return NCUSE;
  }
  sub[0] = "data";
  sub[1] = tmpl[t].code;
  sub[2] = "output";
  for (i = 0; i < 3; i++) {
    snprintf(p, sizeof p, "%s/%s", argv[0], sub[i]);
    if (!ncisdir(p) && ncmkdir(p) != NCOK) {
      ncmsg("pack init", "cannot make the folder %s%s", p, ncwhy());
      return NCUSE;
    }
  }
  n = snprintf(
      rd, sizeof rd,
      "# Reproducibility bundle\n\n"
      "Started with `noqtis pack init --template %s`.\n\n"
      "- `data/`: the input data. Record where each file came from:\n"
      "  `noqtis data add --url <url> . data/<file>`\n"
      "- `%s/`: the code that makes the results\n"
      "- `output/`: the results\n"
      "- %s: the package versions, from %s\n\n"
      "Build the bundle (environment, seal, one file) and check it before\n"
      "it is shipped:\n\n"
      "    noqtis pack build -k <key> -o ../bundle.nqb .\n"
      "    noqtis pack check -p <key>.pub ../bundle.nqb\n",
      tmpl[t].name, tmpl[t].code, tmpl[t].lock, tmpl[t].how);
  /* a README there is the project's own: kept */
  snprintf(p, sizeof p, "%s/README.md", argv[0]);
  if (n < 0 || (size_t)n >= sizeof rd ||
      (!ncexist(p) && ncwr(p, (const uint8_t *)rd, (size_t)n, 0, 0) != NCOK))
    return ncwfail("pack init", p, 0);
  if ((rc = nqdnew(&r)) != NQOK)
    return nclib("pack init", "a new record", rc);
  rc = ncdsave("pack init", argv[0], r);
  nqdrfree(r);
  if (rc == NCOK)
    printf("%s: started from the %s template\n", ncesc(argv[0]),
           tmpl[t].name);
  return rc;
}

/* The keys of a build, read as seal will read them: NCOK when they are a
 * signature key pair, else the reason said and NCUSE. */
/* 1 when path starts as a sealed stream of `noqtis box` does: "NQKF"
 * (one recipient), "NQKM" (several), or their armor */
static int isbox(const char *path) {
  static const char arm[] = "-----BEGIN " NCLBOX;
  char b[sizeof arm - 1];
  size_t n = 0;
  FILE *f = ncisdir(path) ? NULL : fopen(path, "rb");
  if (f != NULL) {
    n = fread(b, 1, sizeof b, f);
    fclose(f);
  }
  return (n >= 4 && (memcmp(b, "NQKF", 4) == 0 ||
                     memcmp(b, "NQKM", 4) == 0)) ||
         (n == sizeof b && memcmp(b, arm, sizeof b) == 0);
}

/* Opens the encrypted bundle file with the KEM secret key kp: unboxed
 * into a temporary file beside it (t, cap bytes), removed by a signal
 * and by ncdrop of the slot returned (-1 on failure, said). The box's
 * signature is checked against sp, or taken from any sender when sp is
 * NULL: the seal inside is what pack check verifies. */
static int popen1(const char *cmd, const char *file, const char *kp,
                  const char *sp, const ncpw *pwo, char *t, size_t cap) {
  char *av[12];
  int a = 0, sl = nctmpf(file, 1, t, cap);
  if (sl < 0) {
    ncmsg(cmd, "cannot write beside %s%s", file, ncwhy());
    return -1;
  }
  av[a++] = arg("unbox");
  av[a++] = arg("-k");
  av[a++] = arg(kp);
  if (sp != NULL) {
    av[a++] = arg("-s");
    av[a++] = arg(sp);
  } else {
    av[a++] = arg("--any-sender");
  }
  if (pwo->fd != NULL || pwo->env != NULL) {
    av[a++] = arg(pwo->fd != NULL ? "--pass-fd" : "--pass-env");
    av[a++] = arg(pwo->fd != NULL ? pwo->fd : pwo->env);
  }
  av[a++] = arg("-f");
  av[a++] = arg("-o");
  av[a++] = t;
  av[a++] = arg(file);
  av[a] = NULL;
  if (ncunbox(a, av) != NCOK) {
    ncdrop(sl);
    return -1;
  }
  return sl;
}

static int pkeys(const char *kp, const char *pp, const ncpw *pwo) {
  nckey sk = {{0, 0, NULL}, 0, NULL, 0}, pk = {{0, 0, NULL}, 0, NULL, 0};
  char dp[4200];
  int rc = NCUSE;
  if (pp == NULL) {
    if (snprintf(dp, sizeof dp, "%s.pub", kp) >= (int)sizeof dp) {
      ncmsg("pack build", "the key's path is too long");
      return NCUSE;
    }
    pp = dp;
  }
  if (nckrd("pack build", pp, &pk) != NCOK)
    return NCUSE;
  if (ncskrd("pack build", kp, pwo, "pass", &sk) != NCOK) {
    nckfree(&pk);
    return NCUSE;
  }
  if (sk.a.kem || pk.a.kem || sk.a.alg != pk.a.alg)
    ncmsg("pack build", "%s (%s) and %s (%s) are not a signature key pair",
          kp, sk.a.name, pp, pk.a.name);
  else
    rc = NCOK;
  nckfree(&sk);
  nckfree(&pk);
  return rc;
}

/* A build that a step refused: the record and the seal are put back as
 * they were, together, and rc is returned. */
static int pundo(ncsnap was[3], const char *dir, int rc) {
  if (ncsnapput(was, 3) != NCOK)
    ncmsg("pack build", "%s could not be put back as it was: check it "
          "(`noqtis check`) and build again", dir);
  else
    ncmsg("pack build", "%s is left as it was", dir);
  return rc;
}

static int pbuild(int argc, char **argv) {
  const char *kp = NULL, *pp = NULL, *fv = NULL, *out = NULL, *skp = NULL,
             *lk[NCMAXV], *to[NCMAXV];
  char *av[2 * NCMAXV + 12], tmp[4200];
  static const char *const keep[3] = {NQDFILE, "noqtis.json", "noqtis.sig"};
  ncsnap was[3];
  int np, help, nl = 0, nto = 0, force = 0, nof = 0, rc, k, a, sl;
  ncpw pwo = {NULL, NULL};
  ncopt o[] = {{'k', "key", 1, &kp, NULL},
               {'p', "pub", 1, &pp, NULL},
               {'\0', "pass-fd", 1, &pwo.fd, NULL},
               {'\0', "pass-env", 1, &pwo.env, NULL},
               {'\0', "format", 1, &fv, NULL},
               {'\0', "salt-key", 1, &skp, NULL},
               {'\0', "lock", NCMANY, lk, &nl},
               {'\0', "to", NCMANY, to, &nto},
               {'o', "out", 1, &out, NULL},
               {'f', "force", 0, NULL, &force},
               {'\0', "no-files", 0, NULL, &nof}};
  if (ncargs("pack build", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "pack");
    return NCOK;
  }
  if (kp == NULL || np != 1) {
    ncmsg("pack build", "give the key with -k and one folder (see `noqtis "
          "help pack`)");
    return NCUSE;
  }
  if (nof && out == NULL) {
    ncmsg("pack build", "--no-files shapes the bundle file: give it with -o");
    return NCUSE;
  }
  if (nto && out == NULL) {
    ncmsg("pack build", "--to encrypts the bundle file: give it with -o");
    return NCUSE;
  }
  if (!ncisdir(argv[0])) {
    ncmsg("pack build", "%s is not a folder", argv[0]);
    return NCUSE;
  }
  /* what the later steps would refuse is refused here, before the
   * record is rewritten: a refused build leaves the folder as it was */
  if (fv != NULL && strcmp(fv, "1") != 0 && strcmp(fv, "2") != 0 &&
      strcmp(fv, "3") != 0) {
    ncmsg("pack build", "--format %s: give 1, 2 or 3", fv);
    return NCUSE;
  }
  if (skp != NULL && fv != NULL && strcmp(fv, "3") != 0) {
    ncmsg("pack build", "--salt-key gives the salts of format 3 (--format "
          "3)");
    return NCUSE;
  }
  if (out != NULL && !force && ncexist(out))
    return ncwfail("pack build", out, force);
  if ((rc = pkeys(kp, pp, &pwo)) != NCOK)
    return rc;
  /* what no check ahead can foresee (a link among the files, a bundle
   * that cannot be written) is undone: the record and the seal are kept
   * as they were and put back when a step refuses */
  for (k = 0; k < 3; k++) {
    if ((rc = ncsnapget(&was[k], argv[0], keep[k])) != NCOK) {
      (void)ncsnapsay("pack build", &was[k], rc);
      while (k-- > 0)
        ncsnapfree(&was[k]);
      return NCUSE;
    }
  }
  /* an interrupt puts them back too, together, and removes the ones the
   * build makes where there were none */
  if (ncsnappend(was, 3, ncesc(argv[0])) != NCOK) {
    for (k = 0; k < 3; k++)
      ncsnapfree(&was[k]);
    return nclib("pack build", "memory", NQEMEM);
  }
  /* noqtis env [--lock <file>]... <dir> */
  a = 0;
  av[a++] = arg("env");
  for (k = 0; k < nl; k++) {
    av[a++] = arg("--lock");
    av[a++] = arg(lk[k]);
  }
  av[a++] = argv[0];
  av[a] = NULL;
  if ((rc = ncenv(a, av)) != NCOK)
    return pundo(was, argv[0], rc);
  /* noqtis seal -k <key> [-p <key.pub>] [--format <n>]
   * [--salt-key <file>] <dir> */
  a = 0;
  av[a++] = arg("seal");
  av[a++] = arg("-k");
  av[a++] = arg(kp);
  if (pp != NULL) {
    av[a++] = arg("-p");
    av[a++] = arg(pp);
  }
  if (fv != NULL) {
    av[a++] = arg("--format");
    av[a++] = arg(fv);
  }
  if (skp != NULL) {
    av[a++] = arg("--salt-key");
    av[a++] = arg(skp);
  }
  /* a descriptor's passphrase is kept from pkeys (ncskrd) */
  if (pwo.fd != NULL || pwo.env != NULL) {
    av[a++] = arg(pwo.fd != NULL ? "--pass-fd" : "--pass-env");
    av[a++] = arg(pwo.fd != NULL ? pwo.fd : pwo.env);
  }
  av[a++] = argv[0];
  av[a] = NULL;
  if ((rc = ncseal(a, av)) != NCOK)
    return pundo(was, argv[0], rc);
  if (out != NULL && nto == 0 &&
      (rc = ncbwr("pack build", argv[0], !nof, out, force)) != NCOK)
    return pundo(was, argv[0], rc);
  if (nto > 0) {
    /* the bundle in a temporary file beside out, removed by a signal and
     * after: noqtis box -s <key> -p <to>... -o <out> <bundle>, signed by
     * the sealer so a recipient can name the sender */
    if ((sl = nctmpf(out, 1, tmp, sizeof tmp)) < 0) {
      ncmsg("pack build", "cannot write beside %s%s", out, ncwhy());
      return pundo(was, argv[0], NCUSE);
    }
    /* a plaintext copy until boxed: owner-only from its creation,
     * whatever the umask, as ncbget's */
    ncpriv(1);
    rc = ncbwr("pack build", argv[0], !nof, tmp, 1);
    ncpriv(0);
    if (rc != NCOK) {
      ncdrop(sl);
      return pundo(was, argv[0], rc);
    }
    a = 0;
    av[a++] = arg("box");
    av[a++] = arg("-s");
    av[a++] = arg(kp);
    for (k = 0; k < nto; k++) {
      av[a++] = arg("-p");
      av[a++] = arg(to[k]);
    }
    if (pwo.fd != NULL || pwo.env != NULL) {
      av[a++] = arg(pwo.fd != NULL ? "--pass-fd" : "--pass-env");
      av[a++] = arg(pwo.fd != NULL ? pwo.fd : pwo.env);
    }
    if (force)
      av[a++] = arg("-f");
    av[a++] = arg("-o");
    av[a++] = arg(out);
    av[a++] = tmp;
    av[a] = NULL;
    rc = ncbox(a, av);
    ncdrop(sl);
    if (rc != NCOK)
      return pundo(was, argv[0], rc);
  }
  for (k = 0; k < 3; k++)
    ncsnapfree(&was[k]);
  if (out != NULL)
    printf("%s: bundle written (%s)%s\n", ncesc(out),
           nof ? "the seal, the manifest and the data record"
               : "every file",
           nto ? ", encrypted to the keys given with --to" : "");
  return NCOK;
}

static int pcheck(int argc, char **argv) {
  const char *pp = NULL, *kp = NULL, *in;
  char *av[5], bdir[1024], t[4200];
  const char *dir;
  int np, help, rc, ret, a = 0, env = 0, e, bsl = -1, tsl = -1;
  size_t i, locks = 0;
  nqdrec *r = NULL;
  nqdrep *rep = NULL;
  ncpw pwo = {NULL, NULL};
  ncopt o[] = {{'p', "pub", 1, &pp, NULL},
               {'\0', "key", 1, &kp, NULL},
               {'\0', "pass-fd", 1, &pwo.fd, NULL},
               {'\0', "pass-env", 1, &pwo.env, NULL}};
  if (ncargs("pack check", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "pack");
    return NCOK;
  }
  if (np != 1) {
    ncmsg("pack check", "give one bundle file or folder");
    return NCUSE;
  }
  /* an encrypted bundle (pack build --to) is opened first, its sender
   * checked against -p when it is given */
  in = argv[0];
  if (kp == NULL && isbox(in)) {
    ncmsg("pack check", "%s is encrypted: give your key with --key",
          ncesc(in));
    return NCUSE;
  }
  if (kp != NULL) {
    if ((tsl = popen1("pack check", in, kp, pp, &pwo, t, sizeof t)) < 0)
      return NCBAD;
    in = t;
  }
  /* the capsule: noqtis check [-p <key.pub>] <dir|file> */
  av[a++] = arg("check");
  if (pp != NULL) {
    av[a++] = arg("-p");
    av[a++] = arg(pp);
  }
  av[a++] = arg(in);
  av[a] = NULL;
  ret = ncchk(a, av);
  if (ret == NCUSE) {
    if (tsl >= 0)
      ncdrop(tsl);
    return ret;
  }
  /* the data record, and what a bundle needs of it */
  dir = in;
  if (!ncisdir(dir)) {
    if ((rc = ncbget("pack check", in, bdir, sizeof bdir, &bsl)) != NCOK) {
      if (tsl >= 0)
        ncdrop(tsl);
      return rc;
    }
    dir = bdir;
  }
  e = nqdchk(dir, &rep);
  if (rep != NULL) {
    rc = ncdrep("pack check", argv[0], rep, e, 0);
    for (i = 0; i < nqdrepn(rep); i++) {
      const char *c = NULL;
      nqdrepi(rep, i, &c, NULL, NULL);
      locks += c != NULL && strcmp(c, "lock") == 0;
    }
    nqdrepfree(rep);
  } else {
    rc = nclib("pack check", argv[0], e);
  }
  if (rc > ret)
    ret = rc;
  if (nqdload(dir, &r, NULL, 0) == NQOK)
    env = nqdlen(r, "env") == 1;
  nqdrfree(r);
  if (dir == bdir)
    ncbdone(bsl);
  if (tsl >= 0)
    ncdrop(tsl);
  printf("%-4s  pack  %s\n", env ? "ok" : "FAIL",
         env ? "the environment is recorded" : "no environment recorded");
  printf("%-4s  pack  %lu lock files recorded\n", locks ? "ok" : "FAIL",
         (unsigned long)locks);
  /* pack build records the environment whatever the folder holds, but a
   * lock file only when the project has made one: the advice differs */
  if (!env)
    ncmsg("pack check", "no environment is recorded: run `noqtis pack "
          "build` on the folder");
  else if (!locks)
    ncmsg("pack check", "no lock file is recorded: make the project's own "
          "(renv.lock from renv::snapshot() in R; uv.lock, or pip freeze > "
          "requirements.txt, in Python) at the top of the folder, or name "
          "it with `noqtis pack build --lock <file>`, then build again");
  if ((!env || !locks) && ret == NCOK)
    ret = NCBAD;
  printf("%s: %s\n", ncesc(argv[0]),
         ret == NCOK ? "ready to ship" : "not ready to ship");
  return ret;
}

static int punpack(int argc, char **argv) {
  char why[600], t[4200], bt[4200];
  const char *kp = NULL, *in;
  int np, help, rc, sl, bsl = -1;
  ncpw pwo = {NULL, NULL};
  ncopt o[] = {{'\0', "key", 1, &kp, NULL},
               {'\0', "pass-fd", 1, &pwo.fd, NULL},
               {'\0', "pass-env", 1, &pwo.env, NULL}};
  if (ncargs("pack unpack", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "pack");
    return NCOK;
  }
  if (np != 2) {
    ncmsg("pack unpack", "give the bundle file and a new folder");
    return NCUSE;
  }
  if (ncexist(argv[1])) {
    ncmsg("pack unpack", "%s: it must not exist yet", argv[1]);
    return NCUSE;
  }
  in = argv[0];
  if (kp == NULL && isbox(in)) {
    ncmsg("pack unpack", "%s is encrypted: give your key with --key",
          ncesc(in));
    return NCUSE;
  }
  if (kp != NULL) {
    if ((bsl = popen1("pack unpack", in, kp, NULL, &pwo, bt, sizeof bt)) <
        0)
      return NCBAD;
    in = bt;
  }
  /* unpacked under a temporary name beside the folder and named only
   * when whole (cli/io.c): a failed or stopped unpack leaves nothing */
  if ((sl = nctmpd(argv[1], t, sizeof t)) < 0) {
    ncmsg("pack unpack", "cannot write %s%s", argv[1], ncwhy());
    if (bsl >= 0)
      ncdrop(bsl);
    return NCUSE;
  }
  /* decrypted files are the owner's alone, as unbox and dec write them */
  if (kp != NULL)
    ncpriv(1);
  rc = nqdunpack(in, t, 0, why, sizeof why);
  ncpriv(0);
  if (bsl >= 0)
    ncdrop(bsl);
  if (rc != NQOK) {
    ncdrop(sl);
    ncmsg("pack unpack", "%s: %s", argv[0], why[0] ? why : nqerr(rc));
    return rc == NQEDEC || rc == NQELIM ? NCBAD : NCUSE;
  }
  if (ncput(&sl, 1) != 1) {
    ncmsg("pack unpack", "cannot write %s%s", argv[1], ncwhy());
    return NCUSE;
  }
  printf("%s: unpacked into %s; check it with `noqtis check %s`\n",
         ncesc(argv[0]), ncesc(argv[1]), ncesc(argv[1]));
  return NCOK;
}

int ncpack(int argc, char **argv) {
  static const struct {
    const char *v;
    int (*f)(int, char **);
  } vs[] = {{"init", pinit},
            {"build", pbuild},
            {"check", pcheck},
            {"unpack", punpack}};
  size_t i;
  if (argc < 2 || strcmp(argv[1], "-h") == 0 ||
      strcmp(argv[1], "--help") == 0) {
    ncuse(argc < 2 ? stderr : stdout, "pack");
    return argc < 2 ? NCUSE : NCOK;
  }
  for (i = 0; i < sizeof vs / sizeof vs[0]; i++)
    if (strcmp(argv[1], vs[i].v) == 0)
      return vs[i].f(argc - 1, argv + 1);
  ncmsg("pack", "unknown action %s (init, build, check, unpack)", argv[1]);
  return NCUSE;
}
