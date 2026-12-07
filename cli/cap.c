/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis seal and check (capsules), and the RFC 3161 timestamps of
 * seal --tsa and check --anchor. */
#include "cli.h"

/* the longest input name nqseal2 takes */
#define NQCNAMEMAXC 255

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- a seal and what an interrupt puts back ---- */

/* From before the seal is written until it is whole (and stamped, with
 * --tsa), a signal that ends the process (Ctrl-C, SIGQUIT, SIGTERM,
 * SIGHUP, SIGPIPE, SIGXFSZ and the others of psig, cli/io.c) puts back
 * the noqtis.json and noqtis.sig the folder had, together, or removes the
 * new ones where it had none (ncsnappend, cli/io.c), and removes the
 * temporary files the library writes them through (nctmpev): a stopped
 * seal leaves the folder as it was. Under -r the earlier seal of each
 * capsule is kept until the whole tree is done (nctree). Only SIGKILL,
 * the faults (SIGSEGV and the like) or a power cut can still leave a new
 * seal or a temporary file. */

/* old[0] is noqtis.json, old[1] noqtis.sig; who names the capsule */
static int arm(int tsa, ncsnap *old, const char *who) {
#ifdef _WIN32
  /* on Windows only while it waits for a TSA, as before */
  if (!tsa)
    return 1;
#else
  (void)tsa;
#endif
  return ncsnappend(old, 2, who) == NCOK;
}

/* ---- TSA anchors (--anchor, DER certificates) ---- */

typedef struct {
  uint8_t *b[NCMAXV];
  size_t n[NCMAXV];
  size_t k;
} ncanc;

static void ancfree(ncanc *a) {
  size_t i;
  for (i = 0; i < a->k; i++)
    free(a->b[i]);
  a->k = 0;
}

static int ancrd(const char *cmd, const char *const *p, int np, ncanc *a) {
  int i;
  a->k = 0;
  for (i = 0; i < np; i++) {
    uint8_t *b = NULL;
    size_t n = 0;
    if (ncrdx(p[i], 0, NCRDSMALL, &b, &n) != NQOK) {
      ncmsg(cmd, "cannot read TSA anchor %s%s (give the path to the TSA's "
            "root or issuing certificate, DER)", p[i], ncwhy());
      ancfree(a);
      return NCUSE;
    }
    if (n >= 10 && memcmp(b, "-----BEGIN", 10) == 0) {
      ncmsg(cmd, "%s is PEM; give the DER form (openssl x509 -in %s "
            "-outform DER -out %s.der)", p[i], p[i], p[i]);
      free(b);
      ancfree(a);
      return NCUSE;
    }
    if (n < 2 || b[0] != 0x30) {
      ncmsg(cmd, "%s is not a DER certificate (give the TSA's root or "
            "issuing certificate, DER)", p[i]);
      free(b);
      ancfree(a);
      return NCUSE;
    }
    a->b[a->k] = b;
    a->n[a->k++] = n;
  }
  return NCOK;
}

/* "YYYY-MM-DDTHH:MM:SSZ" for seconds since the epoch (from 1970); out
 * is sized for any int, which the compiler cannot rule out */
static void utc(int64_t t, char out[80]) {
  int64_t d = t / 86400, s = t % 86400, y, m, doe, yoe, doy, mp, z;
  if (t < 0) {
    snprintf(out, 80, "before 1970");
    return;
  }
  z = d + 719468;
  doe = z % 146097;
  yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  y = yoe + z / 146097 * 400;
  doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  mp = (5 * doy + 2) / 153;
  d = doy - (153 * mp + 2) / 5 + 1;
  m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2)
    y++;
  snprintf(out, 80, "%04d-%02d-%02dT%02d:%02d:%02dZ", (int)(y % 10000),
           (int)m, (int)d, (int)(s / 3600), (int)(s / 60 % 60),
           (int)(s % 60));
}

/* Asks each TSA in turn for a token over the seal in dir until one
 * gives a token that checks (nqtsput); NCOK once one is stored. */
static int stamp(const char *cmd, const char *dir, const char *const *tsa,
                 int nt, const ncanc *an) {
  uint8_t nonce[8], req[128];
  size_t qn = 0;
  int i, rc;
  if (nqrand(nonce, sizeof nonce) != NQOK)
    return nclib(cmd, "random nonce", NQERNG);
  nonce[0] = (uint8_t)((nonce[0] & 0x7f) | 0x40);
  rc = nqtsreq(dir, nonce, sizeof nonce, req, sizeof req, &qn);
  if (rc != NQOK)
    return nclib(cmd, "timestamp request", rc);
  for (i = 0; i < nt; i++) {
    uint8_t *rsp = NULL;
    size_t rn = 0;
    char err[300];
    const char *why = NULL;
    int64_t gt = 0;
    char ts[80];
    if (nchttp(tsa[i], req, qn, &rsp, &rn, err, sizeof err) != NCOK) {
      ncmsg(cmd, "%s: %s", tsa[i], err);
      continue;
    }
    rc = nqtsput(dir, rsp, rn, nonce, sizeof nonce,
                 (const uint8_t *const *)an->b, an->n, an->k, &gt, &why);
    free(rsp);
    if (rc != NQOK) {
      ncmsg(cmd, "%s: refused its reply: %s", tsa[i],
            why != NULL ? why : nqerr(rc));
      continue;
    }
    utc(gt, ts);
    printf("timestamp from %s: genTime %s%s\n", ncesc(tsa[i]), ts,
           an->k != 0 ? ", verified under a TSA anchor" : "");
    if (an->k == 0)
      ncmsg(cmd, "note: no --anchor given, so the TSA itself was not "
            "checked; check with --anchor <der-file> to trust the time");
    return NCOK;
  }
  return NCBAD;
}

/* --input [name=]dir: the capsule in dir, which must check, with its id;
 * the name is the folder's last segment unless given */
static int rdin(const char *arg, nqcin *in, char *name, size_t cap) {
  const char *eq = strchr(arg, '='), *dir = eq != NULL ? eq + 1 : arg;
  const char *nm, *e;
  size_t nl;
  nqrep *r = NULL;
  int rc;
  if (eq != NULL) {
    nm = arg;
    nl = (size_t)(eq - arg);
  } else {
    e = dir + strlen(dir);
    while (e > dir && (e[-1] == '/' || e[-1] == '\\')) e--;
    nm = e;
    while (nm > dir && nm[-1] != '/' && nm[-1] != '\\') nm--;
    nl = (size_t)(e - nm);
  }
  if (nl == 0 || nl >= cap) {
    ncmsg("seal", "--input %s: no name (give name=folder)", arg);
    return NCUSE;
  }
  memcpy(name, nm, nl);
  name[nl] = 0;
  rc = nqchk(dir, NULL, 0, &r);
  nqrepfree(r);
  if (rc != NQOK) {
    ncmsg("seal", "--input %s: the capsule there does not check (%s): run "
          "`noqtis check %s` to see why", arg, nqerr(rc), dir);
    return NCUSE;
  }
  rc = nqcapid(dir, in->id);
  if (rc != NQOK) {
    nclib("seal", dir, rc);
    return NCUSE;
  }
  in->name = name;
  return NCOK;
}

/* what stopped nqseal with NQEARG: the first thing in dir a capsule
 * cannot hold, or else a key pair that is not one */
static void sealwhy(const char *dir, const char *kp, const char *pp) {
  char p[512];
  int w = 0;
  if (nqsealwhy(dir, &w, p, sizeof p) != NQOK) w = -1;
  switch (w) {
  case NQSWLINK:
    ncmsg("seal", "%s: %s is a symbolic link; capsules hold only regular "
          "files and folders: replace it with the file itself, or move it "
          "out, then seal", dir, ncesc(p));
    break;
  case NQSWODD:
    ncmsg("seal", "%s: %s is not a regular file or folder (a device, FIFO "
          "or socket): move it out of the folder, then seal", dir, ncesc(p));
    break;
  case NQSWNAME:
    ncmsg("seal", "%s: the name %s is one noqtis refuses (it holds a "
          "control character, a backslash or a colon, or is not valid "
          "UTF-8; see noqtis-capsule(5)): rename it, then seal", dir,
          ncesc(p));
    break;
  case NQSWCASE:
    ncmsg("seal", "%s: %s differs from another path only in case, which "
          "breaks on Windows and macOS: rename one, then seal", dir,
          ncesc(p));
    break;
  case NQSWKEY:
    ncmsg("seal", "%s: %s starts like a noqtis secret key (noqtis-key-1 "
          "or -2 ... sec), which would ship with the capsule: move secret keys "
          "out of the folder, then seal it", dir, ncesc(p));
    break;
  case 0:
    ncmsg("seal", "%s and %s are not one key pair: give the public key "
          "made with this secret key", kp, pp);
    break;
  default:
    ncmsg("seal", "%s: the folder holds something a capsule cannot (a "
          "link, a special file, a refused name or a secret key)", dir);
    break;
  }
}

/* -r or --recursive before any "--" */
static int hasrec(int argc, char **argv) {
  int i;
  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--") == 0)
      return 0;
    if (strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--recursive") == 0)
      return 1;
  }
  return 0;
}

/* whether argument k of argv is the value of a path option of cmd (it
 * is made absolute, since each run of -r works from inside its folder),
 * and for --input where its folder starts */
static const char *pathval(const char *cmd, char **argv, int k) {
  static const char *const sl[] = {"--key", "--pub", "--meta", "--input",
                                   "--anchor", "--module", "--lineage",
                                   "--proof", "--keys", "--card",
                                   "--env-config"};
  const char *sealsh = "kpm", *chksh = "p";
  const char *a = argv[k], *pr = k > 1 ? argv[k - 1] : "";
  size_t i;
  int seal = strcmp(cmd, "seal") == 0;
  for (i = 0; i < sizeof sl / sizeof sl[0]; i++) {
    size_t l = strlen(sl[i]);
    int ok = seal ? i < 6 || i == 10
                  : (i == 1 || i == 4 || (i >= 6 && i < 10));
    if (!ok)
      continue;
    if (strcmp(pr, sl[i]) == 0)
      return a;
    if (strncmp(a, sl[i], l) == 0 && a[l] == '=')
      return a + l + 1;
  }
  if (pr[0] == '-' && pr[1] != '-' && pr[1] != '\0' && pr[2] == '\0' &&
      strchr(seal ? sealsh : chksh, pr[1]) != NULL)
    return a;
  if (a[0] == '-' && a[1] != '-' && a[1] != '\0' && a[2] != '\0' &&
      strchr(seal ? sealsh : chksh, a[1]) != NULL)
    return a + 2;
  return NULL;
}

const char *nclab;

/* seal --token could not open the token (a wrong PIN, a missing module):
 * the -r run stops, as every folder after would ask the same, and a PIN
 * tried again counts against the few a token allows before it locks */
static int tkbad;

int ncrec(const char *cmd, int (*fn)(int, char **), int argc, char **argv) {
  char **a, **fs = NULL, **own;
  size_t nf = 0, i, nc = 0, nok = 0, nbad = 0, no = 0, nref = 0;
  int n = 0, k, ret = NCOK, seal = strcmp(cmd, "seal") == 0, home;
  a = (char **)malloc(((size_t)argc + 1) * sizeof *a);
  own = (char **)malloc(((size_t)argc + 1) * sizeof *own);
  if (a == NULL || own == NULL) {
    free(a);
    free(own);
    return nclib(cmd, "memory", NQEMEM);
  }
  for (k = 0; k < argc; k++) {
    const char *v;
    if (k > 0 && (strcmp(argv[k], "-r") == 0 ||
                  strcmp(argv[k], "--recursive") == 0))
      continue;
    a[n] = argv[k];
    /* a path an option takes, absolute: the runs work from inside each
     * folder */
    if (k > 0 && k < argc - 1 && (v = pathval(cmd, argv, k)) != NULL) {
      const char *eq = strncmp(argv[k], "--input", 7) == 0 ||
                               (k > 1 && strcmp(argv[k - 1], "--input") == 0)
                           ? strchr(v, '=')
                           : NULL;
      const char *pv = eq != NULL ? eq + 1 : v;
      char *ab = ncabs(pv), *w;
      if (ab == NULL)
        break;
      w = (char *)malloc((size_t)(pv - argv[k]) + strlen(ab) + 1);
      if (w == NULL) {
        free(ab);
        break;
      }
      memcpy(w, argv[k], (size_t)(pv - argv[k]));
      strcpy(w + (pv - argv[k]), ab);
      free(ab);
      a[n] = own[no++] = w;
    }
    n++;
  }
  if (k < argc) {
    ret = nclib(cmd, "memory", NQEMEM);
    goto out;
  }
  if (n < 2 || a[n - 1][0] == '-' || !ncisdir(a[n - 1])) {
    ncmsg(cmd, "-r: give the folder to search last, after the options");
    ret = NCUSE;
    goto out;
  }
  if (seal) {
    /* the limit is raised before the walk, which opens folders too */
    unsigned long lim;
    (void)nctreeon(&lim);
  }
  errno = 0;
  if (ncwalk(cmd, a[n - 1], &fs, &nf, &nref) != NCOK) {
    int e = errno;
    if (e == E2BIG)
      ncmsg(cmd, "-r: there are over %lu folders under %s",
            (unsigned long)NCWALKMAX, a[n - 1]);
    else if (nclnk(e))
      ncmsg(cmd, "-r: cannot list the folders under %s without following "
            "links: it is a link itself", a[n - 1]);
    else
      ncmsg(cmd, "-r: cannot list the folders under %s: %s%s", a[n - 1],
            e != 0 ? strerror(e) : "out of memory",
            e == EMFILE || e == ENFILE
                ? " (raise the open-file limit, ulimit -n, and run it again)"
                : "");
    ret = NCUSE;
    goto out;
  }
  /* each link to a folder, already named, is refused and fails */
  nbad += nref;
  if (nref > 0)
    ret = NCUSE;
  if (seal) {
    /* each capsule resealed keeps its folder open until the run ends, so
     * that a stop puts the whole tree back: a tree with more capsules
     * than the open-file limit allows is refused before anything is
     * written, never found out half way */
    unsigned long lim;
    size_t room = nctreeon(&lim), want = 0;
    for (i = 0; i < nf; i++) {
      char p[4200], q[4200];
      snprintf(p, sizeof p, "%s/noqtis.json", fs[i]);
      snprintf(q, sizeof q, "%s/" NQDFILE, fs[i]);
      if (ncexist(p) || ncexist(q))
        want++;
    }
    if (want > room) {
      ncmsg(cmd, "-r: %s holds %lu capsules, and one run keeps the folder "
            "of each open until it ends (so that a stop puts the whole "
            "tree back): under the open-file limit of %lu (ulimit -n), "
            "less %d for the rest of the run, it can seal %lu; nothing was "
            "sealed: raise the limit (ulimit -n %lu, as root above the "
            "hard limit) and seal again",
            a[n - 1], (unsigned long)want, lim, NCFDRES,
            (unsigned long)room, (unsigned long)want + NCFDRES);
      for (i = 0; i < nf; i++)
        free(fs[i]);
      free(fs);
      ret = NCUSE;
      goto out;
    }
  }
  ncnofd = 0;
  tkbad = 0;
  if ((home = nchome()) < 0) {
    ret = nclib(cmd, "the working folder", NQEIO);
    goto out;
  }
  for (i = 0; i < nf; i++) {
    char **b;
    const char *d;
    int rc;
#ifdef NQTEST
    nctswap(fs[i]);
#endif
    /* reached again by descriptor: a folder turned into a link since the
     * walk is refused, never followed */
    if ((d = ncenter(a[n - 1], fs[i])) == NULL) {
      ncmsg(cmd, "-r: %s is no longer a folder in %s (a link now, or "
            "gone): not followed; look at what changed it", fs[i],
            a[n - 1]);
      nbad++;
      nref++;
      ret = NCUSE;
      continue;
    }
    {
      /* the folder's mark: a manifest or a record to seal, a seal to
       * check; inside it (POSIX) or by path (Windows) */
      char p[4200], q[4200];
      const char *pre = strcmp(d, ".") == 0 ? "." : fs[i];
      snprintf(p, sizeof p, "%s/%s", pre, seal ? "noqtis.json" : "noqtis.sig");
      snprintf(q, sizeof q, "%s/" NQDFILE, pre);
      if (!ncexist(p) && !(seal && ncexist(q))) {
        ncback(home);
        continue;
      }
    }
    nc++;
    fflush(stdout);
    fprintf(stderr, "noqtis %s -r: %s\n", cmd, ncesc(fs[i]));
    /* ncargs reorders its argv: a fresh copy for each run */
    b = (char **)malloc(((size_t)n + 1) * sizeof *b);
    if (b == NULL) {
      ret = NCUSE;
      ncback(home);
      break;
    }
    memcpy(b, a, (size_t)n * sizeof *b);
    b[n - 1] = (char *)(uintptr_t)d;
    b[n] = NULL;
    /* the capsule's name in reports: its path under the folder given */
    nclab = fs[i] + strlen(a[n - 1]);
    while (*nclab == '/')
      nclab++;
    if (*nclab == '\0')
      nclab = ".";
    rc = fn(n, b);
    nclab = NULL;
    free(b);
#ifdef NQTEST
    if (seal)
      nctkill("between");
#endif
    if (ncback(home) != NCOK) {
      ret = nclib(cmd, "the working folder", NQEIO);
      break;
    }
    if (rc == NCOK)
      nok++;
    else
      nbad++;
    if (rc == NCUSE)
      ret = NCUSE;
    else if (rc == NCBAD && ret == NCOK)
      ret = NCBAD;
    if (seal && tkbad) {
      ncmsg(cmd, "-r: stopped at %s: the token did not open, and it is not "
            "asked again for the folders after it", ncesc(fs[i]));
      ret = NCUSE;
      break;
    }
    if (seal && ncnofd) {
      /* out of descriptors: the run stops, and every capsule is put back */
      ncmsg(cmd, "-r: stopped at %s, out of open files: every capsule "
            "is put back as it was; raise the open-file limit (ulimit -n) "
            "and seal again", ncesc(fs[i]));
      nbad += nok;
      nok = 0;
      ret = NCUSE;
      break;
    }
  }
  nctreeend(seal && ncnofd);
  ncunhome(home);
  for (i = 0; i < nf; i++)
    free(fs[i]);
  free(fs);
  if (nc + nref == 0) {
    ncmsg(cmd, "-r: no capsule under %s (%s)", a[n - 1],
          seal ? "a folder with noqtis.json or " NQDFILE
               : "a folder with noqtis.sig");
    ret = NCUSE;
    goto out;
  }
  fflush(stdout);
  fprintf(stderr, "noqtis %s -r: %lu capsules, %lu %s, %lu failed\n", cmd,
          (unsigned long)(nc + nref),
          (unsigned long)nok, seal ? "sealed" : "OK", (unsigned long)nbad);
out:
  while (no > 0)
    free(own[--no]);
  free(own);
  free(a);
  return ret;
}

int ncseal(int argc, char **argv) {
  const char *kp = NULL, *pp = NULL, *mp = NULL, *fv = NULL, *skp = NULL;
  const char *tsa[NCMAXV], *anc[NCMAXV], *inp[NCMAXV];
  const char *mod = NULL, *slot = NULL, *label = NULL, *id = NULL;
  const char *pf = NULL;
  int help = 0, np, rc, ret = NCUSE, nt = 0, na = 0, ni = 0, fmt = 3, i;
  int prof;
  int tok = 0, envon = 0, nenvw = 0;
  const char *envc = NULL, *envw[NCMAXV];
  ncpw pin = {NULL, NULL}, pwo = {NULL, NULL};
  nqp11 *tp = NULL;
  nqp11k tk;
  ncopt o[] = {
    {'k', "key", 1, &kp, NULL},
    {'p', "pub", 1, &pp, NULL},
    {'m', "meta", 1, &mp, NULL},
    {'\0', "profile", 1, &pf, NULL},
    {'\0', "token", 0, NULL, &tok},
    {'\0', "module", 1, &mod, NULL},
    {'\0', "slot", 1, &slot, NULL},
    {'\0', "label", 1, &label, NULL},
    {'\0', "id", 1, &id, NULL},
    {'\0', "pin-fd", 1, &pin.fd, NULL},
    {'\0', "pin-env", 1, &pin.env, NULL},
    {'\0', "pass-fd", 1, &pwo.fd, NULL},
    {'\0', "pass-env", 1, &pwo.env, NULL},
    {'\0', "format", 1, &fv, NULL},
    {'\0', "salt-key", 1, &skp, NULL},
    {'\0', "input", NCMANY, inp, &ni},
    {'\0', "tsa", NCMANY, tsa, &nt},
    {'\0', "anchor", NCMANY, anc, &na},
    {'\0', "env", 0, NULL, &envon},
    {'\0', "env-config", 1, &envc, NULL},
    {'\0', "env-with", NCMANY, envw, &nenvw}
  };
  nqcin ins[NCMAXV];
  char inm[NCMAXV][NQCNAMEMAXC + 1];
  nckey sk = {{0, 0, NULL}, 0, NULL, 0}, pk = {{0, 0, NULL}, 0, NULL, 0};
  ncanc an;
  uint8_t *meta = NULL, *skey = NULL;
  size_t mn = 0, skn = 0;
  char *dp = NULL;
  const char *who;
  ncsnap old[2], *bad;

  old[0].b = old[1].b = NULL;
  old[0].had = old[1].had = 0;
  old[0].dfd = old[1].dfd = old[0].sl = old[1].sl = -1;
  if (hasrec(argc, argv))
    return ncrec("seal", ncseal, argc, argv);
  an.k = 0;
  if (ncargs("seal", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "seal");
    return NCOK;
  }
  if (!tok && (mod != NULL || slot != NULL || label != NULL || id != NULL ||
               pin.fd != NULL || pin.env != NULL)) {
    ncmsg("seal", "--module, --slot, --label, --id, --pin-fd and "
          "--pin-env name a key on a token: give --token too");
    return NCUSE;
  }
  if ((kp == NULL && !tok) || np != 1) {
    ncuse(stderr, "seal");
    return NCUSE;
  }
  if (tok && (kp != NULL || pp != NULL)) {
    ncmsg("seal", "--token seals with a key on the token, whose public "
          "key the token gives: leave out -k and -p");
    return NCUSE;
  }
  if (tok && (pwo.fd != NULL || pwo.env != NULL)) {
    ncmsg("seal", "--pass-fd and --pass-env give the passphrase of -k; "
          "the key on the token takes --pin-fd or --pin-env");
    return NCUSE;
  }
  if (!envon && (envc != NULL || nenvw > 0)) {
    ncmsg("seal", "--env-config and --env-with shape the snapshot --env "
          "records: give --env too");
    return NCUSE;
  }
  if (na > 0 && nt == 0) {
    ncmsg("seal", "--anchor checks a timestamp: give --tsa <url> too");
    return NCUSE;
  }
  if (fv != NULL) {
    if (strcmp(fv, "1") == 0) {
      fmt = 1;
    } else if (strcmp(fv, "2") == 0) {
      fmt = 2;
    } else if (strcmp(fv, "3") == 0) {
      fmt = 3;
    } else {
      ncmsg("seal", "--format %s: give 1, 2 or 3", fv);
      return NCUSE;
    }
  }
  /* format 3 unless told; inputs are a field of the Merkle formats */
  if (ni > 0 && fmt == 1) {
    ncmsg("seal", "--input needs format 3 or 2 (--format 3)");
    return NCUSE;
  }
  if (skp != NULL && fmt != 3) {
    ncmsg("seal", "--salt-key gives the salts of format 3 (--format 3)");
    return NCUSE;
  }
  if (skp != NULL && tok) {
    ncmsg("seal", "--salt-key is not taken with --token: a token seal "
          "gets fresh salts");
    return NCUSE;
  }
  for (i = 0; i < ni; i++) {
    if (rdin(inp[i], &ins[i], inm[i], sizeof inm[i]) != NCOK) return NCUSE;
  }
  /* a URL the request could never be sent to is refused before sealing */
  for (rc = 0; rc < nt; rc++) {
    char err[300];
    if (ncurlok(tsa[rc], err, sizeof err) != NCOK) {
      ncmsg("seal", "--tsa %s: %s", tsa[rc], err);
      return NCUSE;
    }
  }
  /* the library refuses to seal with such a time, and its refusal does
   * not say why: said here, before anything is read */
  if (ncnow() < 0) {
    ncmsg("seal", "%s", NCSDEBAD);
    return NCUSE;
  }
  if (ancrd("seal", anc, na, &an) != NCOK)
    return NCUSE;
  if (skp != NULL) {
    if (ncrdx(skp, 1, 64, &skey, &skn) != NQOK || skn != 32) {
      ncmsg("seal", "--salt-key %s: give a file of exactly 32 bytes%s", skp,
            skey == NULL ? ncwhy() : "");
      if (skey != NULL) ncfree(skey, skn, 1);
      ancfree(&an);
      return NCUSE;
    }
  }
  if (pp == NULL && !tok) {
    size_t l = strlen(kp);
    dp = (char *)malloc(l + 5);
    if (dp == NULL) {
      ancfree(&an);
      return nclib("seal", "memory", NQEMEM);
    }
    memcpy(dp, kp, l);
    memcpy(dp + l, ".pub", 5);
    pp = dp;
  }
  if (mp != NULL) {
    uint8_t *m;
    if (ncrdx(mp, 0, NCRDSMALL, &meta, &mn) != NQOK) {
      ncmsg("seal", "cannot read %s%s", mp, ncwhy());
      goto out;
    }
    m = (uint8_t *)realloc(meta, mn + 1);
    if (m == NULL) {
      nclib("seal", "memory", NQEMEM);
      goto out;
    }
    meta = m;
    meta[mn] = 0;
    if (memchr(meta, 0, mn) != NULL) {
      ncmsg("seal", "%s holds a NUL byte; give a JSON object", mp);
      goto out;
    }
  }
  if (tok) {
    if (nctkopen(mod, slot, &pin, label, id, &tp, &tk) != NCOK) {
      tkbad = 1;
      goto out;
    }
    if (tk.kem) {
      ncmsg("seal", "the key on the token is a %s (KEM) key; seals need "
            "a signature key", nctkname(&tk));
      goto done;
    }
  } else if (nckrd("seal", pp, &pk) != NCOK) {
    goto out;
  } else if (ncskrd("seal", kp, &pwo, "pass", &sk) != NCOK) {
    nckfree(&pk);
    goto out;
  }
  if (!tok && (sk.a.kem || pk.a.kem || sk.a.alg != pk.a.alg)) {
    if (sk.a.kem)
      ncmsg("seal", "%s is a %s (KEM) key; seals need a signature key", kp,
            sk.a.name);
    else
      ncmsg("seal", "%s (%s) and %s (%s) are not a pair", kp, sk.a.name, pp,
            pk.a.name);
    goto done;
  }
  /* a profile: the seal key must be its signature (a token holds none) */
  if (ncprof("seal", pf, &prof) != NCOK)
    goto done;
  if (prof != 0 && tok) {
    ncmsg("seal", "a key on a token is not a profile key; seal with a "
          "--profile key file, or without --profile");
    goto done;
  }
  if (!tok && ncprofk("seal", kp, prof, &sk.a) != NCOK)
    goto done;
  /* the seal the folder already has is kept, and an interrupt or a
   * refusal from here on puts it back: a TSA that does not answer must
   * not cost the capsule the seal (and the timestamp) it had */
  who = ncesc(nclab != NULL ? nclab : argv[0]);
  bad = &old[0];
  if ((rc = ncsnapget(&old[0], argv[0], "noqtis.json")) == NCOK) {
    bad = &old[1];
    rc = ncsnapget(&old[1], argv[0], "noqtis.sig");
  }
  if (rc != NCOK) {
    /* said as it is: a seal that cannot be read for lack of a descriptor
     * is no reason to remove it */
    if (rc == NCBAD && (errno == EMFILE || errno == ENFILE))
      ncnofd = 1;
    (void)ncsnapsay("seal", bad, rc);
    goto done;
  }
  if (!arm(nt > 0, old, who)) {
    ncmsg("seal", "%s: path too long, or out of memory", argv[0]);
    goto done;
  }
  /* the environment, as a file of the folder the seal then covers */
  if (envon && ncenvseal(argv[0], envc, envw, nenvw) != NCOK)
    goto done;
  /* errno is cleared so a failure of the call itself is told apart from
   * one before it (ncnofd) */
  errno = 0;
  if (tok)
    rc = nqp11seal(tp, &tk, argv[0], fmt, (const char *)meta,
                   fmt >= 2 ? ins : NULL, fmt >= 2 ? (size_t)ni : 0);
  else if (fmt == 3)
    rc = nqseal3(argv[0], (nqsalg)sk.a.alg, sk.b, sk.n, pk.b, pk.n,
                 (const char *)meta, ins, (size_t)ni, skey, skn);
  else
    rc = fmt == 2
             ? nqseal2(argv[0], (nqsalg)sk.a.alg, sk.b, sk.n, pk.b, pk.n,
                       (const char *)meta, ins, (size_t)ni)
             : nqseal(argv[0], (nqsalg)sk.a.alg, sk.b, sk.n, pk.b, pk.n,
                      (const char *)meta, NULL);
#ifdef NQTEST
  if (rc == NQOK)
    nctkill("sealed");
#endif
  if (rc != NQOK) {
    /* a seal that stopped part-way leaves the one the folder had */
    int e = errno, back = ncsnapput(old, 2) == NCOK;
    if (rc == NQEIO && (e == EMFILE || e == ENFILE)) {
      ncnofd = 1;
      ncmsg("seal", "%s: %s: raise the open-file limit (ulimit -n) and "
            "seal again", argv[0], strerror(e));
    } else if (tok && nqp11why(tp) != 0 &&
               (rc == NQEIO || rc == NQENOSUP || rc == NQEVRFY))
      (void)nctkfail(tp, "signing the seal", rc);
    else if (rc == NQEARG)
      sealwhy(argv[0], tok ? "the key on the token" : kp,
              tok ? "the public key the token gives" : pp);
    else if (rc == NQESTATE)
      ncmsg("seal", "%s has an evidence record (noqtis.ers) over its "
            "present seal, which a new seal would replace: move "
            "noqtis.ers, noqtis.sig and noqtis.json out together (they "
            "prove the folder as it was), then seal", argv[0]);
    else if (rc == NQEIO)
      ncmsg("seal", "%s: a file could not be read or written, or changed "
            "while it was read (its size is not the one it had when the "
            "folder was listed): seal again once nothing writes to the "
            "folder", argv[0]);
    else
      nclib("seal", argv[0], rc);
    if (!back)
      ncmsg("seal", "%s: its earlier noqtis.json and noqtis.sig could not "
            "be put back: check it", argv[0]);
    goto done;
  }
  ret = NCOK;
  if (nt == 0 || (rc = stamp("seal", argv[0], tsa, nt, &an)) == NCOK) {
    /* under -r the earlier seal is kept until the whole tree is done: a
     * capsule resealed inside one not yet resealed fails that one's check */
    nctree(old, 2);
    printf("sealed %s with %s%s\n", ncesc(nclab != NULL ? nclab : argv[0]),
           tok ? nctkname(&tk) : sk.a.name,
           nt > 0 ? " and a timestamp" : "");
  } else {
    /* a seal asked to carry a timestamp never stays without one: the
     * folder gets back the seal it had, or none */
    int had = old[0].had || old[1].had,
        back = ncsnapput(old, 2) == NCOK;
    if (had)
      ncmsg("seal", "no --tsa gave a timestamp; %s", back
            ? "the seal the folder had is kept: try again, or give "
              "another --tsa"
            : "the seal the folder had could not be put back: seal again");
    else
      ncmsg("seal", "no --tsa gave a timestamp; %s", back
            ? "removed noqtis.json and noqtis.sig, so the folder is not "
              "left sealed without one: try again, or give another --tsa"
            : "could not remove noqtis.json and noqtis.sig: delete them, "
              "or seal again");
    ret = NCUSE;
  }
done:
  ncsnapfree(&old[0]);
  ncsnapfree(&old[1]);
  nckfree(&sk);
  nckfree(&pk);
  if (tp != NULL)
    nqp11close(tp);
out:
  ancfree(&an);
  if (skey != NULL) ncfree(skey, skn, 1);
  free(meta);
  free(dp);
  return ret;
}

static void jstr(const char *s) {
  putchar('"');
  for (; s != NULL && *s != '\0'; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\')
      printf("\\%c", c);
    else if (c == '\n')
      fputs("\\n", stdout);
    else if (c == '\t')
      fputs("\\t", stdout);
    else if (c < 0x20)
      printf("\\u%04x", c);
    else
      putchar(c);
  }
  putchar('"');
}

/* ---- what to do about each failed check ----
 *
 * One entry per check name nqchk reports (src/cap/chk.c), the first whose
 * detail holds sub (NULL: any) wins. tcli reads chk.c and fails when a
 * check name has no entry. */
typedef struct {
  const char *chk;
  const char *sub;
  const char *fix;
} ncfix;

#define RESEAL "restore it from the sealed copy, or seal the folder again"

static const ncfix fixes[] = {
  {"seal.read", NULL, "noqtis.sig is missing or unreadable: give the "
   "folder that holds noqtis.json and noqtis.sig, or seal it with "
   "`noqtis seal`"},
  {"seal.parse", NULL, "noqtis.sig is not JSON: " RESEAL},
  {"seal.canonical", NULL, "noqtis.sig was edited (it is not in the "
   "canonical form noqtis writes): " RESEAL},
  {"seal.fields", NULL, "noqtis.sig was edited or made by another tool: "
   RESEAL},
  {"seal.format", NULL, "noqtis.sig is not a noqtis-seal-1, -2 or -3 "
   "seal: " RESEAL},
  {"seal.alg", NULL, "the seal's algorithm is not one this noqtis knows "
   "(`noqtis algs`): use a newer noqtis, or " RESEAL},
  {"seal.context", NULL, "the seal's context is not the capsule context of "
   "its format (\"noqtis-capsule-1\", \"-2\" or \"-3\"), so its "
   "signature was not made for a capsule: " RESEAL},
  {"seal.key", NULL, "the seal's public_key is damaged: " RESEAL},
  {"seal.signature", NULL, "the seal's signature is damaged: " RESEAL},
  {"manifest.read", "too large", "noqtis.json is over 512 MiB, more than "
   "noqtis reads: split the folder into smaller capsules"},
  {"manifest.read", NULL, "noqtis.json is missing or unreadable: " RESEAL},
  {"manifest.digest", NULL, "noqtis.json is not the manifest this seal "
   "signed: if a seal of this folder was stopped part way (between "
   "placing the new noqtis.json and the new noqtis.sig), seal it again; "
   "otherwise restore the sealed noqtis.json, or seal again if the files "
   "changed on purpose"},
  {"manifest.parse", NULL, "noqtis.json is not JSON: " RESEAL},
  {"manifest.canonical", NULL, "noqtis.json was edited: " RESEAL},
  {"manifest.fields", "too many", "the manifest lists more files than "
   "noqtis checks: split the folder into smaller capsules"},
  {"manifest.fields", NULL, "noqtis.json was edited or made by another "
   "tool: " RESEAL},
  {"manifest.format", NULL, "noqtis.json is not a manifest of the seal's "
   "format (noqtis-capsule-1, -2 or -3): " RESEAL},
  {"manifest.created", NULL, "the manifest's created time is not RFC 3339 "
   "UTC: " RESEAL},
  {"manifest.order", NULL, "the manifest's files are not sorted, so it "
   "was edited: " RESEAL},
  {"manifest.merkle", NULL, "the manifest's file entries are not the ones "
   "the seal's Merkle root covers, so an entry was edited: " RESEAL},
  {"lineage", "not found", "an input capsule is not in the --lineage "
   "folders: give the folder of each input (the row names its id)"},
  {"lineage", "does not check", "an input capsule does not check: run "
   "`noqtis check` on it to see why, and restore it"},
  {"lineage", NULL, "the inputs nest too deep for noqtis to follow: check "
   "the deepest inputs on their own"},
  {"proof.parse", NULL, "the proof is not JSON: make it again with "
   "`noqtis prove`"},
  {"proof.canonical", NULL, "the proof was edited (it is not in the "
   "canonical form noqtis writes): make it again with `noqtis prove`"},
  {"proof.fields", NULL, "the proof was edited or made by another tool: "
   "make it again with `noqtis prove`"},
  {"proof.entry", NULL, "a file entry of the proof is not in the sealed "
   "Merkle tree, so the entry or its path was edited: make the proof "
   "again with `noqtis prove`"},
  {"keys", "two statements", "two key statements are about one key, so "
   "which one holds is not known: keep the one its holder gave last"},
  {"keys", "back to a key", "a rotation leads back to an earlier key: the "
   "statements are not a chain; ask their holder"},
  {"keys", NULL, "a key statement does not check: get it again from the "
   "key holder, or leave it out"},
  {"key.time", "after its key was to expire", "the seal was made after its "
   "key expired: do not trust it; ask for a seal with the current key"},
  {"key.time", "to expire", "the seal's key has expired, and only a "
   "verified timestamp from before then shows the seal is older: check "
   "with --anchor for its timestamp, or ask for a new seal"},
  {"key.time", "after", "the seal was made after its key was replaced or "
   "revoked: do not trust it; ask for a seal with the current key"},
  {"key.time", NULL, "the seal's key was replaced or revoked, and only a "
   "verified timestamp from before then shows the seal is older: check "
   "with --anchor for its timestamp, or ask for a new seal"},
  {"card", "does not verify", "the identity card was changed after it was "
   "made, or is not a card: get it again from its holder (`noqtis idcard "
   "--verify <card>` says why)"},
  {"card", "another key", "the identity card is for another key than the "
   "one that made the seal, so it does not say who sealed the folder: ask "
   "the sealer for the card of their seal key"},
  {"card", NULL, "the seal cannot be read, so the card cannot be matched "
   "to its key: see the seal rows"},
  {"key.alg", NULL, "the -p key file is for another algorithm than the "
   "seal's (the row names both): give the signer's public key file as "
   "`noqtis keygen` wrote it, for the seal's algorithm"},
  {"key", NULL, "the seal was made with another key than -p gives: check "
   "that -p is the signer's public key; if it is, someone else sealed "
   "the folder again"},
  {"signature", NULL, "the signature over noqtis.json does not verify: "
   "noqtis.json or noqtis.sig changed after sealing; restore both from "
   "the sealed copy"},
  {"timestamp", "no timestamp in the seal", "this seal has no timestamp: "
   "check without --anchor, or seal again with --tsa <url>"},
  {"timestamp", "no TSA trust anchors", "give the TSA's root or issuing "
   "certificate with --anchor <der-file> to check the timestamp"},
  {"timestamp", "imprint", "the timestamp is over another signature: seal "
   "again with --tsa <url>"},
  {"timestamp", "not a certificate", "every --anchor must be a DER X.509 "
   "certificate: convert a PEM one with `openssl x509 -outform DER`"},
  {"timestamp", "does not verify", "the token is not from a TSA under the "
   "anchors given: give --anchor the certificate of the TSA that made it, "
   "or seal again with --tsa <url>"},
  {"timestamp", NULL, "the timestamp in noqtis.sig is damaged: restore "
   "noqtis.sig from the sealed copy, or seal again with --tsa <url>"},
  {"ers", "no TSA trust anchors", "give with --anchor <der-file> the "
   "certificate of each TSA that made a timestamp in noqtis.ers, to check "
   "the evidence record"},
  {"ers", "under the TSA anchors", "a timestamp in noqtis.ers is not from "
   "a TSA under the anchors given: give --anchor for every TSA the record "
   "used"},
  {"ers", "valid now", "the last TSA certificate of noqtis.ers has expired "
   "or is not valid yet: a record must be renewed (noqtis ers) while its "
   "last certificate is valid, so it no longer proves the seal's time"},
  {"ers", "renewed after", "noqtis.ers was renewed after a TSA certificate "
   "had expired, so the chain is broken there"},
  {"ers", "not over this seal", "noqtis.ers is not over this seal: it "
   "belongs to another seal (the folder was sealed again, or the record "
   "was copied from another capsule); restore the seal it was made for"},
  {"ers", NULL, "noqtis.ers is damaged or not an RFC 4998 evidence record "
   "noqtis reads: restore it from the sealed copy"},
  {"folder", NULL, "the folder cannot be listed: check its permissions, "
   "and that it is within the limits in noqtis-capsule(5)"},
  {"path", "differ only in case", "two files differ only in case, which "
   "breaks on Windows and macOS: rename one and seal again"},
  {"path", NULL, "the manifest lists a path noqtis refuses or lists it "
   "twice, so it was not written by `noqtis seal`: " RESEAL},
  {"file", ": missing", "a sealed file is gone: restore it from the "
   "original, or seal the folder again if it was removed on purpose"},
  {"file", ": a symbolic link", "a sealed file was replaced by a link: put "
   "the file itself back"},
  {"file", ": unreadable", "a sealed file cannot be read: check its "
   "permissions"},
  {"file", NULL, "a sealed file changed after sealing: restore it from "
   "the original, or seal the folder again if the change was intended"},
  {"extra", NULL, "a file was added after sealing: remove it, or seal the "
   "folder again to include it"},
  {"unsafe", NULL, "capsules hold only regular files and folders with "
   "portable names: remove the link or special file (or rename the "
   "file), then seal again"}
};

#define NCNFIX (sizeof fixes / sizeof fixes[0])

/* Whether the file of an "extra" row (det: "<path>: not in the manifest")
 * has a name noqtis gives its temporary files: the last part of the path
 * starts ".noqtis." and ends ".tmp". The row fails either way, as any
 * unlisted file does; only the advice differs. */
static int tmpleft(const char *det) {
  static const char tail[] = ": not in the manifest";
  size_t l = det != NULL ? strlen(det) : 0, t = sizeof tail - 1;
  const char *e, *b;
  if (l <= t || strcmp(det + l - t, tail) != 0)
    return 0;
  e = det + l - t;
  for (b = e; b > det && b[-1] != '/'; b--)
    ;
  return e - b > 12 && memcmp(b, ".noqtis.", 8) == 0 &&
         memcmp(e - 4, ".tmp", 4) == 0;
}

static const char *fixfor(const char *chk, const char *det) {
  size_t i;
  if (strcmp(chk, "extra") == 0 && tmpleft(det))
    return "the file has a name noqtis gives its temporary files, so it "
           "is most likely left from a run that was interrupted: it is "
           "not part of the seal; delete it and check again";
  for (i = 0; i < NCNFIX; i++) {
    if (strcmp(fixes[i].chk, chk) == 0 &&
        (fixes[i].sub == NULL ||
         (det != NULL && strstr(det, fixes[i].sub) != NULL)))
      return fixes[i].fix;
  }
  return "no advice for this check: please report it as a bug";
}

/* fixfor, for a local folder dir (NULL: none) where noqtis.sig or
 * noqtis.json is there but could not be read: not "missing" */
static const char *fixin(const char *dir, const char *chk, const char *det) {
  char p[4200];
  const char *nm = strcmp(chk, "seal.read") == 0 ? "noqtis.sig"
                   : strcmp(chk, "manifest.read") == 0 &&
                           (det == NULL || strstr(det, "too large") == NULL)
                       ? "noqtis.json"
                       : NULL;
  if (dir != NULL && nm != NULL &&
      (size_t)snprintf(p, sizeof p, "%s/%s", dir, nm) < sizeof p &&
      ncexist(p))
    return strcmp(nm, "noqtis.sig") == 0
               ? "noqtis.sig is there but could not be read (no "
                 "permission, a link, or too many files open): check it "
                 "and try again"
               : "noqtis.json is there but could not be read (no "
                 "permission, a link, or too many files open): check it "
                 "and try again";
  return fixfor(chk, det);
}

static const char *info(const nqrep *r, const char *name);

/* the card row of check --card: whether the card cf (read with ncidrd:
 * vr and why) is for the key that made the seal in dir, and who it
 * names, into det */
static int cardrow(const char *dir, int vr, const char *why,
                   const nqcardf *cf, char *det, size_t cap) {
  nqrep *ir = NULL;
  const char *ia, *ik;
  char hx[65];
  int ok = 0;
  if (vr != NCOK) {
    snprintf(det, cap, "the card does not verify: %s", why);
    return 0;
  }
  if (nqinsp(dir, &ir) != NQOK || (ia = info(ir, "info.alg")) == NULL ||
      (ik = info(ir, "info.key")) == NULL) {
    snprintf(det, cap, "the seal's key cannot be read, so the card "
             "cannot be matched to it");
  } else {
    nchexe(cf->fp, 32, hx);
    hx[64] = 0;
    if (strcmp(ia, nqsname(cf->alg)) == 0 && strcmp(ik, hx) == 0) {
      char who[2048];
      ncidwho(cf, who, sizeof who);
      snprintf(det, cap, "sealed by %s; card made %s", who, cf->utc);
      ok = 1;
    } else {
      snprintf(det, cap, "the card is for another key (%s %.16s) than "
               "the seal's (%s %.16s)", nqsname(cf->alg), hx, ia, ik);
    }
  }
  nqrepfree(ir);
  return ok;
}

static void jcard(const nqcardf *f) {
  static const char *const k[] = {"name", "orcid", "email", "url", "affil"};
  const char *v[5];
  char hx[65];
  size_t i;
  v[0] = f->name;
  v[1] = f->orcid;
  v[2] = f->email;
  v[3] = f->url;
  v[4] = f->affil;
  fputs(",\"card\":{", stdout);
  for (i = 0; i < 5; i++) {
    if (v[i][0] == 0) continue;
    printf("%s\"%s\":", i > 0 ? "," : "", k[i]);
    jstr(v[i]);
  }
  nchexe(f->fp, 32, hx);
  hx[64] = 0;
  printf(",\"created\":\"%s\",\"alg\":\"%s\",\"key_sha256\":\"%s\"}",
         f->utc, nqsname(f->alg), hx);
}

/* whether the full check r of a bundle's folder shows the shape of a
 * bundle made with --no-files (nqdpack with files 0): of the listed
 * files only the data record is there, and it matches; every other
 * listed file is missing; nothing is there that the manifest does not
 * list. The shape is read from the check's own rows, so the folder walk
 * that finds unlisted files decides it, not what a file name suggests.
 * Any other bundle stands as checked in full. A bundle cut down to this
 * shape by hand is the --no-files bundle of the same capsule, byte for
 * byte, and is checked as one: partial, and labelled so. */
static int lean(const nqrep *r) {
  size_t i, n = nqrepn(r), rec = 0, miss = 0, l;
  for (i = 0; i < n; i++) {
    const char *c = NULL, *d = NULL;
    int ok = 0;
    if (nqrepi(r, i, &c, &ok, &d) != NQOK || c == NULL)
      return 0;
    if (strcmp(c, "extra") == 0 || strcmp(c, "unsafe") == 0 ||
        strcmp(c, "path") == 0)
      return 0;
    if (strcmp(c, "file") != 0)
      continue;
    if (d == NULL)
      return 0;
    l = strlen(d);
    if (ok && strcmp(d, NQDFILE) == 0)
      rec++;
    else if (!ok && l > 9 && strcmp(d + l - 9, ": missing") == 0)
      miss++;
    else
      return 0;
  }
  return rec == 1 && miss > 0;
}

int ncchk(int argc, char **argv) {
  const char *pp = NULL, *anc[NCMAXV], *only[NCMAXV], *lin[NCMAXV],
             *kf[NCMAXV], *pf = NULL, *lab, *cf = NULL;
  int json = 0, help = 0, np, rc, ret, all = 1, na = 0, no = 0, nl = 0,
      nk = 0, k, envd = 0;
  ncopt o[] = {
    {'p', "pub", 1, &pp, NULL},
    {'j', "json", 0, NULL, &json},
    {'\0', "anchor", NCMANY, anc, &na},
    {'\0', "only", NCMANY, only, &no},
    {'\0', "lineage", NCMANY, lin, &nl},
    {'\0', "proof", 1, &pf, NULL},
    {'\0', "keys", NCMANY, kf, &nk},
    {'\0', "card", 1, &cf, NULL},
    {'\0', "env-diff", 0, NULL, &envd}
  };
  nckey pk = {{0, 0, NULL}, 0, NULL, 0};
  nqrep *r = NULL;
  nqcardf card;
  char cwhy[200], cdet[2400];
  int cvr = NCOK, cok = 0;
  ncanc an;
  nqcopt co;
  uint8_t *stb[NCMAXV];
  size_t stl[NCMAXV];
  ncrem *rm = NULL;
  uint8_t *pb = NULL;
  char bdir[1024];
  int bsl = -1;
  size_t n = 0, i, j, w = 5, nf = 0, pn = 0;
  int part = 0;
  const char *kn = NULL, *kalg = NULL, *dir = NULL, *ldir = NULL;

  if (hasrec(argc, argv))
    return ncrec("check", ncchk, argc, argv);
  an.k = 0;
  if (ncargs("check", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "check");
    return NCOK;
  }
  /* a proof stands alone: the folder, when given, holds the proven
   * files */
  if (np > 1 || (np == 0 && pf == NULL)) {
    ncuse(stderr, "check");
    return NCUSE;
  }
  if (pf != NULL && (no > 0 || nl > 0 || nk > 0 || cf != NULL)) {
    ncmsg("check", "--proof checks the files the proof names: --only, "
          "--lineage, --keys and --card apply to a capsule folder");
    return NCUSE;
  }
  /* the card is read first: one that cannot be read is a usage error,
   * one that does not verify a failed row */
  if (cf != NULL) {
    cvr = ncidrd(cf, &card, cwhy, sizeof cwhy);
    if (cvr == NCUSE) {
      ncmsg("check", "--card %s: %s", cf, cwhy);
      return NCUSE;
    }
  }
  if (nk > 0 && pp == NULL) {
    ncmsg("check", "--keys follows key statements from a trusted key: give "
          "it with -p <key.pub>");
    return NCUSE;
  }
  for (k = 0; k < nk; k++) {
    if (ncrdx(kf[k], 0, NCRDSMALL, &stb[k], &stl[k]) != NCOK) {
      ncmsg("check", "%s: cannot read the key statement", kf[k]);
      while (k > 0) {
        k--;
        ncfree(stb[k], stl[k], 0);
      }
      return NCUSE;
    }
  }
  if (np == 1 && !ncisurl(argv[0]) && !ncisdir(argv[0]) &&
      !ncisbnd(argv[0])) {
    ncmsg("check", "%s: not a folder (give the folder that holds "
          "noqtis.json and noqtis.sig, its bundle from `noqtis export --as "
          "bundle`, or its http:// or https:// URL)",
          argv[0]);
    return NCUSE;
  }
  if (np == 1) dir = argv[0];
  /* a folder given as itself, for the advice on what could not be read */
  if (np == 1 && !ncisurl(argv[0]) && ncisdir(argv[0])) ldir = argv[0];
  for (i = 0; i < (size_t)nl; i++) {
    if (!ncisdir(lin[i])) {
      ncmsg("check", "%s: not a folder (--lineage takes a folder of "
            "input capsules)", lin[i]);
      return NCUSE;
    }
  }
  lab = pf != NULL ? pf : nclab != NULL ? nclab : argv[0];
  if (pf != NULL && ncisurl(pf)) {
    char err[300];
    if (ncget(pf, NCRDMAX, &pb, &pn, err, sizeof err) != NCOK) {
      ncmsg("check", "%s: %s", ncesc(pf), err);
      return NCUSE;
    }
  } else if (pf != NULL && ncrdx(pf, 0, NCRDMAX, &pb, &pn) != NCOK) {
    ncmsg("check", "%s: cannot read the proof", pf);
    return NCUSE;
  }
  pk.b = NULL;
  pk.n = 0;
  pk.sec = 0;
  if (pp != NULL) {
    if (nckrd("check", pp, &pk) != NCOK) {
      ncfree(pb, pn, 0);
      for (k = 0; k < nk; k++)
        ncfree(stb[k], stl[k], 0);
      return NCUSE;
    }
    if (pk.a.kem) {
      ncmsg("check", "%s is a %s (KEM) key, not a signature key; give the "
            "signer's .pub from `noqtis keygen -a ML-DSA-...` or SLH-DSA",
            pp, pk.a.name);
      nckfree(&pk);
      ncfree(pb, pn, 0);
      for (k = 0; k < nk; k++)
        ncfree(stb[k], stl[k], 0);
      return NCUSE;
    }
  }
  if (ancrd("check", anc, na, &an) != NCOK) {
    nckfree(&pk);
    ncfree(pb, pn, 0);
    for (k = 0; k < nk; k++)
      ncfree(stb[k], stl[k], 0);
    return NCUSE;
  }
  memset(&co, 0, sizeof co);
  co.trust = pk.b;
  co.trustlen = pk.n;
  co.anc = (const uint8_t *const *)an.b;
  co.anclen = an.n;
  co.nanc = an.k;
  co.only = only;
  co.nonly = (size_t)no;
  co.lin = lin;
  co.nlin = (size_t)nl;
  co.stmt = (const char *const *)stb;
  co.stmtlen = stl;
  co.nstmt = (size_t)nk;
  if (dir != NULL && ncisurl(dir)) {
    if (ncremget(dir, &co, &rm) != NCOK) {
      nckfree(&pk);
      ancfree(&an);
      ncfree(pb, pn, 0);
      for (k = 0; k < nk; k++)
        ncfree(stb[k], stl[k], 0);
      return NCUSE;
    }
    dir = ncremdir(rm);
  } else if (dir != NULL && !ncisdir(dir)) {
    /* a bundle: checked as the folder it unpacks to */
    if ((ret = ncbget("check", dir, bdir, sizeof bdir, &bsl)) != NCOK) {
      nckfree(&pk);
      ancfree(&an);
      ncfree(pb, pn, 0);
      for (k = 0; k < nk; k++)
        ncfree(stb[k], stl[k], 0);
      return ret;
    }
    dir = bdir;
  }
  if (pf != NULL) {
    rc = nqchkp((const char *)pb, pn, &co, dir, &r);
  } else {
    rc = nqchkx(dir, &co, &r);
    /* a bundle is checked in full; only one of the --no-files shape is
     * checked again as the partial check of its data record */
    if (dir == bdir && no == 0 && rc == NQEVRFY && r != NULL && lean(r)) {
      static const char *const rec[] = {NQDFILE};
      nqrepfree(r);
      r = NULL;
      co.only = rec;
      co.nonly = 1;
      rc = nqchkx(dir, &co, &r);
    }
  }
  if (cf != NULL && dir != NULL)
    cok = cardrow(dir, cvr, cwhy, &card, cdet, sizeof cdet);
  ncremfree(rm);
  if (dir == bdir)
    ncbdone(bsl);
  kn = pp != NULL ? pk.a.name : NULL;
  nckfree(&pk);
  ancfree(&an);
  ncfree(pb, pn, 0);
  for (k = 0; k < nk; k++)
    ncfree(stb[k], stl[k], 0);
  if (r != NULL)
    n = nqrepn(r);
  for (i = 0; i < n; i++) {
    const char *c = NULL, *d = NULL;
    int ok = 0;
    if (nqrepi(r, i, &c, &ok, &d) != NQOK || c == NULL) {
      all = 0;
      continue;
    }
    if (!ok) {
      all = 0;
      nf++;
    }
    /* a check of some files only (--only, --proof with a folder, a
     * --no-files bundle) says so in its summary and JSON too, so a
     * partial pass is never read as a full one */
    if (strcmp(c, "partial") == 0)
      part = 1;
    /* -p pins the key file's algorithm too, not only its bytes (with
     * --keys the verified chain decides the key, and so its algorithm) */
    if (kn != NULL && nk == 0 && ok && strcmp(c, "seal.alg") == 0 &&
        d != NULL &&
        strcmp(d, kn) != 0) {
      kalg = d;
      all = 0;
      nf++;
    }
    if (strlen(c) > w)
      w = strlen(c);
  }
  if (cf != NULL && !cok) {
    all = 0;
    nf++;
  }
  if (rc == NQOK && all && n > 0)
    ret = NCOK;
  else if (rc == NQOK || rc == NQEVRFY || rc == NQEDEC)
    ret = NCBAD;
  else
    ret = NCUSE;
  if (json) {
    fputs(pf != NULL ? "{\"proof\":" : "{\"capsule\":", stdout);
    jstr(lab);
    printf(",\"ok\":%s,\"partial\":%s,\"result\":",
           ret == NCOK ? "true" : "false", part ? "true" : "false");
    jstr(nqerr(rc));
    fputs(",\"checks\":[", stdout);
  } else if (n > 0) {
    printf("%-4s  %-*s  %s\n", "", (int)w, "check", "detail");
  }
  for (i = 0; i < n; i++) {
    const char *c = NULL, *d = NULL;
    int ok = 0;
    if (nqrepi(r, i, &c, &ok, &d) != NQOK || c == NULL)
      continue;
    if (json) {
      fputs(i > 0 ? ",{\"check\":" : "{\"check\":", stdout);
      jstr(c);
      printf(",\"ok\":%s,\"detail\":", ok ? "true" : "false");
      jstr(d != NULL ? d : "");
      if (!ok) {
        fputs(",\"fix\":", stdout);
        jstr(fixin(ldir, c, d));
      }
      putchar('}');
    } else {
      printf("%-4s  %-*s  %s\n", ok ? "ok" : "FAIL", (int)w, ncesc(c),
             ncesc(d));
    }
  }
  if (kalg != NULL) {
    if (json) {
      fputs(n > 0 ? ",{\"check\":\"key.alg\",\"ok\":false,\"detail\":"
                  : "{\"check\":\"key.alg\",\"ok\":false,\"detail\":",
            stdout);
      {
        char kd[160];
        snprintf(kd, sizeof kd, "the trusted key file is %s, the seal says %s",
                 kn, kalg);
        jstr(kd);
      }
      fputs(",\"fix\":", stdout);
      jstr(fixfor("key.alg", NULL));
      putchar('}');
    } else {
      printf("%-4s  %-*s  the trusted key file is %s, the seal says %s\n",
             "FAIL", (int)w, "key.alg", kn, ncesc(kalg));
    }
  }
  if (cf != NULL && n > 0) {
    if (json) {
      fputs(",{\"check\":\"card\",\"ok\":", stdout);
      fputs(cok ? "true" : "false", stdout);
      fputs(",\"detail\":", stdout);
      jstr(cdet);
      if (!cok) {
        fputs(",\"fix\":", stdout);
        jstr(fixfor("card", cdet));
      }
      putchar('}');
    } else {
      printf("%-4s  %-*s  %s\n", cok ? "ok" : "FAIL", (int)w, "card",
             ncesc(cdet));
    }
  }
  if (json) {
    fputs("]", stdout);
    if (cf != NULL && cok)
      jcard(&card);
    fputs("}\n", stdout);
  } else if (ret == NCOK && part) {
    printf("%s: PARTIAL OK (%lu checks passed; not every file was "
           "checked)\n", ncesc(lab),
           (unsigned long)(n + (size_t)(cf != NULL)));
  } else if (ret == NCOK) {
    printf("%s: OK (%lu checks passed)\n", ncesc(lab),
           (unsigned long)(n + (size_t)(cf != NULL)));
  } else if (n > 0 && nf > 0) {
    printf("%s: FAILED (%lu of %lu checks failed)\n", ncesc(lab),
           (unsigned long)nf, (unsigned long)(n + (size_t)(cf != NULL)));
  } else {
    printf("%s: FAILED (%s)\n", ncesc(lab), nqerr(rc));
  }
  /* the environment the capsule recorded, and how this one differs */
  if (ldir != NULL && !json && pf == NULL &&
      ncenvchk(ldir, envd, ret == NCOK) != NCOK && ret == NCOK)
    ret = NCUSE;
  /* what to do: once per failed check and advice, after the table */
  for (i = 0; i < n && !json; i++) {
    const char *c = NULL, *d = NULL, *f;
    int ok = 1, dup = 0;
    if (nqrepi(r, i, &c, &ok, &d) != NQOK || c == NULL || ok)
      continue;
    f = fixin(ldir, c, d);
    for (j = 0; j < i && !dup; j++) {
      const char *c2 = NULL, *d2 = NULL;
      int ok2 = 1;
      if (nqrepi(r, j, &c2, &ok2, &d2) == NQOK && c2 != NULL && !ok2 &&
          strcmp(c, c2) == 0 && fixin(ldir, c2, d2) == f)
        dup = 1;
    }
    if (!dup)
      ncmsg("check", "%s: %s", c, f);
  }
  if (kalg != NULL && !json)
    ncmsg("check", "key.alg: %s", fixfor("key.alg", NULL));
  if (cf != NULL && n > 0 && !cok && !json)
    ncmsg("check", "card: %s", fixfor("card", cdet));
  if (cf != NULL && cok && pp == NULL && !json)
    ncmsg("check", "note: the card is signed by the seal's own key, so it "
          "names the sealer only if that key is the one they published: "
          "compare its SHA-256 (`noqtis idcard --verify`), or pass -p");
  if (pp == NULL && ret == NCOK && !json)
    ncmsg("check", "note: no -p given, so the key inside the seal was "
          "trusted; pass -p <key.pub> to check who sealed it");
  if (ret == NCUSE && !json)
    ncmsg("check", "%s: %s", lab, nqerr(rc));
  if (r != NULL)
    nqrepfree(r);
  fflush(stdout);
  return ret;
}

/* noqtis chain: an append-only chain of capsules, oldest first */
int ncchain(int argc, char **argv) {
  const char *pp = NULL, *anc[NCMAXV];
  int json = 0, help = 0, np, na = 0, rc, ret, i;
  ncopt o[] = {{'p', "pub", 1, &pp, NULL},
               {'j', "json", 0, NULL, &json},
               {'\0', "anchor", NCMANY, anc, &na}};
  nckey pk = {{0, 0, NULL}, 0, NULL, 0};
  ncanc an;
  nqcopt co;
  nqdrep *rep = NULL;
  uint8_t head[32];
  an.k = 0;
  if (ncargs("chain", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "chain");
    return NCOK;
  }
  if (np < 1) {
    ncuse(stderr, "chain");
    return NCUSE;
  }
  for (i = 0; i < np; i++) {
    if (!ncisdir(argv[i])) {
      ncmsg("chain", "%s: not a folder (give the chain's capsule folders, "
            "oldest first)", argv[i]);
      return NCUSE;
    }
  }
  if (pp != NULL && nckrd("chain", pp, &pk) != NCOK)
    return NCUSE;
  if (pk.a.kem) {
    ncmsg("chain", "%s is a KEM key, not a signature key", pp);
    nckfree(&pk);
    return NCUSE;
  }
  if (ancrd("chain", anc, na, &an) != NCOK) {
    nckfree(&pk);
    return NCUSE;
  }
  memset(&co, 0, sizeof co);
  co.trust = pk.b;
  co.trustlen = pk.n;
  co.anc = (const uint8_t *const *)an.b;
  co.anclen = an.n;
  co.nanc = an.k;
  rc = nqdchain((const char *const *)argv, (size_t)np, &co, head, &rep);
  nckfree(&pk);
  ancfree(&an);
  if (rep == NULL)
    return nclib("chain", "the chain", rc);
  ret = ncdrep("chain", argv[np - 1], rep, rc, json);
  nqdrepfree(rep);
  if (pp == NULL && ret == NCOK && !json)
    ncmsg("chain", "note: no -p given, so the first link's own key was "
          "trusted; pass -p <key.pub> to check who sealed the chain");
  return ret;
}

/* noqtis prove: a proof of some files of a format 2 capsule */
/* where s starts in b[0..n), or NULL */
static const char *findm(const char *b, size_t n, const char *s) {
  size_t k = strlen(s), i;
  for (i = 0; k <= n && i <= n - k; i++) {
    if (memcmp(b + i, s, k) == 0) return b + i;
  }
  return NULL;
}

int ncprove(int argc, char **argv) {
  const char *pp = NULL, *out = NULL;
  int help = 0, force = 0, np, rc, ret = NCUSE;
  ncopt o[] = {
    {'p', "pub", 1, &pp, NULL},
    {'o', "out", 1, &out, NULL},
    {'f', "force", 0, NULL, &force}
  };
  nckey pk = {{0, 0, NULL}, 0, NULL, 0};
  nqcopt co;
  nqrep *r = NULL;
  char *b = NULL;
  size_t n = 0, i;
  if (ncargs("prove", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "prove");
    return NCOK;
  }
  if (np < 2) {
    ncuse(stderr, "prove");
    return NCUSE;
  }
  if (!ncisdir(argv[0])) {
    ncmsg("prove", "%s: not a folder (give the folder that holds "
          "noqtis.json and noqtis.sig)", argv[0]);
    return NCUSE;
  }
  if (pp != NULL && nckrd("prove", pp, &pk) != NCOK)
    return NCUSE;
  /* only what checks is proven: a proof of a broken capsule would be
   * refused anyway, later and further from the cause */
  memset(&co, 0, sizeof co);
  co.trust = pk.b;
  co.trustlen = pk.n;
  rc = nqchkx(argv[0], &co, &r);
  nckfree(&pk);
  if (r != NULL) {
    size_t k = nqrepn(r);
    for (i = 0; i < k && rc == NQOK; i++) {
      const char *c = NULL, *d = NULL;
      int ok = 0;
      if (nqrepi(r, i, &c, &ok, &d) != NQOK || !ok)
        rc = NQEVRFY;
    }
    nqrepfree(r);
  }
  if (rc != NQOK) {
    ncmsg("prove", "%s does not check: run `noqtis check%s%s %s` and fix "
          "it first", argv[0], pp != NULL ? " -p " : "",
          pp != NULL ? pp : "", argv[0]);
    return rc == NQEVRFY || rc == NQEDEC ? NCBAD : NCUSE;
  }
  rc = nqprove(argv[0], (const char *const *)(argv + 1), (size_t)np - 1,
               NULL, 0, &n);
  if (rc == NQEBUF) {
    b = (char *)malloc(n);
    if (b == NULL)
      return nclib("prove", argv[0], NQEMEM);
    rc = nqprove(argv[0], (const char *const *)(argv + 1), (size_t)np - 1,
                 b, n, &n);
  }
  if (rc == NQENOSUP) {
    ncmsg("prove", "%s is a format 1 capsule: seal it again with "
          "`noqtis seal --format 3` to prove single files", argv[0]);
  } else if (rc == NQEIO) {
    ncmsg("prove", "a path is not in the manifest of %s (paths are "
          "relative to the folder, '/' separated)", argv[0]);
  } else if (rc != NQOK) {
    nclib("prove", argv[0], rc);
  } else if (out == NULL || strcmp(out, "-") == 0) {
    ncbin();
    ret = fwrite(b, 1, n, stdout) == n && fflush(stdout) == 0 ? NCOK
                                                               : NCUSE;
  } else if (ncwr(out, (const uint8_t *)b, n, force, 0) != NCOK) {
    ret = ncwfail("prove", out, force);
  } else {
    ret = NCOK;
  }
  /* a format 2 proof (noqtis-proof-1) shows unsalted leaves */
  if (ret == NCOK && b != NULL && n > 0 &&
      findm(b, n, "\"format\":\"noqtis-proof-1\"") != NULL) {
    ncmsg("prove", "note: %s is a format 2 capsule: the hashes in this "
          "proof let anyone who can guess another of its files confirm "
          "the guess; `noqtis seal --format 3` salts them", argv[0]);
  }
  free(b);
  return ret;
}

/* the value of an info.* row of an nqinsp report, or NULL */
static const char *info(const nqrep *r, const char *name) {
  size_t i, n = nqrepn(r);
  for (i = 0; i < n; i++) {
    const char *c = NULL, *d = NULL;
    if (nqrepi(r, i, &c, NULL, &d) == NQOK && c != NULL &&
        strcmp(c, name) == 0)
      return d;
  }
  return NULL;
}

int ncinsp(int argc, char **argv) {
  static const char *const rows[][2] = {
    {"format", "info.format"}, {"alg", "info.alg"},
    {"key", "info.key"}, {"created", "info.created"},
    {"files", "info.files"}, {"bytes", "info.bytes"},
    {"timestamp", "info.timestamp"}, {"meta", "info.meta"}
  };
  int json = 0, help = 0, np, rc, ret;
  ncopt o[] = {{'j', "json", 0, NULL, &json}};
  nqrep *r = NULL;
  size_t i, n;

  if (ncargs("inspect", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "inspect");
    return NCOK;
  }
  if (np != 1) {
    ncuse(stderr, "inspect");
    return NCUSE;
  }
  if (!ncisdir(argv[0])) {
    ncmsg("inspect", "%s: not a folder (give the folder that holds "
          "noqtis.json and noqtis.sig)", argv[0]);
    return NCUSE;
  }
  rc = nqinsp(argv[0], &r);
  if (rc != NQOK && rc != NQEDEC) {
    ncmsg("inspect", "%s: %s", argv[0], nqerr(rc));
    return NCUSE;
  }
  ret = rc == NQOK ? NCOK : NCBAD;
  n = nqrepn(r);
  if (json) {
    fputs("{\"capsule\":", stdout);
    jstr(argv[0]);
    fputs(",\"checked\":false", stdout);
    if (ret == NCOK) {
      const char *v;
      fputs(",\"format\":", stdout);
      jstr(info(r, "info.format"));
      fputs(",\"alg\":", stdout);
      jstr(info(r, "info.alg"));
      fputs(",\"key_sha256\":", stdout);
      jstr(info(r, "info.key"));
      fputs(",\"created\":", stdout);
      jstr(info(r, "info.created"));
      printf(",\"files\":%s", info(r, "info.files"));
      v = info(r, "info.bytes");
      if (v != NULL && v[0] >= '0' && v[0] <= '9') {
        printf(",\"bytes\":%s", v);
      } else {
        fputs(",\"bytes\":", stdout);
        jstr(v);
      }
      v = info(r, "info.timestamp");
      printf(",\"timestamp\":%s",
             v != NULL && strcmp(v, "present") == 0 ? "true" : "false");
      /* meta is canonical JSON already */
      v = info(r, "info.meta");
      printf(",\"meta\":%s}\n", v != NULL ? v : "null");
    } else {
      int first = 1;
      fputs(",\"errors\":[", stdout);
      for (i = 0; i < n; i++) {
        const char *c = NULL, *d = NULL;
        int ok = 1;
        if (nqrepi(r, i, &c, &ok, &d) != NQOK || ok)
          continue;
        fputs(first ? "{\"check\":" : ",{\"check\":", stdout);
        first = 0;
        jstr(c);
        fputs(",\"detail\":", stdout);
        jstr(d != NULL ? d : "");
        putchar('}');
      }
      fputs("]}\n", stdout);
    }
  } else if (ret == NCOK) {
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
      const char *v = info(r, rows[i][1]);
      if (v != NULL)
        printf("%-9s  %s\n", rows[i][0], ncesc(v));
    }
    printf("%s: read, not checked (run `noqtis check` to check it)\n",
           argv[0]);
  } else {
    for (i = 0; i < n; i++) {
      const char *c = NULL, *d = NULL;
      int ok = 1;
      if (nqrepi(r, i, &c, &ok, &d) == NQOK && !ok)
        printf("FAIL  %s  %s\n", ncesc(c), ncesc(d));
    }
    printf("%s: cannot be read as a capsule\n", argv[0]);
  }
  nqrepfree(r);
  fflush(stdout);
  return ret;
}

/* noqtis timestamp: a timestamp for a capsule sealed before, from the
 * first TSA whose reply checks; the seal's signature and the manifest are
 * not touched, and nothing is written when no reply checks. */
int ncts(int argc, char **argv) {
  const char *tsa[NCMAXV], *anc[NCMAXV];
  int help = 0, force = 0, np, nt = 0, na = 0, rc, has = 0;
  ncopt o[] = {
    {'\0', "tsa", NCMANY, tsa, &nt},
    {'\0', "anchor", NCMANY, anc, &na},
    {'\0', "force", 0, NULL, &force}
  };
  nqrep *r = NULL;
  ncanc an;
  size_t i, n;

  an.k = 0;
  if (ncargs("timestamp", argc, argv, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "timestamp");
    return NCOK;
  }
  if (np != 1 || nt == 0) {
    ncuse(stderr, "timestamp");
    return NCUSE;
  }
  for (rc = 0; rc < nt; rc++) {
    char err[300];
    if (ncurlok(tsa[rc], err, sizeof err) != NCOK) {
      ncmsg("timestamp", "--tsa %s: %s", tsa[rc], err);
      return NCUSE;
    }
  }
  if (!ncisdir(argv[0])) {
    ncmsg("timestamp", "%s: not a folder (give a folder `noqtis seal` "
          "sealed)", argv[0]);
    return NCUSE;
  }
  /* the seal and the manifest must read before a TSA is asked */
  rc = nqinsp(argv[0], &r);
  if (rc != NQOK) {
    ncmsg("timestamp", "%s is not a sealed capsule that reads (%s): seal "
          "it with `noqtis seal`, or see `noqtis inspect %s`", argv[0],
          nqerr(rc), argv[0]);
    nqrepfree(r);
    return NCUSE;
  }
  n = nqrepn(r);
  for (i = 0; i < n; i++) {
    const char *ck = NULL, *d = NULL;
    if (nqrepi(r, i, &ck, NULL, &d) == NQOK && ck != NULL &&
        strcmp(ck, "info.timestamp") == 0 && d != NULL &&
        strcmp(d, "present") == 0)
      has = 1;
  }
  nqrepfree(r);
  /* the library refuses it (nqtsput, NQESTATE) only once a TSA answered:
   * refused here, before any request */
  {
    char p[4200];
    int pl = snprintf(p, sizeof p, "%s/noqtis.ers", argv[0]);
    /* a path cut short is taken as one with a record: refused here
     * rather than after a TSA request */
    if (pl < 0 || (size_t)pl >= sizeof p || ncexist(p)) {
      ncmsg("timestamp", "%s has an evidence record (noqtis.ers) over its "
            "present seal, which a timestamp would change: renew the "
            "record's timestamp with `noqtis ers` instead; no TSA was "
            "asked", argv[0]);
      return NCUSE;
    }
  }
  if (has && !force) {
    ncmsg("timestamp", "%s already has a timestamp; --force replaces it "
          "(the earlier time is then no longer shown by the seal)", argv[0]);
    return NCUSE;
  }
  if (ancrd("timestamp", anc, na, &an) != NCOK)
    return NCUSE;
  /* the temporary file nqtsput writes noqtis.sig through is removed if a
   * signal stops the write (nctmpev) */
  rc = stamp("timestamp", argv[0], tsa, nt, &an);
  ancfree(&an);
  if (rc != NCOK) {
    ncmsg("timestamp", "no --tsa gave a timestamp; %s is unchanged: try "
          "again, or give another --tsa", argv[0]);
    return NCUSE;
  }
  printf("timestamped %s%s\n", argv[0], has ? " (the old timestamp was "
         "replaced)" : "");
  fflush(stdout);
  return NCOK;
}

/* noqtis ers: start or renew the capsule's RFC 4998 evidence record */
int ncers(int argc, char **argv) {
  static const char *const how[3] = {
      "started an evidence record", "renewed the evidence record's timestamp",
      "renewed the evidence record with a new hash chain"};
  const char *tsa[NCMAXV], *anc[NCMAXV], *hv = NULL;
  int help = 0, np, nt = 0, na = 0, rc, i, hw = 0;
  ncopt o[] = {
    {'\0', "tsa", NCMANY, tsa, &nt},
    {'\0', "anchor", NCMANY, anc, &na},
    {'\0', "hash", 1, &hv, NULL}
  };
  nqhalg h = (nqhalg)0;
  nqrep *r = NULL;
  ncanc an;

  an.k = 0;
  if (ncargs("ers", argc, argv, o, sizeof o / sizeof o[0], &np, &help) !=
      NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "ers");
    return NCOK;
  }
  if (np != 1 || nt == 0) {
    ncuse(stderr, "ers");
    return NCUSE;
  }
  if (hv != NULL) {
    if (strcmp(hv, "sha256") == 0)
      h = NQS256;
    else if (strcmp(hv, "sha384") == 0)
      h = NQS384;
    else if (strcmp(hv, "sha512") == 0)
      h = NQS512;
    else {
      ncmsg("ers", "--hash %s: give sha256, sha384 or sha512", hv);
      return NCUSE;
    }
  }
  for (i = 0; i < nt; i++) {
    char err[300];
    if (ncurlok(tsa[i], err, sizeof err) != NCOK) {
      ncmsg("ers", "--tsa %s: %s", tsa[i], err);
      return NCUSE;
    }
  }
  if (!ncisdir(argv[0])) {
    ncmsg("ers", "%s: not a folder (give a folder `noqtis seal` sealed)",
          argv[0]);
    return NCUSE;
  }
  rc = nqinsp(argv[0], &r);
  nqrepfree(r);
  if (rc != NQOK) {
    ncmsg("ers", "%s is not a sealed capsule that reads (%s): seal it "
          "with `noqtis seal`, or see `noqtis inspect %s`", argv[0],
          nqerr(rc), argv[0]);
    return NCUSE;
  }
  if (ancrd("ers", anc, na, &an) != NCOK)
    return NCUSE;
  for (i = 0; i < nt; i++) {
    uint8_t nonce[8], req[160], *rsp = NULL;
    size_t qn = 0, rn = 0;
    char err[300], ts[80];
    const char *why = NULL;
    int64_t gt = 0;
    if (nqrand(nonce, sizeof nonce) != NQOK) {
      ancfree(&an);
      return nclib("ers", "random nonce", NQERNG);
    }
    nonce[0] = (uint8_t)((nonce[0] & 0x7f) | 0x40);
    rc = nqersreq(argv[0], h, nonce, sizeof nonce, req, sizeof req, &qn,
                  &why);
    if (rc != NQOK) {
      ncmsg("ers", "%s: %s", argv[0], why != NULL ? why : nqerr(rc));
      ancfree(&an);
      return rc == NQEVRFY ? NCBAD : NCUSE;
    }
    if (nchttp(tsa[i], req, qn, &rsp, &rn, err, sizeof err) != NCOK) {
      ncmsg("ers", "%s: %s", tsa[i], err);
      continue;
    }
    /* as for timestamp: its temporary file goes on a signal (nctmpev) */
    rc = nqersput(argv[0], h, rsp, rn, nonce, sizeof nonce,
                  (const uint8_t *const *)an.b, an.n, an.k, &gt, &hw, &why);
    free(rsp);
    if (rc != NQOK) {
      ncmsg("ers", "%s: refused its reply: %s", tsa[i],
            why != NULL ? why : nqerr(rc));
      continue;
    }
    utc(gt, ts);
    printf("%s for %s: archive timestamp from %s, genTime %s%s\n",
           how[hw], ncesc(argv[0]), ncesc(tsa[i]), ts,
           an.k != 0 ? ", verified under a TSA anchor" : "");
    if (an.k == 0)
      ncmsg("ers", "note: no --anchor given, so the TSA itself was not "
            "checked; check with `noqtis check --anchor <der-file>`");
    ancfree(&an);
    fflush(stdout);
    return NCOK;
  }
  ancfree(&an);
  ncmsg("ers", "no --tsa gave an archive timestamp; %s is unchanged: try "
        "again, or give another --tsa", argv[0]);
  return NCUSE;
}
