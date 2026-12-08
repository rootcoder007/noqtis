/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The environment snapshot in the tool: `noqtis env` without a folder
 * prints one, `noqtis seal --env` writes one into the folder it seals,
 * and `noqtis check` shows the one a capsule holds and, with --env-diff,
 * how this machine differs from it. */
#include "cli.h"
#include "nqd.h"

#include <stdlib.h>
#include <string.h>

/* the parts --skip and --with name */
static const struct {
  const char *name;
  unsigned skip, with;
} parts[] = {{"packages", NQDENVNOPKG, 0},
             {"sysctls", NQDENVNOSYS, 0},
             {"configs", NQDENVNOCFG, 0},
             {"env", NQDENVNOENV, 0},
             {"mounts", NQDENVNOMNT, 0},
             {"units", NQDENVNOUNIT, NQDENVUNITS},
             {"listeners", NQDENVNONET, NQDENVNET},
             {"hostname", 0, NQDENVHOST}};

/* each comma-separated name of v (n values) into *f; NCUSE on a name
 * that is not one */
static int names(const char *cmd, const char *opt, const char *const *v,
                 int n, int with, unsigned *f) {
  int i;
  for (i = 0; i < n; i++) {
    const char *s = v[i];
    while (*s) {
      size_t l = strcspn(s, ","), k, hit = 0;
      for (k = 0; k < sizeof parts / sizeof parts[0]; k++) {
        unsigned b = with ? parts[k].with : parts[k].skip;
        if (b != 0 && strlen(parts[k].name) == l &&
            strncmp(s, parts[k].name, l) == 0) {
          *f |= b;
          hit = 1;
        }
      }
      if (!hit) {
        ncmsg(cmd, "%s %.*s: give %s", opt, (int)l, s,
              with ? "hostname, units or listeners"
                   : "packages, sysctls, configs, env, mounts, units or "
                     "listeners");
        return NCUSE;
      }
      s += l + (s[l] == ',');
    }
  }
  return NCOK;
}

/* a config file: a regular file of UTF-8 JSON, at most 1 MiB, that
 * nqdenvcfg accepts; its warnings go to stderr */
static int cfgget(const char *cmd, const char *path, uint8_t **b,
                  size_t *n) {
  char why[600];
  int rc;
  *b = NULL;
  *n = 0;
  if (path == NULL)
    return NCOK;
  if (!ncisreg(path)) {
    ncmsg(cmd, "%s: not a regular file", path);
    return NCUSE;
  }
  if ((rc = ncrdx(path, 0, NQDENVCMAX, b, n)) != NCOK) {
    ncmsg(cmd, "%s: cannot be read, or is over 1 MiB%s", path, ncwhy());
    return NCUSE;
  }
  if ((rc = nqdenvcfg((const char *)*b, *n, why, sizeof why)) != NQOK) {
    ncmsg(cmd, "%s: %s", path, why[0] ? why : nqerr(rc));
    ncfree(*b, *n, 0);
    *b = NULL;
    return NCUSE;
  }
  if (why[0] != '\0')
    ncmsg(cmd, "warning: %s: %s", path, why);
  return NCOK;
}

/* a snapshot in a new buffer, grown until it fits */
static int take(const char *cmd, const char *root, const uint8_t *cfg,
                size_t cn, unsigned f, const char *rec, size_t rn,
                char **out, size_t *len) {
  size_t cap = (size_t)1 << 20, n = 0;
  char why[600];
  int rc, k;
  *out = NULL;
  for (k = 0; k < 4; k++) {
    char *b = (char *)malloc(cap);
    if (b == NULL)
      return nclib(cmd, "memory", NQEMEM);
    rc = rec != NULL
             ? nqdenvlike(rec, rn, root, b, cap, &n, why, sizeof why)
             : nqdenv(root, (const char *)cfg, cn, f, b, cap, &n, why,
                      sizeof why);
    if (rc == NQOK) {
      *out = b;
      *len = n;
      return NCOK;
    }
    free(b);
    if (rc != NQEBUF) {
      ncmsg(cmd, "the environment: %s", why[0] ? why : nqerr(rc));
      return NCUSE;
    }
    cap = n + n / 4 + 4096;
  }
  return nclib(cmd, "the environment", NQEBUF);
}

/* 1 when argv (as `noqtis env` got it) names no folder: a snapshot */
static int nodir(int argc, char **argv) {
  static const char *const val[] = {"-o", "--out", "-c", "--config",
                                    "--skip", "--with", "--root", "--rng",
                                    "--seed", "--lock"};
  int i;
  size_t k;
  for (i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "--") == 0)
      return i + 1 >= argc;
    if (a[0] != '-' || a[1] == '\0' || strcmp(a, "--rng") == 0 ||
        strcmp(a, "--seed") == 0 || strcmp(a, "--lock") == 0)
      return 0;
    for (k = 0; k < sizeof val / sizeof val[0]; k++)
      if (strcmp(a, val[k]) == 0) {
        i++;
        break;
      }
  }
  return 1;
}

static int ncesnap(int argc, char **argv);

static int ncesnap(int argc, char **argv) {
  const char *out = NULL, *cf = NULL, *root = NULL, *sk[NCMAXV],
             *wi[NCMAXV];
  int ns = 0, nw = 0, np, help, force = 0, rc;
  unsigned f = 0;
  uint8_t *cfg = NULL;
  size_t cn = 0, n = 0;
  char *s = NULL;
  ncopt o[] = {{'o', "out", 1, &out, NULL},   {'c', "config", 1, &cf, NULL},
               {0, "skip", NCMANY, sk, &ns},  {0, "with", NCMANY, wi, &nw},
               {0, "root", 1, &root, NULL},   {'f', "force", 0, NULL, &force}};
  if (ncargs("env", argc, argv, o, sizeof o / sizeof o[0], &np, &help) !=
      NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "env");
    return NCOK;
  }
  if (names("env", "--skip", sk, ns, 0, &f) != NCOK ||
      names("env", "--with", wi, nw, 1, &f) != NCOK)
    return NCUSE;
  if (root != NULL && !ncisdir(root)) {
    ncmsg("env", "--root %s: not a folder", root);
    return NCUSE;
  }
  if (cfgget("env", cf, &cfg, &cn) != NCOK)
    return NCUSE;
  rc = take("env", root, cfg, cn, f, NULL, 0, &s, &n);
  if (cfg != NULL)
    ncfree(cfg, cn, 0);
  if (rc != NCOK)
    return rc;
  if (out == NULL) {
    fwrite(s, 1, n, stdout);
    putchar('\n');
    rc = fflush(stdout) == 0 ? NCOK : NCUSE;
  } else if (ncwr(out, (const uint8_t *)s, n, force, 0) != NCOK) {
    rc = ncwfail("env", out, force);
  }
  free(s);
  return rc;
}

/* `noqtis env`: a snapshot without a folder, the data record's env with
 * one */
int ncenvcmd(int argc, char **argv, int (*rec)(int, char **)) {
  return nodir(argc, argv) ? ncesnap(argc, argv) : rec(argc, argv);
}

int ncenvseal(const char *dir, const char *cf, const char *const *wi,
              int nw) {
  uint8_t *cfg = NULL;
  size_t cn = 0;
  unsigned f = 0;
  char why[600];
  int rc;
  if (names("seal", "--env-with", wi, nw, 1, &f) != NCOK ||
      cfgget("seal", cf, &cfg, &cn) != NCOK)
    return NCUSE;
  rc = nqdenvput(dir, NULL, (const char *)cfg, cn, f, why, sizeof why);
  if (cfg != NULL)
    ncfree(cfg, cn, 0);
  if (rc != NQOK) {
    ncmsg("seal", "%s: the environment: %s", dir, why[0] ? why : nqerr(rc));
    return NCUSE;
  }
  return NCOK;
}

/* a member of a JSON object as text, for the summary line */
static const char *str(const char *j, const char *k, char *b, size_t cap) {
  char pat[64];
  const char *p, *e;
  snprintf(pat, sizeof pat, "\"%s\":\"", k);
  if ((p = strstr(j, pat)) == NULL)
    return NULL;
  p += strlen(pat);
  for (e = p; *e && *e != '"'; e++)
    if (*e == '\\' && e[1])
      e++;
  snprintf(b, cap, "%.*s", (int)(e - p), p);
  return b;
}

/* a JSON string at *p (escapes kept but \" and \\), or null, into b */
static int jsv(const char **p, char *b, size_t cap) {
  const char *s = *p;
  size_t k = 0;
  if (strncmp(s, "null", 4) == 0) {
    snprintf(b, cap, "(none)");
    *p = s + 4;
    return 1;
  }
  if (*s++ != '"')
    return 0;
  for (; *s && *s != '"'; s++) {
    if (*s == '\\' && s[1] != '\0' && (s[1] == '"' || s[1] == '\\'))
      s++;
    else if (*s == '\\' && s[1] != '\0' && k + 1 < cap)
      b[k++] = *s++;
    if (k + 1 < cap)
      b[k++] = *s;
  }
  b[k] = '\0';
  if (*s != '"')
    return 0;
  *p = s + 1;
  return 1;
}

/* each row of a difference (nqdenvdiff's canonical array), one line:
 * "section key: was -> now" */
static size_t rows(const char *d) {
  static const char *const f[] = {"{\"key\":", ",\"now\":", ",\"section\":",
                                  ",\"was\":"};
  const char *p = d;
  size_t k = 0;
  if (*p++ != '[')
    return 0;
  while (*p == '{') {
    char v[4][1024];
    int i;
    for (i = 0; i < 4; i++) {
      size_t l = strlen(f[i]);
      if (strncmp(p, f[i], l) != 0 || (p += l, !jsv(&p, v[i], sizeof v[i])))
        return k;
    }
    printf("  %s%s%s: %s", v[2], v[0][0] ? " " : "", ncesc(v[0]),
           ncesc(v[3]));
    printf(" -> %s\n", ncesc(v[1]));
    k++;
    if (*p++ != '}')
      break;
    if (*p == ',')
      p++;
  }
  return k;
}

int ncenvchk(const char *dir, int diff, int ok) {
  char path[4200], b[256], v[256], *cur = NULL, *d = NULL;
  uint8_t *rec = NULL;
  size_t rn = 0, cn = 0, dn = 0, cap;
  int rc = NCOK;
  snprintf(path, sizeof path, "%s/%s", dir, NQDENVFILE);
  if (!ncisreg(path)) {
    if (diff)
      ncmsg("check", "--env-diff: %s holds no %s (seal it with --env)", dir,
            NQDENVFILE);
    return NCOK;
  }
  if (ncrdx(path, 0, NQDMAX, &rec, &rn) != NCOK)
    return NCOK;
  rec = (uint8_t *)realloc(rec, rn + 1);
  if (rec == NULL)
    return nclib("check", "memory", NQEMEM);
  rec[rn] = 0;
  {
    const char *h = strstr((const char *)rec, "\"host\":{");
    if (h == NULL)
      h = (const char *)rec;
    printf("env: %s", ok ? "" : "(not verified) ");
    printf("%s", ncesc(str(h, "os_pretty", b, sizeof b) != NULL ? b
                       : str(h, "os", b, sizeof b) != NULL      ? b
                                                                : "?"));
    if (str(h, "kernel_release", v, sizeof v) != NULL)
      printf(", kernel %s", ncesc(v));
    if (str(h, "arch", v, sizeof v) != NULL)
      printf(", %s", ncesc(v));
  }
  printf(" (%s)\n", NQDENVFILE);
  if (diff) {
    if ((rc = take("check", NULL, NULL, 0, 0, (const char *)rec, rn, &cur,
                   &cn)) == NCOK) {
      cap = (rn + cn) * 2 + 4096;
      if ((d = (char *)malloc(cap)) == NULL) {
        rc = nclib("check", "memory", NQEMEM);
      } else if (nqdenvdiff((const char *)rec, rn, cur, cn, d, cap, &dn,
                            b, sizeof b) != NQOK) {
        ncmsg("check", "--env-diff: %s", b);
        rc = NCUSE;
      } else {
        size_t k;
        printf("env.diff: this machine against the recorded one\n");
        k = rows(d);
        printf("env.diff: %lu difference%s\n", (unsigned long)k,
               k == 1 ? "" : "s");
      }
    }
  }
  free(d);
  free(cur);
  ncfree(rec, rn + 1, 0);
  fflush(stdout);
  return rc;
}
