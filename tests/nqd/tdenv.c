/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Environment snapshots (nqdenv, nqdenvcfg, nqdenvdiff, nqdenvlike,
 * nqdenvput): a config's refusals and warnings, a snapshot of a mocked
 * Linux machine (a folder holding its /proc and /etc) with the values
 * expected from it and none of those left out, sizing, the parts flags
 * leave out, the differences between two such machines, and a capsule
 * that holds a snapshot, sealed and checked. Writes in a folder of its
 * own under $TMPDIR. */
#include "nqd/int.h"
#include "nqt.h"

#include <stdlib.h>
#include <string.h>

static char tmp[400];

static const char *at(const char *name) {
  static char p[4][700];
  static int k = 0;
  k = (k + 1) % 4;
  qdwhy(p[k], sizeof p[k], "%s/%s", tmp, name);
  return p[k];
}

/* name's file with text, and every folder on the way */
static void put(const char *name, const char *text) {
  char p[700];
  size_t i, l;
  qdwhy(p, sizeof p, "%s/%s", tmp, name);
  l = strlen(tmp) + 1;
  for (i = l; p[i]; i++)
    if (p[i] == '/') {
      p[i] = '\0';
      (void)qdmkdir(p);
      p[i] = '/';
    }
  NQTEQI(qdwrite(p, text, strlen(text)), NQOK);
}

/* every file put made, to remove at the end */
static const char *const files[] = {
    "m/proc/sys/kernel/ostype", "m/proc/sys/kernel/osrelease",
    "m/proc/sys/kernel/arch", "m/proc/sys/kernel/hostname",
    "m/proc/sys/kernel/random/uuid", "m/proc/sys/net/ipv4/ip_forward",
    "m/proc/sys/net/ipv4/conf/eth0/forwarding",
    "m/proc/sys/net/ipv4/conf/all/forwarding", "m/proc/sys/vm/swappiness",
    "m/etc/os-release", "m/etc/my.conf", "m/var/lib/dpkg/status",
    "m/var/lib/pacman/local/zsh-5.9-1/desc", "m/proc/mounts",
    "m/proc/net/tcp", "m/proc/net/tcp6", "m/proc/net/udp",
    "cap/data.csv", "cap/noqtis.env.json", "cap/noqtis.json", "cap/noqtis.sig"};
static const char *const dirs[] = {
    "m/proc/sys/kernel/random", "m/proc/sys/kernel",
    "m/proc/sys/net/ipv4/conf/eth0", "m/proc/sys/net/ipv4/conf/all",
    "m/proc/sys/net/ipv4/conf", "m/proc/sys/net/ipv4", "m/proc/sys/net",
    "m/proc/sys/vm", "m/proc/sys", "m/proc/net", "m/proc", "m/etc",
    "m/var/lib/dpkg", "m/var/lib/pacman/local/zsh-5.9-1",
    "m/var/lib/pacman/local", "m/var/lib/pacman", "m/var/lib", "m/var", "m",
    "cap"};

static const char *dpkg1 =
    "Package: bash\nStatus: install ok installed\nArchitecture: amd64\n"
    "Version: 5.2-1\nDescription: shell\n continued\n\n"
    "Package: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n\n"
    "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\n"
    "Version: 2.36-9\n";

static void machine(void) {
  put("m/proc/sys/kernel/ostype", "Linux\n");
  put("m/proc/sys/kernel/osrelease", "6.1.0-test\n");
  put("m/proc/sys/kernel/arch", "x86_64\n");
  put("m/proc/sys/kernel/hostname", "fixhost\n");
  put("m/proc/sys/kernel/random/uuid", "0d6f-changes-each-read\n");
  put("m/proc/sys/net/ipv4/ip_forward", "1\n");
  put("m/proc/sys/net/ipv4/conf/eth0/forwarding", "0\n");
  put("m/proc/sys/net/ipv4/conf/all/forwarding", "1\n");
  put("m/proc/sys/vm/swappiness", "60\n");
  put("m/etc/os-release",
      "# a comment\nID=Debian\nVERSION_ID=\"12\"\n"
      "PRETTY_NAME=\"Debian GNU/Linux 12 \\\"bookworm\\\"\"\n"
      "ID_LIKE='Foo bar'\n");
  put("m/etc/my.conf", "hello");
  put("m/var/lib/dpkg/status", dpkg1);
  put("m/var/lib/pacman/local/zsh-5.9-1/desc",
      "%NAME%\nzsh\n\n%VERSION%\n5.9-1\n\n%ARCH%\nx86_64\n");
  put("m/proc/mounts", "/dev/sda1 /mnt/my\\040disk ext4 rw,relatime 0 0\n"
                       "proc /proc proc rw 0 0\n");
  {
    /* the kernel writes each 32-bit word of an address as the host holds
     * it: 127.0.0.1 and ::1 are written as this machine would */
    const uint16_t one = 1;
    const int le = *(const uint8_t *)&one;
    const char *l4 = le ? "0100007F" : "7F000001";
    const char *l6 = le ? "00000000000000000000000001000000"
                        : "00000000000000000000000000000001";
    char t4[400], t6[200];
    snprintf(t4, sizeof t4,
             "  sl  local_address rem_address   st\n"
             "   0: %s:0035 00000000:0000 0A 00000000:00000000\n"
             "   1: %s:9C40 %s:0035 01 00000000:00000000\n"
             "   2: %s:0035 00000000:0000 0A 00000000:00000000\n",
             l4, l4, l4, l4);
    snprintf(t6, sizeof t6,
             "  sl  local_address rem_address   st\n"
             "   0: %s:0016 "
             "00000000000000000000000000000000:0000 0A 0\n",
             l6);
    put("m/proc/net/tcp", t4);
    put("m/proc/net/tcp6", t6);
  }
  put("m/proc/net/udp",
      "  sl  local_address rem_address   st\n"
      "   0: 00000000:0044 00000000:0000 07 00000000:00000000\n");
}

static int has(const char *s, const char *t) {
  return strstr(s, t) != NULL;
}

static void cfg(void) {
  static const char *const bad[] = {
      "[]", "{\"config_paths\":\"/etc/x\"}", "{\"config_paths\":[1]}",
      "{\"config_paths\":[\"\"]}", "{\"config_paths\":[\"etc/x\"]}",
      "{\"config_paths\":[\"/etc/a\",\"/etc/a\"]}",
      "{\"config_paths\":[\"/etc/shadow\"]}",
      "{\"config_paths\":[\"/home/u/.ssh/config\"]}",
      "{\"config_paths\":[\"/proc/self/environ\"]}",
      "{\"config_paths\":[\"/dev/zero\"]}", "{\"env_keys\":[\"1A\"]}",
      "{\"env_keys\":[\"A-B\"]}", "{\"env_keys\":[\"GITHUB_TOKEN\"]}",
      "{\"env_keys\":[\"db_password\"]}", "{\"skip\":[\"host\"]}",
      "{\"skip\":\"units\"}", "{\"env_keys\":[],\"env_keys\":[]}",
      "{\"skip\":[\"units\",\"units\"]}", "{\"a\":1,}", "{\"a\":\"\xff\"}",
      /* credentials by other names and in other places, Windows paths
       * in any case and with \ */
      "{\"env_keys\":[\"DATABASE_URL\"]}", "{\"env_keys\":[\"SENTRY_DSN\"]}",
      "{\"env_keys\":[\"APP_JWT\"]}", "{\"env_keys\":[\"GH_PAT\"]}",
      "{\"env_keys\":[\"DB_PW\"]}", "{\"env_keys\":[\"PIN\"]}",
      "{\"config_paths\":[\"/home/u/.aws/credentials\"]}",
      "{\"config_paths\":[\"/home/u/.netrc\"]}",
      "{\"config_paths\":[\"/home/u/.docker/config.json\"]}",
      "{\"config_paths\":[\"/home/u/.kube/config\"]}",
      "{\"config_paths\":[\"/srv/app/.env\"]}",
      "{\"config_paths\":[\"C:\\\\Users\\\\u\\\\.SSH\\\\config\"]}",
      "{\"config_paths\":[\"/ETC/SHADOW\"]}"};
  char why[600], *big;
  size_t i;
  for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    int rc = nqdenvcfg(bad[i], strlen(bad[i]), why, sizeof why);
    NQTCHK(rc == NQEDEC);
    if (rc != NQEDEC)
      fprintf(stderr, "accepted: %s\n", bad[i]);
    NQTCHK(why[0] != '\0');
  }
  {
    /* PAT, PW and PIN are refused only as whole words */
    static const char ok1[] =
        "{\"env_keys\":[\"PATH\",\"PWD\",\"SPINNER\",\"OLDPWD\"]}";
    NQTEQI(nqdenvcfg(ok1, strlen(ok1), why, sizeof why), NQOK);
  }
  NQTEQI(nqdenvcfg("{}", 2, why, sizeof why), NQOK);
  NQTCHK(why[0] == '\0');
  NQTEQI(nqdenvcfg("{\"config_paths\":[\"/etc/hosts\",\"C:\\\\x.ini\"],"
                   "\"env_keys\":[\"LANG\",\"_X1\"],"
                   "\"skip\":[\"units\",\"mounts\"],\"colour\":1}",
                   strlen("{\"config_paths\":[\"/etc/hosts\",\"C:\\\\x.ini\""
                          "],\"env_keys\":[\"LANG\",\"_X1\"],\"skip\":["
                          "\"units\",\"mounts\"],\"colour\":1}"),
                   why, sizeof why),
         NQOK);
  NQTCHK(has(why, "unknown key \"colour\""));
  NQTEQI(nqdenvcfg(NULL, 0, why, sizeof why), NQEARG);
  /* over 1 MiB, however it is made */
  big = (char *)malloc(NQDENVCMAX + 2);
  NQTCHK(big != NULL);
  if (big != NULL) {
    memset(big, ' ', NQDENVCMAX + 1);
    big[0] = '{';
    big[NQDENVCMAX] = '}';
    NQTEQI(nqdenvcfg(big, NQDENVCMAX + 1, why, sizeof why), NQELIM);
    free(big);
  }
}

static char *snap(const char *cf, unsigned flags) {
  size_t n = 0;
  char why[600], *b;
  int rc = nqdenv(at("m"), cf, cf != NULL ? strlen(cf) : 0, flags, NULL, 0,
                  &n, why, sizeof why);
  NQTEQI(rc, NQEBUF);
  b = (char *)malloc(n + 1);
  if (b == NULL)
    return NULL;
  NQTEQI(nqdenv(at("m"), cf, cf != NULL ? strlen(cf) : 0, flags, b, n + 1,
                &n, why, sizeof why),
         NQOK);
  return b;
}

static void fixture(void) {
  const char *cf = "{\"config_paths\":[\"/etc/my.conf\",\"/etc/none\"],"
                   "\"env_keys\":[\"NQTDENVUNSET\"],\"colour\":1}";
  char *s = snap(cf, NQDENVHOST | NQDENVNET), *t, why[200];
  size_t n = 0;
  if (s == NULL) {
    NQTCHK(0);
    return;
  }
  NQTCHK(strncmp(s, "{\"configs\":[{\"path\":\"/etc/my.conf\",\"sha256\":"
                    "\"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e7304"
                    "3362938b9824\",\"size\":5},{\"path\":\"/etc/os-release\"",
                 140) == 0);
  /* under a root the variables, this machine's, are left out, said;
   * not under WebAssembly, where the root is the caller's machine and
   * the variables are the ones the caller set (nqd/env.c) */
#ifndef __wasi__
  NQTCHK(has(s, "\"env\":{}"));
  NQTCHK(has(s, "env: not read under a root folder"));
#else
  NQTCHK(!has(s, "env: not read under a root folder"));
#endif
  NQTCHK(has(s, "\"format\":\"noqtis-env-1\""));
  NQTCHK(has(s, "\"host\":{\"arch\":\"x86_64\",\"hostname\":\"fixhost\","
                "\"kernel\":\"Linux\",\"kernel_release\":\"6.1.0-test\","
                "\"os\":\"linux\",\"os_id\":\"debian\",\"os_id_like\":"
                "[\"foo\",\"bar\"],\"os_pretty\":\"Debian GNU/Linux 12 "
                "\\\"bookworm\\\"\",\"os_version\":\"12\"}"));
  NQTCHK(has(s, "\"listeners\":[{\"address\":\"127.0.0.1\",\"port\":53,"
                "\"proto\":\"tcp\",\"state\":\"listen\"},{\"address\":"
                "\"::1\",\"port\":22,\"proto\":\"tcp6\",\"state\":"
                "\"listen\"},{\"address\":\"0.0.0.0\",\"port\":68,\"proto\":"
                "\"udp\",\"state\":\"unconn\"}]"));
  NQTCHK(has(s, "\"mounts\":[{\"device\":\"/dev/sda1\",\"options\":"
                "\"rw,relatime\",\"path\":\"/mnt/my disk\",\"type\":"
                "\"ext4\"},{\"device\":\"proc\""));
#ifdef _WIN32
  /* Windows reads no pacman folder and walks no /proc/sys tree */
  NQTCHK(has(s, "\"packages\":[{\"arch\":\"amd64\",\"from\":\"dpkg\","
                "\"name\":\"bash\",\"version\":\"5.2-1\"},{\"arch\":"
                "\"amd64\",\"from\":\"dpkg\",\"name\":\"libc6\",\"version\":"
                "\"2.36-9\"}]"));
#else
  NQTCHK(has(s, "\"packages\":[{\"arch\":\"amd64\",\"from\":\"dpkg\","
                "\"name\":\"bash\",\"version\":\"5.2-1\"},{\"arch\":"
                "\"amd64\",\"from\":\"dpkg\",\"name\":\"libc6\",\"version\":"
                "\"2.36-9\"},{\"arch\":\"x86_64\",\"from\":\"pacman\","
                "\"name\":\"zsh\",\"version\":\"5.9-1\"}]"));
  NQTCHK(has(s, "\"sysctls\":{\"kernel.arch\":\"x86_64\",\"kernel.osrelease"
                "\":\"6.1.0-test\",\"kernel.ostype\":\"Linux\",\"net.ipv4."
                "conf.all.forwarding\":\"1\",\"net.ipv4.ip_forward\":\"1\","
                "\"vm.swappiness\":\"60\"}"));
#endif
  NQTCHK(has(s, "configs: /etc/none could not be read"));
  NQTCHK(has(s, "config: unknown key \\\"colour\\\" left out"));
  NQTCHK(!has(s, "gone") && !has(s, "eth0") && !has(s, "uuid") &&
         !has(s, "units\":["));
  NQTCHK(!has(s, "\"kernel.hostname\""));
  /* the same machine twice: no difference */
  t = snap(cf, NQDENVHOST | NQDENVNET);
  if (t != NULL) {
    char d[64];
    NQTEQI(nqdenvdiff(s, strlen(s), t, strlen(t), d, sizeof d, &n, why,
                      sizeof why),
           NQOK);
    NQTCHK(strcmp(d, "[]") == 0);
    free(t);
  }
  /* defaults: no host name, units or listeners; flags leave out parts */
  t = snap(NULL, NQDENVNOPKG | NQDENVNOSYS | NQDENVUNITS);
  if (t != NULL) {
    NQTCHK(!has(t, "hostname") && !has(t, "listeners") &&
           !has(t, "\"packages\"") && !has(t, "\"sysctls\""));
    NQTCHK(has(t, "skipped: packages") && has(t, "skipped: sysctls"));
    NQTCHK(has(t, "units: not read under a root folder"));
    NQTCHK(has(t, "\"units\":[]"));
    free(t);
  }
  NQTEQI(nqdenv(at("m"), NULL, 0, 0x80000u, NULL, 0, &n, why, sizeof why),
         NQEARG);
  NQTEQI(nqdenv(at("m"), "{\"skip\":1}", 10, 0, NULL, 0, &n, why,
                sizeof why),
         NQEDEC);
  NQTCHK(has(why, "skip"));
  /* a root that is not there is no error: nothing is read, the host's
   * files never in its place, and the notes say it (fuzz/fdenv) */
  {
    static const char nc[] = "{\"config_paths\":[\"/etc/hosts\"]}";
    static char o[1 << 16];
    NQTEQI(nqdenv(at("none"), nc, sizeof nc - 1, 0, o, sizeof o, &n, why,
                  sizeof why),
           NQOK);
#ifndef _WIN32
    NQTCHK(has(o, "the root folder cannot be opened"));
#endif
    NQTCHK(has(o, "configs: /etc/hosts could not be read"));
    NQTCHK(has(o, "\"configs\":[]"));
  }
  free(s);
}

static void diff(void) {
  char *a = snap(NULL, 0), *b, *c, *d, why[300];
  size_t n = 0;
  if (a == NULL)
    return;
  put("m/var/lib/dpkg/status", "Package: bash\nStatus: install ok "
                               "installed\nArchitecture: amd64\nVersion: "
                               "5.2-2\n\nPackage: curl\nStatus: install ok "
                               "installed\nVersion: 8.0\n");
  put("m/proc/sys/vm/swappiness", "10\n");
  put("m/proc/mounts", "proc /proc proc rw 0 0\n");
  b = snap(NULL, 0);
  if (b == NULL) {
    free(a);
    return;
  }
  NQTEQI(nqdenvdiff(a, strlen(a), b, strlen(b), NULL, 0, &n, why,
                    sizeof why),
         NQEBUF);
  d = (char *)malloc(n + 1);
  if (d != NULL) {
    NQTEQI(nqdenvdiff(a, strlen(a), b, strlen(b), d, n + 1, &n, why,
                      sizeof why),
           NQOK);
    static const char want[] =
                  "[{\"key\":\"bash amd64 dpkg\",\"now\":\"5.2-2\","
                  "\"section\":\"packages\",\"was\":\"5.2-1\"},"
                  "{\"key\":\"curl dpkg\",\"now\":\"8.0\",\"section\":"
                  "\"packages\",\"was\":null},"
                  "{\"key\":\"libc6 amd64 dpkg\",\"now\":null,\"section\":"
                  "\"packages\",\"was\":\"2.36-9\"},"
#ifndef _WIN32
                  "{\"key\":\"vm.swappiness\",\"now\":\"10\",\"section\":"
                  "\"sysctls\",\"was\":\"60\"},"
#endif
                  "{\"key\":\"/mnt/my disk /dev/sda1\",\"now\":null,"
                  "\"section\":\"mounts\",\"was\":\"{\\\"options\\\":"
                  "\\\"rw,relatime\\\",\\\"type\\\":\\\"ext4\\\"}\"}]";
    NQTCHK(strcmp(d, want) == 0);
    free(d);
  }
  /* a part one of them lacks */
  c = snap("{\"skip\":[\"mounts\"]}", 0);
  if (c != NULL) {
    char o[4096];
    NQTEQI(nqdenvdiff(b, strlen(b), c, strlen(c), o, sizeof o, &n, why,
                      sizeof why),
           NQOK);
    NQTCHK(strcmp(o, "[{\"key\":\"\",\"now\":\"not recorded\",\"section\":"
                     "\"mounts\",\"was\":\"recorded\"}]") == 0);
    free(c);
  }
  /* like: the same parts as recorded, so no difference here */
  {
    char o[65536], e[64];
    size_t m = 0;
    NQTEQI(nqdenvlike(b, strlen(b), at("m"), o, sizeof o, &m, why,
                      sizeof why),
           NQOK);
    NQTEQI(nqdenvdiff(b, strlen(b), o, m, e, sizeof e, &n, why, sizeof why),
           NQOK);
    NQTCHK(strcmp(e, "[]") == 0);
  }
  NQTEQI(nqdenvdiff("{}", 2, b, strlen(b), NULL, 0, &n, why, sizeof why),
         NQEDEC);
  NQTCHK(has(why, "first snapshot"));
  NQTEQI(nqdenvdiff(a, strlen(a), "[", 1, NULL, 0, &n, why, sizeof why),
         NQEDEC);
  NQTEQI(nqdenvlike("{\"format\":\"x\"}", 14, NULL, NULL, 0, &n, why,
                    sizeof why),
         NQEDEC);
  /* a record naming a secret's variable or file reads neither */
  {
    const char *r = "{\"configs\":[{\"path\":\"/etc/shadow\"}],\"env\":"
                    "{\"AWS_SECRET_ACCESS_KEY\":null},\"format\":"
                    "\"noqtis-env-1\"}";
    char o[65536];
    size_t m = 0;
    NQTEQI(nqdenvlike(r, strlen(r), at("m"), o, sizeof o, &m, why,
                      sizeof why),
           NQOK);
    NQTCHK(!has(o, "shadow") && !has(o, "AWS_"));
  }
  put("m/var/lib/dpkg/status", dpkg1);
  put("m/proc/sys/vm/swappiness", "60\n");
  free(a);
  free(b);
}

/* a capsule with a snapshot: sealed, checked, and the snapshot read
 * back and compared */
static void capsule(void) {
  nqssz sz;
  uint8_t pk[4000], sk[6000];
  char why[300], *b = NULL;
  size_t n = 0, i;
  nqrep *r = NULL;
  int env = 0;
  put("cap/data.csv", "a,b\n1,2\n");
  NQTEQI(nqdenvput(at("cap"), at("m"), NULL, 0, 0, why, sizeof why), NQOK);
  NQTEQI(nqssize(NQMLDSA44, &sz), NQOK);
  NQTEQI(nqskg(NQMLDSA44, pk, sz.pk, sk, sz.sk), NQOK);
  NQTEQI(nqseal3(at("cap"), NQMLDSA44, sk, sz.sk, pk, sz.pk, NULL, NULL, 0,
                 NULL, 0),
         NQOK);
  NQTEQI(nqchk(at("cap"), pk, sz.pk, &r), NQOK);
  for (i = 0; r != NULL && i < nqrepn(r); i++) {
    const char *c = NULL, *d = NULL;
    int ok = 0;
    if (nqrepi(r, i, &c, &ok, &d) == NQOK &&
        ((d != NULL && has(d, NQDENVFILE)) || (c != NULL && has(c, NQDENVFILE))))
      env = ok;
  }
  NQTCHK(env == 1);
  if (r != NULL)
    nqrepfree(r);
  NQTEQI(qdreadat(at("cap"), NQDENVFILE, NQDMAX, &b, &n), NQOK);
  if (b != NULL) {
    char o[65536], d[64];
    size_t m = 0;
    NQTCHK(has(b, "\"format\":\"noqtis-env-1\""));
    NQTEQI(nqdenvlike(b, n, at("m"), o, sizeof o, &m, why, sizeof why),
           NQOK);
    NQTEQI(nqdenvdiff(b, n, o, m, d, sizeof d, &m, why, sizeof why), NQOK);
    NQTCHK(strcmp(d, "[]") == 0);
    qdfree(b, n + 1);
  }
  NQTEQI(nqdenvput(NULL, NULL, NULL, 0, 0, why, sizeof why), NQEARG);
}

/* this machine itself: whatever it is, a snapshot that reads back */
static void self(void) {
  static char o[(size_t)4 << 20];
  char why[300], d[64];
  size_t n = 0, m = 0;
  NQTEQI(nqdenv(NULL, NULL, 0, 0, o, sizeof o, &n, why, sizeof why), NQOK);
  NQTCHK(has(o, "\"format\":\"noqtis-env-1\"") && has(o, "\"host\":{"));
#ifdef _WIN32
  /* the installed programs, from the registry (a Windows runner has many) */
  NQTCHK(has(o, "\"from\":\"winreg\""));
#endif
  NQTEQI(nqdenvdiff(o, n, o, n, d, sizeof d, &m, why, sizeof why), NQOK);
  NQTCHK(strcmp(d, "[]") == 0);
  /* the variables a config names are this machine's, recorded */
  {
    static const char kc[] = "{\"env_keys\":[\"NQTDENVUNSET\"]}";
    NQTEQI(nqdenv(NULL, kc, sizeof kc - 1, NQDENVNOPKG | NQDENVNOSYS, o,
                  sizeof o, &n, why, sizeof why),
           NQOK);
    NQTCHK(has(o, "\"env\":{\"NQTDENVUNSET\":null}"));
    NQTCHK(!has(o, "env: not read"));
  }
}

int main(void) {
  const char *t = getenv("TMPDIR");
  uint8_t r[8];
  char hx[17];
  size_t i;
  if (t == NULL || *t == '\0' || strlen(t) > 300)
    t = "/tmp";
#ifdef _WIN32
  if (getenv("TEMP") != NULL && strlen(getenv("TEMP")) <= 300)
    t = getenv("TEMP");
#endif
  NQTEQI(nqrand(r, sizeof r), NQOK);
  qdhex(r, sizeof r, hx);
  qdwhy(tmp, sizeof tmp, "%s/tdenv%s", t, hx);
  NQTEQI(qdmkdir(tmp), NQOK);
  cfg();
  machine();
  fixture();
  diff();
  capsule();
  self();
  for (i = 0; i < sizeof files / sizeof files[0]; i++)
    qdrm(at(files[i]), 0);
  for (i = 0; i < sizeof dirs / sizeof dirs[0]; i++)
    qdrm(at(dirs[i]), 1);
  qdrm(tmp, 1);
  return nqtdone("tdenv");
}
