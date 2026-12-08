/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* nqd: files (UTF-8 paths, wide on Windows), capsule paths, digests, and
 * the check report. The only platform code of nqd. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE /* O_NOFOLLOW is hidden under plain POSIX */
#endif
#endif

#include "int.h"
#include "lock.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <wchar.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef _WIN32
#define WMAX 4200 /* as the joined paths below: a longer path is not opened */

/* the path as UTF-16 in w, which holds WMAX wide characters and is the
 * caller's own array: nothing is allocated, so a path cannot fail for
 * want of memory and be taken for a file that is not there. 0 when the
 * text is not UTF-8 or does not fit */
static int wide(const char *s, wchar_t *w) {
  return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, WMAX) >
         0;
}
#endif

FILE *qdfopen(const char *path, const char *mode) {
#ifdef _WIN32
  wchar_t p[WMAX], m[16];
  if (!wide(path, p) ||
      MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mode, -1, m, 16) <= 0)
    return NULL;
  return _wfopen(p, m);
#else
  return fopen(path, mode);
#endif
}

/* fd's bytes on the disk (F_FULLFSYNC on macOS, where fsync leaves them
 * in the drive's cache); a file system that cannot sync passes */
static int qdsync(int fd) {
#ifdef _WIN32
  HANDLE h = (HANDLE)_get_osfhandle(fd);
  return h != INVALID_HANDLE_VALUE && FlushFileBuffers(h) ? 0 : -1;
#else
#if defined(__APPLE__) && defined(F_FULLFSYNC)
  if (fcntl(fd, F_FULLFSYNC) == 0)
    return 0;
#endif
  if (fsync(fd) == 0)
    return 0;
  return errno == EINVAL || errno == ENOTSUP ? 0 : -1;
#endif
}

#ifndef _WIN32
/* the folder of path synced, so a rename in it lasts a power cut */
static void dsyncp(const char *path) {
  const char *s = strrchr(path, '/');
  char d[4200];
  int fd;
  size_t n = s != NULL ? (size_t)(s - path) : 0;
  if (n >= sizeof d)
    return;
  memcpy(d, path, n);
  strcpy(d + n, s == NULL ? "." : n == 0 ? "/" : "");
  if ((fd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) >= 0) {
    (void)qdsync(fd);
    close(fd);
  }
}
#endif

static int drename(const char *from, const char *to) {
#ifdef _WIN32
  wchar_t a[WMAX], b[WMAX];
  int ok = wide(from, a) && wide(to, b) &&
           MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING |
                                 MOVEFILE_WRITE_THROUGH) != 0;
  return ok ? 0 : -1;
#else
  if (rename(from, to) != 0)
    return -1;
  dsyncp(to);
  return 0;
#endif
}

static int dremove(const char *path) {
#ifdef _WIN32
  wchar_t a[WMAX];
  int ok = wide(path, a) && DeleteFileW(a) != 0;
  return ok ? 0 : -1;
#else
  return remove(path);
#endif
}

FILE *qdfnew(const char *path) {
#ifdef _WIN32
  wchar_t p[WMAX];
  int fd = wide(path, p) ? _wopen(p, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY,
                                  _S_IREAD | _S_IWRITE)
                         : -1;
  FILE *f = fd >= 0 ? _fdopen(fd, "wb") : NULL;
  if (fd >= 0 && f == NULL)
    _close(fd);
  return f;
#else
  /* never an existing file, nor a link where the file goes (O_EXCL), and
   * rw-r--r-- before the umask: fopen's rw-rw-rw- leaves a new file
   * writable by everyone under a umask of 0 */
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
  FILE *f = fd >= 0 ? fdopen(fd, "wb") : NULL;
  if (fd >= 0 && f == NULL)
    close(fd);
  return f;
#endif
}

int qdmkdir(const char *path) {
#ifdef _WIN32
  wchar_t p[WMAX];
  int r = wide(path, p) && _wmkdir(p) == 0;
  return r ? NQOK : NQEIO;
#else
  return mkdir(path, 0755) == 0 ? NQOK : NQEIO;
#endif
}

int qdrm(const char *path, int isdir) {
#ifdef _WIN32
  wchar_t p[WMAX];
  int r = wide(path, p) && (isdir ? _wrmdir(p) : _wunlink(p)) == 0;
  return r ? NQOK : NQEIO;
#else
  return (isdir ? rmdir(path) : unlink(path)) == 0 ? NQOK : NQEIO;
#endif
}

/* the rules of a capsule path (noqtis-capsule(5)), as nqd needs them */
int qdjoin(const char *dir, const char *rel, char *out, size_t cap) {
  size_t n = strlen(rel), i, seg = 0;
  if (n == 0 || n > 4096 || rel[0] == '/' || !qdutf8(rel, n))
    return NQEARG;
  for (i = 0; i <= n; i++) {
    unsigned char c = (unsigned char)rel[i];
    if (c == '/' || c == 0) {
      size_t l = i - seg;
      if (l == 0 || (l == 1 && rel[seg] == '.') ||
          (l == 2 && rel[seg] == '.' && rel[seg + 1] == '.'))
        return NQEARG;
      seg = i + 1;
    } else if (c < 0x20 || c == 0x7f || c == '\\' || c == ':') {
      return NQEARG;
    }
  }
  if (dir == NULL || *dir == '\0')
    dir = ".";
  if ((size_t)snprintf(out, cap, "%s/%s", dir, rel) >= cap)
    return NQELIM;
  return NQOK;
}

/* reads f to its end (and closes it) */
int qdreadf(FILE *f, size_t max, char **buf, size_t *len) {
  dbuf b;
  char t[8192];
  size_t k;
  memset(&b, 0, sizeof b);
  b.max = max;
  *buf = NULL;
  *len = 0;
  while ((k = fread(t, 1, sizeof t, f)) > 0) {
    qdbput(&b, t, k);
    if (b.err)
      break;
  }
  if (ferror(f) && !b.err)
    b.err = NQEIO;
  fclose(f);
  if (b.err) {
    qdbfree(&b);
    return b.err;
  }
  /* exactly len + 1 bytes, the size the caller frees */
  *buf = b.b != NULL && b.cap == b.n + 1 ? b.b
                                         : qddup(b.b != NULL ? b.b : "", b.n);
  *len = b.n;
  if (*buf != b.b)
    qdbfree(&b);
  if (*buf == NULL) {
    *len = 0;
    return NQEMEM;
  }
  return NQOK;
}

int qdread(const char *path, size_t max, char **buf, size_t *len) {
  FILE *f = qdfopen(path, "rb");
  *buf = NULL;
  *len = 0;
  if (f == NULL)
    return NQEIO;
  return qdreadf(f, max, buf, len);
}

/* The k-th name (0 to 15) a file is written through before it is
 * renamed into place: ".noqtis.<pid, 8 hex><k, 8 hex>.tmp" in its folder.
 * The tool's own temporary files share the ".noqtis.<16 hex>.tmp" shape,
 * so a seal never takes one left behind for data (nqctmpnm); the hook
 * nqdsettmp sets is told which one is made.
 * WASI has no process ids: random bits stand in. */
static void tmpnm(char *out, size_t cap, unsigned k) {
  unsigned long pid;
#if defined(_WIN32)
  pid = (unsigned long)GetCurrentProcessId();
#elif defined(__wasi__)
  uint8_t r[4] = {0, 0, 0, 0};
  (void)nqrand(r, sizeof r);
  pid = (unsigned long)r[0] | (unsigned long)r[1] << 8 |
        (unsigned long)r[2] << 16 | (unsigned long)r[3] << 24;
#else
  pid = (unsigned long)getpid();
#endif
  snprintf(out, cap, ".noqtis.%08lx%08x.tmp", pid & 0xffffffffUL, k);
}

/* the hook nqdsettmp sets: told of each temporary file qdwrite and
 * qdwriteat make, so the tool removes the one it made when a signal
 * stops the write, and never one that was there */
NQLKDEF(tlk);
static nqtmpfn qdtmpf = NULL;
static void *qdtmpu = NULL;

int nqdsettmp(nqtmpfn fn, void *user) {
  nqlk(tlk);
  qdtmpf = fn;
  qdtmpu = fn != NULL ? user : NULL;
  nqul(tlk);
  return NQOK;
}

static void tmpev(int ev, const char *path) {
  nqtmpfn fn;
  void *u;
  nqlk(tlk);
  fn = qdtmpf;
  u = qdtmpu;
  nqul(tlk);
  if (fn != NULL)
    fn(ev, path, u);
}

int qdwrite(const char *path, const char *b, size_t len) {
  char tmp[4200], nm[40];
  const char *sl = strrchr(path, '/');
  size_t dl = sl != NULL ? (size_t)(sl - path) + 1 : 0;
  FILE *f = NULL;
  unsigned k;
  int bad;
#ifdef _WIN32
  const char *s2 = strrchr(path, '\\');
  if (s2 != NULL && s2 + 1 > path + dl)
    dl = (size_t)(s2 - path) + 1;
#endif
  /* a new file (O_EXCL), never one left there or a link planted in its
   * place */
  for (k = 0; k < 16 && f == NULL; k++) {
    tmpnm(nm, sizeof nm, k);
    if (dl + strlen(nm) >= sizeof tmp)
      return NQELIM;
    memcpy(tmp, path, dl);
    strcpy(tmp + dl, nm);
    tmpev(NQTPRE, tmp);
    f = qdfnew(tmp);
    tmpev(f != NULL ? NQTNEW : NQTNOT, tmp);
  }
  if (f == NULL)
    return NQEIO;
  bad = fwrite(b, 1, len, f) != len;
  /* on the disk before it gets its name */
  bad |= fflush(f) != 0;
#ifdef _WIN32
  bad = bad || qdsync(_fileno(f)) != 0;
#else
  bad = bad || qdsync(fileno(f)) != 0;
#endif
  bad |= fclose(f) != 0;
  if (bad || drename(tmp, path) != 0) {
    dremove(tmp);
    tmpev(NQTEND, tmp);
    return NQEIO;
  }
  tmpev(NQTEND, tmp);
  return NQOK;
}

/* the SHA-256 and size of f's bytes (and closes it) */
int qdshaf(FILE *f, uint8_t h[32], uint64_t *size) {
  nqhctx c;
  uint8_t t[16384];
  size_t k;
  uint64_t n = 0;
  int rc;
  if ((rc = nqhini(&c, NQS256)) != NQOK) {
    fclose(f);
    return rc;
  }
  while ((k = fread(t, 1, sizeof t, f)) > 0) {
    nqhupd(&c, t, k);
    n += k;
  }
  rc = ferror(f) ? NQEIO : NQOK;
  fclose(f);
  if (rc == NQOK)
    rc = nqhfin(&c, h, 32);
  *size = n;
  return rc;
}

int qdsha(const char *path, uint8_t h[32], uint64_t *size) {
  FILE *f = qdfopen(path, "rb");
  if (f == NULL)
    return NQEIO;
  return qdshaf(f, h, size);
}

void qdhex(const uint8_t *in, size_t n, char *out) {
  static const char x[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; i++) {
    out[2 * i] = x[in[i] >> 4];
    out[2 * i + 1] = x[in[i] & 15];
  }
  out[2 * n] = '\0';
}

/* ---- reports ---- */

typedef struct {
  char *check;
  char *detail;
  char *json;
  int ok;
} drow;

struct nqdrep {
  drow *r;
  size_t n;
  size_t cap;
  int err; /* a row that could not be added: the report is not whole */
};

nqdrep *qdrepnew(void) {
  nqdrep *r = (nqdrep *)qdmal(sizeof *r);
  if (r != NULL)
    memset(r, 0, sizeof *r);
  return r;
}

int qdrepadd(nqdrep *r, const char *check, int ok, const char *fmt, ...) {
  char sb[1024];
  va_list ap;
  int n;
  drow w;
  if (r->n == r->cap) {
    size_t nc = r->cap ? r->cap * 2 : 16, i;
    drow *nr;
    if (nc > ((size_t)1 << 26))
      return r->err = NQELIM;
    nr = (drow *)qdmal(nc * sizeof *nr);
    if (nr == NULL)
      return r->err = NQEMEM;
    for (i = 0; i < r->n; i++)
      nr[i] = r->r[i];
    qdfree(r->r, r->cap * sizeof *r->r);
    r->r = nr;
    r->cap = nc;
  }
  va_start(ap, fmt);
  n = vsnprintf(sb, sizeof sb, fmt, ap);
  va_end(ap);
  if (n < 0)
    sb[0] = '\0';
  w.check = qddup(check, strlen(check));
  if (n >= (int)sizeof sb) {
    w.detail = (char *)qdmal((size_t)n + 1);
    if (w.detail != NULL) {
      va_start(ap, fmt);
      vsnprintf(w.detail, (size_t)n + 1, fmt, ap);
      va_end(ap);
    }
  } else {
    w.detail = qddup(sb, strlen(sb));
  }
  w.ok = ok != 0;
  w.json = NULL;
  if (w.check == NULL || w.detail == NULL) {
    qdfree(w.check, strlen(check) + 1);
    if (w.detail != NULL)
      qdfree(w.detail, strlen(w.detail) + 1);
    return r->err = NQEMEM;
  }
  r->r[r->n++] = w;
  return NQOK;
}

int qdrepjson(nqdrep *r, const char *j) {
  if (r->n == 0)
    return NQEARG;
  if (r->r[r->n - 1].json != NULL)
    qdfree(r->r[r->n - 1].json, strlen(r->r[r->n - 1].json) + 1);
  r->r[r->n - 1].json = qddup(j, strlen(j));
  return r->r[r->n - 1].json != NULL ? NQOK : (r->err = NQEMEM);
}

int qdrepout(nqdrep *r, nqdrep **out, int rc) {
  int e = r->err;
  if (e != NQOK) {
    nqdrepfree(r);
    *out = NULL;
    return e;
  }
  *out = r;
  return rc;
}

const char *nqdrepj(const nqdrep *r, size_t i) {
  return r == NULL || i >= r->n ? NULL : r->r[i].json;
}

size_t nqdrepn(const nqdrep *r) {
  return r == NULL ? 0 : r->n;
}

int nqdrepi(const nqdrep *r, size_t i, const char **check, int *ok,
            const char **detail) {
  if (r == NULL || i >= r->n)
    return NQEARG;
  if (check != NULL)
    *check = r->r[i].check;
  if (ok != NULL)
    *ok = r->r[i].ok;
  if (detail != NULL)
    *detail = r->r[i].detail;
  return NQOK;
}

void nqdrepfree(nqdrep *r) {
  size_t i;
  if (r == NULL)
    return;
  for (i = 0; i < r->n; i++) {
    qdfree(r->r[i].check, strlen(r->r[i].check) + 1);
    qdfree(r->r[i].detail, strlen(r->r[i].detail) + 1);
    if (r->r[i].json != NULL)
      qdfree(r->r[i].json, strlen(r->r[i].json) + 1);
  }
  qdfree(r->r, r->cap * sizeof *r->r);
  qdfree(r, sizeof *r);
}

/* ---- paths under a capsule folder, never through a link ---- */

#ifndef _WIN32
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

/* NQEARG when name exists in the folder fd but could not be opened as
 * asked (a link, or a file where a folder is wanted), NQEIO when it is
 * not there, or is what was asked for (dir: a folder, else a plain file)
 * and may not be read */
static int whyat(int fd, const char *name, int dir) {
  struct stat st;
  if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
    return NQEIO;
  return (dir ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)) ? NQEIO : NQEARG;
}

/* The folder that holds rel's last component, opened from dir one
 * component at a time with O_DIRECTORY | O_NOFOLLOW, so no component of
 * rel is ever a link followed (as the capsule walk of the core opens
 * them; dir itself, the folder the caller named, may be a link), and
 * that last component's name. */
static int parentat(const char *dir, const char *rel, int *pfd,
                    const char **last) {
  int fd = open(dir != NULL && *dir ? dir : ".",
                O_RDONLY | O_DIRECTORY | O_CLOEXEC), nfd, rc;
  char nm[256];
  const char *s = rel, *e;
  if (fd < 0)
    return NQEIO;
  while ((e = strchr(s, '/')) != NULL) {
    size_t cl = (size_t)(e - s);
    if (cl == 0 || cl >= sizeof nm) {
      close(fd);
      return NQEARG;
    }
    memcpy(nm, s, cl);
    nm[cl] = '\0';
    nfd = openat(fd, nm, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (nfd < 0) {
      rc = whyat(fd, nm, 1);
      close(fd);
      return rc;
    }
    close(fd);
    fd = nfd;
    s = e + 1;
  }
  if (strlen(s) >= sizeof nm) {
    close(fd);
    return NQEARG;
  }
  *pfd = fd;
  *last = s;
  return NQOK;
}
#else
/* ---- Windows: the same, handle by handle ----
 *
 * Each folder on the way to rel is opened relative to the one above it
 * (NtCreateFile with a root folder, as openat), with
 * FILE_OPEN_REPARSE_POINT, and refused when it is a reparse point (a
 * link or a junction): what is looked at is the handle then used, so
 * nothing can be swapped in between, as with GetFileAttributesW on a
 * path before. A temporary file is renamed by its handle, relative to
 * its folder's (FileRenameInfoEx). NtCreateFile is taken from ntdll at
 * run time: no import library is needed for it. */
#ifndef FILE_OPEN
#define FILE_OPEN 0x1
#endif
#ifndef FILE_CREATE
#define FILE_CREATE 0x2
#endif
#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE 0x1
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x40
#endif
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#endif
#ifndef FILE_OPEN_REPARSE_POINT
#define FILE_OPEN_REPARSE_POINT 0x200000
#endif
#ifndef OBJ_CASE_INSENSITIVE
#define OBJ_CASE_INSENSITIVE 0x40
#endif

typedef struct {
  USHORT len, max;
  PWSTR buf;
} wus; /* UNICODE_STRING */
typedef struct {
  ULONG len;
  HANDLE root;
  wus *name;
  ULONG attr;
  PVOID sd, qos;
} woa; /* OBJECT_ATTRIBUTES */
typedef struct {
  union {
    LONG st;
    PVOID p;
  } u;
  ULONG_PTR info;
} wio; /* IO_STATUS_BLOCK */
typedef LONG(NTAPI *wcf)(PHANDLE, ACCESS_MASK, woa *, wio *, PLARGE_INTEGER,
                         ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
/* FILE_RENAME_INFO with its Flags (FileRenameInfoEx), as the SDK lays
 * it out: older headers lack the flags */
typedef struct {
  DWORD flags;
  HANDLE root;
  DWORD len;
  WCHAR name[1];
} wren_t;

/* the name nm opened under the folder root, never through a reparse
 * point at nm itself; INVALID_HANDLE_VALUE on failure */
static HANDLE wat(HANDLE root, const wchar_t *nm, ACCESS_MASK acc,
                  ULONG disp, ULONG opt) {
  static wcf cf;
  static int got;
  wus us;
  woa oa;
  wio io;
  HANDLE h = INVALID_HANDLE_VALUE;
  size_t n = wcslen(nm);
  if (!got) {
    HMODULE m = GetModuleHandleW(L"ntdll.dll");
    cf = m != NULL ? (wcf)(void (*)(void))GetProcAddress(m, "NtCreateFile")
                   : NULL;
    got = 1;
  }
  if (cf == NULL || n == 0 || n > 32000)
    return INVALID_HANDLE_VALUE;
  us.len = us.max = (USHORT)(n * sizeof(wchar_t));
  us.buf = (PWSTR)(uintptr_t)nm; /* read only */
  memset(&oa, 0, sizeof oa);
  oa.len = sizeof oa;
  oa.root = root;
  oa.name = &us;
  oa.attr = OBJ_CASE_INSENSITIVE;
  if (cf(&h, acc | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disp,
         opt | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, NULL,
         0) < 0)
    return INVALID_HANDLE_VALUE;
  return h;
}

/* 1 when h is a reparse point or a device, or is not (dir 1) or is (dir
 * 0) a folder, or cannot be asked */
static int wbad(HANDLE h, int dir) {
  BY_HANDLE_FILE_INFORMATION fi;
  if (!GetFileInformationByHandle(h, &fi) ||
      (fi.dwFileAttributes &
       (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) != 0)
    return 1;
  return dir != ((fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
}

/* NQEARG when nm is in root but could not be opened as asked (a reparse
 * point, or a file where a folder is wanted), NQEIO when it is not
 * there, as whyat */
static int wwhy(HANDLE root, const wchar_t *nm) {
  HANDLE h = wat(root, nm, FILE_READ_ATTRIBUTES, FILE_OPEN, 0);
  if (h == INVALID_HANDLE_VALUE)
    return NQEIO;
  CloseHandle(h);
  return NQEARG;
}

/* The folder that holds rel's last component, opened from dir one
 * component at a time (dir itself, the folder the caller named, may be
 * a link), and that component in UTF-16 (last: 256 wide characters) */
static int wparent(const char *dir, const char *rel, HANDLE *ph,
                   wchar_t *last) {
  wchar_t w[WMAX];
  const char *s = rel, *e;
  HANDLE h;
  if (!wide(dir != NULL && *dir ? dir : ".", w))
    return NQEIO;
  h = CreateFileW(w, FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                         FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return NQEIO;
  for (;;) {
    size_t n;
    int k;
    HANDLE nh;
    e = strchr(s, '/');
    n = e != NULL ? (size_t)(e - s) : strlen(s);
    k = n == 0 || n >= 256 ? 0
                           : MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                                 s, (int)n, last, 255);
    if (k <= 0) {
      CloseHandle(h);
      return NQEARG;
    }
    last[k] = 0;
    if (e == NULL) {
      *ph = h;
      return NQOK;
    }
    nh = wat(h, last, FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                          FILE_READ_ATTRIBUTES,
             FILE_OPEN, FILE_DIRECTORY_FILE);
    if (nh == INVALID_HANDLE_VALUE) {
      int rc = wwhy(h, last);
      CloseHandle(h);
      return rc;
    }
    CloseHandle(h);
    if (wbad(nh, 1)) {
      CloseHandle(nh);
      return NQEARG;
    }
    h = nh;
    s = e + 1;
  }
}

/* the open file h named nm in the folder root (replacing a file of that
 * name with rep): POSIX semantics where the volume has them, the old
 * rename elsewhere */
static int wmv(HANDLE h, HANDLE root, const wchar_t *nm, int rep) {
  size_t n = wcslen(nm) * sizeof(wchar_t);
  size_t sz = offsetof(wren_t, name) + n + sizeof(wchar_t);
  wren_t *ri = (wren_t *)calloc(1, sz);
  int ok = 0;
  if (ri == NULL)
    return 0;
  ri->root = root;
  ri->len = (DWORD)n;
  memcpy(ri->name, nm, n);
  /* REPLACE_IF_EXISTS | POSIX_SEMANTICS (FileRenameInfoEx, 22) */
  ri->flags = (rep ? 0x1u : 0u) | 0x2u;
  ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)22, ri,
                                  (DWORD)sz) != 0;
  if (!ok) {
    /* FileRenameInfo (3): ReplaceIfExists is the first byte */
    ri->flags = rep ? 1u : 0u;
    ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)3, ri,
                                    (DWORD)sz) != 0;
  }
  free(ri);
  return ok;
}

/* the open file h deleted when it is closed (FileDispositionInfo) */
static void wdel(HANDLE h) {
  BOOLEAN d = TRUE;
  (void)SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)4, &d,
                                   sizeof d);
}

/* a FILE on the open handle h (taken over) */
static FILE *wfile(HANDLE h, int rd) {
  int fd = _open_osfhandle((intptr_t)h,
                           (rd ? _O_RDONLY : _O_WRONLY) | _O_BINARY);
  FILE *f;
  if (fd < 0) {
    CloseHandle(h);
    return NULL;
  }
  if ((f = _fdopen(fd, rd ? "rb" : "wb")) == NULL)
    _close(fd);
  return f;
}
#endif

int qdopen(const char *dir, const char *rel, FILE **f) {
  char p[4200];
  int rc;
  *f = NULL;
  if ((rc = qdjoin(dir, rel, p, sizeof p)) != NQOK)
    return rc;
#ifdef _WIN32
  {
    HANDLE ph, h;
    wchar_t nm[256];
    if ((rc = wparent(dir, rel, &ph, nm)) != NQOK)
      return rc;
    /* the name itself, never a reparse point's target, checked on the
     * open handle */
    h = wat(ph, nm, GENERIC_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE);
    rc = h == INVALID_HANDLE_VALUE ? wwhy(ph, nm) : NQOK;
    CloseHandle(ph);
    if (h == INVALID_HANDLE_VALUE)
      return rc;
    if (wbad(h, 0)) {
      CloseHandle(h);
      return NQEARG;
    }
    return (*f = wfile(h, 1)) != NULL ? NQOK : NQEIO;
  }
#else
  {
    int pfd, fd, fl;
    const char *last;
    struct stat st;
    if ((rc = parentat(dir, rel, &pfd, &last)) != NQOK)
      return rc;
    /* O_NONBLOCK keeps a FIFO from blocking the open; cleared after */
    fd = openat(pfd, last, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    rc = fd < 0 ? whyat(pfd, last, 0) : NQOK;
    close(pfd);
    if (fd < 0)
      return rc;
    /* NQEARG only for what is not a plain file; a failure of the calls
     * themselves is an I/O error, not a guess at the file's kind */
    if (fstat(fd, &st) != 0 || (S_ISREG(st.st_mode) &&
        ((fl = fcntl(fd, F_GETFL)) < 0 ||
         fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0))) {
      close(fd);
      return NQEIO;
    }
    if (!S_ISREG(st.st_mode)) {
      close(fd);
      return NQEARG;
    }
    if ((*f = fdopen(fd, "rb")) == NULL) {
      close(fd);
      return NQEIO;
    }
    return NQOK;
  }
#endif
}

FILE *qdfnewat(const char *dir, const char *rel) {
  char p[4200];
  if (qdjoin(dir, rel, p, sizeof p) != NQOK)
    return NULL;
#ifdef _WIN32
  {
    HANDLE ph, h;
    wchar_t nm[256];
    if (wparent(dir, rel, &ph, nm) != NQOK)
      return NULL;
    h = wat(ph, nm, GENERIC_WRITE, FILE_CREATE, FILE_NON_DIRECTORY_FILE);
    CloseHandle(ph);
    return h != INVALID_HANDLE_VALUE ? wfile(h, 0) : NULL;
  }
#else
  {
    int pfd, fd;
    const char *last;
    FILE *f;
    if (parentat(dir, rel, &pfd, &last) != NQOK)
      return NULL;
    fd = openat(pfd, last, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    close(pfd);
    if (fd < 0)
      return NULL;
    if ((f = fdopen(fd, "wb")) == NULL)
      close(fd);
    return f;
  }
#endif
}

int qdwriteat(const char *dir, const char *rel, const char *b, size_t len) {
  char p[4200];
  int rc;
  if ((rc = qdjoin(dir, rel, p, sizeof p)) != NQOK)
    return rc;
#ifdef _WIN32
  {
    HANDLE ph, h;
    wchar_t nm[256], tw[64];
    char tmp[40], tp[4200];
    const char *sl = strrchr(p, '/');
    size_t dl = sl != NULL ? (size_t)(sl - p) + 1 : 0, done = 0;
    unsigned j;
    int bad = 0;
    if ((rc = wparent(dir, rel, &ph, nm)) != NQOK)
      return rc;
    /* the file itself may be new or a plain file, never a link */
    h = wat(ph, nm, FILE_READ_ATTRIBUTES, FILE_OPEN, 0);
    if (h != INVALID_HANDLE_VALUE) {
      bad = wbad(h, 0);
      CloseHandle(h);
      if (bad) {
        CloseHandle(ph);
        return NQEARG;
      }
    }
    /* a new file, never one left there or a link planted in its place */
    for (j = 0, h = INVALID_HANDLE_VALUE;
         j < 16 && h == INVALID_HANDLE_VALUE; j++) {
      tmpnm(tmp, sizeof tmp, j);
      if (dl + strlen(tmp) >= sizeof tp ||
          MultiByteToWideChar(CP_UTF8, 0, tmp, -1, tw, 64) <= 0) {
        CloseHandle(ph);
        return NQELIM;
      }
      memcpy(tp, p, dl);
      strcpy(tp + dl, tmp);
      tmpev(NQTPRE, tp);
      h = wat(ph, tw, GENERIC_WRITE | DELETE, FILE_CREATE,
              FILE_NON_DIRECTORY_FILE);
      tmpev(h != INVALID_HANDLE_VALUE ? NQTNEW : NQTNOT, tp);
    }
    if (h == INVALID_HANDLE_VALUE) {
      CloseHandle(ph);
      return NQEIO;
    }
    while (!bad && done < len) {
      DWORD k = 0, want = len - done > 0x40000000u ? 0x40000000u
                                                   : (DWORD)(len - done);
      if (!WriteFile(h, b + done, want, &k, NULL) || k == 0)
        bad = 1;
      done += k;
    }
    /* on the disk before it gets its name, renamed by its handle in
     * the folder held */
    bad = bad || !FlushFileBuffers(h) || !wmv(h, ph, nm, 1);
    if (bad)
      wdel(h);
    CloseHandle(h);
    tmpev(NQTEND, tp);
    CloseHandle(ph);
    return bad ? NQEIO : NQOK;
  }
#else
  {
    int pfd, fd, bad = 0;
    const char *last;
    char tmp[40], tp[4200];
    size_t dl = (size_t)(strrchr(p, '/') - p) + 1;
    struct stat st;
    size_t done = 0;
    unsigned j;
    if ((rc = parentat(dir, rel, &pfd, &last)) != NQOK)
      return rc;
    /* the file itself may be new or a plain file, never a link */
    if (fstatat(pfd, last, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
        !S_ISREG(st.st_mode)) {
      close(pfd);
      return NQEARG;
    }
    /* a new file (O_EXCL), never one left there or a link planted in
     * its place */
    for (j = 0, fd = -1; j < 16 && fd < 0; j++) {
      tmpnm(tmp, sizeof tmp, j);
      /* its path, as the hook is told it: p's folder and the name */
      if (dl + strlen(tmp) >= sizeof tp) {
        close(pfd);
        return NQELIM;
      }
      memcpy(tp, p, dl);
      strcpy(tp + dl, tmp);
      tmpev(NQTPRE, tp);
      fd = openat(pfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
                  O_CLOEXEC, 0644);
      tmpev(fd >= 0 ? NQTNEW : NQTNOT, tp);
    }
    if (fd < 0) {
      close(pfd);
      return NQEIO;
    }
    while (done < len) {
      ssize_t k = write(fd, b + done, len - done);
      if (k <= 0) {
        bad = 1;
        break;
      }
      done += (size_t)k;
    }
    /* on the disk before it gets its name, the name after */
    bad = bad || qdsync(fd) != 0;
    bad |= close(fd) != 0;
    if (bad || renameat(pfd, tmp, pfd, last) != 0) {
      unlinkat(pfd, tmp, 0);
      tmpev(NQTEND, tp);
      close(pfd);
      return NQEIO;
    }
    (void)qdsync(pfd);
    tmpev(NQTEND, tp);
    close(pfd);
    return NQOK;
  }
#endif
}

int qdmkdirat(const char *dir, const char *rel) {
#ifdef _WIN32
  char p[4200];
  wchar_t nm[256];
  HANDLE ph, h;
  int rc;
  if ((rc = qdjoin(dir, rel, p, sizeof p)) != NQOK ||
      (rc = wparent(dir, rel, &ph, nm)) != NQOK)
    return rc;
  h = wat(ph, nm, FILE_READ_ATTRIBUTES, FILE_CREATE, FILE_DIRECTORY_FILE);
  CloseHandle(ph);
  if (h == INVALID_HANDLE_VALUE)
    return NQEIO;
  CloseHandle(h);
  return NQOK;
#else
  int pfd, rc;
  const char *last;
  if ((rc = parentat(dir, rel, &pfd, &last)) != NQOK)
    return rc;
  rc = mkdirat(pfd, last, 0755) == 0 ? NQOK : NQEIO;
  close(pfd);
  return rc;
#endif
}

int qdrmat(const char *dir, const char *rel, int isdir) {
#ifdef _WIN32
  char p[4200];
  wchar_t nm[256];
  HANDLE ph, h;
  int rc;
  if ((rc = qdjoin(dir, rel, p, sizeof p)) != NQOK ||
      (rc = wparent(dir, rel, &ph, nm)) != NQOK)
    return rc;
  /* the entry itself: a link or junction there is removed, never
   * followed */
  h = wat(ph, nm, DELETE | FILE_READ_ATTRIBUTES, FILE_OPEN,
          isdir ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE);
  CloseHandle(ph);
  if (h == INVALID_HANDLE_VALUE)
    return NQEIO;
  wdel(h);
  CloseHandle(h);
  return NQOK;
#else
  int pfd, rc;
  const char *last;
  if ((rc = parentat(dir, rel, &pfd, &last)) != NQOK)
    return rc;
  rc = unlinkat(pfd, last, isdir ? AT_REMOVEDIR : 0) == 0 ? NQOK : NQEIO;
  close(pfd);
  return rc;
#endif
}

int qdreadat(const char *dir, const char *rel, size_t max, char **buf,
             size_t *len) {
  FILE *f;
  int rc;
  *buf = NULL;
  *len = 0;
  if ((rc = qdopen(dir, rel, &f)) != NQOK)
    return rc;
  return qdreadf(f, max, buf, len);
}

int qdshaat(const char *dir, const char *rel, uint8_t h[32],
            uint64_t *size) {
  FILE *f;
  int rc;
  *size = 0;
  if ((rc = qdopen(dir, rel, &f)) != NQOK)
    return rc;
  return qdshaf(f, h, size);
}

int nqdsha(const char *dir, const char *path, uint8_t h[32],
           uint64_t *size) {
  uint64_t s;
  if (dir == NULL || path == NULL || h == NULL)
    return NQEARG;
  return qdshaat(dir, path, h, size != NULL ? size : &s);
}
