/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* nqtest.sys: a WDM driver that, at DriverEntry, sets noqtis up
 * (nqwinit: allocator, random source, self-test) and runs the known
 * answers of nqkat.c, each logged with DbgPrintEx. The load fails
 * (STATUS_UNSUCCESSFUL) when any of them does. The same lines go to the
 * service's registry key, so that a user-mode script can read them
 * without a debugger: Result (REG_MULTI_SZ, one line a test) and Status
 * (REG_DWORD, 0 when every test passed, else the first noqtis error). */
#include <ntddk.h>

#include "noqtis.h"
#include "nqwin.h"

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD unload;

/* the Result lines, NUL after each; static, as kernel stacks are small */
static WCHAR res[2048];
static ULONG nres;

/* appends ASCII text to the current line, leaving room for two NULs */
static void add(const char *s) {
  while (*s != '\0' && nres < RTL_NUMBER_OF(res) - 2) {
    res[nres++] = (WCHAR)(unsigned char)*s++;
  }
}

static void line(const char *a, const char *b, const char *c) {
  add(a);
  add(b);
  add(c);
  if (nres < RTL_NUMBER_OF(res) - 1) res[nres++] = L'\0';
}

static void say(const char *name, int rc) {
  DbgPrintEx(DPFLTR_IHVDRIVER_ID,
             rc == NQOK ? DPFLTR_INFO_LEVEL : DPFLTR_ERROR_LEVEL,
             "nqtest: %s: %s\n", name, rc == NQOK ? "ok" : nqerr(rc));
  line(name, ": ", rc == NQOK ? "ok" : nqerr(rc));
}

/* Result and Status under the service key; a failure here only loses
 * the copy, the load still fails or passes on the tests */
static void save(PUNICODE_STRING reg, int rc) {
  OBJECT_ATTRIBUTES oa;
  UNICODE_STRING v;
  HANDLE h;
  ULONG st = (ULONG)rc;
  NTSTATUS s;
  InitializeObjectAttributes(&oa, reg, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                             NULL, NULL);
  if (!NT_SUCCESS(ZwOpenKey(&h, KEY_SET_VALUE, &oa))) return;
  /* REG_MULTI_SZ ends with an empty string; add and line leave room */
  res[nres++] = L'\0';
  RtlInitUnicodeString(&v, L"Result");
  s = ZwSetValueKey(h, &v, 0, REG_MULTI_SZ, res,
                    (ULONG)(nres * sizeof(WCHAR)));
  if (NT_SUCCESS(s)) {
    RtlInitUnicodeString(&v, L"Status");
    s = ZwSetValueKey(h, &v, 0, REG_DWORD, &st, (ULONG)sizeof st);
  }
  if (!NT_SUCCESS(s)) {
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "nqtest: results not saved: 0x%08lx\n", (unsigned long)s);
  }
  ZwClose(h);
}

static void unload(PDRIVER_OBJECT drv) {
  UNREFERENCED_PARAMETER(drv);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
  int rc;
  drv->DriverUnload = unload;
  nres = 0;
  rc = nqwinit();
  say("self-test", rc);
  if (rc == NQOK) rc = nqwkat(say);
  DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "nqtest: noqtis %s: %s\n",
             nqver(), rc == NQOK ? "all known answers match" : nqerr(rc));
  line("noqtis ", nqver(), rc == NQOK ? ": all known answers match"
                                      : ": FAIL");
  save(reg, rc);
  return rc == NQOK ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}
