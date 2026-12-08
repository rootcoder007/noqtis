/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* nqtest.sys: a WDM driver that, at DriverEntry, sets noqtis up
 * (nqwinit: allocator, random source, self-test) and runs the known
 * answers of nqkat.c, each logged with DbgPrintEx. The load fails
 * (STATUS_UNSUCCESSFUL) when any of them does. */
#include <ntddk.h>

#include "noqtis.h"
#include "nqwin.h"

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD unload;

static void say(const char *name, int rc) {
  DbgPrintEx(DPFLTR_IHVDRIVER_ID,
             rc == NQOK ? DPFLTR_INFO_LEVEL : DPFLTR_ERROR_LEVEL,
             "nqtest: %s: %s\n", name, rc == NQOK ? "ok" : nqerr(rc));
}

static void unload(PDRIVER_OBJECT drv) {
  UNREFERENCED_PARAMETER(drv);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
  int rc;
  UNREFERENCED_PARAMETER(reg);
  drv->DriverUnload = unload;
  rc = nqwinit();
  say("self-test", rc);
  if (rc == NQOK) rc = nqwkat(say);
  DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "nqtest: noqtis %s: %s\n",
             nqver(), rc == NQOK ? "all known answers match" : nqerr(rc));
  return rc == NQOK ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}
