# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# boot.ps1: the base image's start-up task (prep.ps1), as SYSTEM. When
# a CD with nqrun.ps1 on it is in a drive, runs it; otherwise does
# nothing. The CD may take a moment to appear after boot. .NET's
# File.Exists, not Test-Path: a drive that appears after PowerShell
# started has no PowerShell drive yet.
for ($i = 0; $i -lt 60; $i++) {
  foreach ($l in [char[]]'DEFGHIJKLMNOPQRSTUVWXYZ') {
    $f = "${l}:\nqrun.ps1"
    if ([System.IO.File]::Exists($f)) {
      & powershell -NoProfile -ExecutionPolicy Bypass -File $f "${l}:"
      exit $LASTEXITCODE
    }
  }
  Start-Sleep -Seconds 2
}
