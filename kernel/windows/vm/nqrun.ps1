# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# nqrun.ps1 DRIVE: the test, from the CD vm.sh makes, run as SYSTEM by
# boot.ps1. Installs nqtest.sys as a kernel service, loads it twice (its
# DriverEntry runs the self-test and the known answers, under Driver
# Verifier), reads the results the driver left in its service key, stops
# and deletes it, and shuts down. Every line goes to COM1, a file on the
# host; the last is "nqrun: end PASS" or "nqrun: end FAIL". With a file
# named post on the CD, it reports the bug check of the previous boot
# instead.
param([string]$cd)

$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\nqtest'
$sys = 'C:\nq\nqtest.sys'

function say([string]$m) {
  Add-Content -Path C:\nq\run.log -Value $m
  try {
    $p = [System.IO.Ports.SerialPort]::new('COM1', 115200)
    $p.Open(); $p.WriteLine($m); $p.Close()
  } catch {}
}

function lines([string]$what, $out) {
  foreach ($l in ($out | Out-String) -split "`r?`n") {
    if ($l.Trim()) { say "${what}: $($l.Trim())" }
  }
}

# the service's state (RUNNING, STOPPED, ...), empty when there is none
function state {
  $m = sc.exe query nqtest | Select-String 'STATE'
  if ($m) { ($m.Line -replace '.*:\s*\d+\s+', '').Trim() } else { '' }
}

say "nqrun: begin $(Get-Date -Format o)"

if ([System.IO.File]::Exists("$cd\post")) {
  # the boot after a test boot that never finished: what stopped it
  $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001 } -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -like '*WER-SystemErrorReporting*' }
  if ($ev) {
    foreach ($e in $ev) { lines 'bug check' $e.Message }
  } else {
    say 'bug check: none recorded (the test hung, or the dump was not written)'
  }
  $dmp = Get-ChildItem C:\Windows\MEMORY.DMP, C:\Windows\Minidump\*.dmp -ErrorAction SilentlyContinue
  foreach ($f in $dmp) { say "dump: $($f.FullName) $($f.Length) bytes" }
  if (Test-Path C:\nq\run.log) { lines 'previous run' (Get-Content C:\nq\run.log) }
  say 'nqrun: end POST'
  shutdown /s /t 0
  exit 0
}

$fail = $false
lines 'testsigning' (bcdedit /enum '{current}' | Select-String testsigning)
lines 'verifier' (verifier /querysettings)

New-Item -ItemType Directory -Force C:\nq | Out-Null
Copy-Item "$cd\nqtest.sys" $sys -Force
# the WDK's build signed it with a test certificate made on the build
# machine. Test signing should load it either way; trusting the
# certificate here as well rules out the one difference. The Authenticode
# status is reported, not required: the kernel's own check is the load.
$sig = Get-AuthenticodeSignature $sys
if (-not $sig.SignerCertificate) {
  say "nqtest.sys: not signed ($($sig.Status))"
  $fail = $true
} else {
  $cer = 'C:\nq\test.cer'
  [System.IO.File]::WriteAllBytes($cer, $sig.SignerCertificate.Export('Cert'))
  Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
  $sig = Get-AuthenticodeSignature $sys
  say "nqtest.sys: signed by $($sig.SignerCertificate.Subject): $($sig.Status)"
}

if (-not $fail) {
  lines 'create' (sc.exe create nqtest type= kernel start= demand binPath= $sys)
  if ($LASTEXITCODE -ne 0) { $fail = $true }
}

# twice: the second load checks that the first unload left nothing behind
for ($i = 1; $i -le 2 -and -not $fail; $i++) {
  Remove-ItemProperty $svc -Name Result, Status -ErrorAction SilentlyContinue
  $out = sc.exe start nqtest
  $rc = $LASTEXITCODE
  lines "load $i" $out
  say "load ${i}: sc start exit $rc"
  $k = Get-ItemProperty $svc -ErrorAction SilentlyContinue
  if ($null -eq $k.Result) {
    say "load ${i}: the driver left no results"
    $fail = $true
  } else {
    foreach ($l in $k.Result) { if ($l) { say "nqtest: $l" } }
    say "load ${i}: status $($k.Status)"
    if ($k.Status -ne 0) { $fail = $true }
  }
  if ($rc -ne 0) { $fail = $true; break }
  lines "unload $i" (sc.exe stop nqtest)
  for ($t = 0; $t -lt 30 -and (state) -ne 'STOPPED'; $t++) { Start-Sleep -Seconds 1 }
  $s = state
  say "unload ${i}: $s"
  if ($s -ne 'STOPPED') { $fail = $true }
}

if (state) {
  if ((state) -ne 'STOPPED') { sc.exe stop nqtest | Out-Null }
  lines 'delete' (sc.exe delete nqtest)
  if ($LASTEXITCODE -ne 0) { $fail = $true }
}
say "nqrun: end $(if ($fail) { 'FAIL' } else { 'PASS' })"
shutdown /s /t 0
