# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# prep.ps1 DRIVE: run once, at the automatic first logon of a fresh
# install (autounattend.xml), from the CD that vm.sh made. Makes the
# machine a driver test bed and shuts it down; vm.sh then keeps the disk
# as the base image. Progress goes to COM1, which is a file on the host.
param([string]$cd)

function say([string]$m) {
  Add-Content -Path C:\nq\prep.log -Value $m
  try {
    $p = [System.IO.Ports.SerialPort]::new('COM1', 115200)
    $p.Open(); $p.WriteLine($m); $p.Close()
  } catch {}
}

function run([string]$what, [scriptblock]$cmd) {
  $out = & $cmd 2>&1 | Out-String
  say "prep: ${what}: exit $LASTEXITCODE $($out.Trim())"
}

New-Item -ItemType Directory -Force C:\nq | Out-Null
say "prep: start $([Environment]::OSVersion.VersionString)"

# test-signed kernel drivers load (needs the reboot that every test run
# is); BIOS boot, so no Secure Boot to refuse it
run 'testsigning' { bcdedit /set '{current}' testsigning on }
# a test that bug-checks must not land in the recovery menu next boot
run 'bootstatuspolicy' { bcdedit /set '{current}' bootstatuspolicy IgnoreAllFailures }
run 'recovery' { bcdedit /set '{current}' recoveryenabled No }
# Driver Verifier's standard checks on nqtest.sys (pool, IRQL, leaks
# at unload, DDI rules) whenever it loads
run 'verifier' { verifier /standard /driver nqtest.sys }
# a kernel memory dump on a bug check, then restart (vm.sh runs the test
# boot with -no-reboot, so the restart ends the virtual machine)
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl -Name CrashDumpEnabled -Value 2
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl -Name AutoReboot -Value 1
# nothing else busy in a test boot
try { Set-MpPreference -DisableRealtimeMonitoring $true -ExclusionPath C:\nq } catch { say "prep: defender: $_" }
run 'wuauserv' { sc.exe config wuauserv start= disabled }
run 'hibernate' { powercfg /h off }

# every boot: boot.ps1 looks for a test CD and runs it
Copy-Item "$cd\boot.ps1" C:\nq\boot.ps1 -Force
run 'task' { schtasks /create /tn nqboot /sc onstart /ru SYSTEM /rl HIGHEST /f /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\nq\boot.ps1' }

# free clusters back to the host, for a smaller image
try { Optimize-Volume -DriveLetter C -ReTrim } catch { say "prep: retrim: $_" }
say 'prep: done'
shutdown /s /t 5
