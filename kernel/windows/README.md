<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->
# noqtis in the Windows kernel

This folder builds `noqtis.lib`, a static library for kernel-mode drivers.
It holds the NQKERN source set of `CMakeLists.txt`: the algorithms and the
API over them, with no files, network, threads or C runtime. Working memory
comes from the caller's allocator, and no stack frame is larger than
NQKERNFRAME (1024 bytes). The folder also has:

- `nqwin.c`, the glue a driver calls from `DriverEntry`. It sends noqtis's
  allocator to non-paged pool and its random source to `BCryptGenRandom`,
  then runs the self-test.
- `nqtest/`, a WDM test driver, `nqtest.sys`. It runs the self-test and a
  few known answers at `DriverEntry` and logs them with `DbgPrintEx`
  and in its service key in the registry.
- `harn.c`, the same steps as a user-mode program, for CI.
- `vm/`, a Windows virtual machine for CI that loads `nqtest.sys` in a
  real kernel.

| file | what |
| --- | --- |
| `noqtis.vcxproj` | `noqtis.lib`, WDK kernel-mode toolset, `/W4 /WX` |
| `nqwin.h`, `nqwin.c` | `nqwinit` (the glue) and `nqwkat` (the known answers) |
| `nqkat.c` | the known answers: ML-KEM-512 and ML-DSA-44 key generation (NIST ACVP), X25519 (RFC 7748), round trips |
| `nqtest/` | the test driver |
| `harn.c` | the user-mode harness |
| `vm/vm.sh` | builds the test machine (`img`) and runs the driver in it (`run`), with QEMU and KVM |
| `vm/autounattend.xml`, `vm/prep.ps1`, `vm/boot.ps1` | the unattended install and the machine's set-up |
| `vm/nqrun.ps1` | the test inside the machine |
| `packages.config`, `Directory.Build.props` | the WDK and SDK from nuget.org |

## Build

You need Visual Studio 2026 with the *Desktop development with C++*
workload and the *Windows Driver Kit* component, which Microsoft lists as
the setup for WDK 10.0.28000 [1]. Visual Studio 2022 works with WDK
10.0.26100 [1]; to use it, change the version in `packages.config` and
`Directory.Build.props` to a 26100 release. The kits themselves come
from nuget.org, as Microsoft's driver samples get them [2, 3]:

```
cd kernel\windows
nuget restore packages.config -PackagesDirectory packages
msbuild nqtest\nqtest.vcxproj -p:Configuration=Release -p:Platform=x64
```

This leaves `out\noqtis.lib` and `out\nqtest.sys`. The driver is
test-signed by the WDK's build. Build `noqtis.vcxproj` alone if you only
want the library. Only Release|x64 is set up.

GitHub's hosted Windows images carry Visual Studio, the WDK's Visual
Studio component and the Windows SDK [4, 5]. `windows-latest` is
Windows Server 2025 with Visual Studio 2026 [6]. Its image list shows
the WDK's Visual Studio extension and component but no standalone WDK
[5], while `windows-2022` also lists the WDK itself [4]. The NuGet
packages give the same kit on either image, which is why the build uses
them.

## Use from a driver

Link `noqtis.lib` and `cng.lib` (`BCryptGenRandom` in kernel mode [7]).
Compile `nqwin.c` into the driver. Put `include\` on the include path and
define `NQFREE` and `NQKERN`. Then, in `DriverEntry`:

```c
#include "noqtis.h"
#include "nqwin.h"

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
  if (nqwinit() != NQOK) return STATUS_UNSUCCESSFUL;
  /* ... nqkkg, nqenc, nqdec, nqsign, nqvrfy ... */
}
```

`nqwinit` must run once, at PASSIVE_LEVEL, before any other thread calls
noqtis. The freestanding build has no locks: its hooks (`nqsetal`,
`nqsetrng`) and the self-test's buffer are plain globals. Set them once
at load time and do not call `nqselftest` from two threads at once.

Memory comes from `ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'qtqN')`
(pool tag `Nqtq`) and goes back through `ExFreePoolWithTag`. noqtis
wipes every block before it frees it. `ExAllocatePool2` needs Windows 10,
version 2004 or later [8].

## IRQL

| call | IRQL |
| --- | --- |
| `nqwinit`, `nqselftest` | PASSIVE_LEVEL |
| every call that draws on the random source: `nqrand`, key generation (`nqkkg`, `nqskg`), encapsulation (`nqenc`), decapsulation (`nqdec`: ML-KEM and HQC are masked with fresh randomness), signing (`nqsign`, and `nqsignd`, whose masked ML-DSA signer draws fresh shares) | PASSIVE_LEVEL |
| calls that draw nothing: the hashes, `nqvrfy`, and key generation or encapsulation from the caller's seed (`nqkkgd`, `nqskgd`, `nqencd`) | <= DISPATCH_LEVEL |
| anything not listed here | PASSIVE_LEVEL, unless you have checked that it draws nothing |

Why:

- `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` "is only
  supported at PASSIVE_LEVEL IRQL" [7]. A kernel caller may call it at
  DISPATCH_LEVEL only with an algorithm handle opened with
  `BCRYPT_PROV_DISPATCH` and buffers in non-paged memory [7]. The glue
  does not use that path. Above PASSIVE_LEVEL its random source returns
  failure, so noqtis returns NQERNG instead of calling `BCryptGenRandom`
  at an IRQL it does not support.
- `ExAllocatePool2` may be called at IRQL <= DISPATCH_LEVEL, and at
  DISPATCH_LEVEL only for non-paged pool [8]. `ExFreePoolWithTag` may be
  called at DISPATCH_LEVEL only for non-paged memory [9]. The glue
  allocates only non-paged pool, so the allocator never limits the IRQL
  below DISPATCH_LEVEL. Nothing in noqtis allocates from paged pool.
- The library's code and data sit in the driver's non-paged sections:
  `noqtis.vcxproj` puts nothing in a pageable section.

No noqtis call may run above DISPATCH_LEVEL. The allocator does not
allow it [8], and the work (milliseconds for a signature) does not belong
in an ISR.

## Stack

A Windows kernel thread's stack is small. Microsoft's driver
documentation says "the size of the kernel-mode stack is limited to
approximately three pages" [10]. A Microsoft driver-development tip
gives 12 KB on x86 and 24 KB on x64, set by the operating system and not
changeable [11]. Running out of it is a bug check [10, 11]. The NQKERN
build therefore keeps every frame at or under NQKERNFRAME (1024) bytes
and takes the algorithms' working memory from the allocator. That is
also the stack budget the WDK's own code analysis applies to driver code:
its kernel-mode property sheet sets PREfast's `stacksize1024` (in
`WindowsDriver.KernelMode.props` of the WDK package). The bound is
checked where the CMake NQKERN build compiles with GCC or Clang. This
MSVC build does not check it, and MSVC may lay frames out differently.
Run the WDK's code analysis (`-p:RunCodeAnalysis=true`) to have
`stacksize1024` check MSVC's frames too. The known-answer
buffers of `nqkat.c` are static for the same reason. A call that
allocates also makes a call into the pool manager on the same stack, so
leave room for that above your own frames. `IoGetRemainingStackSize`
tells you what is left [10, 11].

## What CI checks, and what it does not

`.github/workflows/kwin.yml`, on `windows-latest`:

1. checks that `noqtis.vcxproj` names the same modules as the NQFREE
   list of `CMakeLists.txt`;
2. restores the WDK and SDK from nuget.org;
3. builds `noqtis.lib` and `nqtest.sys` with the kernel-mode toolset,
   with compiler and linker warnings as errors;
4. builds the NQKERN library for user mode with CMake, and `harn.c` with
   `nqwin.c` (built with `NQWUSER`: the process heap in place of pool)
   and `nqkat.c`, then runs it. The self-test and every known answer
   must pass;
5. uploads `nqtest.sys`;
6. loads it in Windows (`winimg` and `kload`, below).

### The driver in a real kernel

A hosted Windows runner cannot load the driver: that needs test signing
turned on and a reboot. So `kload`, on an ubuntu runner with KVM, boots
Windows Server 2022 (the evaluation from Microsoft's Evaluation Center,
whose ISO's SHA-256 the workflow checks) in QEMU, with no network, and
loads the driver there. `vm/vm.sh` does it, and runs the same way on any
Linux machine with KVM, QEMU and xorriso:

```
vm/vm.sh img /work SERVER_EVAL_x64FRE_en-us.iso   # once: /work/win.qcow2
vm/vm.sh run /work out/nqtest.sys                 # each test
```

- `img` installs Server Core unattended (`autounattend.xml`; the
  administrator's password is random and thrown away), and at the first
  logon `prep.ps1` turns on test signing (`bcdedit /set testsigning on`,
  which the next boot applies; BIOS boot, so no Secure Boot), puts
  Driver Verifier's standard checks on `nqtest.sys`, asks for a kernel
  memory dump on a bug check, and installs `boot.ps1` as a start-up task.
  The disk, compressed, is the base image. `winimg` caches it for the
  quarter (an evaluation runs 180 days) and while the set-up files are
  unchanged. A fresh install takes about 30 minutes; `winimg` runs beside
  `kwin`, so it seldom delays `kload`.
- `run` boots a copy of the base image with the driver and `nqrun.ps1`
  on a CD. At boot, `boot.ps1` runs `nqrun.ps1` as SYSTEM: it trusts the
  driver's test certificate, `sc create nqtest type= kernel`, then twice
  `sc start nqtest`, reads `Result` and `Status` from the service's key
  (the driver writes them at `DriverEntry`), `sc stop nqtest`; then `sc
  delete nqtest` and shuts down. Each line goes out on the machine's
  serial port, which is a file on the runner (`run.log`, uploaded as
  `kload-log`). About 5 minutes, 10 with the cache restore.
- A bug check restarts Windows, which ends QEMU (`-no-reboot`) before
  `nqrun: end`. `vm.sh` then boots the machine once more to report the
  bug check (System event 1001) and the dump, and fails. A hang ends at
  20 minutes.
- `kload` passes when the self-test and all five known answers report
  ok on both loads, both unloads end in STOPPED, and nothing reports a
  failure. Driver Verifier would have bug-checked on a pool leak at
  unload, an IRQL error or a misused DDI.

To load it on a test machine of your own:

```
bcdedit /set testsigning on        (then reboot)
sc create nqtest type= kernel binPath= C:\path\to\nqtest.sys
sc start nqtest
reg query HKLM\SYSTEM\CurrentControlSet\Services\nqtest /v Result
```

`DbgPrintEx` also writes each line for a kernel debugger or DebugView.
Passing tests print at `DPFLTR_INFO_LEVEL`, which the default
debug-print filter hides; failures and the summary print at
`DPFLTR_ERROR_LEVEL`. `sc start` fails when a test fails. Then `sc stop
nqtest` and `sc delete nqtest`.

Not covered: Windows 10 and 11 client editions, Windows on Arm, a
machine with Secure Boot and memory integrity (HVCI) on, and a driver
signed for release instead of test-signed.

## The known answers

- ML-KEM-512 key generation from (d, z), and ML-DSA-44 key generation
  from xi: test 1 of NIST's ACVP-Server vector set 42 [12] (the copies in
  `tests/vectors/acvp/`). The SHA-256 of each published key is in
  `nqkat.c`, computed from the vector files and not by noqtis. Standards:
  FIPS 203 [13] and FIPS 204 [14].
- X25519: the first vector of RFC 7748, section 5.2 [15].
- An ML-KEM-512 encapsulation and decapsulation that agree, and an
  ML-DSA-44 signature that verifies and, with one bit changed, does not.
  These draw on the random source.

`nqwinit` runs `nqselftest` first, which covers every algorithm family.

## Licence

noqtis is under MIT OR Apache-2.0 WITH LLVM-exception (`LICENSE-MIT`,
`LICENSE-APACHE`), at the user's choice. Neither licence requires a
program that links the library to publish its own source, so
`noqtis.lib` can go into a closed-source driver. Under MIT, the
copyright and permission notice go with copies of the library. Under
Apache-2.0, the LLVM exception lets the compiled library ship inside a
driver binary without the notice conditions of sections 4(a), 4(b) and
4(d) (`LICENSE-APACHE`, end of file).

## References

1. Microsoft. *Download the Windows Driver Kit (WDK).*
   https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk
2. Microsoft. *Install the WDK using NuGet.*
   https://learn.microsoft.com/en-us/windows-hardware/drivers/install-the-wdk-using-nuget
3. Microsoft. *Windows-driver-samples*: `packages.config`,
   `Directory.Build.props`, `Building-Locally.md`, and
   `.github/workflows/ci-pr.yml`, which builds them on
   `windows-2025-vs2026` after `nuget restore`.
   https://github.com/microsoft/Windows-driver-samples
4. GitHub. *Windows Server 2022 image* (image 20261129.381.1: Windows
   Driver Kit 10.1.26100.4202, its Visual Studio extension
   10.0.26100.16).
   https://github.com/actions/runner-images/blob/main/images/windows/Windows2022-Readme.md
5. GitHub. *Windows Server 2025 with Visual Studio 2026 image* (image
   20261129.326.1: Visual Studio Enterprise 2026 18.12, the WDK Visual
   Studio extension 10.0.26586.0, the DriverKit component, Windows SDK
   10.0.26100).
   https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-VS2026-Readme.md
6. GitHub. *runner-images README*: `windows-latest` is Windows Server
   2025, `windows-2025-vs2026`.
   https://github.com/actions/runner-images/blob/main/README.md
7. Microsoft. *BCryptGenRandom function (bcrypt.h).*
   https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom
8. Microsoft. *ExAllocatePool2.*
   https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2
9. Microsoft. *ExFreePoolWithTag function (wdm.h).*
   https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepoolwithtag
10. Microsoft. *Using the Kernel Stack.*
    https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-the-kernel-stack
11. Microsoft. *How do I keep my driver from running out of kernel-mode
    stack?*
    https://learn.microsoft.com/en-us/previous-versions/windows/hardware/design/dn613940(v=vs.85)
12. NIST. *ACVP-Server*, `gen-val/json-files`.
    https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
13. NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism
    Standard*, 2024. https://doi.org/10.6028/NIST.FIPS.203
14. NIST. *FIPS 204: Module-Lattice-Based Digital Signature Standard*,
    2024. https://doi.org/10.6028/NIST.FIPS.204
15. A. Langley, M. Hamburg, S. Turner. *Elliptic Curves for Security*,
    RFC 7748, 2016. https://www.rfc-editor.org/rfc/rfc7748
