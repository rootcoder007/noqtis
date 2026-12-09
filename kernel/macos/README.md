<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->
# noqtis in the macOS kernel

`nqmac.kext` is noqtis's kernel build (`-DNQKERN=ON`: the freestanding
algorithms, their working memory from the caller's allocator, no stack
frame over 1024 bytes) as a macOS kernel extension for arm64e and x86_64.
Its start routine gives the library the kernel's allocator and random
source, runs the known answers of `nqselftest`, and fails the load when one
does not match. It exports nothing to other kexts yet; it is the base a
kext that needs ML-KEM, ML-DSA, SLH-DSA, HQC, FrodoKEM, X25519/X448 or the
hashes in the kernel builds on.

## Do you need a kext?

Most likely not. Apple's position, from its own pages:

- Kernel extensions are deprecated. System extensions (macOS 10.15 and
  later) "allow software ... to extend the functionality of macOS without
  requiring kernel-level access", and from macOS 11 (Big Sur) macOS no
  longer loads kexts that use deprecated KPIs by default; the deprecation
  is not enforced with SIP disabled or for a kext approved through an MDM
  profile [1].
- "Use the DriverKit SDK and System Extensions framework to implement
  low-level services whenever possible. Drivers and system extensions run
  in user space." In macOS 11 and later the kernel does not load a kext
  when an equivalent System Extension or DriverKit solution exists; a kext
  remains for "low-level services that cannot be implemented using a dext
  or system extension" [2].
- Kexts on Apple silicon must be arm64e (pointer authentication) and run
  under Kernel Integrity Protection [2].

A system extension is a user-space process: noqtis links into it as into
any program, the ordinary library. A DriverKit driver (dext) is not an
ordinary process: its runtime is a restricted C library, without
`unistd.h` or thread-local storage, so the ordinary library does not
build there. A dext takes the freestanding build, `-DNQFREE=ON` (which
needs only `memcpy`, `memmove`, `memset` and `strcmp`; Apple clang may
add `bzero`), with `nqsetal` given `IOMalloc` or `malloc` and their
frees, and `nqsetrng` given `arc4random_buf`, which the DriverKit SDK
has. Either is the first choice. A kext makes sense only where the cryptography must happen
inside the kernel and no system extension point reaches it: a kernel
subsystem of your own that already is a kext, or macOS releases before
10.15.

## Building

On a Mac with Xcode (or the Command Line Tools with the macOS SDK), from
this folder:

    make          # b/nqmac.kext, arm64e + x86_64, signed ad hoc
    make check    # plist, signature, slices, imports (kpicheck.sh)
    make tmac     # the same glue in user space, runs the known answers

The Makefile compiles the sources CMake chooses for `-DNQKERN=ON` (it
configures CMake and reads its `compile_commands.json`), with `xcrun
clang -mkernel -nostdinc`, the headers of the SDK's `Kernel.framework`,
`-Werror`, `-Wframe-larger-than=1024` and the stack protector (libkern
exports `__stack_chk_fail` and `__stack_chk_guard`), and links with
`-nostdlib -Xlinker -kext -lkmod` and clang's `libclang_rt.cc_kext.a`
(the SDK no longer has `libcc_kext.a`). `-fapple-kext` is for C++
and is not used. The kext links against three KPIs, `com.apple.kpi.libkern`
(`memcpy`, `memmove`, `memset`, `strcmp`, and `bzero` on arm64e or
`__bzero` on x86_64, which Apple clang emits for zeroing stores),
`com.apple.kpi.mach`
(`read_random`) and `com.apple.kpi.iokit` (`IOMallocZero`, `IOFree`,
`IOLog`), each at version 20.0 (macOS 11, the first to load arm64e kexts);
`kmutil libraries -p b/nqmac.kext --xml` prints the versions the running
system offers. `kpi.txt` lists every symbol the kext may import, with
its KPI and the line of XNU's export list; `make check` fails on any
other import.

The glue, `nqmac.c`:

- allocator (`nqsetal`): `IOMallocZero` and `IOFree`, wired kernel memory;
  noqtis wipes every block before freeing it. Every block noqtis asks
  for is pure data, with no pointers in it, so when the lowest macOS
  moves to 12 the data heap, `IOMallocZeroData` and `IOFreeData`
  (`com.apple.kpi.iokit` 21.0), is the one to use; macOS 11 lacks them;
- random source (`nqsetrng`): `read_random`, the kernel generator that
  `/dev/random` and `getentropy` read from [7];
- start: both hooks, then `nqselftest`; `KERN_FAILURE` on a mismatch,
  after logging it with `IOLog`. Stop clears the hooks.

The freestanding build has no locks: set the hooks before any other code
calls into noqtis, as the start routine does, and serialize calls from
several threads yourself, with a lock that may sleep (`IOLock`,
`lck_mtx`): `IOMallocZero` and `IOFree` may block, so never call noqtis
under a spin or simple lock, from an interrupt, or in a primary filter
[7].

## Stack budget

Apple's kernel programming guide: thread stacks in the kernel are limited,
large local variables and arrays "are dangerous. Do not use them", and
dynamically allocated memory is preferred for anything more than a few
bytes [6]. The release kernel's thread stack is 16 KiB on both arm64 and
x86_64 (`KERNEL_STACK_SIZE`, 4 × 4096 bytes, in XNU's `vm_param.h`) [7].
NQKERN keeps every frame under 1024 bytes, which the compiler checks
(`FRAME=` in the Makefile changes the limit), and takes the large working
areas from `IOMallocZero`. The deepest call chain, not a single frame, is
what must fit in what the caller leaves of the 16 KiB.

## Signing and loading

What CI builds is signed ad hoc and cannot be loaded on a normal system.
To load it:

1. Sign it with a Developer ID certificate for kernel extensions, with a
   secure timestamp (`codesign --timestamp -s "Developer ID
   Application: ..." nqmac.kext`), and notarize it: new and updated kexts
   must be notarized since macOS 10.14.5, and the signing certificate
   must be a Developer ID one (not ad hoc or a development certificate)
   [5]. The project's Developer ID cannot sign kexts yet: the kext
   signing permission was requested from Apple on 2026-12-07 and is
   pending, so no signed nqmac.kext exists.
2. On a Mac with Apple silicon: start in Recovery, set the security
   policy to Reduced Security and allow the loading of third-party
   kexts [3][4].
3. Install it in `/Library/Extensions` and load it (`kmutil load -p
   /Library/Extensions/nqmac.kext`) [8]. The user approves it in System
   Settings, Privacy & Security, with an administrator's authorization
   (user consent is required for kexts installed with or after macOS
   10.13) [3][4]; a device management service can approve it instead [4].
4. Restart. From macOS 11 third-party kexts are linked into the Auxiliary
   Kernel Collection, which takes effect only after a reboot; an unloaded
   kext stays active until the next one [3][4].
5. `log show --last 5m --predicate 'eventMessage CONTAINS "nqmac:"'`
   shows the self-test's result.

For development, Permissive Security on Apple silicon lets developers
and users outside the Apple Developer Program test unsigned kexts [4].

## Loading it in a virtual machine

Without a kext signing grant from Apple, the ad hoc signed kext loads
only where System Integrity Protection is off, which is no place for a
Mac in daily use. `vmtest.sh` is for a macOS virtual machine on an Apple
silicon Mac (or a spare Mac). It installs the kext in
`/Library/Extensions`, loads it once with `kmutil load` (the start runs
`nqselftest`, every known answer of the kernel build, in the kernel),
reads the `nqmac:` lines from the kernel's log, asks `kmutil unload` to
unload it, and prints `vmtest: PASS` or `vmtest: FAIL: ...`. Exit status:
0 pass, unloaded at once; 1 fail; 2 approval and a restart are still
needed; 3 this run loaded the kext and its self-test passed, and the
unload takes effect at the next restart; 4 not tested: an nqmac was
still loaded from an earlier run, so nothing was loaded (restart and run
again). Apple: from macOS 11 an unloaded kext "remains active and
running until the user reboots the system" [3], so one load per boot
is what can be tested; a second load (the start routine run again) is a
run after the restart.

Once, to set up the virtual machine, with tart [9] (UTM's macOS
machines also start in recovery, and the steps inside are the same):

1. `brew install cirruslabs/cli/tart`, then
   `tart clone ghcr.io/cirruslabs/macos-sequoia-vanilla:latest nqvm`.
2. `tart run --recovery nqvm`. In recovery: Options, then Utilities,
   Startup Security Utility: choose Reduced Security and allow user
   management of kernel extensions from identified developers [3][4].
   Then Utilities, Terminal: `csrutil disable`, and confirm. Restart.
3. In the machine, `csrutil status` must say disabled.

Each test, on the host: download the `nqmac` artifact of `kmac.yml` (the
kext built on macOS 15 for Apple silicon, with `vmtest.sh`) and unpack
it into a folder, say `~/nq`; then

    tart run nqvm --dir=nq:$HOME/nq

and in the machine's Terminal:

    tar -xzf "/Volumes/My Shared Files/nq/nqmac.tgz" -C /tmp
    sudo sh /tmp/nqmac/vmtest.sh /tmp/nqmac/nqmac.kext

The first run of a new build stops with status 2: macOS stages the kext
and asks for approval. Allow it in System Settings, Privacy & Security,
restart the machine, and run the same command again. A run that ends
with status 3 passed; restart before the next run (a run before the
restart ends with status 4, not tested). On an Intel Mac or
an Intel macOS machine the x86_64 slice is used, and the same script
applies.

Not verified: nobody has run `vmtest.sh` yet, and the kext has never
been loaded in a macOS kernel. Whether a macOS guest of
Apple's Virtualization framework (what tart and UTM use) accepts Reduced
Security and loads a third-party kext is not checked here; if it does
not, the script stops before loading (System Integrity Protection still
on) or with status 2 after every restart, and a spare Mac is the way.

## What CI checks, and what it does not

`.github/workflows/kmac.yml`, on macOS 14 and 15 (Apple silicon) and
macOS 15 (Intel), with each runner's default Xcode, and on the newest
macOS runner with the newest Xcode installed there:

- the kext builds for arm64e and x86_64 against the runner's SDK with
  `-Werror` and 1024-byte frames;
- the Info.plist is valid and names the bundle a kext with its
  executable and identifier, the bundle's ad hoc signature verifies and
  seals the Info.plist, both slices are there, each a kext bundle
  (`MH_KEXT_BUNDLE`) exporting `kmod_info`, and every symbol each slice
  imports (`nm -u`) is in `kpi.txt`, under a KPI the Info.plist names,
  and `kmutil libraries --undef-symbols` resolves it in that KPI of the
  runner's kernel (`kpicheck.sh`: kmutil alone prints nothing and exits
  0 for a symbol no KPI exports) (`kmutil print-diagnostics` is run for
  its report only: an ad hoc signature is expected to fail its signing
  checks);
- the same glue in user space (`make tmac`, ASan and UBSan): `calloc`,
  `free` and `getentropy` in place of `IOMallocZero`, `IOFree` and
  `read_random`; it checks that the library refuses random bytes before a
  source is set, that `nqselftest` passes (ML-KEM, ML-DSA, SLH-DSA key
  generation, HQC, FrodoKEM, the X-Wing hybrid and with it X25519, the
  hashes, Argon2id), that the allocator was used, and that every block
  was freed;
- the kext and `vmtest.sh` from macOS 15 (Apple silicon) are kept as the
  `nqmac` artifact, for the virtual machine above.

Not checked: hosted runners cannot load a kext (that needs Reduced
Security, approval and a restart, and they cannot turn off System
Integrity Protection or run a virtual machine), so the kext never runs
in a kernel in CI; neither do the real `IOMallocZero` and `read_random`.
The deepest static call chain, measured with `clang -fstack-usage` from
the start routine (SLH-DSA signing on arm64e, X448 under a composite
signature's check on x86_64), is 6,672 bytes on arm64e and 7,104 on
x86_64 (Xcode 26.6), of the 16 KiB stack; a kext calling noqtis from
an already deep stack has about half of it. Developer ID signing and
notarization need the account's certificate and are not part of CI.

## Licence

noqtis is `MIT OR Apache-2.0 WITH LLVM-exception`. Both allow a closed
kext. Under MIT, the copyright and permission notice go with the
copies; under Apache-2.0, the LLVM exception lets portions of noqtis
compiled into object form be redistributed without the conditions of
its sections 4(a), 4(b) and 4(d) ([LICENSE-APACHE](../../LICENSE-APACHE)).

## References

1. Apple, Kernel extensions (deprecated KPIs, system extensions).
   <https://developer.apple.com/support/kernel-extensions/>
2. Apple, Implementing drivers, system extensions, and kexts.
   <https://developer.apple.com/documentation/kernel/implementing_drivers_system_extensions_and_kexts>
3. Apple, Installing a custom kernel extension.
   <https://developer.apple.com/documentation/apple-silicon/installing-a-custom-kernel-extension>
4. Apple Platform Security, Securely extending the kernel in macOS.
   <https://support.apple.com/guide/security/securely-extending-the-kernel-sec8e454101b/web>
5. Apple, Notarizing macOS software before distribution.
   <https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution>
6. Apple, Kernel Programming Guide, Kernel Programming Style
   (Performance and Stability Tips; archived).
   <https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/KernelProgramming/style/style.html>
7. Apple, XNU source: `osfmk/mach/arm/vm_param.h` and
   `osfmk/mach/i386/vm_param.h` (`KERNEL_STACK_SIZE`),
   `bsd/dev/random/randomdev.c` (`getentropy` and `/dev/random` read
   `read_random`), `bsd/sys/random.h`, `iokit/IOKit/IOLib.h`,
   `config/*.exports`. <https://github.com/apple-oss-distributions/xnu>
8. kmutil(8), Xcode's manual page (the `libraries`,
   `print-diagnostics`, `load`, `unload` and `showloaded`
   subcommands).
9. Cirrus Labs, tart: macOS virtual machines on Apple silicon, with
   `--recovery` and `--dir`. <https://tart.run>
