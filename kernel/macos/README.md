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

A system extension or a DriverKit driver is a user-space process: noqtis
links into it as into any program (the ordinary library, or `-DNQFREE=ON`,
which needs only `memcpy`, `memmove`, `memset` and `strcmp`). That is the
first choice. A kext makes sense only where the cryptography must happen
inside the kernel and no system extension point reaches it: a kernel
subsystem of your own that already is a kext, or macOS releases before
10.15.

## Building

On a Mac with Xcode (or the Command Line Tools with the macOS SDK), from
this folder:

    make          # b/nqmac.kext, arm64e + x86_64, signed ad hoc
    make check    # plist, signature, slices, kmutil libraries
    make tmac     # the same glue in user space, runs the known answers

The Makefile compiles the sources CMake chooses for `-DNQKERN=ON` (it
configures CMake and reads its `compile_commands.json`), with `xcrun
clang -mkernel -nostdinc`, the headers of the SDK's `Kernel.framework`,
`-Werror`, `-Wframe-larger-than=1024` and the stack protector (libkern
exports `__stack_chk_fail` and `__stack_chk_guard`), and links with
`-nostdlib -Xlinker -kext -lkmod -lcc_kext`. `-fapple-kext` is for C++
and is not used. The kext links against three KPIs, `com.apple.kpi.libkern`
(`memcpy`, `memmove`, `memset`, `strcmp`), `com.apple.kpi.mach`
(`read_random`) and `com.apple.kpi.iokit` (`IOMallocZero`, `IOFree`,
`IOLog`), each at version 20.0 (macOS 11, the first to load arm64e kexts);
`kmutil libraries -p b/nqmac.kext --xml` prints the versions the running
system offers.

The glue, `nqmac.c`:

- allocator (`nqsetal`): `IOMallocZero` and `IOFree`, wired kernel memory;
  noqtis wipes every block before freeing it;
- random source (`nqsetrng`): `read_random`, the kernel generator that
  `/dev/random` and `getentropy` read from [7];
- start: both hooks, then `nqselftest`; `KERN_FAILURE` on a mismatch,
  after logging it with `IOLog`. Stop clears the hooks.

The freestanding build has no locks: set the hooks before any other code
calls into noqtis, as the start routine does, and serialize calls from
several threads yourself.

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

1. Sign it with a Developer ID certificate for kernel extensions and
   notarize it: new and updated kexts must be notarized since macOS
   10.14.5, and the signing certificate must be a Developer ID one (not
   ad hoc or a development certificate) [5].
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
`/Library/Extensions`, loads it twice with `kmutil load` (each start runs
`nqselftest`, every known answer of the kernel build, in the kernel),
reads the `nqmac:` lines from the kernel's log, unloads it with `kmutil
unload`, and prints `vmtest: PASS` or `vmtest: FAIL: ...`. Exit status:
0 pass, 1 fail, 2 approval and a restart are still needed.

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
restart the machine, and run the same command again. On an Intel Mac or
an Intel macOS machine the x86_64 slice is used, and the same script
applies.

Not verified: nobody has run `vmtest.sh` yet. Whether a macOS guest of
Apple's Virtualization framework (what tart and UTM use) accepts Reduced
Security and loads a third-party kext is not checked here; if it does
not, the script stops before loading (System Integrity Protection still
on) or with status 2 after every restart, and a spare Mac is the way.

## What CI checks, and what it does not

`.github/workflows/kmac.yml`, on macOS 14 and 15 (Apple silicon) and
macOS 15 (Intel):

- the kext builds for arm64e and x86_64 against the runner's SDK with
  `-Werror` and 1024-byte frames;
- the Info.plist is valid and names the bundle a kext with its
  executable and identifier, the bundle's ad hoc signature verifies and
  seals the Info.plist, both slices are there, each a kext bundle
  (`MH_KEXT_BUNDLE`) exporting `kmod_info`, and `kmutil libraries`
  resolves every symbol against
  the runner's kernel collections for its own architecture
  (`kmutil print-diagnostics` is run for its report only: an ad hoc
  signature is expected to fail its signing checks);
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
in a kernel in CI; neither do the real `IOMallocZero` and `read_random`, nor the total
stack depth of a call inside the kernel. Developer ID signing and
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
