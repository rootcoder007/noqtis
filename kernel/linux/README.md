<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->

# noqtis in the Linux kernel

Two out-of-tree modules:

- `noqtis.ko`: the algorithms of the freestanding build (`NQFREE` with
  `NQKERN`: ML-KEM, ML-DSA, SLH-DSA, HQC, FrodoKEM, X25519/X448 and the
  hybrids, Ed25519/Ed448, the hashes, HMAC, HKDF, Argon2id) and `glue.c`,
  which hands the library the kernel's allocator and random source, runs
  `nqselftest()` at load and exports the public functions.
- `nqtest.ko`: known answers from `tests/vectors`, run through those
  exports.

## Build

```sh
cd kernel/linux
make                          # for the running kernel
make KDIR=/path/to/linux      # for another kernel's prepared tree
make KCFLAGS=-Werror          # warnings as errors, as CI builds it
make clean
```

The headers of the target kernel must be installed
(`/lib/modules/$(uname -r)/build`). This is the usual external-module
build: `make -C $KDIR M=$PWD`, with the object list in `Kbuild` and a
small `Makefile` that calls it [modules].

`Kbuild` reads the list of library folders from the `NQFREE` branch of the
top-level `CMakeLists.txt`, so the two builds compile the same files.
Kbuild writes each object next to its source, so the sources compile
through a tree of symbolic links, `out/src`. That keeps objects and
`.cmd` files out of the repository's `src/`. The kernel compiles with
`-nostdinc`, so `inc/` maps the three C headers the library includes
(`stddef.h`, `stdint.h`, `string.h`) onto the kernel's own. The kernel
also provides the only four C library functions the freestanding build
needs: `memcpy`, `memmove`, `memset` and `strcmp`. All flags are the
kernel's, plus `-DNQFREE -DNQKERN` and `-Wframe-larger-than=1024`
(override it with `NQKERNFRAME=`).

`mkkat.py` writes `kat.h` from `tests/vectors`. Run it again only if the
chosen vectors change: `python3 mkkat.py > kat.h`.

## Load

```sh
sudo insmod noqtis.ko     # dmesg: "noqtis 0.3.0: self-test passed"
sudo insmod nqtest.ko     # dmesg: "nqtest: all 16 known answers passed"
sudo rmmod nqtest noqtis
```

`noqtis.ko` refuses to load (`-EINVAL`) when the self-test fails.
`nqtest.ko` refuses to load when any known answer fails, and logs a
`FAIL` line for each one. The known answers are:

- key generation for ML-KEM-512/768/1024, ML-DSA-44/65/87 and
  SLH-DSA-SHA2-128f/SHAKE-128f (NIST ACVP);
- deterministic signatures for ML-DSA-44 and SLH-DSA-SHA2-128f and
  SHAKE-128f (ACVP, external interface, pure);
- Ed25519 (RFC 8032, section 7.1, tests 1 to 3), each also verified;
- X-Wing, two vectors of draft-connolly-cfrg-xwing-kem-11: ML-KEM-768
  and X25519 key generation, encapsulation and decapsulation.

## Use from another module

Include `include/noqtis.h`, and build against `noqtis.ko`'s
`Module.symvers` (`KBUILD_EXTRA_SYMBOLS=/path/to/kernel/linux/Module.symvers`).
`glue.c` lists the exported functions: every public function of the
freestanding build except the hooks.

```c
#include "noqtis.h"

nqksz z;
u8 *pk, *sk;

if (nqksize(NQMLKEM768, &z))
	return -EINVAL;
pk = kvmalloc(z.pk, GFP_KERNEL);
sk = kvmalloc(z.sk, GFP_KERNEL);
if (!pk || !sk || nqkkg(NQMLKEM768, pk, z.pk, sk, z.sk) != NQOK)
	goto fail;
...
nqwipe(sk, z.sk);
kvfree(sk);
```

Every function returns `NQOK` (0) or a negative `NQE*` code, which is
not an errno. `nqerr()` names it.

## Allocator and random source

- **Allocator.** `nqsetal(kvmalloc, kvfree)` with `GFP_KERNEL`.
  `kvmalloc` tries `kmalloc` first and falls back to `vmalloc`, which
  suits the working areas of up to some hundred KiB (HQC, FrodoKEM,
  SLH-DSA). The memory need not be physically contiguous, and the
  library never needs it to be [memalloc]. noqtis wipes every working
  area before it hands it back (`nqfree`, `src/core/core.c`), so plain
  `kvfree` is enough and `kvfree_sensitive` would wipe twice.
- **Random source.** `nqsetrng(get_random_bytes)`. Module init first
  calls `wait_for_random_bytes()`, which blocks until the input pool is
  seeded. `random.c` asks callers to do this at least once before relying
  on `get_random_bytes` [random]. So a module loaded very early in boot
  waits for the pool rather than draw from an unseeded generator.
- **Long calls.** `nqsetprog` makes the library report progress, and the
  hook calls `cond_resched()`. SLH-DSA signing (one report per hypertree
  layer) and Argon2id therefore let other tasks run, even on kernels
  without preemption.

`noqtis.ko` sets these hooks once, in its init, before any export can be
called. Other modules must not set them: the freestanding build keeps
them without a lock (`src/core/lock.h`), which is why `glue.c` does not
export `nqsetal`, `nqsetrng`, `nqsetprog`, `nqsetstop` or `nqsettmp`.

## Limits

- **Process context only.** Allocations use `GFP_KERNEL`, under which
  "direct reclaim may be triggered under memory pressure; the calling
  context must be allowed to sleep" [memalloc]. Under `NQKERN` every algorithm takes its working
  memory from that allocator (`NQWK`, `src/core/int.h`), and the long
  ones call `cond_resched()`. Treat every function that runs an
  algorithm or touches a key as one that may sleep: key generation,
  encapsulation, decapsulation, signing, verification, the hashes,
  HMAC and the KDFs. Do not call them under a spinlock, in interrupt
  context or with preemption disabled. The functions that never sleep
  are `nqwipe`, `nqcteq`, `nqerr`, `nqver`, `nqhlen`, `nqksize`,
  `nqssize`, `nqkname`, `nqsname`, `nqkfind` and `nqsfind`.
- **Stack.** An x86-64 thread stack is `THREAD_SIZE`, four 4 KiB pages
  [stacks]. `NQKERN` moves all large working memory to the heap, and the
  build sets `-Wframe-larger-than=1024`. CI builds with `-Werror`, so any
  frame over 1024 bytes fails the build. The depth of the call chains is
  not measured yet, so a caller deep in a stack of its own (a filesystem
  under a block driver, say) should leave a few KiB free.
- **No floating point.** The library uses only integer arithmetic. The
  kernel prohibits floating point outside `kernel_fpu_begin()` /
  `kernel_fpu_end()` sections [fpu], and its x86 flags would make any
  float a build error.
- **Concurrency.** Apart from the hooks, the algorithms keep no global
  state, so any number of tasks may call them at once. The only shared
  values are the progress counters of `src/core/rand.c`, which the hook
  ignores.
- **Not a kernel crypto API provider.** The functions are called
  directly, not registered with `crypto_register_akcipher` or `kpp`. A
  provider would be a separate glue layer. Mainline itself has had ML-DSA
  verification since Linux 7.0, for module signing [lwn].
- **No assembly.** These are the portable C implementations, with no AVX2
  or NEON. They are constant-time by construction and checked in user
  space with ctgrind, dudect and TVLA (`.github/workflows/ct.yml`)
  [dudect]. The kernel build has not been measured separately.

## Licensing

noqtis is `MIT OR Apache-2.0 WITH LLVM-exception`. In the kernel, the
MIT option is the one that matters:

- `LICENSES/preferred/MIT` lists MIT among the licences that "should be
  used" when possible [rules].
- `LICENSES/dual/Apache-2.0` says Apache-2.0 is "not GPL2 compatible" and
  may only appear dual-licensed, with OR, beside a GPL-2.0-compatible
  licence [apache]. noqtis's own SPDX expression already has that form:
  Apache-2.0 OR MIT.

`MODULE_LICENSE` is `"Dual MIT/GPL"`. The kernel accepts exactly six
strings as free software (`include/linux/license.h`,
`license_is_gpl_compatible`): "GPL", "GPL v2", "GPL and additional
rights", "Dual BSD/GPL", "Dual MIT/GPL" and "Dual MPL/GPL". There is no
string for MIT alone or for Apache-2.0. Of the six:

- license-rules.rst names "Dual MIT/GPL" as "the correct way of
  expressing that the module is dual licensed under a GPL v2 variant or
  MIT license choice" [rules]. MIT allows anyone to sublicense, so a
  recipient may take noqtis under GPL-2.0 as well, and "Dual MIT/GPL"
  describes the rights they have.
- The same document calls "GPL and additional rights" a historical
  variant not to use in new code [rules].

The string does not replace the SPDX lines in the sources. It only tells
the module loader and user-space tools that the module is free software
[rules]. Its practical effects are that the kernel is not tainted
"proprietary" and that the module may use `EXPORT_SYMBOL_GPL` symbols
[module.h]. noqtis exports its own functions with plain `EXPORT_SYMBOL`,
so modules under any licence can call them.

## Sources

- [modules] Documentation/kbuild/modules.rst, "Building External Modules":
  <https://raw.githubusercontent.com/torvalds/linux/master/Documentation/kbuild/modules.rst>
- [memalloc] Documentation/core-api/memory-allocation.rst:
  <https://raw.githubusercontent.com/torvalds/linux/master/Documentation/core-api/memory-allocation.rst>
- [stacks] Documentation/arch/x86/kernel-stacks.rst:
  <https://raw.githubusercontent.com/torvalds/linux/master/Documentation/arch/x86/kernel-stacks.rst>
- [fpu] Documentation/core-api/floating-point.rst:
  <https://raw.githubusercontent.com/torvalds/linux/master/Documentation/core-api/floating-point.rst>
- [random] drivers/char/random.c, comments of `get_random_bytes` and
  `wait_for_random_bytes`:
  <https://raw.githubusercontent.com/torvalds/linux/master/drivers/char/random.c>
- [rules] Documentation/process/license-rules.rst:
  <https://raw.githubusercontent.com/torvalds/linux/master/Documentation/process/license-rules.rst>
- [apache] LICENSES/dual/Apache-2.0:
  <https://raw.githubusercontent.com/torvalds/linux/master/LICENSES/dual/Apache-2.0>;
  LICENSES/preferred/MIT:
  <https://raw.githubusercontent.com/torvalds/linux/master/LICENSES/preferred/MIT>
- [module.h] include/linux/module.h (the comment above `MODULE_LICENSE`)
  and include/linux/license.h, as installed with the kernel headers.
- [lwn] D. Howells, "x509, pkcs7, crypto: Add ML-DSA and RSASSA-PSS
  signing" (patch set v14, 21 January 2026), on LWN:
  <https://lwn.net/Articles/1055529/>
- [dudect] O. Reparaz, J. Balasch, I. Verbauwhede, "Dude, is my code
  constant time?", DATE 2017; Cryptology ePrint Archive 2016/1123:
  <https://eprint.iacr.org/2016/1123>
- M. J. Kannwischer, J. Rijneveld, P. Schwabe, K. Stoffelen, "pqm4:
  Testing and Benchmarking NIST PQC on ARM Cortex-M4", Cryptology ePrint
  Archive 2019/844: <https://eprint.iacr.org/2019/844>. It covers the
  same algorithms in another memory-constrained setting, without an
  operating system.
