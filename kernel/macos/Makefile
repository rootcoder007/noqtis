# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# nqmac.kext, noqtis's NQKERN library as a macOS kernel extension, for
# arm64e and x86_64, from the Kernel.framework headers of the SDK.
#   make         b/nqmac.kext, signed ad hoc
#   make check   plist, signature, both slices (kext bundles exporting
#                kmod_info), every import of each slice in kpi.txt and
#                resolved by this Mac's kernel (kpicheck.sh); vmtest.sh's
#                exit statuses with stubs (vmcheck.sh)
#   make tmac    the same glue in user space (b/tmac): runs the known answers
# The sources are the ones CMake builds with -DNQKERN=ON, read from its
# compile_commands.json, so this file never lists them. GNU make (macOS's
# make is GNU make 3.81).

TOP   := ../..
B     ?= b
FRAME ?= 1024
VER   := $(shell sed -n '/^project/s/.*VERSION \([0-9.]*\).*/\1/p' $(TOP)/CMakeLists.txt)
SDK    = $(shell xcrun --sdk macosx --show-sdk-path)
KCC    = xcrun --sdk macosx clang
HCC   ?= cc
HFL   ?= -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all

W := -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wstrict-prototypes \
     -Wcast-qual -Wvla -Wmissing-prototypes -Werror
NQ := -std=c11 -DNQFREE -DNQKERN -DNQBUILD -DNQMVER='"$(VER)"' \
      -I$(TOP)/include -I$(TOP)/src -fvisibility=hidden $(W)
# -mkernel: no builtins and no red zone; common symbols stay on; no
# implicit floating point on x86_64 only: arm64e keeps NEON and FP, which
# the compiler may use for portable C, as xnu's own arm64 build does
# (makedefs/MakeInc.def). Kernel headers first, then the compiler's own
# (stddef.h, stdint.h).
# libkern exports __stack_chk_fail and __stack_chk_guard, so the stack
# protector stays on.
KCF = $(NQ) -O2 -mkernel -ffreestanding -nostdinc -mmacosx-version-min=11.0 \
      -isysroot $(SDK) \
      -isystem $(SDK)/System/Library/Frameworks/Kernel.framework/Headers \
      -isystem $(shell $(KCC) -print-resource-dir)/include \
      -DKERNEL -fstack-protector-strong -Wframe-larger-than=$(FRAME)
# the compiler runtime for kexts is clang's (libclang_rt.cc_kext.a); the
# SDK no longer has libcc_kext.a
KLF = -nostdlib -Xlinker -kext -lkmod \
      $(shell $(KCC) -print-resource-dir)/lib/darwin/libclang_rt.cc_kext.a
KA := $(if $(filter arm64,$(shell uname -m)),arm64e,x86_64)
# the slices kmutil resolves here: an Apple silicon Mac has kernel
# collections for both, an Intel one for x86_64 alone
KMA := $(if $(filter arm64,$(shell uname -m)),arm64e x86_64,x86_64)

all: $(B)/nqmac.kext

$(B)/src.txt: $(TOP)/CMakeLists.txt
	cmake -S $(TOP) -B $(B)/cm -DNQKERN=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null
	sed -n 's/^ *"file": "\(.*\)",*$$/\1/p' $(B)/cm/compile_commands.json | sort -u > $@
	test -s $@

$(B)/nq.%: $(B)/src.txt nqmac.c
	$(KCC) -arch $* $(KCF) $$(cat $(B)/src.txt) nqmac.c $(KLF) -o $@

$(B)/nqmac.kext: $(B)/nq.arm64e $(B)/nq.x86_64 Info.plist
	rm -rf $@
	mkdir -p $@/Contents/MacOS
	lipo -create $(B)/nq.arm64e $(B)/nq.x86_64 -output $@/Contents/MacOS/nqmac
	sed 's/@VER@/$(VER)/g' Info.plist > $@/Contents/Info.plist
	codesign -s - -f $@

check: $(B)/nqmac.kext
	plutil -lint $</Contents/Info.plist
	test "$$(plutil -extract CFBundlePackageType raw $</Contents/Info.plist)" = KEXT
	test "$$(plutil -extract CFBundleExecutable raw $</Contents/Info.plist)" = nqmac
	test "$$(plutil -extract CFBundleIdentifier raw $</Contents/Info.plist)" = dev.noqtis.nqmac
	lipo $</Contents/MacOS/nqmac -verify_arch arm64e x86_64
	for a in arm64e x86_64; do \
	  otool -hv -arch $$a $</Contents/MacOS/nqmac | grep -q ' KEXTBUNDLE ' && \
	  nm -arch $$a -g $</Contents/MacOS/nqmac | grep -q ' _kmod_info$$' || exit 1; \
	done
	codesign --verify --strict -v $<
	codesign -d --verbose=2 $< 2>&1 | grep -q 'Info.plist entries='
	sh kpicheck.sh $< $(KMA)
	sh vmcheck.sh
	kmutil libraries -a $(KA) -p $$(cd $< && pwd -P) --xml
	-kmutil print-diagnostics -a $(KA) -p $$(cd $< && pwd -P)

$(B)/tmac: $(B)/src.txt nqmac.c
	$(HCC) $(NQ) $(HFL) $$(cat $(B)/src.txt) nqmac.c -o $@

tmac: $(B)/tmac
	$(B)/tmac

clean:
	rm -rf $(B)

.PHONY: all check tmac clean
