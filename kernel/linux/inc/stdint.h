/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
#ifndef NQK_STDINT_H
#define NQK_STDINT_H
#include <linux/types.h>
#include <linux/limits.h>
/* the library tests SIZE_MAX in #if, where the kernel's (~(size_t)0)
 * does not evaluate */
#undef SIZE_MAX
#define SIZE_MAX __SIZE_MAX__
#ifndef UINT64_MAX
#define UINT64_MAX U64_MAX
#endif
#endif
