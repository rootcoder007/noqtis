/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis.ko: the library's allocator and random source are the kernel's;
 * the self-test runs at load, and the module refuses to load when it
 * fails. Every exported function may sleep (README.md). */
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/sched.h>
#include "noqtis.h"
#include "kapi.h"

/* noqtis wipes memory before it frees it (core.c, nqfree), so plain
 * kvfree; kvmalloc falls back to vmalloc for the large working areas */
static void *kmal(size_t n, void *user)
{
	return kvmalloc(n, GFP_KERNEL);
}

static void kfre(void *p, size_t n, void *user)
{
	kvfree(p);
}

static int krng(uint8_t *buf, size_t n, void *user)
{
	get_random_bytes(buf, n);
	return 0;
}

/* the progress of the long calls (SLH-DSA signing, Argon2id) is where
 * they let other tasks run */
static void kprog(int stage, uint64_t done, uint64_t total, void *user)
{
	cond_resched();
}

static int __init nqkinit(void)
{
	int rc = wait_for_random_bytes();

	if (rc)
		return rc;
	/* set once, before any export can be called: the freestanding
	 * build keeps the hooks without a lock */
	nqsetal(kmal, kfre, NULL);
	nqsetrng(krng, NULL);
	nqsetprog(kprog, NULL);
	rc = nqselftest();
	if (rc != NQOK) {
		pr_err("noqtis: self-test failed: %s\n", nqerr(rc));
		return -EINVAL;
	}
	pr_info("noqtis %s: self-test passed\n", nqver());
	/* only after the self-test: a registered algorithm can be used at
	 * once */
	rc = nqkreg();
	if (rc)
		pr_err("noqtis: crypto API registration failed: %d\n", rc);
	return rc;
}

static void __exit nqkexit(void)
{
	nqkunreg();
}

module_init(nqkinit);
module_exit(nqkexit);

/* the public functions of the freestanding build; not the hooks
 * (nqsetal, nqsetrng, nqsetprog, nqsetstop, nqsettmp), which this
 * module owns, nor the progress bar, which has no terminal here */
EXPORT_SYMBOL(nqa2id);
EXPORT_SYMBOL(nqb2b);
EXPORT_SYMBOL(nqcteq);
EXPORT_SYMBOL(nqdec);
EXPORT_SYMBOL(nqenc);
EXPORT_SYMBOL(nqencd);
EXPORT_SYMBOL(nqerr);
EXPORT_SYMBOL(nqhash);
EXPORT_SYMBOL(nqhfin);
EXPORT_SYMBOL(nqhini);
EXPORT_SYMBOL(nqhlen);
EXPORT_SYMBOL(nqhmac);
EXPORT_SYMBOL(nqhupd);
EXPORT_SYMBOL(nqkfind);
EXPORT_SYMBOL(nqkkg);
EXPORT_SYMBOL(nqkkgd);
EXPORT_SYMBOL(nqkname);
EXPORT_SYMBOL(nqksize);
EXPORT_SYMBOL(nqkt);
EXPORT_SYMBOL(nqktfin);
EXPORT_SYMBOL(nqktini);
EXPORT_SYMBOL(nqktupd);
EXPORT_SYMBOL(nqpbkdf2);
EXPORT_SYMBOL(nqrand);
EXPORT_SYMBOL(nqselftest);
EXPORT_SYMBOL(nqsfin);
EXPORT_SYMBOL(nqsfind);
EXPORT_SYMBOL(nqsign);
EXPORT_SYMBOL(nqsignd);
EXPORT_SYMBOL(nqsignmu);
EXPORT_SYMBOL(nqsini);
EXPORT_SYMBOL(nqskg);
EXPORT_SYMBOL(nqskgd);
EXPORT_SYMBOL(nqsmu);
EXPORT_SYMBOL(nqsname);
EXPORT_SYMBOL(nqssize);
EXPORT_SYMBOL(nqsupd);
EXPORT_SYMBOL(nqsxchk);
EXPORT_SYMBOL(nqsxmk);
EXPORT_SYMBOL(nqsxsz);
EXPORT_SYMBOL(nqver);
EXPORT_SYMBOL(nqvfin);
EXPORT_SYMBOL(nqvini);
EXPORT_SYMBOL(nqvrfy);
EXPORT_SYMBOL(nqvrfymu);
EXPORT_SYMBOL(nqwipe);

/* noqtis is MIT OR Apache-2.0 WITH LLVM-exception; the kernel takes the
 * MIT option, which it lists as "Dual MIT/GPL" (README.md, Licensing) */
MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("noqtis post-quantum algorithms: ML-KEM, ML-DSA, SLH-DSA, HQC, FrodoKEM; ML-DSA, SLH-DSA, Ed25519, X25519 and X448 in the crypto API");
MODULE_AUTHOR("Vansh Singh Ruhela (rootcoder007)");
