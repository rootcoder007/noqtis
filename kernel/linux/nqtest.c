/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* nqtest.ko: known answers from tests/vectors (kat.h, written by
 * mkkat.py), run through noqtis.ko's exports at load: ML-KEM, ML-DSA and
 * SLH-DSA (the fast sets) key generation, deterministic ML-DSA, SLH-DSA
 * and Ed25519 signatures, and X-Wing (ML-KEM-768 with X25519); then the
 * crypto API drivers of noqtis.ko: X25519 and X448 known answers (kpp)
 * and, on kernel 6.13 and later, a sign and verify of each signature
 * (sig). It prints
 * a line per answer and "nqtest: all N known answers passed", and does
 * not load when one fails. */
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <crypto/kpp.h>
#include "noqtis.h"

struct nqkg {
	int alg;
	const char *name;
	const u8 *seed;
	size_t sl;
	u8 pk[32], sk[32]; /* SHA3-256 of each */
};

struct nqsg {
	int alg;
	const char *name;
	int kgd; /* sk is the seed of nqskgd */
	const u8 *sk;
	size_t skl;
	const u8 *m;
	size_t ml;
	const u8 *cx;
	size_t cl;
	u8 sig[32];
};

struct nqxw {
	const u8 *sk;
	size_t skl;
	const u8 *es;
	size_t esl;
	u8 pk[32], ct[32], ss[32];
};

struct nqxk {
	const char *cra;
	int tc; /* the Wycheproof test number */
	unsigned int n;
	const u8 *sk, *pk, *ss;
	int zero; /* the shared secret is zero: refused */
};

#include "kat.h"

static int run, bad;

/* SHA3-256 of b against want */
static int same(const u8 *b, size_t n, const u8 *want)
{
	u8 h[32];

	return nqhash(NQS3256, b, n, h, sizeof h) == NQOK &&
	       nqcteq(h, want, sizeof h);
}

static void tell(const char *what, const char *name, int ok)
{
	run++;
	if (!ok)
		bad++;
	pr_info("nqtest: %s %s: %s\n", what, name, ok ? "pass" : "FAIL");
}

static void kemkg(const struct nqkg *t)
{
	nqksz z;
	u8 *pk = NULL, *sk = NULL;
	int ok = nqksize(t->alg, &z) == NQOK;

	if (ok) {
		pk = kvmalloc(z.pk, GFP_KERNEL);
		sk = kvmalloc(z.sk, GFP_KERNEL);
	}
	ok = ok && pk && sk &&
	     nqkkgd(t->alg, t->seed, t->sl, pk, z.pk, sk, z.sk) == NQOK &&
	     same(pk, z.pk, t->pk) && same(sk, z.sk, t->sk);
	tell("keyGen", t->name, ok);
	kvfree(pk);
	kvfree(sk);
}

static void sigkg(const struct nqkg *t)
{
	nqssz z;
	u8 *pk = NULL, *sk = NULL;
	int ok = nqssize(t->alg, &z) == NQOK;

	if (ok) {
		pk = kvmalloc(z.pk, GFP_KERNEL);
		sk = kvmalloc(z.sk, GFP_KERNEL);
	}
	ok = ok && pk && sk &&
	     nqskgd(t->alg, t->seed, t->sl, pk, z.pk, sk, z.sk) == NQOK &&
	     same(pk, z.pk, t->pk) && same(sk, z.sk, t->sk);
	tell("keyGen", t->name, ok);
	kvfree(pk);
	kvfree(sk);
}

/* rnd all zero: the deterministic variant (n bytes for SLH-DSA, 32 for
 * ML-DSA, none for Ed25519) */
static size_t rndlen(int alg)
{
	switch (alg) {
	case NQED25519:
		return 0;
	case NQSLH128F:
	case NQSLHK128F:
		return 16;
	default:
		return 32;
	}
}

static void sign(const struct nqsg *t)
{
	static const u8 zero[32];
	nqssz z;
	u8 *pk = NULL, *sk = NULL, *sig = NULL;
	const u8 *key = t->sk;
	size_t kl = t->skl, rl = rndlen(t->alg), out = 0;
	int ok = nqssize(t->alg, &z) == NQOK;

	if (ok) {
		pk = kvmalloc(z.pk, GFP_KERNEL);
		sk = kvmalloc(z.sk, GFP_KERNEL);
		sig = kvmalloc(z.sig, GFP_KERNEL);
	}
	ok = ok && pk && sk && sig;
	if (ok && t->kgd) {
		ok = nqskgd(t->alg, t->sk, t->skl, pk, z.pk, sk, z.sk) == NQOK;
		key = sk;
		kl = z.sk;
	}
	ok = ok && nqsignd(t->alg, key, kl, t->m, t->ml, t->cx, t->cl, 0,
			   rl ? zero : NULL, rl, sig, z.sig, &out) == NQOK &&
	     same(sig, out, t->sig);
	/* and it verifies, where the public key is at hand */
	if (ok && t->kgd)
		ok = nqvrfy(t->alg, pk, z.pk, t->m, t->ml, t->cx, t->cl, 0,
			    sig, out) == NQOK;
	tell("sigGen", t->name, ok);
	kvfree(pk);
	kvfree(sk);
	kvfree(sig);
}

static void xwing(const struct nqxw *t)
{
	nqksz z;
	u8 *pk = NULL, *sk = NULL, *ct = NULL, ss[32], ss2[32];
	int ok = nqksize(NQXWING, &z) == NQOK && z.ss == sizeof ss;

	if (ok) {
		pk = kvmalloc(z.pk, GFP_KERNEL);
		sk = kvmalloc(z.sk, GFP_KERNEL);
		ct = kvmalloc(z.ct, GFP_KERNEL);
	}
	ok = ok && pk && sk && ct &&
	     nqkkgd(NQXWING, t->sk, t->skl, pk, z.pk, sk, z.sk) == NQOK &&
	     same(pk, z.pk, t->pk) &&
	     nqencd(NQXWING, pk, z.pk, t->es, t->esl, ct, z.ct, ss,
		    sizeof ss) == NQOK &&
	     same(ct, z.ct, t->ct) && same(ss, sizeof ss, t->ss) &&
	     nqdec(NQXWING, sk, z.sk, ct, z.ct, ss2, sizeof ss2) == NQOK &&
	     nqcteq(ss, ss2, sizeof ss);
	tell("X-Wing", "ML-KEM-768+X25519", ok);
	kvfree(pk);
	kvfree(sk);
	kvfree(ct);
}

/* the shared secret of t through the kpp driver: equal to the answer, or
 * refused when it is zero */
static void xkpp(const struct nqxk *t)
{
	char drv[32], what[48];
	struct crypto_kpp *tfm;
	struct kpp_request *req = NULL;
	struct scatterlist src, dst;
	DECLARE_CRYPTO_WAIT(wait);
	u8 *pk = NULL, *ss = NULL;
	int rc, ok = 0;

	snprintf(drv, sizeof drv, "%s-noqtis", t->cra);
	snprintf(what, sizeof what, "%s tcId %d", t->cra, t->tc);
	tfm = crypto_alloc_kpp(drv, 0, 0);
	if (IS_ERR(tfm)) {
		tell("kpp", what, 0);
		return;
	}
	pk = kmemdup(t->pk, t->n, GFP_KERNEL);
	ss = kzalloc(t->n, GFP_KERNEL);
	req = kpp_request_alloc(tfm, GFP_KERNEL);
	if (pk && ss && req && !crypto_kpp_set_secret(tfm, t->sk, t->n)) {
		sg_init_one(&src, pk, t->n);
		sg_init_one(&dst, ss, t->n);
		kpp_request_set_input(req, &src, t->n);
		kpp_request_set_output(req, &dst, t->n);
		kpp_request_set_callback(req, 0, crypto_req_done, &wait);
		rc = crypto_wait_req(crypto_kpp_compute_shared_secret(req),
				     &wait);
		ok = t->zero ? rc == -EINVAL :
			       !rc && !memcmp(ss, t->ss, t->n);
	}
	tell("kpp", what, ok);
	kpp_request_free(req);
	kfree(pk);
	kfree_sensitive(ss);
	crypto_free_kpp(tfm);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <crypto/sig.h>

/* a fresh key, signed through the sig driver; the signature verifies
 * through it and through nqvrfy, and fails with one bit changed */
static void xsig(int alg, const char *drv)
{
	static const u8 msg[] = "noqtis.ko through crypto_alloc_sig";
	struct crypto_sig *tfm;
	nqssz z;
	u8 *pk = NULL, *sk = NULL, *sig = NULL;
	int n = 0, ok = 0;

	tfm = crypto_alloc_sig(drv, 0, 0);
	if (IS_ERR(tfm)) {
		tell("sig", drv, 0);
		return;
	}
	if (nqssize(alg, &z) == NQOK) {
		pk = kvmalloc(z.pk, GFP_KERNEL);
		sk = kvmalloc(z.sk, GFP_KERNEL);
		sig = kvmalloc(z.sig, GFP_KERNEL);
	}
	if (pk && sk && sig && nqskg(alg, pk, z.pk, sk, z.sk) == NQOK &&
	    !crypto_sig_set_privkey(tfm, sk, z.sk) &&
	    !crypto_sig_set_pubkey(tfm, pk, z.pk) &&
	    crypto_sig_keysize(tfm) == z.pk &&
	    crypto_sig_maxsize(tfm) == z.sig) {
		n = crypto_sig_sign(tfm, msg, sizeof msg, sig, z.sig);
		ok = n > 0 &&
		     !crypto_sig_verify(tfm, sig, n, msg, sizeof msg) &&
		     nqvrfy(alg, pk, z.pk, msg, sizeof msg, NULL, 0, 0, sig,
			    n) == NQOK;
		if (ok) {
			sig[n / 2] ^= 1;
			ok = crypto_sig_verify(tfm, sig, n, msg, sizeof msg) ==
			     -EBADMSG;
		}
	}
	tell("sig", drv, ok);
	if (sk)
		nqwipe(sk, z.sk);
	kvfree(pk);
	kvfree(sk);
	kvfree(sig);
	crypto_free_sig(tfm);
}

static void xsigs(void)
{
	/* one of each family; the slow SLH-DSA sets ("s") are left to
	 * tests/, as the known answers above leave them */
	xsig(NQMLDSA44, "mldsa44-noqtis");
	xsig(NQMLDSA65, "mldsa65-noqtis");
	xsig(NQMLDSA87, "mldsa87-noqtis");
	xsig(NQSLH128F, "slhdsa-sha2-128f-noqtis");
	xsig(NQSLHK128F, "slhdsa-shake-128f-noqtis");
	xsig(NQED25519, "ed25519-noqtis");
}
#else
static void xsigs(void)
{
}
#endif

static int __init nqtinit(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(kkg); i++)
		kemkg(&kkg[i]);
	for (i = 0; i < ARRAY_SIZE(skg); i++)
		sigkg(&skg[i]);
	for (i = 0; i < ARRAY_SIZE(sgen); i++)
		sign(&sgen[i]);
	for (i = 0; i < ARRAY_SIZE(xw); i++)
		xwing(&xw[i]);
	for (i = 0; i < ARRAY_SIZE(xk); i++)
		xkpp(&xk[i]);
	xsigs();
	if (bad) {
		pr_err("nqtest: %d of %d known answers failed\n", bad, run);
		return -EINVAL;
	}
	pr_info("nqtest: all %d known answers passed\n", run);
	return 0;
}

static void __exit nqtexit(void)
{
}

module_init(nqtinit);
module_exit(nqtexit);
MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("noqtis known-answer tests");
MODULE_AUTHOR("Vansh Singh Ruhela (rootcoder007)");
