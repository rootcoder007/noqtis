/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The kernel crypto API's view of noqtis.ko: the signatures as "sig"
 * algorithms (ML-DSA, SLH-DSA, Ed25519; kernel 6.13 and later, where the
 * type exists) and X25519 and X448 as "kpp" algorithms, so that kernel
 * code reaches them through crypto_alloc_sig() and crypto_alloc_kpp()
 * like any other driver. The KEMs (ML-KEM, HQC, FrodoKEM, X-Wing) have
 * no crypto API type to register under and stay plain exports
 * (README.md, The crypto API).
 *
 * Every driver name ends in "-noqtis" and the priority is below the
 * kernel's own drivers (its ML-DSA is 5000), so where the kernel has an
 * algorithm itself its driver is the one crypto_alloc_*() picks; a
 * caller asks for "mldsa65-noqtis" to get this one. */
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/string.h>
#include <linux/version.h>
#include <crypto/algapi.h>
#include <crypto/internal/kpp.h>
#include "noqtis.h"
#include "xdh/xdh.h"
#include "kapi.h"

#define NQPRIO 100

/* noqtis's codes as the kernel's; a signature that does not verify is
 * -EBADMSG, as the kernel's own sig drivers answer */
static int nqerrno(int rc)
{
	switch (rc) {
	case NQOK:
		return 0;
	case NQEVRFY:
		return -EBADMSG;
	case NQEBUF:
		return -EOVERFLOW;
	case NQEMEM:
		return -ENOMEM;
	case NQENOSUP:
		return -EOPNOTSUPP;
	default:
		return -EINVAL;
	}
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <crypto/internal/sig.h>

/* the algorithm behind a sig_alg, found from the tfm through its
 * wrapper */
struct nqsigw {
	struct sig_alg a;
	nqsalg alg;
};

/* the keys are copies, wiped before they are freed */
struct nqsctx {
	nqsalg alg;
	nqssz z;
	size_t xl; /* the length of the secret-key container */
	u8 *pk, *sk;
	size_t skl;
};

static void nqdrop(u8 **p, size_t n)
{
	if (*p) {
		nqwipe(*p, n);
		kvfree(*p);
		*p = NULL;
	}
}

static int nqsinit(struct crypto_sig *tfm)
{
	struct nqsctx *c = crypto_sig_ctx(tfm);
	struct nqsigw *w = container_of(crypto_sig_alg(tfm), struct nqsigw, a);

	memset(c, 0, sizeof(*c));
	c->alg = w->alg;
	if (nqssize(c->alg, &c->z) != NQOK || nqsxsz(c->alg, &c->xl) != NQOK)
		return -EINVAL;
	return 0;
}

static void nqsexit(struct crypto_sig *tfm)
{
	struct nqsctx *c = crypto_sig_ctx(tfm);

	nqdrop(&c->pk, c->z.pk);
	nqdrop(&c->sk, c->skl);
}

static int nqsetpub(struct crypto_sig *tfm, const void *key,
		    unsigned int len)
{
	struct nqsctx *c = crypto_sig_ctx(tfm);
	u8 *p;

	if (len != c->z.pk)
		return -EINVAL;
	p = kvmalloc(len, GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	memcpy(p, key, len);
	nqdrop(&c->pk, c->z.pk);
	c->pk = p;
	return 0;
}

/* the secret key as the standard writes it, or noqtis's container of it
 * (nqsxmk), which nqsign checks again after signing; signing needs no
 * public key, so none is derived here */
static int nqsetpriv(struct crypto_sig *tfm, const void *key,
		     unsigned int len)
{
	struct nqsctx *c = crypto_sig_ctx(tfm);
	u8 *p;

	if (len != c->z.sk && len != c->xl)
		return -EINVAL;
	p = kvmalloc(len, GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	memcpy(p, key, len);
	nqdrop(&c->sk, c->skl);
	c->sk = p;
	c->skl = len;
	return 0;
}

/* pure signing with an empty context, as the kernel's ML-DSA verifies;
 * the signature's length on success */
static int nqssign(struct crypto_sig *tfm, const void *msg, unsigned int ml,
		   void *sig, unsigned int sl)
{
	struct nqsctx *c = crypto_sig_ctx(tfm);
	size_t out = 0;
	int rc;

	if (!c->sk)
		return -EINVAL;
	if (sl < c->z.sig)
		return -EOVERFLOW;
	rc = nqsign(c->alg, c->sk, c->skl, msg, ml, NULL, 0, 0, sig, sl, &out);
	return rc == NQOK ? (int)out : nqerrno(rc);
}

static int nqsverify(struct crypto_sig *tfm, const void *sig,
		     unsigned int sl, const void *msg, unsigned int ml)
{
	struct nqsctx *c = crypto_sig_ctx(tfm);

	if (!c->pk)
		return -EINVAL;
	return nqerrno(nqvrfy(c->alg, c->pk, c->z.pk, msg, ml, NULL, 0, 0,
			      sig, sl));
}

static unsigned int nqskeysz(struct crypto_sig *tfm)
{
	return ((struct nqsctx *)crypto_sig_ctx(tfm))->z.pk;
}

static unsigned int nqsmaxsz(struct crypto_sig *tfm)
{
	return ((struct nqsctx *)crypto_sig_ctx(tfm))->z.sig;
}

#define NQSIG(cra, id)                                                    \
	{                                                                 \
		.a = {                                                    \
			.sign = nqssign,                                  \
			.verify = nqsverify,                              \
			.set_pub_key = nqsetpub,                          \
			.set_priv_key = nqsetpriv,                        \
			.key_size = nqskeysz,                             \
			.max_size = nqsmaxsz,                             \
			.init = nqsinit,                                  \
			.exit = nqsexit,                                  \
			.base.cra_name = cra,                             \
			.base.cra_driver_name = cra "-noqtis",            \
			.base.cra_priority = NQPRIO,                      \
			.base.cra_module = THIS_MODULE,                   \
			.base.cra_ctxsize = sizeof(struct nqsctx),        \
		},                                                        \
		.alg = id,                                                \
	}

static struct nqsigw nqsigs[] = {
	NQSIG("mldsa44", NQMLDSA44),
	NQSIG("mldsa65", NQMLDSA65),
	NQSIG("mldsa87", NQMLDSA87),
	NQSIG("slhdsa-sha2-128s", NQSLH128S),
	NQSIG("slhdsa-sha2-128f", NQSLH128F),
	NQSIG("slhdsa-sha2-192s", NQSLH192S),
	NQSIG("slhdsa-sha2-192f", NQSLH192F),
	NQSIG("slhdsa-sha2-256s", NQSLH256S),
	NQSIG("slhdsa-sha2-256f", NQSLH256F),
	NQSIG("slhdsa-shake-128s", NQSLHK128S),
	NQSIG("slhdsa-shake-128f", NQSLHK128F),
	NQSIG("slhdsa-shake-192s", NQSLHK192S),
	NQSIG("slhdsa-shake-192f", NQSLHK192F),
	NQSIG("slhdsa-shake-256s", NQSLHK256S),
	NQSIG("slhdsa-shake-256f", NQSLHK256F),
	NQSIG("ed25519", NQED25519),
};

static int nqsigreg(void)
{
	size_t i;
	int rc;

	for (i = 0; i < ARRAY_SIZE(nqsigs); i++) {
		rc = crypto_register_sig(&nqsigs[i].a);
		if (rc) {
			while (i--)
				crypto_unregister_sig(&nqsigs[i].a);
			return rc;
		}
	}
	return 0;
}

static void nqsigunreg(void)
{
	size_t i = ARRAY_SIZE(nqsigs);

	while (i--)
		crypto_unregister_sig(&nqsigs[i].a);
}
#else
/* before 6.13 the kernel has no sig type to register under */
static int nqsigreg(void)
{
	return 0;
}

static void nqsigunreg(void)
{
}
#endif

/* X25519 and X448 (RFC 7748) as the kernel's former curve25519 driver
 * offered them: set_secret takes the raw private key (none: a random
 * one); a request without src gives the public key, one with the peer's
 * public key in src the shared secret, of which at most dst_len bytes
 * are written. Unlike that driver, an all-zero shared secret (a peer key
 * of small order) is refused, as RFC 7748 section 6 allows and TLS 1.3
 * requires. */
struct nqxdh {
	struct kpp_alg a;
	unsigned int n; /* NQX25519 or NQX448 bytes */
	int (*mul)(uint8_t *out, const uint8_t *k, const uint8_t *u);
	int (*base)(uint8_t *pk, const uint8_t *sk);
};

struct nqxctx {
	u8 sk[NQX448];
};

static const struct nqxdh *nqxof(struct crypto_kpp *tfm)
{
	return container_of(crypto_kpp_alg(tfm), struct nqxdh, a);
}

static int nqxset(struct crypto_kpp *tfm, const void *buf, unsigned int len)
{
	static const u8 zero[NQX448];
	struct nqxctx *c = kpp_tfm_ctx(tfm);
	unsigned int n = nqxof(tfm)->n;

	if (!len) {
		get_random_bytes(c->sk, n);
		return 0;
	}
	if (len != n || !crypto_memneq(buf, zero, n))
		return -EINVAL;
	memcpy(c->sk, buf, n);
	return 0;
}

static int nqxcompute(struct kpp_request *req)
{
	struct crypto_kpp *tfm = crypto_kpp_reqtfm(req);
	const struct nqxdh *x = nqxof(tfm);
	const struct nqxctx *c = kpp_tfm_ctx(tfm);
	u8 peer[NQX448], out[NQX448];
	unsigned int n = x->n, k;
	int rc;

	if (req->src) {
		if (req->src_len != n ||
		    sg_copy_to_buffer(req->src, sg_nents_for_len(req->src, n),
				      peer, n) != n)
			return -EINVAL;
		rc = x->mul(out, c->sk, peer);
	} else {
		rc = x->base(out, c->sk);
	}
	if (rc != NQOK) {
		memzero_explicit(out, sizeof(out));
		return -EINVAL;
	}
	k = min(n, req->dst_len);
	rc = sg_copy_from_buffer(req->dst, sg_nents_for_len(req->dst, k), out,
				 k) == k ? 0 : -EINVAL;
	memzero_explicit(out, sizeof(out));
	return rc;
}

static unsigned int nqxmax(struct crypto_kpp *tfm)
{
	return nqxof(tfm)->n;
}

static void nqxexit(struct crypto_kpp *tfm)
{
	memzero_explicit(kpp_tfm_ctx(tfm), sizeof(struct nqxctx));
}

#define NQXDH(cra, bytes, m, b)                                          \
	{                                                                \
		.a = {                                                   \
			.set_secret = nqxset,                            \
			.generate_public_key = nqxcompute,               \
			.compute_shared_secret = nqxcompute,             \
			.max_size = nqxmax,                              \
			.exit = nqxexit,                                 \
			.base.cra_name = cra,                            \
			.base.cra_driver_name = cra "-noqtis",           \
			.base.cra_priority = NQPRIO,                     \
			.base.cra_module = THIS_MODULE,                  \
			.base.cra_ctxsize = sizeof(struct nqxctx),       \
		},                                                       \
		.n = bytes, .mul = m, .base = b,                         \
	}

static struct nqxdh nqxdhs[] = {
	NQXDH("curve25519", NQX25519, nqx25519, nqx25519b),
	NQXDH("curve448", NQX448, nqx448, nqx448b),
};

int nqkreg(void)
{
	size_t i;
	int rc;

	for (i = 0; i < ARRAY_SIZE(nqxdhs); i++) {
		rc = crypto_register_kpp(&nqxdhs[i].a);
		if (rc)
			goto undo;
	}
	rc = nqsigreg();
	if (!rc)
		return 0;
undo:
	while (i--)
		crypto_unregister_kpp(&nqxdhs[i].a);
	return rc;
}

void nqkunreg(void)
{
	size_t i = ARRAY_SIZE(nqxdhs);

	nqsigunreg();
	while (i--)
		crypto_unregister_kpp(&nqxdhs[i].a);
}
