/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* cryptofuzz module for noqtis.
 *
 * What is here is what both sides can answer through this cryptofuzz
 * revision's operation set: the hashes (SHA-2 including the truncated
 * variants, SHA-3, BLAKE2b-512), HMAC on the same, and PBKDF2 on that
 * HMAC. A differential test of these is worth having because they are
 * the primitives every other operation is built on, and because the
 * comparison runs over inputs no vector set contains: arbitrary lengths,
 * messages split into arbitrary pieces, keys of every length.
 *
 * What is not here: ML-KEM, ML-DSA and SLH-DSA. This revision of
 * cryptofuzz has no key-encapsulation, key-generation or signature
 * operation at all -- its operation list stops at the pre-quantum
 * primitives -- so a module cannot express a KEM comparison, and adding
 * one would mean changing the operation set, the driver, the executor
 * and the generated repository, not adding a module. The differential
 * test for those algorithms is tests/ossl/xossl.c, which compares keys,
 * ciphertexts and signatures byte for byte with OpenSSL 3.5.
 *
 * SHAKE is left out on purpose: OpenSSL's EVP_DigestFinal_ex on an
 * extendable-output function reports a length of zero, so the OpenSSL
 * module returns an empty digest and the comparison would fail on the
 * output length rather than on the output. (noqtis's SHAKE is exercised
 * against OpenSSL by tests/ossl/xossl.c, through DigestFinalXOF.)
 */

#include "module.h"
#include <cryptofuzz/util.h>
#include <cryptofuzz/repository.h>
#include <fuzzing/datasource/id.hpp>
#include <noqtis.h>
#include <cstdint>
#include <map>
#include <vector>

namespace cryptofuzz {
namespace module {

namespace noqtis_detail {

    struct hash {
        nqhalg alg;
        size_t outlen;
    };

    /* The digests nqhash knows, with the length each one gives. BLAKE2b
     * is not an nqhalg: it has its own entry point, and is marked here by
     * an outlen and an alg of zero. */
    const std::map<uint64_t, hash>& Hashes(void) {
        static const std::map<uint64_t, hash> LUT = {
            { CF_DIGEST("SHA224"),      { NQS224,     28 } },
            { CF_DIGEST("SHA256"),      { NQS256,     32 } },
            { CF_DIGEST("SHA384"),      { NQS384,     48 } },
            { CF_DIGEST("SHA512"),      { NQS512,     64 } },
            { CF_DIGEST("SHA512-224"),  { NQS512T224, 28 } },
            { CF_DIGEST("SHA512-256"),  { NQS512T256, 32 } },
            { CF_DIGEST("SHA3-224"),    { NQS3224,    28 } },
            { CF_DIGEST("SHA3-256"),    { NQS3256,    32 } },
            { CF_DIGEST("SHA3-384"),    { NQS3384,    48 } },
            { CF_DIGEST("SHA3-512"),    { NQS3512,    64 } },
            { CF_DIGEST("BLAKE2B512"),  { (nqhalg)0,  64 } },
        };
        return LUT;
    }

    bool Lookup(const uint64_t digestType, hash* h) {
        const auto it = Hashes().find(digestType);
        if ( it == Hashes().end() ) {
            return false;
        }
        *h = it->second;
        return true;
    }

    /* HMAC is one-shot in noqtis: the parts are put back together first.
     * A message larger than this is left to the other modules. */
    constexpr size_t maxHMACInput = 1 << 20;

} /* namespace noqtis_detail */

Noqtis::Noqtis(void) :
    Module("noqtis")
{
}

std::optional<component::Digest> Noqtis::OpDigest(operation::Digest& op) {
    std::optional<component::Digest> ret = std::nullopt;
    Datasource ds(op.modifier.GetPtr(), op.modifier.GetSize());
    noqtis_detail::hash h;
    uint8_t out[64];

    CF_CHECK_TRUE(noqtis_detail::Lookup(op.digestType.Get(), &h));

    if ( h.alg == (nqhalg)0 ) {
        /* BLAKE2b-512 without a key */
        const auto in = op.cleartext.Get();
        CF_CHECK_EQ(nqb2b(nullptr, 0, in.data(), in.size(), out, h.outlen), NQOK);
    } else {
        nqhctx ctx;
        const util::Multipart parts = util::ToParts(ds, op.cleartext);

        CF_CHECK_EQ(nqhini(&ctx, h.alg), NQOK);
        for (const auto& part : parts) {
            CF_CHECK_EQ(nqhupd(&ctx, part.first, part.second), NQOK);
        }
        CF_CHECK_EQ(nqhfin(&ctx, out, h.outlen), NQOK);
    }

    ret = component::Digest(out, h.outlen);

end:
    return ret;
}

std::optional<component::MAC> Noqtis::OpHMAC(operation::HMAC& op) {
    std::optional<component::MAC> ret = std::nullopt;
    Datasource ds(op.modifier.GetPtr(), op.modifier.GetSize());
    noqtis_detail::hash h;
    uint8_t out[64];
    std::vector<uint8_t> msg;

    CF_CHECK_TRUE(noqtis_detail::Lookup(op.digestType.Get(), &h));

    /* BLAKE2b's keyed mode is nqb2b, but cryptofuzz's HMAC operation is
     * HMAC by definition; asking noqtis for HMAC over BLAKE2b is not
     * something it offers, so leave the comparison to the others. */
    CF_CHECK_NE(h.alg, (nqhalg)0);

    {
        const util::Multipart parts = util::ToParts(ds, op.cleartext);
        size_t total = 0;

        for (const auto& part : parts) {
            total += part.second;
        }
        CF_CHECK_LTE(total, noqtis_detail::maxHMACInput);

        msg.reserve(total);
        for (const auto& part : parts) {
            msg.insert(msg.end(), part.first, part.first + part.second);
        }
    }

    CF_CHECK_EQ(nqhmac(h.alg, op.cipher.key.GetPtr(&ds), op.cipher.key.GetSize(),
                       msg.data(), msg.size(), out, h.outlen), NQOK);

    ret = component::MAC(out, h.outlen);

end:
    return ret;
}

std::optional<component::Key> Noqtis::OpKDF_PBKDF2(operation::KDF_PBKDF2& op) {
    std::optional<component::Key> ret = std::nullopt;
    noqtis_detail::hash h;
    std::vector<uint8_t> out;

    CF_CHECK_TRUE(noqtis_detail::Lookup(op.digestType.Get(), &h));
    CF_CHECK_NE(h.alg, (nqhalg)0);
    CF_CHECK_GT(op.keySize, 0);
    CF_CHECK_LTE(op.keySize, NQPBOMAX);

    out.resize(op.keySize);

    CF_CHECK_EQ(nqpbkdf2(h.alg, op.password.GetPtr(), op.password.GetSize(),
                         op.salt.GetPtr(), op.salt.GetSize(),
                         (uint32_t)op.iterations, out.data(), out.size()), NQOK);

    ret = component::Key(out.data(), out.size());

end:
    return ret;
}

} /* namespace module */
} /* namespace cryptofuzz */
