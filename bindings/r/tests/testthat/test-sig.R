# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

sigs <- function() {
  a <- nqalgs()
  n <- a$name[a$type == "sig"]
  # the profile signatures (SLH-DSA s + ML-DSA + EdDSA): tests/tps.c
  n <- n[!grepl("s+", n, fixed = TRUE)]
  # the SLH-DSA "s" (small) sets take seconds per signature: their stored
  # signatures in fixtures/slhs.txt are checked below instead
  n[!grepl("^SLH-DSA-.*s$", n)]
}

# The SLH-DSA small sets: algorithm, public key and the deterministic
# signature of "message for <algorithm>" under the context "ctx"
slhs <- function() {
  l <- readLines(testthat::test_path("fixtures", "slhs.txt"))
  f <- strsplit(l[!startsWith(l, "#")], " ", fixed = TRUE)
  hx <- function(s) {
    as.raw(strtoi(substring(s, seq(1L, nchar(s), 2L),
                            seq(2L, nchar(s), 2L)), 16L))
  }
  lapply(f, function(x) list(alg = x[1], pk = hx(x[2]), sig = hx(x[3])))
}

test_that("every signature algorithm round trips and rejects tampering", {
  for (a in sigs()) {
    k <- nqkeygen(a)
    sz <- nqalgs()[nqalgs()$name == a, ]
    expect_length(k$pk, sz$pk)
    expect_length(k$sk, sz$sk)
    m <- charToRaw(paste("message for", a))
    s <- nqsign(k$sk, m, a)
    expect_length(s, sz$sig)
    expect_true(nqverify(k$pk, m, s, a), label = a)
    expect_false(nqverify(k$pk, flip(m), s, a), label = a)
    expect_false(nqverify(k$pk, m, flip(s, length(s)), a), label = a)
    expect_false(nqverify(k$pk, m, s[-1], a), label = a)
    expect_false(nqverify(k$pk, m, c(s, as.raw(0)), a), label = a)
    expect_false(nqverify(k$pk, m, raw(0), a), label = a)
    expect_false(nqverify(flip(k$pk, 2L), m, s, a), label = a)
    expect_false(nqverify(k$pk[-1], m, s, a), label = a)
    # context strings
    sc <- nqsign(k$sk, m, a, ctx = "ctx")
    expect_true(nqverify(k$pk, m, sc, a, ctx = "ctx"), label = a)
    expect_false(nqverify(k$pk, m, sc, a), label = a)
    expect_false(nqverify(k$pk, m, sc, a, ctx = "ctX"), label = a)
    expect_false(nqverify(k$pk, m, s, a, ctx = "ctx"), label = a)
  }
})

test_that("the SLH-DSA small sets verify and reject tampering", {
  r <- slhs()
  expect_setequal(
    vapply(r, `[[`, "", "alg"),
    grep("^SLH-DSA-.*s$", nqalgs()$name, value = TRUE)
  )
  for (x in r) {
    a <- x$alg
    sz <- nqalgs()[nqalgs()$name == a, ]
    pk <- x$pk
    s <- x$sig
    expect_length(pk, sz$pk)
    expect_length(s, sz$sig)
    m <- charToRaw(paste("message for", a))
    expect_true(nqverify(pk, m, s, a, ctx = "ctx"), label = a)
    expect_false(nqverify(pk, m, s, a), label = a)
    expect_false(nqverify(pk, m, s, a, ctx = "ctX"), label = a)
    expect_false(nqverify(pk, flip(m), s, a, ctx = "ctx"), label = a)
    expect_false(nqverify(pk, m, flip(s, length(s)), a, ctx = "ctx"),
                 label = a)
    expect_false(nqverify(pk, m, s[-1], a, ctx = "ctx"), label = a)
    expect_false(nqverify(pk, m, c(s, as.raw(0)), a, ctx = "ctx"), label = a)
    expect_false(nqverify(pk, m, raw(0), a, ctx = "ctx"), label = a)
    expect_false(nqverify(flip(pk, 2L), m, s, a, ctx = "ctx"), label = a)
    expect_false(nqverify(pk[-1], m, s, a, ctx = "ctx"), label = a)
  }
})

test_that("the SLH-DSA small sets make the stored keys and signatures", {
  # a small-set signature takes seconds: one set signs here, every set
  # makes its key
  skip_on_cran()
  for (x in slhs()) {
    a <- x$alg
    n <- 3L * as.integer(sub(".*-([0-9]+)s$", "\\1", a)) %/% 8L
    k <- nqkeygen(a, seed = as.raw(seq_len(n) - 1L))
    expect_identical(k$pk, x$pk, label = a)
    expect_length(k$sk, nqalgs()$sk[nqalgs()$name == a])
    if (a == "SLH-DSA-SHAKE-128s") {
      m <- paste("message for", a)
      expect_identical(nqsign(k$sk, m, a, ctx = "ctx", det = TRUE), x$sig)
    }
  }
})

test_that("keys from a seed and deterministic signatures repeat", {
  for (a in c(
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHAKE-128f"
  )) {
    n <- if (startsWith(a, "ML-DSA")) 32L else 48L
    k1 <- nqkeygen(a, seed = as.raw(seq_len(n)))
    k2 <- nqkeygen(a, seed = as.raw(seq_len(n)))
    expect_identical(k1$pk, k2$pk, label = a)
    expect_identical(k1$sk, k2$sk, label = a)
    expect_false(identical(nqkeygen(a)$pk, k1$pk), label = a)
    d1 <- nqsign(k1$sk, "m", a, det = TRUE)
    d2 <- nqsign(k1$sk, "m", a, det = TRUE)
    expect_identical(d1, d2, label = a)
    r <- nqsign(k1$sk, "m", a, rnd = raw(if (n == 32L) 32L else 16L))
    expect_identical(r, d1, label = a)
    h1 <- nqsign(k1$sk, "m", a)
    h2 <- nqsign(k1$sk, "m", a)
    expect_false(identical(h1, h2), label = a)
    expect_true(nqverify(k1$pk, "m", h1, a), label = a)
    expect_error(nqkeygen(a, seed = as.raw(seq_len(n - 1L))), label = a)
    expect_error(nqsign(k1$sk, "m", a, rnd = raw(3)), label = a)
  }
})

test_that("the golden key is the one the capsule records", {
  k <- gkey()
  g <- golden()
  on.exit(unlink(g, recursive = TRUE), add = TRUE)
  s <- sealpk(file.path(g, "noqtis.sig"))
  expect_identical(b64e(k$pk), s)
})

test_that("pre-hash signatures (HashML-DSA, HashSLH-DSA)", {
  for (a in c("ML-DSA-65", "SLH-DSA-SHAKE-128f")) {
    k <- nqkeygen(a)
    for (h in c("sha256", "sha512", "sha3-256", "shake128")) {
      s <- nqsign(k$sk, "data", a, ph = h)
      expect_true(nqverify(k$pk, "data", s, a, ph = h), label = h)
      expect_false(nqverify(k$pk, "data", s, a), label = h)
      oh <- if (h == "sha512") "sha256" else "sha512"
      expect_false(nqverify(k$pk, "data", s, a, ph = oh), label = h)
      expect_false(nqverify(k$pk, "Data", s, a, ph = h), label = h)
    }
  }
})

test_that("arguments are checked", {
  k <- nqkeygen("ML-DSA-44")
  expect_error(nqsign(k$sk, "m", "ML-DSA-44", ctx = strrep("c", 256)))
  expect_false(nqverify(k$pk, "m", raw(2420), "ML-DSA-44",
    ctx = strrep("c", 256)
  ))
  expect_error(nqsign(k$sk[-1], "m", "ML-DSA-44"))
  expect_error(nqsign("sk", "m", "ML-DSA-44"), "raw vector")
  expect_error(nqsign(k$sk, 1, "ML-DSA-44"), "raw vector or one string")
  expect_error(nqsign(k$sk, "m", "ML-DSA-44", det = NA), "det")
  expect_error(nqsign(k$sk, "m", "ML-DSA-44", ph = "md5"), "unknown hash")
  expect_error(nqverify("pk", "m", raw(1), "ML-DSA-44"), "raw vector")
  expect_error(nqkeygen("ML-DSA-44", seed = "abc"), "raw vector")
  # a string message is its UTF-8 bytes
  s <- nqsign(k$sk, "café", "ML-DSA-44")
  expect_true(nqverify(
    k$pk, charToRaw(enc2utf8("café")), s,
    "ML-DSA-44"
  ))
  # empty messages are allowed
  s <- nqsign(k$sk, raw(0), "ML-DSA-44")
  expect_true(nqverify(k$pk, "", s, "ML-DSA-44"))
})

test_that("an over-long context fails verification, hybrids included", {
  for (a in c("ML-DSA-44", "ML-DSA-44+Ed25519")) {
    k <- nqkeygen(a)
    s <- nqsign(k$sk, "m", a)
    lim <- if (endsWith(a, "+Ed25519")) 241L else 255L
    expect_false(nqverify(k$pk, "m", s, a, ctx = strrep("c", lim + 1L)))
    expect_error(nqsign(k$sk, "m", a, ctx = strrep("c", lim + 1L)), "noqtis")
    s2 <- nqsign(k$sk, "m", a, ctx = strrep("c", lim))
    expect_true(nqverify(k$pk, "m", s2, a, ctx = strrep("c", lim)))
  }
})

test_that("a pre-hash the algorithm does not have is an error", {
  h <- nqkeygen("ML-DSA-44+Ed25519")
  s <- nqsign(h$sk, "m", "ML-DSA-44+Ed25519")
  expect_error(
    nqverify(h$pk, "m", s, "ML-DSA-44+Ed25519", ph = "sha256"),
    "nqvrfy: algorithm or option not supported"
  )
})

test_that("an empty or short signature is FALSE, not an error", {
  k <- nqkeygen("ML-DSA-44")
  expect_false(nqverify(k$pk, "m", raw(0), "ML-DSA-44"))
  expect_false(nqverify(k$pk, "m", as.raw(1), "ML-DSA-44"))
})
