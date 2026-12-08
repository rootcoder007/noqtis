# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

hx <- function(s) {
  as.raw(strtoi(substring(s, seq(1, nchar(s), 2), seq(2, nchar(s), 2)), 16L))
}

test_that("FrodoKEM, X-Wing and the hybrids have the specified sizes", {
  a <- nqalgs()
  sz <- function(n) {
    as.numeric(unname(unlist(a[a$name == n, c("pk", "sk", "ct", "ss")])))
  }
  expect_identical(sz("FrodoKEM-640-AES"), c(9616, 19888, 9752, 16))
  expect_identical(sz("FrodoKEM-976-SHAKE"), c(15632, 31296, 15792, 24))
  expect_identical(sz("FrodoKEM-1344-AES"), c(21520, 43088, 21696, 32))
  expect_identical(sz("eFrodoKEM-640-SHAKE"), c(9616, 19888, 9720, 16))
  expect_identical(sz("X-Wing"), c(1216, 32, 1120, 32))
  expect_identical(sz("X448-FrodoKEM-1344-SHAKE"), c(21576, 112, 21752, 32))
})

test_that("X-Wing gives the draft's first test vector", {
  sk0 <- hx("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
  es <- hx(paste0(
    "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
    "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2"))
  ss0 <- hx("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384")
  k <- nqkeygen("X-Wing", seed = sk0)
  expect_identical(k$sk, sk0)
  e <- nqencap(k$pk, "X-Wing", seed = es)
  expect_identical(e$ss, ss0)
  expect_identical(nqdecap(k$sk, e$ct, "X-Wing"), ss0)
})

test_that("sealing takes FrodoKEM and hybrid keys, not eFrodoKEM", {
  m <- charToRaw(strrep("lattice ", 100))
  for (a in c("FrodoKEM-640-SHAKE", "X25519-FrodoKEM-640-SHAKE")) {
    k <- nqkeygen(a)
    s <- nqkseal(m, k$pk, a, ctx = charToRaw("c"))
    expect_identical(nqkopen(s, k$sk, a, ctx = charToRaw("c")), m)
  }
  e <- nqkeygen("eFrodoKEM-640-AES")
  expect_error(nqkseal(m, e$pk, "eFrodoKEM-640-AES"))
})
