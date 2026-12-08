# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

t0 <- 1767225600 # 2026-01-01T00:00:00Z

test_that("a card round trips", {
  k <- nqkeygen("ML-DSA-44")
  card <- nqidcard(k$sk, k$pk, "ML-DSA-44", "Ada Lovelace",
    orcid = "https://orcid.org/0000-0002-1694-233x",
    email = "ada@example.org", url = "https://example.org/ada",
    affil = "AES", at = t0
  )
  t <- rawToChar(card)
  expect_match(t, '"format":"noqtis-idcard-1"', fixed = TRUE)
  expect_match(t, '"orcid":"0000-0002-1694-233X"', fixed = TRUE)
  r <- nqidcheck(card)
  expect_identical(r$name, "Ada Lovelace")
  expect_identical(r$orcid, "0000-0002-1694-233X")
  expect_identical(r$email, "ada@example.org")
  expect_identical(r$url, "https://example.org/ada")
  expect_identical(r$affil, "AES")
  expect_identical(r$created, "2026-01-01T00:00:00Z")
  expect_identical(r$alg, "ML-DSA-44")
  expect_identical(r$pk, k$pk)
  expect_identical(r$key_sha256, nqhash(k$pk, "sha256", hex = TRUE))
  expect_identical(nqidcheck(card, k$pk), r)
  f <- tempfile(fileext = ".card")
  on.exit(unlink(f, recursive = TRUE), add = TRUE)
  writeBin(card, f)
  expect_identical(nqidcheck(f), r)
  m <- nqidcheck(nqidcard(k$sk, k$pk, "ML-DSA-44", "Adéle", at = t0))
  expect_identical(m$name, "Adéle")
  expect_null(m$orcid)
  expect_null(m$affil)
})

test_that("bad fields and keys are refused", {
  k <- nqkeygen("ML-DSA-44")
  mk <- function(...) nqidcard(k$sk, k$pk, "ML-DSA-44", at = t0, ...)
  expect_error(mk("A", orcid = "0000-0002-1825-0098"), "noqtis")
  expect_error(mk("A", email = "ada"), "noqtis")
  expect_error(mk("A", url = "http://example.org"), "noqtis")
  expect_error(mk("A", affil = ""), "noqtis")
  expect_error(mk(" A"), "noqtis")
  expect_error(mk("A\nB"), "noqtis")
  expect_error(mk("A\u009bB"), "noqtis")
  expect_error(mk(strrep("x", 256)), "noqtis")
  expect_type(mk(strrep("x", 255)), "raw")
  expect_error(mk(NULL), "name")
  expect_error(mk(c("A", "B")), "name")
  expect_error(mk(NA_character_), "name")
  expect_error(mk("A", orcid = 1), "orcid")
  k2 <- nqkeygen("ML-DSA-44")
  expect_error(nqidcard(k2$sk, k$pk, "ML-DSA-44", "A", at = t0), "noqtis")
  ed <- nqkeygen("Ed25519")
  expect_error(nqidcard(ed$sk, ed$pk, "Ed25519", "A", at = t0), "noqtis")
})

test_that("changed cards, other keys and other formats", {
  k <- nqkeygen("ML-DSA-44")
  k2 <- nqkeygen("ML-DSA-44")
  card <- nqidcard(k$sk, k$pk, "ML-DSA-44", "Ada Lovelace", at = t0)
  ch <- charToRaw(
    sub("Ada Lovelace", "Ada Lovelacf", rawToChar(card), fixed = TRUE)
  )
  expect_null(nqidcheck(ch))
  expect_null(nqidcheck(card, k2$pk))
  expect_error(nqidcheck(c(charToRaw(" "), card)), "not a noqtis-idcard-1")
  expect_error(nqidcheck(charToRaw("{}")), "not a noqtis-idcard-1")
  expect_error(
    nqidcheck(nqrevoke(k$sk, k$pk, "ML-DSA-44", at = t0)),
    "not a noqtis-idcard-1"
  )
  expect_error(nqidcheck(as.raw(rep(91L, 256 * 1024 + 1))), "noqtis")
  expect_error(nqidcheck("no-such-card"), "card")
  d <- tempfile()
  on.exit(unlink(d, recursive = TRUE), add = TRUE)
  dir.create(d)
  writeLines("a", file.path(d, "a.txt"))
  nqseal(d, k$sk, k$pk, "ML-DSA-44")
  expect_error(nqidcheck(file.path(d, "noqtis.sig")), "not a noqtis-idcard-1")
  writeBin(card, file.path(d, "noqtis.sig"))
  expect_false(attr(nqcheck(d, k$pk), "ok"))
})

test_that("a card file over 256 KiB is refused unread", {
  f <- tempfile()
  on.exit(unlink(f), add = TRUE)
  writeBin(raw(256 * 1024 + 1), f)
  expect_error(nqidcheck(f), "over 256 KiB")
  expect_error(nqidcheck(tempfile()), "path of a card file")
})
