# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

# The bar on the R console (rnq.c, rbar), set at load from NOQTIS_PROGRESS
# (R/zzz.R): nothing with "0", the bar and its closing line with "1"
test_that("the progress bar on the R console follows NOQTIS_PROGRESS", {
  old <- Sys.getenv("NOQTIS_PROGRESS", NA)
  on.exit({
    if (is.na(old)) Sys.unsetenv("NOQTIS_PROGRESS")
    else Sys.setenv(NOQTIS_PROGRESS = old)
    noqtis:::.onLoad("", "noqtis")
  })
  alg <- "SLH-DSA-SHAKE-256s"
  k <- nqkeygen(alg)
  Sys.setenv(NOQTIS_PROGRESS = "0")
  noqtis:::.onLoad("", "noqtis")
  quiet <- capture.output(s0 <- nqsign(k$sk, "m", alg), type = "message")
  expect_length(quiet, 0)
  Sys.setenv(NOQTIS_PROGRESS = "1")
  noqtis:::.onLoad("", "noqtis")
  drawn <- capture.output(s1 <- nqsign(k$sk, "m", alg), type = "message")
  expect_gt(sum(nzchar(drawn)), 0)
  expect_identical(length(s0), length(s1))
})
