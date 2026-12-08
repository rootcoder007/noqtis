# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

# The bar on the R console (rnq.c, rbar), set at load from NOQTIS_PROGRESS
# (R/zzz.R): nothing with "0", the bar and its closing line with "1"
test_that("the progress bar on the R console follows NOQTIS_PROGRESS", {
  load1 <- function() asNamespace("noqtis")$.onLoad("", "noqtis")
  old <- Sys.getenv("NOQTIS_PROGRESS", NA)
  on.exit({
    if (is.na(old)) Sys.unsetenv("NOQTIS_PROGRESS")
    else Sys.setenv(NOQTIS_PROGRESS = old)
    load1()
  })
  # the quickest set whose signing runs past the third of a second the
  # bar waits for
  alg <- "SLH-DSA-SHAKE-128s"
  k <- nqkeygen(alg)
  Sys.setenv(NOQTIS_PROGRESS = "0")
  load1()
  quiet <- capture.output(s0 <- nqsign(k$sk, "m", alg), type = "message")
  expect_length(quiet, 0)
  Sys.setenv(NOQTIS_PROGRESS = "1")
  load1()
  drawn <- capture.output(s1 <- nqsign(k$sk, "m", alg), type = "message")
  expect_gt(sum(nzchar(drawn)), 0)
  expect_length(s1, length(s0))
})
