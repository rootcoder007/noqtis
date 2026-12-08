# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

capsule <- function() {
  d <- tempfile()
  dir.create(d)
  writeLines("a result", file.path(d, "a.txt"))
  writeBin(as.raw(seq_len(40000) %% 251), file.path(d, "b.bin"))
  d
}

test_that("progress, temporary files and a stop request", {
  d <- capsule()
  on.exit(unlink(d, recursive = TRUE))
  k <- nqkeygen("ML-DSA-65")
  e <- new.env()
  e$st <- character()
  e$ev <- character()
  e$last <- NULL
  nqhooks(
    nqseal(d, k$sk, k$pk, "ML-DSA-65"),
    progress = function(stage, done, total) {
      e$st <- c(e$st, stage)
      e$last <- c(done, total)
    },
    tmp = function(event, path) {
      expect_type(path, "character")
      expect_true(nzchar(path))
      e$ev <- c(e$ev, event)
    }
  )
  expect_true("hash" %in% e$st)
  expect_identical(e$last[1], e$last[2])
  expect_true(all(c("pre", "new", "end") %in% e$ev))
  expect_true(attr(nqcheck(d, k$pk), "ok"))
  # the hooks are set back when nqhooks() ends
  e$st <- character()
  nqcheck(d, k$pk)
  expect_length(e$st, 0L)
  # a stop that says no changes nothing
  expect_true(attr(nqhooks(nqcheck(d, k$pk), stop = function() FALSE), "ok"))
  # a stop request ends the call; a seal then writes nothing
  expect_error(nqhooks(nqcheck(d, k$pk), stop = function() TRUE), "nqchk")
  unlink(file.path(d, c("noqtis.json", "noqtis.sig")))
  expect_error(nqhooks(nqseal(d, k$sk, k$pk, "ML-DSA-65"),
                       stop = function() TRUE), "nqseal")
  expect_false(file.exists(file.path(d, "noqtis.sig")))
  # the stages of an SLH-DSA signature
  s <- nqkeygen("SLH-DSA-SHA2-128f")
  e$st <- character()
  nqhooks(nqsign(s$sk, charToRaw("m"), "SLH-DSA-SHA2-128f"),
          progress = function(stage, done, total) e$st <- c(e$st, stage))
  expect_true("sign" %in% e$st)
})

test_that("a hook that fails stops the call and is raised after it", {
  d <- capsule()
  on.exit(unlink(d, recursive = TRUE))
  k <- nqkeygen("ML-DSA-65")
  boom <- function(...) stop("boom")
  expect_error(nqhooks(nqseal(d, k$sk, k$pk, "ML-DSA-65"), progress = boom),
               "a hook failed: boom")
  expect_false(file.exists(file.path(d, "noqtis.sig")))
  expect_error(nqhooks(nqseal(d, k$sk, k$pk, "ML-DSA-65"), stop = boom),
               "a hook failed: boom")
  expect_false(file.exists(file.path(d, "noqtis.sig")))
  # the temporary files come after the hashing: the seal is made, and the
  # failure raised when it returns
  expect_error(nqhooks(nqseal(d, k$sk, k$pk, "ML-DSA-65"), tmp = boom),
               "^a hook failed: boom")
  expect_true(attr(nqcheck(d, k$pk), "ok"))
  # an interrupt or a jump out of the hook does not cross the library
  expect_error(nqhooks(nqcheck(d, k$pk),
                       progress = function(...) invokeRestart("abort")),
               "interrupted")
  # once failed, the random source fails too, until the hooks end
  expect_error(nqhooks({
    try(nqcheck(d, k$pk), silent = TRUE)
    nqrand(4)
  }, progress = boom, rng = function(n) as.raw(seq_len(n))), "boom")
  expect_length(nqrand(4), 4L)
  expect_error(nqhooks(1, progress = 1), "a function or NULL")
  cc <- function(f, ...) .Call(get(f, envir = asNamespace("noqtis")), ...)
  expect_error(cc("Chooks", 1), "bad hooks")
  expect_error(cc("Chooks", list(1, NULL, NULL, NULL)), "a function or NULL")
  expect_null(cc("Chkwhy"))
})

test_that("the random source is the caller's, and fails closed", {
  fixed <- function(n) as.raw(seq_len(n) %% 256)
  expect_identical(nqhooks(nqrand(4), rng = fixed), as.raw(1:4))
  # every key the library makes comes from it
  a <- nqhooks(nqkeygen("ML-KEM-768"), rng = fixed)
  b <- nqhooks(nqkeygen("ML-KEM-768"), rng = fixed)
  expect_identical(a$pk, b$pk)
  expect_false(identical(nqrand(16), nqrand(16)))
  expect_error(nqhooks(nqrand(4), rng = function(n) raw(1)),
               "must return 4 raw bytes")
  expect_error(nqhooks(nqrand(4), rng = function(n) stop("no entropy")),
               "a hook failed: no entropy")
  # nested: the outer hooks come back
  r <- nqhooks({
    nqhooks(nqrand(2), rng = function(n) raw(n))
    nqrand(2)
  }, rng = fixed)
  expect_identical(r, as.raw(1:2))
})
