# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

#' Progress, stopping, temporary files and the random source
#'
#' `nqhooks()` evaluates `expr` with hooks set in the library, and sets
#' back the ones before when it ends, also on an error. `progress` is
#' told how far a long call has gone: the bytes of the files [nqseal()]
#' and [nqcheck()] hash (stage `"hash"`) and the trees of an SLH-DSA
#' signature (stage `"sign"`). `stop` is asked, as the files are hashed,
#' whether to stop; when it returns `TRUE` the call ends with the error
#' "stopped" (`NQESTOP`) and a seal writes nothing. `tmp` is told of each
#' temporary file a seal, a timestamp or a data record is written
#' through, so that a caller can remove one left behind. `rng` replaces
#' the library's random source.
#'
#' A hook runs at the top level: an error in it, or an interrupt, never
#' unwinds through the library. It is kept, the library is asked to stop
#' at its next check, and `nqhooks()` raises it when the call has
#' returned. A random source that fails makes the call fail
#' ("the random source failed"); the library never falls back to another
#' source.
#'
#' `rng` is for tests and for deterministic test vectors only. Every key,
#' signature, salt and nonce made while it is set comes from it: a source
#' that is not a cryptographically secure generator makes them guessable.
#'
#' The hooks are those of the whole process: a call made from another
#' thread (by another package's C code) while `expr` runs uses them too.
#' The allocation hooks (`nqsetal()` and `nqdsetal()`) are not offered:
#' memory R allocates belongs to R, and the library's own allocator is
#' the one it wipes.
#'
#' It calls the library's `nqsetprog()`, `nqsetstop()`, `nqsettmp()`,
#' `nqdsettmp()` and `nqsetrng()` (nqsetprog(3), nqsetrng(3)).
#'
#' @param expr The code to run with the hooks.
#' @param progress `NULL`, or a function of `stage` (`"hash"` or
#'   `"sign"`), `done` and `total` (numbers; `done` goes from 0 to
#'   `total`).
#' @param stop `NULL`, or a function of no argument that returns `TRUE`
#'   to stop. It must be quick and must not call noqtis.
#' @param tmp `NULL`, or a function of `event` (`"pre"` before the file
#'   is made, then `"new"` once it is or `"not"` when it is not, and
#'   `"end"` once it is renamed into place or removed) and `path`.
#' @param rng `NULL`, or a function of `n` that returns `n` random bytes,
#'   a raw vector.
#'
#' @return The value of `expr`.
#'
#' @section Errors:
#' A hook that is not a function, the error of a hook (raised when the
#' call has returned), a random source that does not return `n` raw
#' bytes, and "stopped" when `stop` asked for it.
#'
#' @family library functions
#'
#' @examples
#' d <- file.path(tempdir(), "hooked")
#' dir.create(d)
#' writeLines("a result", file.path(d, "a.txt"))
#' k <- nqkeygen("ML-DSA-65")
#' seen <- new.env()
#' seen$x <- character()
#' nqhooks(
#'   nqseal(d, k$sk, k$pk, "ML-DSA-65"),
#'   progress = function(stage, done, total) seen$x <- c(seen$x, stage),
#'   tmp = function(event, path) seen$x <- c(seen$x, event)
#' )
#' unique(seen$x)
#' # a stop request: the seal writes nothing
#' unlink(file.path(d, c("noqtis.json", "noqtis.sig")))
#' try(nqhooks(nqseal(d, k$sk, k$pk, "ML-DSA-65"), stop = function() TRUE))
#' file.exists(file.path(d, "noqtis.sig"))
#' # a fixed source, for a test vector only
#' nqhooks(nqrand(4), rng = function(n) as.raw(seq_len(n)))
#' unlink(d, recursive = TRUE)
#' @export
nqhooks <- function(expr, progress = NULL, stop = NULL, tmp = NULL,
                    rng = NULL) {
  fns <- list(progress, stop, tmp, rng)
  ok <- vapply(fns, function(f) is.null(f) || is.function(f), TRUE)
  if (!all(ok)) {
    base::stop("each hook must be a function or NULL", call. = FALSE)
  }
  old <- .Call(Chooks, fns)
  on.exit(.Call(Chooks, old), add = TRUE)
  r <- tryCatch(expr, error = function(e) {
    w <- .Call(Chkwhy)
    if (!is.null(w)) {
      base::stop(sprintf("%s (a hook failed: %s)", conditionMessage(e), w),
        call. = FALSE
      )
    }
    base::stop(e)
  })
  w <- .Call(Chkwhy)
  if (!is.null(w)) base::stop(sprintf("a hook failed: %s", w), call. = FALSE)
  r
}
