# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

.hashes <- c(
  "sha224", "sha256", "sha384", "sha512", "sha512-224", "sha512-256",
  "sha3-224", "sha3-256", "sha3-384", "sha3-512", "shake128", "shake256"
)

# The algorithm table, built once from the C library and kept here.
.cache <- new.env(parent = emptyenv())

#' The algorithm table, built once from the library.
#' @noRd
.tab <- function() {
  if (is.null(.cache$tab)) {
    .cache$tab <- .algsraw()
  }
  .cache$tab
}

#' The algorithm table as the library gives it.
#' @noRd
.algsraw <- function() {
  x <- .Call(Calgs)
  data.frame(
    name = x[[3]], type = x[[1]], pk = x[[4]], sk = x[[5]], sig = x[[6]],
    ct = x[[7]], ss = x[[8]], id = x[[2]]
  )
}

#' One row of the table for alg (a name, case ignored) of the given type.
#' @noRd
.alg <- function(alg, type = c("sig", "kem")) {
  type <- match.arg(type)
  if (!.is1(alg)) {
    stop("'alg' must be one algorithm name; see nqalgs()", call. = FALSE)
  }
  t <- .tab()
  t <- t[t$type == type, , drop = FALSE]
  i <- match(toupper(alg), toupper(t$name))
  if (is.na(i)) {
    what <- if (type == "sig") "signature" else "key encapsulation"
    stop(sprintf("unknown %s algorithm '%s'; see nqalgs()", what, alg),
      call. = FALSE
    )
  }
  t[i, , drop = FALSE]
}

#' One row of the table for the library's number id of the given type.
#' @noRd
.algid <- function(id, type) {
  t <- .tab()
  t[t$type == type & t$id == id, , drop = FALSE][1L, , drop = FALSE]
}

#' "sig" or "kem", the type of an algorithm name.
#' @noRd
.kind <- function(alg) {
  t <- .tab()
  i <- match(toupper(alg), toupper(t$name))
  if (!is.character(alg) || length(alg) != 1L || is.na(i)) {
    stop("'alg' must be one algorithm name; see nqalgs()", call. = FALSE)
  }
  t$type[i]
}

#' Hash name to the library's nqhalg number.
#' @noRd
.hid <- function(alg) {
  if (!.is1(alg)) {
    stop("'alg' must be one hash name", call. = FALSE)
  }
  # as the library and the other bindings: case, '-', '/' and '_' ignored,
  # so "SHA-512", "sha512", "sha3_256" and "SHA-512/224" all name one
  k <- function(x) gsub("[-/_]", "", tolower(x))
  i <- match(k(alg), k(.hashes))
  if (is.na(i)) {
    stop(sprintf(
      "unknown hash '%s'; one of: %s", alg,
      toString(.hashes)
    ), call. = FALSE)
  }
  i
}

#' Pre-hash argument: NULL (pure) or a hash name.
#' @noRd
.ph <- function(ph) if (is.null(ph)) 0L else .hid(ph)

#' A raw vector, or a single string taken as its UTF-8 bytes.
#' @noRd
.bytes <- function(x, what) {
  if (is.raw(x)) {
    return(x)
  }
  if (.is1(x)) {
    return(charToRaw(enc2utf8(x)))
  }
  stop(sprintf("'%s' must be a raw vector or one string", what),
    call. = FALSE
  )
}

#' A raw vector, or an error naming the argument.
#' @noRd
.rawarg <- function(x, what) {
  if (!is.raw(x)) {
    stop(sprintf("'%s' must be a raw vector", what), call. = FALSE)
  }
  x
}

#' Lower-case hex digits of a raw vector.
#' @noRd
.hex <- function(x) paste(sprintf("%02x", as.integer(x)), collapse = "")

#' The normalised path of an existing folder, or an error.
#' @noRd
.dir <- function(dir) {
  if (!.is1(dir) || !dir.exists(dir)) {
    stop("'dir' must be the path of an existing folder", call. = FALSE)
  }
  enc2utf8(normalizePath(dir, mustWork = TRUE))
}

#' One string, not NA.
#' @noRd
.is1 <- function(x) is.character(x) && length(x) == 1L && !is.na(x)

#' One whole number from 0 to the largest integer.
#' @noRd
.count1 <- function(x) {
  is.numeric(x) && length(x) == 1L && !is.na(x) && x >= 0 &&
    x == floor(x) && x <= .Machine$integer.max
}

#' The path of one existing regular file.
#' @noRd
.file1 <- function(x) .is1(x) && file.exists(x) && !dir.exists(x)

#' TRUE or FALSE.
#' @noRd
.flag1 <- function(x) is.logical(x) && length(x) == 1L && !is.na(x)

#' One path, or an error naming the argument.
#' @param x What the caller gave.
#' @param what The argument's name.
#' @noRd
.path1 <- function(x, what) {
  if (!.is1(x)) stop(sprintf("'%s' must be one path", what), call. = FALSE)
  x
}

#' One existing file, or an error naming the argument.
#' @inheritParams .path1
#' @noRd
.file1e <- function(x, what) {
  if (!.file1(x)) {
    stop(sprintf("'%s' must be one existing file", what), call. = FALSE)
  }
  x
}
