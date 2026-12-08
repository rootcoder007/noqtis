# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

#' DSSE envelopes
#'
#' `nqdsse()` wraps a payload in a DSSE envelope (Dead Simple Signing
#' Envelope, the signing wrapper of in-toto and SLSA), signed with any
#' signature algorithm of [nqalgs()]; `nqdsseverify()` checks one.
#'
#' The signature covers the envelope's pre-authentication encoding
#' (`"DSSEv1"`, the payload type and the payload, each with its length),
#' so neither the type nor the payload can be changed or confused. The
#' envelope is canonical JSON with `payload` (base64), `payloadType` and
#' one signature whose `keyid` is the hex SHA-256 of `pk`. The signature
#' is checked under `pk` before the envelope is returned.
#'
#' They call the library's `nqdsse()` and `nqdssevrfy()` (nqdsse(3)); the
#' reader takes only padded standard base64.
#'
#' @param sk,pk The key pair (`nqdsse()`), or the public key to check
#'   with (`nqdsseverify()`).
#' @param payload The payload: a raw vector, or one string, taken as its
#'   UTF-8 bytes.
#' @param type The payload type, 1 to 255 printable ASCII characters with
#'   no space, quote or backslash, such as `"application/vnd.in-toto+json"`.
#' @param alg Signature algorithm name.
#' @param env The envelope: a raw vector, or one string.
#'
#' @return `nqdsse()`: the envelope, a raw vector. `nqdsseverify()`: a
#'   list with `type` and `payload` (a raw vector) when one of the
#'   envelope's signatures verifies under `pk`, `NULL` when none does; an
#'   error when `env` is not an envelope.
#'
#' @section Errors:
#' An unknown algorithm, keys that are not a pair, a `type` out of its
#' limits, or for `nqdsseverify()` input that is not a DSSE envelope.
#'
#' @references
#' Secure Systems Lab. *DSSE: Dead Simple Signing Envelope*, protocol
#' version 1. <https://github.com/dsse-lf/dsse>
#'
#' @family signature functions
#' @seealso [nqsign()] for bare signatures.
#'
#' @examples
#' k <- nqkeygen("ML-DSA-65")
#' e <- nqdsse(k$sk, k$pk, '{"a":1}', "application/json", "ML-DSA-65")
#' cat(rawToChar(e))
#' v <- nqdsseverify(k$pk, e, "ML-DSA-65")
#' v$type
#' rawToChar(v$payload)
#' # another key does not verify it
#' other <- nqkeygen("ML-DSA-65")
#' is.null(nqdsseverify(other$pk, e, "ML-DSA-65"))
#' @export
nqdsse <- function(sk, pk, payload, type, alg) {
  a <- .alg(alg, "sig")
  .rawarg(sk, "sk")
  .rawarg(pk, "pk")
  if (!.is1(type)) {
    stop("'type' must be one string", call. = FALSE)
  }
  .Call(Cdsse, a$id, sk, pk, enc2utf8(type), .bytes(payload, "payload"))
}

#' @rdname nqdsse
#' @export
nqdsseverify <- function(pk, env, alg) {
  a <- .alg(alg, "sig")
  .rawarg(pk, "pk")
  r <- .Call(Cdssevrfy, a$id, pk, .bytes(env, "env"))
  if (r[[1]] == -4L) {
    stop("noqtis: nqdssevrfy: not a DSSE envelope", call. = FALSE)
  }
  if (r[[1]] != 0L) {
    return(NULL)
  }
  list(type = r[[2]], payload = r[[3]])
}
