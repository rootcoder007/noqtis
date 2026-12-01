# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

#' Environment snapshots: the machine results were made on
#'
#' `nqenvsnap()` takes a snapshot of the machine R runs on, in the format
#' noqtis-env-1 (noqtis-env(5)): on Linux the host and its OS release, the
#' installed packages (dpkg, pacman, rpm), the kernel settings under
#' `/proc/sys`, the SHA-256 and size of `/etc/os-release` and of the files
#' the config names, the environment variables it names, and the mounts;
#' on macOS and Windows the system, its version and the machine, with
#' notes saying what was not read. `nqenvput()` writes it into a capsule
#' folder as `noqtis.env.json`, so that a seal made next covers it
#' (`nqseal(env = TRUE)` does both). `nqenvlike()` takes a snapshot the
#' way a recorded one was taken, and `nqenvdiff()` lists what differs
#' between two.
#'
#' The host name, systemd units and listening sockets are left out unless
#' `include` names them. No environment variable is recorded unless the
#' config's `env_keys` names it, and files are only hashed. A config that
#' names a path or a variable that may hold a secret is refused.
#'
#' @param config `NULL`, one string of JSON text, or a list with any of
#'   `config_paths` (absolute paths of files to hash), `env_keys` (names
#'   of environment variables to record) and `skip` (parts to leave out).
#' @param include parts that are off by default: any of `"hostname"`,
#'   `"units"`, `"listeners"`.
#' @param skip parts to leave out: any of `"packages"`, `"sysctls"`,
#'   `"configs"`, `"env"`, `"units"`, `"listeners"`, `"mounts"`.
#' @param root `NULL` for this machine, or a folder every file is read
#'   under (a copy of a machine's `/proc` and `/etc`).
#' @param dir a capsule folder.
#' @param recorded,a,b snapshots, each one string of JSON text.
#' @return `nqenvsnap()` and `nqenvlike()`: the snapshot, one string of
#'   canonical JSON. `nqenvput()`: the path written, invisibly.
#'   `nqenvdiff()`: a data frame with columns `section`, `key`, `was` and
#'   `now`, `NA` where one side has nothing; no rows when nothing
#'   differs. `nqenvcfg()`: the config's warnings.
#' @seealso [nqseal()]
#' @examples
#' s <- nqenvsnap(list(env_keys = "LANG"), skip = "packages")
#' substr(s, 1, 60)
#' nrow(nqenvdiff(s, s))
#' @export
nqenvsnap <- function(config = NULL, include = character(),
                      skip = character(), root = NULL) {
  .Call(Cenv, .envroot(root), .envcfg(config), .envflags(include, skip))
}

#' @rdname nqenvsnap
#' @export
nqenvput <- function(dir, config = NULL, include = character(),
                     skip = character(), root = NULL) {
  d <- .dir(dir)
  .Call(Cenvput, d, .envroot(root), .envcfg(config),
        .envflags(include, skip))
  invisible(file.path(dir, "noqtis.env.json"))
}

#' @rdname nqenvsnap
#' @export
nqenvlike <- function(recorded, root = NULL) {
  if (!.is1(recorded)) {
    stop("'recorded' must be one string of JSON text", call. = FALSE)
  }
  .Call(Cenvlike, enc2utf8(recorded), .envroot(root))
}

#' @rdname nqenvsnap
#' @export
nqenvdiff <- function(a, b) {
  if (!.is1(a) || !.is1(b)) {
    stop("'a' and 'b' must each be one string of JSON text", call. = FALSE)
  }
  r <- .Call(Cenvdiff, enc2utf8(a), enc2utf8(b))
  data.frame(section = r[[1]], key = r[[2]], was = r[[3]], now = r[[4]],
             stringsAsFactors = FALSE)
}

#' @rdname nqenvsnap
#' @export
nqenvcfg <- function(config) {
  w <- .Call(Cenvcfg, .envcfg(config))
  if (nzchar(w)) strsplit(w, "; ", fixed = TRUE)[[1]] else character()
}

#' A config as JSON text.
#' @noRd
.envcfg <- function(config) {
  if (is.null(config)) return(NULL)
  if (.is1(config)) return(enc2utf8(config))
  if (!is.list(config) || is.null(names(config)) || any(names(config) == "")) {
    stop("'config' must be NULL, one string of JSON text or a named list",
         call. = FALSE)
  }
  m <- vapply(names(config), function(k) {
    v <- config[[k]]
    if (!is.character(v) || anyNA(v)) {
      stop(sprintf("'config$%s' must be a character vector", k),
           call. = FALSE)
    }
    paste0(.jstr(k), ":[", paste(vapply(v, .jstr, ""), collapse = ","), "]")
  }, "")
  paste0("{", paste(m, collapse = ","), "}")
}

#' The flags of include and skip.
#' @noRd
.envflags <- function(include, skip) {
  w <- c(hostname = 1L, units = 2L, listeners = 4L)
  s <- c(packages = 256L, sysctls = 512L, configs = 1024L, env = 2048L,
         units = 4096L, listeners = 8192L, mounts = 16384L)
  if (!is.character(include) || !all(include %in% names(w))) {
    stop("'include' must name hostname, units or listeners", call. = FALSE)
  }
  if (!is.character(skip) || !all(skip %in% names(s))) {
    stop(paste("'skip' must name packages, sysctls, configs, env, units,",
               "listeners or mounts"), call. = FALSE)
  }
  as.integer(sum(unique(c(w[include], s[skip]))))
}

#' The root folder, or NULL.
#' @noRd
.envroot <- function(root) if (is.null(root)) NULL else .dir(root)
