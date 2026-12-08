# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

# a mocked Linux machine: a folder with its /proc and /etc
machine <- function() {
  m <- tempfile("nqm")
  files <- c(
    "proc/sys/kernel/ostype" = "Linux",
    "proc/sys/kernel/osrelease" = "6.1.0",
    "proc/sys/kernel/arch" = "aarch64",
    "proc/sys/kernel/hostname" = "box",
    "proc/sys/vm/swappiness" = "60",
    "etc/os-release" = "ID=alpine\nVERSION_ID=3.22.0",
    "etc/app.conf" = "hello",
    "var/lib/dpkg/status" =
      "Package: zlib\nStatus: install ok installed\nVersion: 1.3",
    "proc/mounts" = "none / tmpfs rw 0 0"
  )
  for (k in names(files)) {
    p <- file.path(m, k)
    dir.create(dirname(p), recursive = TRUE, showWarnings = FALSE)
    writeBin(charToRaw(paste0(files[[k]], "\n")), p)
  }
  m
}

test_that("a snapshot of a mocked machine holds what it says", {
  skip_on_os("windows") # Windows records the host only: no /proc, no packages
  m <- machine()
  s <- nqenvsnap(list(config_paths = "/etc/app.conf"), root = m)
  expect_match(s, paste0(
    "\"host\":{\"arch\":\"aarch64\",\"kernel\":\"Linux\",",
    "\"kernel_release\":\"6.1.0\",\"os\":\"linux\",\"os_id\":\"alpine\",",
    "\"os_version\":\"3.22.0\"}"
  ), fixed = TRUE)
  expect_match(s, paste0(
    "{\"path\":\"/etc/app.conf\",\"sha256\":\"5891b5b522d5df086d0ff0b110",
    "fbd9d21bb4fc7163af34d08286a2e846f6be03\",\"size\":6}"
  ), fixed = TRUE)
  expect_match(s, "\"packages\":[{\"from\":\"dpkg\",\"name\":\"zlib\"",
               fixed = TRUE)
  expect_false(grepl("box", s, fixed = TRUE))
  h <- nqenvsnap(root = m, include = "hostname", skip = c("mounts", "packages"))
  expect_match(h, "\"hostname\":\"box\"", fixed = TRUE)
  expect_match(h, "skipped: mounts", fixed = TRUE)
  expect_false(grepl("\"mounts\"", h, fixed = TRUE))
})

test_that("a config is read strictly", {
  expect_identical(nqenvcfg(list(env_keys = "LANG", x = "y")),
                   "config: unknown key \"x\" left out")
  expect_error(nqenvcfg(list(env_keys = "API_TOKEN")), "secret")
  expect_error(nqenvcfg(list(config_paths = "rel")), "absolute")
  expect_error(nqenvcfg("{\"skip\":[],\"skip\":[]}"))
  expect_error(nqenvsnap(include = "sysctls"), "include")
  expect_error(nqenvsnap(config = 1), "config")
})

test_that("differences are listed, and a like snapshot has none", {
  skip_on_os("windows") # Windows records the host only: no /proc, no packages
  m <- machine()
  Sys.setenv(NQRENVT = "a")
  on.exit(Sys.unsetenv("NQRENVT"))
  a <- nqenvsnap(list(env_keys = "NQRENVT"), root = m)
  expect_identical(nrow(nqenvdiff(a, a)), 0L)
  expect_identical(nrow(nqenvdiff(a, nqenvlike(a, root = m))), 0L)
  Sys.setenv(NQRENVT = "b")
  writeBin(charToRaw("10\n"), file.path(m, "proc/sys/vm/swappiness"))
  d <- nqenvdiff(a, nqenvlike(a, root = m))
  expect_identical(d, data.frame(
    section = c("sysctls", "env"), key = c("vm.swappiness", "NQRENVT"),
    was = c("60", "a"), now = c("10", "b"), stringsAsFactors = FALSE
  ))
  Sys.unsetenv("NQRENVT")
  d <- nqenvdiff(a, nqenvlike(a, root = m))
  expect_true(is.na(d$now[d$key == "NQRENVT"]))
})

test_that("a capsule sealed with env = TRUE holds and checks its snapshot", {
  d <- tempfile("nqcap")
  dir.create(d)
  writeLines("1", file.path(d, "a.txt"))
  k <- nqkeygen("ML-DSA-44")
  nqseal(d, k$sk, k$pk, "ML-DSA-44",
    env = TRUE,
    env_config = list(skip = "packages")
  )
  rec <- readLines(file.path(d, "noqtis.env.json"), warn = FALSE)
  expect_match(rec, "\"format\":\"noqtis-env-1\"", fixed = TRUE)
  expect_false(grepl("\"packages\"", rec, fixed = TRUE))
  r <- nqcheck(d, k$pk)
  expect_true(attr(r, "ok"))
  expect_true(any(grepl("noqtis.env.json", r$detail, fixed = TRUE)))
})

test_that("the arguments are checked", {
  expect_error(nqenvlike(1), "recorded")
  expect_error(nqenvdiff(1, "{}"), "one string")
  expect_error(nqenvsnap(skip = "nothing"), "skip")
  expect_error(nqenvsnap(config = list(env_keys = 1)), "character vector")
  expect_error(nqenvsnap(config = list("LANG")), "named list")
  expect_identical(nqenvcfg(list(env_keys = "LANG")), character())
})

test_that("a snapshot is written into a folder", {
  d <- tempfile("nqenvput")
  dir.create(d)
  p <- nqenvput(d, skip = c("packages", "sysctls", "mounts"))
  expect_identical(p, file.path(d, "noqtis.env.json"))
  expect_true(file.exists(p))
  expect_match(paste(readLines(p, warn = FALSE), collapse = ""),
               "noqtis-env-1", fixed = TRUE)
})

C <- function(f, ...) .Call(get(f, envir = asNamespace("noqtis")), ...)

test_that("the C entry points check what they are given", {
  expect_error(C("Cenv", NULL, NULL, "x"), "one integer")
  expect_error(C("Cenvput", tempdir(), NULL, NULL, "x"), "one integer")
  # 256: skip the package list, the slow part of the snapshot
  expect_error(C("Cenvput", file.path(tempdir(), "nqnone", "x"), NULL,
                 NULL, 256L), "environment")
  expect_error(nqenvsnap("{not json"), "environment")
})

test_that("a snapshot larger than the first buffer is grown into", {
  skip_on_os("windows") # a Windows variable holds at most 32767 characters
  big <- strrep("x", 1.5e6)
  Sys.setenv(NQRENVBIG = big)
  on.exit(Sys.unsetenv("NQRENVBIG"))
  s <- nqenvsnap(list(env_keys = "NQRENVBIG"),
                 skip = c("packages", "sysctls", "mounts"))
  expect_gt(nchar(s), 1.5e6)
})

test_that("escaped values come back from a difference as they were", {
  v <- "a\bb\fc\nd\re\tf\001g\\h\"i"
  Sys.setenv(NQRENVESC = v)
  on.exit(Sys.unsetenv("NQRENVESC"))
  a <- nqenvsnap(list(env_keys = "NQRENVESC"),
                 skip = c("packages", "sysctls", "mounts"))
  Sys.unsetenv("NQRENVESC")
  b <- nqenvlike(a)
  d <- nqenvdiff(a, b)
  expect_identical(d$was[d$key == "NQRENVESC"], v)
  expect_true(is.na(d$now[d$key == "NQRENVESC"]))
})
