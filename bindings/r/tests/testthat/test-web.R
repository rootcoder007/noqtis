# sets https_proxy to v; the function returned puts the old value back
setproxy <- function(v) {
  old <- Sys.getenv("https_proxy", NA)
  Sys.setenv(https_proxy = v)
  function() {
    if (is.na(old)) {
      Sys.unsetenv("https_proxy")
    } else {
      Sys.setenv(https_proxy = old)
    }
  }
}

test_that("nqhreq refuses what it must, without a network", {
  expect_error(nqhreq("ftp://example.org/"), "not an https://")
  expect_error(nqhreq("http://example.org/"), "http://")
  expect_error(nqhreq("https://example.org/", headers = c(Host = "x")),
               "noqtis's own")
  expect_error(nqhreq("https://example.org/", headers = c(X = "a\nb")),
               "control character")
  expect_error(nqhreq("https://example.org/", method = "CONNECT"),
               "method")
  expect_error(nqhreq("https://user@example.org/"), "host")
})

test_that("proxy options are checked, the password never shown", {
  expect_error(nqhreq("https://example.org/", proxy = "socks5://h:1"),
               "SOCKS")
  e <- tryCatch(nqhreq("https://example.org/",
                       proxy = "http://u:secret@h/p"),
                error = conditionMessage)
  expect_match(e, "path")
  expect_false(grepl("secret", e, fixed = TRUE))
  expect_error(nqhreq("https://example.org/", proxy = 1), "proxy")
  undo <- setproxy("https://u:secret@h:1")
  on.exit(undo())
  e <- tryCatch(nqhreq("https://example.org/", env = TRUE),
                error = conditionMessage)
  expect_match(e, "https_proxy.*over TLS")
  expect_false(grepl("secret", e, fixed = TRUE))
})

test_that("a server that never answers times out (loopback only)", {
  s <- NULL
  for (p in sample(40000:59999, 5)) {
    s <- tryCatch(serverSocket(p), error = function(e) NULL)
    if (!is.null(s)) break
  }
  skip_if(is.null(s), "no loopback port")
  on.exit(close(s))
  t0 <- Sys.time()
  expect_error(nqhreq(sprintf("http://127.0.0.1:%d/", p), plain = TRUE,
                      timeout = c(0, 1, 0)), "I/O|timed out|in time")
  expect_lt(as.numeric(difftime(Sys.time(), t0, units = "secs")), 10)
})

test_that("nqhreq against OpenSSL's s_server on the loopback", {
  skip_on_cran()
  pki <- normalizePath(file.path("..", "..", "..", "..", "tests", "vectors",
                                 "tls", "pki"), mustWork = FALSE)
  skip_if(!file.exists(file.path(pki, "root.pem")), "no test PKI")
  skip_if(!nzchar(Sys.which("openssl")), "no openssl")
  p <- sample(40000:59999, 1)
  log <- tempfile()
  on.exit(unlink(log))
  # -naccept 2: it ends after the two requests below
  args <- c("s_server", "-accept", p, "-www", "-naccept", 2,
            "-cert", file.path(pki, "rsa.pem"),
            "-key", file.path(pki, "rsa.key"),
            "-cert_chain", file.path(pki, "inter.pem"))
  system2("openssl", args, stdout = log, stderr = log, wait = FALSE)
  # without env = TRUE the variables are not read
  undo <- setproxy("http://127.0.0.1:1")
  on.exit(undo(), add = TRUE)
  for (i in 1:50) {
    if (any(grepl("ACCEPT", readLines(log, warn = FALSE), fixed = TRUE))) break
    Sys.sleep(0.1)
  }
  r <- nqhreq(sprintf("https://localhost:%d/", p),
              ca = readBin(file.path(pki, "root.pem"), "raw", 1e5))
  expect_identical(r$code, 200L)
  expect_true(r$tls[1] %in% c(0x0303L, 0x0304L))
  f <- tempfile()
  on.exit(unlink(f), add = TRUE)
  expect_error(nqhreq(sprintf("https://localhost:%d/", p), file = f),
               "valid path|trust")
  expect_false(file.exists(f))
})

test_that("nqhreq fetches over https (NQNET=1 only)", {
  skip_if_not(identical(Sys.getenv("NQNET"), "1"), "NQNET is not 1")
  r <- nqhreq("https://www.example.com/")
  expect_identical(r$code, 200L)
  expect_gt(length(r$body), 0)
  expect_true("content-type" %in% names(r$headers))
  f <- tempfile()
  on.exit(unlink(f))
  r <- nqhreq("https://www.example.com/", file = f)
  expect_length(r$body, 0L)
  expect_gt(file.size(f), 0)
})
