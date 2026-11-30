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

test_that("nqhreq sends the header lines and splits the reply's head", {
  got <- new.env()
  local_mocked_bindings(.hreq = function(...) {
    got$v <- list(...)[[3L]]
    list(code = 200L, body = raw(0L),
         head = paste0("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n",
                       "X-A:  b \r\n\r\n"))
  })
  r <- nqhreq("https://a.test/", headers = c(Accept = "text/plain", B = "c"))
  expect_identical(got$v, "Accept: text/plain\r\nB: c\r\n")
  expect_identical(r$headers, c("content-type" = "text/plain", "x-a" = "b"))
})

# a plain HTTP server in a child R: one reply, the port written to pf
child_srv <- function(pf) {
  sc <- tempfile(fileext = ".R")
  writeLines(c(
    sprintf("pf <- %s", deparse(pf)),
    r"(for (p in sample(40000:59999, 20)) {
      s <- tryCatch(serverSocket(p), error = function(e) NULL)
      if (!is.null(s)) break
    }
    writeLines(as.character(p), paste0(pf, ".t"))
    file.rename(paste0(pf, ".t"), pf)
    k <- socketAccept(s, blocking = TRUE, open = "r+b", timeout = 30)
    h <- ""
    while (!endsWith(h, "\r\n\r\n")) {
      h <- paste0(h, rawToChar(readBin(k, "raw", 1L)))
    }
    writeBin(charToRaw(paste0("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
                              "X-A: b\r\n\r\nok")), k)
    close(k)
    close(s))"
  ), sc)
  rt <- Sys.getenv("R_TESTS", NA)
  Sys.unsetenv("R_TESTS") # R CMD check's startup file is not the child's
  on.exit(if (!is.na(rt)) Sys.setenv(R_TESTS = rt))
  system2(file.path(R.home("bin"), "Rscript"), c("--vanilla", sc),
          wait = FALSE, stdout = FALSE, stderr = FALSE)
}

test_that("nqhreq writes a 2xx body to a file (a loopback server)", {
  pf <- tempfile()
  child_srv(pf)
  for (i in 1:300) if (!file.exists(pf)) Sys.sleep(0.1)
  skip_if(!file.exists(pf), "the child R did not start its server")
  out <- tempfile()
  r <- nqhreq(sprintf("http://127.0.0.1:%s/x", readLines(pf)), plain = TRUE,
              file = out, timeout = c(10, 10, 20))
  expect_identical(r$code, 200L)
  expect_identical(r$headers[["x-a"]], "b")
  expect_identical(readBin(out, "raw", 10L), charToRaw("ok"))
})

test_that("the C interface checks what reaches it", {
  q <- function(url = "http://127.0.0.1:1/", tm = c(0L, 0L, 1L), max = 0,
                npx = NULL, file = NULL) {
    .hreq(url, "GET", NULL, NULL, NULL, max, tm, 0L, 1L, file, NULL, npx)
  }
  expect_error(q(url = 1), "'url' must be one string")
  expect_error(q(tm = 1:2), "'timeout' must be three integers")
  expect_error(q(max = -1), "'max' must be one number")
  expect_error(q(npx = 1), "'noproxy' must be NULL or one string")
  expect_error(q(npx = "a.test"), "cannot connect|I/O")
  expect_error(q(file = tempdir()), "cannot write the file")
})

test_that("a body and anchors given as text reach the C call as bytes", {
  got <- new.env()
  local_mocked_bindings(.hreq = function(...) {
    got$v <- list(...)[4:5]
    list(code = 200L, body = raw(0L), head = "HTTP/1.1 200 OK\r\n\r\n")
  })
  nqhreq("https://a.test/", method = "POST", body = "h\u00e9", ca = "PEM")
  expect_identical(got$v,
                   list(charToRaw(enc2utf8("h\u00e9")), charToRaw("PEM")))
})
