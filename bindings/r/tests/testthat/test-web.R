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

test_that("nqhreq fetches over https (NQNET=1 only)", {
  skip_if_not(identical(Sys.getenv("NQNET"), "1"), "NQNET is not 1")
  r <- nqhreq("https://www.example.com/")
  expect_identical(r$code, 200L)
  expect_true(length(r$body) > 0)
  expect_true("content-type" %in% names(r$headers))
  f <- tempfile()
  on.exit(unlink(f))
  r <- nqhreq("https://www.example.com/", file = f)
  expect_identical(length(r$body), 0L)
  expect_true(file.size(f) > 0)
})
