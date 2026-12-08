# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The words of inst/WORDLIST for the aspell check of R CMD check
# (CRAN incoming); .aspell/noqtis.rds is made from it with
# the words of letters only (aspell takes no others):
# w <- readLines("inst/WORDLIST"); w <- grep("^[A-Za-z]+$", w, value = TRUE)
# saveRDS(w, ".aspell/noqtis.rds", version = 2)
Rd_files <- vignettes <- R_files <- description <-
  list(encoding = "UTF-8", language = "en",
       dictionaries = c("en_stats", "noqtis"))
