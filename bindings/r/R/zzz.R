# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)

# The progress bar of the long calls on the R console (rnq.c, rbar): in an
# interactive session unless NOQTIS_PROGRESS is "0", or anywhere with "1";
# nqhooks(progress = ) replaces it for its expression.
.onLoad <- function(libname, pkgname) {
  e <- Sys.getenv("NOQTIS_PROGRESS")
  on <- e == "1" || (e != "0" && interactive())
  utf8 <- isTRUE(l10n_info()[["UTF-8"]]) || .Platform$OS.type == "windows"
  .Call(Cbar, on, utf8)
  invisible()
}
