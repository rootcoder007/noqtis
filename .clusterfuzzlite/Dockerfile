# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# ClusterFuzzLite build image (.github/workflows/cflite.yml): the same
# build as OSS-Fuzz's (fuzz/oss-fuzz/), from the checked-out source
# instead of a clone of main.
FROM gcr.io/oss-fuzz-base/base-builder@sha256:d9bf91061d4c1d572020257beac08ab3ec891031ef1b1ca66bc83ca06c34a82e
COPY . $SRC/noqtis
WORKDIR $SRC/noqtis
COPY fuzz/oss-fuzz/build.sh $SRC/
