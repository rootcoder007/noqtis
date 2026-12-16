# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# ClusterFuzzLite build image (.github/workflows/cflite.yml): the same
# build as OSS-Fuzz's (fuzz/oss-fuzz/), from the checked-out source
# instead of a clone of main.
FROM gcr.io/oss-fuzz-base/base-builder@sha256:2c4bb830ab74f9ade2249dbd79755d9fe9558f3f8c384b61b78bfc3f63561349
COPY . $SRC/noqtis
WORKDIR $SRC/noqtis
COPY fuzz/oss-fuzz/build.sh $SRC/
