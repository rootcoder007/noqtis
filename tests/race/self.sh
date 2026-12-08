# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# shellcheck shell=sh disable=SC2154 # set by tests/race/run.sh
# The judge itself (sourced first by tests/race/run.sh): a write through
# a link at an output's name and a copy of what a link points at must
# each be caught, or every check after this one could pass for nothing.
# POSIX sh only.

m0=$bad
ln -s "$c/$cname" o1
ln -s "$c/$cname" o2
{
  once "self: a write through a link" sh -c 'printf x >o1'
  once "self: a copy of what a link points at" cp o2 o3
} 2>/dev/null
if [ $((bad - m0)) = 2 ]; then
  bad=$m0
else
  bad=$m0
  fail "self" "the judge missed a fault planted for it"
fi
rm -f o1 o2 o3
