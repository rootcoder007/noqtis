#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# tests/stk/run.sh TSTK: runs tstk with the main thread limited to 128 KiB
# of stack too (ulimit -s 128, where the shell has it), as on Alpine.
(ulimit -s 128) 2>/dev/null && ulimit -s 128
exec "$1"
