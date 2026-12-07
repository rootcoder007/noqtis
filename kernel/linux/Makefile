# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# make                  both modules, for the running kernel
# make KDIR=<tree>      for another kernel's build tree
# make KCFLAGS=-Werror  warnings as errors (CI)

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -rf out

.PHONY: all clean
