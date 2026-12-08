# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# The noqtis module: module.o, and the objects of the static library it
# is built against, into one module.a, as the other modules do. Set
# NOQTIS_INCLUDE_PATH to the directory holding noqtis.h and
# NOQTIS_LIB_PATH to libnoqtis.a.

all: module.a

CXXFLAGS += -Wall -Wextra -Werror -std=c++17 -I ../../include -I ../../fuzzing-headers/include -DFUZZING_HEADERS_NO_IMPL -I $(NOQTIS_INCLUDE_PATH)

ifneq (,$(findstring fsanitize=memory,$(CFLAGS)))
	CXXFLAGS += -DSANITIZER_MSAN
endif

module.a: module.o
	test $(NOQTIS_LIB_PATH)
	rm -rf module.a
	rm -rf tmp/
	mkdir tmp/
	cd tmp && ar x $(NOQTIS_LIB_PATH)
	ar rcs module.a module.o tmp/*.o
	ranlib module.a

module.o: module.cpp module.h
	test $(NOQTIS_INCLUDE_PATH)
	$(CXX) $(CXXFLAGS) -fPIC -c module.cpp -o module.o

clean:
	rm -rf *.o module.a tmp/
