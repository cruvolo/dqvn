# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# linux.mk -- linux build config
#

CC=/usr/bin/gcc
CXX=/usr/bin/g++
AR=/usr/bin/ar

ARCREATE = crs

PERL=/usr/bin/perl
TOUCH=/bin/touch
MKDIR=/bin/mkdir
MKDIRALL=$(MKDIR) -p
CTAGS=/usr/bin/ctags
INSTALL=/usr/bin/install

# file extensions for this platform
# D = dynamic libs; A = static libs; O = object files; E = exes
D:=.so
A:=.a
O:=.o
E:=

CFLAGS += -fPIC -Wall -Wextra -Wpedantic
# on low memory systems (size/speed compile-time tradeoff):
# CFLAGS += --param ggc-min-expand=10 --param ggc-min-heapsize=8192
CXXFLAGS += -xc++ -std=c++17

#LDFLAGS += -L$(ISVINSTDIR)/lib
SOFLAGS += -shared $(LDFLAGS)

# Loader search path variable used by the test rule in rules.mk
LDPATHVAR = LD_LIBRARY_PATH
LDPATHSEP = :

# debug options
# no optimization, debug, want symbols, treat warnings as errors
ifeq ($(BUILD), debug)
  CFLAGS += -O0 -g -Werror
  CPPFLAGS += -DDEBUG -UNDEBUG
endif

# address and undefined behavior sanitization
ifeq ($(BUILD), san)
  CFLAGS += -fsanitize=address,undefined -O0 -g
  CPPFLAGS += -DDEBUG -UNDEBUG
  LDFLAGS += -fsanitize=address,undefined
  # LeakSanitizer runs with the suppressions of lib/tests/lsan.supp, which cover
  # the io_context dqvn_test::io_context_for_test() leaks on purpose.  Without
  # them every run reports that graph and the test rule fails on it.
  TEST_ENV += LSAN_OPTIONS=suppressions=$(TOPDIR)/lib/tests/lsan.supp
endif

# ship options
# optimize, no debug, want symbols (for core file debugging)
ifeq ($(BUILD), ship)
  CFLAGS += -O3 -g
  CPPFLAGS += -UDEBUG -DNDEBUG
endif

CCMD = $(CC) -c $(CFLAGS) $(CPPFLAGS) -o $(OUTDIR)/$@ $<
CPPCMD = $(CC) -E -dD -dI $(CFLAGS) $(CPPFLAGS) -o $(OUTDIR)/$@ $<
CASMCMD = $(CC) -S -fverbose-asm $(CFLAGS) $(CPPFLAGS) -o $(OUTDIR)/$@ $<

CXXCMD = $(CXX) -c $(CFLAGS) $(CPPFLAGS) $(CXXFLAGS) -o $(OUTDIR)/$@ $<
CXXPPCMD = $(CXX) -E -dD -dI $(CFLAGS) $(CPPFLAGS) $(CXXFLAGS) \
	   -o $(OUTDIR)/$@ $<
CXXASMCMD = $(CXX) -S -fverbose-asm $(CFLAGS) $(CPPFLAGS) $(CXXFLAGS) \
	    -o $(OUTDIR)/$@ $<

LINKCMD = $(CC) -o $(OUTDIR)/$@
CXXLINKCMD = $(CXX) -o $(OUTDIR)/$@

DEPENDCXX = $(CXX) -M $(CFLAGS) $(CPPFLAGS) $(CXXFLAGS)
DEPENDCC = $(CC) -M $(CFLAGS) $(CPPFLAGS)

