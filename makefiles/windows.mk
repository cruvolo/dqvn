# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# windows.mk -- native win64 build config
#
# Build from the MSYS2 MINGW64 environment, where gcc/g++ are the mingw-w64
# native compilers and the third-party libraries (openssl, boost, argon2,
# nlohmann-json, cppunit) are installed as mingw-w64 packages.  The build
# system itself is the same POSIX make/shell used on Linux and macOS.
#

CC=gcc
CXX=g++
AR=ar

ARCREATE = crs

PERL=perl
TOUCH=touch
MKDIR=mkdir
MKDIRALL=$(MKDIR) -p
CTAGS=ctags
INSTALL=install

# file extensions for this platform
# D = dynamic libs; A = static libs; O = object files; E = exes
D:=.dll
A:=.a
O:=.o
E:=.exe

CFLAGS += -Wall -Wextra -Wpedantic -Werror
# Windows 10 APIs
CFLAGS += -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00
CXXFLAGS += -xc++ -std=c++17

# A DLL needs an import library for the executables that link against it.
# $* is the target stem (e.g. libdqvn), so this writes libdqvn.dll.a next to
# the DLL, where -L$(OUTDIR) -ldqvn finds it.
SOFLAGS += -shared $(LDFLAGS) -Wl,--out-implib,$(OUTDIR)/$*.dll.a

# Windows finds DLLs through PATH.  The test rule assembles the value in the
# MSYS2 shell, whose PATH is a colon-separated POSIX list; the MSYS2 runtime
# converts that list (including the directory this build adds) to the native
# semicolon-separated form when it starts the test binary.  Using ':' here keeps
# the shell-side list one consistent format.
LDPATHVAR = PATH
LDPATHSEP = :


# debug options
# no optimization, debug, want symbols
ifeq ($(BUILD), debug)
  CFLAGS += -O0 -g
  CPPFLAGS += -DDEBUG -UNDEBUG
endif

# address and undefined behavior sanitization
ifeq ($(BUILD), san)
  CFLAGS += -fsanitize=address,undefined -O0 -g
  CPPFLAGS += -DDEBUG -UNDEBUG
  LDFLAGS += -fsanitize=address,undefined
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
