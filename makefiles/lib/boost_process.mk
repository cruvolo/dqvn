# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# boost_process.mk
#
# use to pull in Boost.Process
#
# Boost.Process v2 (boost/process/v2.hpp) is header-only through Boost 1.85 and
# a compiled library from 1.86 on.  The link flag therefore depends on the
# installed version, which tools/boost_version.sh reports from the compiler's
# view of the headers (its first line is the numeric BOOST_VERSION).  On the
# header-only versions the flag list stays empty.
#
# BOOST_PROCESS_USE_STD_FS selects std::filesystem for the headers' path
# alias instead of boost::filesystem, which the project already uses.  From
# Boost 1.87 the compiled library no longer carries the path symbols, so the
# define only affects the caller's headers.

BOOST_PROCESS_VERSION_NUM := $(shell CXX=$(CXX) sh $(TOPDIR)/tools/boost_version.sh 2>/dev/null | sed -n 1p)

# 108600 is the first version in which v2 is a compiled library.
ifeq ($(shell [ -n "$(BOOST_PROCESS_VERSION_NUM)" ] && \
              [ "$(BOOST_PROCESS_VERSION_NUM)" -ge 108600 ] && echo yes),yes)
  LIB_BOOST_PROCESS_linux = -lboost_process
  LIB_BOOST_PROCESS_macos = -lboost_process
  # MSYS2 keeps the historical "-mt" suffix on its Boost library names.
  LIB_BOOST_PROCESS_windows = -lboost_process-mt
endif
LIB_BOOST_PROCESS = $(LIB_BOOST_PROCESS_$(OS))

LIB_BOOST_PROCESS_DEFS = -DBOOST_PROCESS_USE_STD_FS
