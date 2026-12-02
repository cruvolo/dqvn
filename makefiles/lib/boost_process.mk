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
# The filesystem backend is an ABI choice, not a local preference.  A compiled
# Boost.Process is built with one backend (the distro packages, including
# MSYS2's libboost_process-mt, leave BOOST_PROCESS_USE_STD_FS off and use
# Boost.Filesystem).  The headers place a filesystem::path inside
# default_launcher, and the compiled library's functions read that object, so
# the caller must use the same backend or the launcher layout differs and the
# library reads the wrong offsets.  With a compiled library this file therefore
# does not define BOOST_PROCESS_USE_STD_FS and links Boost.Filesystem; only the
# header-only versions (before 1.86) use std::filesystem, which avoids a
# Boost.Filesystem dependency there.

BOOST_PROCESS_VERSION_NUM := $(shell CXX=$(CXX) sh $(TOPDIR)/tools/boost_version.sh 2>/dev/null | sed -n 1p)

# 108600 is the first version in which v2 is a compiled library.
ifeq ($(shell [ -n "$(BOOST_PROCESS_VERSION_NUM)" ] && \
              [ "$(BOOST_PROCESS_VERSION_NUM)" -ge 108600 ] && echo yes),yes)
  LIB_BOOST_PROCESS_linux = -lboost_process -lboost_filesystem
  LIB_BOOST_PROCESS_macos = -lboost_process -lboost_filesystem
  # MSYS2 keeps the historical "-mt" suffix on its Boost library names.
  LIB_BOOST_PROCESS_windows = -lboost_process-mt -lboost_filesystem-mt
  # The headers must import from the compiled library and use its backend.
  LIB_BOOST_PROCESS_DEFS += -DBOOST_PROCESS_DYN_LINK
else
  LIB_BOOST_PROCESS_DEFS += -DBOOST_PROCESS_USE_STD_FS
endif
LIB_BOOST_PROCESS = $(LIB_BOOST_PROCESS_$(OS))

# pidfd only exists in linux kernels 5.3 or newer.  is not detected at runtime.
LIB_BOOST_PROCESS_DEFS_linux += -DBOOST_PROCESS_V2_DISABLE_PIDFD_OPEN
LIB_BOOST_PROCESS_DEFS += $(LIB_BOOST_PROCESS_DEFS_$(OS))
