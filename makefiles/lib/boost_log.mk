# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# boost_log.mk
#
# use to pull in Boost.Log, the boost logging library

# Boost.Log is a compiled library (not header-only), and it depends on several
# other compiled Boost libraries (thread, filesystem, chrono, system, date_time,
# regex).  Debian does not ship a pkg-config file for boost, so unlike the other
# third-party modules here the flags are hardcoded rather than queried via
# pkgconf.
#
# MSYS2's mingw-w64 boost package keeps the historical "-mt" suffix on its
# libraries and ships no separate Boost.Regex library (its Boost.Log is
# self-contained), so the Windows list differs.
LIB_BOOST_LOG_linux = -lboost_log -lboost_thread -lboost_chrono -lboost_filesystem -lboost_date_time -lboost_regex
LIB_BOOST_LOG_macos = $(LIB_BOOST_LOG_linux)
LIB_BOOST_LOG_windows = -lboost_log-mt -lboost_thread-mt -lboost_chrono-mt -lboost_filesystem-mt \
                        -lboost_date_time-mt
LIB_BOOST_LOG = $(LIB_BOOST_LOG_$(OS))

# Build against the shared Boost.Log library: BOOST_ALL_DYN_LINK selects the
# shared-library import/export declarations in the Boost.Log headers, and must
# be defined before any <boost/log/...> header is included.  It is a
# preprocessor flag rather than an include path, so add it to the component's
# CPPFLAGS (it cannot ride in INCPATH, which gets a -I prefix).
LIB_BOOST_LOG_DEFS = -DBOOST_ALL_DYN_LINK \
                     -DBOOST_FILESYSTEM_NO_DEPRECATED \
                     -DBOOST_SYSTEM_NO_DEPRECATED \
                     -DBOOST_ASIO_NO_DEPRECATED
