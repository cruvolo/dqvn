# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# boost_program_options.mk
#
# use to pull in Boost.Program_options, the boost command-line parsing library

# Boost.Program_options is a compiled library (not header-only).  Debian does
# not ship a pkg-config file for boost, so unlike the other third-party modules
# here the flags are hardcoded rather than queried via pkgconf.
LIB_BOOST_PROGRAM_OPTIONS = -lboost_program_options

# Build against the shared Boost.Program_options library:
# BOOST_PROGRAM_OPTIONS_DYN_LINK selects the shared-library import/export
# declarations in its headers.  Like BOOST_LOG_DYN_LINK it is a preprocessor
# flag rather than an include path, so add it to the component's CPPFLAGS (it
# cannot ride in INCPATH, which gets a -I prefix).
LIB_BOOST_PROGRAM_OPTIONS_DEFS = -DBOOST_ALL_DYN_LINK \
				 -DBOOST_FILESYSTEM_NO_DEPRECATED \
				 -DBOOST_SYSTEM_NO_DEPRECATED \
				 -DBOOST_ASIO_NO_DEPRECATED
