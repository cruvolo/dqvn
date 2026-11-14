# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# boost_asio.mk
#
# use to pull in Boost.Asio, the boost asynchronous I/O library

# Boost.Asio has been header-only since Boost 1.66; the one compiled Boost
# library it needs is Boost.System (boost::system::error_code), which Debian
# still ships as a shared library.  Debian does not ship a pkg-config file for
# boost, so like the other third-party modules here the flags are hardcoded
# rather than queried via pkgconf.
# Boost.Asio's Windows IOCP backend calls AcceptEx() and GetAcceptExSockaddrs(),
# which live in mswsock, in addition to the winsock socket API in ws2_32.
# Asio's connect_pipe() implementation (used by Boost.Process to capture a
# child's stdout/stderr) generates the pipe name with BCryptGenRandom(), which
# lives in the system bcrypt.dll; mingw-w64 ships its import library as part of
# the toolchain, so no separate package is needed.  The other platforms use the
# C library.
LIB_BOOST_ASIO_windows = -lws2_32 -lmswsock -lbcrypt
LIB_BOOST_ASIO = $(LIB_BOOST_ASIO_$(OS))

# Boost.Asio auto-selects the platform's native reactor, epoll on Linux and
# kqueue on macOS, with select() as the portable fallback.  These block in the
# kernel when the event loop is idle, so the node consumes no CPU while waiting
# for work, and the native reactors also support boost::asio::signal_set (which
# the select() reactor cannot observe), keeping daemon shutdown portable across
# Linux, macOS, and Windows.

LIB_BOOST_ASIO_DEFS = -DBOOST_ALL_DYN_LINK \
		      -DBOOST_FILESYSTEM_NO_DEPRECATED \
		      -DBOOST_SYSTEM_NO_DEPRECATED \
		      -DBOOST_ASIO_NO_DEPRECATED
