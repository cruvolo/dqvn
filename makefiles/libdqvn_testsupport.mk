# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# libdqvn_testsupport.mk
#
# use to pull in the test-support archive, libdqvn_testsupport.a
#
# The archive holds the portable process, socket, temp-dir, environment, and
# terminal helpers the library, node, and client test suites share (see
# lib/tests/support/test_support.h).  It is built by lib/tests/support through
# the traversal in lib/tests/Makefile, so an executable linking it only needs
# the include path while compiling and the archive path while linking.
#
# The archive's process code uses Boost.Process v2, which is header-only before
# Boost 1.86 and a compiled library from 1.86 on; boost_process.mk adds the
# matching link flag.  The flag is carried here so every test binary that links
# the archive gets it, rather than each component Makefile repeating it.

include $(TOPDIR)/makefiles/lib/boost_process.mk

LIB_DQVN_TESTSUPPORT_LDPATH = $(TOPDIR)/lib/tests/support/$(OUTDIR)
LIB_DQVN_TESTSUPPORT_DEP = $(LIB_DQVN_TESTSUPPORT_LDPATH)/libdqvn_testsupport$A

LIB_DQVN_TESTSUPPORT = -L$(LIB_DQVN_TESTSUPPORT_LDPATH) -ldqvn_testsupport \
	$(LIB_BOOST_PROCESS)
LIB_DQVN_TESTSUPPORT_INC = $(TOPDIR)/lib/tests/support

# The archive is built by the lib/tests/support sub-make (via subdirs).
# Claiming its path with an empty recipe keeps the generic "%$(a)" rule in
# rules.mk from matching it: that rule prepends $(outdir)/ to the target
# without stripping the directory, so it would archive into
# "$(outdir)/<absolute path>".  The order-only prerequisite runs the sub-makes
# first, so the archive exists before any test binary links it.
$(LIB_DQVN_TESTSUPPORT_DEP): | subdirs ;