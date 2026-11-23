# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk
include $(TOPDIR)/makefiles/libdqvn_testsupport.mk

TESTEXES=dqvn-client-test$E

INCPATH += $(LIB_DQVN_INC)
INCPATH += $(LIB_DQVN_TESTSUPPORT_INC)
INCFLAGS += $(INC_CPPUNIT)

# The tests are black-box: they spawn the sibling client binary and check its
# stdout/stderr/exit code.  Hand the binary's path in so the tests stay
# build-dir agnostic (out/<build>-<os>/).  The client and the tests both need
# libdqvn.so at run time; dqvn-client-test_LDPATH below supplies it to the
# test process, and the spawned child inherits it via exec.
CPPFLAGS += -DDQVN_CLIENT_BIN='"$(TOPDIR)/client/src/$(OUTDIR)/dqvn-client$E"'

dqvn-client-test$E_CXXFILES = test_client.cpp
dqvn-client-test$E_OBJS = $(dqvn-client-test$E_CXXFILES:.cpp=$O)
# $(LIB_DQVN_TESTSUPPORT) comes before $(LIB_DQVN): the support archive depends
# on libdqvn, and GNU ld scans an archive only once on windows (see the note in
# lib/tests/Makefile).
dqvn-client-test$E_LIBS = $(LIB_DQVN_TESTSUPPORT) $(LIB_CPPUNIT) $(LIB_DQVN) $(LIB_BOOST_ASIO)
dqvn-client-test$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-client-test$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
