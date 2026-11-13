# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk

TESTEXES_linux=dqvn-client-test$E
TESTEXES_macos=dqvn-client-test$E
TESTEXES_windows=
TESTEXES=$(TESTEXES_$(OS))

INCPATH += $(LIB_DQVN_INC)
INCPATH += $(INC_CPPUNIT)

# The tests are black-box: they spawn the sibling client binary and check its
# stdout/stderr/exit code.  Hand the binary's path in so the tests stay
# build-dir agnostic (out/<build>-<os>/).  The client and the tests both need
# libdqvn.so at run time; dqvn-client-test_LDPATH below supplies it to the
# test process, and the spawned child inherits it via exec.
CPPFLAGS += -DDQVN_CLIENT_BIN='"$(TOPDIR)/client/src/$(OUTDIR)/dqvn-client$E"'

dqvn-client-test_CXXFILES = test_client.cpp
dqvn-client-test_OBJS = $(dqvn-client-test_CXXFILES:.cpp=$O)
dqvn-client-test_LIBS = $(LIB_DQVN) $(LIB_CPPUNIT)
dqvn-client-test_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-client-test: $(dqvn-client-test_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
