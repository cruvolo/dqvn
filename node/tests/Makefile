# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk

TESTEXES=dqvn-node-test$E

INCPATH += $(LIB_DQVN_INC)
INCPATH += $(INC_CPPUNIT)

# The tests are black-box: they spawn the sibling node binary and check its
# stdout/stderr/exit code.  Hand the binary's path in so the tests stay
# build-dir agnostic (out/<build>-<os>/).  The tests and the node both need
# libdqvn.so at run time; dqvn-node-test_LDPATH below supplies it to the
# test process, and the spawned child inherits it via exec.
CPPFLAGS += -DDQVN_NODE_BIN='"$(TOPDIR)/node/src/$(OUTDIR)/dqvn-node$E"'

dqvn-node-test_CXXFILES = test_node.cpp
dqvn-node-test_OBJS = $(dqvn-node-test_CXXFILES:.cpp=$O)
dqvn-node-test_LIBS = $(LIB_DQVN) $(LIB_CPPUNIT)
dqvn-node-test_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-node-test: $(dqvn-node-test_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
