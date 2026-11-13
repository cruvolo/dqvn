# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk

TESTEXES_linux=dqvn-node-test$E
TESTEXES_macos=dqvn-node-test$E
TESTEXES_windows=
TESTEXES=$(TESTEXES_$(OS))

INCPATH += $(LIB_DQVN_INC)
INCPATH += $(INC_CPPUNIT)

# The tests are black-box: they spawn the sibling node binary and check its
# stdout/stderr/exit code.  Hand the binary's path in so the tests stay
# build-dir agnostic (out/<build>-<os>/).  The tests and the node both need
# libdqvn.so at run time; dqvn-node-test_LDPATH below supplies it to the
# test process, and the spawned child inherits it via exec.
CPPFLAGS += -DDQVN_NODE_BIN='"$(TOPDIR)/node/src/$(OUTDIR)/dqvn-node$E"'

dqvn-node-test_CXXFILES = test_node_main.cpp test_node_common.cpp test_node_cli.cpp \
	test_node_config.cpp test_node_discovery.cpp test_node_tcp.cpp test_node_peer.cpp \
	test_node_capacity.cpp test_node_client_cache.cpp
dqvn-node-test_OBJS = $(dqvn-node-test_CXXFILES:.cpp=$O)
dqvn-node-test_LIBS = $(LIB_DQVN) $(LIB_CPPUNIT)
dqvn-node-test_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-node-test: $(dqvn-node-test_OBJS)

# Fuzzer: continuous randomized TCP fuzzer for the node.  Built alongside
# the test binary but not run by `make test` (it requires CLI arguments).
# Links against libdqvn for Message/crypto classes used to construct valid
# DQVN frames during established-state tests.
# Usage: dqvn-fuzzer <duration_seconds> <host:port>
EXES_linux=dqvn-fuzzer$E
EXES_macos=dqvn-fuzzer$E
EXES_windows=
EXES += $(EXES_$(OS))

dqvn-fuzzer_CXXFILES = dqvn-fuzzer.cpp
dqvn-fuzzer_OBJS = $(dqvn-fuzzer_CXXFILES:.cpp=$O)
dqvn-fuzzer_LIBS = $(LIB_DQVN)
dqvn-fuzzer_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-fuzzer: $(dqvn-fuzzer_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
