# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk
include $(TOPDIR)/makefiles/libdqvn_testsupport.mk

TESTEXES_linux=dqvn-node-test$E
TESTEXES_macos=dqvn-node-test$E
TESTEXES_windows=

INCPATH += $(LIB_DQVN_INC)
INCPATH += $(INC_CPPUNIT)
INCPATH += $(LIB_DQVN_TESTSUPPORT_INC)

# The tests are black-box: they spawn the sibling node binary and check its
# stdout/stderr/exit code.  Hand the binary's path in so the tests stay
# build-dir agnostic (out/<build>-<os>/).  The tests and the node both need
# libdqvn.so at run time; dqvn-node-test_LDPATH below supplies it to the
# test process, and the spawned child inherits it via exec.
CPPFLAGS += -DDQVN_NODE_BIN='"$(TOPDIR)/node/src/$(OUTDIR)/dqvn-node$E"'

dqvn-node-test$E_CXXFILES = test_node_main.cpp test_node_common.cpp test_node_cli.cpp \
	test_node_config.cpp test_node_discovery.cpp test_node_tcp.cpp test_node_peer.cpp \
	test_node_capacity.cpp test_node_client_cache.cpp
dqvn-node-test$E_OBJS = $(dqvn-node-test$E_CXXFILES:.cpp=$O)
dqvn-node-test$E_LIBS = $(LIB_DQVN) $(LIB_CPPUNIT) $(LIB_DQVN_TESTSUPPORT) $(LIB_BOOST_ASIO)
dqvn-node-test$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-node-test$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP)

# Fuzzer: continuous randomized TCP fuzzer for the node.  Built alongside
# the test binary but not run by `make test` (it requires CLI arguments).
# Links against libdqvn for Message/crypto classes used to construct valid
# DQVN frames during established-state tests.
# Usage: dqvn-fuzzer <duration_seconds> <host:port>
EXES_linux=dqvn-fuzzer$E
EXES_macos=dqvn-fuzzer$E
EXES_windows=

dqvn-fuzzer$E_CXXFILES = dqvn-fuzzer.cpp
dqvn-fuzzer$E_OBJS = $(dqvn-fuzzer$E_CXXFILES:.cpp=$O)
dqvn-fuzzer$E_LIBS = $(LIB_DQVN) $(LIB_DQVN_TESTSUPPORT) $(LIB_BOOST_ASIO)
dqvn-fuzzer$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-fuzzer$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
