# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk
include $(TOPDIR)/makefiles/libdqvn_testsupport.mk

TESTEXES=dqvn-node-test$E

INCPATH += $(LIB_DQVN_INC)
INCPATH += $(LIB_DQVN_TESTSUPPORT_INC)
# ConnectionIndex.h is a node-internal header with no compiled half; the
# lookup unit tests include it directly.
INCPATH += $(TOPDIR)/node/src
INCFLAGS += $(INC_CPPUNIT)

# The tests are black-box: they spawn the sibling node binary and check its
# stdout/stderr/exit code.  Hand the binary's path in so the tests stay
# build-dir agnostic (out/<build>-<os>/).  The tests and the node both need
# libdqvn.so at run time; dqvn-node-test_LDPATH below supplies it to the
# test process, and the spawned child inherits it via exec.
CPPFLAGS += -DDQVN_NODE_BIN='"$(TOPDIR)/node/src/$(OUTDIR)/dqvn-node$E"'
CPPFLAGS += -DDQVN_NODE_REMOTE_BIN='"$(TOPDIR)/node/src/$(OUTDIR)/dqvn-node-remote$E"'
CPPFLAGS += -DDQVN_NODE_STORE_BIN='"$(TOPDIR)/node/src/$(OUTDIR)/dqvn-node-store$E"'
CPPFLAGS += -DDQVN_CLIENT_BIN='"$(TOPDIR)/client/src/$(OUTDIR)/dqvn-client$E"'

dqvn-node-test$E_CXXFILES = test_node_main.cpp test_node_common.cpp test_node_cli.cpp \
	test_node_config.cpp test_node_discovery.cpp test_node_tcp.cpp test_node_peer.cpp \
	test_node_hello_replay.cpp test_node_framing.cpp test_node_capacity.cpp \
	test_node_msg_id.cpp test_node_client_cache.cpp test_node_process.cpp \
	test_node_header_type.cpp test_node_hello_network_params.cpp test_node_store_cli.cpp \
	test_node_callsign_key.cpp test_node_connection_lookup.cpp \
	test_node_source_route.cpp test_node_submission_ack.cpp \
	test_node_submission.cpp test_node_sync.cpp test_qsl_provenance.cpp \
	test_qsl_publish.cpp test_qsl_receive.cpp test_qsl_catchup.cpp \
	test_qsl_e2e_common.cpp test_qsl_end_to_end.cpp \
	test_qsl_conflict_e2e.cpp test_qsl_catchup_e2e.cpp \
	test_qsl_crash_e2e.cpp test_qsl_import_e2e.cpp test_node_key_query.cpp
dqvn-node-test$E_OBJS = $(dqvn-node-test$E_CXXFILES:.cpp=$O)
# $(LIB_DQVN_TESTSUPPORT) comes before $(LIB_DQVN): the support archive depends
# on libdqvn, and GNU ld scans an archive only once (see the note in
# lib/tests/Makefile).
dqvn-node-test$E_LIBS = $(LIB_DQVN_TESTSUPPORT) $(LIB_CPPUNIT) $(LIB_DQVN) $(LIB_BOOST_ASIO)
dqvn-node-test$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-node-test$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP)

# Fuzzer: continuous randomized TCP fuzzer for the node.  Built alongside
# the test binary but not run by `make test` (it requires CLI arguments).
# Links against libdqvn for Message/crypto classes used to construct valid
# DQVN frames during established-state tests.
# Usage: dqvn-fuzzer <duration_seconds> <host:port>
EXES=dqvn-fuzzer$E

dqvn-fuzzer$E_CXXFILES = dqvn-fuzzer.cpp
dqvn-fuzzer$E_OBJS = $(dqvn-fuzzer$E_CXXFILES:.cpp=$O)
dqvn-fuzzer$E_LIBS = $(LIB_DQVN_TESTSUPPORT) $(LIB_DQVN) $(LIB_BOOST_ASIO)
dqvn-fuzzer$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-fuzzer$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
