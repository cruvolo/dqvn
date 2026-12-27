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

# The harness self-test reports the flags the test-support archive was built
# with.  That archive is compiled by another make invocation (lib/tests/support),
# so a copy left over from a build with different flags is the one failure a
# single define cannot reveal: it would silently test the wrong code.  The
# support Makefile writes its flags to this file, and the test reads it.
CPPFLAGS += -DDQVN_TESTSUPPORT_BUILD_FLAGS='"$(LIB_DQVN_TESTSUPPORT_LDPATH)/build-flags.txt"'

# The harness self-test includes the Boost.Asio and Boost.Process headers
# directly to report which reactor and wait handle the build selected, so it
# must be compiled with the same feature defines as the archive it exercises.
CPPFLAGS += $(LIB_BOOST_ASIO_DEFS) $(LIB_BOOST_PROCESS_DEFS)

dqvn-client-test$E_CXXFILES = test_client.cpp test_client_keys.cpp \
	test_client_submit.cpp test_client_persistence.cpp \
	test_client_key_query.cpp test_client_qsl_ingestion.cpp \
	test_client_qsl_subscribe.cpp test_client_hello.cpp \
	test_harness_selftest.cpp
dqvn-client-test$E_OBJS = $(dqvn-client-test$E_CXXFILES:.cpp=$O)
# $(LIB_DQVN_TESTSUPPORT) comes before $(LIB_DQVN): the support archive depends
# on libdqvn, and GNU ld scans an archive only once on windows (see the note in
# lib/tests/Makefile).
dqvn-client-test$E_LIBS = $(LIB_DQVN_TESTSUPPORT) $(LIB_CPPUNIT) $(LIB_DQVN) $(LIB_BOOST_ASIO)
dqvn-client-test$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-client-test$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
