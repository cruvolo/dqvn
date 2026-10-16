# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk
include $(TOPDIR)/makefiles/lib/boost_log.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk

# irc-client-harness connects to a real IRC server, so it is built by `make`
# but deliberately NOT run by `make test` (there is no server to connect to in
# CI); the mock-server unit tests in test_irc_client.cpp cover the behavior.
TESTEXES=strptime-test$E adif-strptime-probe$E dqvn-lib-test$E
EXES=irc-client-harness$E

INCPATH += ../include
INCPATH += $(INC_CPPUNIT)

# The test sources include Log.h (and thus Boost.Log headers), so the shared-
# library define must precede them; see boost_log.mk.
CPPFLAGS += $(LIB_BOOST_LOG_DEFS)

dqvn-lib-test_CXXFILES = test_suite_main.cpp test_base64_bytes.cpp test_hash_profile.cpp \
	test_platform_public_ip.cpp test_platform_diagnostic.cpp test_timestamp_qso.cpp \
	test_log.cpp test_dqvn.cpp test_dqvn_crypto.cpp test_irc_client.cpp test_config.cpp \
	test_peer_cache.cpp test_write_queue.cpp \
	test_connection_manager_common.cpp test_connection_manager_connect.cpp \
	test_connection_manager_handshake.cpp test_connection_manager_session.cpp \
	test_connection_manager_validation.cpp test_connection_manager_discovery.cpp \
	test_connection_manager_selection.cpp
dqvn-lib-test_OBJS = $(dqvn-lib-test_CXXFILES:.cpp=$O)
dqvn-lib-test_LIBS = $(LIB_DQVN) $(LIB_CPPUNIT) $(LIB_BOOST_LOG) $(LIB_BOOST_ASIO)
dqvn-lib-test_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-lib-test: $(dqvn-lib-test_OBJS)

# Diagnostic probe for ::strptime() / ::timegm(), the C library calls that
# Timestamp::parse_adif() reaches through Platform.  It is a TESTEXE so `make
# test` runs it and prints its transcript; it only reports and always exits 0,
# so its output cannot fail the build.  See the header comment in the source.
adif-strptime-probe_CXXFILES = adif-strptime-probe.cpp
adif-strptime-probe_OBJS = $(adif-strptime-probe_CXXFILES:.cpp=$O)
adif-strptime-probe: $(adif-strptime-probe_OBJS)

strptime-test_CFILES = strptime-test.c
strptime-test_OBJS = $(strptime-test_CFILES:.c=$O)
strptime-test: $(strptime-test_OBJS)

# Command-line test harness for IrcClient.  It is an EXE (not a TESTEXE) so it
# is linked against libdqvn like any other binary; see the EXES rules in
# rules.mk.  Run it manually against a live server; it prints the channel's
# nick list on join and each subsequent user join.
irc-client-harness_CXXFILES = irc-client-harness.cpp
irc-client-harness_OBJS = $(irc-client-harness_CXXFILES:.cpp=$O)
irc-client-harness_LIBS = $(LIB_DQVN) $(LIB_BOOST_LOG) $(LIB_BOOST_ASIO)
irc-client-harness_LDPATH = $(LIB_DQVN_LDPATH)
irc-client-harness: $(irc-client-harness_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
