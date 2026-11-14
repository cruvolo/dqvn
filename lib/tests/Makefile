# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk
include $(TOPDIR)/makefiles/lib/boost_log.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk
include $(TOPDIR)/makefiles/libdqvn_testsupport.mk

SUBDIRS = support

# irc-client-harness connects to a real IRC server, so it is built by `make`
# but deliberately NOT run by `make test` (there is no server to connect to in
# CI); the mock-server unit tests in test_irc_client.cpp cover the behavior.
TESTEXES_linux=dqvn-lib-test$E
TESTEXES_macos=dqvn-lib-test$E
TESTEXES_windows=
EXES_linux=irc-client-harness$E
EXES_macos=irc-client-harness$E
EXES_windows=

INCPATH += ../include
INCPATH += $(INC_CPPUNIT)
INCPATH += $(LIB_DQVN_TESTSUPPORT_INC)

# The test sources include Log.h (and thus Boost.Log headers), so the shared-
# library define must precede them; see boost_log.mk.
CPPFLAGS += $(LIB_BOOST_LOG_DEFS)

dqvn-lib-test$E_CXXFILES = test_suite_main.cpp test_base64_bytes.cpp test_hash_profile.cpp \
	test_platform_public_ip.cpp test_platform_diagnostic.cpp test_timestamp_qso.cpp \
	test_log.cpp test_dqvn.cpp test_message_numeric.cpp test_message_shard.cpp \
	test_dqvn_crypto.cpp test_irc_client.cpp \
	test_config.cpp test_peer_cache.cpp test_peer_cache_identity.cpp \
	test_write_queue.cpp test_message_history.cpp \
	test_util_utf8.cpp test_util_files.cpp test_client_cache.cpp test_identity.cpp \
	test_message_identity.cpp test_message_outgoing.cpp \
	test_connection_manager_common.cpp test_connection_manager_connect.cpp \
	test_connection_manager_handshake.cpp test_connection_manager_session.cpp \
	test_connection_manager_validation.cpp test_connection_manager_discovery.cpp \
	test_connection_manager_selection.cpp
dqvn-lib-test$E_OBJS = $(dqvn-lib-test$E_CXXFILES:.cpp=$O)
dqvn-lib-test$E_LIBS = $(LIB_DQVN) $(LIB_CPPUNIT) $(LIB_BOOST_LOG) $(LIB_BOOST_ASIO) \
	$(LIB_DQVN_TESTSUPPORT)
dqvn-lib-test$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-lib-test$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP)

# Command-line test harness for IrcClient.  It is an EXE (not a TESTEXE) so it
# is linked against libdqvn like any other binary; see the EXES rules in
# rules.mk.  Run it manually against a live server; it prints the channel's
# nick list on join and each subsequent user join.
irc-client-harness$E_CXXFILES = irc-client-harness.cpp
irc-client-harness$E_OBJS = $(irc-client-harness$E_CXXFILES:.cpp=$O)
irc-client-harness$E_LIBS = $(LIB_DQVN) $(LIB_BOOST_LOG) $(LIB_BOOST_ASIO)
irc-client-harness$E_LDPATH = $(LIB_DQVN_LDPATH)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
