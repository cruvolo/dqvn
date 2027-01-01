# (c)2027 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk
include $(TOPDIR)/makefiles/lib/zlib.mk
include $(TOPDIR)/makefiles/lib/boost_log.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk
include $(TOPDIR)/makefiles/libdqvn_testsupport.mk

SUBDIRS = support

# irc-client-harness connects to a real IRC server, so it is built by `make`
# but deliberately NOT run by `make test` (there is no server to connect to in
# CI); the mock-server unit tests in test_irc_client.cpp cover the behavior.
EXES_linux=irc-client-harness$E
EXES_macos=irc-client-harness$E
# The named-event harness is Windows-only: it installs a named kernel event and
# blocks so test_platform_diagnostic.cpp can force-terminate it and check that
# the event did not survive the process.  It is spawned by the test binary, not
# run by `make test` directly.
EXES_windows=named-event-harness$E
TESTEXES=dqvn-lib-test$E

INCPATH += ../include
INCPATH += ../src
INCPATH += $(LIB_DQVN_TESTSUPPORT_INC)
INCFLAGS += $(INC_CRYPTO)
INCFLAGS += $(INC_CPPUNIT)
INCFLAGS += $(INC_ZLIB)

# The test sources include Log.h (and thus Boost.Log headers), so the shared-
# library define must precede them; see boost_log.mk.
CPPFLAGS += $(LIB_BOOST_LOG_DEFS)

# The named-event lifetime test spawns the harness by path, the same way the
# node tests are handed DQVN_NODE_BIN.  The macro is unused on other OSes,
# where the harness is not built.
CPPFLAGS += -DDQVN_NAMED_EVENT_HARNESS='"$(TOPDIR)/lib/tests/$(OUTDIR)/named-event-harness$E"'

dqvn-lib-test$E_CXXFILES = \
	test_suite_main.cpp \
	test_base64_bytes.cpp \
	test_callsign_key_store.cpp \
	test_callsign_pub_key_store.cpp \
	test_client_cache.cpp \
	test_client_record_file.cpp \
	test_config.cpp \
	test_connection_manager_common.cpp \
	test_connection_manager_connect.cpp \
	test_connection_manager_discovery.cpp \
	test_connection_manager_handshake.cpp \
	test_connection_manager_hello_text.cpp \
	test_connection_manager_selection.cpp \
	test_connection_manager_session.cpp \
	test_connection_manager_validation.cpp \
	test_crypto_keypair_fingerprint.cpp \
	test_crypto_keypair_loader.cpp \
	test_crypto_p384_fingerprint.cpp \
	test_crypto_p384_keypair.cpp \
	test_crypto_p384_signature.cpp \
	test_crypto_rsa_extensions.cpp \
	test_crypto_chain.cpp \
	test_crypto_x509.cpp \
	test_lotw_profile.cpp \
	test_lotw_trust.cpp \
	test_dqvn.cpp \
	test_dqvn_crypto.cpp \
	test_established_handler.cpp \
	test_established_handler_identity.cpp \
	test_hash_profile.cpp \
	test_hash_tree_crash.cpp \
	test_hash_tree_evict.cpp \
	test_hash_tree_hash.cpp \
	test_hash_tree_observer.cpp \
	test_hash_tree_ops.cpp \
	test_hash_tree_shard.cpp \
	test_hash_tree_space.cpp \
	test_hash_tree_sync.cpp \
	test_hash_tree_verify.cpp \
	test_http_client.cpp \
	test_identity.cpp \
	test_irc_client.cpp \
	test_irc_tls.cpp \
	test_keepalive_controller.cpp \
	test_json_depth.cpp \
	test_key_cache.cpp \
	test_key_query_handler.cpp \
	test_key_query_manager.cpp \
	test_log.cpp \
	test_lru_map.cpp \
	test_message_ack_sync.cpp \
	test_message_framing.cpp \
	test_message_header_validation.cpp \
	test_message_history.cpp \
	test_message_identity.cpp \
	test_message_key_query.cpp \
	test_message_network_params.cpp \
	test_message_numeric.cpp \
	test_message_outgoing.cpp \
	test_message_shard.cpp \
	test_message_signature.cpp \
	test_network_params_compare.cpp \
	test_peer_cache.cpp \
	test_peer_cache_identity.cpp \
	test_pending_message_queue.cpp \
	test_platform_control.cpp \
	test_platform_diagnostic.cpp \
	test_platform_public_ip.cpp \
	test_platform_storage.cpp \
	test_protocol_errors.cpp \
	test_qsl_cursor.cpp \
	test_qsl_identity.cpp \
	test_qsl_ledger.cpp \
	test_qsl_linking.cpp \
	test_qsl_record_store.cpp \
	test_qsl_validation.cpp \
	test_qso_record_store.cpp \
	test_qso_record_store_ops.cpp \
	test_qso_submission.cpp \
	test_qso_submission_validation.cpp \
	test_subscribe_validation.cpp \
	test_subscription.cpp \
	test_timestamp_qso.cpp \
	test_trace_logging.cpp \
	test_util_files.cpp \
	test_util_utf8.cpp \
	test_write_queue.cpp \
	test_xml_gzip.cpp
dqvn-lib-test$E_OBJS = $(dqvn-lib-test$E_CXXFILES:.cpp=$O)
dqvn-lib-test$E_LIBS_windows = -lbcrypt
# $(LIB_DQVN_TESTSUPPORT) comes before $(LIB_DQVN) because it depends on it: the
# support layer drives the product's own process control
# (dqvn::Platform::request_shutdown() and friends).  GNU ld scans an archive
# once, left to right, and only pulls a member that satisfies a symbol that is
# undefined at that moment, so a library must follow what uses it.  On the
# Windows build -ldqvn is an import library (libdqvn.dll.a), which is an
# archive, so the order is load-bearing there; the Linux and macOS builds link
# libdqvn.so, a shared object whose symbols stay available, which is why the
# wrong order links there and fails only under mingw.
dqvn-lib-test$E_LIBS = \
	$(LIB_DQVN_TESTSUPPORT) \
	$(LIB_CPPUNIT) \
	$(LIB_BOOST_LOG) \
	$(LIB_BOOST_ASIO) \
	$(LIB_DQVN) \
	$(dqvn-lib-test$E_LIBS_$(OS))
dqvn-lib-test$E_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-lib-test$E_DEPS_windows = named-event-harness$E
dqvn-lib-test$E_DEPS = $(LIB_DQVN_TESTSUPPORT_DEP) $(dqvn-lib-test$E_DEPS_$(OS))

# Command-line test harness for IrcClient.  It is an EXE (not a TESTEXE) so it
# is linked against libdqvn like any other binary; see the EXES rules in
# rules.mk.  Run it manually against a live server; it prints the channel's
# nick list on join and each subsequent user join.
irc-client-harness$E_CXXFILES = irc-client-harness.cpp
irc-client-harness$E_OBJS = $(irc-client-harness$E_CXXFILES:.cpp=$O)
irc-client-harness$E_LIBS = $(LIB_DQVN) $(LIB_BOOST_LOG) $(LIB_BOOST_ASIO)
irc-client-harness$E_LDPATH = $(LIB_DQVN_LDPATH)

# Windows-only harness for the named-event lifetime test (see EXES_windows).
named-event-harness$E_CXXFILES = named-event-harness.cpp
named-event-harness$E_OBJS = $(named-event-harness$E_CXXFILES:.cpp=$O)
named-event-harness$E_LIBS = $(LIB_DQVN) $(LIB_BOOST_LOG) $(LIB_BOOST_ASIO)
named-event-harness$E_LDPATH = $(LIB_DQVN_LDPATH)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
