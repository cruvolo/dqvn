# (c)2027 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/libdqvn_config.mk
include $(TOPDIR)/makefiles/libdqvn_crypto.mk
include $(TOPDIR)/makefiles/libdqvn_lotw.mk
include $(TOPDIR)/makefiles/lib/crypto.mk
include $(TOPDIR)/makefiles/lib/openssl_ssl.mk
include $(TOPDIR)/makefiles/lib/nl_json.mk
include $(TOPDIR)/makefiles/lib/argon2.mk
include $(TOPDIR)/makefiles/lib/expat.mk
include $(TOPDIR)/makefiles/lib/zlib.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk
include $(TOPDIR)/makefiles/lib/boost_log.mk

# list any subdirectories to be traversed here
SUBDIRS = config crypto lotw

LIBS=libdqvn$D

INCPATH += ../include
INCPATH += ../include/$(OUTDIR)
INCFLAGS += $(INC_CRYPTO)
INCFLAGS += $(INC_SSL)
INCFLAGS += $(INC_NLJSON)
INCFLAGS += $(INC_ARGON2)
INCFLAGS += $(INC_EXPAT)
INCFLAGS += $(INC_ZLIB)

# Boost.Log is a shared library; BOOST_LOG_DYN_LINK (from boost_log.mk) selects
# the shared-library declarations and must precede any <boost/log/...> include.
CPPFLAGS += $(LIB_BOOST_LOG_DEFS)
CPPFLAGS += $(LIB_ARGON2_DEFS)

# The per-OS platform implementation is compiled in to match the single #ifdef
# in Platform::instance(): linux compiles with __linux__, macos with __APPLE__,
# and the windows build uses the MSYS2 mingw64 compiler (see
# makefiles/windows.mk) to target native win64, so it defines _WIN32 and uses
# the Windows implementation.  PosixPlatform.cpp, the shared parent of the
# Linux and macOS implementations, is compiled on exactly those two OSes: its
# POSIX calls (fork, setsid, unistd.h) do not exist under mingw64.  The child
# headers are portable, so only the child .cpp must be chosen by the build OS.
libdqvn_CXXFILES_linux = PosixPlatform.cpp LinuxPlatform.cpp
libdqvn_CXXFILES_macos = PosixPlatform.cpp MacOSPlatform.cpp
libdqvn_CXXFILES_windows = WindowsPlatform.cpp WindowsNamedEvent.cpp

libdqvn_CXXFILES = $(libdqvn_CXXFILES_$(OS)) \
	libdqvn.cpp \
	LibraryVersions.cpp \
	Base64.cpp \
	Bytes.cpp \
	CallsignKeyStore.cpp \
	CallsignPubKeyStore.cpp \
	ClientCache.cpp \
	ClientRecordFile.cpp \
	ComponentState.cpp \
	EstablishedMessageHandler.cpp \
	Gzip.cpp \
	HashProfile.cpp \
	HashTree.cpp \
	HttpClient.cpp \
	Identity.cpp \
	IrcClient.cpp \
	JsonParse.cpp \
	IrcStream.cpp \
	KeepaliveController.cpp \
	KeyCache.cpp \
	KeyQueryHandler.cpp \
	KeyQueryManager.cpp \
	Log.cpp \
	MatchCoordinator.cpp \
	Message.cpp \
	MessageHistory.cpp \
	NetworkParams.cpp \
	OutboundConnectionManager.cpp \
	PeerCache.cpp \
	PendingMessageQueue.cpp \
	Platform.cpp \
	ProtocolErrors.cpp \
	PublicIpAddress.cpp \
	QslBuilder.cpp \
	Qsl.cpp \
	QslCursorStore.cpp \
	QslDelivery.cpp \
	QslLedger.cpp \
	QslLinker.cpp \
	QslPublisher.cpp \
	QslReceiver.cpp \
	QslRecordStore.cpp \
	QslValidator.cpp \
	Qso.cpp \
	QsoRecordStore.cpp \
	StoreSpaceGuard.cpp \
	Subscription.cpp \
	Timestamp.cpp \
	Util.cpp \
	WriteQueue.cpp \
	XmlParser.cpp

libdqvn_OBJS = $(libdqvn_CFILES:.c=$O) $(libdqvn_CXXFILES:.cpp=$O)
# The .so folds the two archives in with --whole-archive, so it must relink when
# either changes.  They are file prerequisites, unlike _LIBS, which holds linker
# flags; the "%$(D)" rule in rules.mk reads $(libdqvn_DEPS) (its stem for
# libdqvn$D is "libdqvn").  lib/src/config and lib/src/crypto are in SUBDIRS, so
# the sub-makes that build the archives run first.
libdqvn_DEPS = $(LIB_DQVN_CONFIG_DEP) $(LIB_DQVN_LOTW_DEP) $(LIB_DQVN_CRYPTO_DEP)
libdqvn_LIBS = $(LIB_DQVN_CONFIG) \
	       $(LIB_DQVN_LOTW) \
	       $(LIB_DQVN_CRYPTO) \
	       $(LIB_SSL) \
	       $(LIB_CRYPTO) \
	       $(LIB_NLJSON) \
	       $(LIB_ARGON2) \
	       $(LIB_EXPAT) \
	       $(LIB_ZLIB) \
	       $(LIB_BOOST_LOG) \
	       $(LIB_BOOST_ASIO)
# The Windows implementation of public_ip_addresses() enumerates interfaces
# with GetAdaptersAddresses (iphlpapi) and formats addresses with inet_ntop
# (ws2_32).  ws2_32 comes from LIB_BOOST_ASIO_windows in boost_asio.mk, which
# this component also includes.
# system_ca_certificates() enumerates the ROOT certificate stores with
# CertOpenStore() and friends (crypt32).
libdqvn_LIBS_windows += -liphlpapi
libdqvn_LIBS_windows += -lcrypt32
# The macOS system_ca_certificates() reads the Keychain trust anchors through
# Security.framework, using CoreFoundation collections (CFArray/CFData).
libdqvn_LIBS_macos += -framework Security -framework CoreFoundation
libdqvn_LIBS += $(libdqvn_LIBS_$(OS))

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
