# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/libdqvn_crypto.mk
include $(TOPDIR)/makefiles/lib/crypto.mk
include $(TOPDIR)/makefiles/lib/nl_json.mk
include $(TOPDIR)/makefiles/lib/argon2.mk
include $(TOPDIR)/makefiles/lib/boost_log.mk

# list any subdirectories to be traversed here
SUBDIRS = crypto

LIBS=libdqvn$D

INCPATH += ../include
INCPATH += $(INC_CRYPTO)
INCPATH += $(INC_NLJSON)

# Boost.Log is a shared library; BOOST_LOG_DYN_LINK (from boost_log.mk) selects
# the shared-library declarations and must precede any <boost/log/...> include.
CPPFLAGS += $(LIB_BOOST_LOG_DEFS)

libdqvn_CXXFILES = libdqvn.cpp Base64.cpp Bytes.cpp HashProfile.cpp Log.cpp Platform.cpp Qso.cpp Timestamp.cpp

# The per-OS platform implementation is compiled in to match the single #ifdef
# in Platform::instance(): linux compiles with __linux__, macos with __APPLE__,
# and the wsl build uses the mingw64 cross-compiler (x86_64-w64-mingw32-g++,
# see makefiles/wsl.mk) to target native win64, so it defines _WIN32 and uses
# the Windows implementation.  The child headers are portable, so only the
# child .cpp must be chosen by the build OS.
ifeq ($(OS),linux)
libdqvn_CXXFILES += LinuxPlatform.cpp
else ifeq ($(OS),macos)
libdqvn_CXXFILES += MacOSPlatform.cpp
else ifeq ($(OS),wsl)
libdqvn_CXXFILES += WindowsPlatform.cpp
else
$(error unsupported OS "$(OS)" for the Platform hierarchy; expected linux, macos, or wsl)
endif
libdqvn_OBJS = $(libdqvn_CFILES:.c=$O) $(libdqvn_CXXFILES:.cpp=$O)
libdqvn_LIBS = $(LIB_DQVN_CRYPTO) $(LIB_CRYPTO) $(LIB_NLJSON) $(LIB_ARGON2) $(LIB_BOOST_LOG)
libdqvn$D: $(libdqvn_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
