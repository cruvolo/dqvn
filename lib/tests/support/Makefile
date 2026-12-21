# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# libdqvn_testsupport -- portable helpers shared by the library, node, and
# client test suites (see test_support.h).  Built as a static archive so the
# three component test directories do not each carry a copy of the per-OS
# implementation files.

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/boost_process.mk
include $(TOPDIR)/makefiles/lib/crypto.mk

LIBS=libdqvn_testsupport$A

INCPATH += $(TOPDIR)/lib/include
INCPATH += $(OUTDIR)
INCFLAGS += $(INC_CRYPTO)

# BOOST_PROCESS_USE_STD_FS makes Boost.Process use std::filesystem for its path
# type, which the project already uses, rather than boost::filesystem.
CPPFLAGS += $(LIB_BOOST_PROCESS_DEFS)

# Exactly one of each per-OS pair is compiled, so the tests need no #ifdef for
# the mechanics.  The socket code is one file: Boost.Asio abstracts both socket
# APIs, so it has no platform branch.  temp_dir.cpp, unique_file_common.cpp,
# symlink_common.cpp and skip_common.cpp are portable too.
libdqvn_testsupport_linux_CXXFILES = process_posix.cpp \
                                     env_posix.cpp \
                                     filemode_posix.cpp
libdqvn_testsupport_macos_CXXFILES = $(libdqvn_testsupport_linux_CXXFILES)
libdqvn_testsupport_windows_CXXFILES = process_windows.cpp \
                                       env_windows.cpp \
                                       filemode_windows.cpp

libdqvn_testsupport_CXXFILES = $(libdqvn_testsupport_$(OS)_CXXFILES) \
                               process_common.cpp \
                               skip_common.cpp \
                               socket_common.cpp \
                               symlink_common.cpp \
                               temp_dir.cpp \
                               test_cert.cpp \
                               unique_file_common.cpp
libdqvn_testsupport_OBJS = $(libdqvn_testsupport_CXXFILES:.cpp=$O)

# Record the feature flags this archive is compiled with.  The archive is built
# by its own make invocation, so a copy left over from a build with different
# flags is the one failure a caller's own defines cannot detect: it silently
# tests the wrong code (the harness self-test in client/tests reads this file).
# Written only when the flags change, so it does not force a rebuild each run.
BUILD_FLAGS_FILE = $(OUTDIR)/build-flags.txt
$(BUILD_FLAGS_FILE): FORCE
	@mkdir -p $(OUTDIR)
	@printf '%s\n' '$(CPPFLAGS)' > $@.tmp
	@cmp -s $@.tmp $@ || mv $@.tmp $@
	@rm -f $@.tmp
.PHONY: FORCE
FORCE:

$(libdqvn_testsupport_OBJS): | $(BUILD_FLAGS_FILE)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
