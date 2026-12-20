# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only
#

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/boost_program_options.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk

INCPATH += $(LIB_DQVN_INC)
INCPATH += $(OUTDIR)
# The control channel's request and response objects are built with
# nlohmann::json, and ControlProtocol.h includes <nlohmann/json.hpp> directly.
INCFLAGS += $(INC_NLJSON)

# Program_options is a shared library; BOOST_PROGRAM_OPTIONS_DYN_LINK (from
# boost_program_options.mk) selects the shared-library declarations and must
# precede any <boost/program_options/...> include.
CPPFLAGS += $(LIB_BOOST_PROGRAM_OPTIONS_DEFS)

# list any subdirectories to be traversed here
#SUBDIRS =

DERIVEDFILES=$(OUTDIR)/node_version.h $(OUTDIR)/node_remote_version.h

$(OUTDIR)/node_version.h: $(TOPDIR)/$(OUTDIR)/stamp
	$(PERL) $(TOPDIR)/tools/version.pl $(BUILD) NODE dqvn-node $(TOPDIR)/$(OUTDIR)/stamp > $@

$(OUTDIR)/node_remote_version.h: $(TOPDIR)/$(OUTDIR)/stamp
	$(PERL) $(TOPDIR)/tools/version.pl $(BUILD) NODE_REMOTE dqvn-node-remote $(TOPDIR)/$(OUTDIR)/stamp > $@


# C or C++ program
#
# Two executables: the daemon and the operator tool that drives its control
# channel.  They share ControlProtocol.cpp, so the request and response shapes
# have one definition rather than one per program.
#
EXES = dqvn-node$E dqvn-node-remote$E

dqvn-node$E_CXXFILES = dqvn-node.cpp ControlProtocol.cpp StoreControl.cpp \
	NodeStoreService.cpp TcpServer.cpp PendingSubmissionQueue.cpp \
	NodeState.cpp PeerConnection.cpp NodeNodeConnectionManager.cpp \
	NodeSyncDriver.cpp
dqvn-node$E_OBJS = $(dqvn-node$E_CFILES:.c=$O) $(dqvn-node$E_CXXFILES:.cpp=$O)
dqvn-node$E_LIBS = $(LIB_DQVN) $(LIB_BOOST_PROGRAM_OPTIONS) $(LIB_BOOST_ASIO)
dqvn-node$E_DEPS = $(LIB_DQVN_DEP)

dqvn-node-remote$E_CXXFILES = dqvn-node-remote.cpp ControlProtocol.cpp
dqvn-node-remote$E_OBJS = $(dqvn-node-remote$E_CFILES:.c=$O) $(dqvn-node-remote$E_CXXFILES:.cpp=$O)
dqvn-node-remote$E_LIBS = $(LIB_DQVN) $(LIB_BOOST_PROGRAM_OPTIONS) $(LIB_BOOST_ASIO)
dqvn-node-remote$E_DEPS = $(LIB_DQVN_DEP)

# Run the node with the shared library findable.  The loader search path
# variable is per platform ($(LDPATHVAR)): LD_LIBRARY_PATH on ELF systems,
# DYLD_LIBRARY_PATH on macOS.
run: dqvn-node$E
	lp="$(LIB_DQVN_LDPATH)"; \
	if [ -n "$${$(LDPATHVAR)}" ]; then lp="$$lp$(LDPATHSEP)$${$(LDPATHVAR)}"; fi; \
	env "$(LDPATHVAR)=$$lp" $(OUTDIR)/dqvn-node$E
stop:
	killall dqvn-node

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk


