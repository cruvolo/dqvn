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

# Program_options is a shared library; BOOST_PROGRAM_OPTIONS_DYN_LINK (from
# boost_program_options.mk) selects the shared-library declarations and must
# precede any <boost/program_options/...> include.
CPPFLAGS += $(LIB_BOOST_PROGRAM_OPTIONS_DEFS)

# list any subdirectories to be traversed here
#SUBDIRS =

DERIVEDFILES=$(OUTDIR)/node_version.h

$(OUTDIR)/node_version.h: $(TOPDIR)/$(OUTDIR)/stamp
	$(PERL) $(TOPDIR)/tools/version.pl $(BUILD) NODE dqvn-node $(TOPDIR)/$(OUTDIR)/stamp > $@


# C or C++ program
#
EXES = dqvn-node$E

dqvn-node$E_CXXFILES = dqvn-node.cpp TcpServer.cpp NodeState.cpp PeerConnection.cpp NodeNodeConnectionManager.cpp
#dqvn-node$E_CFILES = file3.c file4.c
dqvn-node$E_OBJS = $(dqvn-node$E_CFILES:.c=$O) $(dqvn-node$E_CXXFILES:.cpp=$O)
dqvn-node$E_LIBS = $(LIB_DQVN) $(LIB_BOOST_PROGRAM_OPTIONS) $(LIB_BOOST_ASIO)
dqvn-node$E_DEPS = $(LIB_DQVN_DEP)
dqvn-node$E: $(dqvn-node$E_OBJS)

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


