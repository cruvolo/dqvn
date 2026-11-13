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
# The submission JSON (and the awards option) are built with nlohmann::json;
# the test-submission command includes <nlohmann/json.hpp> directly.
INCPATH += $(INC_NLJSON)

# Program_options is a shared library; BOOST_PROGRAM_OPTIONS_DYN_LINK (from
# boost_program_options.mk) selects the shared-library declarations and must
# precede any <boost/program_options/...> include.
CPPFLAGS += $(LIB_BOOST_PROGRAM_OPTIONS_DEFS)

# list any subdirectories to be traversed here
#SUBDIRS =

DERIVEDFILES=$(OUTDIR)/client_version.h
INCPATH += $(OUTDIR)

$(OUTDIR)/client_version.h: $(TOPDIR)/$(OUTDIR)/stamp
	$(PERL) $(TOPDIR)/tools/version.pl $(BUILD) CLIENT dqvn-client $(TOPDIR)/$(OUTDIR)/stamp > $@

# C or C++ program
#
EXES = dqvn-client$E

dqvn-client$E_CXXFILES = dqvn-client.cpp
#dqvn-client$E_CFILES = file3.c file4.c
dqvn-client$E_OBJS = $(dqvn-client$E_CFILES:.c=$O) $(dqvn-client$E_CXXFILES:.cpp=$O)
dqvn-client$E_LIBS = $(LIB_DQVN) $(LIB_BOOST_PROGRAM_OPTIONS) $(LIB_BOOST_ASIO)
dqvn-client$E_DEPS = $(LIB_DQVN_DEP)
dqvn-client$E: $(dqvn-client$E_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk


