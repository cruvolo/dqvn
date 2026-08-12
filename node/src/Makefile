# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only
#

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/boost_program_options.mk

INCPATH += $(LIB_DQVN_INC)

# Program_options is a shared library; BOOST_PROGRAM_OPTIONS_DYN_LINK (from
# boost_program_options.mk) selects the shared-library declarations and must
# precede any <boost/program_options/...> include.
CPPFLAGS += $(LIB_BOOST_PROGRAM_OPTIONS_DEFS)

# list any subdirectories to be traversed here
#SUBDIRS =

# C or C++ program
#
EXES = dqvn-node

dqvn-node_CXXFILES = dqvn-node.cpp
#dqvn-node_CFILES = file3.c file4.c
dqvn-node_OBJS = $(dqvn-node_CFILES:.c=$O) $(dqvn-node_CXXFILES:.cpp=$O)
dqvn-node_LIBS = $(LIB_DQVN) $(LIB_BOOST_PROGRAM_OPTIONS)
dqvn-node: $(dqvn-node_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk


