# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only
#

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk

# list any subdirectories to be traversed here
#SUBDIRS = 

# C or C++ program
#
EXES = dqvn-node

dqvn-node_CXXFILES = dqvn-node.cpp
#dqvn-node_CFILES = file3.c file4.c
dqvn-node_OBJS = $(dqvn-node_CFILES:.c=$O) $(dqvn-node_CXXFILES:.cpp=$O)
dqvn-node_LIBS = $(LIB_DQVN)
dqvn-node: $(dqvn-node_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk


