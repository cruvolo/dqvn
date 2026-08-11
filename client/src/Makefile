# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only
#

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# include any outside component makefiles here
include $(TOPDIR)/makefiles/libdqvn.mk

INCPATH += $(LIB_DQVN_INC)

# list any subdirectories to be traversed here
#SUBDIRS =

# C or C++ program
#
EXES = dqvn-client

dqvn-client_CXXFILES = dqvn-client.cpp
#dqvn-client_CFILES = file3.c file4.c
dqvn-client_OBJS = $(dqvn-client_CFILES:.c=$O) $(dqvn-client_CXXFILES:.cpp=$O)
dqvn-client_LIBS = $(LIB_DQVN)
dqvn-client: $(dqvn-client_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk


