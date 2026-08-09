# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/crypto.mk
include $(TOPDIR)/makefiles/lib/nl_json.mk

LIBS=libdqvn$D

INCPATH += ../include
INCPATH += $(INC_CRYPTO)
INCPATH += $(INC_NLJSON)

libdqvn_CXXFILES = libdqvn.cpp Base64.cpp Bytes.cpp HashProfile.cpp
libdqvn_OBJS = $(libdqvn_CFILES:.c=$O) $(libdqvn_CXXFILES:.cpp=$O)
libdqvn_LIBS = $(LIB_CRYPTO) $(LIB_NLJSON)
libdqvn$D: $(libdqvn_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
