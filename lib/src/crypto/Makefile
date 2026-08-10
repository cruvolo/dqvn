# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# dqvn::crypto — Argon2id match hashing on top of libargon2.  Built as a static
# archive; consumers (the lib tests, and later node/client) link it directly
# rather than taking a runtime dependency on another shared object.

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/argon2.mk

LIBS=libdqvn_crypto$A

INCPATH += ../../include
INCPATH += $(INC_ARGON2)

libdqvn_crypto_CXXFILES = Hash.cpp
libdqvn_crypto_OBJS = $(libdqvn_crypto_CXXFILES:.cpp=$O)
libdqvn_crypto$A: $(libdqvn_crypto_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk
