# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD

include $(TOPDIR)/makefiles/lib/nl_json.mk
include $(TOPDIR)/makefiles/lib/crypto.mk

LIB_DQVN_LDPATH = $(TOPDIR)/lib/src/$(OUTDIR)
LIB_DQVN = -L$(LIB_DQVN_LDPATH) -ldqvn $(LIB_NLJSON) $(LIB_CRYPTO)
LIB_DQVN_INC = $(TOPDIR)/lib/include/
