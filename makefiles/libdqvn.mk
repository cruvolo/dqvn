# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause

include $(TOPDIR)/makefiles/lib/nl_json.mk
include $(TOPDIR)/makefiles/lib/crypto.mk
include $(TOPDIR)/makefiles/lib/openssl_ssl.mk
include $(TOPDIR)/makefiles/lib/expat.mk
include $(TOPDIR)/makefiles/lib/zlib.mk

LIB_DQVN_LDPATH = $(TOPDIR)/lib/src/$(OUTDIR)
LIB_DQVN_DEP = $(LIB_DQVN_LDPATH)/libdqvn$D

LIB_DQVN = -L$(LIB_DQVN_LDPATH) -ldqvn \
	   $(LIB_NLJSON) $(LIB_SSL) $(LIB_CRYPTO) $(LIB_EXPAT) $(LIB_ZLIB)
LIB_DQVN_INC = $(TOPDIR)/lib/include/

# archives are built by the config and crypto sub-makes (via subdirs).
# claiming their paths with an empty recipe keeps the generic "%$(a)" rule in
# rules.mk from matching them: that rule prepends $(outdir)/ to the target
# without stripping the directory, so it would archive into
# "$(outdir)/<absolute path>".  the order-only prerequisite runs the sub-makes
# first, so the archives exist before the link.
$(LIB_DQVN_DEP): | subdirs ;
