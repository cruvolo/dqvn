# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause

LIB_DQVN_LOTW_LDPATH = $(TOPDIR)/lib/src/lotw/$(OUTDIR)
LIB_DQVN_LOTW_DEP = $(LIB_DQVN_LOTW_LDPATH)/libdqvn_lotw$A

LIB_DQVN_LOTW_linux = -L$(LIB_DQVN_LOTW_LDPATH) -Wl,--whole-archive -ldqvn_lotw -Wl,--no-whole-archive
LIB_DQVN_LOTW_macos = -Wl,-force_load,$(LIB_DQVN_LOTW_LDPATH)/libdqvn_lotw$A
LIB_DQVN_LOTW_windows = -L$(LIB_DQVN_LOTW_LDPATH) -Wl,--whole-archive -ldqvn_lotw -Wl,--no-whole-archive
LIB_DQVN_LOTW = $(LIB_DQVN_LOTW_$(OS))

# archives are built by the config, crypto and lotw sub-makes (via subdirs).
# claiming their paths with an empty recipe keeps the generic "%$(a)" rule in
# rules.mk from matching them: that rule prepends $(outdir)/ to the target
# without stripping the directory, so it would archive into
# "$(outdir)/<absolute path>".  the order-only prerequisite runs the sub-makes
# first, so the archives exist before the link.
$(LIB_DQVN_LOTW_DEP): | subdirs ;

