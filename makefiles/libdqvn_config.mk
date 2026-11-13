# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause

LIB_DQVN_CONFIG_LDPATH = $(TOPDIR)/lib/src/config/$(OUTDIR)
LIB_DQVN_CONFIG_DEP = $(LIB_DQVN_CONFIG_LDPATH)/libdqvn_config$A

LIB_DQVN_CONFIG_linux = -L$(LIB_DQVN_CONFIG_LDPATH) -Wl,--whole-archive -ldqvn_config -Wl,--no-whole-archive
LIB_DQVN_CONFIG_macos = -Wl,-force_load,$(LIB_DQVN_CONFIG_LDPATH)/libdqvn_config$A
LIB_DQVN_CONFIG_windows = -L$(LIB_DQVN_CONFIG_LDPATH) -Wl,--whole-archive -ldqvn_config -Wl,--no-whole-archive
LIB_DQVN_CONFIG = $(LIB_DQVN_CONFIG_$(OS))

# archives are built by the config and crypto sub-makes (via subdirs).
# claiming their paths with an empty recipe keeps the generic "%$(a)" rule in
# rules.mk from matching them: that rule prepends $(outdir)/ to the target
# without stripping the directory, so it would archive into
# "$(outdir)/<absolute path>".  the order-only prerequisite runs the sub-makes
# first, so the archives exist before the link.
$(LIB_DQVN_CONFIG_DEP): | subdirs ;
