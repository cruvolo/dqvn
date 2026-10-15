# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD

LIB_DQVN_CONFIG_LDPATH = $(TOPDIR)/lib/src/config/$(OUTDIR)

LIB_DQVN_CONFIG_linux = -L$(LIB_DQVN_CONFIG_LDPATH) -Wl,--whole-archive -ldqvn_config -Wl,--no-whole-archive
LIB_DQVN_CONFIG_macos = -Wl,-force_load,$(LIB_DQVN_CONFIG_LDPATH)/libdqvn_config$A
LIB_DQVN_CONFIG = $(LIB_DQVN_CONFIG_$(OS))
