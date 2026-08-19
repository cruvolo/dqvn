# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD

LIB_DQVN_CONFIG_LDPATH = $(TOPDIR)/lib/src/config/$(OUTDIR)
LIB_DQVN_CONFIG = -L$(LIB_DQVN_CONFIG_LDPATH) -Wl,--whole-archive -ldqvn_config -Wl,--no-whole-archive

