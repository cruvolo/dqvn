# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# dqvn::config -- configuration classes
# Consumer (libdqvn.so) folds it in via libdqvn_config.mk rather than taking a
# dependency on another shared object.

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/nl_json.mk
include $(TOPDIR)/makefiles/lib/boost_log.mk

LIBS=libdqvn_config$A

INCPATH += ../../include
INCPATH += $(OUTDIR)
INCPATH += $(INC_NLJSON)

$(OUTDIR)/DefaultConfig.h: config-default.jsonc
	python3 $(TOPDIR)/tools/file2header.py config-default.jsonc "dqvn::config::defaultConfig" > $@

DERIVEDFILES = $(OUTDIR)/DefaultConfig.h

libdqvn_config_CXXFILES = Config.cpp
libdqvn_config_OBJS = $(libdqvn_config_CXXFILES:.cpp=$O)
libdqvn_config$A: $(libdqvn_config_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

