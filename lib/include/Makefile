# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

DERIVEDFILES=libdqvn_version.h

libdqvn_version.h: $(TOPDIR)/$(OUTDIR)/stamp
	$(TOPDIR)/tools/version.pl $(BUILD) LIB libdqvn $(TOPDIR)/$(OUTDIR)/stamp > $@

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

