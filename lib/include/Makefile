# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

DERIVEDFILES=$(OUTDIR)/libdqvn_version.h

$(OUTDIR)/libdqvn_version.h: $(TOPDIR)/$(OUTDIR)/stamp
	$(PERL) $(TOPDIR)/tools/version.pl $(BUILD) LIB libdqvn $(TOPDIR)/$(OUTDIR)/stamp > $@

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

