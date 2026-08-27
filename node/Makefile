# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: GPLv3 only
#

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# list any subdirectories to be traversed here
SUBDIRS = src tests

run:
	$(MAKE) -C src run
stop:
	$(MAKE) -C src stop

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

