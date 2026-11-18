# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
#

TOPDIR := $(shell realpath `pwd`)
export TOPDIR

# initialization makefile
include $(TOPDIR)/makefiles/start.mk

# list any subdirectories to be traversed here
SUBDIRS = lib client node

.PHONY: run-node
run-node:
	$(MAKE) -C node run
.PHONY: stop-node
stop-node:
	$(MAKE) -C node stop

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk


