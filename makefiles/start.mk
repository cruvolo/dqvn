# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
#
# start.mk
#

# default rule
default: all

OS:=$(shell $(TOPDIR)/makefiles/os.sh)
BUILD ?= debug

OUTDIR:=out/$(BUILD)-$(OS)
ORIGOUTDIR:=$(OUTDIR)

include $(TOPDIR)/makefiles/version.mk
include $(TOPDIR)/makefiles/$(OS).mk

