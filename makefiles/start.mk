# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# start.mk
#

# default rule
.PHONY: default
default: all

# Invoke through sh so the script does not need the executable bit, which
# MSYS2 does not preserve on an NTFS checkout.
OS:=$(shell sh $(TOPDIR)/makefiles/os.sh)
BUILD ?= debug

OUTDIR:=out/$(BUILD)-$(OS)
ORIGOUTDIR:=$(OUTDIR)

include $(TOPDIR)/makefiles/version.mk
include $(TOPDIR)/makefiles/$(OS).mk

