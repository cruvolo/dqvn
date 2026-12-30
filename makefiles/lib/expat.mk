# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# expat.mk
#
# use to pull in expat, the XML parser library
#

# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is updated
LIB_EXPAT := $(shell pkgconf --libs expat || echo __PKGCONF_FAILED__)
ifeq ($(LIB_EXPAT),__PKGCONF_FAILED__)
    $(error pkgconf failed for expat: pkgconf --libs expat)
endif

INC_EXPAT := $(shell pkgconf --cflags expat || echo __PKGCONF_FAILED__)
ifeq ($(INC_EXPAT),__PKGCONF_FAILED__)
    $(error pkgconf failed for expat: pkgconf --cflags expat)
endif