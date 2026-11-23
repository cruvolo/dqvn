# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# cppunit.mk
#
# use to pull in cppunit, the C++ unit test framework
#

# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is uodated
LIB_CPPUNIT := $(shell pkgconf --libs cppunit || echo __PKGCONF_FAILED__)
ifeq ($(LIB_CPPUNIT),__PKGCONF_FAILED__)
    $(error pkgconf failed for cppunit: pkgconf --libs cppunit)
endif

INC_CPPUNIT := $(shell pkgconf --cflags cppunit || echo __PKGCONF_FAILED__)
ifeq ($(INC_CPPUNIT),__PKGCONF_FAILED__)
    $(error pkgconf failed for cppunit: pkgconf --cflags cppunit)
endif
