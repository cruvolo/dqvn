# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# cppunit.mk
#
# use to pull in cppunit, the C++ unit test framework

LIB_CPPUNIT = $(shell pkgconf --libs cppunit)
lib_status = $(.SHELLSTATUS)
ifneq ($(lib_status),0)
    $(error pkgconf failed for cppunit: $(lib_status))
endif

INC_CPPUNIT = $(shell pkgconf --cflags cppunit)
inc_status = $(.SHELLSTATUS)
ifneq ($(inc_status),0)
    $(error pkgconf failed for cppunit: $(inc_status))
endif
