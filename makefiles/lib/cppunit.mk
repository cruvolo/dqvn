# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# cppunit.mk
#
# use to pull in cppunit, the C++ unit test framework

LIB_CPPUNIT = $(shell pkgconf --libs cppunit)
INC_CPPUNIT = $(shell pkgconf --cflags cppunit)
