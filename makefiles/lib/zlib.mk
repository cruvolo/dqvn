# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# zlib.mk
#
# use to pull in zlib, the compression library
#

# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is updated
LIB_ZLIB := $(shell pkgconf --libs zlib || echo __PKGCONF_FAILED__)
ifeq ($(LIB_ZLIB),__PKGCONF_FAILED__)
    $(error pkgconf failed for zlib: pkgconf --libs zlib)
endif

INC_ZLIB := $(shell pkgconf --cflags zlib || echo __PKGCONF_FAILED__)
ifeq ($(INC_ZLIB),__PKGCONF_FAILED__)
    $(error pkgconf failed for zlib: pkgconf --cflags zlib)
endif