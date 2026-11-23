# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# argon2.mk
#
# use to pull in libargon2, the C reference implementation
#

# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is uodated
LIB_ARGON2 := $(shell pkgconf --libs libargon2 || echo __PKGCONF_FAILED__)
ifeq ($(LIB_ARGON2),__PKGCONF_FAILED__)
    $(error pkgconf failed for libargon2: pkgconf --libs libargon2)
endif

INC_ARGON2 := $(shell pkgconf --cflags libargon2 || echo __PKGCONF_FAILED__)
ifeq ($(INC_ARGON2),__PKGCONF_FAILED__)
    $(error pkgconf failed for libargon2: pkgconf --cflags libargon2)
endif
