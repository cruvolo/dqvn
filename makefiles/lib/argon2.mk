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

# libargon2's header has no library release version macro (ARGON2_VERSION_NUMBER
# is the Argon2 algorithm version, not the library version), and the library
# has no runtime version query.  The package version pkgconf reports is the
# only version available for the compile-time side of the version report.
LIB_ARGON2_VERSION := $(strip $(shell pkgconf --modversion libargon2 || echo __PKGCONF_FAILED__))
ifeq ($(LIB_ARGON2_VERSION),__PKGCONF_FAILED__)
    $(error pkgconf failed for libargon2: pkgconf --modversion libargon2)
endif
LIB_ARGON2_DEFS = -DDQVN_ARGON2_VERSION='"$(LIB_ARGON2_VERSION)"'
