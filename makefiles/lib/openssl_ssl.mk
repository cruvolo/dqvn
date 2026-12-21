# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# openssl_ssl.mk
#
# use to pull in libssl, part of OpenSSL
#

# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is updated

LIB_SSL := $(shell pkgconf --libs libssl || echo __PKGCONF_FAILED__)
ifeq ($(LIB_SSL),__PKGCONF_FAILED__)
    $(error pkgconf failed for libssl: pkgconf --libs libssl)
endif

INC_SSL := $(shell pkgconf --cflags libssl || echo __PKGCONF_FAILED__)
ifeq ($(INC_SSL),__PKGCONF_FAILED__)
    $(error pkgconf failed for libssl: pkgconf --cflags libssl)
endif
