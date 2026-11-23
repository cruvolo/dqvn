# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# crypto.mk
#
# use to pull in libcrypto, part of OpenSSL
#

# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is uodated

LIB_CRYPTO := $(shell pkgconf --libs libcrypto || echo __PKGCONF_FAILED__)
ifeq ($(LIB_CRYPTO),__PKGCONF_FAILED__)
    $(error pkgconf failed for libcrypto: pkgconf --libs libcrypto)
endif

INC_CRYPTO := $(shell pkgconf --cflags libcrypto || echo __PKGCONF_FAILED__)
ifeq ($(INC_CRYPTO),__PKGCONF_FAILED__)
    $(error pkgconf failed for libcrypto: pkgconf --cflags libcrypto)
endif
