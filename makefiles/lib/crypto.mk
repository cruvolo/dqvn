# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# crypto.mk
#
# use to pull in libcrypto, part of OpenSSL

#LIB_CRYPTO = -lcrypto
LIB_CRYPTO = $(shell pkgconf --libs libcrypto)
lib_status = $(.SHELLSTATUS)
ifneq ($(lib_status),0)
    $(error pkgconf failed for libcrypto: $(lib_status))
endif

INC_CRYPTO = $(shell pkgconf --cflags libcrypto)
inc_status = $(.SHELLSTATUS)
ifneq ($(inc_status),0)
    $(error pkgconf failed for libcrypto: $(inc_status))
endif
