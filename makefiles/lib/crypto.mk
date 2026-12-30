# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# crypto.mk
#
# use to pull in libcrypto, part of OpenSSL
#

# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is updated

LIB_CRYPTO := $(shell pkgconf --libs libcrypto || echo __PKGCONF_FAILED__)
ifeq ($(LIB_CRYPTO),__PKGCONF_FAILED__)
    $(error pkgconf failed for libcrypto: pkgconf --libs libcrypto)
endif

INC_CRYPTO := $(shell pkgconf --cflags libcrypto || echo __PKGCONF_FAILED__)
ifeq ($(INC_CRYPTO),__PKGCONF_FAILED__)
    $(error pkgconf failed for libcrypto: pkgconf --cflags libcrypto)
endif

# The compiler must resolve openssl/opensslv.h from the same OpenSSL version
# that pkgconf selects for libcrypto.  A generic -I flag inherited from the
# environment (for example -I/opt/homebrew/include) can shadow the headers of
# the pkgconf openssl@3 keg with another installed OpenSSL.  Probe with the
# same include directory order as the compile rule: CFLAGS, the pkgconf
# OpenSSL flags, then CPPFLAGS and CXXFLAGS.  Only the -I flags matter here;
# this works with the compiler and shell on Linux, macOS, and Windows.
LIB_CRYPTO_VERSION := $(strip $(shell pkgconf --modversion libcrypto || echo __PKGCONF_FAILED__))
ifeq ($(LIB_CRYPTO_VERSION),__PKGCONF_FAILED__)
    $(error pkgconf failed for libcrypto: pkgconf --modversion libcrypto)
endif

OPENSSL_PROBE_INCLUDES := $(filter -I%,$(CFLAGS)) $(INC_CRYPTO) \
                          $(filter -I%,$(CPPFLAGS)) \
                          $(filter -I%,$(CXXFLAGS))
# The probe source uses printf's octal escape \043 for '#'.  On MacOS, GNU make 3.81 treats a literal '#' inside a
# function call as the start of a comment, which truncates the call and fails with a "missing ')'" error.
OPENSSL_HEADER_VERSION := $(strip $(shell printf '\043include <openssl/opensslv.h>\nOPENSSL_VERSION_TEXT\n' | \
                           $(CXX) -E -P -x c++ $(OPENSSL_PROBE_INCLUDES) - 2>/dev/null | \
                           sed -n 's/^"OpenSSL \([^ "]*\).*/\1/p'))
ifeq ($(strip $(OPENSSL_HEADER_VERSION)),)
    $(error failed to determine OpenSSL header version with $(CXX) and $(INC_CRYPTO))
endif
ifneq ($(OPENSSL_HEADER_VERSION),$(LIB_CRYPTO_VERSION))
    $(error OpenSSL header version mismatch: compiler resolves \
            $(OPENSSL_HEADER_VERSION), pkgconf selects $(LIB_CRYPTO_VERSION))
endif
