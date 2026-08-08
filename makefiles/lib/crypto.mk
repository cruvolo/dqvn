# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
#
# crypto.mk
#
# use to pull in libcrypto, part of OpenSSL

#LIB_CRYPTO = -lcrypto
LIB_CRYPTO = $(shell pkgconf --libs libcrypto)
INC_CRYPTO = $(shell pkgconf --cflags libcrypto)
