# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# argon2.mk
#
# use to pull in libargon2, the C reference implementation

LIB_ARGON2 = $(shell pkgconf --libs libargon2)
INC_ARGON2 = $(shell pkgconf --cflags libargon2)
