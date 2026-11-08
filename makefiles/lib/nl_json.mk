# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# nl_json.mk
#
# use to pull in the N. Lohmann JSON library

LIB_NLJSON = $(shell pkgconf --libs nlohmann_json)
INC_NLJSON = $(shell pkgconf --cflags nlohmann_json)
