# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# nl_json.mk
#
# use to pull in the N. Lohmann JSON library
#
# TODO: convert below to use .SHELLSTATUS when MacOS gnu make is uodated

LIB_NLJSON := $(shell pkgconf --libs nlohmann_json || echo __PKGCONF_FAILED__)
ifeq ($(LIB_NLJSON),__PKGCONF_FAILED__)
    $(error pkgconf failed for nlohmann_json: pkgconf --libs nlohmann_json)
endif

INC_NLJSON := $(shell pkgconf --cflags nlohmann_json || echo __PKGCONF_FAILED__)
ifeq ($(INC_NLJSON),__PKGCONF_FAILED__)
    $(error pkgconf failed for nlohmann_json: pkgconf --cflags nlohmann_json)
endif
