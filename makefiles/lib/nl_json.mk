# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# nl_json.mk
#
# use to pull in the N. Lohmann JSON library

LIB_NLJSON = $(shell pkgconf --libs nlohmann_json)
lib_status = $(.SHELLSTATUS)
ifneq ($(lib_status),0)
    $(error pkgconf failed for nlohmann_json: $(lib_status))
endif

INC_NLJSON = $(shell pkgconf --cflags nlohmann_json)
inc_status = $(.SHELLSTATUS)
ifneq ($(inc_status),0)
    $(error pkgconf failed for nlohmann_json: $(inc_status))
endif
