#!/bin/sh

# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# get the OS

os=$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux)
    rel=$(uname -r 2>/dev/null | tr '[:upper:]' '[:lower:]')
    if echo "$rel" | grep -q microsoft; then
      echo "wsl"
    else
      echo "linux"
    fi
    ;;
  darwin)
    echo "macos"
    ;;
  mingw*|msys*)
    # MSYS2: uname reports MINGW64_NT-... or MSYS_NT-...
    echo "windows"
    ;;
  *)
    # undefined platform; failure
    echo "unknown"
    exit 1;
    ;;
esac
