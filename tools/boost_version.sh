#!/bin/sh
set -eu

CXX=${CXX:-c++}

# CPPFLAGS is a whitespace-separated list of compiler flags, so word splitting
# is intended here.
# shellcheck disable=SC2086
set -- ${CPPFLAGS:-}

version=$(
  printf '#include <boost/version.hpp>\n' |
    "$CXX" "$@" -dM -E -x c++ - |
    awk '$2 == "BOOST_VERSION" { print $3; exit }'
)

if [ -z "$version" ]; then
  echo "Could not find BOOST_VERSION (is Boost installed and on the include path?)" >&2
  exit 1
fi

major=$((version / 100000))
minor=$(((version / 100) % 1000))
patch=$((version % 100))

echo "$version"
printf '%s.%s.%s\n' "$major" "$minor" "$patch"
