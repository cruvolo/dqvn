// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_LIBDQVN_H
#define DQVN_LIBDQVN_H

#include <string>

// Umbrella header for the dqvn client library.  Code shared by the client and
// the future node lives here in the dqvn namespace; individual module headers
// go under dqvn/ and are included from this file.

namespace dqvn
{
    // Human-readable library version string, created by the build
    const char* library_version();
    const char* library_build();
    const char* library_name();

    // The external libraries the library uses, one line per library, each
    // naming the library and reporting the version its headers were compiled
    // against.  A library that also reports a runtime version gets a linked
    // clause naming the version of the library loaded at run time; header-only
    // libraries and libraries with no runtime version query have no linked
    // clause.  The block ends with a newline and is suitable for printing in a
    // version report.
    std::string external_library_versions();
}

#endif
