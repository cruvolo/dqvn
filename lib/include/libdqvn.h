// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_LIBDQVN_H
#define DQVN_LIBDQVN_H

// Umbrella header for the dqvn client library.  Code shared by the client and
// the future node lives here in the dqvn namespace; individual module headers
// go under dqvn/ and are included from this file.

namespace dqvn
{
    // Human-readable library version string, created by the build
    const char* library_version();
    const char* library_build();
    const char* library_name();
}

#endif
