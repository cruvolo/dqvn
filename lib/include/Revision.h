// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_REVISION_H
#define DQVN_REVISION_H

#include <cstdint>
#include <limits>

namespace dqvn
{
    // The largest QSO submission/QSL revision accepted from the wire or stored.
    //
    // A revision is the QSO submission's version number.  It is carried as a
    // non-negative 32-bit signed integer on qsoSubmission_v1 and as an
    // incrementable bound (highestRevision) on qsoSubmissionAck_v1, and QSL
    // call and advisory revisions carry the same value in an int64_t.  The
    // protocol maximum is INT_MAX - 1 so that every accepted revision can be
    // incremented by one without signed overflow (a NACK's highestRevision + 1
    // is the next revision a client must submit).  Values above this bound are
    // rejected by validation rather than wrapped or treated as negative.
    constexpr int64_t kMaxRevision =
        static_cast<int64_t>(std::numeric_limits<int>::max()) - 1;
}

#endif // DQVN_REVISION_H
