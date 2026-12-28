# Submission Sync Animation: Maintainer Notes

File: sync-animation.md
Author: Chris Ruvolo K2CR
License: LGPLv3 only
Status: explains `docs/sync-animation.html`, the browser walkthrough of the
Milestone 5 submission sync exchange.

Open `docs/sync-animation.html` directly in a browser.  It is self-contained:
inline CSS, inline SVG, inline JavaScript, no external requests.  The page has
Play/Pause, Prev/Next, Restart, a delay slider (0.3 s to 5.0 s), a scenario
step slider, and keyboard shortcuts (Space toggles play, Left/Right step,
Home/End jump).  The control panel and legend sit at the top of the page, and
the step slider mirrors the current step and scrubs directly to any step.

## Scenario

The animation uses one concrete two-node example with scattered bucket sets:

- Node A: 2,000 records distributed over 18 buckets, 6 buckets in each of
  three distant depth-12 blocks: `0x0a3` (`0x0a30..0x0a3f`), `0x4d7`
  (`0x4d70..0x4d7f`) and `0xc9e` (`0xc9e0..0xc9ef`).  Each block has two
  3-bucket runs with random-looking selection and counts 57..156.
  A starts at epoch 41.
- Node B: 20 records unique to B, one record per bucket, distributed over
  20 buckets across the same three depth-12 blocks (7, 7 and 6 buckets), with
  three bucket ids overlapping A's buckets: `0x0a32`, `0x4d7c` and `0xc9ed`.
  An overlapping bucket holds A's records on A and B's distinct record on B;
  the two sides have different leaf digests and later merge into mixed-source
  buckets.  B starts at epoch 40.
- Both serve the unsharded tree: `shardBitmask` 0, `shardValue` 0, depth 16.
- Defaults from `lib/src/config/config-default.jsonc`:
  `syncMaxBuckets` 8192 (8 summary ranges over 65536 buckets),
  `syncMaxRecords` 250, `syncMaxBytes` 972800.

The three depth-12 blocks fall in summary ranges #0, #2 and #6, so the fixed
eight-range sweep visits them in separate requests and responses.  The union is
35 unique buckets and fits in three rendered leaf columns (12, 12 and 11 chips).
Mixed-source buckets show a circle split on a 45-225 degree diameter, rotated
90 degrees clockwise, with a blue A-origin half and a pink B-origin half.

The exchange has 95 steps generated from the scenario by the simulation
helpers in section 4 of the HTML script:

1. Probes (1-4): both ends send a probe immediately on connection
   establishment; each responds with `inSync: false` because `R_A != R_B`.
2. B's summary sweep (5-21):
   - B's local 20 is less than half of A's 2,000, so
     `should_use_summary()` is true.
   - B sends 8 fixed 8192-bucket summary requests, one at a time.
   - Ranges #0, #2 and #6 return A's 6 rows each; B queues all 18 A buckets.
     The overlapping bucket in each range exists locally on B with its own
     record and a different leaf digest, so the digest mismatch queues it just
     like a missing bucket.
   - B's other local-only buckets in those ranges are NOT queued.  That
     asymmetry is why A later pulls from B rather than B pushing to A.
3. B's fetch wave (22-44):
   - `start_fetch_wave()` groups the 18 pending buckets into 6 contiguous
     ranges (three 3-bucket runs per depth-12 block).
   - 2,000 records at 250 per page = 11 pages.  Some ranges cross a bucket
     boundary mid-page, so a response can carry records from two buckets and
     the next request carries that last bucket in its cursor.  Page 11 has no
     cursor because the range is exhausted.
   - Each response is one `insert_batch()` commit: B's epoch rises from 40 to
     51 across the 11 pages, and B's root passes through a partial value
     before reaching `R_AB` on page 11.  Appending A-origin records to B's
     existing overlapping buckets makes those buckets mixed-source on B.
4. B re-compares and completes (45-60):
   - B's root `R_AB` differs from A's `R_A`, so B re-descends.  Now B is the
     larger store, so it uses compare, not summary.
   - B and A return the same three depth-6 and three depth-12 interior nodes,
     but their hashes differ because B holds extra records under those nodes.
     B therefore descends to the leaves.  At depth 16 A returns its own leaves:
     B's A-only leaves match; the overlapping leaf differs, but its peer leaf
     digest is already recorded in `attempted_buckets` from B's fetch wave, so
     `handle_compare_response()` skips a refetch.  Nothing is queued and B's
     pass completes as a superset of A without deleting anything.
5. A's compare descent (61-75):
   - A's own pass is serialized after B's for readability; on a live link both
     passes run concurrently and frames interleave, as `docs/sync.md` section
     2 notes.  Each side has at most one outstanding request.
   - Compare starts at level 0 span 6 with children `[2, 19, 50]`, descends to
     the three depth-6 nodes, then the three depth-12 nodes with span 4.
   - The depth-12 responses return 12, 12 or 11 leaves per block; A matches
     its 5 A-only leaves per block and adds B's remaining leaves (B-only plus
     the overlapping bucket) to `pending_buckets`: 7, 7 and 6, for 20 total.
6. A's fetch and convergence (76-95):
   - A's 20 pending buckets form 9 ranges and fetch in 9 pages (all fit the
     250-record page budget).
   - B now holds A's records in the overlapping buckets, so fetching
     `0x0a32`, `0x4d7c` and `0xc9ed` streams 58, 73 and 63 entries: only 1 new
     B-origin record is inserted in each and the A-origin entries are
     duplicates that `insert_or_append()` ignores.  Across the wave B streams
     211 entries: 20 new, 191 ignored.
   - A commits one batch per page response (epoch 41 -> 50), recomputes the
     paths and root to `R_AB`, and ends with the same three mixed-source
     buckets on both nodes.
   - Final state: both nodes have 2,020 records in 35 unique buckets and root
     `R_AB`.  Epochs differ (A 50, B 51) and are never compared.

## Source and document grounding

- `protocol.md`, "Submissions sync request `submissionsSyncReq_v1` payload"
  and "Submissions sync response `submissionsSyncResp_v1` payload": fields,
  `syncType`, `compare`, `fetch`, `summary`, `childHashes`, `summaries`,
  `records`, `nextCursor`.
- `docs/hash-storage.md` 5.1: depth 16 tree geometry, bucket = top 16 bits.
- `docs/hash-storage.md` 12.2: three-phase exchange, span rule, summary-assisted
  catch-up, termination.
- `docs/hash-storage.md` 13 and 13.2: sync messages and response rules.
- `docs/sync.md`: worked example, serialized concurrent passes, cursor format,
  epoch semantics, reverse sync debounce, packet-flow summary.
- `node/src/NodeSyncDriver.cpp`:
  - `on_peer_established()`, `start_pass()`, `send_probe()`
  - `should_use_summary()`, `begin_summary()`, `send_summary_next()`,
    `handle_summary_response()`
  - `begin_compare()`, `send_compare_next()`, `handle_compare_response()`
  - `start_fetch_wave()`, `send_fetch_request()`, `handle_fetch_response()`,
    `finish_fetch_wave()`, `complete_pass()`
  - `on_sync_request_from_peer()`, reverse debounce timer
- `node/src/dqvn-node.cpp`:
  - `handle_submissions_sync_req()` (probe, compare, fetch, summary branches)
  - `SyncFetchPageVisitor` (record/byte budget, cursor boundary, order)
  - `notify_sync_peer()`
- `lib/src/config/config-default.jsonc`: `syncMaxBuckets`, `syncMaxRecords`,
  `syncMaxBytes`, `syncInterval`.

## How to edit the animation

The file has numbered sections in the script:

1. **Scenario** (`SCENARIO`, `A_BUCKETS`, `B_BUCKETS`): change bucket counts,
   epochs, page size, summary width.  Counts and trees redraw from this data.
2. **Formatting and geometry helpers**: `hexBucket()`, `summaryRange()`,
   `colRelX()`, `d6RelX()`, `compressBuckets()`.
3. **State model and highlights**: `makeInitialState()`, `addRecords()`,
   `updateRoots()`, `newHighlight()`, `addPath()`, `addNode()`, `setRange()`,
   `markPending()`.
4. **Generated steps**: simulation helpers mirroring the driver
   (`groupContiguousRuns()`, `simulateRangePages()`, `simulateComparePlan()`),
   the precomputed plans (`B_FETCH_PLAN`, `B_RE_COMPARE_PLAN`,
   `A_PASS_COMPARE_PLAN`, `A_FETCH_PLAN`), the generic step builders
   (`addFetchWaveSteps()`, `addCompareSteps()`), and the hand-written narrative
   steps for probes, B's descent choice, the summary sweep loop, completion
   steps and convergence.  Every step is an object with:
   - `phase`, `title`, `detail`: caption strings shown below the SVG.
   - `msg`: null for a local driver decision, or
     `{from, to, kind, type, syncType, lines}` for a wire message.  The renderer
     draws the arrow and prints `lines` verbatim; it does not parse them.
   - `cardLines` / `cardTitle`: centre card content for local steps.
   - `hl`: read (amber), write (green), and done (cyan) highlights built with
     `addPath()`, `addNode()`, `setRange()`, `markPending()`.
   - `apply(state)`: deterministic mutation replayed from the initial state on
     every step change, so Prev/Next/Restart are exact.  Do not put random or
     time-dependent behavior here.
   - `bStatus`, `aStatus`: short pass-status lines in the centre lane.
5. **Renderer**: `computeStateAt()` replays `apply`; `renderPanel()` draws the
   header, bucket-space strip, compressed tree (root -> depth 6 -> depth 12 ->
   leaf bucket chips), and pending/wave footer; `renderCenter()` draws the
   message arrow, card, status boxes, and legend note.  Tree edges add the
   panel origin (`p.x`/`p.y`) to the panel-relative column helpers; keep that
   offset when moving boxes or columns.
6. **Controls and playback loop**: `render()`, `setCurrent()`, `togglePlay()`,
   `stepBy()`, `frame()`, event listeners.

If the protocol gains a field, update the helper-generated `msg.lines` and the
hand-written `detail` strings in section 4 and the example in `protocol.md`.
If the summary threshold or range width changes in `NodeSyncDriver.cpp` /
config defaults, update section 1 of the script, the `should_use_summary()`
step text, and `summaryRangeCount`.  If the compare span rule changes in
`compare_span_for_level()`, update `simulateComparePlan()` and the span text
it emits.  If fetch pagination or cursor format changes, update
`simulateRangePages()` and `cursorText()`.  Changing the scenario bucket sets
automatically updates summary rows, ranges, pages, cursors, compare exchanges,
origin counts, duplicate suppression and epoch counts, provided the union
buckets still fit the rendered columns and the two depth-6/depth-12 layouts
stay non-overlapping.  A bucket present in both `SCENARIO.A.bucketCounts` and
`SCENARIO.B.bucketCounts` is an overlapping bucket; it automatically gets
mixed origin handling and the split source circle when both origin counts are
nonzero.

Style constraints: ASCII only (use `--` or `-`, never em dash or en dash), LF
line endings, no trailing whitespace.