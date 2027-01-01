# Milestone 5 Design Questions -- Decisions

## DQ1: Keep `qso_v1`, or rename to `qsoSubmission_v1`?

Answer: (b) rename to `qsoSubmission_v1` -- DONE

## DQ2: What does `qsoSubmissionAck_v1` confirm, and when is it sent?

Confirms the submission was received, that it was not duplicative, and that it passed validation.  Sent upon
valid `qsoSubmission_v1` enqueued for storage or upon rejection as duplicate.  Sent by *each* node
that accepts the submission.  Is source-routed back to the client.  Because every accepting node answers
every frame (one ack per bucket per node), the client keeps the submission connection open for the full
`client.submitAckTimeout` window to collect answers from all nodes, not only the node it dialed; the wait
does not end early when that node has answered every frame.

Sub-questions:

- one ACK per frame (== per bucket) per accepting node
- `error_v1` for rejections where the submission is invalid.  ACK with flags for valid message rejected due to
  duplication.
- ACK when the record is queued.  If the node goes down and the submission is missing as a result, the node
  will sync up with peer nodes upon it's return.
- if the same QSO submission is re-sent from a client with the same `matchHash`, `keyPart`,
  `publicKeyFingerprint` and `revision`, send back an `qsoSubmissionAck_v1` with a `NACK`, `duplicate` status.
  (handling of a new `revision` is future work)

## DQ3: Storage durability and the cost of fsync

1. hash storage is likely to change.
2. do not use fsync, it is unnecessary when nodes can come back online and sync
   with peer nodes.

## DQ4: Finalize the storage record format, and fix `hash-storage.md`

A sparse Merkle tree with disk-backed storage leaf nodes. Memory cache top 16
rows. See `docs/hash-storage.md`.  DONE

## DQ5: Where does storage run?

(c) inline on io_context with no fsync

## DQ6: What ordering does submission sync use?

Will not be based on order, will be based on Merkle tree proof of inclusion.

A sync session is:

1. **Probe:** the two nodes exchange their shard root hash, root depth, record count, and,
   when M8/M14 lands, the applied eviction cutoff and a policy digest.  Equal roots and
   equal policy ends the session.
2. **Compare:** if the roots differ, compare a bounded span of child node values at a time
   (`span` <= 6, at most 64 child references per message), descending only into subtrees
   that differ.  Both sides may fill gaps, so a session is symmetric.
3. **Fetch:** stream the differing buckets with a budget and a cursor.
4. **Terminate:** each batch strictly grows the receiver's effective set; no progress on
   three rounds is `ERR_SYNC_DIVERGED`.

Messages are `submissionsSyncReq_v1` and `submissionsSyncResp_v1`, one hop, node-to-node,
same-shard only, and are never relayed.  The response's `records` carry full entry lines
(the signed core), not bare frames.  The full field table is in `docs/hash-storage.md`
section 13; the plan's previous names `qsoSubmissionsReq_v1`/`qsoSubmissionsResp_v1` are
replaced.

## DQ7: How is a sync response paginated?

Answer: as `docs/hash-storage.md` section 13.2.  The request carries `maxRecords` and
`maxBytes`; the response carries an array of entries plus `nextCursor`.  An empty page with
a cursor means "continue"; an empty page with no cursor means the range was genuinely
empty.  The responder emits at least one entry when one exists even if it alone exceeds
`maxBytes`, so a large record cannot wedge the walk, and clamps `maxBytes` to fit one frame.


## DQ8: What can a node actually validate about a submission?

Node can only verify that a submission is well-formed, that the fields are
valid base64, and sizes, and that the key is known and matches the fingerprint,
that the AES GCM payload is well-formed, and so forth.

When two submissions match, the node can validate more.

## DQ9: Which anti-spam bounds land in M5?

Most of the work is in M14.

Original answer, superseded by the revision below: "At this point, just stop
writing if the disk has less than X MiB free, or Y% free.  Also add an option to
bound the total on-disk datastore to Z MiB.  Set by configuration values.  Fatal
and shutdown when violated?  I think so."

Revised again 2026-12-12 (second revision), per the user's instruction on gh
issues #41 and #42.  What M5 carries is the bounds that need no policy to be
meaningful: the per-bucket entry cap (`node.maxEntriesPerBucket`, refused with
`ERR_BUCKET_FULL`), the per-peer sync budgets (`node.syncMaxBytes`,
`node.syncMaxRecords`) that the sync handler enforces on the wire, and now the
two disk-space bounds, whose behavior the user settled at the same time:

- **At startup, a violated bound is fatal.**  `HashTree::open()` throws, naming
  the key, the value it is set to and the shortfall, so a node that cannot write
  does not come up and then refuse every write.
- **While running, a violated bound pauses the store.**  New entries are refused
  with `ERR_STORE_PAUSED` (305), which is the answer a submission gets and the
  signal for the client to retry (DQ2).  The store re-checks on every entry, so
  it resumes by itself the moment the pressure clears, and every ten seconds by
  `StoreSpaceGuard`, so a store that is paused while nothing is being submitted
  is noticed and logged as it clears.
- **Nothing is deleted.**  The reclamation the earlier revision named as the
  reason to defer is still M8/M14, so a paused store stays paused until an
  operator frees space or raises the bound, and the `degraded` flag a peer would
  read in discovery stays with that policy (it needs a protocol field no message
  carries today).  That is why the deferred half is now the *reclamation* rather
  than the enforcement.

The earlier revision deferred the bounds, and the original answer above proposed
them without settling whether the node refuses to start, shuts down, or stops
accepting entries; `docs/hash-storage.md` 7.3 and `config-default.jsonc` now say
what the code does, which is the two halves above.

`node.storeRetentionDays` is still deferred with the eviction policy, not only
its enforcement: the key, its `config-default.jsonc` default, its `networkParams`
entry and the `NetworkParams::compare()` check of `docs/hash-storage.md` 16.6
arrive together with the certificates that read it.  A key nothing consults, and
a comparison for a field no M5 message carries, would be rules no test can state.
Nothing about the two disk-space keys needs that parameter: they are measured
against the filesystem and the store's own size, both of which exist already.

When the bounds do land, `docs/hash-storage.md` 7.3 and 16.6 state the intended
behavior: a store below the free-space floor or past the byte cap refuses new
entries and reports itself `degraded` in discovery, fatal and legible rather than
a silent degradation, with the protocol error a refused submission gets settled
as part of that work.

## DQ10: Where does a client keep a per-callsign key?

New directory `~/.config/dqvn/callsignKeys/`, with one private key PEM file per
callsign, serialized and deserialized from KeyPair.  Directory gets mode 700.
Private key PEM files get mode 700.

Adjust the client `--keyfile` use to parse PEM files.

Revised 2026-12-15, per gh issue #52: the option is removed rather than changed
to parse PEM.  `test-submission` takes the key for `--mycall` from the key store
(`dqvn::CallsignKeyStore`, `client.callsignKeyDir`), generating and storing one on
first use, so no command names a key file.  The directory is 0700 through
`Platform::create_private_directory()` and the key files are 0600 (the "700" on
files above was a slip: 0700 on a file is owner-execute, and the issue asks for
0600).  A key file is named for the callsign with the `.pem` of the form it holds
(`W1AW/3` is `W1AW_3.pem`).  A key file that cannot be read, is not a private-key
PEM, or holds a key of an algorithm that is not an identity algorithm is reported
rather than replaced: the store names no concrete key type, so the rule is
checked against `crypto::kIdentityAlgorithm` (the algorithm-agnostic loader also
accepts RSA, which is an LoTW certificate and never a callsign key).

By default, look for a file named by the callsign.  Need to transform callsign
into a path-safe format, as many callsigns will have `/` in it as a prefix or
suffix separator.

## DQ11: How does the client avoid double-submitting, and what happens to a lost ack?

(c) -- Client will have to keep a store of submitted QSOs to detect and avoid
duplicates, and create new revisions.  No need for spool?

If no ACK is received, the QSO may be resubmitted.  The client should expect a
NACK in return if the QSO was already recorded by the node.

Revised 2026-12-19, per gh issues #73-#76 and #78: the M5 local submission
record is implemented per `docs/client-persistence.md` (IP1-IP4, IP6):
`client.qsosDir` holds one nibble-sharded JSON record per QSO, the client skips
held QSOs before Argon2id (`--force-send` overrides), resumes unheld buckets,
and records frames, acks and errors.

Revised 2026-12-26, per gh issues #77, #79, #80, #100 and #101: the M6 client
persistence work is implemented per `docs/client-persistence.md` (IP5, IP7,
IP8): `client.qslsDir` holds the shared QSL record store (canonical QSL id,
raw signed qsl bytes, advisories and revisions, monotonic `qsl-clock`),
client QSL ingestion verifies and merges notices and advisories, one-way
`qslRefs` linking tracks ambiguity, per-link supersession and `revisionNeeded`
without writing back to QSL files, and `qsl-cursors` tracks the greatest
processed payload `updatedAt` per node for catch-up with `subscribe --since`.

## DQ12: Should synced records be re-flooded or acknowledged?

If my node is connected to several more nodes, A, B, and C, and A syncs and
adds some records, a sync with B and C should begin immediately after the sync
with A is complete.  No broadcast is needed.

If we are connected to nodes with different shards, then we do not sync with
those nodes.  Sync only occurs with nodes on the same shard.

## DQ13: How does an inbound application message reach the client?

(a) generic message handler callback

A message handled by (a) with an unknown key will get queued while a request
for the key goes out to the node.

## DQ14: What does the client's local QSO input look like?

For M5, we will use the `test-submission` command line input to submit a single
QSO (3 submission records).

But for keys, we need client-side callsign key storage on disk.  The key should
be automatically selected based on the `--mycall` option.  If the key does not
already exist for that callsign, one should be generated.

Add `their_band` and `sat` fields.

Revised 2026-12-16, per gh issue #56: the command is named `submission` (the
earlier `test-submission` notes above are that command), and it submits rather
than prints.  It builds the three records, publishes the callsign signing key
they name, and sends the `qsoSubmission_v1` frames on the same connection, in
that order, each a broadcast whose ttl is `client.initialTtlMultihop`.  The
printing moved under `--dry-run`, which contacts no node.  Waiting for the
`qsoSubmissionAck_v1` frames (DQ2) and keeping the local submission record
(DQ11) are the rest of the task and need the node's ack handler to exist.

## DQ15: How do crossband and satellite placeholders enter the match string?

Currently the match string is:

  `call1|call2|band|mode|timestamp`

Proposed match string::

  `call1|call2|band1|band2|mode1|mode2|sat|timestamp`

When on a single band, `band2` is empty string.  When there is a single mode, `mode2` is empty string.  When
there is no satellite, `sat` is empty string.  The `band1`/`band2` and `mode1`/`mode2` order is dictated by
the `call1`/`call2` order.  So `call1` is transmitting on `band1` with `mode1` and `call2` is transmitting on
`band2` with `mode2`.  And `call1`/`call2` is ordered lexicographically, as current code supports.

That makes the match string deterministic from data that both sides have.

For example, the current match string:

  `W1AW|ZL1ABC|15m|SSB|1796918000'

becomes:

  `W1AW|ZL1ABC|15m||SSB|||1796918000'

When there's a terrestrial cross-band QSO where AB1C is transmitting on 160m and W1AW is transmitting on 80m:

  `AB1C|W1AW|160m|80m|SSB|||1796918300`

When there's a satellite QSO via AO-91 (both stations transmit on the 70cm uplink; satellite transmits on 2m
downlink, but that is not recorded here, to match practice with other QSL services). If `RX_BAND` or `RX_FREQ`
are populated in the ADIF with `PROP_MODE`==`SAT` and a non-empty `SAT_NAME`, we ignore `RX_BAND` and
`RX_FREQ`.  The satellite name should appear as only alphanumeric characters from the canonical satellite name
as in the LoTW accepted list (see `zgrep '<satellite' $HOME/.tqsl/config.tq6`).  This means satellites known
by multiple names must be mapped to the canonical name.  The mapping should be a separate config file that can
get updated from github independently.  Examples requiring mapping: `CAS-3A` to `XW-2A` => `XW2A`, `TQ-1` to
`TO-108` => `TO108`.  This config list and mapping should happen in M7 as part of ADIF import.  For M5, allow
any string, with the non-alphanumeric stripping.

If a specified satellite is not in the list, the user should be prompted/warned.

  `AB1C|W1AW|70cm||FM||AO91|1796918600`

When there is a cross-mode QSO the `rxMode` field can be used.  For example:

  `K2CR|NE1C|2m||SSB|CW||1796918900`

This represents a 2m VHF terrestrial contact where I was transmitting SSB and the other station was responding
with CW.

To allow compatibility with future extensions, we will also make a rule that match strings with any trailing
pipe characters (`|`) at the end of the string will be trimmed.  Consider this canonicalization before the
hash.  So timestamp stays field #8 today, and unused future extensions get trimmed to the current
representation in M5.  So:

  `K2CR|NE1C|2m||SSB|CW||1796918900|||||`

becomes:

  `K2CR|NE1C|2m||SSB|CW||1796918900`

When using the client command line, if the other station's band/mode is not specified, assume that the QSO is
same-band and same-mode.

## DQ16: Operator control channel and quiescing

Answer: a local control channel, not another signal.  `Platform` gains
`install_control_channel()` / `request_control()`: an `AF_UNIX` socket at
`<root>/control.sock` (bind, chmod 0600, then listen) on POSIX, and a current-user named
pipe `\\.\pipe\dqvn-node-<id>` on Windows, where `<id>` is a hash of the canonical store
root so a client that knows only the root can find the endpoint.  Requests and responses are line-delimited
JSON, one request per connection, with commands `info`, `verify`, `compact`, `evict`
(M8/M14), `export`, `resume`.  The endpoint's permissions are the authentication; the
connection stays open until the work completes, so a reply is a completion.

`SIGUSR1` remains the diagnostic dump and `SIGINT`/`SIGTERM` the shutdown; `SIGUSR2` is not
allocated, because a signal cannot carry a parameter or a result.  `store-export` asks the
channel to quiesce (drain, checkpoint, release `writer.lock`, reply `quiesced`), copies the
snapshot, and asks it to resume; if the client dies the node resumes after
`node.quiesceTimeoutSec` (default 600).  Details in `docs/hash-storage.md` section 22.1.

`store-import` is distinct from `store-restore`: import builds and verifies a store root
from an export without touching a served root; restore swaps an export into the configured
root with the node stopped.

## DQ17: Submission routing in a sharded network

Answer: a `qsoSubmission_v1` whose `matchHash` falls outside the receiving node's shard is
valid, and the node relays it without storing or acknowledging it.  The nodes of that shard
store it and the all nodes that accept and store the submission acknowledges it
(`qsoSubmissionAck_v1`, DQ2).  Sync only occurs between nodes of the same shard; a sync request
naming another shard is `ERR_SYNC_UNAVAILABLE`, and there is no `ERR_SHARD_MISMATCH`.

## DQ18: Checkpoint cadence

Answer: by journal bytes, not record count.  A checkpoint is taken when `journal.dqvn` has
grown by `node.checkpointJournalMiB` (default 16) or every `node.checkpointIntervalSec`
(default 300).  Replay cost is proportional to journal bytes, so bytes are the quantity to
bound; the checkpoint itself is about 5 MiB.

## DQ19: How are source-routed frames forwarded, delivered and returned?

Promoted into M5 on 2026-12-16 (gh issue #49, T47) from `docs/buglist-todo.md` item 18, whose user
decisions stand as the answers to the questions it raised.  `protocol.md` already states the frame rules
and the validation is implemented (item 18a: `Message::validate_dest_and_route()`,
`Message::prepare_for_relay()`); what M5 adds is the data plane.

Answer:

- Forwarding: an intermediate node whose id heads `sourceRoute` pops itself, appends itself to `seenBy`,
  decrements `ttl`, and sends the frame on the connection of the new head.  That is a directed send; a
  source-routed frame is never flooded.
- Unreachable hop: no connection for the next head is `ERR_ROUTE_UNAVAIL` (116), returned to the
  originator along the return route, and logged.
- Local delivery happens only when `dest` is the local component's id.  A frame whose remaining route
  heads at a client this node holds a connection for is written to that client connection with this node's
  hop consumed, so the node holding the client is the last hop and the client is the final recipient.  The
  client receives `sourceRoute` holding just its own id (the final entry, equal to `dest`), not an empty
  route.
- Return routing: the route is the refused frame's `seenBy` reversed with this component's own id dropped
  from the head, and `dest` is the originator, so an `error_v1` or a `qsoSubmissionAck_v1` reaches the
  component whose frame was refused or accepted.  With no route known the failure is logged at error
  level; asking peers for a route to an unknown id stays open (`docs/todo.md`).
- Bounds: the route may not be longer than `ttl` (`ERR_TTL_INVALID`, already enforced), and the configured
  maximum caps a relayed frame's `ttl`.  A relay never adds, extends or replaces a route, so the route a
  frame carries is the originator's own, and a source-routed frame costs at most its `ttl` in hops.
- New primitive: the node has no index from a component id to the connection that reaches it.  Both relay
  entry points are floods with an exclude set (`TcpServer::relay_to_all_inbound_nodes()` and
  `NodeNodeConnectionManager::relay_to_all_outbound_nodes()`), and client connections are excluded from
  both, so T47a adds the lookup that forwarding and the final hop need.  Client connections stay out of
  the broadcast flood and are delivery targets for their own client only.
