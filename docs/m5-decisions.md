# Milestone 5 Design Questions -- Decisions

## DQ1: Keep `qso_v1`, or rename to `qsoSubmission_v1`?

Answer: (b) rename to `qsoSubmission_v1` -- DONE

## DQ2: What does `qsoSubmissionAck_v1` confirm, and when is it sent?

Confirms the submission was received, that it was not duplicative, and that it passed validation.  Sent upon
valid `qsoSubmission_v1` enqueued for storage or upon rejection as duplicate.

Sub-questions:

- one ACK per frame (== per bucket)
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

A sparse Merkle tree with disk-backed storage leaf nodes. Memory cache all 16
rows. See `docs/hash-storage.md`.

## DQ5: Where does storage run?

(c) inline on io_context with no fsync

## DQ6: What ordering does submission sync use?

Will not be based on order, will be based on Merkle tree proof of inclusion.

## DQ7: How is a sync response paginated?

See `docs/hash-storage.md`

## DQ8: What can a node actually validate about a submission?

Node can only verify that a submission is well-formed, that the fields are
valid base64, and sizes, and that the key is known and matches the fingerprint,
that the AES GCM payload is well-formed, and so forth.

When two submissions match, the node can validate more.

## DQ9: Which anti-spam bounds land in M5?

Most of the work is in M14.

At this point, just stop writing if the disk has less than X MiB free, or Y%
free.  Also add an option to bound the total on-disk datastore to Z MiB.  Set
by configuration values.  Fatal and shutdown when violated?  I think so.

## DQ10: Where does a client keep a per-callsign key?

New directory `~/.config/dqvn/callsignKeys/`, with one private key PEM file per
callsign, serialized and deserialized from KeyPair.  Directory gets mode 700.
Private key PEM files get mode 700.

Adjust the client `--keyfile` use to parse PEM files.

By default, look for a file named by the callsign.  Need to transform callsign
into a path-safe format, as many callsigns will have `/` in it as a prefix or
suffix separator.

## DQ11: How does the client avoid double-submitting, and what happens to a lost ack?

(c) -- Client will have to keep a store of submitted QSOs to detect and avoid
duplicates, and create new revisions.  No need for spool?

If no ACK is received, the QSO may be resubmitted.  The client should expect a
NACK in return if the QSO was already recorded by the node.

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

## DQ15: How do crossband and satellite placeholders enter the match string?

TBD
