# Milestone 5 Design Questions -- Decisions

## DQ1: Keep `qso_v1`, or rename to `qsoSubmission_v1`?

Answer: (b) rename to `qsoSubmission_v1`

## DQ2: What does `qsoSubmissionAck_v1` confirm, and when is it sent?

Confirms the submission was received, that it was not duplicative, and that it passed validation.  Sent upon
valid `qsoSubmission_v1` enqueued for storage or rejected as duplicate.

Sub-questions:

- one ACK per frame (== per bucket)
- `error_v1` for rejections
- Ack when the record is queued.  If the node goes down and the submission is missing as a result, the node
  will sync up with peer nodes upon it's return.
- if the same QSO submission is re-sent from a client with the same `matchHash`, `keyPart`,
  `publicKeyFingerprint` and `revision`, send back an `qsoSubmissionAck_v1` with a `NACK`, `duplicate` status.
  (handling of a new `revision` is future work)

## DQ3: Storage durability and the cost of fsync

1. hash storage is likely to change.
2. do not use fsync, it is unnecessary when nodes can come back online and sync
   with peer nodes.

## DQ4: Finalize the storage record format, and fix `hash-storage.md`

TBD.  Need to figure out how to have a sparse merkle tree with disk-backed
storage. Probably need to memory cache the first N rows.

## DQ5: Where does storage run?

(c) inline on io_context with no fsync

## DQ6: What ordering does submission sync use?

Will not be based on order, will be based on merkle tree proof of inclusion.

## DQ7: How is a sync response paginated?

TBD

## DQ8: What can a node actually validate about a submission?

Node can only verify that a submission is well-formed, that the fields are
valid base64, and sizes, and that the key is known and matches the fingerprint,
that the AES GCM payload is well-formed, and so forth.

When two submissions match, the node can validate more.

## DQ9: Which anti-spam bounds land in M5?

Most of the work is in M14.

At this point, just stop writing if the disk has less than X MiB free, or Y%
free.  Fatal and shutdown?  I think so.

## DQ10: Where does a client keep a per-callsign key?

New directory `~/.config/dqvn/callsignKeys/`, with one private key PEM file per
callsign, serialized and deserialized from KeyPair.  Directory gets mode 700.
Callsign pem files get mode 700.

Adjust the client `--keyfile` use to parse PEM files.

By default, look for a file named by the callsign.  Need to transform callsign
into a path-safe format, as many callsigns will have `/` in it as a prefix or
suffix separator.

## DQ11: How does the client avoid double-submitting, and what happens to a lost ack?

(c) -- Client will have to keep a store of submitted QSOs to detect and avoid
duplicates, and create new revisions.  No need for spool?

If no ACK is received, the QSO may be resubmitted.  The client should expect a
NACK in return if the QSO was already recorded by the node.

