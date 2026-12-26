# Submission Store Operations

File: store-operations.md
Author: Chris Ruvolo K2CR
License: LGPLv3 only
Status: operator guide for the Milestone 5 submission store, its inspection,
backup and restore, and the `dqvn-node-remote` and `dqvn-node-store` tools.

The design and on-disk specification are in `docs/hash-storage.md` (sections 7,
8, 17, 22 and 22.1).  This document is the operator's runbook: where the files
are, how to read them with ordinary tools, how to take a consistent backup of a
running node, how to restore or move a store, and what to expect from the space
bounds and throughput.

The M6 QSL record store, local verification ledger, startup reconciliation,
publication, client catch-up cursors and direct key lookup are covered by the
companion guide `docs/qsl-operations.md`.  They are separate from the submission
store and are not included in `export` or `import`.

No command in this document needs a debugger or a second copy of the node
software.  The store is plain files; the tools only make the multi-file
operations atomic and verified.

## 1. Where the store lives

The configured root is `node.submissionsDir` in the node's `config.jsonc`.  The
shipped default is `%%CONFIGDIR%%/submissions`, where `%%CONFIGDIR%%` is the
platform configuration directory:

- Linux: `$XDG_CONFIG_HOME/dqvn/` or `$HOME/.config/dqvn/`
- macOS: `$HOME/Library/Application Support/dqvn/`
- Windows: `%LOCALAPPDATA%\dqvn\`
- any platform: `$DQVN_CONFIG_HOME/dqvn/` when that variable is set

The configuration file itself is `config.jsonc` in that directory, unless
`--config PATH` names another.  The node creates the store directory tree on
its first start.  The complete commented defaults are in
`lib/src/config/config-default.jsonc`.

A store root contains:

```
submissions/
  meta.dqvn             format magic, version, tree depth, creation time (24 bytes)
  nodes.dqvn            checkpoint: epoch, node table, per-bucket rows, CRC32C
  journal.dqvn          write-ahead journal since the last checkpoint
  writer.lock           advisory single-writer lock held by the running node
  tmp/                  atomic-replacement temp files; stray files are removed at open
  control.sock          local control channel on POSIX (or a short name in /tmp)
  buckets/
    a/
      1/
        2/
          f.dqvn        bucket 0xa12f: JSON Lines header plus entry lines
  dqnv/                 M8/M14 policy files (not present in M5)
```

On Windows the control endpoint is a named pipe rather than `control.sock`.
Bucket ids are the top 16 bits of the 256-bit match hash, spelled one hex
nibble per path component, so bucket `0xa12f` is `buckets/a/1/2/f.dqvn`.
Directories are mode 0755 and files 0644 on POSIX.  The store contains no
secrets: payloads are encrypted and the callsigns are not recoverable before a
match, so an operator may inspect and copy the files freely.

**The store is not a key backup.**  The node's identity key is in its
`config.jsonc` (`node.nodeKeyPair`), the client's per-callsign private keys are
in `client.callsignKeyDir` (default `%%CONFIGDIR%%/callsignKeys`, owner-only),
and the node's callsign public keys are cached under
`%%CONFIGDIR%%/node-callsignPubKeys`.  Back those up separately and protect the
private-key files accordingly.

## 2. Inspecting the store with standard tools

The bucket files are JSON Lines: the first line is a header (`bk`, `v`, `n`,
`d`, `s`) and each following line is one entry with `hash` (the full match hash
in lowercase hex), `submitted` (this node's receipt time) and `msg` (the signed
core of the frame, with the decoded payload in `payloadStr`).  A simple look at
one bucket:

```sh
STORE="$HOME/.config/dqvn/submissions"

head -n 1 "$STORE/buckets/a/1/2/f.dqvn" | jq .

# Each entry line, without the header line:
jq -c 'select(.hash != null) | {hash, submitted, issuedAt: .msg.issuedAt}' \
  "$STORE/buckets/a/1/2/f.dqvn"

# The decoded payload JSON inside an entry (the award payload is encrypted, so
# this shows the outer submission payload: matchHash, revision, keypart, ...):
jq -r 'select(.hash != null) | .msg.payloadStr | fromjson | .revision' \
  "$STORE/buckets/a/1/2/f.dqvn" | head
```

A read-only survey without loading the node's in-memory table:

```sh
du -sh "$STORE"
find "$STORE/buckets" -type f | wc -l          # non-empty buckets
grep -rl '"hash":"<64 hex match hash>"' "$STORE/buckets"   # find a record
```

A live node may be between an append and the next line, so a bucket file can
temporarily end with a torn partial line.  Readers stop at the last LF and the
store repairs the tail before the next append; for a guaranteed consistent
snapshot use `store-export` rather than copying a running root.  Do not modify,
rename or delete files inside `buckets/` while the node is running.

`dqvn-node-remote info` and `verify` are the supported online inspection
commands and read the same state through the node's io thread:

```sh
dqvn-node-remote --config "$HOME/.config/dqvn/config.jsonc" info
dqvn-node-remote --config "$HOME/.config/dqvn/config.jsonc" verify
dqvn-node-remote --config "$HOME/.config/dqvn/config.jsonc" verify --deep
```

`info` reports the format, geometry, root hash, record and bucket counts,
largest bucket, journal bytes, epoch, repair counters, the last space check and
whether the store is quiesced.  `verify` checks the tree's interior hashes;
`--deep` also reads every bucket file and checks the leaf digests and entry-id
uniqueness.  A deep verify on a large store can take longer than the tool's
default 30-second `--timeout`; raise `--timeout` rather than assuming the check
failed.  The commands are serialized on the node's io thread, so do not run a
deep verify against the same root during an export.

## 3. Command reference

Both tools exit 0 when the operation completed with an `{"ok":true,...}` result
and 1 on a refusal or a failure to reach the node.  Standard output carries one
JSON line for a script; a refusal is also written to standard error as a
readable `error: ...` line.  Their own logs go to standard error and are quiet
by default (warnings and above); `--debug` and `--trace` open them up.  Both
support `--help` and `--version`.

### `dqvn-node-remote`: commands against a running node

Options common to the commands:

| Option | Meaning |
|---|---|
| `--config PATH` | Node configuration file (default: `config.jsonc` in the config directory) |
| `--root DIR` | The node's submission directory, when it is not the configured one |
| `--timeout SECONDS` | How long to wait for the control-channel reply, 1-86400 (default 30) |
| `--deep` | With `verify`: read every bucket file, not only the checkpoint |
| `--debug`, `--trace` | Lower the tool's stderr log floor |

`--root` is the directory the control endpoint is derived from as well as the
store root; use it only when the node was started with a matching
`node.submissionsDir`.

| Command | What it does |
|---|---|
| `info` | Reports the store's format, geometry, counts, space state and quiesce flag |
| `verify [--deep]` | Runs the store consistency check (shallow or deep) |
| `export [PATH]` | Quiesce; with `PATH`, copy a snapshot and resume; without, quiesce only |
| `resume` | Resumes a store stopped by an export (also the recovery command if the export tool died) |

Examples:

```sh
# Report the store and check the tree:
dqvn-node-remote --config "$CONFIG" info | jq '.result | {root, records, bucketsWithRecords, spaceState}'
dqvn-node-remote --config "$CONFIG" verify | jq '.result | {clean, interiorConsistent, records}'
dqvn-node-remote --config "$CONFIG" verify --deep | jq '.result | {clean, bucketsRead, tornTails, damagedBuckets}'

# Take a consistent backup of a running node and resume it in one command:
dqvn-node-remote --config "$CONFIG" export /var/backups/dqvn/2026-12-20
# -> {"ok":true,"state":"active","path":"...","files":<n>,"bytes":<n>}

# Low-level handshake (normally use export PATH instead):
dqvn-node-remote --config "$CONFIG" export     # replies {"ok":true,"state":"quiesced"}
# ... operator copies the files ...
dqvn-node-remote --config "$CONFIG" resume     # replies {"ok":true,"state":"active"}
```

`compact` and `evict` are not part of M5 and are not accepted by the remote
tool.

### `dqvn-node-store`: offline and stopped-store commands

`dqvn-node-store` acts on the store files directly; no node is running on the
destination root.  It takes the root's `writer.lock` itself and refuses if
another process holds it.

| Option | Meaning |
|---|---|
| `--config PATH` | Node config file; supplies `node.submissionsDir` for `restore` and store limits |
| `--root DIR` | Destination override for `restore`; for `import`, merge `PATH` into this root |
| `--debug`, `--trace` | Lower the tool's stderr log floor |

| Command | What it does |
|---|---|
| `import PATH` | Open/rebuild and deeply verify the store root at `PATH`; print the report |
| `import --root DEST PATH` | Open/create `DEST`, merge `PATH`'s records into it, verify deeply |
| `restore PATH` | Stage and verify `PATH`, then replace the configured root or `--root DEST` |
| `store-import PATH`, `store-restore PATH` | Aliases for `import` and `restore` |

Both commands print the same `verify` report fields as `dqvn-node-remote verify
--deep` (with `"command"`, and `"root"` plus `"source"` where a source is
named).  Exit is 0 when the report is clean, 1 otherwise.  `import` in place is
the repair tool for a bucket-only backup: it creates or rewrites `meta.dqvn`,
`nodes.dqvn` and the table from the bucket files, and logs a warning per bucket
it recovers from its file.

Examples:

```sh
# Build, repair and verify a backup in place:
dqvn-node-store --config "$CONFIG" import /var/backups/dqvn/2026-12-20

# Seed a fresh destination root from an export (merge):
dqvn-node-store --config "$CONFIG" --root "$NEW_STORE" import /var/backups/dqvn/2026-12-20

# Replace the configured root from an export (node stopped):
dqvn-node-store --config "$CONFIG" restore /var/backups/dqvn/2026-12-20
```

## 4. Configuration keys

The M5 and M6 keys are defined in `lib/src/config/config-default.jsonc`, which
is the source of truth for defaults.  The node and client read them at startup
(or per client command); restart a process to apply a changed key.  The M6 QSL
keys are covered operationally in `docs/qsl-operations.md`; the client
persistence keys are specified in `docs/client-persistence.md`.

Submission store and checkpoint (M5):

| Key | Default | Meaning |
|---|---:|---|
| `node.submissionsDir` | `%%CONFIGDIR%%/submissions` | Root of the submission store |
| `node.treeCacheMiB` | 8 | Validated tree-cache reserve; M5 holds the whole 4 MiB table |
| `node.bucketIndexCacheMiB` | 64 | Validated reserve for the bucket index cache; not built in M5 |
| `node.maxEntriesPerBucket` | 1000000 | Refuse more entries to one bucket with `ERR_BUCKET_FULL` |
| `node.compactionThreshold` | 20 | Dead-byte percentage at which a bucket becomes a compaction candidate |
| `node.maxBucketBytes` | 67108864 | Rewrite a bucket file larger than this (64 MiB) |
| `node.checkpointJournalMiB` | 16 | Take a checkpoint after this much journal growth |
| `node.checkpointIntervalSec` | 300 | Also take a checkpoint this often |
| `node.storeMinFreeMiB` | 128 | Free-space floor (0 off); fatal at start, pauses while running |
| `node.storeMaxMiB` | 10240 | Store on-disk cap (10 GiB); fatal at start, pauses while running |
| `node.quiesceTimeoutSec` | 600 | Safety net that resumes a store left quiesced for an export |
| `node.callsignPubKeyCacheSize` | 128 | Callsign signing keys cached in memory (0 disables) |

Sync and transport:

| Key | Default | Meaning |
|---|---:|---|
| `node.syncInterval` | 300 | Seconds between periodic same-shard sync passes per peer |
| `node.syncMaxRecords` | 250 | Record budget per sync fetch response |
| `node.syncMaxBytes` | 972800 | Byte budget per sync fetch response (950 KiB) |
| `node.syncMaxBuckets` | 512 | Most bucket ranges one sync request may ask for |
| `node.maxTtl`, `node.maxNodes`, `node.maxClients` | | Other transport limits; see `config-default.jsonc` |

QSL, catch-up and key query (M6):

| Key | Default | Meaning |
|---|---:|---|
| `node.qslStateDir` | `%%CONFIGDIR%%/qsl-state` | Root of node-local QSL verification state (production/verification ledger) |
| `node.qslsDir` | `%%CONFIGDIR%%/qsls` | Root of the node's stored QSL records and `qsl-clock` |
| `node.maxQslSignatures` | 256 | Maximum signatures (QSL plus advisory) in one outgoing `qsl_v1` frame; client delivery splits larger records across frames |
| `node.pendingMessageMax` | 256 | Maximum pending messages waiting for missing key material |
| `node.pendingMessageTimeoutSec` | 30 | Seconds a pending message waits before its final processing attempt |
| `client.qslsDir` | `%%CONFIGDIR%%/client/qsls` | Received QSL records, `qsl-clock` and per-node catch-up cursors |
| `client.qslCursorSkewSec` | 86400 | Skew overlap subtracted from a node's saved payload-`updatedAt` QSL cursor |
| `client.catchupTimeoutSec` | 30 | Seconds the subscription command waits for `subscribeResp_v1` |
| `client.catchupIdleTimeoutSec` | 2 | Quiet period after the response or last accepted `qsl_v1` frame before closing |
| `client.pendingMessageMax` | 256 | Maximum pending messages waiting for missing key material |
| `client.pendingMessageTimeoutSec` | 30 | Seconds a pending message waits before its final processing attempt |

Client submission and persistence (M5):

| Key | Default | Meaning |
|---|---:|---|
| `client.callsignKeyDir` | `%%CONFIGDIR%%/callsignKeys` | Per-callsign private PEM keys, 0700/0600 |
| `client.qsosDir` | `%%CONFIGDIR%%/client/qsos` | Local QSO submission records (skip/resume), one-way `qslRefs` links and `revisionNeeded` |
| `client.submitAckTimeout` | 25 | Seconds the client listens for submission acknowledgements after sending |
| `client.initialTtlMultihop` | 30 | TTL of the client's outbound broadcasts |

`client.submitAckTimeout` (with `--ack-timeout` overriding it for one run) sets
how long the client keeps the connection open after sending to listen for
answers.  Every node that accepts a submission sends its own ACK or NACK, one
per bucket per node, so a three-bucket QSO can collect 21 ACKs from 7 nodes.
The wait always runs its full length; it is not cut short when the node the
client dialed has answered every frame, because the other nodes' answers arrive
during the same window.

`node.storeRetentionDays` is deliberately not an M5 key: retention and eviction
arrive with the M8/M14 deletion policy (`docs/m5-decisions.md` DQ9).

## 5. Backup runbook

A backup is the snapshot produced by `export PATH`.  It contains `meta.dqvn`,
`nodes.dqvn`, the bucket files under `buckets/`, and `dqnv/` when it exists; it
excludes the runtime files (`journal.dqvn`, `tmp/`, `writer.lock`,
`control.sock`).  The destination must be absent or an empty directory; the
tool refuses a non-empty destination before it quiesces the node.

```sh
CONFIG="$HOME/.config/dqvn/config.jsonc"
BACKUP=/var/backups/dqvn/dqvn-backup-2026-12-20

# 1. Optional pre-flight: know what you are backing up.
dqvn-node-remote --config "$CONFIG" info | jq '.result | {root, records, storeBytes, spaceState}'
dqvn-node-remote --config "$CONFIG" verify | jq '.result | {clean, interiorConsistent}'

# 2. Make the snapshot.  The node quiesces its store, copies the consistent
#    files to BACKUP, and resumes; submissions during that short window are
#    answered ERR_STORE_PAUSED and retried by the client.
dqvn-node-remote --config "$CONFIG" export "$BACKUP"

# 3. Check the snapshot offline.  This opens BACKUP, rebuilds derived files if
#    needed, and runs a deep verify; clean:true is the success condition.
dqvn-node-store --config "$CONFIG" import "$BACKUP" | jq '{clean, records, damagedBuckets}'

# 4. Archive it if desired; the snapshot is a complete directory tree.
tar -C "$(dirname "$BACKUP")" -czf "${BACKUP}.tar.gz" "$(basename "$BACKUP")"
```

Notes and failure handling:

- The tool holds the source root's `writer.lock` during the copy, so a second
  node cannot start on the source and a racing `resume` fails until the copy
  completes.  It holds the destination's `writer.lock` while writing, so a node
  cannot start on a half-written snapshot.
- A copy failure resumes the store before reporting the error.  If the tool is
  killed mid-copy, the node still resumes by itself after
  `node.quiesceTimeoutSec` (default 600); make sure the copy can finish within
  that timeout, or raise it for a very large store and restart the node before
  exporting.
- `dqvn-node-remote export` without `PATH` only quiesces.  If you use it for a
  manual copy, copy `meta.dqvn`, `nodes.dqvn`, `buckets/` and `dqnv/` while the
  node is stopped in the control channel, and send `resume` afterwards.  The
  single-command `export PATH` is the supported path and holds the locks for
  you.
- Do not run a deep `verify` against the same root while an export is copying.
- A backup is not a backup of the node's configuration, identity key, client
  callsign keys, client QSO/QSL stores (`client.qsosDir`, `client.qslsDir`),
  QSL record store (`node.qslsDir`), QSL verification ledger
  (`node.qslStateDir`) or peer cache; archive those separately with the
  appropriate permissions.  See `docs/qsl-operations.md` section 9 and
  `docs/client-persistence.md` for client backup guidance.

## 6. Restore runbook

Restoring replaces the configured store root with a snapshot.  The node must be
stopped: `dqvn-node-store restore` takes the destination's `writer.lock` and
refuses with an error naming `writer.lock` if a node is still running there.

```sh
CONFIG="$HOME/.config/dqvn/config.jsonc"
BACKUP=/var/backups/dqvn/dqvn-backup-2026-12-20

# 1. Stop the node cleanly (SIGTERM/Windows named event, e.g. systemctl stop
#    dqvn-node) and wait for the process to exit.

# 2. Optional but recommended pre-flight: verify the export before swapping.
dqvn-node-store --config "$CONFIG" import "$BACKUP" | jq '{clean, records}'

# 3. Stage, verify and swap the export into the configured node.submissionsDir
#    (or use --root DEST to name another root).
dqvn-node-store --config "$CONFIG" restore "$BACKUP" | jq '{clean, root, records, rootDepth}'

# 4. Start the node and confirm it came up on the restored store.
dqvn-node-remote --config "$CONFIG" info | jq '.result | {root, records, spaceState, quiesced}'
dqvn-node-remote --config "$CONFIG" verify --deep | jq '.result | {clean, bucketsRead}'
```

`restore` copies the export to a temporary sibling of the destination, opens
and deeply verifies that staged copy, and only then renames the old root aside
and the staged root into place.  A damaged export fails verification and leaves
the served root untouched.  The old root is deleted after a successful swap.

**Moving to a new machine or seeding a new node.**  Copy the export directory
with ordinary tools (preserving the directory tree), then either replace the
new root with `dqvn-node-store --config NEWCONFIG --root /new/submissions
restore PATH` or merge it with `dqvn-node-store --config NEWCONFIG --root
/new/submissions import PATH`.  `restore` preserves the snapshot's metadata,
including local `submitted` times; `import` rebuilds a fresh store, adopting
the export's shard when the destination is empty, and records new receipt
times.  Both produce the same records and the same tree root hash.  If the
source is a bucket-only backup (no `meta.dqvn` or `nodes.dqvn`), use `import
PATH` in place first to rebuild the derived files.

## 7. Space bounds, pause and recovery

The store enforces two bounds (`docs/hash-storage.md` 7.3):

- `node.storeMinFreeMiB` is the free space the filesystem holding the store
  must retain.  `0` turns this half off.
- `node.storeMaxMiB` caps the store's own size: bucket files, journal,
  checkpoint and `meta.dqvn`.

At startup, a violated bound is fatal: the node refuses to start with a message
naming the key, its configured value and the shortfall.  While running, a
violated bound pauses the store: new submissions are refused with
`ERR_STORE_PAUSED`, and `info` reports `spaceState` (`ok`, `belowFreeFloor` or
`pastByteCap`) with `freeBytes`, `storeBytes`, `minFreeBytes` and
`maxStoreBytes`.  The store re-checks on every new entry and every ten seconds,
and resumes automatically once the pressure clears.

Nothing is deleted automatically in M5.  To clear a pause, free space on the
filesystem or raise the configured bound (a bound change requires a node
restart); the store accepts submissions again as soon as the measurement
passes.

`dqvn-node-remote compact` and `evict` are not available in M5.  The store
already repairs torn tail bytes before the next append and its `HashTree` has
the compaction primitive (triggered by `node.compactionThreshold` and
`node.maxBucketBytes`), but the periodic compaction/eviction policy and the
`dqnv/` certificate files are M8/M14 work.

## 8. Hashing throughput for large batches

Hashing dominates the client's cost, not storage or transmission.  The target
in `proposal.md` Part 4 is about 250 ms per Argon2id match hash on an average
machine for the 512 MiB profile; each QSO produces three hashes (one per
timestamp bucket), so that is about 750 ms per QSO, about 80 QSOs per minute,
or roughly 12.5 minutes to hash a 1000-QSO batch.  The shipped `main` and `test`
profiles use 2 iterations, 512 MiB and 4 threads and should be in that range;
the `dev` profile is deliberately detuned (32-128 MiB, 1-2 iterations,
parallelism 1) and hashes much faster.

Milestone 5's client submits one QSO per invocation
(`dqvn-client submission ...`); a batch input file, ADIF import and a `submit`
command are deferred (ADIF/LoTW integration is Milestone 7).  The client's
local record (`client.qsosDir`) skips a QSO before hashing when all its
buckets are recorded as held, unless `--force-send` is given, so re-running a
QSO is cheap.
