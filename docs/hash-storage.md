# Hash Storage

File: hash-storage.md
Author: Chris Ruvolo K2CR
License: LGPLv3 only (intended for lib/ integration)

## Overview

The hash index maps 16-bit hash prefixes to submission data on disk. The hash itself
is the index -- no separate index file, no embedded database. Submissions are batched
by their first 16 bits (the "bucket prefix") into append-only files stored in a
two-level directory tree. Each file is a JSON Lines document: one JSON record per
line, appended as submissions arrive.

### Why this design

- **Zero external dependencies.** No SQLite, no LMDB, no B-tree library. The
  filesystem *is* the index.
- **Crash-safe by construction.** Existing records are never modified; new records
  are appended. An ungraceful shutdown loses at most one in-flight record (the
  incomplete tail of the last append).
- **Spinning-media friendly.** Sequential writes; lookups scan one compact file
  sequentially (one seek per bucket). No random I/O in the hot path.
- **Simple operations.** A file is plain text. An operator can inspect, grep, or
  recover data with standard tools.

---

## File layout

The storage root lives under the node's configuration directory:

```
<configdir>/
  store/
    A1/
      2F-hash.dqvn
    73/
      B4-hash.dqvn
      B5-hash.dqvn
    ...
```

### Path derivation

Given a 256-bit Argon2id hash:

```
hash = 0xA12FB73B...
```

Take the first **two bytes** (16 bits) as the bucket prefix:

```
byte[0] = 0xA1  -->  first-level subdirectory
byte[1] = 0x2F  -->  second-level filename component
```

The file path is:

```
<configdir>/store/A1/2F-hash.dqvn
```

The naming scheme:

| Component | Source | Hex digits | Notes |
|---|---|---|---|
| Directory `A1` | byte[0] | 2 | The first-level fan-out |
| File `2F-hash.dqvn` | byte[1] | 2 | Literal suffix `-hash.dqvn` |

There are at most 65,536 possible files (256 directories x 256 files). Files are
created on demand; only prefixes that have at least one submission will have a file
on disk.

### Bucket selection

The protocol generates three Argon2id hashes per QSO submission (for three adjacent
5-minute time buckets) to tolerate clock skew. Each of the three hashes may fall into
a different 16-bit bucket. A single QSO therefore generates up to three lines,
each in the file corresponding to that hash's 16-bit prefix.

---

## Record format

Each file is **JSON Lines** (one JSON object per line, `\n` delimited). Records are
appended to the end of the file. No record is ever modified in place.

### Record structure

```jsonc
{
  "hash": "a12fb73b...abcd",   // hexadecimal (matches indexing)
  "submitted": 1745942400,     // seconds since epoch
  "msg": {
    "msgId": "msg_01a2b3c4d5e6",
    "msgType": "qsoSubmission_v1",
    "src": "...",
    "issuedAt": "...",         // make this seconds.microseconds?  used for ordering?
    "expiresAt": "...",
    "signature": "...",
    "nonce": "<string>",
    "publicKey": "...",        // client originator key.  necessary?  needed for trust?
    "signature": "...",        // signed with client key
    "payload": {
      "matchHash": "XYZabc...0123", // base64, as in original message
      "version": 0,
      "payload": "..." // AES
      "keypart": "XYZabc...",  // base64
      "signature": "..." // signed with callsign key
      "publicKey": "..." // callsign key
    },
  }
}
```

| Field | Type | Purpose |
|---|---|---|
| `hash` | string (hex) | 256-bit Argon2id hash (64 hex chars). Identifies the record in its bucket. |
| `submitted` | integer (unix ts) | When the record was stored. Used for TTL expiry and anti-spam. |
| `msg` | object | Full signed wire-format message (protocol.md). `payload.hash` matches top-level `hash`. |
| `src` | string | the id of the client that submitted this

### Line format rules

- Every line is a complete, valid JSON object terminated by `\n`.
- The top-level `hash` field MUST be the first field in the object so a streaming
  parser can check it without deep parsing the rest.
- The file is always **append-only**. New lines go at the end. No existing line is
  ever modified.
  FIXME: What about expiry or anti-spam measures?  shouldn't the old entries be removed?
- An empty file (zero lines) is valid and equivalent to a file that does not exist.
- A truncated last line (no `\n` terminator) is valid at the end of the file; it
  means the writing process crashed mid-write. The partial line is ignored on read.
  FIXME: doesn't make sense.   You would end up with a line that reads:
  `{"hash":..."<partial submisison A content>{"hash":...<full submission B content>`
  This would break the streaming parser and hide submission B's content.

---

## Operations

### Lookup

Given a 256-bit hash, find the matching submission record:

1. Extract `byte[0]` and `byte[1]` from the hash.
2. Construct the path: `<configdir>/store/B0/` where B0 = byte[0] as 2 hex digits.
3. Construct the filename: `B1-hash.dqvn` where B1 = byte[1] as 2 hex digits.
4. Open the file (if it exists).
5. Read lines sequentially. For each line:
   a. Parse JSON, extract the top-level `hash` field.
   b. Compare to the lookup hash (case-insensitive hex).
   c. On match, return the record (the full line provides the submission data).
6. End-of-file with no match: return "not found" (the hash is not in this node's
   store).

Reading the file sequentially is acceptable because at expected volumes each file
holds ~15--150 records (see "Expected sizes" below). On spinning media this is
one sequential read of roughly 10--200 KB.

### Insert

Given a QSO hash (one of the three per submission) and its wire message:

1. Derive the file path from the hash (as above).
2. Open the file for appending (`O_APPEND` / open with append flag), creating the
   directory and file if they do not exist.
3. Flock the file with `LOCK_EX` (advisory exclusive lock). (See "Concurrency"
   below.)
4. Seek to end (implied by `O_APPEND`).
5. Write one JSON line: `{"hash":"...","submitted":<now>,"msg":{...}}\n`.
6. Call `fdatasync()` or equivalent to flush the data to disk.
7. Release the lock.

A single QSO submission with 3 hashes requires 3 independent insert operations
(each into the file corresponding to that hash's 16-bit prefix).

### Delete

Submission data expires or is removed as part of anti-spam:

1. The file *may* contain records that are no longer valid (expired TTL, marked
   as spam, superseded by newer data).
2. Deletion is a **compaction operation** -- see "Compaction" below.
3. There is no in-place delete. To mark a record as deleted without rewriting
   the file, a tombstone record may be appended: a line with `{"hash":"...",
   "deleted":<timestamp>,"reason":"...","msg":null,...}`. Tombstones are
   filtered out during lookup and removed entirely on the next compaction.
   // this sucks, means the data grows without end

### Compaction

Compaction reclaims space from deleted, tombstoned, or expired records.

1. Open the batch file read-only.
2. Read all lines. Skip dead records (tombstoned, expired TTL, or whose message
   file no longer exists on the backing store).
3. Write surviving records to `<file>.tmp` in the same directory (same filesystem
   for atomic rename).
4. Call `fdatasync()` on the temp file.
5. Rename `<file>.tmp` over `<file>` (atomic on POSIX filesystems).
6. On next open, any reader picks up the new file by inode; readers that already
   have the old fd open continue reading the old file.

Compaction should run as a background task triggered by:
- An explicit maintenance call from the node operator.
- A threshold: the file has grown past a configured maximum records per file.
- A timer-based sweep (daily or weekly) for TTL expiry.

### Iteration

To enumerate all records in the store:

```
walk <configdir>/store/
  for each *.dqvn file:
    read lines sequentially
```

This is a full-table scan. At 10^7 records and ~1 KB per line, this reads
~10 GB sequentially, which on spinning media takes about 2--4 minutes. It is
a maintenance operation (backup, metadata rebuild), not a hot-path operation.

---

## Concurrency

### File locking

Access to each batch file is serialized with POSIX advisory locks (`flock`):

| Operation | Lock | Notes |
|---|---|---|
| Read / Lookup | `LOCK_SH` (shared) | Multiple concurrent readers allowed |
| Append / Insert | `LOCK_EX` (exclusive) | One writer at a time |
| Compaction | `LOCK_EX` on file; temp file is new inode | Compact acquires exclusive lock before rewriting |

The locking scheme:

```
fd = open(path, O_RDWR | O_CREAT, 0644);
flock(fd, LOCK_SH);   // or LOCK_EX for writes
// perform I/O
flock(fd, LOCK_UN);
close(fd);
```

### Crash recovery

- **Insert crash:** The last line may be truncated (no `\n`). On next open, the
  reader sees a partial last line and ignores it. Prior lines are intact.
- **Compaction crash:** The `.tmp` file is left behind. On next open, the
  original file is still present and valid (the rename was never completed).
  The orphan `.tmp` file can be deleted on startup.
- **Directory creation:** Creating `store/A1/` before writing a file requires
  the directory creation to happen before the file is opened. If the node
  crashes between `mkdir` and `open`, the empty directory is benign.

---

## Expected sizes

Assuming each JSON line averages approximately 1 KB (signed message, metadata):

| Total records | Records per file | Total storage | Total files on disk |
|---|---|---|---|
| 10^5 | ~1.5 | ~100 MB | ~65 K |
| 10^6 | ~15 | ~1 GB | ~65 K |
| 10^7 | ~150 | ~10 GB | ~65 K |
| 10^8 | ~1,500 | ~100 GB | ~65 K |

At 10^7 records, each batch file is ~150 KB. A lookup reads 150 KB sequentially
(one rotation of a 7200 RPM disk). Sustained sequential read speed on spinning
media is ~150 MB/s; the scan takes about 1 ms -- negligible.

---

## Comparison with alternatives

| Criterion | This design | Separate index | SQLite |
|---|---|---|---|
| Dependencies | None | libdqvn + hash library | libsqlite3 |
| Crash safety | Excellent (append-only) | Good (WAL) | Excellent (WAL) |
| Lookup speed | 1 file scan (~150 KB) | 2 seeks (index + data) | ~3-4 B-tree descent seeks |
| Insert speed | 1 append + fsync | 2 appends + 2 fsyncs | 1 transaction + page write |
| Delete | Compact (I/O proportional to file) | SQL DELETE | SQL DELETE |
| Iterate all records | Walk filesystem | Walk idx file | Full table scan |
| Operator inspection | `cat`, `grep`, `jq` | Special tools | `sqlite3` CLI |
| Space overhead | ~1 KB/record + filesystem overhead | Index ~20 bytes/record + data | Index + page overhead |

---

## Future considerations

### Sharding (Release 2.0)

The protocol plans to shard the match-hash space across nodes. With 16-bit
prefixes, sharding is natural: a node responsible for prefix `A1/2F` serves
only the file `A1/2F-hash.dqvn`. Shard assignment maps directly to the
directory tree.

### Larger prefixes

If record-per-file counts grow too large for sequential scan (e.g. > 10^4
records per file), the prefix width can be increased (e.g. to 20 bits, giving
~1 M files, ~10 records per file at 10^7). Only the path-derivation function
changes; the rest of the design is unaffected.

### Write-ahead cache

A small in-memory LRU cache of recently-accessed batch files avoids repeating
the sequential scan for repeated lookups of the same prefix. The cache holds
the parsed records for the N most-recently accessed prefixes. Not needed at
initial milestone; add when profiling shows a bottleneck.
