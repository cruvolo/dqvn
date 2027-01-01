# Design questions To Do

[ ] Consider variable length identity key signatures (currently fixed 96-byte P-384 P1363 signatures),
    would be needed for post-quantum crypto algorithms.
    - Hash storage
    - Message validation
    - where else?

[ ] Client in 'benchmark' mode: submit a bunch of qsos, see how storage scales;
    generate matches for some percentage to see how qsl generation scales;
    scripts to fan out several clients benchmarking the same node.

[ ] SIGHUP reload signal handler and corresponding windows named event.
    - also reload mechanism in `dqvn-node-remote`
[ ] need pid file somewhere for dqvn-node-remote ?

[ ] Config class becomes singleton so that we don't have to pass around config values in function calls all over
    the codebase.  Instead anywhere in the code we can call Config::instance().getMaxNodes() or similar.

[ ] ask peers about hashProfile years this node has not planned, so a node can
    learn future ratchet steps from the network instead of only warning about
    them (networkParams comparison reports the difference today; it does not
    resolve it)
[ ] consider ways to propagate future hash ratchets in the network.  concerns:
  - 1. a malicious user introducing a weak algo should be rejected
  - 2. a malicious user introducing a very strong algo should be rejected (client-side DoS)
  - 3. consider 51% attacks
  - 4. consider survey of peers and voting result
  - 5. consider parameter constraints and runtime restraints compared to previous ratchet
[ ] change HashProfile first year/last year to first date/last date - to allow for mid-year updates if there
    is a problem with an algorithm (seems increasingly likely with AI research)

[ ] configurable message logging
  - same format as on-the-wire messages:
	ascii json with \n separators
  - decorate header with:
	- `_timestamp` (microseconds)
	- `_connection_src_ip` = IP
	- `_connection_src_port` = port
	- `_connection_src_id` = id
	- `_connection_dst_ip` = IP
	- `_connection_dst_port` = port
	- `_connection_dst_id` = id
  - bitmasks for what to log
	- separate values for incoming and outgoing
	- 32-bit value to allow for future extension
	- `b0000'0001` error
	- `b0000'0010` ping/pong
	- `b0000'0100` hello/goodbye/session
	- `b0000'1000` peer discovery
	- `b0001'0000` client requests/responses (subscriptions)
	- `b0010'0000` qso submissions
	- `b0100'0000` qsl records
	- `b1000'0000` sharding

[ ] configurable expiresAt maximum? Message::validate_without_signature()
[ ] move private keys out of config file
[ ] configurable permissions on config files, logs, etc.
[ ] how to prevent association of public key and callsign?  would reduce hash
    entropy significantly.
[ ] are anti-spam measures impossible in principle?
[ ] consider network-wide canonicalization specification of mode, etc.
[ ] consider client key versioning and rotation
[ ] consider callsign key versioning and rotation -- requires master key?
[ ] consider time-limited keys with expiration
[ ] document key compromise/loss procedures; key revocation?
[ ] clarify versioned QSOs with updated award data -- need to keep all
    previous, and verify signatures match the pubkey for original and all later
    versions

[ ] satellite-name alias table and LoTW accepted-name list -- M7 (DQ15); M5 accepts any spelling and
    canonicalizes to `AO91`-style names.
[ ] bucket index cache (`node.bucketIndexCacheMiB`) -- reserved in M5; decide whether to build it from a
    workload measurement (gh issue #39).
[ ] deletion policy: eviction certificates, disqualifications and the `dqnv/` files, `node.storeRetentionDays`,
    periodic compaction and the `degraded` discovery flag -- M8/M14 (DQ9, docs/hash-storage.md 16).
[ ] submission rate limiting -- buglist item 20, M8/M14; M5 implements no submission rate limiter (DQ9).

[ ] source-route discovery?  A source-routed frame is forwarded only along the route its originator
    built (T47): a return route is the refused frame's `seenBy` reversed, and when that reaches nobody
    the node logs the failure and sends nothing, and a next hop with no connection answers the
    originator `ERR_ROUTE_UNAVAIL`.  Asking peers for a route to an unknown id, with the per-hop delay
    and the amplification concerns noted for the credential query above, is the future work.

    I'm not sure this is necessary.

[ ] consider post-quantum cryptography algorithms -- see [post-quantum-crypto.md](post-quantum-crypto.md)
[x] consider P-384 instead of Ed25519 -- see [p384-migration.md](p384-migration.md)

[x] nodes or clients can ask for keys that are unknown: `keyReq_v1` and
    `keyResp_v1` -- source routed, go directly to the message origin instead of
    any complex timing wait per hop.  As usual, relay the message first before
    local processing.  When the key is unknown, make the key request and queue
    the original message locally for processing when the key response comes in.
    Queue limited by size and age.  Make it config values.  Default 256
    messages, max age 30 seconds after receipt.  Source route is to be inverse
    of `seenBy` array.
[x] command line tool to send events and signals, in node/src/dqvn-node-remote/
[x] verify that all remote input data from the network is sanitized before it hits the logs, console,
    configuration or datastore -- filter in Log class, etc?
    - done: `Log::Stream` puts every record's text through `sanitize_log_text()` (printable ASCII only,
      CR/LF and every other control byte replaced, records capped at `Log::kMaxMessageBytes`), so a
      peer-supplied reason, errorMsg, comment, glob, or nickname cannot forge a log entry or drive a
      terminal.  The trace pretty-printer opts out of line-break replacement only (its own layout);
      its values are JSON-escaped.  The node's one direct `std::cerr` write is sanitized explicitly.
    - verified: peer/client caches and the log files are the only datastores network data reaches; the
      caches write JSON (control characters escaped by the serializer) under validated ids and parsed
      addresses, and peer text is never written outside Log.  Configuration files take no network
      input.  Console output carrying peer data is JSON (`show-peers --json`) or validated ids and
      canonical addresses (the table).
    - open: TODO hello `userAgent`/`comment` and discovery `publicKey` have no length bound (up to the
      frame limit each, persisted and rebroadcast).  Not an injection risk; a size/validation item.
[x] document de-duplication on accidental QSO resubmission (only payload will
    differ, signature should match unless key was lost)
[x] decide the operator control channel and quiescing -- M5 answer (DQ16): a local JSON-lines control
    channel (`control.sock` 0600 on POSIX, current-user named pipe on Windows), `info`/`verify`/`export`/
    `resume` served by `dqvn-node-remote`, offline `import`/`restore` by `dqvn-node-store`; see
    docs/store-operations.md.
[x] decide whether to key a QSO/QSL entry by a key id instead of an embedded
    public key (key by reference) -- see `docs/post-quantum-crypto.md` section
    10, item 3 (`10.3`).  This is the same resolution problem as the unknown-id
    query just above, and the same method should address both: a node asks its
    peers for the credential behind an id, with the per-hop delay that lets an
    earlier hop answer before a later one asks.

    Today every `qsoSubmission_v1` carries the full `publicKey` inline, three times, once
    per timestamp bucket.  With Ed25519 that is 113 bytes and lost in the noise.
    With a post-quantum identity (ML-DSA-87: 3595-byte SPKI PEM, 4627-byte
    signature) the key alone is ~3.6 KB per frame, so a QSO carries ~10 KB of
    key that the receiver may already know, and a QSL's `signedBy` array pays it
    once per signer.  Measured in the report: a 3-signer QSL drops from 37,708
    to 24,352 deflated base64 bytes with key-by-reference, and a QSO from
    13,228 to 8,736 bytes per frame.

    Open questions:
      - What is the key id?  A truncated hash of the SPKI DER, the way node ids
        are opaque names, or the component id itself (in which case "key id" is
        just the src and the entry carries no key field at all)?

        Answer: key id is key fingerprint, which is generated by running SHA256
        on the key's canonical raw public-key form (normalized 49-byte SEC1
        compressed point for P-384, modulus value on RSA).  DONE

      - Who stores the id-to-key mapping, and what makes a stored key
        trustworthy?  The peer cache already holds `pubkey` per identity
        (`PeerCache::set_identity_pubkey()`, TOFU), and the client cache holds a
        client's key; neither holds a callsign key, which is what a QSO signs
        with.  A callsign key has no connection and therefore no cache entry.

        Answer: LruMap for id-to-key mapping -- DONE.  Callsign key side is
        future work.

      - Can a first-seen QSO submitter be resolved at all?  If not, the embedded
        key must stay for the first sighting (or the message must be held until
        resolution completes, which is the queue question above).  This may mean
        key-by-reference is only a saving for already-known submitters, so
        measure before committing.

        Answer: Will be resolved by a request to neighbor node for their version
        of the key.

      - How does resolution fail, and what does the receiver do then: drop the
        frame, hold it, or accept it with the signature unverified (which a node
        does today for a relayed frame whose originator key it does not know)?

        TBD TODO

      - Does a QSL entry need its signer's key at all, or can a signer be
        identified by node id and resolved from the peer cache on demand?

        Answer: QSL signer is the node that validated it.  So it would be signed
        with the node key.  Can be resolved from the peer cache or KeyCache if
        known.  If not known, can be requested from neighbor node.

      - Interaction with TOFU and with algorithm agility: an id-to-key lookup
        must not become a path that accepts a changed key silently
        (buglist tasks 33, 34).

        TBD TODO

    Not urgent while P-384 is the only identity algorithm; worth settling
    before a post-quantum QSO or QSL format is frozen, because the format is
    not yet deployed.

    Idea: ID can be a key fingerprint, SHA-256 over the unique Key entropy. -- DONE
    Idea: client could publish it's ID to the network before transmitting QSOs
          (relayed broadcast) -- added message for this, publishing and relay
          to be completed. -- DONE
    Idea: nodes would still have to be able to request keys, because when they
          sync submissions from peers, they could receive submissions with IDs
          but not have the keys. -- DONE
    Idea: clarify `revision` of QSO submission is revision of the QSO award
          data, not a version number of the message or submission format. -- DONE
    Idea: published QSLs won't have the key ID; will they have matchHash?  NO.  can
          QSLs easily be tied back to submission callsign keys without doing the
          work of matching?  NO

[x] change HashProfile to have nested params everywhere, allows easier changes
    for a future hash algo that is not argon2id.
[x] envelope metadata to prevent modification in flight
[x] envelope metadata to prevent replay attack
[x] license decision - GPLv3/LGPL?  BSD 2 clause?
[x] update readme to note that post-match, public keys will correspond to a
    known callsign.  this reduces search space.  examine implications.  Allow
    clients to use the same key for multiple callsigns?  Does this matter?
    ANSWER: doesn't make a difference, as you could always target particular
    callsigns for match.  With your callsign known and his callsign known, the
    search space is just 28 bits for band, mode and timestamp.  This is only
    310 days at 100ms per hash.  Inconvenient but not impossible.
[x] IDEA: every year we ratchet up the hash requirements
    * reject qsos with the wrong hash parameters for the year
    * submission contains hash parameters: time_cost, memory_cost, paralleism
    * requires a release every year?
    * pre-plan a few years ahead. e.g.:
        i.e QSOs for <= 2026 have time_cost=2,memory_cost=512MB
        but 2027 has time_cost=2,memory cost=768MB
        and 2028 has time_cost=2,memory cost=1024MB
        and 2029 has time_cost=3,memory_cost=512MB
        and 2030 has time_cost=3,memory_cost=768MB
        and 2031 has time_cost=3,memory_cost=1024MB
        time: 2; mem: 512.0 MiB; threads: 4 => average 355 ms
        time: 3; mem: 512.0 MiB; threads: 4 => average 449 ms
        time: 4; mem: 512.0 MiB; threads: 6 => average 493 ms
        time: 2; mem: 768.0 MiB; threads: 4 => average 542 ms
        time: 3; mem: 768.0 MiB; threads: 4 => average 705 ms
        time: 2; mem: 1024.0 MiB; threads: 4 => average 726 ms
        time: 4; mem: 768.0 MiB; threads: 6 => average 795 ms
        time: 3; mem: 1024.0 MiB; threads: 4 => average 957 ms
        time: 4; mem: 1024.0 MiB; threads: 6 => average 1075 ms
    * modern CPUs double single-thread performance in 3-4 years
