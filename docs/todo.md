# Design questions To Do

[ ] Config class becomes singleton so that we don't have to pass around config values in function calls all over
    the codebase.  Instead anywhere in the code we can call Config::instance().getMaxNodes() or similar.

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
    - open: hello `userAgent`/`comment` and discovery `publicKey` have no length bound (up to the frame
      limit each, persisted and rebroadcast), and subscribe globs are unvalidated (buglist task 21).
      Neither is an injection risk; both are size/validation items.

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
[ ] change HashProfile first year/last year to first date/last date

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
[ ] consider time-limited keys with expiration
[ ] document key compromise/loss procedures; key revocation?
[ ] clarify versioned QSOs with updated award data -- need to keep all
    previous, and verify signatures match the pubkey for original and all later
    versions
[ ] document de-duplication on accidental QSO resubmission (only payload will
    differ, signature should match unless key was lost)
[ ] decide whether nodes can request a public key from neighbors after a relay
    of an unknown originator; and if so, do we have to keep the message in a
    queue to allow time for request-and-validate before passing on? -- see below
[ ] decide whether to ask peer nodes for unknown ids; e.g.:

     C->N1->N2->N3->N4

   N1 knows about C, it's connected directly.  N2 through N4 don't know about
   C.  So after handling a message from C, N2 can ask peer N1 about C's
   credentials. Add 1 second delay for each hop.  So N2 can ask immediately.
   N3 can ask N2 after 1 second; N4 can ask N3 after 2 seonds, and so forth.
   That gives N2 time to ask N1, receive a response and process it before N3
   asks N2.

   - Possible issue: flood of new clients results in cascade of messages
     (amplification attack)
   - Possible issue: client issues N messages in less than 1 second, before
     replies comes to N2, N3 or N4.  Need to prevent additional requests going
     out.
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
