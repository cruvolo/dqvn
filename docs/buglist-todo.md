I've read the entire transcript. Below is a consolidated, de-duplicated summary of the issues reported in it,
ordered by severity. Descriptions that appeared in multiple reviewer reports have been merged into one item (with a
note of how often). Line/file references are as stated in the transcript -- I have not verified any of them.

---

## CRITICAL

**1. Uncaught exception from frame parsing kills the node daemon -- pre-auth, single packet.**
Reported as CRITICAL by ~7 reviewers. `node/src/PeerConnection.cpp:253-304` (`handle_frame`) wraps
`Message::deserialize()` in a `try` that catches only `nlohmann::json::parse_error` and `dqvn::ProtocolException`.
But `Message::deserialize` also lets through bare `std::invalid_argument` from the
`opt_string`/`opt_bool`/`opt_int`/`opt_string_array` helpers (`lib/src/Message.cpp:94,105,116,128,132`; several
payload `from_json` bodies catch only `nlohmann::json::exception`, and `NodeDiscoveryReqPayload::from_json:370-373`
has no try at all), and `nlohmann::json::type_error` from `MsgHeader::from_json:65-70`
(`sourceRoute`/`seenBy`/`expiresAt` read outside its try). `ProtocolException` derives from
`std::invalid_argument`, so catching the derived type does not catch the base. The exception escapes `handle_frame`
-> `on_read` -> the `async_read_until` handler -> out of `io_context::run()` -> `dqvn-node.cpp:778`, which logs
"node failed to start" and returns `EXIT_FAILURE`. Verified repros: `nodeDiscoveryReq_v1` with `{"reqCount":"x"}`,
`nodeHello_v1` with `"comment":42`, `"sourceRoute":[1,2]`, `"expiresAt":"x"`, or a `clientHello_v1` with
`"comment":42`. Reachable in `hello_wait` before any authentication. The same hole exists in
`OutboundConnectionManager::dispatch_established`/`on_message_read` callers. Note the codebase already guards the
identical call elsewhere (`OutboundConnectionManager.cpp:865`) and `dqvn-node.cpp:583-584` explicitly warns about
this hazard. Fix: add `catch (const std::exception&)` (and ideally `catch (...)`) in `handle_frame`, and wrap
`payload->from_json()` at `Message.cpp:839`.

**DONE**

---

**2. Inbound hello is never validated or authenticated -- node/client identity spoofing, eviction of real peers, on-disk cache poisoning.**
Reported as HIGH/CRITICAL by ~6 reviewers. The `hello_wait` branch (`node/src/PeerConnection.cpp:310-481`) takes
`remote_id_` from the unsigned header `src` (`:320`) and `remote_pubkey_pem_` from the peer-supplied
`hello.publicKey` (`:354`), calls `record_peer_identity()` (`:381/:398`), and switches to `established` without
ever calling `validate_incoming`/`validate_without_signature`/`verify`, without `payload().validate()`, without
ttl/issuedAt/expiresAt/nonce checks, and without comparing the claimed id/pubkey against `PeerCache` (the client
path does a TOFU comparison at `:407-446`; the outbound path does the equivalent at
`lib/src/OutboundConnectionManager.cpp:1538-1571`; `ERR_NODE_AUTH_FAIL` is never used in node/src). Consequences:
(a) any peer can present a known node's id and its own key, the node records it, then
`close_duplicate_node_connections` (`:459-469`) tears down the genuine established connection to that node --
sustained link-level DoS; (b) a client id can be hijacked and its key persisted into `ClientCache` on TOFU first
use (`:441`), permanently locking out the real client with `ERR_CLIENT_AUTH_FAIL`; (c) the attacker's key then
verifies its own subsequent messages, so spoofed `qso_v1`/`qsl_v1` are accepted and relayed. Also: a hello with
`"id":""`/`"publicKey":""` is accepted, creating a permanently stale `client_runtime_states_[""]` entry and
defeating the `!remote_id_.empty()` checks. Fix: run `validate_incoming` against the presented key and pin
id->pubkey against the peer cache before recording identity.

**DONE**

---

**3. `Config::validate()` reads possibly-absent keys with const `operator[]` -- abort in debug, UB in ship.**
Reported as CRITICAL/HIGH by ~4 reviewers. `lib/src/config/Config.cpp:1353-1355` (`node_val`) and `:1405-1407`
(`client_val`) return `document_["node"][key]`/`document_["client"][key]` via nlohmann's const `operator[]`, which
only asserts the key exists (`json.hpp:2129-2143`, `JSON_ASSERT(it != end())`). `load()` merges user config over
defaults with RFC 7396 `merge_patch` (`:336`), where a JSON `null` **deletes** the key -- the documented way to
clear a field. So a config containing `{"node":{"tcpTimeout":null}}` leaves the key absent; with `-DNDEBUG` (`make
BUILD=ship`) the assert vanishes and `it->second` dereferences `end()` -- out-of-bounds read / memory corruption;
in the default debug build it aborts at startup. Affected: all 13 node keys and 9 client keys in those lambdas.
Verified on this machine with nlohmann 3.11.2. The comment at `:1350-1352` claiming "every field is guaranteed
present" is false for null overrides.

**DONE**

---

**4. `client/src/dqvn-client.cpp:436` dereferences a disengaged `std::optional` -- UB.**
Reported as CRITICAL/HIGH by ~4 reviewers. The guard at `:429` is `if (!discovery_disabled && (force_discovery ||
(!has_success && active)))`; with `--discovery` (or the `discovery` command) and a configured `network` name
matching no `networks[]` profile, the `force_discovery` short-circuit makes the condition true and
`run_peer_discovery(peer_cache, *active)` runs on an empty optional. `Config::validate()` never checks that
`network` names a real profile. The intended `if (!active) { fatal; ... }` guard is at `:442`, after the call.
Reproduced with the built binary.

**DONE**

---

**5. `IrcClient` write path: `pop_front()` on an already-cleared deque and a dangling `async_write` buffer -- UB.**
Reported as HIGH by ~4 reviewers. `lib/src/IrcClient.cpp:807-810` arms `async_write` on
`boost::asio::buffer(write_queue_.front())` (which stores only a pointer, not a copy), and the completion handler
unconditionally does `write_queue_.pop_front()`. `close_socket()` (`:872-882`) calls `write_queue_.clear()` and
resets `write_in_progress_ = false` without cancelling the outstanding write. Reached from `handle_disconnect()`
(the read-error path), `stop()`, and `quit()`'s 250 ms `close_timer_`. Three manifestations: use-after-free of the
frame being written; `pop_front()` on an empty container; and a second concurrent `async_write` because
`write_in_progress_` was reset. Contrast `WriteQueue`, which deliberately keeps the in-flight frame alive. Fix:
keep the in-flight string until its handler runs and only pop when non-empty.

**DONE**

---

## HIGH

**6. `kMaxFrameSize` does not bound a single read -- remote memory exhaustion.**
Reported as HIGH by ~6 reviewers (node `PeerConnection.cpp:174-195`; also
`lib/src/OutboundConnectionManager.cpp:669-673,774-779`). `read_buf_` is a default-constructed
`boost::asio::streambuf` whose `max_size()` is `SIZE_MAX`, and `async_read_until(*socket_, read_buf_, '\ ', ...)`
uses the no-max-size overload. The `read_buf_.size() >= kMaxFrameSize` check runs only *between* reads, so it can
never fire for the threat its comment describes. A peer that streams bytes with no newline grows the buffer until
the process is OOM-killed (the resulting `bad_alloc` escapes the handler and kills the daemon per #1). A frame
larger than 1 MiB that *does* end in `\ ` is likewise accepted and parsed. Also noted: in
`OutboundConnectionManager::start_established_read()` the oversized case only cancels the discovery timer and
returns -- no re-arm, no error, no close, so the read loop is silently dead. Fix: bound the streambuf itself
(`read_buf_(kMaxFrameSize)`) or read fixed chunks and enforce the cap as data accumulates.

**DONE**

---

**7. `error_v1` is answered with an `error_v1` -- endless error exchange between two nodes.**
Reported as HIGH by ~2 reviewers. `node/src/PeerConnection.cpp:652-658`: the established-state dispatch has no
`error_v1` case, so a received `error_v1` falls into the `else` and is answered with `send_error_v1(...,
ERR_UNKNOWN_MSG_TYPE, ...)`; the peer's `OutboundConnectionManager.cpp:1034-1039` does the same. Each reply is a
fresh, correctly signed `error_v1` with `ttl = 30` and current `issuedAt`, so no clock-skew or replay guard stops
it. Both nodes spin indefinitely. Any ordinary protocol error (a rejected relay, `ERR_SRC_MISMATCH`, an unhandled
type such as `nodeDiscoveryResp_v1`) starts it. Fix: add an explicit `error_v1` case that only logs.

**DONE**

---

**8. Relay: `ttl` unbounded, no msgId dedup, `seenBy` unsigned and strippable -- broadcast storm.**
Reported as HIGH by ~4 reviewers. `node/src/dqvn-node.cpp:745-768` builds the exclusion set only from the
(unsigned) `seenBy` and checks only `ttl <= 0`; `ttl` has no upper bound (`lib/src/Message.cpp:902`), there is no
msgId/nonce dedup, and the inbound link itself is never excluded. One `qso_v1`/`qsl_v1` with `ttl = INT_MAX` is
re-relayed by every node in the mesh indefinitely; a forged or stripped `seenBy` also suppresses or duplicates
delivery to chosen peers. A peer that strips its own id receives its own flood back and can re-inject it
byte-identically. Fix: clamp/reject large ttl during validation, dedup msgIds, exclude the receiving connection,
and sign `ttl`.

   PLAN TO FIX:
   a. **DONE** add max ttl to node config -- update Config class
   b. **DONE** node enforces max TTL value as per config.  if TTL is over max value, TTL is changed to be the Max value minus 1 upon relaying. (e.g. node receives TTL 99; node is configured with max TTL of 30; node relays message, with outgoing message TTL of 29)  log at WARN level for all TTL over configured max value.
   c. **DONE** add initial ttl to client config -- update Config class
   d. **FUTURE** client to use configured TTL for multihop messages (Milestone 5, NOT NOW -- TODO)
   e. **NO CHANGE** DO NOT SIGN TTL or seenBy, as they need to change as messages progress hop to hop (no changes here)
   f. **DONE** add number of message IDs tracked, in node and client config -- update Config class
   g. **DONE** add number of nonces tracked, in node and client config -- update Config class
   h. **DONE** add in-memory message ID set, limited to last n number of messages (per config); reject duplicates; no persistence; add and use new error, `ERR_MESSAGEID_INVALID`
   i. **DONE** add in-memory nonce set, limited to last n number of messages (per config); reject duplicates; no persistence; add and use new error, `ERR_NONCE_INVALID`
   j. **DONE** add validation for all messages that the connected peer that gave us a message matches the last seenBy entry; reject messages without correct seenby fields (add new error type, `ERR_SEENBY_INVALID`; use in existing validation of seenBy as well as this new validation)


**DONE**

---

**9. Relay of a message from an unknown originator is accepted with no signature check.**
Reported as HIGH by ~3 reviewers. `node/src/PeerConnection.cpp:538-549` calls only
`parsed->validate_without_signature()` when no cached key exists for the originator. The comment says this is
deliberate, but the effect is that any node-to-node peer can inject a message with an arbitrary `src` (subject only
to `src != remote_id_`) and have it accepted and re-relayed, poisoning seenBy/ttl state mesh-wide. Combined with #2
it lets spoofed `qso_v1`/`qsl_v1` enter and propagate. Fix: restrict the unverified path to a small type allowlist,
or track per-connection originator keys and require at least one verified hop.

**NOT A BUG** This is correctly excluded from onehop messages.  See OutboundConnectionManager.cpp lines 897-922.

---

**10. Private key persisted to a world-readable/writable file.**
Reported as HIGH/MEDIUM by ~3 reviewers. `lib/src/config/Config.cpp:181-200` (`write_file`) opens with
`std::ofstream` and no mode and does no `chmod`; `save_identity()` persists the Ed25519 **private** key PEMs
(`nodeKeyPair`/`clientKeyPair`) into `config.jsonc`. With a normal umask that is 0644; worse,
`PosixPlatform.cpp:217` calls `::umask(0)` in `daemonize()`, and `generate_node_identity()` runs *after*
daemonizing (`dqvn-node.cpp:437,448`), so the file is created 0666 -- any local user can read or replace the node
identity. The same shape applies to `PeerCache::write_file`/`ClientCache::write_file` (peer keys, addresses,
client-id history) and to `Log::init()`'s `create_directories` (0777) and Boost log files (0666). Fix: create with
0600, and write via temp file + `rename()`.

**DONE** -- `Platform::write_file_atomic()` (implemented in `lib/src/PosixPlatform.cpp` and
`lib/src/WindowsPlatform.cpp`) creates the replacement with `mkstemp()` (0600 from creation), applies the
requested mode with `fchmod()`, fsyncs it and `rename()`s it over the destination, so `config.jsonc` (with its
private keys), `peer-cache.json` and `client-info.json` are 0600 atomically even with a cleared umask; an
existing world-readable file is tightened on its next write, and a config already holding a private key is
tightened on load. `Platform::create_directories()` creates each missing component and sets 0755 explicitly
(the standard library's helper takes no mode and applies the umask), and
is used for the config and log directories. `Log::init()` installs an open handler on the Boost.Log file
backend that restricts every file it opens, including each rotation, to 0600; `PosixPlatform::daemonize()`
now sets umask 0077 instead of 0, so anything created without an explicit mode is owner-only. New tests in
`test_util_files.cpp`, `test_client_cache.cpp`, `test_config.cpp`, `test_peer_cache.cpp` and `test_log.cpp`
assert the modes and the atomic replacement.

---

**11. Config raw-text editing: commented-out key is matched first; edits silently lost or applied in the wrong scope.**
Reported as HIGH/MEDIUM by ~3 reviewers. `lib/src/config/Config.cpp:928-1051` (`save_subscribe`) locates keys with
literal substring search over raw JSONC text. The shipped default (`lib/src/config/DefaultConfig.h` /
`config-default.jsonc:81`) contains the comment `// e.g.: "subscribe": [ "W1AW", "W1AW/*" ]` *before* the real key,
so on the second run the comment is overwritten and the real key keeps its old value -- the user's subscription is
silently discarded. Reproduced by calling `save_subscribe()` twice. Related manifestations in the same code: the
brace scanner (`:960-971`, `:1154-1165`) is not comment-aware (an odd number of `"` in a `//` comment leaves
`in_str` stuck; `{`/`}` in a comment shifts `depth`), and there is no "matching brace found" check, so an
unbalanced file makes `close_brace_pos = close_brace - 1` and `text.substr()` underflow `size_t` (throws or edits
the wrong offset). `save_identity()` (`:1125-1199`) has the same global-search fragility: with a minimal
hand-written config that has no `"node":` object, both node fields hit `continue`, nothing is written and nothing
is reported -- so `dqvn-node.cpp:448` mints a **new Ed25519 identity on every start** and no peer's TOFU record for
it survives. The `"key":` patterns also have no whitespace tolerance (`"key" : null`), producing duplicate keys.
Fix: use a real JSONC parser, or at minimum make the scans comment-aware and report "key not found" instead of a
silent no-op.

**DONE**

---

**12. `AesGcm` payload key is derivable without paying the Argon2id work factor.**
Reported as HIGH by 1 reviewer (crypto core). `lib/src/Qso.cpp:573-574`: the AES-256-GCM key is
`SHA256(match_hash_b64 + "|" + match_string)`, while `matchHash` is published in the clear two lines later
(`:590`). `match_string` is low-entropy and enumerable (two callsigns, band, mode, a 5-minute bucket), so an
attacker with one published variant enumerates candidates at one SHA-256 each and uses the GCM tag as a decryption
oracle. The scheme's hardness is supposed to rest on Argon2id; this bypasses it. The POC has the same construction
(inherited, not a port error). Fix: derive the key from the Argon2-hardened secret alone.

**DONE** -- key derivation changed to using secret argon2id output directly

---

**13. The blind-matching secret (`match_string`) is written to the debug log.**
Reported as HIGH by 1-2 reviewers. `lib/src/Qso.cpp:502`: `Log::debug() << "matchString: " <<
result.back().match_string;`. `match_string` is exactly `call1|call2|band|mode|bucket` -- both callsigns, band,
mode and the exact time bucket in cleartext. Any debug-level run, CI run, or crash dump of the log buffer leaks the
full "opaque" submission content and the value needed by #12. Also flagged: `Qso.cpp:596` logs both callsigns at
`info` (acceptable for a local client, but keep it out of any node-side path).

**NOT A BUG** -- the client has access to all the QSO details.  the user running the client does too, so there is
no information leakage.

---

**14. Both published key fragments reconstruct the key without a match.**
Reported as MEDIUM/HIGH by 1-2 reviewers. `lib/src/Qso.cpp:583-592`: `keyfrag1 = HMAC(key, "dqvn_keyfrag_v1|" +
match_string)`, `keyfrag2 = key XOR keyfrag1`, one fragment published per side. Once both operators submit, the
network holds two variants with the same public `matchHash` and the two complementary fragments -- anyone can XOR
them and decrypt both payloads without proving a match. Flagged as a protocol-design consequence: either document
it explicitly or bind each fragment to the submitter's signing key.

**NOT A BUG** -- We want a node to decrypt once there is a matchHash collision.  Once that occurs, a qsl_v1 message
is published with the details, including the plaintext.  This qsl is then public record.

---

**15. Double free of `EVP_PKEY` on the RSA PEM error path.** Reported as HIGH/MEDIUM/LOW by ~4 reviewers.
`lib/src/crypto/RsaKeyPair.cpp:291-295` and `:328-332` (`load_private_key_pem`/`load_public_key_pem`): the `nbits
<= 0` branch calls `EVP_PKEY_free(pkey)` and throws without nulling `pkey`, then the enclosing `catch (...)` frees
it again. Heap double-free / potential use-after-free. Every other path in the class nulls the pointer. Introduced
by commit 3916ee5 (keypair refactor). Reachability is low (`EVP_PKEY_bits` returning <= 0 for a parsed RSA key is
rare) but the code is unambiguously wrong. Fix: delete the in-branch frees or set `pkey = nullptr`.

**DONE**

---

**16. `Timestamp` parsing silently accepts malformed input and UTC offsets as UTC.**
Reported as MEDIUM/HIGH by ~3 reviewers. `lib/src/Timestamp.cpp:34-63` (`parse_with_formats`) treats any non-zero
`Platform::strptime()` return as success and never checks the whole format was consumed: `parse_adif("20260810
143")` -> accepted as 14:03:00Z; `parse_iso("2026-08-10T14:3:5")` -> accepted as 14:03:05Z.
`parse_iso("2026-04-10T12:01:00-05:00")` matches the trailing-`Z`-less format through the seconds and drops the
offset, yielding 12:01:00Z instead of 17:01:00Z; for `"2026-04-10T23:30:00-05:00"` the published UTC date is a full
day off, violating the "only the UTC date is published" invariant. The POC uses only `"%Y-%m-%dT%H:%M:%SZ"` and
rejects these outright. Note that macOS `strptime()` has different behavior from glibc `strptime()`.  
Fix: validate the exact input shape independently of `strptime`.

**DONE**

---

**17. Message signature covers a re-serialization of the payload, not the transmitted bytes -- legitimate messages rejected.**
Reported as HIGH/MEDIUM by ~3 reviewers. `lib/src/Message.cpp:861-864` recomputes the hash from
`payload_->to_json().dump()`, but `from_json`/`to_json` are not idempotent inverses: `NodeHelloPayload::to_json`
always emits `"comment"` though `from_json` tolerates its absence; `ErrorPayload` forces `"inResponseTo": null`;
`HashedQsoVariant::to_json` adds `"version"`; `NodeInfo::to_json` drops empty strings. So a peer that omits an
optional field (or orders keys differently -- the POC's Python `json.dumps` does) fails with
`ERR_SIGNATURE_MISMATCH`. Separately, `deserialize()` accepts duplicate JSON keys (nlohmann keeps the last) while
the signature is computed from the canonical re-serialization, so `{"dest":"VICTIM","dest":"<original>"}` verifies
here and acts on the injected value in a first-wins implementation -- the signature does not bind the transmitted
bytes. Fix: hash the decoded payload bytes in `verify()`, and reject duplicate keys.

Part 1 (hash the transmitted bytes) **DONE**.  `Message` now retains the payload bytes as they travel on the wire
(`payload_bytes_`): the constructor stores the bytes it base64-encodes into `header.payload`, and `deserialize()`
stores the bytes it base64-decodes from it.  Both the constructor's signature input and `verify()` hash those
bytes, so the signed payload is never a re-serialization of `payload_`.  Three regression tests in
`lib/tests/test_dqvn.cpp` cover an omitted optional field, a different key order, and a byte change that parses to
an equal object (whitespace); all three fail against the old `verify()`.  The protocol's own `hash(payload)`
description (`protocol.md`) now says so explicitly.

Part 2 (reject duplicate JSON keys) **DONE**.  New protocol error `ERR_DUPE_JSON_KEY = 6` (`ProtocolErrors.h`,
message in `ProtocolErrors.cpp`, row in the protocol.md error table).  `Message.cpp` gained a
`parse_rejecting_duplicate_keys()` helper whose parser callback tracks the keys of every open object and refuses a
repeat, and `deserialize()` uses it for both the message frame and the base64-decoded payload.  A key is a
duplicate only within the object that directly contains it, so the same name in two sibling objects or two array
elements is still accepted.  Four tests in `lib/tests/test_dqvn.cpp`: a repeated header key (the report's
`dest` case), a repeated payload key, a duplicate nested two objects deep, and a legitimate message that repeats
field names across distinct objects.  Verified: the first three fail against the pre-fix code (the header case was
accepted outright and reported `ERR_BAD_PAYLOAD_JSON` = 3 instead of 6).  protocol.md documents the rule.

The two error paths that re-parse a rejected frame to recover `msgId` for their error_v1 reply (the
`ProtocolException` catch in `node/src/PeerConnection.cpp:handle_frame` and in
`lib/src/OutboundConnectionManager.cpp:dispatch_established`) still parse without the check.  That is deliberate:
they run only on a frame that has already been refused, and all they take from it is the `msgId` to correlate the
error response.  The check belongs where a message is actually accepted, which is `deserialize()`.

---

**18. `qsl_v1` payload field name mismatch: `matchDate` vs protocol's `qsoDateUtc`.**
Reported as HIGH by 1-2 reviewers. `lib/src/Message.cpp:665-667`: `QslPayload::validate()` requires
`qsl.matchDate`, but `protocol.md:439` defines the field as `qsoDateUtc`. Every protocol-conformant `qsl_v1` is
rejected with `ERR_PAYLOAD_INVALID` before it can be stored or relayed. Only the in-tree tests
(`lib/tests/test_dqvn.cpp:942`) use `matchDate`. Fix: accept `qsoDateUtc` (optionally keep `matchDate` as a legacy
alias).

**DONE**

---

**19. `Qso::create_submission()` omits the `version` field its own serializer adds.**
Reported as HIGH by 1-2 reviewers. `lib/src/Qso.cpp:589-593` builds each variant without `"version"`, but
`HashedQsoVariant::to_json()` (`lib/src/Message.cpp:531`) always emits it and `protocol.md:404-427` requires it.
The function is documented as producing "the wire-format QSO submission", so a `qso_v1` assembled from it is
re-serialized with `"version":0` on receipt and (per #17) fails signature verification. The POC generator
(`dqvn-poc/dqvn_generator.py` ~line 181, `dqvn_generator.cpp:855-858`) also omits it. Fix: set `variant["version"]
= 0`.

**DONE.** `Qso::create_submissions()` now emits one flat `qso_v1` payload per bucket, each with `"version": 0`.

---

**20. `make test` and `make exes` cannot build from a clean tree; `subdirs` masks sub-make failures so `make`/`make test` report success on a broken tree.**
Reported as HIGH by ~3 reviewers. (a) `makefiles/rules.mk:23-27`: the `subdirs` recipe is a single shell loop whose
exit status is that of the **last** sub-make only -- nothing checks each iteration. Reproduced: subdir `a` fails,
`b`/`c` succeed, exit status 0. Since the top-level `SUBDIRS` is `lib client node` (`Makefile:12`) and the real
test run happens inside this recursion (`test: tests`, `tests: subdirs $(BUILDTESTS)`, `rules.mk:145-149`), a
compile/link failure in `lib` or `client` and a *failing* `dqvn-lib-test`/`dqvn-client-test` run are silently
ignored by `make` and by CI's `make test` step as long as `node` (the last subdir) succeeds. (b) Nothing in the
`test`/`tests` path depends on `libs` or `EXES`: verified `make clean && make test` fails with `/usr/bin/ld: cannot
find -ldqvn` for both test binaries (exit 2), and `make test` schedules no link of `dqvn-client` though
`client/tests/Makefile:21` spawns it. CI only survives because it runs `make -j4` first. Every `.PHONY` target with
`subdirs` as a prerequisite is affected.

Part 1: `make test` and `make exes` do not build libraries by design; **NOT A BUG**

Part 2: Make subdirs now will exit when a sub-make fails. **DONE**

---

**21. Build prerequisites use automatic variables that do not expand -- stale relinks and a `-j` link race.**
Reported as MEDIUM-HIGH by ~2 reviewers. `makefiles/rules.mk:86,99,113`: `$(BUILDEXES): $($@_OBJS) $($@_LIBS)` and
`%$(D): $($*_OBJS) $($*_LIBS)` put `$@`/`$*` in prerequisite position, where they are not expanded (no
`.SECONDEXPANSION`). Confirmed via `make -p`: `libdqvn.so:` lists only `.o` files (no
`libdqvn_config.a`/`libdqvn_crypto.a`, which its link line folds in via `--whole-archive`), and
`dqvn-client:`/`dqvn-node:` list no `libdqvn.so`. Editing anything under `lib/src/config` or `lib/src/crypto`
rebuilds the archive but **not** the `.so` -- incremental builds silently produce a stale library. Also `libs:
subdirs $(BUILDLIBS)` gives no ordering edge between the archive sub-makes and the `.so` link, so `make -j` can
link before the archives exist (the reporter could not reproduce the race in 25 runs, so it is latent; CI runs
`make -j4`).

**DONE**

---

**22. `stamp` is guarded on the ambient `$(PWD)`, so `make -C`/unset-PWD builds cannot generate version headers.**
Reported as MEDIUM-HIGH by ~2 reviewers. `makefiles/rules.mk:183-189`: `ifeq ($(PWD),$(TOPDIR))` is evaluated at
parse time against the inherited environment. Verified: `make -C /home/claude/dqvn stamp` from another directory
(or `env -u PWD make ...`) prints "Nothing to be done for 'stamp'" and creates nothing; on a clean tree this then
fails with `No rule to make target '.../stamp', needed by 'libdqvn_version.h'`. Affects `make -f <abs path>`,
cron/CI runners that do not export `PWD`, symlinked checkouts. The correct key is `$(CURDIR)`. Related:
`Makefile:5` derives `TOPDIR` from `realpath \`pwd\`` -- depends on external `realpath(1)` (absent on older
macOS/BSD) and on unquoted `pwd`.

**DONE**

---

**23. Build is not idempotent; generated version headers live in the source tree.**
Reported as MEDIUM/LOW by ~2 reviewers. `stamp` is `.PHONY` and `tools/stamp.pl` rewrites the stamp
unconditionally, so the generated version headers are newer every run. Verified: two consecutive `make -j8` with no
edits recompiled `libdqvn.o`, `dqvn-client.o`, `dqvn-node.o`, `TcpServer.o`, `NodeState.o`, `PeerConnection.o`,
`NodeNodeConnectionManager.o` and relinked all three binaries. `lib/src/config/Makefile:19-22` (and the sibling
version headers) write into the source tree rather than `$(OUTDIR)`, so `debug` and `san` share and clobber the
same files.

**DONE**

---

**24. Cache persistence: non-atomic rewrite, exceptions thrown from async handlers, and per-message disk churn.**
Reported as MEDIUM/HIGH by ~4 reviewers. `PeerCache::save()`/`write_file` (`lib/src/PeerCache.cpp:429-461`,
`53-70`) and `ClientCache` (`lib/src/ClientCache.cpp:263-276`, `30-49`) do `create_directories` + `std::ofstream`
truncate-in-place, no temp file, no `rename`. Three problems: (a) `save()` throws `std::runtime_error` on any I/O
failure and is called from mutators reached from Asio handlers -- `PeerConnection.cpp:432/441/576`,
`NodeNodeConnectionManager.cpp:241`, `record_attempt()` from `try_next()`, and the IRC nick-list callback at
`dqvn-node.cpp:135` -- so a full/read-only cache directory throws out of the handler and terminates the daemon via
the same path as #1, with the misleading "node failed to start" log; this also contradicts the "never thrown ...
callers need no try/catch" contract in `lib/include/PeerCache.h`; (b) a crash or full disk mid-write leaves a
truncated file that `load()` silently discards (`PeerCache.cpp:276-280`) -- the whole accumulated peer set is lost;
(c) `ClientCache::update_last_message()` is called for *every* valid message on a client connection
(`PeerConnection.cpp:576`), so each message triggers a full JSON serialization plus file rewrite -- disk-IO
amplification controlled by an unauthenticated client. Also `handle_nodeDiscoveryResp`
(`OutboundConnectionManager.cpp:1056-1096`) imports every entry and every `listeningOn` address with
`PeerCache::add` -> `save()`, i.e. up to ~5N full-file rewrites of an N-sized file from one message, and
`PeerCache::add(network, address, port)` (`:393-398`) misreports any I/O failure of `save()` as an "unparseable
address". Fix: temp file + rename; make `save()` non-fatal; batch/defer discovery-response writes; key the try in
`add` to `make_address` only.

**DONE**

---

## MEDIUM

**25. Signed 64-bit overflow in the expiry check -- UB, remotely triggerable.**
Reported as MEDIUM by ~5 reviewers. `lib/src/Message.cpp:1078`: `header_.expiresAt + max_clock_skew < now_sec`.
`expiresAt` is attacker-controlled and only has to satisfy `expiresAt > issuedAt > 0` (`:1061`), so `INT64_MAX` is
accepted and the addition overflows. UBSan-verified: `signed integer overflow: 9223372036854775807 + 60`. Reachable
pre-signature via `validate_without_signature` (`PeerConnection.cpp:548`) and via `validate_incoming`. Fix: compare
without adding, or clamp/reject an unreasonable `expiresAt`.

**DONE**

---

**26. Numeric JSON fields parsed without integer-type/range checks -- UB and semantic corruption.**
Reported as MEDIUM by ~4 reviewers. `lib/src/Message.cpp:62` (`issuedAt`), `:64` (`ttl`), `:72` (`expiresAt`),
`:241`/`:265` (ping/pong `id`), `:409` (`errorNum`) use raw `get<int64_t>()`/`get<int>()`/`get<uint64_t>()` with no
`is_number_integer()` guard (unlike `opt_int` at `:116-125`). nlohmann converts `number_float` via a bare
`static_cast`, which is UB when out of range. Verified: `{"issuedAt":1.5}` -> `1`; `{"id":-5}` ->
`18446744073709551611` (a ping id that can never match a legitimate pong); `{"id":1e30}` -> UBSan
`float-cast-overflow`; `{"ttl":4294967297}` narrows to `1`, sneaking past the `ttl > 0` check. All parsed before
any signature check. Fix: require `is_number_integer()`/`is_number_unsigned()` plus an explicit range check,
returning `ERR_BAD_PAYLOAD_JSON`/`ERR_BAD_FIELD`.

**DONE**

---

**27. `SubscribeReqPayload::after` is `int64_t` but parsed as `int` -- post-2038 truncation.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/Message.cpp:482` uses `opt_int(j, "after", 0)` for a field
declared `int64_t` (`lib/include/Message.h:233`). Reproduced: `4102444800` -> `-192522496`, so the "only QSLs after
this time" filter is silently inverted or disabled. Fix: add `opt_int64()` and use it.

**DONE**

---

**28. Client and node identities share one id namespace but two caches; the client cache is consulted first.**
Reported as MEDIUM by ~2 reviewers. `node/src/PeerConnection.cpp:792-813` and
`NodeNodeConnectionManager.cpp:521-540` check `client_cache_` before `peer_cache_`; the clientHello path
(`:383-446`) never checks that the claimed id is already a known node id. An attacker connects as a client with
`src` = a real node's id and its own key; `client_cache_` then holds that id and `originator_pubkey()` returns the
attacker's key for relayed messages attributed to that node -- correctly signed messages from the real node are
rejected and attacker-forged ones pass. Fix: separate the id spaces, or check the peer cache/node table first and
reject a clientHello claiming a known node id.

**VERIFIED (reproduced end to end) -- FIXED**

Reproduced with two throwaway repro tests against the live node: a `clientHello_v1` presenting a node-namespace id
is accepted as a client identity and pinned in `client-info.json`; and with the peer cache already holding
`peer-node-a` -> key A, a client claiming that id with key B makes the node refuse the genuine node's relayed
`qso_v1` with `ERR_SIGNATURE_MISMATCH` (27) while accepting and relaying the one signed by key B. Current line
numbers: `node/src/PeerConnection.cpp:358` (`remote_id_` = header `src`, both hello types), `:376` (the self-id
gate is gated on `nodeHello_v1` only, so a client may claim this node's own id), `:511-561` (client hello branch:
TOFU against `client_cache_` only), `:916-933` / `NodeNodeConnectionManager.cpp:523-540` /
`OutboundConnectionManager.cpp:351-365` (client cache first, then peer cache), `:650` (relayed messages verified
with that key). The same hole exists in three more places: a `nodeHello_v1` claiming a client's id is advertised
to third parties as a node (`PeerConnection.cpp:803-805` reads `peer_cache_` only); a hello's payload `id` and
header `src` were never required to agree (`:358` inbound vs `OutboundConnectionManager.cpp:1378` outbound); and
nothing ties the presented kind of hello to the dialer's expectation (`OutboundConnectionManager.cpp:1368`).

Plan agreed with the maintainer: make the namespace part of the id's syntax and enforce it, rather than relying on
cache ordering or on caches never being poisoned.

1. `lib/include/Identity.h` + `lib/src/Identity.cpp`: the grammar, in one place. `N_` = node, `C_` = client, then
   1..32 characters from `[A-Za-z0-9]`; one spelling per namespace (lowercase `n_`/`c_` are not ids). No further
   prefixes are reserved now. `generate_node_id()`/`generate_client_id()` (15-character body, as before),
   `is_valid_node_id()`, `is_valid_client_id()`, `is_valid_id()`, and `identity_type()` returning
   `std::optional<ConnectionType>` -- the dispatch every id-keyed lookup uses.
2. New protocol errors `ERR_ID_INVALID` (33) and `ERR_ID_TYPE_MISMATCH` (34) in `ProtocolErrors.h`, mirrored in
   protocol.md's table.
3. Validation at every boundary: `Message::validate_without_signature()` checks the format of `src`, `dest` (unless
   `*`), every `sourceRoute` entry and every `seenBy` entry -- all in *either* namespace, since a source-routed
   message's final hop may name a client and `seenBy`'s originator may be a client. `NodeHelloPayload::validate()`
   requires a node id and `ClientHelloPayload::validate()` a client id; `NodeDiscoveryRespPayload::validate()`
   requires every `nodes[].id` to be a node id, which is what stops a client id being adopted as a node by third
   parties. Both hello paths additionally require the payload `id` to equal the header `src`; the node's self-id
   gate now covers any hello, and the dial path requires the peer to present a `nodeHello_v1`.
4. `originator_pubkey()` in all three places dispatches on `identity_type()`: a client id is looked up in the
   client store, a node id in the peer store, and never the other way round, so a poisoned entry in the wrong
   cache is unreachable and lookup order stops being load-bearing.
5. Config: the generators emit the namespaced ids and `Config::validate()` rejects a `nodeId`/`clientId` whose
   prefix does not match its field and a `nodeId` equal to the `clientId`, so a bad identity fails at startup
   instead of producing frames every peer refuses.
6. Tests: identity grammar and classification; header/hello id validation; the inverted regression tests for the
   two repros above (client hello refused, genuine node key still trusted, forged message refused); a dialed peer
   answering `clientHello_v1` refused; a hello whose payload id differs from its header src refused; config
   validation of prefixes; plus all test fixtures moved into the new grammar.

Not fixed by this, and worth its own item if it matters: first-contact impersonation of a node id the node has
never met (TOFU binds id -> key on first use, so a prefix cannot help; that is the M8 LoTW/web-of-trust work).

Status: implemented as planned above; lib (547), client (29) and node (112) suites all green. The grammar lives in
`lib/include/Identity.h`/`lib/src/Identity.cpp` with `lib/tests/test_identity.cpp`; message and hello-payload
validation in `lib/src/Message.cpp` (`lib/tests/test_message_identity.cpp`); the dial path in
`lib/src/OutboundConnectionManager.cpp`; the node's hello path and both node-side `originator_pubkey()` lookups in
`node/src/PeerConnection.cpp` and `node/src/NodeNodeConnectionManager.cpp`; generation and validation in
`lib/src/config/Config.cpp`. The two repros became inverted regression tests (`testClientHelloCannotClaimANodeId`,
`testClientCannotClaimANodeIdOrShadowItsKey`), and the rule reported on the wire is `ERR_ID_INVALID` (33) for a
malformed id and `ERR_ID_TYPE_MISMATCH` (34) for a valid id of the wrong kind, on both the inbound and outbound
paths.

Migration: an existing `nodeId`/`clientId` in the old flat form (for example `cAbC123dEfG456hIj`) is now refused
by `Config::validate()`, so a component carrying one exits at startup with a message naming the field. Clearing the
field lets it regenerate in the new form; a fresh node id only costs its cached TOFU pins (peers re-TOFU on next
contact), and there is no stored QSO/QSL data to lose yet. Best done before Release 1.0 rather than after.

---

**29. Client subscription and runtime state are keyed by client id, not by connection -- cross-connection wipe and permanent leaks.**
Reported as MEDIUM by ~5 reviewers. `node/src/PeerConnection.cpp:1370-1375`: `close()` calls
`remove_all_client_subscriptions(remote_id_)`/`remove_client_runtime_state(remote_id_)` for any slot typed client.
Two live connections can carry the same client id (no duplicate-client resolution; `NodeState.cpp:217-231`
explicitly tolerates shared ids; `record_peer_identity` runs at `:398` *before* the TOFU rejection at `:413`, so
even a rejected connection has `peer_info` set). When either closes, the shared id-keyed state is removed -- the
survivor silently loses its subscriptions and runtime state. Conversely, `handle_subscribe_req` runs for **any**
established peer including nodes (`:891-893`), but cleanup is gated on `slot->type == client`, so a node
connection's globs stay in `glob_to_clients_`/`client_to_globs_` forever; repeat with a fresh hello id per
connection and the index grows without bound. Also an empty `remote_id_` leaves a permanent
`client_runtime_states_[""]` entry. Fix: key state by `conn_id`, and remove subscriptions regardless of peer type.

**DONE.** Subscription and runtime state are now keyed by `conn_id` (`NodeState::add_client_subscription`,
`remove_all_client_subscriptions`, `connections_for_glob`, `add_client_runtime_state`,
`remove_client_runtime_state`, `client_runtime_state` all take a `uint64_t conn_id`; the client id the
connection presented is recorded inside `ClientRuntimeState`). `PeerConnection::close()` removes this
connection's entries unconditionally, and the destructor repeats the removal as a backstop, so a connection
destroyed without `close()` cannot leak. `handle_subscribe_req` now refuses a request on a node-to-node
connection with the new `ERR_UNEXPECTED_MSG_TYPE` (46), so a node can no longer create an entry that teardown
would never remove; a TODO there notes that other message types need the same per-peer-type review. The
tracked `Connection` also carries the local endpoint (`Connection::local`), recorded on both the accept and
dial paths, so the full TCP 4-tuple is available for per-host abuse tracking and shown in the diagnostic dump.
Regression tests: `testTwoConnectionsSameClientIdKeepSeparateState` and
`testNodeConnectionSubscribeReqRefused`.

---

**30. No cap on concurrent (including pre-hello) connections.**
Reported as MEDIUM by ~3 reviewers. `node/src/TcpServer.cpp:249-357`: `do_accept` never checks a count (by design
per its comment) and `PeerConnection::has_capacity()` counts only `established` connections. A peer can open an
unbounded number of connections that sit in `hello_wait` for up to `helloTimeout` (default 10 s), each holding a
socket, two timers, a WriteQueue and a `read_buf_` that may legally reach `kMaxFrameSize` (1 MiB). N x ~1 MiB plus
per-connection overhead is memory/fd exhaustion that `node.maxNodes`/`maxClients` do not bound. Fix: cap
concurrently tracked connections (and/or per-source-address) and drop excess accepts.

**NOT A BUG**

---

**31. `maxNodes` is not enforced for in-flight outbound dials; the same peer can be dialed concurrently.**
Reported as MEDIUM by ~2 reviewers. `node/src/NodeNodeConnectionManager.cpp:167-169`: `available = max_nodes_ -
count_established(node)`; `count_established` counts only established connections, and a pending dial's tracked
slot has no `peer_info`/`remote_id_` until `on_connection_result` (`:446`). So neither loop building
`connected_ids` sees a pending attempt and each selection pass can start up to `max_nodes_` more dials while
earlier ones are still connecting (passes are triggered on every failed result and every disconnect). With a cache
full of peers that accept TCP but never send a hello, the node opens far more than `maxNodes` outbound sockets at
once. Duplicate tracked entries also make `find_open_connection_id(peer)` ambiguous, so
`close_outbound()`/`on_outbound_disconnected()`/`stop()` can mark or remove the wrong slot.

**DONE.** The dialer now counts every open node connection, not only the established ones: the new
`NodeState::count_open()` counts each tracked node connection that has not reached `closed`, and an outbound dial
creates its tracked slot (`connecting`, then `hello_wait`) as it starts, so a slot an earlier pass is already
dialing is no longer seen as free.  A pass can therefore start only as many dials as there are free slots,
whatever the peer cache holds.  A peer is also dialed by at most one attempt at a time: the pass skips any
candidate the manager already holds a handle for (`dialing_peers`, keyed by peer address, because a pending dial
carries no remote id), so two live attempts to one peer -- and the two tracked slots that made
`find_open_connection_id(peer)` ambiguous -- can no longer arise.  Regression test:
`CapacitySuite::testInFlightDialsCountTowardMaxNodes` runs `maxNodes=2` against five peers that accept TCP and
never send a hello: the node dials exactly two, logs `at capacity (2/2`, and opens no second connection to either
peer.  With the old accounting it dials two more peers on every pass and the test fails.

---

**32. Capacity semantics disagree: `max_nodes == 0` means "unlimited" everywhere except the dialer.**
Reported as MEDIUM/LOW by ~4 reviewers. `TcpServer.h:58-63`/`:76-79` and
`PeerConnection.h:241`/`PeerConnection::has_capacity` document 0 as unlimited and the constructors default to 0,
but `NodeNodeConnectionManager.cpp:167-176` computes `available = max_nodes_ - current_total`, so 0 means "at
capacity, dial nothing" -- the exact opposite. `Config::validate()` (`lib/src/config/Config.cpp:1372`) rejects
`maxNodes <= 0`, so it is not reachable from the daemon config, but the manager contradicts its own callers'
contract and any direct/test construction with 0.

**DONE.** `NodeNodeConnectionManager` now honours the contract the rest of the node documents: `max_nodes <= 0`
means unlimited, and the dialer applies no limit of its own -- it selects every eligible peer.  The process's
descriptor limit is the ceiling, which is where the practical bound was always going to be: a socket that cannot
be opened fails through the ordinary attempt-failure path, so an exhausted descriptor table stops the dialing
rather than the node.  `Config::validate()` still rejects `maxNodes <= 0`, so the unlimited form remains a
library-level contract (direct construction), as before.

---

**33. `OutboundConnectionManager`: stale completion handlers and timer cancellations tear down subsequent attempts.**
Reported as HIGH/MEDIUM by ~4 reviewers. (a) `fail_attempt()` (`:1749-1795`) closes and resets `socket_`
(`:1781-1782`) and synchronously calls `try_next()` (`:1794`); the abandoned `async_read_until`/`async_connect`
completions are only guarded by `if (stopped_)`, which stays false during a retry pass. When they run,
`on_message_read()` cancels the *new* attempt's hello timer and calls `fail_attempt()` again, so one failed attempt
tears down all that follow, each subsequent peer gets bogus `cache_.record_attempt()` counters, and the pass
reports "no peers to try" though due peers existed. Concrete trigger: a peer that accepts TCP but never sends a
hello fires the hello timer while a read is outstanding. (b) Timer handlers close "whatever `socket_` currently is"
and `timer.cancel()` cannot recall a wait whose handler is already queued: if the TCP-connect completion and the
tcp-timeout expiry land in the same reactor wakeup, the queued timer handler closes the live socket with a spurious
"TCP connect timeout"; the same applies to the hello timer and to `fail_attempt` resetting `socket_` while an old
expiry handler is queued. Fix: a per-attempt generation counter captured by every handler (this also fixes log
attribution).

---

**34. `OutboundConnectionManager`: `read_buf_` is never cleared between attempts.**
Reported as MEDIUM by ~2 reviewers. `fail_attempt()` leaves bytes already read into the streambuf, so the next
attempt's `async_read_until` completes immediately from the leftover and `std::getline` parses the previous
connection's bytes as the new peer's hello. Trigger: peer A sends two or more frames in one TCP segment (e.g. an
invalid hello plus another frame); the second frame is fed to peer B's hello path, producing a wrong
`remote_id_`/pubkey or a spurious `send_error_v1`, or writing the wrong identity into the cache. Fix:
`read_buf_.consume(read_buf_.size())` at the start of each attempt and in `finish_close`.

---

**35. `OutboundConnectionManager` contract mismatches.**
Reported as MEDIUM/LOW by ~4 reviewers. (a) `stop()` is documented as "Safe to call from any thread (posts through
the io_context)" (`lib/include/OutboundConnectionManager.h:181-183`) but posts nothing -- it mutates
`running_`/`stopped_`/`disconnect_notified_`/`established_`/`socket_`/`handler_` and calls `writes_->clear()` (not
thread-safe) on the caller's thread. Latent today because the only caller runs on the io thread. (b) `start()`
(`:169-215`) resets `running_`/`stopped_`/`attempts_made_` but not the per-connection latches
`disconnect_notified_`/`established_`/`closing_` or `read_buf_`/`remote_id_`, so a restarted instance never reports
the new connection's disconnect and its established read loop stops after the first frame. (c) `report_failure()`
(`:1846-1873`) does not drive the tracked `Connection` to `closed` (unlike `fail_attempt` at `:1765`), so the
self-identity path at `:749-761` leaves a `hello_wait` slot in the shared table forever (`purge_closed_connections`
only erases closed entries); the node's `NodeNodeConnectionManager::stop()` patches this by hand. (d) `stop()`'s
post-succeed branch sends `goodbye_v1` with `shouldReconnect = true` (`:228-230`), unlike the mid-handshake branch
(`:257`) and `close_with_goodbye()` -- so on shutdown the node tells dialed peers to redial a node that is going
away. (e) `maxRetries_ = maxRetries;` (`:192`) assigns an `int` to a `uint32_t`, so a negative value becomes
4294967295 and the per-pass attempt budget never trips.

---

**36. `OutboundConnectionManager` send paths and the node's handlers are unguarded.**
Reported as MEDIUM by ~3 reviewers. `Message` construction/serialization inside io handlers is wrapped in try/catch
in `send_error_v1()`/`send_goodbye_and_close()` but not in the pong reply (`:999`), the discovery request
(`:1669`), the keepalive ping (`:1734`), or `send_hello()` (`:591`, called from `on_message_read` outside its try
at `:716-739`). `Message`'s constructor throws "cannot sign without a keypair" and on a `RAND_bytes` failure; the
client helper deliberately continues when the keypair fails to load (`dqvn-client.cpp:467-476`), so the first
hello/reply throws out of the read handler and kills the event loop. Similarly the node's accept handler
(`TcpServer.cpp:312-355`: `node_.add_connection`, `make_shared<PeerConnection>`, `set_connection_closer`,
`conn->start()` -> `send_hello()`), the relay handler (`dqvn-node.cpp:745-768`: `prepare_for_relay`, `std::set`
construction, `msg.serialize()` per peer), and the signal handler have no try/catch;
`NodeNodeConnectionManager.cpp:363/474/499` likewise. The OCM code itself documents this hazard in
`report_exhausted`'s comment. Also `PeerConnection.cpp:137-138` constructs and serializes the `NodeHello` outside
try/catch (an invalid-UTF-8 comment/networkParams string makes `dump()` throw), and `PeerConnection.cpp:639-640`
(`relay_callback_(*parsed)`) and `:589` (`send_message(resp)`) are unguarded while their neighbours at
`:601`/`:615` are wrapped.

---

**37. `IrcClient` completion handlers capture raw `this` and can outlive the object.**
Reported as MEDIUM/LOW by ~2 reviewers. Every handler is `[this](...)`; the class is not `enable_shared_from_this`.
`quit()` arms `close_timer_.async_wait([this]...)`, and `~IrcClient()` calls `cancel()`, which *posts* the handler
with `operation_aborted` rather than removing it. If the object is destroyed while its io_context still has queued
handlers (`IrcClient.h:47-50` warns of this but nothing enforces it), the queued lambda dereferences freed memory.
Same for the reconnect/rejoin/reclaim timers. Fix: capture a `weak_ptr`, make the class `enable_shared_from_this`,
or `poll()` after `stop()` before destruction.

**DONE**

---

**38. `ComponentState::connection_by_id()` hands out raw pointers into a `std::vector` that mutation invalidates.**
Reported as MEDIUM/LOW by ~2 reviewers. `lib/src/ComponentState.cpp:66-76` returns `&conn` from `connections_`;
`add_connection()` (`:51-64`) calls `purge_closed_connections()` first (which `erase`s elements) and then
`push_back`, so both paths invalidate previously returned pointers. Callers in node/ hold such a pointer across
other calls today (`NodeNodeConnectionManager.cpp:463-486` then calls `close_duplicate_node_connections`, whose
closers call `remove_connection()`; also `PeerConnection.cpp:573`, `NodeState.cpp:109-117`). It happens not to be
dereferenced after the erasing call, so this is a latent use-after-free rather than an observed one.
`remove_connection()` (`:118-124`) computes `idx = conn - connections_.data()`, correct only for a contiguous
vector -- exactly the container whose reallocation invalidates the pointers. Fix: return an id/index and document
the invalidation.

---

**39. `RSA` key size validated on generation but not on load.**
Reported as MEDIUM by ~2 reviewers. `lib/src/crypto/RsaKeyPair.cpp:140-142` enforces `1024 <= bits <= 4096`, but
`from_public_key` (`:109-135`) and `load_public_key_pem` (`:322-342`) and the private-key loaders accept whatever
`EVP_PKEY_bits()` reports. A peer-supplied public-key PEM used for verify-only could be a 512-bit key
(weak/forgeable) or an extremely large key (disproportionately expensive verify). `kMinRsaBits = 1024` (`:23`) is
itself below current guidance. Fix: apply the bound in all loaders and raise the minimum to 2048.

---

**40. `KeyPair::verify` throws on malformed signatures instead of returning false; base64 errors are misreported.**
Reported as MEDIUM/LOW by ~4 reviewers. `lib/src/crypto/KeyPair.cpp:134-137` throws `std::runtime_error` when
`EVP_DigestVerify` returns < 0; a hostile `signature` field reaches this directly from the wire via
`Message::verify` (`lib/src/Message.cpp:873`). Separately, `Base64::decode` on an invalid signature raises
`std::invalid_argument` (`lib/src/Base64.cpp:159-165`) or `std::runtime_error` (`:137/:154/:164`), not a
`ProtocolException`, so a bad signature surfaces as `ERR_INTERNAL` rather than `ERR_SIGNATURE_MISMATCH`, or escapes
unnumbered. `Message::deserialize`'s `catch (const std::invalid_argument&)` (`:829`) misses the `runtime_error`
variant. Note: one reviewer empirically confirmed on OpenSSL 3.0.22 that `EVP_DigestVerify` returns 0 (not -1) for
zero-length and wrong-length Ed25519 and RSA signatures, so the crypto decision itself is safe -- this is an
error-taxonomy/robustness issue. Also `ProtocolException` derives from `std::invalid_argument`, so `catch (const
ProtocolException&)` does not cover the bare throws. Fix: return false for signature mismatch and normalize the
base64 error type.

---

**41. `Config::validate()` does not cover several fields its getters read; getters throw `json::type_error`.**
Reported as MEDIUM by ~2 reviewers. `lib/src/config/Config.cpp:379-382` (`callsign`), `:649-654`
(`node_comment_raw`), `:677-684` (`node_id`), `:692-699` (`node_key_pair`), `:708-714` (`client_assume_port`),
`:876-898` (`client_id`/`client_key_pair`) read values that `validate()` never type-checks. A hand-edited
`"nodeId": 123` or `"callsign": true` loads successfully and the first getter call throws
`nlohmann::json::type_error.302`, which is `std::exception`-derived but not the `std::runtime_error` the header
contracts promise (`Config.h:99-101`). Also `lib/include/Config.h:285-286` declares
`client_connect_timeout()`/`set_client_connect_timeout()` that are never defined anywhere -- an undefined-reference
link error for any caller (dead API; `validate()` has no corresponding check).

---

**42. `TcpServer` accept loop: no "listener closed" guard and a spinning error re-arm.**
Reported as HIGH/MEDIUM by ~3 reviewers. `node/src/TcpServer.cpp:249-357`: the only way the loop terminates is
`operation_aborted`; there is no `closed_` flag, and `close_all()` (`:207`) closes the acceptor without disarming
the loop. If an accept completion is already queued when the SIGTERM handler runs `close_all()`, the queued handler
runs with `ec == success`, builds a `PeerConnection`, and re-arms `async_accept` on the now-closed acceptor; every
subsequent completion is `bad_descriptor`, which is not `operation_aborted`, so the error branch logs and re-arms
in a tight loop -- bounded only by the 200 ms `io.run_for()` grace in the signal handler. Secondary: the connection
accepted in that window is pushed onto `connections_` after `close_all()` cleared it (`:214`), so it never gets a
goodbye and its socket is never closed. Separately (`:257-263`), a non-abort accept error re-arms immediately; with
fd exhaustion (`EMFILE`/`ENFILE`) and a non-empty backlog the level-triggered reactor reports readable again every
time, producing repeated failures, one warn log per iteration, no backoff, 100% CPU until fds free. Nothing guards
on `acceptor_.is_open()` either. Fix: add a `closed_` flag checked before the re-arm and before constructing a
`PeerConnection`, and classify errors so only `try_again`/`would_block`/`too_many_opens`/`system_error` are treated
as transient.

---

**43. `PeerConnection`: phantom tracked slots, closing-state pinning, and a `shared_ptr` cycle.**
Reported as MEDIUM/LOW by ~4 reviewers. (a) `~PeerConnection` (`:65-77`) closes the socket and clears the write
queue but never calls `node_.remove_connection(conn_id_)`; if the object is destroyed without `close()` having run,
its NodeState slot stays non-closed forever and is counted as established, leaking node/client capacity. (b) A
connection in `closing` has no liveness timer: `:1193-1241` sets `closing` and queues the goodbye, and the only
path to `close()` is the goodbye's write callback (`:1226-1233`); no timer is armed, `on_keepalive_timer` returns
without re-arming once the state leaves `established`, and the hello timer's handler is a no-op outside
`hello_wait`. If the queued goodbye cannot complete (a peer that stops reading), the connection, its socket and its
WriteQueue are pinned in `closing` forever and the tracked entry is never marked closed, so the
`max_nodes`/`max_clients` gate (which counts only `established`) does not bound them either. (c) The queued-goodbye
callback holds `shared_ptr<PeerConnection>` while the PeerConnection owns the WriteQueue, forming a strong
reference cycle (PeerConnection -> `writes_` -> `WriteQueue::frames_` -> `std::function` ->
`shared_ptr<PeerConnection>`); teardown is deferred until the frame is written or the queue is cleared. The comment
at `:66-73` describes a destructor situation that cannot occur. (d) The over-capacity node path (`:346-350`)
returns before `record_peer_identity()`, so a rejected node is left in the tracking table typed `client`
(`TcpServer.cpp:306`) until `close()` erases it -- the table briefly misreports a node as a client and
`reject_over_capacity`'s own log counts via the same wrong type. (e) `has_capacity` (`:842-848`) is a
check-then-act with no reservation and no strand anywhere in TcpServer/PeerConnection -- safe only while the node
runs a single io thread.

---

**44. `sanitize_utf8()` lets invalid UTF-8 through.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/Util.cpp:125-150` checks only the lead byte's shape (`c <
min_val`) and that continuation bytes are `10xxxxxx`; it never rejects the RFC 3629 special cases: `E0 80..9F`
(overlong 3-byte), `ED A0..BF` (surrogate), `F0 80..8F` (overlong 4-byte), `F4 90..` (>U+10FFFF), `F5-F7` lead
bytes. Verified: `sanitize_utf8("\xED\xA0\x80")`, `"\xE0\x80\x80"` and `"\xF0\x80\x80\x80"` pass unchanged, and
`nlohmann::json::dump()` then throws `type_error.316` -- exactly what the function exists to prevent. Callers feed
raw wire bytes through it (`PeerConnection.cpp:1137/1175`, `OutboundConnectionManager.cpp:1174/1207`); the throw is
caught there, so the effect is that the mandated `error_v1`/goodbye is silently not sent. Fix: validate the second
byte per the specific ranges.

**DONE** -- `lib/src/Util.cpp` now validates each sequence against RFC 3629 in a `valid_utf8_sequence()` helper:
the second byte is range-checked per lead (`E0` 0xA0..0xBF, `ED` 0x80..0x9F, `F0` 0x90..0xBF, `F4` 0x80..0x8F),
`C0`/`C1` and `F5..F7` leads are rejected, and truncation plus stray continuation bytes fail. Replacement stays per
byte, so output length always equals input length. New `lib/tests/test_util_utf8.cpp` (14 tests) sweeps every
2-byte lead/continuation combination for the 2-, 3- and 4-byte forms, asserts the seven reported sequences now dump
safely, and fuzzes with nlohmann::json::dump() as the independent validity authority. Verified against the pre-fix
code: all seven reported sequences were dump-unsafe there and are safe now.

---

**45. `KeepaliveController`: idle baseline never initialised; `idlePingInterval == 0` not honoured; pong matching is dead code.**
Reported as MEDIUM/LOW by ~4 reviewers. `lib/src/KeepaliveController.cpp:60`: `last_activity_at_` starts at 0 and
`notify_received()` is only called for messages dispatched through `dispatch_established` -- never at handshake
completion -- so at the first ~10 s tick `now - 0` exceeds any threshold and a ping goes out immediately after
establishment, contradicting the documented behaviour (`OutboundConnectionManager.h:158-162`). The resulting
unsolicited ping starts the pong timeout, so a slow peer can be dropped though it was never idle. Also the
`threshold = min(...)` computation still pings after `idle_timeout_` when `idle_interval_ == 0`, contradicting "0 =
never initiate pings" (`KeepaliveController.h:58`); with both 0 the threshold is INT32_MAX so a half-open
connection is never detected. `on_pong_received()` returns true for any id when `!awaiting_pong_`, and
`notify_received()` clears `awaiting_pong_` on any valid message, so the pong-id mismatch branch can never fire and
a peer that keeps sending suppresses `is_pong_expired()` indefinitely. Also `PeerConnection.cpp:1276-1289` gates
`relay_message` on `ConnectionState::pong_wait`, a state never set anywhere -- the tracked/dumped connection state
reports `established` while the connection is pong-expired and about to close. Fix: seed `last_activity_at_` at
establishment, honour `idlePingInterval == 0`, and either drive `pong_wait` or drop it from the guard.

---

**46. `WriteQueue::on_written()` error path notifies later frames before the failed one.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/WriteQueue.cpp:134-153`: on error the remaining frames are drained
and their callbacks invoked at `:143-146`, then `frame.on_write(ec, n)` runs at `:149-150` -- reverse queue order
relative to the successful path. A re-entrant `send()` from one of those callbacks can start a new write before the
failed frame's owner is told (`start_next()` at `:152` then no-ops because `writing_` is already true). Accounting
stays consistent, so this is a contract/ordering wart rather than corruption. Fix: invoke the failed frame's
callback before draining the tail, or document the ordering.

---

**47. `PeerCache` reverse-index consistency.**
Reported as MEDIUM/LOW by ~3 reviewers. (a) `set_peer_id()` (`:533-546`): `auto& id_map = id_to_peer_[network];`
runs before any branch is chosen, so a no-op call leaves an empty map permanently; in the `!peer_info.id.empty() &&
id.empty()` branch, `id_to_peer_.erase(network)` (`:540`) destroys the object `id_map` refers to, leaving `id_map`
dangling (harmless only because the branch does not touch it afterwards). (b) `load()` (`:288-340`): if two
address-keyed entries carry the same `id`, `network_id_map[id] = key` (`:313`) keeps only the last while both
remain in `peers_`, so `identity_info()`/`identities()` report one arbitrarily; branch 3 of `set_peer_id`
(`:542-546`) erases the old id from the index without checking that the mapping belongs to *this* peer. (c)
`remove_identity()` clears only `identities_`, not the `id_to_peer_` index. (d) `irc_peer_from_nick()` accepts port
0. Fix: index by `(id, Peer)`, skip duplicate-id entries with a warning, and clear both indexes.

---

**48. `Base64` passes `size_t` lengths to libcrypto `int` parameters with no bound check.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/Base64.cpp:43` (`BIO_write`), `:138` (`BIO_new_mem_buf`), `:152`
(`BIO_read`). A buffer above `INT_MAX` is truncated by the implicit conversion: for `BIO_write` the encoder
silently writes only part of the input (corrupt output, no error); a negative converted length for
`BIO_new_mem_buf` is interpreted as "NUL-terminated", reading past the end. `crypto/KeyPair.cpp:35-37` and
`crypto/Sha256.cpp:42-44` already guard this exact pattern (commits `4f6a923`, `affae69`); `AesGcm` guards against
`INT_MAX` too. Not reachable from the network (1 MiB frame cap) but `Base64::decode` is public API. Also
`:43-45/:105-106/:128-130`: encode checks only `r < 0`, not `r == data.size()`, so a partial write is undetected;
decode maps `-`/`_` and `+`/`/` interchangeably and accepts non-canonical trailing bits (`"QQ=="` and `"QR=="` both
decode to `0x41`), so wire fields are malleable without changing their decoded value. Fix: add the `INT_MAX` guard
and check the full write length.

---

**49. `Util::read_file` tests the wrong stream; `Config` read path same.**
Reported as MEDIUM/LOW by ~2 reviewers. `lib/src/Util.cpp:69-73` and `lib/src/config/Config.cpp:171-175`: `contents
<< in.rdbuf(); if (in.bad())` -- the streambuf insertion sets `failbit` on the *destination* `ostringstream`, not
on `in`, so a read failure after some bytes returns a silently truncated string. A truncated config is then
reported as a parse error instead of a read error. Fix: check `in` and the destination's state, or read with an
explicit loop.

---

**50. `random_alphanumeric()` uses one shared non-CSPRNG engine, racy if multi-threaded.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/Util.cpp:29-51`: `static std::mt19937 rng(std::random_device{}())`
is a single function-local static; concurrent calls mutate the same engine state (data race, UB -- static
*initialization* is thread-safe but *use* is not). It is also not cryptographically secure while being used for
message IDs (`Message.cpp:741`), IRC nicks (`dqvn-client.cpp:253`) and, via `Config::generate_id()`, TOFU
identities. Latent today (single io thread per process). Fix: `thread_local`, or a mutex, or a CSPRNG from
libcrypto for identities.

**NOT A BUG** node and client are single-threaded except for argon2id generation on client.

---

**51. IRC protocol (CR) injection via CTCP replies and `quit()`'s reason.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/IrcClient.cpp:739` (VERSION reply), `:742` (PING reply), `:592`
(PONG) build outbound lines from the untrusted message prefix `sender` and the attacker-controlled CTCP trailing
parameter and pass them to `queue_line()` directly. `queue_line()` (`:785-799`) performs no CR/LF check -- that
check lives only in `send_raw()` (`:274-277`), which these paths bypass; `process_lines()` (`:402-403`) strips only
a *trailing* CR. Trigger: `:evil!u@h PRIVMSG #chan :\x01PING x\rPRIVMSG #victim :spoofed\x01` makes the client emit
`NOTICE evil :\x01PING x\rPRIVMSG #victim :spoofed\x01\r\ `, violating the invariant `IrcClient.h:57-60` documents.
Also `quit(reason)` (`:225-245`) splices an unvalidated reason into `queue_line("QUIT :" + reason)`, bypassing the
same check. Latent today (current callers pass literals). Fix: reject CR/LF in these arguments.

**DONE**

---

**52. `dqvn-node.cpp` destruction-order inversion and leaked-context hazards.**
Reported as MEDIUM/LOW by ~2 reviewers. `irc_clients` is declared at `:505` and `peer_cache` at `:562`; C++
destroys in reverse order, so `~PeerCache` runs **before** `~IrcClient`, while the callbacks installed at
`:132-141` captured `&cache` -- any callback the IrcClient destructor (or a late async completion) makes after that
dereferences a destroyed `PeerCache`. Latent today. Related: `relay_handler` (`:745-746`) captures `&server` and
`&outbound_mgr` by reference and is copied into every `PeerConnection` and OCM `relay_callback_`; those are kept
alive by handlers in the deliberately leaked io_context (`:502`), so the `std::function` outlives the objects it
references -- not a live UAF only because nothing runs that io_context after the try block. Also `TcpServer server`
(`:682`) and `NodeNodeConnectionManager outbound_mgr` (`:725`) are stack objects destroyed while the leaked context
still holds their handlers, and `~NodeNodeConnectionManager::stop()` issues goodbyes into an already-stopped
context. Anything that later restarts or un-leaks that context will hit use-after-free. Fix: declare `irc_clients`
after the caches (or stop/destroy the IRC clients first).

---

**53. SIGINT/SIGTERM wait is armed once and never re-armed.**
Reported as MEDIUM/LOW by ~2 reviewers. `dqvn-node.cpp:511-514`: `signals.async_wait([...](const error_code& ec,
int signum) { if (ec) return; ... })` -- if the wait ever completes with `ec` set, the node neither shuts down nor
re-arms. Because a live `signal_set` keeps SIGINT/SIGTERM captured by Asio, later SIGTERMs are swallowed rather
than reaching the default disposition, so a supervisor would have to SIGKILL. Nothing currently cancels the wait,
so this is defensive-only. Fix: re-arm (or `io.stop()`) on the error path. Also noted: the signal handler runs
`close_all()` (`:525`) before `io.stop()` (`:545`), leaving a 200 ms window in which the accept handler can re-arm
against a closed acceptor (see #42).

---

**54. `NodeState` has no synchronization and hands out raw pointers.**
Reported as MEDIUM/LOW by ~2 reviewers. `connections_`, `closers_`, `glob_to_clients_`, `client_to_globs_`,
`client_runtime_states_` are all mutated from connection handlers with no mutex. Safe only because the daemon runs
a single `io.run()` and the only other thread-touching service (the Asio resolver) never touches NodeState -- an
assumption the code neither enforces nor documents. Adding a second `io.run()` thread, or moving the diagnostic
dump off io, turns every container into a data race. `NodeState::client_runtime_state()` (`NodeState.cpp:246-253`)
returns a raw pointer into `client_runtime_states_`, invalidated by any add/remove for the same id.

---

**55. `Qso`/POC interop divergences.**
Reported as MEDIUM/LOW by ~2 reviewers. (a) `lib/include/Qso.h:158` claims the output is "byte-compatible with the
POC's `create_submission()`", but `lib/src/Qso.cpp:550-551` puts *normalized* band/mode into the signed/encrypted
payload while the POC C++ (`dqvn-poc/dqvn_generator.cpp:774-775`) uses the raw caller strings. More materially,
`normalize_mode()` maps `LSB`/`USB` -> `SSB` and submodes to primaries and `normalize_band()` maps aliases (`75m`
-> `80m`), which the POC does not -- for those inputs a lib client and a POC client produce different match strings
and can never collide. The lib follows CLAUDE.md and its own tests pin the behaviour, so the POC is likely the
stale side, but this is a genuine reference divergence to record before mixed deployments. (b)
`lib/src/Qso.cpp:283-301`: `normalize_mode()` does not strip whitespace while `normalize_band()` does and several
ADIF submodes contain spaces ("VARA HF", "OLIVIA 4/125"); `"FT8 "`/`" FT8"` stay unnormalized, so the same QSO
logged with stray whitespace on one side never matches and `Qso::validate()` (`:476`) reports the mode invalid. (c)
`lib/src/Qso.cpp:520-529`: `create_submission()` checks only that band/mode are non-empty and never calls
`validate()`, so a band/mode that `normalize()` could not map onto the ADIF enumerations is still hashed and
published though it can never validate.

Response: POC is now out of date.  Ignore the POC.  The local c++ code has superseded it.  However, the
leading/trailing whitespace on the mode is an issue.  And the call to validate().  Those are **FIXED**

---

**56. `HashProfile::get_for_timestamp()` reads an uninitialized `struct tm`.**
Reported as MEDIUM/LOW by ~2 reviewers. `lib/src/HashProfile.cpp:127`: `struct tm tm_buf;` is used at `:128-131`
without initialization (`tm_buf.tm_year` read at `:131`). Benign today because both platform `gmtime`
implementations fill the whole struct, but inconsistent with `Timestamp.cpp:44`/`:161`, which use `struct tm tm =
{};`, and a latent uninitialized read for any alternate implementation. Sanitizers/analyzers will flag it. Fix:
`struct tm tm_buf = {};`.

**FIXED**

---

**57. `WindowsPlatform`: Winsock refcount leak and a daemonize marker failure mode.**
Reported as LOW/MEDIUM by ~2 reviewers. (a) `WindowsPlatform.cpp:191-197`: `WSAStartup()` is called on every
`resolve_dns()` and `WSACleanup()` is never called, so the Winsock reference count rises by one per lookup -- an
unbounded resource-count leak that would also mask a genuine init failure. The comment calls this deliberate. (b)
`WindowsPlatform.cpp:246-250`: `GetEnvironmentVariableA("DQVN_DAEMONIZED", marker, sizeof(marker))` returns the
*required* size, not the copied length, and leaves the buffer undefined when too small; if the variable is longer
than 15 characters the check fails and the process spawns a detached copy of itself, which fails the check and
spawns another -- an unbounded chain of daemon processes. Also `WindowsPlatform.cpp:77-90` `strptime()` uses
`std::get_time`, a documented approximation of POSIX `strptime` (accepts month 13, supports fewer conversions,
returns `input.size()` when `tellg()` yields -1); since the contract is asserted to be POSIX behaviour for
cross-platform QSO timestamp hashing, the same QSO text can parse differently on Windows. (c)
`LinuxPlatform.cpp:25-28`/`MacOSPlatform.cpp:26-29`: `XDG_CONFIG_HOME` is correctly ignored when empty but `HOME`
is only checked for NULL, so `HOME=""` yields a *relative* config directory; the node then reads/writes its config
and private key PEM relative to the CWD, and because `daemonize()` chdirs to "/" the daemon writes to
`/.config/dqvn` while the pre-fork process read from the start directory -- the identity written before and after
the fork can diverge.

---

**58. `PosixPlatform`: unchecked `dup2`/`close`, list leaks on the throw path, and `umask(0)`.**
Reported as LOW/MEDIUM by ~3 reviewers. `lib/src/PosixPlatform.cpp:237-241`: the three `dup2()` calls and the
`close()` calls are unchecked, contrary to the project's convention; a failed `dup2` leaves the daemon with
closed/reused standard streams. The `/dev/null` open failure path at `:233-236` throws *after* the fd-closing loop
at `:227-228` already closed fds 0-2, so the diagnostic goes to a closed stream. `:101-127` (`interface_addresses`)
and `:160-178`: `freeifaddrs(list)`/`freeaddrinfo(list)` are reached only on the normal path, so a `std::bad_alloc`
from `addresses.push_back` leaks the OS-allocated list; same shape in `WindowsPlatform.cpp:120-171`. `:217`:
`umask(0)` is never restored and no daemon write path passes a mode (see #10).

---

**59. `PublicIpAddress`: over-broad IPv6 prefix and an unbounded ipify fetch.**
Reported as LOW/MEDIUM by ~2 reviewers. (a) `lib/src/PublicIpAddress.cpp:70`: `"3ff0::/12"` is labelled the IPv6
documentation range, but the IANA documentation prefix is `3fff::/20`; `/12` is 16x broader and also covers
globally routable space inside `2000::/3`, so legitimate public IPv6 addresses are misclassified as non-public and
dropped by `public_addresses_from`, forcing an unnecessary ipify v4 lookup. (b) `:319` (with `:251/:268`):
`fetch_public_ipv4()` never calls `expires_after` on its `beast::tcp_stream`, so `resolver.resolve`, `connect` and
`http::read` can block forever; each timed-out lookup permanently leaks a thread and a socket fd rather than the
transient leak the comment implies. Note: a related earlier report of an `http_get_plain` 8 MB body-limit/redirect
issue was **retracted** by a later reviewer as hallucinated -- no such function exists in this tree.

**FIXED**

---

## LOW

**60. `ClientCache::client_info_ref()` violates its own contract (currently dead code).**
`lib/src/ClientCache.cpp:278-285` returns `clients_[network][id]` -- `operator[]` on both maps *inserts* an empty
`ClientInfo` for an unknown id, contradicting the comment. Private and unused today, but a lookup would create a
bogus empty-id entry that `save()` serializes and `add()` refuses to correct.

---

**61. `ProtocolErrors::protocol_error_message()` returns an empty string for an unknown code.**
`lib/src/ProtocolErrors.cpp:73-76`: `what()` becomes `"[7] : detail"` -- no canonical text, so a wire error cannot
be reconstructed from the local code alone. The map currently covers all `ERR_*` in the header.

---

**62. Missing `.PHONY` declarations.**
Reported by ~2 reviewers. `makefiles/rules.mk:7,8,14,130,151,168` (`all`, `default`, `prep`, `libs`, `exes`,
`objs`; `default` also defined at `makefiles/start.mk:8`) and `node/Makefile:11,13`, `node/src/Makefile:42,46`,
`Makefile:14,16` (`run`, `stop`, `run-node`, `stop-node`) omit `.PHONY`. A file or directory with one of these
names makes the target a no-op; `objs`/`libs`/`run` are plausible directory names. Verified with a synthetic
makefile: a file named `all` makes make report `'all' is up to date` and skip the entire build.

---

**63. `OUTDIR` is a prerequisite with no rule; `depend`/`objs`/`libs`/`exes` fail on a fresh tree.**
Reported by ~2 reviewers. `makefiles/rules.mk:214`: `depend: $(OUTDIR) ...` names `$(OUTDIR)` but no rule creates
it (only the `outdirs` step mkdirs it, reached only from `all`/`prep`). Verified: `make depend` on a tree without
the directory prints `No rule to make target 'out/<build>-<os>'`. There is no order-only prerequisite to fix it for
`-j` either. Also `:216-224`: `depend` appends `g++ -M` output and ignores its exit status, so a failed
preprocessing run silently omits that unit's header list from `out/.../depend` -- later edits to those headers no
longer force a recompile.

---

**64. "BUILD not set" guard exists only in `outdirs`.**
`makefiles/rules.mk:36-40`. `test`/`objs`/`depend`/`libs`/`exes` do not depend on it, so `make BUILD= libs` uses
`OUTDIR=out/-linux` and fails later with a confusing compiler/linker error. Also `makefiles/os.sh` yields "unknown"
for an unrecognized `uname -s`, after which `start.mk:17` includes a nonexistent `makefiles/unknown.mk`, producing
a confusing include error.

---

**65. `wsl` (win64) build cannot link.**
Reported as MEDIUM by ~2 reviewers. (a) `makefiles/rules.mk:87-110` with `client/src/Makefile:33,39`,
`node/src/Makefile:31,37`, `lib/tests/Makefile:14-15`, `node/tests/Makefile:11,36`: `EXES`/`TESTEXES` carry the
platform suffix (`dqvn-node$E`) so the target is `dqvn-node.exe`, but the per-target variables are named without it
(`dqvn-node_OBJS`) and the component rule is written `dqvn-node: $(dqvn-node_OBJS)` (not `dqvn-node$E:`). On wsl
`$($@_OBJS)` is undefined so the link has no objects, the empty `$(strip $($@_CXXFILES))` makes the C branch take
`$(CC)` for a C++ program, and `$($(t)_LDPATH)` is undefined. Linux/macOS are unaffected (`$E` empty). (b)
`makefiles/libdqvn_config.mk:6-8` and `libdqvn_crypto.mk:6-8`: only `_linux`/`_macos` variants are defined, so on
wsl the Config and crypto archives are omitted from the `libdqvn` link -- unresolved symbols in the DLL. A `_wsl`
entry mirroring `_linux` is all that is missing.

**OUTDATED/FIXED**

---

**66. `makefiles/lib/*.mk` run `pkgconf` with no error check.**
`nl_json.mk:8-9`, `crypto.mk:9-10`, `argon2.mk:8-9`, `cppunit.mk:8-9`: a missing `pkgconf`/package silently yields
empty flags and a much later link error. Related: the Linux CI install step
(`.github/workflows/buildAction.yml:37`) does not install `pkgconf`/`pkg-config` although the build shells out to
it (the macOS step at `:41` and the dev Dockerfile do).

---

**67. Shell script defects.**
Reported by ~2 reviewers. (a) `decode.sh:1` is `#/bin/sh` (missing `!`) -- not a valid shebang, `execve` fails with
ENOEXEC; shellcheck SC1113. `$INPUT` is unquoted at `:6`/`:9` (SC2086) so whitespace/glob characters are mangled;
backticks (SC2006); `INPUT=$(cat /dev/stdin)` strips trailing newlines. (b) `docker-shell.sh:3,5`: `docker ps |
grep dqvn-claude-agent` matches by substring and can yield several ids or none; `$CONTAINER` is unquoted (SC2086);
with no match the command becomes `docker exec -it -u root /bin/bash`; no `set -e` or `docker ps` failure check.
(c) `docker-claude-agent.sh:7,19,20` contains hardcoded live API credentials (OpenRouter `sk-or-v1-ea4f...`,
DeepSeek `sk-f601...`). The file is untracked and excluded by the *parent* `/home/claude/.gitignore`, so it is not
in git history, but the repo's own `.gitignore` does not cover it -- moving or copying it into the tree would
commit the secrets.

---

**68. CI workflows do not gate pull requests.**
`.github/workflows/check_whitespace.yml:4` and `check_crlf.yml:4` use `on: push` only, unlike `buildAction.yml`
(`push` + `pull_request`), so the whitespace/CRLF checks do not run on PRs.

---

**69. Test suite: non-hermetic, tautological, and timing-dependent assertions.**
Reported by ~2 reviewers. (a) `client/tests/test_client.cpp` `SubmissionSuite` (`:641`,`:695`,`:756`) and
`ConfigSubmissionSuite` (`:981+`) run the client with the developer's *real* config home (no `XDG_CONFIG_HOME`
isolation) and assert against the shipped default network's bucket geometry/salt (`check_submission_shape`
hard-codes 3 variants; the golden `matchHash`/`keypart`/`signature` at `:774-782` are tied to the default 2026
salt). Any local config with a different active network/salt/buckets makes them fail spuriously, and the first run
creates `~/.config/dqvn/config.jsonc` as a side effect. Only `IdentitySuite`/`DiscoverySuite` isolate the home. (b)
`client/tests/test_client.cpp:79-179`: `run_command()` calls `::fork()` at `:93` while a `std::thread` started at
`:1290` is live; if that thread held a libc lock at fork the child can deadlock. `::waitpid(pid, &status, 0)` at
`:174` ignores its return value, so an EINTR leaves `status` unread and `result.exit_code` at -1. (c)
`node/tests/test_node_discovery.cpp:82-84`: the first assert's timeout was doubled to 6000 ms because the test
"fails intermittently in CI on linux-arm64"; the delay comes from startup public-IP/ipify + DNS work not bounded by
the test. The second assert is `wait_for_output("irc peer client", 8000) || wait_for_output("irc peer discovery
disabled", 8000)` -- mutually exclusive outcomes -- so it is satisfied whichever path runs and cannot detect a
regression in either. (d) `test_node_discovery.cpp:64`/`:213`, `test_node_client_cache.cpp:103`: assertions on the
*absence* of output within a short window pass for the wrong reason on a slow host. (e)
`node/tests/test_node_common.cpp:480-497` (`pick_test_port`): seeded with `std::srand(std::time(nullptr))` and
`rand() % kTotal` with no availability check; two test processes started in the same second select the same port.
`pick_free_port()` uses the kernel correctly, so the helpers are inconsistent. (f) Fixed sleeps as synchronization:
`node/tests/test_node_peer.cpp:87,110,132,155,204,268,367,393,483`, `test_node_tcp.cpp:798`,
`test_node_capacity.cpp:505`, `test_node_common.cpp:716`, and the `test_connection_manager_*.cpp` "give the server
thread a moment to start" -- classic CI flakiness sources. (g) Tautologies: `lib/tests/test_peer_cache.cpp:726`
(`peer.address.is_v4() || peer.address.is_v6()` cannot fail); `:1303` (the `!fs::exists(path)` disjunct makes a
wrongly removed cache file pass); `lib/tests/test_suite_main.cpp:56` (`CPPUNIT_ASSERT(true)`);
`client/tests/test_client.cpp:886` (`r.exit_code != 0` accepts any non-zero, cannot distinguish the intended
failure from a crash). (h) `lib/tests/Makefile:14` + `adif-strptime-probe.cpp:19`: registered as a TESTEXE so `make
test` runs it, but it asserts nothing and always exits 0 -- so `make test` cannot fail on the macOS `strptime` case
it documents. (i) `node/tests/test_node_common.cpp:28`/`client/tests/test_client.cpp:90`: when the first `pipe()`
succeeds and the second fails, the first pair of descriptors is leaked. (j) Network-dependent either-outcome tests:
`test_peer_cache.cpp:710`, `test_platform_public_ip.cpp:730-746`. Coverage gap noted:
`test_config.cpp`/`test_peer_cache.cpp` call `save_subscribe`/`save_identity` only once on a fresh file and would
not have caught the #11 comment-overwrite bug.

---

## Process / environment issues in the transcript (not code defects)

- **Context limit and budget.** The session hit `API Error: 400 ... maximum context length is 1048576 tokens`
  several times during final report generation (several findings were truncated mid-sentence and never reached the
  transcript), and `/compact` failed with `API Error: 403 Budget limit exceeded (daily limit). $6.74 of $4.00
  used`.
- **Stale artifacts.** `makefiles.patch`, `makefiles/rules.mk.orig` and `makefiles/macos.mk.orig` are stale
  untracked leftovers. Verified not a half-applied patch (`git apply --check -R makefiles.patch` succeeds and
  forward `git apply --check` fails on all five files), so the tree is content-consistent; only 2 of the 5 touched
  files have `.orig` backups. No functional impact.


---

2026-10-20, after fixing #5:

  - queue_line() still performs no CR/LF check, so the CTCP replies at :769/:772/:622 and quit()'s reason can inject a \r
    (bug #51). 
  - Completion handlers still capture raw this, so the documented "destroy only while the io_context is not running
    handlers" contract is unenforced (bug #37). My change improves this — WriteQueue's handler captures only the queue,
    never this — but the timers are unchanged.


---

2026-11-01, after fixing #11:

  - `lib/src/config/Config.cpp`: the literal-substring search in `save_subscribe()` and `save_identity()` is replaced
    by a comment- and string-aware JSONC scanner (`skip_space_and_comments`, `scan_string`, `scan_value`,
    `parse_object`, `find_top_level_member`, `find_member_in_parent`).  A key is now matched only when it is a real
    key in the intended object: the shipped default's `// e.g.: "subscribe": [...]` comment is never matched, a key
    spelled `"subscribe" : null` is still found, and a key name appearing inside a string value is ignored.  The
    brace scanners no longer underflow on an unbalanced file: a missing closing brace makes the scan fail and the
    save throw rather than compute `close_brace = i - 1`.
  - Every save verifies its edit: the edited text must still parse as JSONC and must hold the value the setter set,
    or the save throws and the operator's file is left untouched.  This also rejects an edit that would leave a
    duplicate key.  Repeated `save_subscribe()` calls are now idempotent and land on the real key each time.
  - A key absent from its parent object is inserted into that object instead of being silently skipped.  This was the
    second half of #11: a minimal hand-written config with no `"node"` object made `save_identity()` a silent no-op,
    so `dqvn-node.cpp:448` minted a new Ed25519 identity on every start.  A configuration whose parent object cannot
    be patched textually falls back to a full `save()`: comments are lost, but the value -- and for an identity, the
    peer's TOFU continuity -- is persisted.  The fallback is quiet by design; the client calls it after `Log::init()`
    has pointed the console sink at stdout, where the command's JSON result goes.
  - Tests: 12 added to `lib/tests/test_config.cpp` covering the reproduction from the report (two `save_subscribe()`
    calls on the shipped default), unusual key spacing and block comments, key insertion into an object that lacks
    it, insertion after a trailing comment, the no-parent-object fallback for both savers, non-ASCII bytes in
    comments (the editors work in byte offsets), duplicate-key detection, and the unbalanced-file throw.  Each
    failure path asserts the file is unchanged.  Verified against the pre-fix code: 8 of the 12 fail there -- the
    repeated-run reproduction, the spacing/block-comment cases, key insertion, the commented-out key in
    `save_identity()`, both no-parent-object fallbacks, and the duplicate-key case.  The 4 that pass on the old code
    are the cases it happened to get right (non-ASCII byte offsets, the unbalanced-file throw from the constructor,
    insertion into an existing parent object, and insertion after a trailing comment).  No test asserts that a
    comment is preserved on the full-save fallback path: that path deliberately drops comments, and a comment has no
    value to the identity.  The trailing-comma offset arithmetic in `insert_member()` is defensive -- nlohmann's
    parser rejects a trailing comma before a closing brace, so no file reaching the code carries one.
