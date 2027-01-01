// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CALLSIGNPUBKEYSTORE_H
#define DQVN_CALLSIGNPUBKEYSTORE_H

#include "LruMap.h"

#include <cstddef>
#include <functional>
#include <optional>
#include <string>

namespace dqvn
{
    // The node's store of callsign signing keys: a key's fingerprint maps to the
    // public-key PEM published under it.  It is held in memory, bounded, and kept
    // on disk as one PEM file per fingerprint, in directories nested under
    // "node-callsignPubKeys" in the platform configuration directory (so
    // ~/.config/dqvn/node-callsignPubKeys on Linux), four levels deep and named
    // by the fingerprint's leading bits.
    //
    // A callsign signing key is not an identity key: it is the key a station
    // signs its QSO submissions with, and a qsoSubmission_v1 names it only by its
    // wire fingerprint (protocol.md, "QSO Submission").  The key itself travels
    // separately, in a callsignSigningKey_v1 broadcast the client sends before
    // each batch of submissions, and this is the node's store of those keys.  Its
    // consumer is the submission path: validate_qso_submission_payload() takes a
    // key_known predicate for the one check only the receiver can make (that the
    // key named by the fingerprint has been published), and key_known_predicate()
    // is that predicate over this store (DQ8).
    //
    // The memory side is a dqvn::LruMap keyed by the wire fingerprint, its bound
    // set by the node.callsignPubKeyCacheSize configuration option.  The bound is
    // what keeps a peer that presents unbounded distinct keys from growing the
    // node's memory without limit; an evicted entry is not lost, because the disk
    // is the store and the memory is only a cache over it.  A successful lookup
    // promotes its entry, so the entries that survive a bound are the ones the
    // node is actually using.
    //
    // The disk side is one file per key, named for the fingerprint it holds:
    // "<fingerprint>.pem", where the fingerprint is the URL-safe base64 of the
    // key's 32-byte SHA-256 digest (crypto::KeyPair::fingerprint_wire(), the form
    // a wire publicKeyFingerprint carries).  That encoding is what makes the name
    // usable as a path component: its alphabet is A-Z, a-z, 0-9, '-' and '_', so
    // it holds no separator, no '.', and nothing a file name cannot hold.  The
    // name is the fingerprint itself rather than a re-encoding of it, so the value
    // a message names is the value that names the file, with no lookup table in
    // between.  Both the shape and the spelling are required: the value must be
    // that alphabet and the canonical form of it, because the base64 decoder also
    // accepts the standard alphabet ('+' and '/'), padding and whitespace, and a
    // value accepted in one of those spellings would name a file of its own -- and
    // a '/' in it a file in another directory.  A value that is not a fingerprint
    // is refused rather than transformed, since it has no file it could be stored
    // in.
    //
    // Key files are not kept in one flat directory, because a public network's
    // keys are numbered in the millions and a directory that large is slow to
    // read, slow to back up, and hard on some filesystems.  Each file is four
    // directories deep instead, one hexadecimal digit of the fingerprint per
    // level: the top 16 bits of the digest, most significant nibble first, so a
    // digest whose first two bytes are 0xa1 0xb2 puts the file at
    // "a/1/b/2/<fingerprint>.pem" under the store directory.  Sixteen entries
    // share the deepest directory and at most sixteen subdirectories share each
    // one above it, so a lookup is four directory steps whatever the store holds,
    // and a subtree is a unit an operator can move, back up or delete on its own.
    // The nesting is derived from the fingerprint alone, so it costs no index and
    // no state: anyone holding a key file can recompute where it belongs from the
    // key inside it.  The level names come from the fingerprint's leading 16
    // bits, but the file is named for the whole fingerprint, so the naming is
    // unambiguous within a directory and each file is still identified by the one
    // value a message names.
    //
    // A key is validated on insert, which is the DQ8 check as it applies to this
    // message type: the PEM must parse as a public key, its algorithm must be an
    // identity algorithm (crypto::kIdentityAlgorithm; the algorithm-agnostic
    // loader also accepts RSA, and an RSA key is an LoTW certificate and never a
    // callsign signing key), and the fingerprint computed from the loaded key
    // must equal the fingerprint it is being stored under.  A key that fails any
    // of those is not stored, in memory or on disk, and the failure is reported
    // to the caller.  The PEM written to disk is the key re-rendered by
    // crypto::KeyPair::public_key_pem(), so the store holds libcrypto's rendering
    // rather than an arbitrary spelling a peer sent; the rendering preserves the
    // loaded point encoding (compressed or uncompressed), while the normalized
    // fingerprint keys both forms of the same key to one entry and one file.  The
    // directories the file belongs in are created with it.
    //
    // A lookup that misses in memory reads the file, and loads it through the same
    // checks.  A file that cannot be read, or that holds something other than the
    // key its name claims, is reported in the log and treated as absent -- a
    // lookup driven by network input must not throw, and the file is left where it
    // is for the operator to look at.  (The fingerprint check on load is also what
    // makes the store safe on a case-insensitive filesystem: two fingerprints that
    // differ only in the case of a base64 letter name the same file there, and the
    // key found in it is held to the fingerprint the caller asked for.)
    //
    // The store is not thread-safe, and every method must run on the thread that
    // owns it: the node's io_context thread, which constructs it and is the thread
    // its message handlers run on (see dqvn::node::NodeState on the same contract).
    //
    // The keys are public material -- they travel in the clear on the network by
    // design -- so the directory is created with the ordinary 0755
    // (Platform::create_directories()), not the owner-only mode a private key
    // directory gets, and each key file is made readable by others (0644 through
    // Platform::make_file_public(); read for Everyone on Windows), which is what
    // the hash store's bucket files carry.  A key file that is not readable by
    // others when it is loaded is widened then, the way the client's private-key
    // store tightens a key file it finds readable by others: the store's own
    // policy is what its files carry, and only a file that has just been parsed
    // as a public key is ever widened.  The write itself is
    // Platform::write_file_atomic(), so a reader sees either the complete old key
    // or the complete new one; the file is created owner-only by that call and
    // widened immediately after.
    //
    // Nothing here bounds how many keys a node may store on disk; how long a key
    // is kept and what an operator may evict are part of the deletion policy of
    // docs/hash-storage.md 16.5, which lands with M8/M14.  Until then a peer that
    // presents unbounded distinct keys grows the store's directory, bounded only
    // by the node's rate limits (DQ9).
    class CallsignPubKeyStore
    {
    public:
        // The number of keys held in memory when a caller names none, which is
        // also the value node.callsignPubKeyCacheSize takes in the shipped
        // config-default.jsonc; a test pins the two together.  An entry is the
        // fingerprint, the PEM and the map overhead, on the order of 300 bytes,
        // so the default bound is a few tens of kilobytes of memory.
        static constexpr std::size_t kDefaultCapacity = 128;

        // The store directory a default configuration uses: "node-callsignPubKeys"
        // inside the platform configuration directory
        // (Platform::config_directory(), so ~/.config/dqvn on Linux).  Throws
        // std::runtime_error when the platform cannot determine a configuration
        // directory.
        static std::string default_directory();

        // A store rooted at `dir`, holding at most `capacity` keys in memory.  An
        // empty `dir` is a std::invalid_argument: it would put keys in the working
        // directory, which is never what a caller means.  A `capacity` of 0 is
        // valid and holds nothing in memory, which leaves every lookup to the
        // files; the store then works, only more slowly.
        explicit CallsignPubKeyStore(const std::string& dir = default_directory(),
                                     std::size_t capacity = kDefaultCapacity);

        // The directory this store keeps its keys in.
        const std::string& directory() const;

        // Keys held in memory now, which is never more than capacity().
        std::size_t size() const;

        // The in-memory bound.
        std::size_t capacity() const;

        // Change the in-memory bound.  Lowering it evicts the least recently used
        // entries at once; the keys themselves stay on disk, so nothing is lost.
        void set_capacity(std::size_t capacity);

        // The name of `fingerprint`'s key file in the store: the whole
        // fingerprint with the ".pem" extension of the form it holds.  Throws
        // std::invalid_argument when `fingerprint` is not the URL-safe base64 of
        // a 32-byte digest, since there is no name such a value could be stored
        // under (and a name built from it could escape the store directory).
        static std::string key_file_name(const std::string& fingerprint);

        // The path of `fingerprint`'s key file relative to the store directory:
        // the four directories the fingerprint's top 16 bits name, one
        // hexadecimal digit each and most significant first, then the file
        // named for the whole fingerprint.  A digest whose first two bytes are
        // 0xa1 0xb2 gives "a/1/b/2/<fingerprint>.pem".  Throws as
        // key_file_name() does.
        static std::string key_relative_path(const std::string& fingerprint);

        // The full path of `fingerprint`'s key file: directory() with the
        // relative path above under it.  Throws as key_file_name() does.
        std::string key_path(const std::string& fingerprint) const;

        // The public-key PEM held for `fingerprint`, or an empty optional when the
        // store holds no key for it.  An empty optional is also the answer for a
        // value that is not a fingerprint, for a file that cannot be read or
        // parsed, and for a file whose key is not the one its name claims; each of
        // those but the first is logged.  A hit in memory is returned as it is
        // held; a miss reads the file, and the PEM read is what is cached and
        // returned.
        std::optional<std::string> find(const std::string& fingerprint);

        // True when find() would return a PEM for `fingerprint`, which is the
        // question a caller that does not need the key itself is asking.  The
        // same disk read and parse as find() happens underneath, so a file that
        // cannot be used is an unknown key here too.
        bool has(const std::string& fingerprint);

        // The `key_known` predicate validate_qso_submission_payload() takes: true
        // when this store can produce the key for the fingerprint, from memory or
        // from a file.  The predicate holds a pointer to this store, so the store
        // must outlive it and must not be moved.
        std::function<bool(const std::string& fingerprint)> key_known_predicate();

        // Store `public_key_pem` under `fingerprint`, after the DQ8 checks of the
        // class comment.  Returns true when the store did not already hold the key
        // (neither in memory nor on disk) and it was stored, false when the key was
        // already known and nothing had to be done -- a client publishes its key
        // before every batch, so the same key arrives repeatedly, which is not a
        // failure.
        //
        // Throws ProtocolException(ERR_PAYLOAD_INVALID, ...) naming the failure
        // when the key fails the DQ8 checks: the PEM does not parse as a public
        // key, its algorithm is not an identity algorithm, or its fingerprint does
        // not match `fingerprint` (which must itself be a fingerprint).  Nothing is
        // stored in that case, in memory or on disk; the rejection is the peer's
        // message being wrong, which the caller answers as it would any other
        // payload error.
        //
        // Throws std::runtime_error when the key is valid but cannot be persisted:
        // the directory cannot be created, or the file cannot be written.  That is
        // an internal failure rather than the peer's, and the key is not held in
        // memory either -- the caller is told that the store did not take it, which
        // is the honest report, since a key accepted only in memory would be lost
        // at the next restart and a submission naming it would then be refused.
        bool add(const std::string& fingerprint, const std::string& public_key_pem);

        // Remove a stored callsign key from memory and disk, used when a key
        // obtained from a response fails validation (T57a3).  Returns true
        // when a key was removed from memory or disk.
        bool erase(const std::string& fingerprint);

        // Callback invoked with a fingerprint when a key the store did not already
        // hold is stored (the case add() returns true for).  This is the change
        // notification a consumer waiting for a key needs: a node that has queued a
        // submission naming an unknown fingerprint is told here that the key has
        // arrived, so it can validate the submission and continue (T44).  It is not
        // called for a key that was already held -- on the wire or on disk -- since
        // nothing can be waiting for a key the store could already produce, and it
        // is not called for a lookup that reads a key from a file.
        //
        // The callback runs inside add(), after the key is in memory and on disk,
        // so a consumer that reacts by looking the key up finds it.  Whatever it
        // throws is logged and contained: the key is stored, and a fault in the
        // consumer must not be reported to the peer as a rejection.
        using KeyAddedCallback = std::function<void(const std::string& fingerprint)>;
        void set_key_added_callback(KeyAddedCallback cb);

    private:
        std::string dir_;

        // fingerprint -> public-key PEM, most recently used first.
        LruMap<std::string, std::string> cache_;

        // The consumer's change notification (see set_key_added_callback).  Empty
        // until one is set, and there is at most one consumer.
        KeyAddedCallback on_key_added_;
    };
}

#endif // DQVN_CALLSIGNPUBKEYSTORE_H
