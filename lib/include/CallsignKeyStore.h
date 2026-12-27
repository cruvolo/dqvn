// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CALLSIGNKEYSTORE_H
#define DQVN_CALLSIGNKEYSTORE_H

#include "crypto/KeyPair.h"

#include <memory>
#include <optional>
#include <string>

namespace dqvn
{
    // The client's store of callsign signing keys: one private key per
    // callsign, each held as a PKCS#8 PEM file named for the callsign, in the
    // directory the client's configuration names by client.callsignKeyDir
    // (by default "callsignKeys" in the platform configuration directory, so
    // ~/.config/dqvn/callsignKeys on Linux).
    //
    // A callsign signing key is the key a station signs its QSO submissions
    // with.  Qso::create_submissions() signs each submission under the key the
    // client holds for its own callsign, the submission names that key by its
    // wire fingerprint, and the key itself is published separately in a
    // callsignSigningKey_v1 message (protocol.md, "Callsign signing key
    // distribution").  One callsign must keep one key: the network learns the
    // binding by fingerprint, and a second key for the same callsign would sign
    // submissions the other station cannot check against the key it already
    // learned for that callsign.  So the store's contract is "the key from
    // before, or a new one generated once and kept" -- never a fresh key for a
    // callsign that already has one.
    //
    // A key is held as its algorithm's PEM and is handed out as the abstract
    // crypto::KeyPair, so the store names no concrete key type: what a callsign
    // key is (an Ed25519 key today, per crypto::kIdentityAlgorithm) is the
    // crypto layer's to decide, and a caller that needs the algorithm asks the
    // key for it.  A file that holds a key of another algorithm is refused
    // rather than handed out, because a submission signed with it could not be
    // verified by any node.
    //
    // The file name is the callsign with every '/' replaced by '_', plus the
    // ".pem" of the form it holds: "W1AW/3" is the file "W1AW_3.pem".  A
    // callsign carries '/' as a prefix or suffix separator, which no path
    // component can hold, and a normalized callsign holds nothing but A-Z, 0-9,
    // '/' and '-' (see dqvn::normalize_callsign()), so no other character needs
    // a substitution and the transform cannot collide with another callsign:
    // neither '_' nor '.' is a character a normalized callsign can contain.
    // The callsign is normalized before it is transformed, so every spelling of
    // one callsign -- "W1AW/3", "w1aw/3", " W1AW/3 " -- is the one key held for
    // it.
    //
    // Keys are private material, so both the directory and the files in it are
    // owner-only: the directory is created 0700 through
    // Platform::create_private_directory() and each key file 0600 through
    // Platform::write_file_atomic().  A key file found readable by others is
    // tightened when it is loaded, the way Config tightens a configuration
    // holding a private key.
    class CallsignKeyStore
    {
    public:
        // The callsign key directory a default configuration uses: "callsignKeys"
        // inside the platform configuration directory (Platform::config_directory()),
        // which is the "%%CONFIGDIR%%/callsignKeys" the shipped
        // config-default.jsonc carries.  Throws std::runtime_error when the
        // platform cannot determine a configuration directory.
        static std::string default_directory();

        // A store rooted at `dir`, which is created when the first key is
        // written (a store that is only read does not create it).  An empty
        // `dir` is a std::invalid_argument: it would put keys in the working
        // directory, which is never what a caller means.
        explicit CallsignKeyStore(const std::string& dir = default_directory());

        // The directory this store keeps its keys in.
        const std::string& directory() const;

        // The name of `callsign`'s key file in the store directory: the
        // normalized callsign with each '/' replaced by '_', and the ".pem"
        // extension.  Throws std::invalid_argument when `callsign` holds no
        // callsign character at all (an empty argument, or punctuation only),
        // since there is no name such a callsign could be stored under, or
        // when the normalized callsign is longer than kMaxCallsignLength.
        static std::string key_file_name(const std::string& callsign);

        // The full path of `callsign`'s key file.  Throws as key_file_name()
        // does.
        std::string key_path(const std::string& callsign) const;

        // True when the store holds a key for `callsign`.  False when the
        // directory does not exist, and false for a callsign that cannot be
        // named -- this is the "is there one" question, which has an answer
        // even for a callsign nothing could be stored under.  A file that
        // exists but cannot be read or parsed is still held, and the load that
        // would fail on it is find()'s to report.
        bool has(const std::string& callsign) const;

        // The key held for `callsign`, or nullptr when the store holds none (a
        // null std::shared_ptr is this store's "no key", the same as
        // KeyCache::get()).  Throws std::runtime_error when a key file exists
        // but cannot be read, is not a PEM, is not a private key, or holds a
        // key of an algorithm that is not an identity algorithm: a file at a
        // key's path that is not the key is a state the operator has to know
        // about, not a missing key to replace with a fresh one, which would
        // silently abandon the key already published for that callsign.
        //
        // A key file that is not owner-only is tightened here, with a warning,
        // before its contents are used.
        //
        // The key is shared and const because a caller signs with it
        // (KeyPair::sign() is const) and never modifies it: the store's keys
        // are immutable once written.
        std::shared_ptr<const crypto::KeyPair> find(const std::string& callsign) const;

        // The key to sign as `callsign` with: the one already stored, or, when
        // the store holds none, a fresh key generated, written to the store and
        // returned.  This is the "same key as before, or a new one" rule of the
        // class comment, and the one call the client makes: a station that has
        // never signed as this callsign gets a key, and one that has keeps it.
        // Never null: a failure to generate or write throws.
        //
        // The key directory and the key file are created owner-only (0700 and
        // 0600).  Throws as find() does for a key file already there that
        // cannot be used, and std::invalid_argument for a callsign that cannot
        // be named.
        std::shared_ptr<const crypto::KeyPair> key_for_callsign(const std::string& callsign) const;

        // The public key PEM for the stored callsign key whose wire fingerprint
        // is `fingerprint`, or nullopt when this store holds no such key.  Only
        // public material is returned; used to answer keyReq_v1 (T57a3).
        std::optional<std::string> find_public_pem_by_fingerprint(
            const std::string& fingerprint) const;

    private:
        std::string dir_;
    };
}

#endif // DQVN_CALLSIGNKEYSTORE_H
