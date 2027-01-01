// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "CallsignPubKeyStore.h"

#include "Base64.h"
#include "Log.h"
#include "Platform.h"
#include "ProtocolErrors.h"
#include "Util.h"
#include "crypto/KeyPair.h"

#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

using dqvn::Log;

namespace dqvn
{
    namespace
    {
        // The name of the default store directory inside the platform
        // configuration directory.  Nothing configures this path yet, so this
        // constant is its only definition.
        constexpr const char* kDefaultDirectoryName = "node-callsignPubKeys";

        // The extension of a key file.  The file holds a PEM, and saying so in
        // the name keeps a key recognisable when an operator copies one between
        // hosts.
        constexpr const char* kKeyFileExtension = ".pem";

        // "" when `fingerprint` is a value a key can be stored under: the
        // URL-safe base64 (RFC 4648 section 5, no padding) of a 32-byte digest,
        // which is the form crypto::KeyPair::fingerprint_wire() emits and a wire
        // publicKeyFingerprint field carries.  Otherwise a detail saying why not,
        // for a log line or a rejection.
        //
        // That alphabet -- A-Z, a-z, 0-9, '-' and '_' -- is what makes the value
        // usable as a path component: it holds no separator, no '.', and no
        // character Windows refuses in a name, so the file name built from it
        // stays inside the store directory whatever a peer sends.  The spelling
        // is required to be the canonical one for the same reason:
        // Base64::decode() also accepts the standard alphabet ('+' and '/'),
        // padding, and whitespace, and a value holding a '/' would name a file
        // in another directory (or, with the right '.'s around it, outside the
        // store), while a padded value would name a second file for a key that
        // already has one.
        //
        // The detail never echoes the value: it is untrusted text from a peer,
        // and this text reaches both the log and an error_v1 on the wire (where
        // it has to be valid UTF-8 and must not be able to carry control bytes
        // into an operator's terminal).
        std::string
        fingerprint_shape_detail(const std::string& fingerprint)
        {
            if (fingerprint.empty())
                return "the key fingerprint is empty";

            std::vector<uint8_t> bytes;
            try {
                bytes = crypto::KeyPair::fingerprint_bytes_from_wire(fingerprint);
            } catch (const std::exception& e) {
                return std::string("the key fingerprint is not the URL-safe base64 of a "
                                   "32-byte digest: ") + e.what();
            }

            if (Base64::encode_urlsafe(bytes) != fingerprint) {
                return "the key fingerprint is not the canonical URL-safe base64 of a "
                       "32-byte digest (43 characters, no padding, and no character "
                       "outside A-Z a-z 0-9 - _)";
            }
            return "";
        }

        // The four hexadecimal digits that name the directories a key file is
        // nested under: the top 16 bits of the fingerprint's digest, most
        // significant nibble first, so a digest beginning 0xa1, 0xb2 gives
        // "a1b2" and a file under "a/1/b/2".  Lowercase, as every hexadecimal
        // rendering in this codebase is.  `fingerprint` must already have passed
        // fingerprint_shape_detail(), which is what makes the decode here
        // succeed; the digest is 32 bytes by that check, so there are always four
        // digits and the shift below never reads past the end.
        std::string
        fingerprint_nesting_hex(const std::string& fingerprint)
        {
            const std::vector<uint8_t> bytes =
                crypto::KeyPair::fingerprint_bytes_from_wire(fingerprint);
            static const char kHexDigits[] = "0123456789abcdef";

            std::string hex;
            hex.reserve(4);
            for (std::size_t i = 0; i < 2; ++i) {
                hex += kHexDigits[(bytes[i] >> 4) & 0x0f];
                hex += kHexDigits[bytes[i] & 0x0f];
            }
            return hex;
        }

        // Throw std::invalid_argument when `fingerprint` is not a fingerprint a
        // key can be stored under, naming why.  This is the one place that check
        // is applied on the path-building side, so the file name and the
        // directories above it are held to the same rule.
        void
        require_fingerprint(const std::string& fingerprint)
        {
            const std::string detail = fingerprint_shape_detail(fingerprint);
            if (!detail.empty()) {
                throw std::invalid_argument("CallsignPubKeyStore: " + detail
                                            + ", so there is no name to store a key under");
            }
        }

        // The key `pem` holds, when it is a callsign signing key whose computed
        // fingerprint is `fingerprint`.  That is the DQ8 check as it applies to
        // this message type: the PEM parses as a public key, its algorithm is an
        // identity algorithm (crypto::kIdentityAlgorithm; the algorithm-agnostic
        // loader also accepts RSA, which is an LoTW certificate and never a
        // callsign signing key), and the fingerprint computed from the loaded key
        // equals the fingerprint the key is being stored under.
        //
        // Returns nullptr with `detail` set when the key fails any of those.  The
        // detail names the computed fingerprint and the algorithm -- both values
        // this code produced -- and never the untrusted PEM or the fingerprint it
        // was offered under, for the reason given on fingerprint_shape_detail().
        //
        // This is the only place the check lives, so a key that arrives on the
        // wire and one read back from a file are held to the same rules.  A key
        // that arrives on the wire has already passed it once, in
        // CallsignSigningKeyPayload::validate(); a rejection here is therefore
        // defense in depth for a caller that feeds the store directly.
        std::unique_ptr<crypto::KeyPair>
        parse_callsign_key(const std::string& pem,
                           const std::string& fingerprint,
                           std::string& detail)
        {
            if (pem.empty()) {
                detail = "the public key PEM is empty";
                return nullptr;
            }

            std::unique_ptr<crypto::KeyPair> key;
            try {
                key = crypto::KeyPair::load_public_key_pem(pem);
            } catch (const std::exception& e) {
                detail = std::string("the public key is not a valid public-key PEM: ")
                         + e.what();
                return nullptr;
            }

            if (key->algorithm() != crypto::kIdentityAlgorithm) {
                detail = "the key is a " + key->algorithm()
                         + " key, and a callsign signing key must be "
                         + crypto::kIdentityAlgorithm
                         + " (RSA is for LoTW certificates only)";
                return nullptr;
            }

            std::string computed;
            try {
                computed = key->fingerprint_wire();
            } catch (const std::exception& e) {
                detail = std::string("cannot compute the key's fingerprint: ") + e.what();
                return nullptr;
            }
            if (computed != fingerprint) {
                detail = "the public key is not the key the fingerprint names (the key's "
                         "fingerprint is \"" + computed + "\")";
                return nullptr;
            }
            return key;
        }
    }

    std::string
    CallsignPubKeyStore::default_directory()
    {
        return (std::filesystem::path(Platform::instance().config_directory())
                / kDefaultDirectoryName).string();
    }

    CallsignPubKeyStore::CallsignPubKeyStore(const std::string& dir, std::size_t capacity)
        : dir_(dir)
        , cache_(capacity)
    {
        if (dir_.empty()) {
            throw std::invalid_argument(
                "CallsignPubKeyStore: no key directory: an empty directory would put keys "
                "in the working directory");
        }
    }

    const std::string&
    CallsignPubKeyStore::directory() const
    {
        return dir_;
    }

    std::size_t
    CallsignPubKeyStore::size() const
    {
        return cache_.size();
    }

    std::size_t
    CallsignPubKeyStore::capacity() const
    {
        return cache_.capacity();
    }

    void
    CallsignPubKeyStore::set_capacity(std::size_t capacity)
    {
        cache_.set_capacity(capacity);
    }

    std::string
    CallsignPubKeyStore::key_file_name(const std::string& fingerprint)
    {
        require_fingerprint(fingerprint);

        // The fingerprint is the name, with the form the file holds as its
        // extension (see the class comment on why it is used as it is).
        return fingerprint + kKeyFileExtension;
    }

    std::string
    CallsignPubKeyStore::key_relative_path(const std::string& fingerprint)
    {
        // key_file_name() is what validates the fingerprint, so the rejection of
        // a value that is not one comes from there, once, for the file and for
        // the directories above it.
        const std::string name = key_file_name(fingerprint);

        // One directory per hexadecimal digit of the fingerprint's top 16 bits,
        // then the file named for the whole fingerprint.  std::filesystem::path
        // is what puts the right separator between them on each platform.
        std::filesystem::path relative;
        for (const char digit : fingerprint_nesting_hex(fingerprint))
            relative /= std::string(1, digit);
        return (relative / name).string();
    }

    std::string
    CallsignPubKeyStore::key_path(const std::string& fingerprint) const
    {
        return (std::filesystem::path(dir_) / key_relative_path(fingerprint)).string();
    }

    std::optional<std::string>
    CallsignPubKeyStore::find(const std::string& fingerprint)
    {
        // The memory hit is the common case, and promote-on-use is what makes
        // the bound keep the keys the node is working with.
        if (const std::string* held = cache_.find(fingerprint))
            return *held;

        // A value that cannot name a file cannot be held here.  A lookup that
        // cannot be answered is not an error -- only storing a key, and naming
        // the file to store it in, refuse a value that is not a fingerprint.
        if (!fingerprint_shape_detail(fingerprint).empty())
            return std::nullopt;

        const std::string path = key_path(fingerprint);
        std::error_code ec;
        if (!std::filesystem::exists(path, ec))
            return std::nullopt;

        std::string pem;
        try {
            pem = read_file(path);
        } catch (const std::exception& e) {
            // A file that cannot be read is a state the operator has to know
            // about, and it is reported here rather than thrown: this runs on
            // the path a peer's message takes, and a message must not be able
            // to make the node throw.  The file is left where it is.
            Log::warn() << "CallsignPubKeyStore: cannot read the callsign signing key "
                        << path << ": " << e.what();
            return std::nullopt;
        }

        std::string detail;
        if (!parse_callsign_key(pem, fingerprint, detail)) {
            // A file whose contents are not the key its name claims -- one the
            // store did not write, or a corrupted one -- is not the key the
            // caller asked for.  It is not deleted, and the caller sees an
            // unknown key.
            Log::warn() << "CallsignPubKeyStore: ignoring the callsign signing key at "
                        << path << ": " << detail;
            return std::nullopt;
        }

        // A key file the store wrote is readable by others.  One that is not --
        // written by an earlier version of the store, or narrowed by the
        // operator -- is widened when it is loaded, the way the client's
        // private-key store tightens a key file it finds readable by others:
        // the store's own policy is what its files carry.  The parse above is
        // what makes this safe to do here: what was read is a public key, and
        // only a file that holds one is ever widened.
        const Platform& platform = Platform::instance();
        if (platform.file_is_private(path)) {
            if (platform.make_file_public(path)) {
                Log::info() << "CallsignPubKeyStore: made " << path
                            << " readable by others (a callsign signing key is public "
                               "material)";
            } else {
                Log::warn() << "CallsignPubKeyStore: cannot make " << path
                            << " readable by others (a callsign signing key is public "
                               "material)";
            }
        }

        // The file's own PEM text is what is cached and returned, so what a
        // later memory hit hands back is what is on disk.  A capacity of 0
        // stores nothing here, and the next lookup reads the file again.
        cache_.insert_or_assign(fingerprint, pem);
        return pem;
    }

    bool
    CallsignPubKeyStore::has(const std::string& fingerprint)
    {
        return find(fingerprint).has_value();
    }

    std::function<bool(const std::string&)>
    CallsignPubKeyStore::key_known_predicate()
    {
        // A named member function rather than a lambda body, so a debugger
        // steps into the lookup the predicate performs.
        return std::bind(&CallsignPubKeyStore::has, this, std::placeholders::_1);
    }

    bool
    CallsignPubKeyStore::add(const std::string& fingerprint,
                             const std::string& public_key_pem)
    {
        const std::string shape_detail = fingerprint_shape_detail(fingerprint);
        if (!shape_detail.empty()) {
            throw ProtocolException(ERR_PAYLOAD_INVALID,
                                    "CallsignPubKeyStore: " + shape_detail);
        }

        std::string detail;
        const std::unique_ptr<crypto::KeyPair> key =
            parse_callsign_key(public_key_pem, fingerprint, detail);
        if (!key) {
            throw ProtocolException(ERR_PAYLOAD_INVALID,
                                    "CallsignPubKeyStore: " + detail);
        }

        // A key the store already holds is not stored again.  This is the
        // common case on the wire -- a client publishes its key before every
        // batch of submissions -- and it is what gives the callback below its
        // meaning: it fires for a key the store did not already hold, which is
        // a key nothing could have been waiting for a lookup to answer before
        // this call.
        if (find(fingerprint))
            return false;

        // The key re-rendered by libcrypto, so the file holds libcrypto's
        // rendering rather than an arbitrary spelling the peer sent.  The
        // rendering preserves the loaded point encoding (compressed or
        // uncompressed); the normalized fingerprint keys both forms of a key to
        // this one entry and file.
        const std::string pem = key->public_key_pem();
        const std::string path = key_path(fingerprint);
        const std::string parent =
            std::filesystem::path(path).parent_path().string();

        const Platform& platform = Platform::instance();
        try {
            // 0755: a callsign signing key is public material, so neither the
            // store directory nor the four directories the file is nested under
            // needs more than the ordinary mode.  The atomic write below creates
            // the chain itself; creating it here names the policy for the whole
            // path and reports a directory that cannot be made as itself rather
            // than as a write failure.
            platform.create_directories(parent);
        } catch (const std::exception& e) {
            throw std::runtime_error("CallsignPubKeyStore: cannot create the key directory "
                                     + parent + ": " + e.what());
        }
        try {
            platform.write_file_atomic(path, pem);
        } catch (const std::exception& e) {
            throw std::runtime_error("CallsignPubKeyStore: cannot write the callsign signing "
                                     "key " + path + ": " + e.what());
        }

        // The atomic write creates the file owner-only (0600; on Windows, a
        // DACL naming the current user alone), which is right for private
        // material and is what the rename has to carry to keep the file either
        // wholly old or wholly new.  A callsign signing key is not private: it
        // travels in the clear on the network, and an operator, a backup tool
        // or another component reading it as a different user should be able to
        // open the file.  So the file is given the ordinary read access a file
        // that holds no secret has (0644; on Windows, read for Everyone), which
        // is what the hash store's bucket files carry as well.  A failure here
        // leaves a key the node holds and can use, only one the operator has to
        // chmod to read, so it is reported rather than made fatal.
        if (!platform.make_file_public(path)) {
            Log::warn() << "CallsignPubKeyStore: cannot make " << path
                        << " readable by others (a callsign signing key is public material)";
        }

        cache_.insert_or_assign(fingerprint, pem);

        // Tell the consumer last, with the key already in memory and on disk,
        // so a callback that reacts by looking the key up finds it.  What the
        // callback throws is its own fault, not the peer's: the key is stored,
        // and the failure is logged rather than turned into a rejection.
        if (on_key_added_) {
            try {
                on_key_added_(fingerprint);
            } catch (const std::exception& e) {
                Log::error() << "CallsignPubKeyStore: the key-added callback for "
                             << fingerprint << " failed: " << e.what();
            } catch (...) {
                Log::error() << "CallsignPubKeyStore: the key-added callback for "
                             << fingerprint << " failed with an unknown exception";
            }
        }
        return true;
    }

    bool
    CallsignPubKeyStore::erase(const std::string& fingerprint)
    {
        if (!fingerprint_shape_detail(fingerprint).empty())
            return false;
        bool removed = cache_.erase(fingerprint) != 0;
        Log::debug() << "CallsignPubKeyStore: erase requested for " << fingerprint
                     << (removed ? " (memory entry removed)" : " (no memory entry)");
        const std::string path = key_path(fingerprint);
        std::error_code ec;
        const bool existed = std::filesystem::exists(path, ec);
        if (ec) {
            Log::warn() << "CallsignPubKeyStore: cannot check the callsign signing key "
                        << path << ": " << ec.message();
        } else if (existed) {
            if (std::filesystem::remove(path, ec) && !ec) {
                removed = true;
            } else if (ec) {
                Log::warn() << "CallsignPubKeyStore: cannot remove the callsign signing key "
                            << path << ": " << ec.message();
            }
        }
        if (removed) {
            Log::info() << "CallsignPubKeyStore: removed callsign signing key "
                        << fingerprint;
        } else {
            Log::debug() << "CallsignPubKeyStore: no callsign signing key "
                         << fingerprint << " to remove";
        }
        return removed;
    }

    void
    CallsignPubKeyStore::set_key_added_callback(KeyAddedCallback cb)
    {
        on_key_added_ = std::move(cb);
    }
}
