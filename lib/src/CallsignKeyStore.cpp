// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "CallsignKeyStore.h"

#include "Log.h"
#include "Platform.h"
#include "Qso.h"
#include "Util.h"
#include "crypto/Ed25519KeyPair.h"

#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>

using dqvn::Log;

namespace dqvn
{
    namespace
    {
        // The name of the default store directory inside the platform
        // configuration directory; the shipped config-default.jsonc names the
        // same directory in client.callsignKeyDir.
        constexpr const char* kDefaultDirectoryName = "callsignKeys";

        // The extension of a key file.  The file holds a PEM, and saying so in
        // the name keeps a key recognisable when an operator copies one between
        // hosts; the M7 LoTW import reads and writes the same form.
        constexpr const char* kKeyFileExtension = ".pem";

        // A fresh callsign signing key.  The store holds whatever the crypto
        // layer calls an identity algorithm (crypto::kIdentityAlgorithm); this
        // is the one place that names the concrete type that produces one, the
        // way Config's generate_identity_keypair() does for a component's own
        // identity (task 33).  It returns the abstract base, so the store and
        // everything it hands a key to name no concrete key type.
        std::shared_ptr<const crypto::KeyPair>
        generate_callsign_keypair()
        {
            return std::make_shared<const crypto::Ed25519KeyPair>(
                crypto::Ed25519KeyPair::generate());
        }

        // The key file at `path`, read and parsed as a private key PEM of an
        // identity algorithm.  A file that is not owner-only is tightened
        // first, before its contents are used, the way Config tightens a
        // configuration that holds a private key: the store's keys are private
        // material, and a file left readable by others is a mistake to repair
        // rather than to report and keep using.
        //
        // The algorithm-agnostic KeyPair::load_private_key_pem() accepts RSA as
        // well, because RSA is what an LoTW certificate is; a callsign signing
        // key is an identity key (crypto::kIdentityAlgorithm), and a submission
        // signed under anything else is one no node could verify, so a key of
        // another algorithm is refused here rather than handed to a caller to
        // sign with.
        //
        // Throws std::runtime_error naming the path when the file cannot be
        // read, or does not hold a usable identity private key, with the
        // underlying reason appended.
        std::shared_ptr<const crypto::KeyPair>
        load_key_file(const std::string& path)
        {
            const Platform& platform = Platform::instance();
            if (!platform.file_is_private(path)) {
                if (platform.make_file_private(path)) {
                    Log::warn() << "CallsignKeyStore: tightened permissions on " << path
                                << " (it holds a private key and was readable by others)";
                } else {
                    Log::warn() << "CallsignKeyStore: cannot restrict permissions on "
                                << path;
                }
            }

            try {
                // The private-key loader is the string form: the file is read
                // here, so the parse and its diagnostics are the crypto layer's
                // and the store adds only what it knows, the path.
                const std::string pem = read_file(path);
                std::unique_ptr<crypto::KeyPair> key =
                    crypto::KeyPair::load_private_key_pem(pem);
                if (key->algorithm() != crypto::kIdentityAlgorithm) {
                    throw std::runtime_error("the key is " + key->algorithm()
                                             + ", and a callsign signing key must be "
                                             + crypto::kIdentityAlgorithm);
                }
                return std::shared_ptr<const crypto::KeyPair>(std::move(key));
            } catch (const std::exception& e) {
                throw std::runtime_error("CallsignKeyStore: cannot load the callsign signing "
                                         "key " + path + ": " + e.what());
            }
        }
    }

    std::string
    CallsignKeyStore::default_directory()
    {
        return (std::filesystem::path(Platform::instance().config_directory())
                / kDefaultDirectoryName).string();
    }

    CallsignKeyStore::CallsignKeyStore(const std::string& dir)
        : dir_(dir)
    {
        if (dir_.empty()) {
            throw std::invalid_argument(
                "CallsignKeyStore: no key directory: an empty directory would put keys in "
                "the working directory");
        }
    }

    const std::string&
    CallsignKeyStore::directory() const
    {
        return dir_;
    }

    std::string
    CallsignKeyStore::key_file_name(const std::string& callsign)
    {
        std::string name = normalize_callsign(callsign);
        if (name.empty()) {
            throw std::invalid_argument(
                "CallsignKeyStore: \"" + callsign + "\" holds no callsign character, so "
                "there is no name to store a key under");
        }
        if (name.size() > kMaxCallsignLength) {
            throw std::invalid_argument(
                "CallsignKeyStore: callsign is longer than "
                + std::to_string(kMaxCallsignLength) + " characters");
        }

        // '/' is the only character a normalized callsign can hold that a path
        // component cannot, so it is the only one that needs a substitute.
        // Neither '_' nor '.' can appear in a normalized callsign, so no
        // substitution or suffix here can make this name equal to another
        // callsign's.
        for (char& c : name) {
            if (c == '/')
                c = '_';
        }
        name += kKeyFileExtension;
        return name;
    }

    std::string
    CallsignKeyStore::key_path(const std::string& callsign) const
    {
        return (std::filesystem::path(dir_) / key_file_name(callsign)).string();
    }

    bool
    CallsignKeyStore::has(const std::string& callsign) const
    {
        // A callsign that cannot be named holds no key, and asking is not an
        // error: only a lookup that has to name the file can fail on one.
        std::string name;
        try {
            name = key_file_name(callsign);
        } catch (const std::invalid_argument&) {
            return false;
        }

        std::error_code ec;
        return std::filesystem::exists(std::filesystem::path(dir_) / name, ec);
    }

    std::shared_ptr<const crypto::KeyPair>
    CallsignKeyStore::find(const std::string& callsign) const
    {
        const std::string path = key_path(callsign);

        std::error_code ec;
        if (!std::filesystem::exists(path, ec))
            return nullptr;

        return load_key_file(path);
    }

    std::shared_ptr<const crypto::KeyPair>
    CallsignKeyStore::key_for_callsign(const std::string& callsign) const
    {
        const std::shared_ptr<const crypto::KeyPair> stored = find(callsign);
        if (stored)
            return stored;

        // No key for this callsign yet: generate one and write it to the store,
        // so every later use of the callsign signs with the same key.  Two
        // clients running at once for one callsign can both reach this and both
        // write; the later write is the key that survives, and the process that
        // wrote the other one has already signed with a key the store does not
        // hold.  Running two submissions for one callsign at the same time is
        // not something the client does, and the store has no lock to make it
        // safe.
        const std::shared_ptr<const crypto::KeyPair> key = generate_callsign_keypair();
        const std::string path = key_path(callsign);

        const Platform& platform = Platform::instance();
        try {
            platform.create_private_directory(dir_);
        } catch (const std::exception& e) {
            throw std::runtime_error("CallsignKeyStore: cannot create the key directory "
                                     + dir_ + ": " + e.what());
        }
        try {
            platform.write_file_atomic(path, key->private_key_pem());
        } catch (const std::exception& e) {
            throw std::runtime_error("CallsignKeyStore: cannot write the callsign signing "
                                     "key " + path + ": " + e.what());
        }

        Log::info() << "CallsignKeyStore: generated a new callsign signing key for "
                    << key_file_name(callsign) << ": " << path << " ("
                    << key->fingerprint() << ")";
        return key;
    }

    std::optional<std::string>
    CallsignKeyStore::find_public_pem_by_fingerprint(
        const std::string& fingerprint) const
    {
        if (fingerprint.empty())
            return std::nullopt;
        std::error_code ec;
        if (!std::filesystem::exists(dir_, ec) || ec)
            return std::nullopt;
        if (!std::filesystem::is_directory(dir_, ec) || ec)
            return std::nullopt;
        std::filesystem::directory_iterator it(dir_, ec);
        if (ec) {
            Log::warn() << "CallsignKeyStore: cannot read key directory " << dir_
                        << ": " << ec.message();
            return std::nullopt;
        }
        for (const std::filesystem::directory_entry& entry : it) {
            std::error_code entry_ec;
            if (!entry.is_regular_file(entry_ec) || entry_ec)
                continue;
            if (entry.path().extension() != kKeyFileExtension)
                continue;
            try {
                const std::shared_ptr<const crypto::KeyPair> key =
                    load_key_file(entry.path().string());
                if (key->fingerprint_wire() == fingerprint) {
                    Log::debug() << "CallsignKeyStore: found public key for fingerprint "
                                 << fingerprint << " in " << entry.path().string();
                    return key->public_key_pem();
                }
            } catch (const std::exception& e) {
                Log::warn() << "CallsignKeyStore: skipping unreadable key file "
                            << entry.path().string() << ": " << e.what();
            }
        }
        Log::debug() << "CallsignKeyStore: no callsign key with fingerprint "
                     << fingerprint << " in " << dir_;
        return std::nullopt;
    }
}
