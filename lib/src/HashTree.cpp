// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "HashTree.h"

#include "Base64.h"
#include "Bytes.h"
#include "Config.h"
#include "JsonParse.h"
#include "Log.h"
#include "Message.h"
#include "Platform.h"
#include "ProtocolErrors.h"
#include "Revision.h"
#include "Util.h"

#include <crypto/Sha256.h>

#include <boost/crc.hpp>

#include <openssl/err.h>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <set>
#include <system_error>
#include <utility>

// Every hash input below is the concatenation of a domain separation string, a
// type byte and the fields named in docs/hash-storage.md section 6, in that
// order, with every integer in network byte order.  The domain strings and the
// type bytes together are what keep a leaf digest from being read as an
// interior node, an entry id from being read as a leaf, and so on.
namespace
{
    // Field values in the hashes that follow are big-endian (network byte
    // order) everywhere in the store, so a value has one encoding on disk, in
    // memory and in a hash input.
    //
    // The `append_be*` functions below shift a value out one byte at a time and
    // the `read_be*` functions shift it back in, and that is what makes the
    // encoding independent of the host's byte order: `value >> 8` and
    // `value & 0xff` are defined on the value, not on how it is laid out in
    // memory, so a big-endian machine writes and reads exactly the bytes a
    // little-endian one does.  There is deliberately no `ntohl`/`htonl`-style
    // conversion here, and so nothing for Platform to abstract: those convert a
    // word that is already in host order in memory, which is the very thing this
    // avoids (they would also need a 64-bit variant that neither POSIX nor
    // Windows provides).  The corresponding rule for anyone extending this file
    // is that no integer may ever be moved to or from a file with a `memcpy`, a
    // union or a `reinterpret_cast`: on a little-endian machine that looks
    // identical to the code here, and on a big-endian one it writes the bytes
    // reversed.  A change that broke this would pass every test on the CI hosts,
    // which are all little-endian, so it is a rule to hold by inspection as well
    // as by test.

    void
    append_literal(std::vector<uint8_t>& out, const char* text)
    {
        const std::size_t length = std::strlen(text);
        out.insert(out.end(), text, text + length);
    }

    void
    append_be16(std::vector<uint8_t>& out, uint16_t value)
    {
        out.push_back(static_cast<uint8_t>(value >> 8));
        out.push_back(static_cast<uint8_t>(value & 0xff));
    }

    void
    append_be32(std::vector<uint8_t>& out, uint32_t value)
    {
        for (int shift = 24; shift >= 0; shift -= 8)
            out.push_back(static_cast<uint8_t>((value >> shift) & 0xff));
    }

    void
    append_be64(std::vector<uint8_t>& out, uint64_t value)
    {
        for (int shift = 56; shift >= 0; shift -= 8)
            out.push_back(static_cast<uint8_t>((value >> shift) & 0xff));
    }

    void
    append_hash(std::vector<uint8_t>& out, const dqvn::Hash256& value)
    {
        const std::array<uint8_t, dqvn::Hash256::kSize>& bytes = value.bytes();
        out.insert(out.end(), bytes.begin(), bytes.end());
    }

    // The order the leaf digest of 6.2 encodes its entries in: by entry id
    // alone, the total order the digest's commutativity rests on.
    bool
    leaf_entry_less(const dqvn::LeafEntry& a, const dqvn::LeafEntry& b)
    {
        return a.entry_id < b.entry_id;
    }

    // The order a fetch streams one bucket's entries in (13): by entry id
    // alone.  The leaf digest sorts by the same key, so the order a page's
    // cursor names is the order the digest is defined over as well; the file's
    // own order is arrival order, which is local and differs between nodes
    // (9.1).
    bool
    entry_id_less(const dqvn::Entry& a, const dqvn::Entry& b)
    {
        return a.entry_id < b.entry_id;
    }

    // A bucket id as the four hexadecimal digits it is spelled with everywhere
    // else: its path (7), the shard mask of the wire protocol, the "bk" field
    // of the bucket header (7.1).
    std::string
    bucket_hex(uint16_t bucket)
    {
        static const char kDigits[] = "0123456789abcdef";
        std::string text;
        text.push_back(kDigits[(bucket >> 12) & 0x0f]);
        text.push_back(kDigits[(bucket >> 8) & 0x0f]);
        text.push_back(kDigits[(bucket >> 4) & 0x0f]);
        text.push_back(kDigits[bucket & 0x0f]);
        return text;
    }

    // The value of one lowercase hex digit, or -1 for anything else.
    int
    hex_value(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        return -1;
    }

    // A fresh seal for a bucket file being written (7.1): eight random bytes
    // that identify this rewrite in the journal record T16c pairs with it.
    uint64_t
    new_seal()
    {
        unsigned char bytes[8];
        if (RAND_bytes(bytes, static_cast<int>(sizeof(bytes))) != 1) {
            const unsigned long error = ERR_get_error();
            // ERR_error_string() returns char *, not const char *, so the
            // prefix has to be a std::string for the concatenation to type.
            throw std::runtime_error(std::string("HashTree: RAND_bytes failed for a bucket "
                                                 "seal: ") +
                                     ERR_error_string(error, nullptr));
        }
        uint64_t seal = 0;
        for (unsigned char byte : bytes)
            seal = (seal << 8) | byte;
        return seal;
    }

    std::string
    seal_hex(uint64_t seal)
    {
        std::vector<uint8_t> bytes;
        for (int shift = 56; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<uint8_t>((seal >> shift) & 0xff));
        return dqvn::Bytes::to_hex(bytes);
    }

    // The bucket id a bucket file's path names, relative to `buckets/`, or
    // false when the path is not the four-nibble layout of 7 (a stray file, or
    // a name an operator made by hand).
    bool
    bucket_from_path(const std::filesystem::path& relative, uint16_t& bucket)
    {
        const std::string text = relative.generic_string();
        // "n/n/n/n.dqvn", one hex digit per component.
        if (text.size() != 12 || text[1] != '/' || text[3] != '/' || text[5] != '/' ||
            text.compare(7, 5, ".dqvn") != 0) {
            return false;
        }
        uint16_t value = 0;
        const std::size_t positions[4] = {0, 2, 4, 6};
        for (std::size_t position : positions) {
            const int digit = hex_value(text[position]);
            if (digit < 0)
                return false;
            value = static_cast<uint16_t>((value << 4) | static_cast<uint16_t>(digit));
        }
        bucket = value;
        return true;
    }

    // A required string field of a JSON object, named as `where` spells it in
    // an error.  Throws std::invalid_argument when it is absent or not a
    // string, because every caller here is decoding something whose fields are
    // not optional.
    std::string
    required_string(const nlohmann::json& object, const char* name, const char* where)
    {
        const auto it = object.find(name);
        if (it == object.end() || !it->is_string()) {
            throw std::invalid_argument(std::string(where) + ": field \"" + name +
                                        "\" is missing or not a string");
        }
        return it->get<std::string>();
    }

    // A 32-byte hash field of a submission payload, decoded from the URL-safe
    // base64 a hash travels in.
    dqvn::Hash256
    hash_field(const nlohmann::json& payload, const char* name, const char* where)
    {
        const std::string text = required_string(payload, name, where);
        try {
            return dqvn::Hash256::from_base64(text);
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(std::string(where) + ": field \"" + name +
                                        "\" " + e.what());
        }
    }

    // Fill an entry's identity fields (6.1) from a decoded submission payload:
    // the JSON of a QsoSubmissionPayload, or the decoded payload of a stored
    // bucket line.  Throws std::invalid_argument naming the field that did not
    // decode: an entry whose id cannot be computed is one whose line no other
    // node would compute the same digest for.
    void
    decode_identity_fields(const nlohmann::json& payload, dqvn::Entry& entry)
    {
        const char* const where = "qsoSubmission payload";
        entry.match_hash = hash_field(payload, "matchHash", where);
        entry.keypart = hash_field(payload, "keypart", where);
        entry.key_fingerprint = hash_field(payload, "publicKeyFingerprint", where);

        const std::string signature_text = required_string(payload, "signature", where);
        std::vector<uint8_t> signature;
        try {
            signature = dqvn::Base64::decode(signature_text);
        } catch (const std::exception& e) {
            throw std::invalid_argument(std::string(where) +
                                        ": field \"signature\" is not valid base64: " + e.what());
        }
        if (signature.size() != entry.signature.size()) {
            throw std::invalid_argument(
                std::string(where) + ": field \"signature\" must decode to " +
                std::to_string(entry.signature.size()) + " bytes, got " +
                std::to_string(signature.size()));
        }
        std::copy(signature.begin(), signature.end(), entry.signature.begin());

        const auto revision = payload.find("revision");
        if (revision == payload.end() || !revision->is_number_integer()) {
            throw std::invalid_argument(std::string(where) +
                                        ": field \"revision\" is missing or not an integer");
        }
        int64_t value = 0;
        if (revision->is_number_unsigned()) {
            const uint64_t unsigned_value = revision->get<uint64_t>();
            if (unsigned_value > static_cast<uint64_t>(dqvn::kMaxRevision)) {
                throw std::invalid_argument(
                    std::string(where) + ": field \"revision\" is "
                    + std::to_string(unsigned_value) + ", which exceeds the maximum "
                    + std::to_string(dqvn::kMaxRevision));
            }
            value = static_cast<int64_t>(unsigned_value);
        } else {
            value = revision->get<int64_t>();
            if (value < 0) {
                throw std::invalid_argument(std::string(where) + ": field \"revision\" is " +
                                            std::to_string(value)
                                            + ", which is not a version");
            }
            if (value > dqvn::kMaxRevision) {
                throw std::invalid_argument(
                    std::string(where) + ": field \"revision\" is "
                    + std::to_string(value) + ", which exceeds the maximum "
                    + std::to_string(dqvn::kMaxRevision));
            }
        }
        entry.revision = static_cast<uint64_t>(value);
    }

    // The JSON of the submission payload a stored bucket line's msg carries in
    // its decoded `payloadStr` string: the string's bytes are the exact payload
    // bytes the frame signature covers, and are parsed here for identity fields
    // only, never re-serialized into the stored line.  Throws
    // std::invalid_argument when the string does not parse to a JSON object,
    // which makes the line that holds it unreadable.
    nlohmann::json
    decode_stored_payload(const nlohmann::json& stored_msg)
    {
        const std::string text =
            required_string(stored_msg, "payloadStr", "stored entry's signed core");
        nlohmann::json payload;
        try {
            payload = dqvn::parse_json_bounded(text);
        } catch (const nlohmann::json::exception& e) {
            throw std::invalid_argument(std::string("stored entry's signed core: \"payloadStr\" "
                                                    "does not decode to JSON: ") + e.what());
        }
        if (!payload.is_object()) {
            throw std::invalid_argument(
                "stored entry's signed core: \"payloadStr\" does not decode to a JSON object");
        }
        return payload;
    }

    // A stored bucket line's msg converted to the in-memory signed core: its
    // payloadStr string is base64-encoded back into the wire `payload` field,
    // and payloadStr is removed.  The encoding is canonical URL-safe base64, so
    // a signature over the decoded bytes verifies unchanged, and the rest of
    // the library (including sync) sees the same signed core shape as before.
    nlohmann::json
    signed_core_from_line(const nlohmann::json& stored_msg)
    {
        const std::string text =
            required_string(stored_msg, "payloadStr", "stored entry's signed core");
        nlohmann::json core = stored_msg;
        core.erase("payloadStr");
        core["payload"] = dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string(text));
        return core;
    }

    // The msg a bucket line carries for an in-memory signed core (7.2): the
    // wire `payload` field is base64-decoded into the JSON string payloadStr,
    // preserving the exact payload bytes and leaving no `payload` field.
    nlohmann::json
    stored_msg_from_signed_core(const nlohmann::json& signed_core)
    {
        const std::string text =
            required_string(signed_core, "payload", "entry signed core");
        std::vector<uint8_t> bytes;
        try {
            bytes = dqvn::Base64::decode(text);
        } catch (const std::exception& e) {
            throw std::invalid_argument(std::string("entry signed core: \"payload\" is not valid "
                                                    "base64: ") + e.what());
        }
        nlohmann::json stored = signed_core;
        stored.erase("payload");
        stored["payloadStr"] = dqvn::Bytes::to_string(bytes);
        return stored;
    }

    // A count and its noun, with the singular used for exactly one, so a log
    // line reads "1 entry" and not "1 entries".
    std::string
    plural(std::size_t count, const char* singular, const char* many)
    {
        return std::to_string(count) + " " + (count == 1 ? singular : many);
    }

    // Monotonic milliseconds since `started`, for the debug timing lines on
    // potentially long operations.  steady_clock is monotonic, so wall-clock
    // adjustments cannot make an elapsed time negative.
    std::int64_t
    elapsed_milliseconds(std::chrono::steady_clock::time_point started)
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - started)
            .count();
    }

    // The mask of the high bits a shard at `root_depth` sets: bits 15 down to
    // 16 - root_depth, contiguous, and zero for the whole tree (5.2, 14.1).
    //
    // A depth the tree does not have cannot produce a mask, and the shift below
    // would be out of range if one were handed in; the clamp keeps the
    // arithmetic in range, and every caller that can see a bad depth --
    // check_shard_mask(), the checkpoint parser and table_value_count() -- is
    // what reports it, before anything is done with the mask.
    uint16_t
    shard_mask_of(unsigned root_depth)
    {
        if (root_depth == 0)
            return 0;
        if (root_depth >= dqvn::HashTree::kDepth)
            return 0xffff;
        return static_cast<uint16_t>(0xffffu << (dqvn::HashTree::kDepth - root_depth));
    }

    // The value of `bitmask`'s bits shifted down to a `depth`-bit number: the
    // position of a shard's root node at its own level, and the prefix its
    // buckets share (6.5).  At the tree's own depth the value is all of it, and a
    // depth past that is clamped for the same reason shard_mask_of() clamps:
    // nothing reads the result, because the level it came from was refused
    // first.
    uint32_t
    shard_position(uint16_t value, unsigned depth)
    {
        if (depth == 0)
            return 0;
        if (depth >= dqvn::HashTree::kDepth)
            return value;
        return static_cast<uint32_t>(value) >> (dqvn::HashTree::kDepth - depth);
    }

    // A shard as a log line names it: its depth, its mask and its value, in the
    // encoding the wire protocol uses (13.1's shardBitmask and shardValue).  The
    // two are the four hex digits a bucket id is spelled with everywhere else,
    // so a mask and a bucket range read the same way.
    std::string
    shard_text(unsigned root_depth, uint16_t bitmask, uint16_t value)
    {
        return "depth " + std::to_string(root_depth) + ", mask " + bucket_hex(bitmask) +
               ", value " + bucket_hex(value);
    }

    // The name a log line gives an outcome kind, so a debug line says what
    // happened rather than a number.
    const char*
    outcome_name(dqvn::HashTree::InsertOutcome::Kind kind)
    {
        switch (kind) {
        case dqvn::HashTree::InsertOutcome::kNewHash:
            return "new match-hash node";
        case dqvn::HashTree::InsertOutcome::kAppendedHash:
            return "appended to an existing match hash";
        case dqvn::HashTree::InsertOutcome::kUpdated:
            return "replaced the stored copy";
        case dqvn::HashTree::InsertOutcome::kDuplicate:
            return "duplicate";
        case dqvn::HashTree::InsertOutcome::kRejected:
            return "refused";
        }
        return "unknown outcome";
    }

    // The name a log line gives the authority that asked for an erasure, so a
    // debug line says which policy removed a record rather than a number (16.1).
    const char*
    evict_reason_name(dqvn::HashTree::EvictReason reason)
    {
        switch (reason) {
        case dqvn::HashTree::EvictReason::kAge:
            return "age";
        case dqvn::HashTree::EvictReason::kDisqualified:
            return "disqualification";
        case dqvn::HashTree::EvictReason::kLocalPolicy:
            return "local policy";
        case dqvn::HashTree::EvictReason::kShardMove:
            return "shard move";
        }
        return "an unnamed reason";
    }

    // The name a log line gives a space state, so a trace line says what the
    // store's bounds found rather than a number (7.3, 16.6).
    const char*
    space_state_name(dqvn::HashTree::SpaceState state)
    {
        switch (state) {
        case dqvn::HashTree::SpaceState::kOk:
            return "within bounds";
        case dqvn::HashTree::SpaceState::kBelowFreeFloor:
            return "below node.storeMinFreeMiB";
        case dqvn::HashTree::SpaceState::kPastByteCap:
            return "past node.storeMaxMiB";
        }
        return "an unnamed space state";
    }

    // The leaf encoding of a set of entries: (entry id, stored time) pairs of
    // 6.2, which is what the leaf digest commits to.
    std::vector<dqvn::LeafEntry>
    leaf_entries_of(const std::vector<dqvn::Entry>& entries)
    {
        std::vector<dqvn::LeafEntry> leaf;
        leaf.reserve(entries.size());
        for (const dqvn::Entry& entry : entries)
            leaf.push_back(dqvn::LeafEntry{entry.entry_id, entry.stored_issued_at()});
        return leaf;
    }

    // The entry id a bucket's lines repeat, as hex, or an empty string when
    // every id appears once: invariant 4 of 8.4.  The insert path enforces it
    // (9.4 step 2, 9.5's pending set), so reaching it means a file written by
    // something other than this store, which is exactly what a deep verify is
    // for.  It is checked before leaf_digest() rather than left to it because
    // the digest refuses a duplicated set by throwing (6.2), and a verify
    // reports damage rather than throwing out of the middle of a pass.
    std::string
    duplicate_entry_id_of(const std::vector<dqvn::Entry>& entries)
    {
        std::vector<dqvn::Hash256> ids;
        ids.reserve(entries.size());
        for (const dqvn::Entry& entry : entries)
            ids.push_back(entry.entry_id);
        std::sort(ids.begin(), ids.end());
        for (std::size_t i = 1; i < ids.size(); ++i) {
            if (ids[i - 1] == ids[i])
                return ids[i].to_hex();
        }
        return std::string();
    }

    // Write `text` as a bucket file: to a temp file under tmp/ named for the
    // bucket and the seal, then renamed over the bucket (7, 9.4 step 6).  The
    // rename is the last step, so a crash leaves either the old file or the
    // complete new one.
    //
    // `durable` is set by the maintenance rewrites of 9.6 and 16.5, which may
    // sync: the temp file is fsynced before the rename and the bucket's own
    // directory after it, so the file the caller read is gone for good once the
    // call returns rather than at the next checkpoint.  The submit path leaves
    // it false, because DQ3 keeps every fsync out of it.
    void
    replace_bucket_file(const std::string& store_root,
                        uint16_t bucket,
                        uint64_t seal,
                        const std::string& text,
                        bool durable)
    {
        const std::filesystem::path path =
            dqvn::HashTree::bucket_file_path(store_root, bucket);
        const std::filesystem::path temp = std::filesystem::path(store_root) / "tmp" /
            (bucket_hex(bucket) + "." + seal_hex(seal) + ".tmp");

        dqvn::Platform& platform = dqvn::Platform::instance();
        // The bucket's own directory, which a rename into it will not create:
        // open_for_append() makes the temp file's parents, not the
        // destination's (7).
        platform.create_directories(path.parent_path().string());
        {
            std::unique_ptr<dqvn::PlatformFile> file =
                platform.open_for_append(temp.string());
            file->truncate(0);
            file->append(text);
            if (durable)
                file->sync();
        }
        platform.rename_file(temp.string(), path.string());
        if (durable) {
            // The destination's directory, so the name that now points at the
            // rewritten file survives a power loss (7).
            platform.sync_directory(path.parent_path().string());
        }
        dqvn::Log::debug() << "HashTree: " << store_root << ": wrote "
                           << dqvn::HashTree::bucket_file_path(store_root, bucket).string()
                           << " from " << temp.string() << " (" << text.size() << " bytes"
                           << (durable ? ", synced" : "") << ")";
    }

    // Read `file` from its start into `text`, which the caller has sized to the
    // length it means to read, and return the number of bytes actually read.  A
    // short return means the file ended early, which the caller judges: a bucket
    // read reports it as damage (9.1) and an export refuses it (14.2).
    //
    // The store reads its bucket files through the platform's handle rather
    // than a std::ifstream for two reasons (Platform.h).  It is the handle the
    // store locks and appends through on Windows, so a second handle would be
    // denied the locked range; and it is the handle that refuses to follow a
    // symbolic link where a bucket file belongs (7.3), while a std::ifstream
    // would follow one and read the file it points at.
    std::size_t
    read_from_start(dqvn::PlatformFile& file, std::string& text)
    {
        std::size_t read = 0;
        while (read < text.size()) {
            const std::size_t got = file.read_at(read, &text[read], text.size() - read);
            if (got == 0)
                break;
            read += got;
        }
        return read;
    }

    // The digest of an all-empty bucket (6.3).  It is a constant, not a
    // function of a bucket, which is what makes emptiness a value two nodes can
    // compare rather than an absence they must interpret.
    dqvn::Hash256
    empty_leaf_constant()
    {
        std::vector<uint8_t> input;
        append_literal(input, "dqvn-empty-leaf-v1");
        input.push_back(0x00);
        return dqvn::Hash256::from_bytes(dqvn::crypto::Sha256::hash(input));
    }

    // The empty-subtree table Z of 6.3, built once per store by the HashTree
    // constructor and cached in the instance.  Z[kDepth] is the empty-leaf
    // constant and each level below it is the node hash of two copies of the
    // level above, so an all-empty subtree has one value wherever it appears
    // and the table is 17 values rather than one per bucket.
    std::array<dqvn::Hash256, dqvn::HashTree::kDepth + 1>
    build_empty_table()
    {
        std::array<dqvn::Hash256, dqvn::HashTree::kDepth + 1> table;
        table[dqvn::HashTree::kDepth] = empty_leaf_constant();
        for (unsigned level = dqvn::HashTree::kDepth; level > 0; --level) {
            table[level - 1] = dqvn::HashTree::node_hash(
                level - 1, table[level], table[level]);
        }
        return table;
    }

    // The store layout of 7 that this piece creates: the store root, the
    // directory holding the bucket tree, and the directory atomic replacement
    // writes its temp files in.  create_directories() gives each one mode 0755
    // (7.3) and is a no-op for one that already exists.
    void
    create_store_layout(const std::string& store_root)
    {
        const std::filesystem::path root(store_root);
        dqvn::Platform& platform = dqvn::Platform::instance();
        platform.create_directories(store_root);
        platform.create_directories((root / "buckets").string());
        platform.create_directories((root / "tmp").string());
    }

    // Whether `child` is `parent` or lies below it, compared as paths rather than
    // as strings, so a store is never exported into or imported from its own
    // bucket tree (14.2 step 2, 22).  A path that cannot be canonicalized -- one
    // that does not exist yet, on a platform that cares -- is compared as given.
    bool
    path_is_within(const std::filesystem::path& parent, const std::filesystem::path& child)
    {
        std::error_code parent_error;
        const std::filesystem::path outer =
            std::filesystem::weakly_canonical(parent, parent_error);
        std::error_code child_error;
        const std::filesystem::path inner =
            std::filesystem::weakly_canonical(child, child_error);
        if (parent_error || child_error)
            return false;

        std::filesystem::path::const_iterator outer_it = outer.begin();
        std::filesystem::path::const_iterator inner_it = inner.begin();
        for (; outer_it != outer.end(); ++outer_it, ++inner_it) {
            if (inner_it == inner.end() || *outer_it != *inner_it)
                return false;
        }
        return true;
    }

    // The byte layout of meta.dqvn (7):
    //
    //     char[8] magic "DQVNMETA" | u32 version | u32 depth | u64 created
    //
    // The format version and the tree depth are what a future format change
    // bumps, and an unknown value in either is a fatal, legible startup error
    // rather than a silent reinterpretation of the files beneath it.  This is
    // the version of the store itself -- the metadata file, the bucket files and
    // the journal -- and it is deliberately not the checkpoint's, which carries
    // its own version because its layout is the one that changes when a store
    // takes a shard (8.2).
    constexpr char kMetaMagic[] = "DQVNMETA";
    constexpr std::size_t kMetaMagicLength = 8;
    constexpr std::size_t kMetaSize = kMetaMagicLength + 4 + 4 + 8;

    uint32_t
    read_be32(const std::string& text, std::size_t offset)
    {
        uint32_t value = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            value = (value << 8) |
                    static_cast<uint8_t>(text[offset + i]);
        }
        return value;
    }

    uint16_t
    read_be16(const std::string& text, std::size_t offset)
    {
        const uint16_t high = static_cast<uint8_t>(text[offset]);
        const uint16_t low = static_cast<uint8_t>(text[offset + 1]);
        return static_cast<uint16_t>((high << 8) | low);
    }

    uint64_t
    read_be64(const std::string& text, std::size_t offset)
    {
        uint64_t value = 0;
        for (std::size_t i = 0; i < 8; ++i) {
            value = (value << 8) |
                    static_cast<uint8_t>(text[offset + i]);
        }
        return value;
    }

    // The 32 bytes at `offset` as a value.  Every caller has already checked
    // that the bytes are there, and every one is reading a hash out of a file
    // the store itself wrote, where the only way to disagree is corruption.
    dqvn::Hash256
    hash_at(const std::string& text, std::size_t offset)
    {
        const std::vector<uint8_t> bytes(text.begin() + static_cast<std::ptrdiff_t>(offset),
                                         text.begin() +
                                             static_cast<std::ptrdiff_t>(offset) +
                                             static_cast<std::ptrdiff_t>(dqvn::Hash256::kSize));
        return dqvn::Hash256::from_bytes(bytes);
    }

    // CRC32C (Castagnoli), the checksum the checkpoint and every journal record
    // carry (7, 8.2).  The parameters are the standard ones: the polynomial in
    // its normal form with the input and the remainder reflected, which is the
    // value a hardware crc32c instruction or any standard Castagnoli
    // implementation of the same bytes gives.  Boost is used rather than a
    // hand-rolled table so there is one implementation rather than one per
    // caller.
    uint32_t
    crc32c(const void* data, std::size_t length)
    {
        boost::crc_optimal<32, 0x1EDC6F41, 0xFFFFFFFF, 0xFFFFFFFF, true, true> crc;
        crc.process_bytes(data, length);
        return static_cast<uint32_t>(crc.checksum());
    }

    // The byte layout of the checkpoint, `nodes.dqvn` (8.2).  There is one
    // layout, version 3, and a store writes it whether it serves the whole tree
    // or a shard of it: the shard is always named, and the whole tree is the
    // shard at depth 0, with a zero mask and a zero value.  A file of any other
    // version is not read -- it is discarded in favour of a rebuild from the
    // bucket files, which is the fallback of 8.3 rather than a failure, so a
    // store written by a build that knew only the older layout is upgraded by
    // being rebuilt once.
    //
    //     char[8] magic "DQVNTREE" | u32 version=3 | u32 depth
    //     | u16 shardBitmask | u16 shardValue | u64 epoch | u64 nodeCount
    //     nodeCount * 32 bytes of node values, level order
    //     u64 bucketCount
    //     bucketCount * { u16 bucket | u64 committedBytes | u64 entryCount
    //                   | u32 flags | 32 bytes leafDigest }
    //     u32 crc32c over every byte above
    //
    // The shard is named by its mask and value alone, and the depth of its root
    // (`rootDepth`) is the popcount of the mask, so it is not a field: the mask
    // determines it, and a second copy could only disagree with the mask that
    // states it (6.5).
    //
    // `nodeCount` is the interior nodes only -- the levels from the store's
    // shard root down to kDepth - 1, in the shard-relative level order of the
    // in-memory table (8.1) -- so it is 2^(kDepth - popcount(shardBitmask)) - 1.
    // A leaf lives in its bucket's row instead, and a bucket with no row is
    // empty, whose value is the constant of 6.3: that is what keeps the file
    // proportional to the records rather than to the key space.
    //
    // Every integer in the file is big-endian, as everywhere in the store.
    constexpr char kCheckpointMagic[] = "DQVNTREE";
    constexpr std::size_t kCheckpointMagicLength = 8;
    constexpr uint32_t kCheckpointVersion = 3;
    // 8 + 4 + 4 (magic, version, depth) + 2 + 2 (the shard mask and value)
    // + 8 + 8 (epoch, node count).
    constexpr std::size_t kCheckpointHeaderSize = 36;
    constexpr std::size_t kCheckpointRowSize = 2 + 8 + 8 + 4 + dqvn::Hash256::kSize;
    // Where the fields sit: after the magic, the version and the tree depth.
    constexpr std::size_t kCheckpointShardOffset = 16;
    constexpr std::size_t kCheckpointEpochOffset = 20;

    // A checkpoint's header as a reader needs it: the version, the shard it
    // names, the epoch and the node count.  The body of a checkpoint is only
    // read once this has checked out, so a file that names something this build
    // cannot serve is discarded before any of its bytes are believed (8.2, 8.3).
    struct CheckpointHeader
    {
        uint32_t version = 0;
        uint32_t depth = 0;
        // Derived from the mask, not read from the file: the depth of the
        // shard's root is popcount(shard_bitmask) (6.5).
        unsigned root_depth = 0;
        uint16_t shard_bitmask = 0;
        uint16_t shard_value = 0;
        uint64_t epoch = 0;
        uint64_t node_count = 0;
    };

    // Parse and check a checkpoint's header.  Returns false with `why` naming
    // what is wrong when the file is not a checkpoint this build can read: a bad
    // magic, a version other than the one layout this build implements, a tree
    // depth other than kDepth, a shard that is not one of the tree's (5.2,
    // 14.1), or a node count that is not the table of the shard the header
    // names.  A file written by an older layout is refused here, and open()
    // then rebuilds the table from the bucket files and writes this layout
    // (8.3), which is how a store is upgraded rather than reinterpreted.
    bool
    parse_checkpoint_header(const std::string& text, CheckpointHeader& out, std::string& why)
    {
        if (text.size() < kCheckpointHeaderSize) {
            why = "it is " + std::to_string(text.size()) +
                  " bytes, too short to hold a checkpoint header";
            return false;
        }
        if (std::memcmp(text.data(), kCheckpointMagic, kCheckpointMagicLength) != 0) {
            why = std::string("it does not start with the ") + kCheckpointMagic + " magic";
            return false;
        }

        out.version = read_be32(text, kCheckpointMagicLength);
        out.depth = read_be32(text, kCheckpointMagicLength + 4);
        if (out.version != kCheckpointVersion) {
            why = "it is checkpoint format version " + std::to_string(out.version) +
                  ", this build implements " + std::to_string(kCheckpointVersion);
            return false;
        }
        if (out.depth != dqvn::HashTree::kDepth) {
            why = "it is a depth " + std::to_string(out.depth) +
                  " checkpoint, this build implements depth " +
                  std::to_string(dqvn::HashTree::kDepth);
            return false;
        }

        // The shard is always named by its mask and value, and the whole tree is
        // the shard at depth 0 with an empty mask and an empty value (6.5).  The
        // depth of the shard's root is the popcount of the mask, so it is read
        // from the mask rather than from a field of the file: a field would be a
        // second statement of the same fact, and the two could disagree.
        out.shard_bitmask = read_be16(text, kCheckpointShardOffset);
        out.shard_value = read_be16(text, kCheckpointShardOffset + 2);
        out.epoch = read_be64(text, kCheckpointEpochOffset);
        out.node_count = read_be64(text, kCheckpointEpochOffset + 8);

        dqvn::HashTree::ShardMask named;
        named.bitmask = out.shard_bitmask;
        named.value = out.shard_value;
        out.root_depth = named.depth();

        if (out.shard_bitmask != shard_mask_of(out.root_depth)) {
            why = "it names shard mask " + bucket_hex(out.shard_bitmask) + " with value " +
                  bucket_hex(out.shard_value) +
                  ", and a mask is the contiguous set of high bits a shard has (5.2)";
            return false;
        }
        if ((out.shard_value & ~out.shard_bitmask) != 0) {
            why = "it names " + shard_text(out.root_depth, out.shard_bitmask, out.shard_value) +
                  ", whose value sets a bit its mask does not";
            return false;
        }

        const uint64_t expected_nodes =
            (1ull << (dqvn::HashTree::kDepth - out.root_depth)) - 1;
        if (out.node_count != expected_nodes) {
            why = "it holds " + std::to_string(out.node_count) + " interior nodes, the table of " +
                  shard_text(out.root_depth, out.shard_bitmask, out.shard_value) + " holds " +
                  std::to_string(expected_nodes);
            return false;
        }
        return true;
    }

    // The shard a store root's checkpoint names, for a reader that is not
    // opening the store: the import of another root's records (14.2 step 3, 22)
    // asks whether that root is a shard and which one.  The shard is its mask
    // and value; the depth of its root is the mask's popcount, which
    // `ShardMask::depth()` answers, so nothing separate is handed back.  Returns
    // false when there is no checkpoint or it cannot be read, which leaves the
    // root unsharded: the bucket files are then the only record of what it
    // holds, and its shard is the default one of 6.5.
    bool
    read_checkpoint_shard(const std::string& store_root,
                          dqvn::HashTree::ShardMask& shard,
                          std::string& why)
    {
        const std::filesystem::path path = std::filesystem::path(store_root) / "nodes.dqvn";
        std::error_code ec;
        if (!std::filesystem::exists(path, ec)) {
            why = "it has no " + path.string();
            return false;
        }
        std::string text;
        try {
            text = dqvn::read_file(path.string());
        } catch (const std::runtime_error& e) {
            why = std::string("cannot read ") + path.string() + ": " + e.what();
            return false;
        }
        CheckpointHeader header;
        if (!parse_checkpoint_header(text, header, why))
            return false;
        shard.bitmask = header.shard_bitmask;
        shard.value = header.shard_value;
        return true;
    }


    // The byte layout of one journal record (8.2):
    //
    //     u32 length | u64 epoch | u16 bucket | u64 entryCount
    //     | u64 committedBytes | u64 seal | 32 bytes leafDigest
    //     | u32 delCount | delCount * 32 bytes
    //     | u32 addCount | addCount * 32 bytes
    //     | u32 updCount | updCount * 32 bytes
    //     | u32 crc32c
    //
    // `length` counts the body that follows it, and the CRC covers the length
    // field and the body, so a record whose length field is itself corrupt
    // fails the check rather than sending a reader to the wrong offset.  That
    // is a departure from the document's sketch, which leaves the two open; it
    // is recorded in section 8.2 of docs/hash-storage.md.
    constexpr std::size_t kJournalBodyFixed =
        8 + 2 + 8 + 8 + 8 + dqvn::Hash256::kSize + 4 + 4 + 4;

    // The bytes of one record, ready to append to the journal.  The caller
    // stages a batch's records and writes them together, after the bucket
    // appends they describe (8.2).
    std::string
    journal_record_bytes(uint64_t epoch,
                         uint16_t bucket,
                         uint64_t entry_count,
                         uint64_t committed_bytes,
                         uint64_t seal,
                         const dqvn::Hash256& leaf,
                         const std::vector<dqvn::Hash256>& removed,
                         const std::vector<dqvn::Hash256>& added,
                         const std::vector<dqvn::Hash256>& updated)
    {
        std::vector<uint8_t> body;
        body.reserve(kJournalBodyFixed +
                     32 * (removed.size() + added.size() + updated.size()));
        append_be64(body, epoch);
        append_be16(body, bucket);
        append_be64(body, entry_count);
        append_be64(body, committed_bytes);
        append_be64(body, seal);
        append_hash(body, leaf);
        append_be32(body, static_cast<uint32_t>(removed.size()));
        for (const dqvn::Hash256& id : removed)
            append_hash(body, id);
        append_be32(body, static_cast<uint32_t>(added.size()));
        for (const dqvn::Hash256& id : added)
            append_hash(body, id);
        append_be32(body, static_cast<uint32_t>(updated.size()));
        for (const dqvn::Hash256& id : updated)
            append_hash(body, id);

        std::vector<uint8_t> record;
        record.reserve(body.size() + 8);
        append_be32(record, static_cast<uint32_t>(body.size()));
        record.insert(record.end(), body.begin(), body.end());
        append_be32(record, crc32c(record.data(), record.size()));
        return std::string(record.begin(), record.end());
    }

    // One journal record as replay reads it.  It is what the store needs to put
    // the table back where the file left it: the bucket, the length its file
    // ended at, the count, and the leaf digest.  The id lists are kept for the
    // diagnostics a `verify --deep` or a compaction report wants (8.2), and the
    // seal for the compaction replay of 16.5 (T16d); replay itself trusts the
    // digest.
    struct JournalRecord
    {
        uint64_t epoch = 0;
        uint16_t bucket = 0;
        uint64_t entry_count = 0;
        uint64_t committed_bytes = 0;
        uint64_t seal = 0;
        dqvn::Hash256 leaf;
        std::vector<dqvn::Hash256> removed;
        std::vector<dqvn::Hash256> added;
        std::vector<dqvn::Hash256> updated;
    };

    // What a pass over the journal file found: the records that are intact, the
    // length of the file that holds them, and whether what follows is a torn
    // final record (cut it back) or a record that is bad but not final (the
    // journal cannot be trusted at all, 8.2).
    struct JournalParse
    {
        std::vector<JournalRecord> records;
        uint64_t usable_bytes = 0;
        bool torn_tail = false;
        bool corrupt = false;
        std::string why;
    };

    // One record's body, which is `length` bytes long and starts four bytes
    // after `offset`.  Returns false when the fields do not describe the body
    // they are in, which is corruption of the same kind as a bad CRC: the three
    // id counts must consume it exactly.
    bool
    parse_journal_body(const std::string& text,
                       std::size_t offset,
                       uint32_t length,
                       JournalRecord& record)
    {
        std::size_t position = offset + 4;
        record.epoch = read_be64(text, position);
        position += 8;
        record.bucket = read_be16(text, position);
        position += 2;
        record.entry_count = read_be64(text, position);
        position += 8;
        if (record.entry_count > 0xffffffffu)
            return false;
        record.committed_bytes = read_be64(text, position);
        position += 8;
        record.seal = read_be64(text, position);
        position += 8;
        record.leaf = hash_at(text, position);
        position += dqvn::Hash256::kSize;

        std::vector<dqvn::Hash256>* const lists[3] = {&record.removed, &record.added,
                                                     &record.updated};
        for (std::vector<dqvn::Hash256>* const list : lists) {
            const uint32_t count = read_be32(text, position);
            position += 4;
            // The count is bounded by what is left, so a count that overruns the
            // body is a malformed record rather than an allocation of whatever
            // the bytes happen to say.
            if (count > (offset + 4 + length - position) / dqvn::Hash256::kSize)
                return false;
            for (uint32_t i = 0; i < count; ++i) {
                list->push_back(hash_at(text, position));
                position += dqvn::Hash256::kSize;
            }
        }
        return position == offset + 4 + length;
    }

    JournalParse
    parse_journal(const std::string& text)
    {
        JournalParse result;
        std::size_t offset = 0;
        while (offset < text.size()) {
            // The smallest possible record is a body with no ids.  Anything
            // shorter than one, or a length that reaches past the file, is the
            // end of the usable part of it rather than a record to interpret.
            if (text.size() - offset < 4 + kJournalBodyFixed + 4) {
                result.torn_tail = true;
                result.why = std::to_string(text.size() - offset) +
                             " bytes at byte " + std::to_string(offset) +
                             " are too short for a record";
                break;
            }
            const uint32_t length = read_be32(text, offset);
            if (length < kJournalBodyFixed || length > text.size() - offset - 8) {
                result.torn_tail = true;
                result.why = "the record at byte " + std::to_string(offset) +
                             " declares a body of " + std::to_string(length) +
                             " bytes, which no record can have there";
                break;
            }

            const std::size_t end = offset + 4 + length + 4;
            const uint32_t stored_crc = read_be32(text, end - 4);
            const uint32_t actual_crc = crc32c(text.data() + offset, 4 + length);
            JournalRecord record;
            const bool body_ok = parse_journal_body(text, offset, length, record);
            if (stored_crc != actual_crc || !body_ok) {
                // A record that ends the file is the torn tail a crash mid-write
                // leaves.  One with more records after it cannot be cut back to,
                // because it can no longer be told from a record that was valid
                // when written and was corrupted later (8.2).
                if (end == text.size()) {
                    result.torn_tail = true;
                    result.why = "the final record at byte " + std::to_string(offset) +
                                 (stored_crc != actual_crc ? " has a bad CRC" :
                                                             " does not describe its body");
                } else {
                    result.corrupt = true;
                    result.why = "the record at byte " + std::to_string(offset) +
                                 (stored_crc != actual_crc ? " has a bad CRC" :
                                                             " does not describe its body") +
                                 ", and it is not the last record";
                }
                break;
            }

            result.records.push_back(record);
            offset = end;
        }
        result.usable_bytes = offset;
        return result;
    }

    // Write meta.dqvn for a store being created.  The file goes to tmp/ and is
    // renamed into place, so a crash mid-write leaves no meta.dqvn at all
    // rather than a half-written one the next open would refuse; tmp/ is on the
    // same filesystem, which is what makes the rename atomic (7).  The file is
    // written through open_for_append(), which gives it mode 0644 explicitly:
    // the store is deliberately open and inspectable, and carries no secret
    // (7.3).
    void
    write_meta(const std::string& store_root, const std::filesystem::path& path)
    {
        const std::uint64_t created = static_cast<std::uint64_t>(dqvn::now());
        std::vector<uint8_t> bytes;
        bytes.insert(bytes.end(), kMetaMagic, kMetaMagic + kMetaMagicLength);
        append_be32(bytes, dqvn::HashTree::kFormatVersion);
        append_be32(bytes, dqvn::HashTree::kDepth);
        append_be64(bytes, created);

        const std::string text(bytes.begin(), bytes.end());
        const std::filesystem::path temp =
            std::filesystem::path(store_root) / "tmp" / "meta.tmp";

        dqvn::Platform& platform = dqvn::Platform::instance();
        {
            std::unique_ptr<dqvn::PlatformFile> file =
                platform.open_for_append(temp.string());
            // Truncate rather than trust: a crash during an earlier creation
            // leaves a partial temp file behind, and appending to it would
            // rename a corrupt metadata file into place.
            file->truncate(0);
            file->append(text);
        }
        platform.rename_file(temp.string(), path.string());
        platform.sync_directory(store_root);

        dqvn::Log::debug() << "HashTree: wrote " << text.size() << " bytes to "
                           << temp.string() << " and renamed it over " << path.string();
        dqvn::Log::info() << "HashTree: created " << path.string() << " (format "
                          << dqvn::HashTree::kFormatVersion << ", depth " << dqvn::HashTree::kDepth
                          << ", created " << created << ")";
    }

    // Check the store's meta.dqvn, writing it when the store is new.  A store
    // whose format version or depth this build does not implement is refused
    // with a message naming both what it found and what it expected: the files
    // beneath it are not reinterpreted (7).
    void
    ensure_meta(const std::string& store_root)
    {
        const std::filesystem::path path =
            std::filesystem::path(store_root) / "meta.dqvn";

        std::error_code ec;
        const bool exists = std::filesystem::exists(path, ec);
        if (ec) {
            throw std::runtime_error("HashTree: cannot check " + path.string() + ": " +
                                     ec.message());
        }
        if (!exists) {
            dqvn::Log::debug() << "HashTree: " << store_root
                               << " has no meta.dqvn, creating one";
            write_meta(store_root, path);
            return;
        }

        dqvn::Log::debug() << "HashTree: reading " << path.string();
        std::string text;
        try {
            text = dqvn::read_file(path.string());
        } catch (const std::runtime_error& e) {
            throw std::runtime_error("HashTree: cannot read " + path.string() + ": " +
                                     e.what());
        }

        if (text.size() != kMetaSize) {
            throw std::runtime_error(
                "HashTree: " + path.string() + " is " + std::to_string(text.size()) +
                " bytes, expected " + std::to_string(kMetaSize));
        }
        if (std::memcmp(text.data(), kMetaMagic, kMetaMagicLength) != 0) {
            dqvn::Log::debug() << "HashTree: " << path.string()
                               << " does not start with the " << kMetaMagic << " magic";
            throw std::runtime_error("HashTree: " + path.string() +
                                     " is not a DQVN store (bad magic)");
        }

        const uint32_t version = read_be32(text, kMetaMagicLength);
        if (version != dqvn::HashTree::kFormatVersion) {
            throw std::runtime_error(
                "HashTree: " + path.string() + " is storage format version " +
                std::to_string(version) + ", this build implements version " +
                std::to_string(dqvn::HashTree::kFormatVersion));
        }

        const uint32_t depth = read_be32(text, kMetaMagicLength + 4);
        if (depth != dqvn::HashTree::kDepth) {
            throw std::runtime_error(
                "HashTree: " + path.string() + " is a depth " + std::to_string(depth) +
                " tree, this build implements depth " +
                std::to_string(dqvn::HashTree::kDepth));
        }

        uint64_t created = 0;
        for (std::size_t i = kMetaMagicLength + 8; i < kMetaSize; ++i)
            created = (created << 8) | static_cast<uint8_t>(text[i]);
        dqvn::Log::debug() << "HashTree: " << path.string() << " is format " << version
                           << ", depth " << depth << ", created " << created;
    }
}

namespace dqvn
{

Hash256
Hash256::from_bytes(const std::vector<uint8_t>& bytes)
{
    if (bytes.size() != kSize) {
        throw std::invalid_argument("Hash256: a value is " + std::to_string(kSize) +
                                    " bytes, got " + std::to_string(bytes.size()));
    }
    Hash256 value;
    std::copy(bytes.begin(), bytes.end(), value.bytes_.begin());
    return value;
}

Hash256
Hash256::from_bytes(const std::array<uint8_t, kSize>& bytes)
{
    Hash256 value;
    value.bytes_ = bytes;
    return value;
}

Hash256
Hash256::from_hex(const std::string& hex)
{
    // Bytes::from_hex() rejects an odd length and any non-hex character, and
    // from_bytes() then holds the result to the one legal length.
    return from_bytes(Bytes::from_hex(hex));
}

Hash256
Hash256::from_base64(const std::string& text)
{
    return from_bytes(Base64::decode(text));
}

std::string
Hash256::to_hex() const
{
    return Bytes::to_hex(std::vector<uint8_t>(bytes_.begin(), bytes_.end()));
}

std::string
Hash256::to_base64() const
{
    return Base64::encode_urlsafe(std::vector<uint8_t>(bytes_.begin(), bytes_.end()));
}

HashTree::HashTree(const std::string& store_root)
    : store_root_(store_root),
      empty_table_(build_empty_table()),
      meta_(kBucketCount)
{
    // A store is created serving the whole tree; the checkpoint of a store that
    // serves a shard is what moves it there at open (6.5, 14).
    allocate_table(0);
    Log::debug() << "HashTree: " << store_root_ << ": store created, " << values_.size()
                 << " values (" << values_.size() * sizeof(Hash256) << " bytes) and "
                 << kBucketCount << " bucket metadata rows ("
                 << kBucketCount * sizeof(BucketMeta) << " bytes); empty root "
                 << root().to_hex();
}

void
HashTree::allocate_table(unsigned root_depth)
{
    const std::size_t count = table_value_count(root_depth);
    values_.assign(count, empty_leaf());
    seed_empty(root_depth);
    Log::debug() << "HashTree: " << store_root_ << ": table allocated for "
                 << shard_text(root_depth, shard_mask_of(root_depth), shard_value_) << ": " << count
                 << " values (" << count * sizeof(Hash256) << " bytes), "
                 << plural((1u << (kDepth - root_depth)), "leaf", "leaves") << " and "
                 << plural(count - (1u << (kDepth - root_depth)), "interior node",
                           "interior nodes");
}

void
HashTree::seed_empty(unsigned root_depth)
{
    for (unsigned level = root_depth; level <= kDepth; ++level) {
        const Hash256& empty = empty_subtree(level);
        const uint32_t first = (1u << (level - root_depth)) - 1;
        const uint32_t count = 1u << (level - root_depth);
        for (uint32_t i = 0; i < count; ++i)
            values_[first + i] = empty;
        Log::trace() << "HashTree: " << store_root_ << ": level " << level << ": values ["
                     << first << ", " << (first + count) << ") set to " << empty.to_hex();
    }
}

std::unique_ptr<HashTree>
HashTree::open(const std::string& store_root,
               const config::Config& cfg,
               const ChangeObserver& observer)
{
    if (store_root.empty())
        throw std::invalid_argument("HashTree::open: empty store root");

    const auto open_started = std::chrono::steady_clock::now();
    Log::debug() << "HashTree: opening the store at " << store_root;
    create_store_layout(store_root);
    ensure_meta(store_root);

    // The single-writer lock of 19.1: a second process fails here rather than
    // writing to the same files.  It is held for as long as the store is open.
    const std::filesystem::path lock_path =
        std::filesystem::path(store_root) / "writer.lock";
    std::unique_ptr<PlatformFile> writer_lock =
        Platform::instance().open_for_append(lock_path.string());
    if (!writer_lock->try_lock()) {
        throw std::runtime_error("HashTree: another process holds " + lock_path.string() +
                                 ", so the store at " + store_root +
                                 " is in use; refusing to open it");
    }
    Log::debug() << "HashTree: " << store_root << ": took " << lock_path.string();

    std::unique_ptr<HashTree> tree(new HashTree(store_root));
    tree->change_observer_ = observer;
    tree->writer_lock_ = std::move(writer_lock);
    tree->max_entries_per_bucket_ =
        static_cast<uint32_t>(cfg.node_max_entries_per_bucket());
    // The two checkpoint keys of 8.2, held in the units this code compares in.
    // The configuration documents both as at least 1 and this clamps rather than
    // trusting it, because a zero byte budget would checkpoint on every commit.
    tree->checkpoint_journal_bytes_ =
        static_cast<uint64_t>(std::max(1, cfg.node_checkpoint_journal_mib())) * 1024 * 1024;
    tree->checkpoint_interval_sec_ =
        static_cast<uint64_t>(std::max(1, cfg.node_checkpoint_interval_sec()));
    // The two compaction triggers of 16.5: the dead share of a file past which
    // it is rewritten, and the length past which it is rewritten whatever share
    // is dead.  The percentage is clamped to 1-100 rather than trusted, because
    // a zero would make every bucket a candidate and a share past 100 could
    // never be reached; the configuration refuses both (T21).
    tree->compaction_threshold_pct_ =
        static_cast<uint64_t>(std::min(100, std::max(1, cfg.node_compaction_threshold())));
    tree->max_bucket_bytes_ = static_cast<uint64_t>(std::max<int64_t>(1, cfg.node_max_bucket_bytes()));
    // The two space bounds of 7.3 and 16.6.  The floor is held in bytes and 0
    // is the configuration's way of turning that half off, so it is clamped at
    // 0 rather than at 1; the cap is configured in MiB and held in bytes, and is
    // clamped to at least 1 MiB, because a zero would make every store refuse
    // every entry.
    tree->min_free_bytes_ =
        static_cast<uint64_t>(std::max(0, cfg.node_store_min_free_mib())) * 1024 * 1024;
    tree->max_store_bytes_ =
        static_cast<uint64_t>(std::max(1, cfg.node_store_max_mib())) * 1024 * 1024;
    Log::debug() << "HashTree: " << store_root << ": node.maxEntriesPerBucket = "
                 << tree->max_entries_per_bucket_ << ", node.checkpointJournalMiB = "
                 << cfg.node_checkpoint_journal_mib() << ", node.checkpointIntervalSec = "
                 << cfg.node_checkpoint_interval_sec() << ", node.compactionThreshold = "
                 << tree->compaction_threshold_pct_ << ", node.maxBucketBytes = "
                 << tree->max_bucket_bytes_ << ", node.storeMinFreeMiB = "
                 << cfg.node_store_min_free_mib() << ", node.storeMaxMiB = "
                 << cfg.node_store_max_mib();

    // The journal handle is open for the life of the store: a commit appends
    // through it, a checkpoint truncates it, and a start reads it back (8.2).
    tree->journal_ = Platform::instance().open_for_append(
        (std::filesystem::path(store_root) / "journal.dqvn").string());

    // The space bounds of 7.3 and 16.6, checked before the recovery work so
    // that a store below its free-space floor fails without writing anything at
    // all.  The floor is complete already, since it is the filesystem's answer
    // rather than the store's; the cap is only understated here, because the
    // table the metadata array holds is still empty and the bucket files it
    // accounts for have not been read yet, so this check can miss a store that
    // is past its cap but never invents one.  The check below, after the
    // recovery, judges the cap against the store's whole size.
    tree->require_space_for_open();

    // A crashed checkpoint or compaction leaves its temp file in tmp/; it is
    // harmless, and this is where it is removed, once the lock above says no
    // other process can be using it (7).
    tree->remove_stray_temp_files();

    // 8.2 and 8.3, in order: the checkpoint, then the journal on top of it, then
    // the bucket files, which are the authority on which entries exist.
    const auto recovery_started = std::chrono::steady_clock::now();
    const bool checkpoint_loaded = tree->load_checkpoint();
    bool table_stands = false;
    if (checkpoint_loaded) {
        table_stands = tree->replay_journal(tree->epoch_);
    } else {
        // A journal without the checkpoint it was written against describes
        // deltas from a state this store does not have, so it is discarded and
        // the table comes from the files instead (8.3).  A store that has never
        // been checkpointed has no journal to discard: that is an ordinary first
        // start, not a repair.
        const uint64_t discarded = tree->journal_->size();
        if (discarded > 0) {
            Log::warn() << "HashTree: " << store_root << ": there is no checkpoint to replay the "
                        << discarded << " bytes of journal.dqvn against, so the journal is "
                        << "discarded and the table is rebuilt from the bucket files";
            ++tree->repaired_journals_;
        } else {
            Log::debug() << "HashTree: " << store_root
                         << ": there is neither a checkpoint nor a journal, so the bucket files "
                            "are the record of what is stored";
        }
        tree->truncate_journal();
    }
    Log::debug() << "HashTree: " << store_root << ": checkpoint load and journal replay took "
                 << elapsed_milliseconds(recovery_started) << " ms";
    const uint64_t rebuilt = tree->reconcile_bucket_files(!table_stands);

    // Report the recovery writes to the observer before a checkpoint can
    // forget which buckets the journal or the baseline rebuild recovered; the
    // table and bucket files are consistent now, so a callback may lookup().
    tree->emit_recovery_observations();

    // A table rebuilt from the files is not what the checkpoint on disk
    // describes, and an open that loaded no checkpoint has none to leave behind,
    // so one is written either way: without it every start repeats the scan, and
    // a store that never had a checkpoint never gets one.  The checkpoint's own
    // rule fsyncs the buckets it names first, which is what puts the lines a
    // replay or a rebuild learned about on stable storage (8.2).
    if (rebuilt > 0 || !checkpoint_loaded) {
        if (rebuilt > 0) {
            Log::info() << "HashTree: " << store_root << ": rebuilt " << rebuilt
                        << " bucket(s) from their files, taking a checkpoint";
        } else {
            Log::info() << "HashTree: " << store_root
                        << ": there is no checkpoint to load, so the table is checkpointed";
        }
        tree->write_checkpoint();
    }
    tree->last_checkpoint_ = static_cast<uint64_t>(now());

    // The space bounds once more, now that the table describes what is on disk:
    // this is the check the byte cap needs, because store_bytes() counts the
    // bucket files the metadata array accounts for and that array was empty
    // above.  A store that passes both is opened; one that does not is refused
    // here without having served anything.
    tree->require_space_for_open();

    Log::info() << "HashTree: opened " << store_root << " | " << shard_text(tree->root_depth_,
                                                                          tree->shard_bitmask_,
                                                                          tree->shard_value_)
                << " | root " << tree->root().to_hex() << " | epoch " << tree->epoch_
                << " | journal " << tree->journal_bytes_ << " bytes";
    Log::debug() << "HashTree: " << store_root << ": opening the store took "
                 << elapsed_milliseconds(open_started) << " ms";
    return tree;
}

HashTree::~HashTree() = default;

uint16_t
HashTree::bucket_of(const Hash256& match_hash)
{
    const std::array<uint8_t, Hash256::kSize>& bytes = match_hash.bytes();
    return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) |
                                 static_cast<uint16_t>(bytes[1]));
}

uint32_t
HashTree::position_at_level(const Hash256& match_hash, unsigned level)
{
    if (level > kDepth) {
        throw std::invalid_argument("HashTree::position_at_level: level " +
                                    std::to_string(level) + " is past the depth " +
                                    std::to_string(kDepth));
    }
    // The path to a leaf is the bucket id read most significant bit first, so
    // the position at a level is the top `level` bits of the match hash, right
    // aligned: bit 7 of the first byte is the root's first branch (5.1).
    const std::array<uint8_t, Hash256::kSize>& bytes = match_hash.bytes();
    uint32_t position = 0;
    for (unsigned i = 0; i < level; ++i) {
        const uint8_t byte = bytes[i / 8];
        const unsigned bit = 7 - (i % 8);
        position = (position << 1) | ((byte >> bit) & 0x01);
    }
    return position;
}

uint32_t
HashTree::value_index(unsigned level, uint32_t pos)
{
    if (level > kDepth) {
        throw std::invalid_argument("HashTree::value_index: level " +
                                    std::to_string(level) + " is past the depth " +
                                    std::to_string(kDepth));
    }
    return (1u << level) - 1 + pos;
}

uint32_t
HashTree::table_value_count(unsigned root_depth)
{
    if (root_depth > kDepth) {
        throw std::invalid_argument("HashTree::table_value_count: a shard root at depth " +
                                    std::to_string(root_depth) + " is past the tree's depth " +
                                    std::to_string(kDepth));
    }
    // The levels a shard at `root_depth` maintains are root_depth..kDepth, which
    // is 2^(kDepth - root_depth + 1) - 1 nodes (6.5).
    return static_cast<uint32_t>((1u << (kDepth - root_depth + 1)) - 1);
}

uint32_t
HashTree::shard_width(unsigned level) const
{
    return 1u << (level - root_depth_);
}

uint32_t
HashTree::shard_first_position(unsigned level) const
{
    // The shard's top-level bits, right aligned to `level`: the position of the
    // shard's own node there, and of the first position it covers when the level
    // is deeper (6.5).
    return shard_position(shard_value_, level);
}

uint32_t
HashTree::table_index(unsigned level, uint32_t pos) const
{
    return pos - shard_first_position(level) + (shard_width(level) - 1);
}

bool
HashTree::in_shard(uint16_t bucket) const
{
    // The bucket's high root_depth_ bits are the shard's, which is a 16-bit
    // comparison against the mask the shard has (14.1).  A store that serves the
    // whole tree has a mask of 0 and serves every bucket.
    return (bucket & shard_bitmask_) == shard_value_;
}

bool
HashTree::serves_whole_tree() const
{
    return root_depth_ == 0 && shard_bitmask_ == 0 && shard_value_ == 0;
}

void
HashTree::check_shard_mask(uint8_t root_depth,
                           uint16_t bitmask,
                           uint16_t value,
                           const char* operation)
{
    if (root_depth > kDepth) {
        Log::error() << "HashTree: " << operation << ": a shard root at depth "
                     << static_cast<unsigned>(root_depth) << " is past the tree's depth " << kDepth;
        throw std::invalid_argument(std::string("HashTree::") + operation +
                                    ": a shard root at depth " +
                                    std::to_string(static_cast<unsigned>(root_depth)) +
                                    " is past the tree's depth " + std::to_string(kDepth));
    }
    const uint16_t expected = shard_mask_of(root_depth);
    if (bitmask != expected) {
        Log::error() << "HashTree: " << operation << ": " << bucket_hex(bitmask)
                     << " is not the mask of a shard at depth "
                     << static_cast<unsigned>(root_depth) << ", which is " << bucket_hex(expected);
        throw std::invalid_argument(
            std::string("HashTree::") + operation + ": the shard mask " + bucket_hex(bitmask) +
            " is not the contiguous set of high bits a shard at depth " +
            std::to_string(static_cast<unsigned>(root_depth)) + " has (" + bucket_hex(expected) +
            "), so it does not name a subtree of the tree");
    }
    if ((value & ~bitmask) != 0) {
        Log::error() << "HashTree: " << operation << ": value " << bucket_hex(value)
                     << " sets a bit the mask " << bucket_hex(bitmask) << " does not";
        throw std::invalid_argument(std::string("HashTree::") + operation + ": the shard value " +
                                    bucket_hex(value) + " sets a bit that the mask " +
                                    bucket_hex(bitmask) +
                                    " does not, so it does not name a position in that shard");
    }
}

// ---------------------------------------------------------------------------
// A shard as the wire protocol and a log line state it (6.5, 14.1)
// ---------------------------------------------------------------------------

unsigned
HashTree::ShardMask::depth() const
{
    unsigned depth = 0;
    for (unsigned bit = 0; bit < 16; ++bit) {
        if ((bitmask & (1u << bit)) != 0)
            ++depth;
    }
    return depth;
}

bool
HashTree::ShardMask::is_valid() const
{
    const unsigned bits = depth();
    return bitmask == shard_mask_of(bits) && (value & ~bitmask) == 0;
}

uint32_t
HashTree::ShardMask::bucket_count() const
{
    // 2^(kDepth - depth()), which is 65536 for the whole tree: the count is a
    // 32-bit value because a shard cannot be counted in sixteen.
    return 1u << (kDepth - depth());
}

bool
HashTree::ShardMask::contains(uint16_t bucket) const
{
    return (bucket & bitmask) == value;
}

HashTree::ShardMask
HashTree::ShardMask::parent() const
{
    const unsigned bits = depth();
    if (bits == 0) {
        throw std::invalid_argument("HashTree::ShardMask::parent: a shard at depth 0 is the "
                                    "whole tree, which has no parent shard");
    }
    // The parent is one level shallower: the bit that identifies this shard, and
    // only that bit, is dropped (15).
    const uint16_t bit = static_cast<uint16_t>(1u << (kDepth - bits));
    ShardMask up;
    up.bitmask = static_cast<uint16_t>(bitmask & ~bit);
    up.value = static_cast<uint16_t>(value & ~bit);
    return up;
}

void
HashTree::ShardMask::children(ShardMask& low, ShardMask& high) const
{
    const unsigned bits = depth();
    if (bits >= kDepth) {
        throw std::invalid_argument("HashTree::ShardMask::children: a shard at depth " +
                                    std::to_string(bits) +
                                    " is a single bucket, which cannot be split");
    }
    // One level deeper, with the next bit of the value free: the two children are
    // exactly the buckets whose next bit is 0 and 1 (14.1).
    const uint16_t bit = static_cast<uint16_t>(1u << (kDepth - bits - 1));
    const uint16_t mask = static_cast<uint16_t>(bitmask | bit);
    low.bitmask = mask;
    low.value = static_cast<uint16_t>(value);
    high.bitmask = mask;
    high.value = static_cast<uint16_t>(value | bit);
}

std::filesystem::path
HashTree::bucket_relative_path(uint16_t bucket)
{
    // The four hex digits of the bucket id, most significant first, one path
    // component each, the last naming the file.
    const std::string hex = bucket_hex(bucket);
    std::filesystem::path path("buckets");
    path /= hex.substr(0, 1);
    path /= hex.substr(1, 1);
    path /= hex.substr(2, 1);
    path /= hex.substr(3, 1) + ".dqvn";
    return path;
}

std::filesystem::path
HashTree::bucket_file_path(const std::string& store_root, uint16_t bucket)
{
    return std::filesystem::path(store_root) / bucket_relative_path(bucket);
}

Hash256
HashTree::entry_id(const Hash256& match_hash,
                   uint64_t revision,
                   const Hash256& key_fingerprint,
                   const Hash256& keypart,
                   const PayloadSignature& payload_signature)
{
    std::vector<uint8_t> input;
    input.reserve(16 + Hash256::kSize * 3 + 8 + payload_signature.size());
    append_literal(input, "dqvn-entry-v1");
    input.push_back(0x00);
    append_hash(input, match_hash);
    append_be64(input, revision);
    append_hash(input, key_fingerprint);
    append_hash(input, keypart);
    input.insert(input.end(), payload_signature.begin(), payload_signature.end());
    return Hash256::from_bytes(crypto::Sha256::hash(input));
}

Hash256
HashTree::leaf_digest(uint16_t bucket, const std::vector<LeafEntry>& entries)
{
    if (entries.empty()) {
        throw std::invalid_argument("HashTree::leaf_digest: an empty bucket is the "
                                    "empty-leaf constant (6.3), not a digest");
    }

    std::vector<LeafEntry> sorted(entries);
    std::sort(sorted.begin(), sorted.end(), leaf_entry_less);
    for (std::size_t i = 1; i < sorted.size(); ++i) {
        if (sorted[i].entry_id == sorted[i - 1].entry_id) {
            throw std::invalid_argument(
                "HashTree::leaf_digest: entry id " + sorted[i].entry_id.to_hex() +
                " appears twice in bucket " +
                std::to_string(static_cast<unsigned>(bucket)));
        }
    }

    std::vector<uint8_t> input;
    input.reserve(16 + 2 + 8 + sorted.size() * (Hash256::kSize + 8));
    append_literal(input, "dqvn-leaf-v1");
    input.push_back(0x01);
    append_be16(input, bucket);
    append_be64(input, static_cast<uint64_t>(sorted.size()));
    for (const LeafEntry& entry : sorted) {
        append_hash(input, entry.entry_id);
        append_be64(input, entry.stored_issued_at);
    }
    return Hash256::from_bytes(crypto::Sha256::hash(input));
}

Hash256
HashTree::node_hash(unsigned level, const Hash256& left, const Hash256& right)
{
    if (level >= kDepth) {
        throw std::invalid_argument("HashTree::node_hash: level " +
                                    std::to_string(level) +
                                    " is a leaf, not an interior node");
    }
    static constexpr char kDomain[] = "dqvn-node-v1";
    static constexpr std::size_t kDomainLength = sizeof(kDomain) - 1;
    std::array<uint8_t, kDomainLength + 2 + Hash256::kSize * 2> input{};
    std::memcpy(input.data(), kDomain, kDomainLength);
    input[kDomainLength] = 0x01;
    input[kDomainLength + 1] = static_cast<uint8_t>(level);
    std::memcpy(input.data() + kDomainLength + 2, left.bytes().data(), Hash256::kSize);
    std::memcpy(input.data() + kDomainLength + 2 + Hash256::kSize,
                right.bytes().data(),
                Hash256::kSize);
    return Hash256::from_bytes(crypto::Sha256::hash(input.data(), input.size()));
}

const Hash256&
HashTree::empty_leaf() const
{
    return empty_subtree(kDepth);
}

const Hash256&
HashTree::empty_subtree(unsigned level) const
{
    if (level > kDepth) {
        throw std::invalid_argument("HashTree::empty_subtree: level " +
                                    std::to_string(level) + " is past the depth " +
                                    std::to_string(kDepth));
    }
    return empty_table_[level];
}

const Hash256&
HashTree::value(unsigned level, uint32_t pos) const
{
    if (level > kDepth) {
        throw std::out_of_range("HashTree::value: level " + std::to_string(level) +
                                " is past the depth " + std::to_string(kDepth));
    }
    if (level < root_depth_) {
        // Levels above the shard root are outside what this store maintains: it
        // holds no value for them, and answering with the empty subtree's would
        // claim the store knows the region is empty (6.5, 14.2 step 4).
        throw std::out_of_range("HashTree::value: level " + std::to_string(level) +
                                " is above the shard root at depth " +
                                std::to_string(root_depth_));
    }
    if (pos >= (1u << level)) {
        throw std::out_of_range("HashTree::value: position " + std::to_string(pos) +
                                " is outside level " + std::to_string(level));
    }
    const uint32_t first = shard_first_position(level);
    if (pos < first || pos - first >= shard_width(level)) {
        throw std::out_of_range("HashTree::value: position " + std::to_string(pos) + " at level " +
                                std::to_string(level) + " is outside the store's shard " +
                                shard_text(root_depth_, shard_bitmask_, shard_value_));
    }
    return values_[table_index(level, pos)];
}

void
HashTree::set_leaf(uint16_t bucket, const Hash256& digest)
{
    // By value: the reference would alias the slot the assignment below
    // overwrites, and the log line would report the new value as the old one.
    const uint32_t leaf_index = table_index(kDepth, bucket);
    const Hash256 previous = values_[leaf_index];
    values_[leaf_index] = digest;

    // Walk up: at each level the node on the path is the parent of the pair the
    // level below holds at position 2 * pos and 2 * pos + 1, until the position
    // is the store's root -- level 0 for an unsharded store, the shard root for
    // a sharded one, whose levels above it are not maintained (6.5).
    uint32_t pos = bucket;
    for (unsigned level = kDepth; level > root_depth_; --level) {
        pos >>= 1;
        const unsigned parent_level = level - 1;
        const uint32_t left = 2 * pos;
        values_[table_index(parent_level, pos)] = node_hash(
            parent_level,
            values_[table_index(level, left)],
            values_[table_index(level, left + 1)]);
    }

    // A caller sets either a leaf digest over the bucket's stored entries or
    // the empty-leaf constant, which is what the last entry of a bucket going
    // away leaves behind (9.6).  The bucket is logged as the four hex digits it
    // is everywhere else: its path, the shard mask and the file header.
    const bool now_empty = (digest == empty_leaf());
    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << previous.to_hex() << " -> " << digest.to_hex()
                 << (now_empty ? " (bucket now empty)" : "") << ", root " << root().to_hex();
}

// ---------------------------------------------------------------------------
// The entry line (7.2)
// ---------------------------------------------------------------------------

uint64_t
Entry::stored_issued_at() const
{
    const auto issued_at = signed_core.find("issuedAt");
    if (issued_at == signed_core.end() || !issued_at->is_number_integer()) {
        throw std::invalid_argument("stored entry: the signed core has no integer \"issuedAt\"");
    }
    const int64_t value = issued_at->get<int64_t>();
    if (value < 0)
        throw std::invalid_argument("stored entry: \"issuedAt\" is negative");
    return static_cast<uint64_t>(value);
}

std::string
Entry::to_line() const
{
    // The line of 7.2: the match hash as hex first, this node's receipt time,
    // and the signed core with its base64 payload converted to the decoded
    // payloadStr string.  The conversion is internal to bucket serialization;
    // Entry::signed_core keeps the `payload` field the rest of the library
    // uses.  nlohmann's object sorts keys, so `hash` is first and the text is
    // the same on every node that stores the same entry.
    nlohmann::json line;
    line["hash"] = match_hash.to_hex();
    line["submitted"] = submitted;
    line["msg"] = stored_msg_from_signed_core(signed_core);
    return line.dump() + "\n";
}

Entry
Entry::from_line(const nlohmann::json& line)
{
    if (!line.is_object())
        throw std::invalid_argument("stored entry line: not a JSON object");

    const std::string hash_text = required_string(line, "hash", "stored entry line");
    const auto submitted = line.find("submitted");
    if (submitted == line.end() || !submitted->is_number_unsigned()) {
        throw std::invalid_argument(
            "stored entry line: field \"submitted\" is missing or not an unsigned integer");
    }
    const auto msg = line.find("msg");
    if (msg == line.end() || !msg->is_object())
        throw std::invalid_argument("stored entry line: field \"msg\" is missing or not an object");
    if (msg->contains("payload")) {
        throw std::invalid_argument("stored entry line: signed core carries the wire field "
                                    "\"payload\", not \"payloadStr\"");
    }

    Entry entry;
    try {
        entry.match_hash = Hash256::from_hex(hash_text);
    } catch (const std::invalid_argument& e) {
        throw std::invalid_argument(std::string("stored entry line: field \"hash\" ") + e.what());
    }
    const Hash256 hash = entry.match_hash;
    entry.submitted = submitted->get<uint64_t>();
    entry.signed_core = signed_core_from_line(*msg);

    // The record in this store is a QSO submission; anything else is not an
    // entry line, and its payload would not carry the identity fields below.
    const std::string type = required_string(*msg, "msgType", "stored entry line's signed core");
    if (type != "qsoSubmission_v1") {
        throw std::invalid_argument("stored entry line: msgType is \"" + type +
                                    "\", not \"qsoSubmission_v1\"");
    }

    // The time register is part of what a line means: the leaf digest commits to
    // (entry id, stored issuedAt) (6.1, 6.2), so a core that cannot supply one is
    // not an entry line.  The rule itself lives in stored_issued_at(); it is
    // asked here, at the one place every reader and writer of a line passes
    // through, because what the rule catches is a line no node can hash, and
    // leaving it to the leaf computation turns it into an exception out of a
    // read, a reconcile or a compaction instead of the damage it is (9.1).
    try {
        entry.stored_issued_at();
    } catch (const std::invalid_argument&) {
        throw std::invalid_argument("stored entry line: the signed core has no non-negative "
                                    "integer \"issuedAt\"");
    }

    decode_identity_fields(decode_stored_payload(*msg), entry);
    if (entry.match_hash != hash) {
        throw std::invalid_argument("stored entry line: field \"hash\" is " + hash_text +
                                    ", which is not the payload's matchHash");
    }

    entry.entry_id = HashTree::entry_id(entry.match_hash,
                                        entry.revision,
                                        entry.key_fingerprint,
                                        entry.keypart,
                                        entry.signature);
    return entry;
}

Entry
Entry::from_submission(const Message& frame, const QsoSubmissionPayload& payload)
{
    const MsgHeader& header = frame.header();

    // The signed core of 7.2: exactly the header fields the frame signature
    // covers, in the frame's own JSON.  The mutable relay fields (ttl, seenBy,
    // sourceRoute) are not signed and are rewritten by every hop, so storing
    // them would give two nodes different lines for one record.  Bucket
    // serialization converts the payload to payloadStr internally (to_line).
    Entry entry;
    entry.signed_core["msgId"] = header.msgId;
    entry.signed_core["msgType"] = header.msgType;
    entry.signed_core["src"] = header.src;
    entry.signed_core["dest"] = header.dest;
    entry.signed_core["issuedAt"] = header.issuedAt;
    if (header.expiresAt != 0)
        entry.signed_core["expiresAt"] = header.expiresAt;
    entry.signed_core["nonce"] = header.nonce;
    entry.signed_core["payload"] = header.payload;
    entry.signed_core["signature"] = header.signature;

    // The identity fields come from the payload the frame carries, decoded the
    // same way as for a stored line, so both paths compute one entry id.
    decode_identity_fields(payload.to_json(), entry);
    entry.entry_id = HashTree::entry_id(entry.match_hash,
                                        entry.revision,
                                        entry.key_fingerprint,
                                        entry.keypart,
                                        entry.signature);
    return entry;
}

// ---------------------------------------------------------------------------
// Bucket files (7.1, 9.1 to 9.5)
// ---------------------------------------------------------------------------

std::string
HashTree::header_line(uint16_t bucket,
                      uint32_t entry_count,
                      const Hash256& leaf,
                      uint64_t seal)
{
    // 7.1: the bucket id, the format version of the bucket file, the count and
    // leaf digest of the entries the file is being written with, and a seal
    // that identifies this rewrite.  Count and digest describe the file at the
    // moment it is written; an append after that makes them historical, which
    // is why they are a rollback check and not the authority (7.1).
    std::vector<uint8_t> seal_bytes;
    for (int shift = 56; shift >= 0; shift -= 8)
        seal_bytes.push_back(static_cast<uint8_t>((seal >> shift) & 0xff));

    nlohmann::json header;
    header["bk"] = bucket_hex(bucket);
    header["v"] = 1;
    header["n"] = entry_count;
    header["d"] = leaf.to_base64();
    header["s"] = Base64::encode_urlsafe(seal_bytes);
    return header.dump() + "\n";
}

HashTree::BucketFile
HashTree::read_bucket(uint16_t bucket) const
{
    return read_bucket_at(store_root_, bucket, "HashTree");
}

HashTree::BucketFile
HashTree::read_bucket_at(const std::string& store_root, uint16_t bucket, const char* where) const
{
    BucketFile result;
    const std::filesystem::path path = bucket_file_path(store_root, bucket);

    // A bucket path that is a symbolic link is refused before anything is read
    // from it (7.3).  The platform's open is what enforces that, by refusing the
    // link atomically; what this check adds is the *reason*: a refusal thrown
    // out of a read would reach a caller that logs damage and asks a peer for a
    // repair (8.3, 9.1) as an exception instead of as the damaged bucket it is.
    // Reading the link's target is not an option in either case, because that is
    // a file the operator did not put here.  A failure to read the status is not
    // this case -- is_symlink() is then false -- and the exists() below reports
    // it; a link swapped in after this check is still refused by the open.
    std::error_code link_error;
    if (std::filesystem::is_symlink(std::filesystem::symlink_status(path, link_error))) {
        result.damaged = true;
        result.why_damaged = "the path is a symbolic link, and the store does not follow "
                             "one (7.3)";
        return result;
    }

    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        result.damaged = true;
        result.why_damaged = "cannot check the path: " + ec.message();
        return result;
    }
    if (!exists)
        return result;  // no file is the empty bucket (7)

    result.exists = true;
    Log::debug() << "HashTree: " << where << ": " << store_root << ": bucket "
                 << bucket_hex(bucket) << ": reading " << path.string();
    // Read through the platform's handle rather than a std::ifstream: the
    // store locks a bucket file while an append or a compaction writes it, and
    // on Windows a second handle would be denied the locked range (Platform.h).
    std::unique_ptr<PlatformFile> file =
        Platform::instance().open_for_append(path.string());
    result.raw_bytes = file->size();
    if (result.raw_bytes == 0) {
        result.damaged = true;
        result.why_damaged = "the file is empty: a bucket file starts with a header line";
        return result;
    }

    std::string text(result.raw_bytes, '\0');
    const std::size_t read = read_from_start(*file, text);
    if (read != result.raw_bytes) {
        result.damaged = true;
        result.why_damaged = "short read: " + std::to_string(read) + " of " +
                             std::to_string(result.raw_bytes) + " bytes";
        return result;
    }
    text.resize(read);

    // Everything through the last LF is committed; a partial line past it is a
    // torn tail, which stops being invisible only when an append repairs it
    // (9.4 step 5, 19.2).  Readers ignore it, so it is not damage.
    const std::size_t last_lf = text.rfind('\n');
    if (last_lf == std::string::npos) {
        result.damaged = true;
        result.why_damaged = "no line terminator: the file has no complete line";
        return result;
    }
    result.usable_bytes = last_lf + 1;

    std::size_t position = 0;
    bool header_read = false;
    while (position < result.usable_bytes) {
        const std::size_t end = text.find('\n', position);
        const std::string line = text.substr(position, end - position);
        position = end + 1;

        if (!header_read) {
            header_read = true;
            try {
                const nlohmann::json header = dqvn::parse_json_bounded(line);
                if (!header.is_object())
                    throw std::invalid_argument("the header is not a JSON object");
                const std::string bk = required_string(header, "bk", "bucket header");
                if (bk != bucket_hex(bucket)) {
                    throw std::invalid_argument("the header names bucket " + bk +
                                                ", but the file is bucket " +
                                                bucket_hex(bucket));
                }
                const auto version = header.find("v");
                if (version == header.end() || !version->is_number_integer() ||
                    version->get<int64_t>() != 1) {
                    throw std::invalid_argument("the header's format version is not 1");
                }
                const auto count = header.find("n");
                if (count == header.end() || !count->is_number_unsigned())
                    throw std::invalid_argument("the header has no unsigned \"n\"");
                const std::string digest =
                    required_string(header, "d", "bucket header");
                const std::string seal = required_string(header, "s", "bucket header");
                Hash256::from_base64(digest);  // must be a 32-byte digest
                const std::vector<uint8_t> seal_bytes = Base64::decode(seal);
                if (seal_bytes.size() != 8)
                    throw std::invalid_argument("the header's seal is not 8 bytes");
                for (uint8_t byte : seal_bytes)
                    result.seal = (result.seal << 8) | byte;
            } catch (const std::exception& e) {
                result.damaged = true;
                result.why_damaged = std::string("header: ") + e.what();
                result.entries.clear();
                return result;
            }
            continue;
        }

        try {
            result.entries.push_back(Entry::from_line(dqvn::parse_json_bounded(line)));
        } catch (const std::exception& e) {
            result.damaged = true;
            result.why_damaged = "line " + std::to_string(result.entries.size() + 1) + ": " +
                                 e.what();
            result.entries.clear();
            return result;
        }
    }

    Log::debug() << "HashTree: " << where << ": " << store_root << ": bucket "
                 << bucket_hex(bucket) << ": "
                 << plural(result.entries.size(), "entry", "entries") << " in "
                 << result.usable_bytes << " bytes, "
                 << plural(result.raw_bytes - result.usable_bytes, "byte", "bytes")
                 << " past the last line, seal " << seal_hex(result.seal);
    if (result.raw_bytes > result.usable_bytes) {
        Log::trace() << "HashTree: " << where << ": " << store_root << ": bucket "
                     << bucket_hex(bucket)
                     << ": the torn tail is ignored by readers and cut back by the next "
                        "append (9.4)";
    }
    return result;
}

void
HashTree::set_bucket_state(uint16_t bucket,
                           uint64_t committed_bytes,
                           const std::vector<Entry>& entries,
                           uint32_t flags)
{
    BucketMeta& meta = meta_[bucket];
    meta.byte_size = committed_bytes;
    meta.entry_count = static_cast<uint32_t>(entries.size());
    meta.flags = flags;

    set_leaf(bucket, entries.empty() ? empty_leaf() : leaf_digest(bucket, leaf_entries_of(entries)));
}

uint64_t
HashTree::reconcile_bucket_files(bool read_all)
{
    const auto started = std::chrono::steady_clock::now();
    const std::filesystem::path buckets_dir = std::filesystem::path(store_root_) / "buckets";
    std::error_code ec;
    if (!std::filesystem::exists(buckets_dir, ec)) {
        Log::debug() << "HashTree: " << store_root_ << ": there is no "
                     << buckets_dir.string() << " yet, so the store is empty, took "
                     << elapsed_milliseconds(started) << " ms";
        return 0;
    }

    // Which buckets have a file, so the pass below can tell a bucket the table
    // knows from one whose file went away.
    std::vector<uint8_t> seen(kBucketCount, 0);
    uint64_t rebuilt = 0;
    uint64_t bucket_count = 0;
    uint64_t record_count = 0;
    std::error_code walk_error;
    std::filesystem::recursive_directory_iterator item(buckets_dir, walk_error);
    const std::filesystem::recursive_directory_iterator end;
    for (; item != end; item.increment(walk_error)) {
        if (walk_error) {
            Log::warn() << "HashTree: " << store_root_ << ": the bucket scan stopped early: "
                        << walk_error.message();
            break;
        }
        std::error_code entry_error;
        if (!item->is_regular_file(entry_error))
            continue;

        uint16_t bucket = 0;
        const std::filesystem::path relative =
            std::filesystem::relative(item->path(), buckets_dir, entry_error);
        if (entry_error || !bucket_from_path(relative, bucket)) {
            Log::warn() << "HashTree: " << store_root_ << ": ignoring " << item->path().string()
                        << ": not a bucket file path";
            continue;
        }
        if (!in_shard(bucket)) {
            // A bucket outside the shard this store serves is a leftover: its
            // records belong to a shard this root was split away from, and the
            // retired parent root is where they are kept (14.2 step 6).  It is
            // left exactly as it is -- not read, not served, not rewritten --
            // because this store has no leaf to give it and no business in it.
            Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                        << " is outside the store's shard "
                        << shard_text(root_depth_, shard_bitmask_, shard_value_)
                        << "; leaving " << item->path().string()
                        << " alone, since the half this store gave away is kept by the root it "
                           "was split from";
            continue;
        }
        seen[bucket] = 1;

        // The cheap half of the baseline check of 8.3: a file whose length is
        // still the committed length the table holds is the file the table
        // describes, so it is not read at all.  That is what makes a restart a
        // directory walk plus a short journal replay rather than a scan of the
        // whole store.
        if (!read_all) {
            std::error_code size_error;
            const uint64_t raw = std::filesystem::file_size(item->path(), size_error);
            if (!size_error && raw == meta_[bucket].byte_size) {
                Log::trace() << "HashTree: " << store_root_ << ": bucket "
                             << bucket_hex(bucket) << ": " << raw
                             << " bytes, the length the table holds";
                ++bucket_count;
                continue;
            }
        }

        const BucketFile file = read_bucket(bucket);
        if (file.damaged) {
            ++damaged_buckets_;
            meta_[bucket].flags |= kBucketDamaged;
            Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << " is damaged: " << file.why_damaged;
            continue;
        }
        if (!read_all && file.usable_bytes == meta_[bucket].byte_size) {
            // The file is longer than its baseline only past the last line: a
            // crash mid-append.  Readers stop at the last line and the next
            // append cuts the partial one back (9.4), so the table stands and
            // this is not damage (8.4).
            meta_[bucket].flags |= kBucketTornTail;
            Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                        << ": " << (file.raw_bytes - file.usable_bytes)
                        << " bytes past the last line, ignored by readers and cut back by the "
                           "next append";
            ++bucket_count;
            continue;
        }

        // The file is the authority on which entries exist (8.3), so the table
        // row is rebuilt from it: a longer file is an append whose journal
        // record never landed, and a shorter one a compaction whose record
        // never landed.  The bucket is marked dirty because the checkpoint that
        // next names it has to fsync it first (8.2).
        const char* const why =
            read_all
                ? "the table has no checkpoint to trust"
                : (file.raw_bytes > file.usable_bytes ? "its file is longer than the baseline"
                                                      : "its file is shorter than the baseline");
        // The bits the row takes: the bucket has to be fsynced by the next
        // checkpoint, and bytes past the last line are a tail for the next
        // append to cut back (7.1, 8.2).
        uint32_t flags = kBucketDirty;
        if (file.raw_bytes > file.usable_bytes)
            flags |= kBucketTornTail;
        const BucketMeta previous_meta = meta_[bucket];
        const Hash256 previous_leaf = value(kDepth, bucket);
        set_bucket_state(bucket, file.usable_bytes, file.entries, flags);
        if (change_observer_) {
            // Recovery rebuilds the row from the file, so report the entries
            // the rebuild recovered: all of them when the table had no
            // baseline, the appended suffix when the old prefix still hashes
            // to the old leaf, and the whole bucket when a rewrite or an old
            // update leaves the changed entries indistinguishable.
            const std::size_t old_count = previous_meta.entry_count;
            const std::size_t new_count = file.entries.size();
            bool report_all = false;
            std::size_t report_from = 0;
            if (read_all) {
                report_all = true;
            } else if (new_count > old_count) {
                bool prefix_matches = false;
                if (old_count == 0) {
                    prefix_matches = (previous_leaf == empty_leaf());
                } else {
                    std::vector<LeafEntry> prefix;
                    prefix.reserve(old_count);
                    try {
                        for (std::size_t i = 0; i < old_count; ++i) {
                            LeafEntry leaf_entry;
                            leaf_entry.entry_id = file.entries[i].entry_id;
                            leaf_entry.stored_issued_at = file.entries[i].stored_issued_at();
                            prefix.push_back(leaf_entry);
                        }
                        prefix_matches = (leaf_digest(bucket, prefix) == previous_leaf);
                    } catch (const std::exception&) {
                        prefix_matches = false;
                    }
                }
                if (prefix_matches)
                    report_from = old_count;
                else
                    report_all = true;
            } else if (new_count == old_count) {
                bool changed = true;
                try {
                    const Hash256 new_leaf = new_count == 0
                                                 ? empty_leaf()
                                                 : leaf_digest(bucket, leaf_entries_of(file.entries));
                    changed = (new_leaf != previous_leaf);
                } catch (const std::exception&) {
                    changed = true;
                }
                report_all = changed;
            } else {
                // Fewer entries than the baseline: a compaction or an erasure
                // whose journal record never landed has no new submission to
                // report.
                report_all = false;
            }
            if (report_all) {
                for (const Entry& entry : file.entries)
                    record_recovery_entry(bucket, entry.entry_id);
            } else if (report_from < new_count) {
                for (std::size_t i = report_from; i < new_count; ++i)
                    record_recovery_entry(bucket, file.entries[i].entry_id);
            }
        }
        ++rebuilt;
        ++bucket_count;
        record_count += file.entries.size();
        Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                    << ": rebuilt the table row from its file (" << why << "): "
                    << plural(file.entries.size(), "entry", "entries") << " in "
                    << file.usable_bytes << " bytes, leaf " << value(kDepth, bucket).to_hex()
                    << ", flags " << meta_[bucket].flags;
    }

    // A bucket the table says held entries whose file is gone is damage rather
    // than an empty bucket: the missing file cannot be read as "empty" when the
    // leaf the table holds is not the empty-leaf constant (8.3).  It is left for
    // a sync repair and reported by lookup() as damaged (9.1).
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket) {
        const uint16_t id = static_cast<uint16_t>(bucket);
        if (!in_shard(id))
            continue;  // not a bucket this store serves, so its row is not this store's (14.3)
        if (seen[bucket] != 0 || meta_[bucket].byte_size == 0)
            continue;
        meta_[bucket].flags |= kBucketDamaged;
        ++damaged_buckets_;
        Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(id)
                     << ": the file is missing but the table says it holds "
                     << plural(meta_[bucket].entry_count, "entry", "entries") << " in "
                     << meta_[bucket].byte_size << " bytes";
    }

    Log::debug() << "HashTree: " << store_root_ << ": reconciled "
                 << plural(bucket_count, "bucket", "buckets") << " with the table, "
                 << plural(rebuilt, "row rebuilt", "rows rebuilt") << " around "
                 << plural(record_count, "entry", "entries") << ", "
                 << plural(damaged_buckets_, "damaged bucket", "damaged buckets")
                 << ", took " << elapsed_milliseconds(started) << " ms";
    return rebuilt;
}

HashTree::LookupResult
HashTree::lookup(const Hash256& match_hash) const
{
    return scan(match_hash, "lookup", true);
}

bool
HashTree::contains(const Hash256& match_hash) const
{
    // The same bucket, the same filter and the same damage rules as lookup();
    // one body, so the two can never answer differently.
    return scan(match_hash, "contains", false).found;
}

std::string
HashTree::bucket_disagreement(uint16_t bucket, const BucketFile& file) const
{
    if (file.damaged)
        return file.why_damaged;

    const BucketMeta& meta = meta_[bucket];
    if (!file.exists) {
        // A bucket the table says held entries whose file is gone is damage
        // rather than an empty bucket: the absence of a file cannot be read as
        // "empty" when the table's leaf for it is not the empty-leaf constant
        // (8.3).  A bucket that never had a file is an empty bucket (6.3).
        if (meta.byte_size != 0) {
            return "the file is missing but the table says it holds " +
                   plural(meta.entry_count, "entry", "entries") + " in " +
                   std::to_string(meta.byte_size) + " bytes";
        }
        return std::string();
    }

    if (file.usable_bytes != meta.byte_size) {
        // The committed length through the last LF, in either direction: a
        // longer file is an append whose journal record never landed and a
        // shorter one a compaction whose record never landed (8.3).  A torn tail
        // past the last LF is not this: it is invisible to readers (8.4, 9.1).
        return "its committed length is " + std::to_string(file.usable_bytes) +
               " bytes and the table says " + std::to_string(meta.byte_size);
    }

    // The leaf the table names covers the entries the lines encode, or the
    // empty-leaf constant when the file holds none (6.2, 6.3).  This is the one
    // disagreement the length check cannot see (8.4 invariant 1).
    const Hash256& table_leaf = value(kDepth, bucket);
    const Hash256 actual_leaf =
        file.entries.empty() ? empty_leaf() : leaf_digest(bucket, leaf_entries_of(file.entries));
    if (table_leaf != actual_leaf) {
        return "its lines hash to " + actual_leaf.to_hex() + " and the table holds " +
               table_leaf.to_hex();
    }
    return std::string();
}

HashTree::LookupResult
HashTree::scan(const Hash256& match_hash, const char* operation, bool collect) const
{
    const uint16_t bucket = bucket_of(match_hash);
    if (!in_shard(bucket)) {
        // A hash this store does not serve is not a hash it holds nothing for:
        // the answer would be about the network rather than about this node
        // (9.2), which is why the request is refused rather than answered
        // `not_found` (14.3).
        Log::error() << "HashTree: " << store_root_ << ": " << operation << " " << match_hash.to_hex()
                     << ": bucket " << bucket_hex(bucket) << " is outside the store's shard "
                     << shard_text(root_depth_, shard_bitmask_, shard_value_);
        throw std::invalid_argument(std::string("HashTree::") + operation + ": the match hash " +
                                    match_hash.to_hex() + " is in bucket " + bucket_hex(bucket) +
                                    ", outside the shard this store serves (" +
                                    shard_text(root_depth_, shard_bitmask_, shard_value_) +
                                    "), so it holds no records for it and cannot say it is absent");
    }
    Log::debug() << "HashTree: " << store_root_ << ": " << operation << " " << match_hash.to_hex()
                 << ": bucket " << bucket_hex(bucket);
    const BucketFile file = read_bucket(bucket);
    LookupResult result;

    // The baseline and leaf checks of 9.1, shared with the range read of T16e
    // so the two cannot answer differently about one bucket.  A disagreement is
    // damage rather than a silent choice between memory and disk (8.3).
    const std::string disagreement = bucket_disagreement(bucket, file);
    if (!disagreement.empty()) {
        result.damaged_bucket = true;
        Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " is damaged: " << disagreement;
        return result;
    }
    if (!file.exists)
        return result;  // not_found: an absent file and an empty bucket are one answer (6.3)

    for (const Entry& entry : file.entries) {
        if (entry.match_hash == match_hash) {
            result.found = true;
            if (collect)
                result.entries.push_back(entry);
        }
    }
    if (result.found) {
        Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                     << match_hash.to_hex() << ": found in bucket " << bucket_hex(bucket);
        if (collect) {
            Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                         << match_hash.to_hex() << ": "
                         << plural(result.entries.size(), "entry", "entries") << " returned";
        }
    } else if (file.entries.empty()) {
        Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                     << match_hash.to_hex() << ": bucket " << bucket_hex(bucket)
                     << " holds no entries";
    } else {
        Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                     << match_hash.to_hex() << ": not in bucket " << bucket_hex(bucket)
                     << ": its entries (" << file.entries.size() << ") are other records";
    }
    return result;
}

void
HashTree::require_active(const char* operation) const
{
    if (!quiesced_)
        return;
    throw ProtocolException(
        ERR_STORE_PAUSED,
        std::string("HashTree::") + operation + ": the store at " + store_root_ +
            " is quiesced for an export and refuses writes until it is resumed");
}

void
HashTree::insert(const Entry& entry, InsertOutcome& outcome)
{
    insert_or_append(entry, outcome);
}

void
HashTree::append(const Entry& entry, InsertOutcome& outcome)
{
    insert_or_append(entry, outcome);
}

bool
HashTree::is_storable(const Entry& entry)
{
    // The rule is stored_issued_at()'s, asked rather than restated so the two
    // cannot drift apart.  A throw here is the error case, not the common one:
    // an entry that came from a line or a frame has a time register, and the
    // try costs nothing until one does not.
    try {
        entry.stored_issued_at();
    } catch (const std::invalid_argument&) {
        return false;
    }
    return true;
}

void
HashTree::insert_or_append(const Entry& entry, InsertOutcome& outcome)
{
    require_active("insert_or_append");

    // A submission for another shard is the node's to relay, not this store's to
    // hold (14.3, DQ17), so the single-entry path refuses it rather than storing
    // it in a root that does not serve it.  The batch path reports the same
    // condition as an outcome instead, so one such entry does not fail the
    // thousands around it (9.5).
    const uint16_t bucket = bucket_of(entry.match_hash);
    if (!in_shard(bucket)) {
        Log::error() << "HashTree: " << store_root_ << ": refusing entry "
                     << entry.entry_id.to_hex() << ": bucket " << bucket_hex(bucket)
                     << " is outside the store's shard "
                     << shard_text(root_depth_, shard_bitmask_, shard_value_);
        throw std::invalid_argument(
            "HashTree::insert_or_append: the match hash " + entry.match_hash.to_hex() +
            " is in bucket " + bucket_hex(bucket) +
            ", outside the shard this store serves (" +
            shard_text(root_depth_, shard_bitmask_, shard_value_) +
            "); a submission for another shard is relayed rather than stored (14.3)");
    }

    // Before the log line below, which prints the time register: an entry that
    // cannot supply one is refused here, with a message that names the caller,
    // rather than throwing out of the logging expression or out of a leaf
    // computation with a bucket half written (6.2, 9.4 step 1).
    if (!is_storable(entry)) {
        Log::error() << "HashTree: " << store_root_ << ": refusing entry "
                     << entry.entry_id.to_hex() << " (bucket " << bucket_hex(bucket)
                     << "): its signed core has no non-negative integer \"issuedAt\"";
        throw std::invalid_argument("HashTree::insert_or_append: the entry's signed core has no "
                                    "non-negative integer \"issuedAt\", so its leaf digest cannot "
                                    "be computed and it cannot be stored (6.2)");
    }
    Log::debug() << "HashTree: " << store_root_ << ": storing entry "
                 << entry.entry_id.to_hex() << " (bucket " << bucket_hex(bucket)
                 << ", revision " << entry.revision << ", issuedAt " << entry.stored_issued_at()
                 << ")";
    const std::vector<Entry> entries{entry};
    std::vector<InsertOutcome> outcomes;
    insert_batch(entries, outcomes);
    outcome = outcomes.front();
    Log::debug() << "HashTree: " << store_root_ << ": entry " << entry.entry_id.to_hex() << ": "
                 << outcome_name(outcome.kind);

    // A single submission to a full bucket is refused with the error the
    // protocol names (11, 13.3); the batch path reports the same condition as
    // an outcome so one full bucket does not fail the thousands of entries
    // around it (9.5).
    if (outcome.kind == InsertOutcome::kRejected &&
        meta_[bucket].entry_count >= max_entries_per_bucket_) {
        throw ProtocolException(
            ERR_BUCKET_FULL,
            "bucket " + bucket_hex(bucket) + " holds " +
                std::to_string(meta_[bucket].entry_count) +
                " entries, the configured maximum is " +
                std::to_string(max_entries_per_bucket_));
    }
}

void
HashTree::insert_batch(const std::vector<Entry>& entries,
                       std::vector<InsertOutcome>& outcomes)
{
    require_active("insert_batch");

    // The store's own bounds (7.3, 16.6) come first, because they are the one
    // condition that is about the store rather than about any entry in it, and
    // before the outcomes are sized: a refused batch has no outcome per entry
    // to report.  A violation refuses the whole batch with the protocol's pause
    // error rather than marking each entry kRejected: nothing is wrong with the
    // entries, the store cannot hold them yet, and the answer a client should
    // get is "retry later" (DQ2, 13.3).  Measuring here rather than trusting an
    // earlier measurement is what makes a store whose pressure has cleared
    // accept the next submission, with no timer or operator action needed.
    const SpaceState space = check_space();
    if (space != SpaceState::kOk) {
        Log::warn() << "HashTree: " << store_root_ << ": refusing a batch of "
                    << plural(entries.size(), "entry", "entries") << ": " << space_bound_text();
        throw ProtocolException(ERR_STORE_PAUSED,
                                "the store is not accepting new entries: " + space_bound_text());
    }

    outcomes.assign(entries.size(), InsertOutcome());
    Log::debug() << "HashTree: " << store_root_ << ": batch of "
                 << plural(entries.size(), "entry", "entries")
                 << ", checking for repeats within it";

    // Phase one, without touching a file: an entry that repeats one earlier in
    // this batch is a duplicate of it, not a second line (9.5).  The store's
    // duplicate key is the entry id of 6.1; the (matchHash, revision,
    // fingerprint) rule of DQ2 is the submission handler's, not the store's.
    std::map<std::pair<uint16_t, Hash256>, std::size_t> pending;
    std::map<uint16_t, std::vector<std::size_t>> by_bucket;
    for (std::size_t index = 0; index < entries.size(); ++index) {
        // 9.5 makes this the validation phase, and the one rule the store
        // itself depends on is the time register the leaf digest commits to:
        // an entry that cannot supply one is refused here, with its place in
        // the batch named, before any bucket file is opened or written.
        if (!is_storable(entries[index])) {
            Log::error() << "HashTree: " << store_root_ << ": refusing the batch: entry "
                         << index << " of " << entries.size()
                         << " has no non-negative integer \"issuedAt\" in its signed core";
            throw std::invalid_argument(
                "HashTree::insert_batch: entry " + std::to_string(index) + " of " +
                std::to_string(entries.size()) + " has no non-negative integer \"issuedAt\" in "
                "its signed core, so its leaf digest cannot be computed and the batch cannot be "
                "stored (6.2)");
        }

        const uint16_t bucket = bucket_of(entries[index].match_hash);
        if (!in_shard(bucket)) {
            // 9.5: an entry for another shard is refused without an exception,
            // so the entries of the batch that are this store's are still
            // stored; the node relays such a submission rather than handing it
            // to a store that does not serve its shard (14.3, DQ17).
            outcomes[index].kind = InsertOutcome::kRejected;
            Log::warn() << "HashTree: " << store_root_ << ": entry "
                        << entries[index].entry_id.to_hex() << " of the batch is in bucket "
                        << bucket_hex(bucket) << ", outside the store's shard "
                        << shard_text(root_depth_, shard_bitmask_, shard_value_)
                        << "; refusing it and storing the rest";
            continue;
        }
        const std::pair<uint16_t, Hash256> key{bucket, entries[index].entry_id};
        const auto seen = pending.find(key);
        if (seen != pending.end()) {
            outcomes[index].kind = InsertOutcome::kDuplicate;
            outcomes[index].duplicates.push_back(entries[seen->second]);
            Log::trace() << "HashTree: " << store_root_ << ": entry "
                         << entries[index].entry_id.to_hex() << " in bucket "
                         << bucket_hex(bucket) << " repeats an earlier entry of this batch";
            continue;
        }
        pending.emplace(key, index);
        by_bucket[bucket].push_back(index);
    }

    // Phase two: one read and one write per bucket the batch touches, so a
    // thousand-QSO batch is a few hundred file opens rather than three
    // thousand (9.5).
    Log::debug() << "HashTree: " << store_root_ << ": batch touches "
                 << plural(by_bucket.size(), "bucket", "buckets");
    for (const std::pair<const uint16_t, std::vector<std::size_t>>& group : by_bucket)
        apply_bucket(group.first, group.second, entries, outcomes);

    // Report the write before flush(), because flush() can take a checkpoint
    // past the change and its recovery knowledge (T54, DQ24).  The callback
    // is isolated: an exception it throws must not fail an accepted write.
    notify_observer(collect_changes(entries, outcomes));

    // The commit: every bucket file of the batch is written before any of the
    // batch's journal records is, and the records go to the journal in one
    // append.  That ordering is what makes a crash mid-batch something the
    // baseline check of 8.3 repairs -- the files are ahead of the journal, not
    // behind it (8.2, 9.5).
    flush();

    // One line for the whole batch, so a caller that logs a submission does not
    // have to read the per-bucket lines to find out what happened.
    std::size_t stored = 0;
    std::size_t updated = 0;
    std::size_t duplicates = 0;
    std::size_t refused = 0;
    for (const InsertOutcome& outcome : outcomes) {
        switch (outcome.kind) {
        case InsertOutcome::kNewHash:
        case InsertOutcome::kAppendedHash:
            ++stored;
            break;
        case InsertOutcome::kUpdated:
            ++updated;
            break;
        case InsertOutcome::kDuplicate:
            ++duplicates;
            break;
        case InsertOutcome::kRejected:
            ++refused;
            break;
        }
    }
    if (entries.size() > 1) {
        Log::debug() << "HashTree: " << store_root_ << ": batch of "
                     << plural(entries.size(), "entry", "entries") << ": "
                     << plural(stored, "entry stored", "entries stored") << ", "
                     << plural(updated, "updated", "updated") << ", "
                     << plural(duplicates, "duplicate", "duplicates") << ", "
                     << plural(refused, "refused", "refused");
    }
}

std::vector<HashTree::MatchHashChange>
HashTree::collect_changes(const std::vector<Entry>& entries,
                          const std::vector<InsertOutcome>& outcomes)
{
    std::map<Hash256, std::set<Hash256>> by_hash;
    for (std::size_t index = 0; index < entries.size() && index < outcomes.size(); ++index) {
        switch (outcomes[index].kind) {
        case InsertOutcome::kNewHash:
        case InsertOutcome::kAppendedHash:
        case InsertOutcome::kUpdated:
            by_hash[entries[index].match_hash].insert(entries[index].entry_id);
            break;
        case InsertOutcome::kDuplicate:
        case InsertOutcome::kRejected:
            break;
        }
    }
    std::vector<MatchHashChange> changes;
    changes.reserve(by_hash.size());
    for (const std::pair<const Hash256, std::set<Hash256>>& group : by_hash) {
        MatchHashChange change;
        change.match_hash = group.first;
        change.entry_ids.assign(group.second.begin(), group.second.end());
        changes.push_back(std::move(change));
    }
    return changes;
}

void
HashTree::notify_observer(const std::vector<MatchHashChange>& changes)
{
    if (changes.empty() || !change_observer_)
        return;
    try {
        const ChangeObserver observer = change_observer_;
        observer(changes);
    } catch (const std::exception& e) {
        Log::error() << "HashTree: " << store_root_ << ": the change observer for "
                     << plural(changes.size(), "match hash", "match hashes")
                     << " failed: " << e.what();
    } catch (...) {
        Log::error() << "HashTree: " << store_root_ << ": the change observer for "
                     << plural(changes.size(), "match hash", "match hashes")
                     << " failed with an unknown exception";
    }
}

void
HashTree::set_change_observer(ChangeObserver observer)
{
    change_observer_ = std::move(observer);
}

void
HashTree::record_recovery_entry(uint16_t bucket, const Hash256& entry_id)
{
    recovery_entry_ids_[bucket].insert(entry_id);
}

void
HashTree::emit_recovery_observations()
{
    if (recovery_entry_ids_.empty())
        return;
    std::map<uint16_t, std::set<Hash256>> recovery;
    recovery.swap(recovery_entry_ids_);
    if (!change_observer_)
        return;
    const auto started = std::chrono::steady_clock::now();

    for (const std::pair<const uint16_t, std::set<Hash256>>& bucket_ids : recovery) {
        const uint16_t bucket = bucket_ids.first;
        try {
            const BucketFile file = read_bucket(bucket);
            if (file.damaged) {
                Log::warn() << "HashTree: " << store_root_ << ": recovery observer: bucket "
                            << bucket_hex(bucket) << " is damaged (" << file.why_damaged
                            << "), so its recovered entries cannot be reported";
                continue;
            }
            const std::string disagreement = bucket_disagreement(bucket, file);
            if (!disagreement.empty()) {
                Log::error() << "HashTree: " << store_root_ << ": recovery observer: bucket "
                             << bucket_hex(bucket) << ": " << disagreement;
                continue;
            }
            std::map<Hash256, std::vector<Hash256>> by_hash;
            for (const Entry& entry : file.entries) {
                if (bucket_ids.second.count(entry.entry_id) == 0)
                    continue;
                by_hash[entry.match_hash].push_back(entry.entry_id);
            }
            if (by_hash.empty())
                continue;
            std::vector<MatchHashChange> changes;
            changes.reserve(by_hash.size());
            for (const std::pair<const Hash256, std::vector<Hash256>>& group : by_hash) {
                MatchHashChange change;
                change.match_hash = group.first;
                change.entry_ids = group.second;
                std::sort(change.entry_ids.begin(), change.entry_ids.end());
                changes.push_back(std::move(change));
            }
            notify_observer(changes);
        } catch (const std::exception& e) {
            Log::error() << "HashTree: " << store_root_ << ": recovery observer for bucket "
                         << bucket_hex(bucket) << " failed: " << e.what();
        } catch (...) {
            Log::error() << "HashTree: " << store_root_ << ": recovery observer for bucket "
                         << bucket_hex(bucket) << " failed with an unknown exception";
        }
    }
    Log::debug() << "HashTree: " << store_root_ << ": recovery observations for "
                 << plural(recovery.size(), "bucket", "buckets") << " took "
                 << elapsed_milliseconds(started) << " ms";
}

void
HashTree::for_each_match_hash(const MatchHashVisitor& visitor) const
{
    if (!visitor)
        return;
    const auto started = std::chrono::steady_clock::now();
    const ShardMask served = shard();
    const uint16_t first = served.first_bucket();
    const uint32_t count = served.bucket_count();
    uint64_t buckets_read = 0;
    uint64_t entries_visited = 0;
    uint64_t match_hashes_visited = 0;
    for (uint32_t offset = 0; offset < count; ++offset) {
        const uint16_t bucket = static_cast<uint16_t>(first + offset);
        if (meta_[bucket].entry_count == 0 && meta_[bucket].byte_size == 0)
            continue;
        BucketFile file = read_bucket(bucket);
        const std::string disagreement = bucket_disagreement(bucket, file);
        if (!disagreement.empty()) {
            Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << ": skipped by the full-store iteration: " << disagreement;
            continue;
        }
        if (!file.exists)
            continue;
        ++buckets_read;
        std::sort(file.entries.begin(), file.entries.end(), entry_id_less);
        std::map<Hash256, std::vector<Hash256>> by_hash;
        for (const Entry& entry : file.entries)
            by_hash[entry.match_hash].push_back(entry.entry_id);
        for (const std::pair<const Hash256, std::vector<Hash256>>& group : by_hash) {
            ++match_hashes_visited;
            entries_visited += group.second.size();
            MatchHashChange change;
            change.match_hash = group.first;
            change.entry_ids = group.second;
            if (!visitor(change)) {
                Log::debug() << "HashTree: " << store_root_
                             << ": the full-store iteration visitor stopped the walk in bucket "
                             << bucket_hex(bucket) << " after "
                             << plural(match_hashes_visited, "match hash", "match hashes")
                             << ", took " << elapsed_milliseconds(started) << " ms";
                return;
            }
        }
    }
    Log::debug() << "HashTree: " << store_root_ << ": full-store iteration visited "
                 << plural(match_hashes_visited, "match hash", "match hashes") << " with "
                 << plural(entries_visited, "entry", "entries") << " in "
                 << plural(buckets_read, "bucket file", "bucket files") << ", took "
                 << elapsed_milliseconds(started) << " ms";
}

void
HashTree::apply_bucket(uint16_t bucket,
                       const std::vector<std::size_t>& indices,
                       const std::vector<Entry>& entries,
                       std::vector<InsertOutcome>& outcomes)
{
    const std::filesystem::path path = bucket_file_path(store_root_, bucket);
    const BucketFile file = read_bucket(bucket);
    if (file.damaged) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to write to damaged bucket "
                     << bucket_hex(bucket) << ": " << file.why_damaged;
        throw std::runtime_error("HashTree: bucket " + bucket_hex(bucket) + " of the store at " +
                                 store_root_ + " is damaged (" + file.why_damaged +
                                 "); it must be repaired from a peer before it is written to");
    }

    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                 << ": storing " << plural(indices.size(), "entry", "entries")
                 << " of the batch against the "
                 << plural(file.entries.size(), "entry", "entries") << " already there";

    std::map<Hash256, std::size_t> stored_by_id;
    std::set<Hash256> stored_hashes;
    for (std::size_t index = 0; index < file.entries.size(); ++index) {
        stored_by_id.emplace(file.entries[index].entry_id, index);
        stored_hashes.insert(file.entries[index].match_hash);
    }

    std::vector<Entry> result = file.entries;
    std::vector<std::string> appended;
    // The ids the journal record of this bucket carries: what was added and
    // whose stored copy was replaced.  The record is staged, not written, so
    // the whole batch's records go to the journal after every bucket file of
    // the batch has been written (8.2).
    std::vector<Hash256> added_ids;
    std::vector<Hash256> updated_ids;
    bool rewrite = false;
    for (std::size_t index : indices) {
        const Entry& incoming = entries[index];
        const auto stored = stored_by_id.find(incoming.entry_id);
        if (stored == stored_by_id.end()) {
            if (result.size() >= max_entries_per_bucket_) {
                outcomes[index].kind = InsertOutcome::kRejected;
                Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                            << " holds " << result.size() << " entries, the maximum; refusing "
                            << incoming.entry_id.to_hex();
                continue;
            }
            // 9.3 or 9.4: a match hash the bucket has not held is a new
            // match-hash node, one it has held is another entry for it.  A
            // match-hash node is a grouping inside the leaf, not a tree node.
            const InsertOutcome::Kind kind = stored_hashes.count(incoming.match_hash)
                                                 ? InsertOutcome::kAppendedHash
                                                 : InsertOutcome::kNewHash;
            outcomes[index].kind = kind;
            stored_hashes.insert(incoming.match_hash);

            Entry added = incoming;
            // The receipt time is this node's own, never the sender's (7.2).
            added.submitted = static_cast<uint64_t>(now());
            outcomes[index].stored_at = added.submitted;
            appended.push_back(added.to_line());
            added_ids.push_back(added.entry_id);
            result.push_back(added);
            Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << ": entry " << incoming.entry_id.to_hex() << " is "
                         << outcome_name(kind);
            continue;
        }

        Entry& previous = result[stored->second];
        const std::uint64_t incoming_time = incoming.stored_issued_at();
        const std::uint64_t stored_time = previous.stored_issued_at();
        if (incoming_time <= stored_time) {
            // The stored copy already carries this time or a later one, so the
            // incoming one adds nothing (9.4 step 2).
            outcomes[index].kind = InsertOutcome::kDuplicate;
            outcomes[index].stored_at = previous.submitted;
            outcomes[index].duplicates.push_back(previous);
            Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << ": entry " << incoming.entry_id.to_hex()
                         << " is a duplicate: its issuedAt " << incoming_time
                         << " is not later than the stored " << stored_time;
            continue;
        }

        // The same award, framed later: the stored copy becomes the incoming
        // one, because the time register takes the greatest value (6.1, 9.4).
        // The node keeps the receipt time it first recorded for this id.
        Entry replaced = incoming;
        replaced.submitted = previous.submitted;
        previous = replaced;
        rewrite = true;
        updated_ids.push_back(incoming.entry_id);
        outcomes[index].kind = InsertOutcome::kUpdated;
        outcomes[index].stored_at = replaced.submitted;
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": entry " << incoming.entry_id.to_hex()
                     << ": replacing the stored copy, issuedAt " << stored_time << " -> "
                     << incoming_time << ", receipt time kept at " << replaced.submitted;
    }

    if (appended.empty() && !rewrite) {
        // Nothing changed: every entry of this group was already stored or was
        // refused, so the file and the table are left exactly as they are.
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " unchanged, " << plural(indices.size(), "entry", "entries")
                     << " considered";
        return;
    }

    uint64_t committed_bytes = 0;
    // The seal the file ends up carrying: an append leaves the header's alone,
    // a rewrite gives it a new one (7.1).  The journal record carries it, which
    // is what lets a later compaction replay tell whether the rename it
    // expected happened (16.5, T16d).
    uint64_t seal = file.seal;
    if (file.exists && !rewrite) {
        // A pure append, through the file the store already knows.  The
        // bucket's own lock is held while it is written (9.4 step 4); the
        // process-wide writer lock already excludes a second process, and this
        // is what keeps a cooperating tool out of the middle of an append.
        std::unique_ptr<PlatformFile> handle =
            Platform::instance().open_for_append(path.string());
        handle->lock();
        const uint64_t current = handle->size();
        if (current < file.usable_bytes) {
            // The file shrank between the read and the append: something other
            // than this store touched it, and appending would write a line
            // after a file whose remaining content no longer matches the table.
            throw std::runtime_error(
                "HashTree: bucket " + bucket_hex(bucket) + " of the store at " + store_root_ +
                " shrank from " + std::to_string(file.usable_bytes) + " to " +
                std::to_string(current) + " bytes while it was being written; it must be "
                "repaired from a peer");
        }
        if (current > file.usable_bytes) {
            // 9.4 step 5, before every append and not only at open: a crash
            // between two appends must not merge two entries into one
            // unparseable line (19.2).
            const uint64_t discarded = current - file.usable_bytes;
            Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                        << ": repaired a torn tail, discarding " << discarded << " bytes";
            handle->truncate(file.usable_bytes);
            ++repaired_tails_;
        }
        std::string text;
        for (const std::string& line : appended)
            text += line;
        handle->append(text);
        handle->unlock();
        committed_bytes = file.usable_bytes + text.size();
    } else {
        // A new bucket, or a rewrite after an update (9.4 step 6): the whole
        // file is written, header first, and renamed into place.  The header
        // carries the count and leaf of what the file then holds (7.1), so it
        // is accurate at every rewrite and historical after an append.
        //
        // The bucket's own lock is not taken here: the destination must not be
        // open across the rename (a locked handle would make MoveFileEx over it
        // fail on Windows), and the process that holds writer.lock is the only
        // writer there can be.  T16d revisits this for compaction, whose window
        // is longer.
        seal = new_seal();
        const Hash256 leaf =
            result.empty() ? empty_leaf() : leaf_digest(bucket, leaf_entries_of(result));
        std::string text =
            header_line(bucket, static_cast<uint32_t>(result.size()), leaf, seal);
        for (const Entry& entry : result)
            text += entry.to_line();
        // Not durable: this is a rewrite the submit path can reach, and DQ3
        // keeps every fsync out of that path.  The next checkpoint syncs it.
        replace_bucket_file(store_root_, bucket, seal, text, false);
        committed_bytes = text.size();
    }

    set_bucket_state(bucket, committed_bytes, result, kBucketDirty);
    stage_journal_record(bucket, result.size(), committed_bytes, seal, value(kDepth, bucket),
                         std::vector<Hash256>(), added_ids, updated_ids);
    const char* const action = !file.exists ? "created"
                                            : (rewrite ? "rewrote" : "appended to");
    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << action << " " << plural(result.size(), "entry", "entries") << " in "
                 << committed_bytes << " bytes (" << appended.size() << " added), leaf "
                 << value(kDepth, bucket).to_hex() << ", flags "
                 << bucket_meta(bucket).flags;
}

// ---------------------------------------------------------------------------
// The sync read paths (9, 12.2, 13, T16e)
// ---------------------------------------------------------------------------

void
HashTree::summaries(uint16_t bucket_start,
                    uint16_t bucket_end,
                    std::vector<BucketSummary>& out) const
{
    if (bucket_start > bucket_end) {
        throw std::invalid_argument("HashTree::summaries: bucket " + bucket_hex(bucket_start) +
                                    " is past bucket " + bucket_hex(bucket_end));
    }
    check_shard_range(bucket_start, bucket_end, "summaries");

    const uint32_t range = static_cast<uint32_t>(bucket_end) - bucket_start + 1;
    Log::debug() << "HashTree: " << store_root_ << ": summaries for buckets "
                 << bucket_hex(bucket_start) << " to " << bucket_hex(bucket_end) << " ("
                 << plural(range, "bucket", "buckets") << "), built from the table and the bucket "
                 << "metadata without reading a file";

    const std::size_t first = out.size();
    uint64_t entries_counted = 0;
    uint64_t damaged = 0;
    for (uint32_t bucket = bucket_start; bucket <= bucket_end; ++bucket) {
        const uint16_t id = static_cast<uint16_t>(bucket);
        const BucketMeta& meta = meta_[id];
        const bool damaged_row = (meta.flags & kBucketDamaged) != 0;
        if (damaged_row)
            ++damaged;
        if (meta.entry_count == 0) {
            // An empty bucket is not reported at all: the sparse tree's absence
            // of a row is the empty-leaf value it would report (6.3).
            continue;
        }

        BucketSummary row;
        row.bucket = id;
        row.count = meta.entry_count;
        row.leaf_digest = value(kDepth, id);
        out.push_back(row);
        entries_counted += row.count;
        Log::trace() << "HashTree: " << store_root_ << ": summary of bucket " << bucket_hex(id)
                     << ": " << plural(row.count, "entry", "entries") << " in " << meta.byte_size
                     << " bytes, leaf " << row.leaf_digest.to_hex() << ", flags " << meta.flags
                     << (damaged_row ? ", which is what the table holds for a damaged bucket"
                                     : "");
    }

    Log::debug() << "HashTree: " << store_root_ << ": summary of buckets " << bucket_hex(bucket_start)
                 << " to " << bucket_hex(bucket_end) << ": appended "
                 << plural(out.size() - first, "non-empty bucket row", "non-empty bucket rows")
                 << " of " << plural(range, "bucket", "buckets") << " covering "
                 << plural(entries_counted, "entry", "entries") << ", "
                 << plural(damaged, "damaged bucket", "damaged buckets");
}

void
HashTree::lookup_range(uint16_t bucket_start,
                       uint16_t bucket_end,
                       const std::function<bool(const Entry&)>& visitor) const
{
    const auto started = std::chrono::steady_clock::now();
    if (bucket_start > bucket_end) {
        throw std::invalid_argument("HashTree::lookup_range: bucket " + bucket_hex(bucket_start) +
                                    " is past bucket " + bucket_hex(bucket_end));
    }
    check_shard_range(bucket_start, bucket_end, "lookup_range");

    const uint32_t range = static_cast<uint32_t>(bucket_end) - bucket_start + 1;
    Log::debug() << "HashTree: " << store_root_ << ": range read of buckets "
                 << bucket_hex(bucket_start) << " to " << bucket_hex(bucket_end) << " ("
                 << plural(range, "bucket", "buckets") << ")";

    uint64_t buckets_read = 0;
    uint64_t buckets_empty = 0;
    uint64_t buckets_damaged = 0;
    uint64_t entries_streamed = 0;
    for (uint32_t bucket = bucket_start; bucket <= bucket_end; ++bucket) {
        const uint16_t id = static_cast<uint16_t>(bucket);
        BucketFile file = read_bucket(id);

        const std::string disagreement = bucket_disagreement(id, file);
        if (!disagreement.empty()) {
            // The lines cannot be trusted and must not be served as if they were
            // the set the table describes.  The walk goes on rather than failing
            // the session: one unreadable file must not stop the sync of the
            // thousands of records around it, and what repairs this bucket is a
            // session in the other direction (8.3, 9.1).
            ++buckets_damaged;
            Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(id)
                         << ": skipped by a range read: " << disagreement;
            continue;
        }
        if (!file.exists) {
            // An absent file is the empty bucket, which has no line to stream
            // (6.3).
            ++buckets_empty;
            continue;
        }

        // The fetch order of 13: by entry id within the bucket, so a cursor
        // naming the last entry of a page is a total order both sides agree on.
        // The file's own order is arrival order, which differs between nodes
        // (9.1).
        std::sort(file.entries.begin(), file.entries.end(), entry_id_less);
        ++buckets_read;
        Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(id)
                     << ": streaming " << plural(file.entries.size(), "entry", "entries")
                     << " of the bucket file in entry id order";
        for (const Entry& entry : file.entries) {
            // Every stored entry is effective in M5, so the walk streams every
            // line.  The cutoff of 16.2 and the disqualification set of 16.3
            // filter here once they exist (6.2, 16.4).
            ++entries_streamed;
            Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(id)
                         << ": streaming entry " << entry.entry_id.to_hex() << " (match hash "
                         << entry.match_hash.to_hex() << ", revision " << entry.revision
                         << ", issuedAt " << entry.stored_issued_at() << ", submitted "
                         << entry.submitted << ")";
            if (!visitor(entry)) {
                Log::debug() << "HashTree: " << store_root_ << ": the range visitor stopped the walk"
                             << " in bucket " << bucket_hex(id) << " after "
                             << plural(entries_streamed, "entry", "entries") << " of "
                             << plural(buckets_read, "bucket file", "bucket files")
                             << ": the last entry sent is " << entry.entry_id.to_hex()
                             << ", took " << elapsed_milliseconds(started) << " ms";
                return;
            }
        }
    }

    Log::debug() << "HashTree: " << store_root_ << ": range of buckets "
                 << bucket_hex(bucket_start) << " to " << bucket_hex(bucket_end) << ": streamed "
                 << plural(entries_streamed, "entry", "entries") << " from "
                 << plural(buckets_read, "bucket file", "bucket files") << ", "
                 << plural(buckets_empty, "empty bucket", "empty buckets") << ", "
                 << plural(buckets_damaged, "damaged bucket", "damaged buckets") << ", took "
                 << elapsed_milliseconds(started) << " ms";
}

void
HashTree::check_shard_range(uint16_t bucket_start,
                            uint16_t bucket_end,
                            const char* operation) const
{
    if (in_shard(bucket_start) && in_shard(bucket_end))
        return;
    Log::error() << "HashTree: " << store_root_ << ": " << operation << ": buckets "
                 << bucket_hex(bucket_start) << " to " << bucket_hex(bucket_end)
                 << " are not all inside the store's shard "
                 << shard_text(root_depth_, shard_bitmask_, shard_value_);
    throw std::invalid_argument(std::string("HashTree::") + operation + ": the range " +
                                bucket_hex(bucket_start) + " to " + bucket_hex(bucket_end) +
                                " is not one the store serves (" +
                                shard_text(root_depth_, shard_bitmask_, shard_value_) +
                                "), so it cannot answer for all of it (14.3)");
}

void
HashTree::child_values(unsigned level,
                       uint32_t pos,
                       unsigned span,
                       std::vector<ChildValue>& out) const
{
    if (level > kDepth) {
        throw std::out_of_range("HashTree::child_values: level " + std::to_string(level) +
                                " is past the depth " + std::to_string(kDepth));
    }
    if (level < root_depth_) {
        // A node above the shard root is one this store does not hold: a compare
        // between peers of the same shard starts at that root, and one that asks
        // higher is asking about a region neither maintains (6.5).
        throw std::out_of_range("HashTree::child_values: level " + std::to_string(level) +
                                " is above the shard root at depth " +
                                std::to_string(root_depth_));
    }
    if (span > kDepth - level) {
        throw std::invalid_argument("HashTree::child_values: a span of " + std::to_string(span) +
                                    " below level " + std::to_string(level) +
                                    " reaches past the leaves at depth " +
                                    std::to_string(kDepth));
    }
    if (pos >= (1u << level)) {
        throw std::out_of_range("HashTree::child_values: position " + std::to_string(pos) +
                                " is outside level " + std::to_string(level));
    }
    const uint32_t shard_first = shard_first_position(level);
    if (pos < shard_first || pos - shard_first >= shard_width(level)) {
        throw std::out_of_range("HashTree::child_values: position " + std::to_string(pos) +
                                " at level " + std::to_string(level) +
                                " is outside the store's shard " +
                                shard_text(root_depth_, shard_bitmask_, shard_value_));
    }

    // The descendants are the contiguous run of the level below the span that
    // the node's subtree owns: the node at (level, pos) covers positions
    // pos * 2^span .. pos * 2^span + 2^span - 1 of level level + span (8.1).
    const unsigned descendant_level = level + span;
    const uint32_t base = static_cast<uint32_t>(pos << span);
    const uint32_t width = 1u << span;

    const std::size_t first = out.size();
    uint32_t empty = 0;
    for (uint32_t index = 0; index < width; ++index) {
        const Hash256& descendant = value(descendant_level, base + index);
        if (is_empty_subtree_value(descendant_level, descendant)) {
            // An empty subtree is a value, not an absence (6.3), so it is
            // counted for the line below rather than reported as a child.
            ++empty;
            continue;
        }

        ChildValue child;
        child.index = static_cast<uint16_t>(index);
        child.value = descendant;
        out.push_back(child);
        Log::trace() << "HashTree: " << store_root_ << ": child " << child.index << " of node " << pos
                     << " at level " << level << ": value " << child.value.to_hex();
    }

    const std::size_t found = out.size() - first;
    Log::debug() << "HashTree: " << store_root_ << ": children of node " << pos << " at level "
                 << level << " (span " << span << "): "
                 << plural(found, "non-empty child", "non-empty children") << " of " << width
                 << " at level " << descendant_level << ", "
                 << plural(empty, "empty subtree", "empty subtrees");
}

bool
HashTree::is_empty_subtree_value(unsigned level, const Hash256& value) const
{
    // empty_subtree() validates the level, so a level past the depth throws
    // std::invalid_argument from there.
    return value == empty_subtree(level);
}

// ---------------------------------------------------------------------------
// Shards: the subtree a store serves (6.5, 14, 15, T16f)
// ---------------------------------------------------------------------------

HashTree::ShardMask
HashTree::shard() const
{
    ShardMask mask;
    mask.bitmask = shard_bitmask_;
    mask.value = shard_value_;
    return mask;
}

const Hash256&
HashTree::shard_root() const
{
    // The table of a sharded store starts at its shard root, so the value two
    // peers serving that shard compare is the table's own index 0 (6.5).
    return root();
}

HashTree::ShardReady
HashTree::shard_readiness() const
{
    if (root_depth_ >= kDepth) {
        Log::error() << "HashTree: " << store_root_ << ": the store serves "
                     << shard_text(root_depth_, shard_bitmask_, shard_value_)
                     << ", which is a single bucket and cannot be split";
        throw std::invalid_argument(std::string("HashTree::shard_readiness: the store serves ") +
                                    shard_text(root_depth_, shard_bitmask_, shard_value_) +
                                    ", a single bucket, which cannot be split");
    }

    ShardMask low;
    ShardMask high;
    shard().children(low, high);

    // The report is the metadata array's own numbers, so it costs a pass over
    // the shard's bucket rows and reads nothing (14.2 step 1).
    ShardReady ready;
    const uint32_t count = 1u << (kDepth - root_depth_);
    for (uint32_t index = 0; index < count; ++index) {
        const uint16_t bucket = static_cast<uint16_t>(shard_value_ + index);
        const BucketMeta& meta = meta_[bucket];
        if (meta.byte_size == 0 && meta.entry_count == 0)
            continue;
        if (low.contains(bucket)) {
            ready.records0 += meta.entry_count;
            ready.bytes0 += meta.byte_size;
        } else {
            ready.records1 += meta.entry_count;
            ready.bytes1 += meta.byte_size;
        }
    }
    Log::debug() << "HashTree: " << store_root_ << ": readiness of a split of "
                 << shard_text(root_depth_, shard_bitmask_, shard_value_) << ": "
                 << shard_text(low.depth(), low.bitmask, low.value) << " would hold "
                 << plural(static_cast<std::size_t>(ready.records0), "record", "records") << " in "
                 << ready.bytes0 << " bytes, "
                 << shard_text(high.depth(), high.bitmask, high.value) << " would hold "
                 << plural(static_cast<std::size_t>(ready.records1), "record", "records") << " in "
                 << ready.bytes1 << " bytes";
    return ready;
}

void
HashTree::refit_table(unsigned root_depth, uint16_t shard_value, const char* operation)
{
    // What the store holds, read from the table that is about to be replaced:
    // every bucket of the current shard whose leaf is not the empty-leaf
    // constant.  The caller has checked that each of them is inside the new
    // shard, so none is dropped by the move.
    std::vector<std::pair<uint16_t, Hash256>> leaves;
    const uint32_t count = 1u << (kDepth - root_depth_);
    for (uint32_t index = 0; index < count; ++index) {
        const uint16_t bucket = static_cast<uint16_t>(shard_value_ + index);
        const Hash256& leaf = values_[table_index(kDepth, bucket)];
        if (leaf != empty_leaf())
            leaves.emplace_back(bucket, leaf);
    }

    Log::debug() << "HashTree: " << store_root_ << ": " << operation << ": moving "
                 << shard_text(root_depth_, shard_bitmask_, shard_value_) << " to "
                 << shard_text(root_depth, shard_mask_of(root_depth), shard_value) << ", keeping "
                 << plural(leaves.size(), "non-empty bucket", "non-empty buckets");

    // The new table: seeded with the empty tree for the new depth, which is what
    // makes a level the shard does not reach absent rather than stale, then the
    // leaves that survive are placed at their shard-relative indexes and the
    // interior nodes are computed from them (6.5, 15 step 1).
    root_depth_ = root_depth;
    shard_bitmask_ = shard_mask_of(root_depth);
    shard_value_ = shard_value;
    allocate_table(root_depth_);
    for (const std::pair<uint16_t, Hash256>& leaf : leaves) {
        values_[table_index(kDepth, leaf.first)] = leaf.second;
        Log::trace() << "HashTree: " << store_root_ << ": " << operation << ": bucket "
                     << bucket_hex(leaf.first) << ": leaf " << leaf.second.to_hex()
                     << " placed at table index " << table_index(kDepth, leaf.first);
    }
    recompute_interior_nodes();
}

void
HashTree::move_to_root_depth(uint8_t new_root_depth, uint16_t new_shard_value)
{
    require_active("move_to_root_depth");
    check_shard_mask(new_root_depth, shard_mask_of(new_root_depth), new_shard_value,
                     "move_to_root_depth");

    if (new_root_depth == root_depth_ && new_shard_value == shard_value_) {
        // The move a second run of a split or a join asks for, and the reason it
        // is harmless: the shard is already the one named (D10).
        Log::debug() << "HashTree: " << store_root_ << ": move_to_root_depth: the store already "
                     << "serves " << shard_text(root_depth_, shard_bitmask_, shard_value_)
                     << ", so there is nothing to move";
        return;
    }

    // 14.2 step 6: one root, one shard.  A store that keeps a record the new
    // shard does not serve would be answering as that shard while holding
    // another's data, and nothing would ever take the record away again.  The
    // way to make a store a shard of a parent it served before is to export the
    // half it keeps to a fresh root, so a caller that hits this has chosen the
    // wrong primitive rather than found an impossible move.
    const uint16_t new_mask = shard_mask_of(new_root_depth);
    for (uint32_t index = 0; index < (1u << (kDepth - root_depth_)); ++index) {
        const uint16_t bucket = static_cast<uint16_t>(shard_value_ + index);
        const BucketMeta& meta = meta_[bucket];
        if (meta.byte_size == 0 && meta.entry_count == 0)
            continue;
        if ((bucket & new_mask) == new_shard_value)
            continue;
        Log::error() << "HashTree: " << store_root_ << ": refusing to move to "
                     << shard_text(new_root_depth, new_mask, new_shard_value) << ": bucket "
                     << bucket_hex(bucket) << " holds " << plural(meta.entry_count, "record",
                                                                  "records")
                     << " in " << meta.byte_size << " bytes and is outside that shard";
        throw std::runtime_error(
            "HashTree::move_to_root_depth: bucket " + bucket_hex(bucket) + " of the store at " +
            store_root_ + " holds records and is outside " +
            shard_text(new_root_depth, new_mask, new_shard_value) +
            "; a store serves one shard, so the half it keeps is exported to a fresh root with "
            "export_shard() instead of a move in place (14.2 step 6)");
    }

    refit_table(new_root_depth, new_shard_value, "move_to_root_depth");

    // The shard is the store's identity now, and the checkpoint is where that
    // identity is durable (8.2): it names the new shard, so a restart serves it,
    // and truncating the journal with it keeps records of the old table's shape
    // from being replayed onto the new one.
    checkpoint(true);
    Log::info() << "HashTree: " << store_root_ << ": moved to "
                << shard_text(root_depth_, shard_bitmask_, shard_value_) << ", shard root "
                << root().to_hex() << ", epoch " << epoch_ << ", "
                << plural(values_.size(), "table value", "table values");
}

std::vector<HashTree::ShardBucket>
HashTree::shard_buckets(const ShardMask& shard) const
{
    std::vector<ShardBucket> buckets;
    const uint32_t count = shard.bucket_count();
    for (uint32_t index = 0; index < count; ++index) {
        const uint16_t bucket = static_cast<uint16_t>(shard.first_bucket() + index);
        const BucketMeta& meta = meta_[bucket];
        if (meta.byte_size == 0 && meta.entry_count == 0)
            continue;  // no file, so nothing to copy: an empty bucket is an absence (6.3)
        ShardBucket row;
        row.bucket = bucket;
        row.byte_size = meta.byte_size;
        buckets.push_back(row);
    }
    return buckets;
}

void
HashTree::export_shard(const std::string& dest_root, const ShardMask& shard)
{
    const auto started = std::chrono::steady_clock::now();
    const unsigned depth = shard.depth();
    check_shard_mask(static_cast<uint8_t>(depth), shard.bitmask, shard.value, "export_shard");
    if (dest_root.empty()) {
        throw std::invalid_argument("HashTree::export_shard: the destination root is empty");
    }
    if (depth < root_depth_ || (shard.value & shard_bitmask_) != shard_value_) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to export "
                     << shard_text(depth, shard.bitmask, shard.value)
                     << ": the store serves " << shard_text(root_depth_, shard_bitmask_,
                                                            shard_value_)
                     << ", which does not contain it";
        throw std::invalid_argument(
            std::string("HashTree::export_shard: the shard ") +
            shard_text(depth, shard.bitmask, shard.value) + " is not one of " +
            shard_text(root_depth_, shard_bitmask_, shard_value_) +
            " (14.2 step 2: a node exports a shard of its own)");
    }

    // The destination has to be a root nothing is serving: this store's own root
    // or one inside it, an existing store, or a directory holding anything at
    // all is refused rather than written over.
    const std::filesystem::path dest(dest_root);
    if (dest_root == store_root_ || path_is_within(store_root_, dest) ||
        path_is_within(dest, store_root_)) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to export into "
                     << dest_root << ": it is this store's own root or lies inside it";
        throw std::invalid_argument("HashTree::export_shard: the destination " + dest_root +
                                    " is the store's own root or lies inside it");
    }
    {
        std::error_code ec;
        if (std::filesystem::exists(dest, ec)) {
            if (!std::filesystem::is_directory(dest, ec)) {
                throw std::runtime_error("HashTree::export_shard: the destination " + dest_root +
                                         " exists and is not a directory");
            }
            std::filesystem::directory_iterator first(dest, ec);
            if (ec) {
                throw std::runtime_error("HashTree::export_shard: cannot read the destination " +
                                         dest_root + ": " + ec.message());
            }
            if (first != std::filesystem::directory_iterator()) {
                Log::error() << "HashTree: " << store_root_ << ": refusing to export into "
                             << dest_root << ": it is not empty";
                throw std::runtime_error("HashTree::export_shard: the destination " + dest_root +
                                         " is not empty, so it already holds a store or files "
                                         "that would be overwritten");
            }
        }
    }

    const std::vector<ShardBucket> buckets = shard_buckets(shard);
    Log::debug() << "HashTree: " << store_root_ << ": exporting "
                 << shard_text(depth, shard.bitmask, shard.value) << " to " << dest_root << ": "
                 << plural(buckets.size(), "bucket file", "bucket files") << " to copy";

    // The layout, the metadata file and the destination's writer lock: the lock
    // is what keeps a node from starting on a half-written export, and holding
    // it until the checkpoint is renamed is what makes the export either a
    // complete root or one this store will copy again (7, 14.2 step 2, 22).
    create_store_layout(dest_root);
    ensure_meta(dest_root);
    const std::filesystem::path lock_path = dest / "writer.lock";
    std::unique_ptr<PlatformFile> dest_lock = Platform::instance().open_for_append(lock_path.string());
    if (!dest_lock->try_lock()) {
        throw std::runtime_error("HashTree::export_shard: another process holds " +
                                 lock_path.string() + ", so the store at " + dest_root +
                                 " is in use; refusing to write an export over it");
    }

    uint64_t copied_bytes = 0;
    for (const ShardBucket& row : buckets) {
        const std::filesystem::path path = bucket_file_path(store_root_, row.bucket);
        // The one check the copy cannot make for itself: a file that is missing
        // or shorter than the committed length the table holds would make the
        // export a silent subset, which is the one thing an export may not be.
        // A file that is *longer* is a torn tail, which is legal and is copied
        // with the rest (8.4); a file whose lines cannot be parsed is copied as
        // it stands, and the exported store reports it damaged, which is the
        // same statement the source would make about it (8.3).
        std::error_code size_error;
        const uint64_t length = std::filesystem::file_size(path, size_error);
        if (size_error || length < row.byte_size) {
            Log::error() << "HashTree: " << store_root_ << ": refusing to export bucket "
                         << bucket_hex(row.bucket) << ": " << path.string() << " is "
                         << (size_error ? size_error.message()
                                        : std::to_string(length) + " bytes")
                         << " and the table says " << row.byte_size;
            throw std::runtime_error("HashTree::export_shard: bucket " + bucket_hex(row.bucket) +
                                     " of the store at " + store_root_ +
                                     " is missing or smaller than the table says; it must be "
                                     "repaired from a peer before it is exported");
        }

        // Byte for byte: nothing about a bucket depends on the tree above it, so
        // the copy is the same lines, the same header and the same seal (14.2
        // step 2, D3).  It goes through tmp/ and a rename, so an interrupted
        // export leaves no file rather than half of one (7, D8).
        //
        // The source is read through the platform's handle, as every other
        // bucket read is, so this is one more open that refuses to follow a
        // symbolic link where a bucket file belongs (7.3): a link here would
        // copy the file it points at into the export.  The bytes are taken as
        // they stand, a torn tail and all, because an export is a copy and not
        // a repair.
        std::string text;
        try {
            std::unique_ptr<PlatformFile> file =
                Platform::instance().open_for_append(path.string());
            const uint64_t length = file->size();
            text.resize(length);
            const std::size_t read = read_from_start(*file, text);
            if (read != text.size()) {
                throw std::runtime_error("short read: " + std::to_string(read) + " of " +
                                         std::to_string(text.size()) + " bytes");
            }
        } catch (const std::runtime_error& e) {
            throw std::runtime_error("HashTree::export_shard: cannot read " + path.string() +
                                     " of the store at " + store_root_ + ": " + e.what());
        }
        replace_bucket_file(dest_root, row.bucket, new_seal(), text, false);
        copied_bytes += text.size();
        Log::trace() << "HashTree: " << store_root_ << ": export of bucket "
                     << bucket_hex(row.bucket) << ": " << text.size() << " bytes copied to "
                     << dest_root;
    }

    // The checkpoint last, so the root the export leaves is either a subset of
    // the shard with no statement about the whole of it, or the shard: a crash
    // before this write leaves the bucket files alone, and a sync completes them
    // (14.3, D8).  It is written through tmp/ and a rename for the same reason,
    // and it is the one file of the export that is synced.
    const std::string checkpoint = checkpoint_bytes_for(depth, shard.value);
    const std::filesystem::path checkpoint_path = dest / "nodes.dqvn";
    const std::filesystem::path checkpoint_temp = dest / "tmp" / "nodes.tmp";
    {
        std::unique_ptr<PlatformFile> file =
            Platform::instance().open_for_append(checkpoint_temp.string());
        file->truncate(0);
        file->append(checkpoint);
        file->sync();
    }
    Platform::instance().rename_file(checkpoint_temp.string(), checkpoint_path.string());
    Platform::instance().sync_directory(dest_root);

    Log::info() << "HashTree: " << store_root_ << ": exported "
                << shard_text(depth, shard.bitmask, shard.value) << " to " << dest_root << ": "
                << plural(buckets.size(), "bucket file", "bucket files") << ", " << copied_bytes
                << " bytes, checkpoint " << checkpoint.size() << " bytes, shard root "
                << value(depth, shard_position(shard.value, depth)).to_hex();
    Log::debug() << "HashTree: " << store_root_ << ": export to " << dest_root << " took "
                 << elapsed_milliseconds(started) << " ms";
}

void
HashTree::import_store(const std::string& src_root)
{
    const auto started = std::chrono::steady_clock::now();
    require_active("import_store");
    if (src_root.empty())
        throw std::invalid_argument("HashTree::import_store: the source root is empty");
    const std::filesystem::path src(src_root);
    if (src_root == store_root_ || path_is_within(store_root_, src) ||
        path_is_within(src, store_root_)) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to import from " << src_root
                     << ": it is this store's own root or lies inside it";
        throw std::invalid_argument("HashTree::import_store: the source " + src_root +
                                    " is the store's own root or lies inside it");
    }

    // What a store root is: the directory its bucket files are under.  Its
    // checkpoint and metadata are not required -- a directory of bucket files is
    // a store (8.3) -- and its absence is what says the path is not a store at
    // all rather than one that is empty.
    const std::filesystem::path src_buckets = src / "buckets";
    std::error_code ec;
    if (!std::filesystem::is_directory(src_buckets, ec)) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to import from " << src_root
                     << ": it has no " << src_buckets.string() << " directory";
        throw std::runtime_error("HashTree::import_store: " + src_root +
                                 " is not a store root: it has no buckets directory");
    }

    // The shard the source's checkpoint names, which is what a root built from
    // an export serves (14.2 step 3, 22).  A source with no readable checkpoint
    // is the whole tree, because a checkpoint is where a shard is written down
    // (8.2).
    dqvn::HashTree::ShardMask source_shard;
    std::string why;
    const bool source_named = read_checkpoint_shard(src_root, source_shard, why);
    const unsigned source_depth = source_shard.depth();
    if (source_named) {
        Log::debug() << "HashTree: " << store_root_ << ": the source " << src_root << " serves "
                     << shard_text(source_depth, source_shard.bitmask, source_shard.value);
    } else {
        Log::debug() << "HashTree: " << store_root_ << ": the source " << src_root << " names no "
                        "shard (" << why << "), so it is taken as the whole tree";
    }

    // What the source holds, in ascending bucket order so an import runs the same
    // way twice (D10).
    std::vector<uint16_t> buckets;
    std::error_code walk_error;
    std::filesystem::recursive_directory_iterator item(src_buckets, walk_error);
    const std::filesystem::recursive_directory_iterator end;
    for (; item != end; item.increment(walk_error)) {
        if (walk_error) {
            throw std::runtime_error("HashTree::import_store: the scan of " + src_buckets.string() +
                                     " stopped early: " + walk_error.message());
        }
        std::error_code entry_error;
        if (!item->is_regular_file(entry_error))
            continue;
        uint16_t bucket = 0;
        const std::filesystem::path relative =
            std::filesystem::relative(item->path(), src_buckets, entry_error);
        if (entry_error || !bucket_from_path(relative, bucket)) {
            Log::warn() << "HashTree: " << store_root_ << ": ignoring " << item->path().string()
                        << " of the source " << src_root << ": not a bucket file path";
            continue;
        }
        buckets.push_back(bucket);
    }
    std::sort(buckets.begin(), buckets.end());
    buckets.erase(std::unique(buckets.begin(), buckets.end()), buckets.end());

    if (buckets.empty()) {
        Log::info() << "HashTree: " << store_root_ << ": the source " << src_root
                    << " holds no bucket files, so there is nothing to import";
        return;
    }

    // A source whose files do not agree with its own checkpoint -- a bucket
    // outside the shard it names -- is one whose shard cannot be believed, and
    // it is refused before the destination is moved to it.  The files are the
    // authority on which entries exist (8.3), but the shard is only written
    // down in the checkpoint (8.2), so a disagreement there is a root that has
    // been assembled by hand or half-split, and merging part of it quietly is
    // what this refusal prevents.
    if (source_named) {
        for (uint16_t bucket : buckets) {
            if (source_shard.contains(bucket))
                continue;
            Log::error() << "HashTree: " << store_root_ << ": refusing to import from " << src_root
                         << ": its bucket " << bucket_hex(bucket)
                         << " is outside the shard its checkpoint names ("
                         << shard_text(source_depth, source_shard.bitmask, source_shard.value)
                         << ")";
            throw std::runtime_error(
                "HashTree::import_store: the source " + src_root + " holds bucket " +
                bucket_hex(bucket) + ", which is outside the shard its checkpoint names (" +
                shard_text(source_depth, source_shard.bitmask, source_shard.value) +
                "); the root is not the store its checkpoint describes, so neither its records "
                "nor its shard can be merged from it");
        }
    }

    // A store that is empty and still serves the whole tree becomes the shard it
    // is given: that is the root an export builds, and a node opening one must
    // come up serving the shard it was exported from rather than the whole tree
    // (14.2 step 3).  A store with records, or one that has already been moved,
    // keeps its own shard, which is the join of 15: the survivor moved to the
    // parent shard first.
    const TreeStats before = stats();
    if (source_named && before.records == 0 && serves_whole_tree() &&
        (source_depth != root_depth_ || source_shard.value != shard_value_)) {
        Log::info() << "HashTree: " << store_root_ << ": the store is empty, so it adopts the "
                    << "shard of " << src_root << " ("
                    << shard_text(source_depth, source_shard.bitmask, source_shard.value) << ")";
        refit_table(source_depth, source_shard.value, "import_store");
        checkpoint(true);
    } else if (source_named &&
               (source_depth != root_depth_ || source_shard.value != shard_value_)) {
        Log::warn() << "HashTree: " << store_root_ << ": the source " << src_root << " serves "
                    << shard_text(source_depth, source_shard.bitmask, source_shard.value)
                    << " and this store "
                    << "serves " << shard_text(root_depth_, shard_bitmask_, shard_value_)
                    << "; this store keeps its own shard";
    }

    // Every record has to be one this store serves, and that is checked before
    // any of it is written: an import that stored half of what it was given and
    // then refused the rest would leave the operator with a root that is neither
    // the source nor the destination (14.3).
    for (uint16_t bucket : buckets) {
        if (in_shard(bucket))
            continue;
        Log::error() << "HashTree: " << store_root_ << ": refusing to import from " << src_root
                     << ": its bucket " << bucket_hex(bucket) << " is outside the store's shard "
                     << shard_text(root_depth_, shard_bitmask_, shard_value_);
        throw std::runtime_error(
            "HashTree::import_store: the source " + src_root + " holds bucket " +
            bucket_hex(bucket) + ", outside the shard this store serves (" +
            shard_text(root_depth_, shard_bitmask_, shard_value_) +
            "); a store merges only what it serves, so the join moves to the parent shard first "
            "(15)");
    }

    Log::debug() << "HashTree: " << store_root_ << ": importing "
                 << plural(buckets.size(), "bucket file", "bucket files") << " from " << src_root
                 << " as " << shard_text(root_depth_, shard_bitmask_, shard_value_);

    // The merge: one bucket at a time, its entries through the ordinary insert
    // path, so the entry id and the time register decide what is new, what
    // replaces a stored copy and what is a duplicate -- the same rule a sync
    // fetch is merged by (9.5, 13.2).  The source's `submitted` value is not
    // carried: the receipt time of a record belongs to the node that holds it
    // (7.2).
    uint64_t records = 0;
    uint64_t stored = 0;
    uint64_t updated = 0;
    uint64_t duplicates = 0;
    uint64_t refused = 0;
    for (uint16_t bucket : buckets) {
        const BucketFile source = read_bucket_at(src_root, bucket, "import_store");
        if (source.damaged) {
            throw std::runtime_error("HashTree::import_store: bucket " + bucket_hex(bucket) +
                                     " of the source " + src_root + " is damaged (" +
                                     source.why_damaged +
                                     "); it must be repaired from a peer before it is imported");
        }
        if (source.entries.empty())
            continue;

        std::vector<InsertOutcome> outcomes;
        insert_batch(source.entries, outcomes);
        records += source.entries.size();
        for (const InsertOutcome& outcome : outcomes) {
            switch (outcome.kind) {
            case InsertOutcome::kNewHash:
            case InsertOutcome::kAppendedHash:
                ++stored;
                break;
            case InsertOutcome::kUpdated:
                ++updated;
                break;
            case InsertOutcome::kDuplicate:
                ++duplicates;
                break;
            case InsertOutcome::kRejected:
                ++refused;
                break;
            }
        }
        Log::trace() << "HashTree: " << store_root_ << ": imported bucket " << bucket_hex(bucket)
                     << " from " << src_root << ": "
                     << plural(source.entries.size(), "entry", "entries") << " read";
    }

    // The import is an offline operation with no journal to replay, so it ends
    // with the checkpoint that names what it stored, which also truncates the
    // journal the imported batches wrote (8.2, 22).
    checkpoint(true);
    Log::info() << "HashTree: " << store_root_ << ": imported "
                << plural(static_cast<std::size_t>(records), "entry", "entries") << " from "
                << src_root << ": " << plural(static_cast<std::size_t>(stored), "stored", "stored")
                << ", " << plural(static_cast<std::size_t>(updated), "replaced", "replaced") << ", "
                << plural(static_cast<std::size_t>(duplicates), "duplicate", "duplicates") << ", "
                << plural(static_cast<std::size_t>(refused), "refused", "refused") << "; shard root "
                << root().to_hex();
    Log::debug() << "HashTree: " << store_root_ << ": import from " << src_root << " took "
                 << elapsed_milliseconds(started) << " ms";
}

// ---------------------------------------------------------------------------
// Compaction and erasure (9.6, 16.5, T16d)
// ---------------------------------------------------------------------------

void
HashTree::erase(const Hash256& match_hash,
                const std::vector<Hash256>* entry_ids,
                EvictReason reason)
{
    require_active("erase");
    const uint16_t bucket = bucket_of(match_hash);
    if (!in_shard(bucket)) {
        // A store removes only what it holds: a bucket outside its shard is not
        // its to rewrite, and the caller naming one is a fault rather than a
        // policy sweep that found nothing (14.3).
        Log::error() << "HashTree: " << store_root_ << ": refusing to erase from bucket "
                     << bucket_hex(bucket) << ": it is outside the store's shard "
                     << shard_text(root_depth_, shard_bitmask_, shard_value_);
        throw std::invalid_argument(std::string("HashTree::erase: bucket ") + bucket_hex(bucket) +
                                    " is outside the shard this store serves (" +
                                    shard_text(root_depth_, shard_bitmask_, shard_value_) + ")");
    }
    const BucketFile file = read_bucket(bucket);
    if (entry_ids == nullptr) {
        Log::debug() << "HashTree: " << store_root_ << ": erasing every entry of "
                     << match_hash.to_hex() << " (bucket " << bucket_hex(bucket) << ") by "
                     << evict_reason_name(reason) << ": the bucket holds "
                     << plural(file.entries.size(), "entry", "entries");
    } else {
        Log::debug() << "HashTree: " << store_root_ << ": erasing "
                     << plural(entry_ids->size(), "named entry", "named entries") << " of "
                     << match_hash.to_hex() << " (bucket " << bucket_hex(bucket) << ") by "
                     << evict_reason_name(reason) << ": the bucket holds "
                     << plural(file.entries.size(), "entry", "entries");
    }

    // What is on disk cannot be read, or is not what the table describes, so
    // rewriting it would commit the disagreement: refuse and let a sync repair
    // it, the same way apply_bucket() does (8.3, 9.1).
    if (file.damaged) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to erase from damaged bucket "
                     << bucket_hex(bucket) << ": " << file.why_damaged;
        throw std::runtime_error("HashTree: bucket " + bucket_hex(bucket) + " of the store at " +
                                 store_root_ + " is damaged (" + file.why_damaged +
                                 "); it must be repaired from a peer before anything is erased");
    }
    if (!file.exists) {
        if (meta_[bucket].byte_size != 0) {
            Log::error() << "HashTree: " << store_root_ << ": refusing to erase from bucket "
                         << bucket_hex(bucket) << ": the file is missing but the table says it "
                         << "holds " << meta_[bucket].entry_count << " entries";
            throw std::runtime_error("HashTree: the file of bucket " + bucket_hex(bucket) +
                                     " of the store at " + store_root_ +
                                     " is missing while the table says it holds entries; it must "
                                     "be repaired from a peer before anything is erased");
        }
        // An absent file is the empty bucket (6.3): there is nothing to remove.
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " holds no entries, so nothing is erased";
        return;
    }
    if (file.usable_bytes != meta_[bucket].byte_size) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to erase from bucket "
                     << bucket_hex(bucket) << ": its file is " << file.usable_bytes
                     << " bytes, the table says " << meta_[bucket].byte_size;
        throw std::runtime_error("HashTree: bucket " + bucket_hex(bucket) + " of the store at " +
                                 store_root_ + " is " + std::to_string(file.usable_bytes) +
                                 " bytes, the table says " +
                                 std::to_string(meta_[bucket].byte_size) +
                                 "; it must be repaired from a peer before anything is erased");
    }

    // What the file holds has to be the set the table names before any of it is
    // removed, or the removal would be computed against entries this store never
    // committed (8.4 invariant 1).
    verify_effective_leaf(bucket, file.entries, "erase");

    // The survivors and the ids the removal covers.  An id names its match
    // hash (6.1), so an id the caller named is looked up in the bucket that
    // hash names; a bucket holds many match hashes, and an id that is not
    // there is simply not removed.  A named id that is in the bucket but under
    // *another* match hash is not removed either: the removal is confined to
    // the match hash the caller named, so a policy sweep of one record cannot
    // reach a neighbor's line in the same bucket (9.6).  In M5 every stored
    // entry is effective -- there is no cutoff and no disqualification until
    // M8/M14 -- so what is removed is exactly what was named.
    std::set<Hash256> named;
    if (entry_ids != nullptr)
        named.insert(entry_ids->begin(), entry_ids->end());

    std::vector<Entry> survivors;
    std::vector<Hash256> removed;
    std::vector<Hash256> elsewhere;
    survivors.reserve(file.entries.size());
    for (const Entry& entry : file.entries) {
        if (entry.match_hash != match_hash) {
            if (entry_ids != nullptr && named.count(entry.entry_id) != 0)
                elsewhere.push_back(entry.entry_id);
            survivors.push_back(entry);
            continue;
        }
        if (entry_ids == nullptr || named.count(entry.entry_id) != 0)
            removed.push_back(entry.entry_id);
        else
            survivors.push_back(entry);
    }
    for (const Hash256& id : elsewhere) {
        Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": not erasing entry " << id.to_hex()
                     << ": its line is under another match hash of the bucket";
    }

    if (removed.empty()) {
        // An erase that covers nothing is ordinary operation rather than an
        // error: the policy layer may sweep a range that holds no such entry
        // (17).  Nothing is rewritten and no journal record is staged.
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " holds none of the named entries of " << match_hash.to_hex()
                     << ", so nothing is erased ("
                     << plural(elsewhere.size(), "named id belongs", "named ids belong")
                     << " to another match hash of the bucket)";
        return;
    }

    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << plural(removed.size(), "entry", "entries") << " of "
                 << match_hash.to_hex() << " erased by " << evict_reason_name(reason) << ", "
                 << plural(survivors.size(), "entry", "entries") << " left";
    rewrite_bucket(bucket, survivors, removed, file.raw_bytes);
}

void
HashTree::compact(const std::vector<uint16_t>& buckets)
{
    const auto started = std::chrono::steady_clock::now();
    require_active("compact");
    for (uint16_t bucket : buckets) {
        if (!in_shard(bucket)) {
            Log::error() << "HashTree: " << store_root_ << ": refusing to compact bucket "
                         << bucket_hex(bucket) << ": it is outside the store's shard "
                         << shard_text(root_depth_, shard_bitmask_, shard_value_);
            throw std::invalid_argument(std::string("HashTree::compact: bucket ") +
                                        bucket_hex(bucket) +
                                        " is outside the shard this store serves (" +
                                        shard_text(root_depth_, shard_bitmask_, shard_value_) + ")");
        }
    }
    const std::vector<uint16_t> targets =
        buckets.empty() ? compaction_candidates() : buckets;
    Log::debug() << "HashTree: " << store_root_ << ": compacting "
                 << plural(targets.size(), "bucket", "buckets")
                 << (buckets.empty() ? ", which the trigger of 16.5 selected" : ", named by the caller");
    for (uint16_t bucket : targets)
        compact_bucket(bucket);
    Log::debug() << "HashTree: " << store_root_ << ": compacting "
                 << plural(targets.size(), "bucket", "buckets") << " took "
                 << elapsed_milliseconds(started) << " ms";
}

std::vector<uint16_t>
HashTree::compaction_candidates() const
{
    // In M5 the only dead bytes are those a crash left past the last line of a
    // bucket file, which is exactly what the torn-tail flag records -- an
    // append repairs such a tail and clears the flag (9.4) -- so only a flagged
    // bucket is examined.  The flag says dead bytes exist; the file's length is
    // what says how many.  When eviction lands (M8/M14) the entries below the
    // applied cutoff are dead too, and this is where their buckets are found.
    std::vector<uint16_t> candidates;
    for (uint32_t index = 0; index < kBucketCount; ++index) {
        const uint16_t bucket = static_cast<uint16_t>(index);
        if (!in_shard(bucket))
            continue;  // not this store's to rewrite (14.3)
        const BucketMeta& meta = meta_[bucket];
        if (meta.byte_size == 0)
            continue;
        if (meta.flags & kBucketDamaged) {
            Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                        << " is damaged, so it is not a compaction candidate: a sync repairs it";
            continue;
        }
        if ((meta.flags & kBucketTornTail) == 0)
            continue;

        const std::filesystem::path path = bucket_file_path(store_root_, bucket);
        std::error_code ec;
        const uint64_t length = std::filesystem::file_size(path, ec);
        if (ec) {
            Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                        << ": cannot measure " << path.string() << ": " << ec.message()
                        << ", so it is not a compaction candidate";
            continue;
        }
        if (length <= meta.byte_size) {
            // The bytes past the last line are gone: an append cut the tail
            // back, or a compaction already reclaimed it.
            Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << ": " << length << " bytes with no dead bytes left";
            continue;
        }

        const uint64_t dead = length - meta.byte_size;
        // The product cannot overflow: a bucket file is at most a few hundred
        // megabytes (11), so neither side of the comparison comes near 2^64.
        const bool over_share = dead * 100 > compaction_threshold_pct_ * length;
        const bool over_size = length > max_bucket_bytes_;
        if (!over_share && !over_size) {
            Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << ": " << dead << " dead bytes of " << length
                         << " is under both triggers";
            continue;
        }
        candidates.push_back(bucket);
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " is a compaction candidate: " << dead << " dead bytes of " << length
                     << " bytes, because it is "
                     << (over_size ? "past node.maxBucketBytes" : "past node.compactionThreshold");
    }
    Log::debug() << "HashTree: " << store_root_ << ": the trigger of 16.5 selected "
                 << plural(candidates.size(), "bucket", "buckets") << " of the store";
    return candidates;
}

void
HashTree::compact_bucket(uint16_t bucket)
{
    const BucketFile file = read_bucket(bucket);
    if (file.damaged) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to compact damaged bucket "
                     << bucket_hex(bucket) << ": " << file.why_damaged;
        throw std::runtime_error("HashTree: bucket " + bucket_hex(bucket) + " of the store at " +
                                 store_root_ + " is damaged (" + file.why_damaged +
                                 "); it must be repaired from a peer before it is rewritten");
    }
    if (!file.exists) {
        if (meta_[bucket].byte_size != 0) {
            Log::error() << "HashTree: " << store_root_ << ": refusing to compact bucket "
                         << bucket_hex(bucket) << ": the file is missing but the table says it "
                         << "holds " << meta_[bucket].entry_count << " entries";
            throw std::runtime_error("HashTree: the file of bucket " + bucket_hex(bucket) +
                                     " of the store at " + store_root_ +
                                     " is missing while the table says it holds entries; it must "
                                     "be repaired from a peer before it is rewritten");
        }
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " has no file, so there is nothing to compact";
        return;
    }
    if (file.usable_bytes != meta_[bucket].byte_size) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to compact bucket "
                     << bucket_hex(bucket) << ": its file is " << file.usable_bytes
                     << " bytes, the table says " << meta_[bucket].byte_size;
        throw std::runtime_error("HashTree: bucket " + bucket_hex(bucket) + " of the store at " +
                                 store_root_ + " is " + std::to_string(file.usable_bytes) +
                                 " bytes, the table says " +
                                 std::to_string(meta_[bucket].byte_size) +
                                 "; it must be repaired from a peer before it is rewritten");
    }

    const uint64_t dead = file.raw_bytes - file.usable_bytes;
    if (dead == 0) {
        // The common case in M5: every byte of the file belongs to an entry
        // line, so a rewrite would reclaim nothing and only churn the file, its
        // seal and the journal (16.5).
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " has nothing dead in " << file.usable_bytes
                     << " bytes, so it is not rewritten";
        return;
    }

    // Every entry the file holds is effective: the exclusions of 6.2 -- below
    // the applied eviction cutoff, or covered by a disqualification -- are
    // M8/M14, and the filter that applies them goes here when they exist.
    const std::vector<Entry> survivors = file.entries;

    // The invariant 16.5 rests on: compaction is space reclamation, so the
    // effective set does not change and the digest it hashes to must be the leaf
    // the table already holds, checked before the rename.
    verify_effective_leaf(bucket, survivors, "compact");

    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << plural(dead, "dead byte", "dead bytes") << " of " << file.raw_bytes
                 << ", " << plural(survivors.size(), "entry", "entries")
                 << " survive and the leaf is unchanged at " << value(kDepth, bucket).to_hex();
    // Nothing is removed: a dead byte was never an entry line, so the removal
    // list of the journal record is empty (8.2, 16.5).
    rewrite_bucket(bucket, survivors, std::vector<Hash256>(), file.raw_bytes);
}

void
HashTree::verify_effective_leaf(uint16_t bucket,
                                const std::vector<Entry>& entries,
                                const char* operation) const
{
    Hash256 recomputed;
    try {
        recomputed = entries.empty() ? empty_leaf() : leaf_digest(bucket, leaf_entries_of(entries));
    } catch (const std::invalid_argument& e) {
        // leaf_digest() refuses a set that names one entry id twice.  On disk
        // that is a broken bucket (8.4 invariant 4) rather than an impossible
        // request, so it is reported as damage.
        Log::error() << "HashTree: " << store_root_ << ": refusing to " << operation << " bucket "
                     << bucket_hex(bucket) << ": " << e.what();
        throw std::runtime_error("HashTree: the entries of bucket " + bucket_hex(bucket) +
                                 " of the store at " + store_root_ +
                                 " cannot be digested (" + e.what() +
                                 "); it must be repaired from a peer before it is rewritten");
    }

    const Hash256& stored = value(kDepth, bucket);
    if (recomputed != stored) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to " << operation << " bucket "
                     << bucket_hex(bucket) << ": its entries hash to " << recomputed.to_hex()
                     << ", the table holds " << stored.to_hex();
        throw std::runtime_error(
            "HashTree: the effective entries of bucket " + bucket_hex(bucket) + " of the store at " +
            store_root_ + " hash to " + recomputed.to_hex() + ", but its leaf is " +
            stored.to_hex() + "; refusing to " + operation +
            " it, because the file is not the one the table describes (8.4 invariant 1)");
    }
    Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << plural(entries.size(), "effective entry", "effective entries")
                 << " hash to the leaf the table holds, " << stored.to_hex();
}

void
HashTree::rewrite_bucket(uint16_t bucket,
                         const std::vector<Entry>& survivors,
                         const std::vector<Hash256>& removed,
                         uint64_t expected_bytes)
{
    const std::filesystem::path path = bucket_file_path(store_root_, bucket);

    // The file must still be the one that was read.  An append that landed
    // between the read and this rewrite would be dropped by the rename, and a
    // silent loss is worse than a refusal.  The single mutator of 19.1 makes
    // that impossible inside this process; the check is here because only
    // writer.lock keeps a cooperating tool out, and that lock is the one thing
    // this store does not hold against its own reads.
    std::error_code size_error;
    const uint64_t current = std::filesystem::file_size(path, size_error);
    if (size_error) {
        throw std::runtime_error("HashTree: cannot measure " + path.string() + " before rewriting "
                                 "it: " + size_error.message());
    }
    if (current != expected_bytes) {
        Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                     << path.string() << " is " << current << " bytes, " << expected_bytes
                     << " when it was read";
        throw std::runtime_error("HashTree: bucket " + bucket_hex(bucket) + " of the store at " +
                                 store_root_ + " changed from " + std::to_string(expected_bytes) +
                                 " to " + std::to_string(current) +
                                 " bytes while it was being read; it must be repaired from a peer");
    }

    uint64_t committed_bytes = 0;
    // The seal the journal record carries.  It identifies the file the rewrite
    // created, so a replay can tell the rewrite from the file it replaced; a
    // bucket that goes away has no file to identify and carries zero (7.1, 8.2).
    uint64_t seal = 0;
    // The flags the table row takes.  A rewritten file has to be fsynced by the
    // next checkpoint; a deleted one has nothing to sync, and marking it dirty
    // would make the checkpoint look for a file that is gone.
    uint32_t flags = 0;

    if (survivors.empty()) {
        // 9.6: a bucket whose effective set is empty is deleted rather than left
        // as a header-only file, and its leaf is the empty-leaf constant.  The
        // directory is synced because the removal is a directory entry change,
        // and this is a maintenance operation that may sync.
        std::error_code remove_error;
        std::filesystem::remove(path, remove_error);
        if (remove_error) {
            throw std::runtime_error("HashTree: cannot remove " + path.string() +
                                     " for the store at " + store_root_ + ": " +
                                     remove_error.message());
        }
        Platform::instance().sync_directory(path.parent_path().string());
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": deleted " << path.string() << ": it holds no entries now, so its leaf is "
                     << "the empty-leaf constant and its file is gone";
    } else {
        seal = new_seal();
        const Hash256 leaf = leaf_digest(bucket, leaf_entries_of(survivors));
        std::string text = header_line(bucket, static_cast<uint32_t>(survivors.size()), leaf, seal);
        for (const Entry& entry : survivors)
            text += entry.to_line();
        replace_bucket_file(store_root_, bucket, seal, text, true);
        committed_bytes = text.size();
        flags = kBucketDirty;
    }

    set_bucket_state(bucket, committed_bytes, survivors, flags);
    stage_journal_record(bucket, survivors.size(), committed_bytes, seal, value(kDepth, bucket),
                         removed, std::vector<Hash256>(), std::vector<Hash256>());
    // The rewrite is committed at once: the journal record follows the file it
    // describes, and the checkpoint cadence is evaluated on it like any batch
    // (8.2).
    flush();
    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << (survivors.empty() ? "now empty" : "rewritten")
                 << ", " << plural(removed.size(), "entry", "entries") << " removed, "
                 << plural(survivors.size(), "entry", "entries") << " left in " << committed_bytes
                 << " bytes, seal " << seal_hex(seal) << ", leaf " << value(kDepth, bucket).to_hex()
                 << ", epoch " << epoch_;
}

// ---------------------------------------------------------------------------
// The checkpoint and the journal (8.2, 8.3)
// ---------------------------------------------------------------------------

void
HashTree::stage_journal_record(uint16_t bucket,
                              uint64_t entry_count,
                              uint64_t committed_bytes,
                              uint64_t seal,
                              const Hash256& leaf,
                              const std::vector<Hash256>& removed,
                              const std::vector<Hash256>& added,
                              const std::vector<Hash256>& updated)
{
    // The batch's epoch is taken when its first record is staged, so every
    // record of one commit carries the same one (8.2).
    if (pending_epoch_ == 0)
        pending_epoch_ = epoch_ + 1;
    const std::string record = journal_record_bytes(pending_epoch_, bucket, entry_count,
                                                    committed_bytes, seal, leaf, removed, added,
                                                    updated);
    pending_journal_ += record;
    Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                 << ": staged a journal record for epoch " << pending_epoch_ << ": "
                 << record.size() << " bytes, " << added.size() << " added, "
                 << updated.size() << " replaced, " << removed.size() << " removed";
}

void
HashTree::flush()
{
    if (quiesced_) {
        // quiesce() flushed and checkpointed before it stopped the store, and
        // every mutating entry point refuses while it is stopped, so there is
        // no staged batch to write.
        Log::debug() << "HashTree: " << store_root_
                     << ": flush while quiesced: nothing to commit";
        return;
    }
    if (pending_journal_.empty()) {
        Log::trace() << "HashTree: " << store_root_ << ": nothing staged to commit";
    } else {
        // One append for the whole batch, after the bucket files it describes
        // (8.2).  There is no fsync here; a checkpoint is what syncs, and a
        // record lost to a power failure is repaired from a peer (DQ3, 12).
        const std::size_t length = pending_journal_.size();
        journal_->append(pending_journal_);
        journal_bytes_ += length;
        epoch_ = pending_epoch_;
        pending_journal_.clear();
        pending_epoch_ = 0;
        Log::debug() << "HashTree: " << store_root_ << ": committed " << length
                     << " bytes of journal at epoch " << epoch_ << ", journal now "
                     << journal_bytes_ << " bytes of "
                     << checkpoint_journal_bytes_ << " before a checkpoint";
    }
    checkpoint_if_due();
}

void
HashTree::checkpoint_if_due()
{
    const uint64_t current = static_cast<uint64_t>(now());
    const bool bytes_due = journal_bytes_ >= checkpoint_journal_bytes_;
    const bool time_due =
        journal_bytes_ > 0 && current >= last_checkpoint_ + checkpoint_interval_sec_;
    if (!bytes_due && !time_due) {
        Log::trace() << "HashTree: " << store_root_ << ": no checkpoint due: journal "
                     << journal_bytes_ << " of " << checkpoint_journal_bytes_ << " bytes, "
                     << (current - last_checkpoint_) << " of " << checkpoint_interval_sec_
                     << " seconds"
                     << (journal_bytes_ == 0 ? " (nothing to record)" : "");
        return;
    }
    Log::debug() << "HashTree: " << store_root_ << ": a checkpoint is due: "
                 << (bytes_due ? "the journal reached node.checkpointJournalMiB"
                               : "node.checkpointIntervalSec passed")
                 << " (journal " << journal_bytes_ << " bytes at epoch " << epoch_ << ")";
    write_checkpoint();
}

void
HashTree::checkpoint(bool force)
{
    if (quiesced_) {
        // The checkpoint an export needs was taken by quiesce(), before the
        // lock was released; a second one would write a file nobody asked for.
        Log::debug() << "HashTree: " << store_root_
                     << ": checkpoint while quiesced: the export's checkpoint stands";
        return;
    }
    if (!force) {
        // An empty journal and no dirty bucket mean there is nothing a
        // checkpoint would record, and writing one is a 2 MiB write for
        // nothing (8.2).
        if (journal_bytes_ == 0 && pending_journal_.empty() && !has_dirty_bucket()) {
            Log::debug() << "HashTree: " << store_root_
                         << ": no checkpoint written: nothing has changed since epoch "
                         << epoch_;
            return;
        }
    }
    write_checkpoint();
}

void
HashTree::quiesce()
{
    if (quiesced_) {
        Log::debug() << "HashTree: " << store_root_ << ": already quiesced for an export";
        return;
    }

    // The snapshot has to be complete before the lock is released, so the
    // staged batch is committed and the table checkpointed first: the
    // checkpoint fsyncs every dirty bucket, writes nodes.dqvn, and truncates
    // the journal, which is what the operator's copy reads (22.1).
    flush();
    checkpoint();

    // Only now may a second process touch the files.  The unlock comes before
    // the journal handle is closed, so a failure here leaves the store active
    // with a usable journal rather than half stopped.
    writer_lock_->unlock();
    journal_.reset();
    quiesced_ = true;
    Log::info() << "HashTree: " << store_root_ << ": quiesced for export at epoch " << epoch_
                << ": checkpointed and released writer.lock";
}

void
HashTree::resume()
{
    if (!quiesced_) {
        Log::debug() << "HashTree: " << store_root_ << ": not quiesced, so nothing to resume";
        return;
    }

    const std::filesystem::path lock_path =
        std::filesystem::path(store_root_) / "writer.lock";
    if (!writer_lock_->try_lock()) {
        Log::error() << "HashTree: " << store_root_ << ": cannot resume: " << lock_path.string()
                     << " is held by another process, so the export is still in progress";
        throw std::runtime_error("HashTree: cannot resume the store at " + store_root_ +
                                 ": another process holds " + lock_path.string() +
                                 "; the store stays quiesced until the export finishes");
    }

    // The journal is opened after the lock, and a failure leaves the store
    // quiesced with the lock held; a later resume takes the lock again (a
    // second try_lock on this handle succeeds) and retries the open.
    std::unique_ptr<PlatformFile> journal;
    try {
        journal = Platform::instance().open_for_append(
            (std::filesystem::path(store_root_) / "journal.dqvn").string());
    } catch (const std::exception& e) {
        Log::error() << "HashTree: " << store_root_
                     << ": cannot reopen journal.dqvn on resume: " << e.what();
        writer_lock_->unlock();
        throw;
    }

    // quiesce() truncated the journal after the checkpoint, so a non-empty one
    // means another process wrote to the store while the lock was released.
    // The in-memory table cannot describe that write, so the store stays
    // stopped rather than resuming with a journal it would replay incorrectly.
    const uint64_t length = journal->size();
    if (length != 0) {
        writer_lock_->unlock();
        Log::error() << "HashTree: " << store_root_ << ": refusing to resume: journal.dqvn holds "
                     << length << " bytes after the export, so another process wrote to the store";
        throw std::runtime_error("HashTree: the journal of the store at " + store_root_ +
                                 " holds " + std::to_string(length) +
                                 " bytes after the export; another process wrote to it, so the "
                                 "store stays quiesced");
    }

    journal_ = std::move(journal);
    quiesced_ = false;
    Log::info() << "HashTree: " << store_root_
                << ": resumed: reacquired writer.lock and reopened the journal";
}

void
HashTree::write_checkpoint()
{
    const auto started = std::chrono::steady_clock::now();
    // 8.4 invariant 2 first: a table that does not satisfy it is a fault in this
    // store, and a checkpoint must not carry it into the next start.
    verify_interior_nodes();

    // 8.2: every dirty bucket file is synced before the checkpoint names a line
    // in it, so the checkpoint never describes data a power loss could take.
    sync_dirty_buckets();

    const std::string bytes = checkpoint_bytes();
    const std::filesystem::path path = std::filesystem::path(store_root_) / "nodes.dqvn";
    const std::filesystem::path temp = std::filesystem::path(store_root_) / "tmp" / "nodes.tmp";
    {
        std::unique_ptr<PlatformFile> file =
            Platform::instance().open_for_append(temp.string());
        // A leftover temp file from a crashed checkpoint would otherwise be
        // appended to and then renamed over the good checkpoint.
        file->truncate(0);
        file->append(bytes);
        file->sync();
    }
    Platform::instance().rename_file(temp.string(), path.string());
    Platform::instance().sync_directory(store_root_);

    // The journal goes last.  A crash before the truncation leaves records at or
    // below the epoch just written, and replay skips them, which is what makes
    // the operation idempotent (8.2, 19.2).
    truncate_journal();
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket)
        meta_[bucket].flags &= ~kBucketDirty;
    last_checkpoint_ = static_cast<uint64_t>(now());
    Log::info() << "HashTree: " << store_root_ << ": checkpointed epoch " << epoch_ << " ("
                << bytes.size() << " bytes) to " << path.string() << " and truncated the journal";
    Log::debug() << "HashTree: " << store_root_ << ": writing the checkpoint took "
                 << elapsed_milliseconds(started) << " ms";
}

std::string
HashTree::checkpoint_bytes() const
{
    return checkpoint_bytes_for(root_depth_, shard_value_);
}

std::string
HashTree::checkpoint_bytes_for(unsigned root_depth, uint16_t shard_value) const
{
    const uint64_t node_count = table_value_count(root_depth) - (1u << (kDepth - root_depth));

    // One layout, whatever the shard: the whole tree is named as the shard at
    // depth 0, so a reader never has to tell one shape of header from another
    // (8.2).  The shard is named by its mask and value, and the mask states the
    // depth of its root, so no depth is written.
    std::vector<uint8_t> out;
    out.reserve(kCheckpointHeaderSize + static_cast<std::size_t>(node_count) * Hash256::kSize + 8 + 4);
    append_literal(out, kCheckpointMagic);
    append_be32(out, kCheckpointVersion);
    append_be32(out, kDepth);
    append_be16(out, shard_mask_of(root_depth));
    append_be16(out, shard_value);
    append_be64(out, epoch_);

    // The interior nodes, level order, which is the order the in-memory table
    // holds them in (8.1): from the shard root down to kDepth - 1.  For the
    // store's own shard that is the front of its table; for a shard of it -- the
    // one an export writes a checkpoint for -- each value is taken at its
    // absolute position, which is where the two tables agree (6.5, 14.2).
    append_be64(out, node_count);
    for (unsigned level = root_depth; level < kDepth; ++level) {
        const uint32_t first = shard_position(shard_value, level);
        const uint32_t width = 1u << (level - root_depth);
        for (uint32_t index = 0; index < width; ++index) {
            // `shard` is a shard of the one this store serves, so every position
            // it names is one the table holds; the index is the shard-relative
            // one of the table being written, which for this store's own shard
            // is the front of its own (8.1, 6.5).
            const Hash256& node = values_[table_index(level, first + index)];
            append_hash(out, node);
        }
        Log::trace() << "HashTree: " << store_root_ << ": checkpoint of "
                     << shard_text(root_depth, shard_mask_of(root_depth), shard_value)
                     << ": wrote " << plural(width, "node", "nodes") << " of level " << level;
    }

    // One row per non-empty bucket of the shard.  A bucket with no row is empty,
    // whose value is the constant of 6.3, so the file is proportional to the
    // records rather than to the 65,536 buckets.
    const uint16_t shard_first = static_cast<uint16_t>(shard_position(shard_value, kDepth));
    const uint32_t shard_buckets = 1u << (kDepth - root_depth);
    uint64_t rows = 0;
    for (uint32_t index = 0; index < shard_buckets; ++index) {
        const uint16_t bucket = static_cast<uint16_t>(shard_first + index);
        if (values_[table_index(kDepth, bucket)] != empty_leaf())
            ++rows;
    }
    append_be64(out, rows);
    for (uint32_t index = 0; index < shard_buckets; ++index) {
        const uint16_t bucket = static_cast<uint16_t>(shard_first + index);
        const Hash256& leaf = values_[table_index(kDepth, bucket)];
        if (leaf == empty_leaf())
            continue;
        const BucketMeta& meta = meta_[bucket];
        append_be16(out, bucket);
        append_be64(out, meta.byte_size);
        append_be64(out, meta.entry_count);
        // The dirty bit is deliberately not written: a bucket the checkpoint
        // names has just been fsynced, which is what the bit means (8.2).
        append_be32(out, meta.flags & ~kBucketDirty);
        append_hash(out, leaf);
    }
    append_be32(out, crc32c(out.data(), out.size()));
    Log::debug() << "HashTree: " << store_root_ << ": checkpoint bytes for "
                 << shard_text(root_depth, shard_mask_of(root_depth), shard_value) << ": "
                 << plural(static_cast<std::size_t>(node_count), "interior node",
                           "interior nodes")
                 << ", " << plural(static_cast<std::size_t>(rows), "bucket row", "bucket rows")
                 << ", " << out.size() << " bytes";
    return std::string(out.begin(), out.end());
}

bool
HashTree::load_checkpoint()
{
    const std::filesystem::path path = std::filesystem::path(store_root_) / "nodes.dqvn";
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        Log::error() << "HashTree: " << store_root_ << ": cannot check " << path.string()
                     << ": " << ec.message() << "; rebuilding the table from the bucket files";
        return false;
    }
    if (!exists) {
        Log::debug() << "HashTree: " << store_root_ << ": there is no " << path.string()
                     << ", so the bucket files are the only record of what is stored";
        return false;
    }

    std::string text;
    try {
        text = read_file(path.string());
    } catch (const std::runtime_error& e) {
        Log::error() << "HashTree: " << store_root_ << ": cannot read " << path.string() << ": "
                     << e.what() << "; rebuilding the table from the bucket files";
        return false;
    }

    // Everything is checked before anything is installed: a checkpoint that
    // fails one of these checks is not partially believed, and the files are
    // then the record instead (8.3).  The header carries the shard the store is
    // to serve, so a checkpoint this build refuses leaves the store on the
    // whole tree and the bucket files decide what it holds.
    CheckpointHeader header;
    std::string why;
    if (!parse_checkpoint_header(text, header, why)) {
        Log::error() << "HashTree: " << store_root_ << ": " << path.string() << ": " << why
                     << "; rebuilding the table from the bucket files";
        return false;
    }
    const std::size_t rows_offset =
        kCheckpointHeaderSize + static_cast<std::size_t>(header.node_count) * Hash256::kSize;
    if (text.size() < rows_offset + 8 + 4) {
        Log::error() << "HashTree: " << store_root_ << ": " << path.string() << " ends before "
                        "its bucket count; rebuilding the table from the bucket files";
        return false;
    }
    const uint64_t bucket_count = read_be64(text, rows_offset);
    const uint32_t shard_buckets = 1u << (kDepth - header.root_depth);
    if (bucket_count > shard_buckets) {
        Log::error() << "HashTree: " << store_root_ << ": " << path.string() << " holds "
                     << bucket_count << " bucket rows, and "
                     << shard_text(header.root_depth, header.shard_bitmask, header.shard_value)
                     << " has " << shard_buckets
                     << "; rebuilding the table from the bucket files";
        return false;
    }
    const uint64_t expected = rows_offset + 8 + bucket_count * kCheckpointRowSize + 4;
    if (text.size() != expected) {
        Log::error() << "HashTree: " << store_root_ << ": " << path.string() << " is "
                     << text.size() << " bytes but its header describes " << expected
                     << "; rebuilding the table from the bucket files";
        return false;
    }
    const uint32_t stored_crc = read_be32(text, text.size() - 4);
    const uint32_t actual_crc = crc32c(text.data(), text.size() - 4);
    if (stored_crc != actual_crc) {
        Log::error() << "HashTree: " << store_root_ << ": " << path.string() << " has CRC32C "
                     << stored_crc << ", its bytes hash to " << actual_crc
                     << "; rebuilding the table from the bucket files";
        return false;
    }

    // The row fields that the table cannot hold are rejected before any row is
    // installed, so a checkpoint that fails is not partially believed (8.3).
    // A count past 32 bits is a file this build cannot read rather than one to
    // truncate silently; the CRC catches the corruption that usually produces
    // it, and this catches the rest.  A row for a bucket outside the shard the
    // header names is a checkpoint of another shard's table -- or a corrupt one
    // -- and is refused for the same reason: installing it would put a bucket
    // the store does not serve into its table.
    {
        std::size_t row_offset = rows_offset + 8;
        uint16_t previous_bucket = 0;
        for (uint64_t row = 0; row < bucket_count; ++row) {
            const uint16_t bucket = read_be16(text, row_offset);
            const uint64_t entry_count = read_be64(text, row_offset + 10);
            if (!HashTree::ShardMask{header.shard_bitmask, header.shard_value}.contains(bucket)) {
                Log::error() << "HashTree: " << store_root_ << ": " << path.string()
                             << ": row " << row << " names bucket " << bucket_hex(bucket)
                             << ", outside the shard the checkpoint names ("
                             << shard_text(header.root_depth, header.shard_bitmask,
                                           header.shard_value)
                             << "); rebuilding the table from the bucket files";
                return false;
            }
            if (row > 0 && bucket <= previous_bucket) {
                Log::error() << "HashTree: " << store_root_ << ": " << path.string() << ": row "
                             << row << " names bucket " << bucket_hex(bucket)
                             << ", which is not above the row before it ("
                             << bucket_hex(previous_bucket)
                             << "); rebuilding the table from the bucket files";
                return false;
            }
            if (entry_count > 0xffffffffu) {
                Log::error() << "HashTree: " << store_root_ << ": " << path.string()
                             << ": bucket " << bucket_hex(bucket) << " claims " << entry_count
                             << " entries; rebuilding the table from the bucket files";
                return false;
            }
            previous_bucket = bucket;
            row_offset += kCheckpointRowSize;
        }
    }

    // Install it.  The table is allocated for the shard the checkpoint names and
    // seeded empty -- a bucket with no row is the empty bucket of 6.3 -- and the
    // shard identity becomes the store's, which is what makes a restart after a
    // split come back as the shard it was moved to (6.5, 14).
    root_depth_ = header.root_depth;
    shard_bitmask_ = header.shard_bitmask;
    shard_value_ = header.shard_value;
    allocate_table(root_depth_);
    for (uint64_t index = 0; index < header.node_count; ++index) {
        values_[static_cast<std::size_t>(index)] = hash_at(
            text, kCheckpointHeaderSize + static_cast<std::size_t>(index) * Hash256::kSize);
    }
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket)
        meta_[bucket] = BucketMeta();

    std::size_t offset = rows_offset + 8;
    uint64_t records = 0;
    for (uint64_t row = 0; row < bucket_count; ++row) {
        const uint16_t bucket = read_be16(text, offset);
        BucketMeta& meta = meta_[bucket];
        meta.byte_size = read_be64(text, offset + 2);
        meta.entry_count = static_cast<uint32_t>(read_be64(text, offset + 10));
        // A bucket a checkpoint names has just been fsynced, so it is not dirty;
        // the other flags (a torn tail, damage) are states the file still has
        // and are kept (8.1, 8.2).
        meta.flags = read_be32(text, offset + 18) & ~kBucketDirty;
        values_[table_index(kDepth, bucket)] = hash_at(text, offset + 22);
        offset += kCheckpointRowSize;
        records += meta.entry_count;
        Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": row from the checkpoint: " << meta.entry_count << " entries in "
                     << meta.byte_size << " bytes, flags " << meta.flags;
    }
    epoch_ = header.epoch;

    Log::debug() << "HashTree: " << store_root_ << ": loaded " << path.string() << " (format "
                 << header.version << "): "
                 << shard_text(root_depth_, shard_bitmask_, shard_value_) << ", epoch "
                 << epoch_ << ", " << plural(bucket_count, "bucket row", "bucket rows") << ", "
                 << plural(records, "entry", "entries") << ", root " << root().to_hex();
    return true;
}

bool
HashTree::replay_journal(uint64_t checkpoint_epoch)
{
    const auto started = std::chrono::steady_clock::now();
    const std::string path = (std::filesystem::path(store_root_) / "journal.dqvn").string();
    const uint64_t size = journal_->size();
    if (size == 0) {
        Log::debug() << "HashTree: " << store_root_ << ": " << path
                     << " is empty, so there is nothing to replay";
        journal_bytes_ = 0;
        return true;
    }

    std::string text(static_cast<std::size_t>(size), '\0');
    std::size_t read = 0;
    while (read < text.size()) {
        const std::size_t got = journal_->read_at(read, &text[read], text.size() - read);
        if (got == 0)
            break;
        read += got;
    }
    if (read != text.size()) {
        throw std::runtime_error("HashTree: " + path + " is " + std::to_string(size) +
                                 " bytes but only " + std::to_string(read) +
                                 " could be read; the store cannot be opened");
    }

    const JournalParse parsed = parse_journal(text);
    if (parsed.corrupt) {
        // 8.2 calls a bad record that is not the final one a fatal integrity
        // error, and 8.3 repairs a corrupt journal by scanning the bucket files.
        // What happens here is the repair, and it is what keeps 8.2's intent:
        // the journal is not partially believed -- it is discarded whole -- and
        // the bucket files, which are the authority, are then the only record.
        Log::error() << "HashTree: " << store_root_ << ": " << path << ": " << parsed.why
                     << "; discarding the journal and rebuilding the table from the bucket files";
        truncate_journal();
        ++repaired_journals_;
        return false;
    }
    if (parsed.torn_tail) {
        // A crash mid-write leaves a partial final record.  The records before
        // it are intact, because each one carries its own length and CRC (8.2,
        // 19.2).
        Log::warn() << "HashTree: " << store_root_ << ": " << path
                    << ": cut back a torn journal tail at byte " << parsed.usable_bytes << ": "
                    << parsed.why;
        journal_->truncate(parsed.usable_bytes);
        ++repaired_journals_;
    }

    uint64_t applied = 0;
    uint64_t skipped = 0;
    for (const JournalRecord& record : parsed.records) {
        if (record.epoch <= checkpoint_epoch) {
            // A crash between the checkpoint's rename and its truncation leaves
            // records the checkpoint already holds; replay skips them rather
            // than applying them twice (8.2, 19.2).
            ++skipped;
            Log::trace() << "HashTree: " << store_root_ << ": bucket "
                         << bucket_hex(record.bucket) << ": skipping the record of epoch "
                         << record.epoch << ", at or below the checkpoint's " << checkpoint_epoch;
            continue;
        }

        const uint16_t bucket = record.bucket;
        if (!in_shard(bucket)) {
            // A record for a bucket this store does not serve cannot be applied
            // to the table of the shard it serves.  It is the same kind of
            // disagreement as a corrupt record -- the journal and the store no
            // longer describe one state -- so the journal is discarded whole and
            // the bucket files, which are the authority, are the record (8.2,
            // 8.3).
            Log::error() << "HashTree: " << store_root_ << ": " << path << ": the record at epoch "
                         << record.epoch << " names bucket " << bucket_hex(bucket)
                         << ", outside the store's shard "
                         << shard_text(root_depth_, shard_bitmask_, shard_value_)
                         << "; discarding the journal and rebuilding the table from the bucket "
                            "files";
            truncate_journal();
            ++repaired_journals_;
            recovery_entry_ids_.clear();
            return false;
        }
        values_[table_index(kDepth, bucket)] = record.leaf;
        BucketMeta& meta = meta_[bucket];
        meta.byte_size = record.committed_bytes;
        meta.entry_count = static_cast<uint32_t>(record.entry_count);
        // A record that leaves the bucket empty is a removal that deleted its
        // file (9.6): there is nothing for the next checkpoint to fsync, and a
        // bucket left marked dirty would send it looking for a file that is
        // gone.  Any other record describes lines a run appended without
        // fsyncing them, so the checkpoint that next names this bucket has to
        // put them on stable storage first (8.2).  The id lists are diagnostics
        // here: the leaf digest the record carries is what replay applies.
        const bool emptied = record.committed_bytes == 0 && record.leaf == empty_leaf();
        if (emptied)
            meta.flags &= ~kBucketDirty;
        else
            meta.flags |= kBucketDirty;
        if (record.epoch > epoch_)
            epoch_ = record.epoch;
        if (change_observer_) {
            for (const Hash256& entry_id : record.added)
                record_recovery_entry(bucket, entry_id);
            for (const Hash256& entry_id : record.updated)
                record_recovery_entry(bucket, entry_id);
        }
        ++applied;
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": replayed the record of epoch " << record.epoch << ": "
                     << plural(record.entry_count, "entry", "entries") << " in "
                     << record.committed_bytes << " bytes, seal " << seal_hex(record.seal)
                     << ", leaf " << record.leaf.to_hex() << ", "
                     << record.removed.size() << " removed, " << record.added.size()
                     << " added, " << record.updated.size() << " replaced"
                     << (emptied ? ", so the bucket is gone and its file with it" : "");
    }
    if (applied > 0)
        recompute_interior_nodes();

    journal_bytes_ = parsed.usable_bytes;
    if (applied == 0 && parsed.usable_bytes > 0) {
        // Every record was at or below the checkpoint's epoch, so the journal
        // describes nothing the checkpoint does not already hold.
        Log::debug() << "HashTree: " << store_root_ << ": every journal record is at or below "
                        "checkpoint epoch "
                     << checkpoint_epoch << "; truncating the journal";
        truncate_journal();
    }
    Log::debug() << "HashTree: " << store_root_ << ": replayed "
                 << plural(applied, "journal record", "journal records") << " ("
                 << skipped << " at or below epoch " << checkpoint_epoch << "), root "
                 << root().to_hex() << ", epoch " << epoch_ << ", took "
                 << elapsed_milliseconds(started) << " ms";
    return true;
}

std::string
HashTree::interior_disagreement() const
{
    // The levels the shard maintains: its root down to one above the leaves.
    // Each level's values are a contiguous run of the table, so the children of
    // relative index i of a parent level are relative indexes 2i and 2i + 1 of
    // the level below it (6.5, 8.1).
    for (unsigned level = kDepth; level > root_depth_; --level) {
        const unsigned parent_level = level - 1;
        const uint32_t count = 1u << (parent_level - root_depth_);
        const uint32_t first_parent = (1u << (parent_level - root_depth_)) - 1;
        const uint32_t first_child = (1u << (level - root_depth_)) - 1;
        for (uint32_t index = 0; index < count; ++index) {
            const Hash256& held = values_[first_parent + index];
            const Hash256 expected = node_hash(parent_level,
                                               values_[first_child + 2 * index],
                                               values_[first_child + 2 * index + 1]);
            if (held != expected) {
                const uint32_t pos = shard_first_position(parent_level) + index;
                return "is inconsistent with its own leaves at level " +
                       std::to_string(parent_level) + " position " + std::to_string(pos) +
                       ": it holds " + held.to_hex() + ", its children hash to " +
                       expected.to_hex();
            }
        }
    }
    return std::string();
}

void
HashTree::verify_interior_nodes() const
{
    const std::string disagreement = interior_disagreement();
    if (!disagreement.empty()) {
        Log::error() << "HashTree: " << store_root_ << ": the table " << disagreement;
        throw std::runtime_error(
            "HashTree: the in-memory tree of the store at " + store_root_ + " " + disagreement +
            "; refusing to write a checkpoint that names it");
    }
    Log::debug() << "HashTree: " << store_root_
                 << ": every interior node agrees with its children";
}

void
HashTree::recompute_interior_nodes()
{
    for (unsigned level = kDepth; level > root_depth_; --level) {
        const unsigned parent_level = level - 1;
        const uint32_t count = 1u << (parent_level - root_depth_);
        const uint32_t first_parent = (1u << (parent_level - root_depth_)) - 1;
        const uint32_t first_child = (1u << (level - root_depth_)) - 1;
        for (uint32_t index = 0; index < count; ++index) {
            values_[first_parent + index] =
                node_hash(parent_level,
                          values_[first_child + 2 * index],
                          values_[first_child + 2 * index + 1]);
        }
        Log::trace() << "HashTree: " << store_root_ << ": recomputed level " << parent_level
                     << " (" << count << " nodes)";
    }
    Log::debug() << "HashTree: " << store_root_ << ": recomputed the interior nodes from the "
                    "leaves, root "
                 << root().to_hex();
}

void
HashTree::sync_dirty_buckets()
{
    uint64_t synced = 0;
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket) {
        if ((meta_[bucket].flags & kBucketDirty) == 0)
            continue;
        const uint16_t id = static_cast<uint16_t>(bucket);
        const std::filesystem::path path = bucket_file_path(store_root_, id);
        std::error_code ec;
        if (!std::filesystem::exists(path, ec)) {
            // Opening a file to sync it would create it, and an empty bucket
            // file is damage rather than an empty bucket (7.1, 9.1).
            Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(id)
                        << " is marked dirty but " << path.string()
                        << " is missing; not creating it for the checkpoint";
            continue;
        }
        std::unique_ptr<PlatformFile> file =
            Platform::instance().open_for_append(path.string());
        file->sync();
        ++synced;
        Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(id)
                     << ": flushed " << meta_[bucket].byte_size << " bytes to stable storage";
    }
    Log::debug() << "HashTree: " << store_root_ << ": flushed "
                 << plural(synced, "dirty bucket file", "dirty bucket files")
                 << " before the checkpoint";
}

bool
HashTree::has_dirty_bucket() const
{
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket) {
        if (meta_[bucket].flags & kBucketDirty)
            return true;
    }
    return false;
}

void
HashTree::truncate_journal()
{
    journal_->truncate(0);
    const std::size_t dropped = pending_journal_.size();
    journal_bytes_ = 0;
    // A staged batch is superseded by whatever truncated the journal: a
    // checkpoint already names every bucket the batch wrote and has fsynced it.
    pending_journal_.clear();
    pending_epoch_ = 0;
    Log::debug() << "HashTree: " << store_root_ << ": journal truncated to 0 bytes"
                 << (dropped > 0 ? " (a staged batch of " + std::to_string(dropped) +
                                       " bytes was dropped, the checkpoint names it)"
                                 : "");
}

void
HashTree::remove_stray_temp_files()
{
    const std::filesystem::path tmp = std::filesystem::path(store_root_) / "tmp";
    std::error_code ec;
    if (!std::filesystem::exists(tmp, ec)) {
        Log::debug() << "HashTree: " << store_root_ << ": there is no " << tmp.string()
                     << " yet, so there is nothing left over to remove";
        return;
    }

    std::filesystem::directory_iterator item(tmp, ec);
    const std::filesystem::directory_iterator end;
    uint64_t removed = 0;
    for (; item != end; item.increment(ec)) {
        if (ec) {
            Log::warn() << "HashTree: " << store_root_ << ": the " << tmp.string()
                        << " scan stopped early: " << ec.message();
            break;
        }
        std::error_code entry_error;
        if (!item->is_regular_file(entry_error))
            continue;
        Log::warn() << "HashTree: " << store_root_ << ": removing " << item->path().string()
                    << ", which a crashed checkpoint or compaction left behind";
        std::error_code remove_error;
        std::filesystem::remove(item->path(), remove_error);
        if (remove_error) {
            Log::warn() << "HashTree: " << store_root_ << ": " << item->path().string()
                        << " could not be removed: " << remove_error.message();
            continue;
        }
        ++removed;
    }
    if (removed == 0)
        Log::debug() << "HashTree: " << store_root_ << ": " << tmp.string()
                     << " held nothing left over from a crash";
}

HashTree::TreeStats
HashTree::stats() const
{
    TreeStats out;
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket) {
        const uint16_t id = static_cast<uint16_t>(bucket);
        if (!in_shard(id))
            continue;  // another shard's records are not this store's to report (14.3)
        const BucketMeta& meta = meta_[bucket];
        out.records += meta.entry_count;
        out.bytes += meta.byte_size;
        if (meta.entry_count > 0)
            ++out.buckets_with_records;
        out.max_bucket_entries = std::max(out.max_bucket_entries, meta.entry_count);
        out.max_bucket_bytes =
            std::max(out.max_bucket_bytes, static_cast<uint32_t>(meta.byte_size));
    }
    out.repaired_tails = static_cast<uint32_t>(repaired_tails_);
    out.damaged_buckets = static_cast<uint32_t>(damaged_buckets_);
    out.repaired_journals = static_cast<uint32_t>(repaired_journals_);
    out.epoch = epoch_;
    Log::debug() << "HashTree: " << store_root_ << ": stats of "
                 << shard_text(root_depth_, shard_bitmask_, shard_value_) << ": "
                 << plural(out.records, "record", "records") << " in "
                 << plural(out.buckets_with_records, "bucket", "buckets") << ", "
                 << out.bytes << " bytes, largest bucket " << out.max_bucket_entries
                 << " entries " << out.max_bucket_bytes << " bytes, epoch " << out.epoch;
    return out;
}

// ---------------------------------------------------------------------------
// verify (8.3, 8.4, 17, T16c)
// ---------------------------------------------------------------------------

HashTree::VerifyResult
HashTree::verify(bool deep) const
{
    const auto started = std::chrono::steady_clock::now();
    VerifyResult result;
    result.stats = stats();
    result.journal_bytes = journal_bytes_;

    // Invariant 2 of 8.4, at both depths and reading no bucket file: recompute
    // every interior node from the leaf digests the table holds and compare.
    // This is the check write_checkpoint() makes before it names the table; here
    // it is reported rather than thrown, because a command that cannot say what
    // it found is not a verification (17).  Four MiB of hashing at the design
    // depth, which is what 8.4 calls cheap.
    result.interior_problem = interior_disagreement();
    result.interior_consistent = result.interior_problem.empty();
    if (!result.interior_consistent) {
        Log::error() << "HashTree: " << store_root_ << ": verify: the table "
                     << result.interior_problem;
    }

    if (!deep) {
        Log::info() << "HashTree: " << store_root_ << ": shallow verify of "
                    << shard_text(root_depth_, shard_bitmask_, shard_value_) << ": "
                    << (result.interior_consistent ? "every interior node agrees with its children"
                                                   : "the table does not satisfy invariant 2")
                    << "; no bucket file was read";
        Log::debug() << "HashTree: " << store_root_ << ": shallow verify took "
                     << elapsed_milliseconds(started) << " ms";
        return result;
    }

    // Invariant 1 and the baseline of 8.3, for every bucket of the shard: the
    // whole tree unsharded, which is what an M5 store serves.  Every bucket is
    // examined and not only the ones with a file, because "the file is gone
    // while the table says the bucket held entries" is one of the damages
    // bucket_disagreement() reports (8.3).  The rule is the one a read uses, so
    // a verify and a lookup cannot disagree about a bucket (9.1).
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket) {
        const uint16_t id = static_cast<uint16_t>(bucket);
        if (!in_shard(id))
            continue;  // another shard's buckets are not this store's to verify (14.3)
        ++result.buckets_checked;

        BucketFile file;
        try {
            file = read_bucket(id);
        } catch (const std::exception& e) {
            // read_bucket() reports a file it cannot parse as damage itself; an
            // exception here is a failure to open or read it at all, which is
            // the same statement to the operator and must not stop the pass.
            result.damaged_buckets.push_back(
                VerifyResult::DamagedBucket{id, "cannot be read: " + std::string(e.what())});
            Log::error() << "HashTree: " << store_root_ << ": verify of bucket " << bucket_hex(id)
                         << ": cannot be read: " << e.what();
            continue;
        }

        if (file.exists) {
            ++result.buckets_read;
            // A partial last line is a crash mid-append, which readers ignore
            // until the next append repairs it (8.4, 9.4): informational, and
            // counted rather than reported as damage.
            if (!file.damaged && file.raw_bytes > file.usable_bytes)
                ++result.torn_tails;
        }

        // Invariant 4 of 8.4 first, so that the leaf digest of the next check
        // cannot throw on the set it is given (6.2): a file that repeats an id
        // is damaged, and naming the id is more use than a refusal.
        if (file.exists && !file.damaged) {
            const std::string duplicate = duplicate_entry_id_of(file.entries);
            if (!duplicate.empty()) {
                result.damaged_buckets.push_back(VerifyResult::DamagedBucket{
                    id, "holds entry id " + duplicate + " twice (invariant 4 of 8.4)"});
                Log::error() << "HashTree: " << store_root_ << ": verify: bucket "
                             << bucket_hex(id) << " is damaged: "
                             << result.damaged_buckets.back().problem;
                continue;
            }
        }

        const std::string disagreement = bucket_disagreement(id, file);
        if (disagreement.empty())
            continue;
        result.damaged_buckets.push_back(VerifyResult::DamagedBucket{id, disagreement});
        Log::error() << "HashTree: " << store_root_ << ": verify: bucket " << bucket_hex(id)
                     << " is damaged: " << disagreement;
    }

    Log::info() << "HashTree: " << store_root_ << ": deep verify of "
                << shard_text(root_depth_, shard_bitmask_, shard_value_) << ": "
                << (result.interior_consistent ? "every interior node agrees with its children"
                                               : "the table does not satisfy invariant 2")
                << "; " << plural(result.buckets_checked, "bucket", "buckets") << " examined, "
                << plural(result.buckets_read, "file", "files") << " read, "
                << plural(result.damaged_buckets.size(), "damaged bucket", "damaged buckets")
                << ", " << plural(result.torn_tails, "torn tail", "torn tails")
                << " (informational)";
    Log::debug() << "HashTree: " << store_root_ << ": deep verify took "
                 << elapsed_milliseconds(started) << " ms";
    return result;
}

// ---------------------------------------------------------------------------
// The store's own bounds (7.3, 16.6)
// ---------------------------------------------------------------------------

void
HashTree::require_space_for_open()
{
    // The fatal half of 7.3: measure the bounds and refuse the store when one
    // is violated, with the same sentence a refusal quotes, so an operator
    // reads the key, the value and the shortfall either way.  The two call
    // sites in open() say why it runs where it does.
    if (check_space() == SpaceState::kOk)
        return;
    throw std::runtime_error("HashTree: refusing to open the store at " + store_root_ + ": "
                             + space_bound_text());
}

uint64_t
HashTree::store_file_bytes(const char* name) const
{
    std::error_code error;
    const std::uintmax_t size = std::filesystem::file_size(
        (std::filesystem::path(store_root_) / name).string(), error);
    if (error) {
        // Not there, or not examinable.  Both count as nothing rather than
        // failing the measurement: a store that has never been checkpointed has
        // no `nodes.dqvn` yet, and a file this cannot read is a different fault
        // from a full disk, reported by whatever operation touches it (see the
        // header).
        Log::trace() << "HashTree: " << store_root_ << ": cannot measure " << name << ": "
                     << error.message();
        return 0;
    }
    return static_cast<uint64_t>(size);
}

uint64_t
HashTree::store_bytes() const
{
    uint64_t total = 0;
    for (uint32_t bucket = 0; bucket < kBucketCount; ++bucket) {
        const uint16_t id = static_cast<uint16_t>(bucket);
        if (!in_shard(id))
            continue;  // another shard's records are not this store's bytes (14.3)
        total += meta_[bucket].byte_size;
    }
    // The journal by its file's length rather than journal_bytes_, which is the
    // part a restart would replay: the bound is about the space the store
    // occupies, and a torn tail occupies it until an append repairs it.
    total += journal_ ? journal_->size() : 0;
    total += store_file_bytes("nodes.dqvn");
    total += store_file_bytes("meta.dqvn");
    return total;
}

std::string
HashTree::space_bound_text() const
{
    const SpaceReport& report = space_report_;
    switch (report.state) {
    case SpaceState::kBelowFreeFloor: {
        // The state was reached by comparing the two, so the subtraction
        // cannot go below zero.
        const uint64_t shortfall = report.min_free_bytes - report.free_bytes;
        return "node.storeMinFreeMiB is " + plural(report.min_free_bytes / (1024 * 1024), "MiB", "MiB")
               + " (" + plural(report.min_free_bytes, "byte", "bytes")
               + ") and the filesystem holding the store has "
               + plural(report.free_bytes, "byte", "bytes") + " free, "
               + plural(shortfall, "byte", "bytes") + " short of it";
    }
    case SpaceState::kPastByteCap: {
        const uint64_t excess = report.store_bytes - report.max_store_bytes;
        return "node.storeMaxMiB is " + plural(report.max_store_bytes / (1024 * 1024), "MiB", "MiB")
               + " (" + plural(report.max_store_bytes, "byte", "bytes")
               + ") and the store holds " + plural(report.store_bytes, "byte", "bytes") + ", "
               + plural(excess, "byte", "bytes") + " past it";
    }
    case SpaceState::kOk:
        break;
    }
    return std::string();
}

HashTree::SpaceState
HashTree::check_space()
{
    SpaceReport report;
    report.min_free_bytes = min_free_bytes_;
    report.max_store_bytes = max_store_bytes_;
    // Both measurements are taken here rather than carried over from the last
    // check: the whole point of the check is that either side can have changed
    // since, which is how a store resumes by itself.  Either call throws
    // std::runtime_error, and it is deliberately not caught here: a store that
    // cannot measure its room must not report that it has any.
    report.free_bytes = Platform::instance().free_space_bytes(store_root_);
    report.store_bytes = store_bytes();

    // The floor first: it is the bound that protects the whole filesystem, so
    // when both are violated it is the one worth naming.
    if (report.min_free_bytes != 0 && report.free_bytes < report.min_free_bytes)
        report.state = SpaceState::kBelowFreeFloor;
    else if (report.store_bytes >= report.max_store_bytes)
        report.state = SpaceState::kPastByteCap;

    // The report is in place before the log lines below, which read it through
    // space_bound_text().
    const SpaceState previous = space_report_.state;
    space_report_ = report;

    if (report.state != previous) {
        if (report.state == SpaceState::kOk) {
            Log::info() << "HashTree: " << store_root_ << ": the store is within its space bounds "
                        << "again (" << report.free_bytes << " bytes free, " << report.store_bytes
                        << " bytes stored, node.storeMinFreeMiB = "
                        << (report.min_free_bytes / (1024 * 1024)) << ", node.storeMaxMiB = "
                        << (report.max_store_bytes / (1024 * 1024)) << "); accepting new entries";
        } else {
            Log::error() << "HashTree: " << store_root_ << ": disk pressure: " << space_bound_text()
                         << "; the store is not accepting new entries until this clears";
        }
    }
    Log::trace() << "HashTree: " << store_root_ << ": space: " << report.free_bytes
                 << " bytes free, " << report.store_bytes << " bytes stored, floor "
                 << report.min_free_bytes << " bytes, cap " << report.max_store_bytes
                 << " bytes: " << space_state_name(report.state);
    return report.state;
}

const char*
HashTree::space_state_token(SpaceState state)
{
    switch (state) {
    case SpaceState::kOk:
        return "ok";
    case SpaceState::kBelowFreeFloor:
        return "belowFreeFloor";
    case SpaceState::kPastByteCap:
        return "pastByteCap";
    }
    return "unknown";
}

} // namespace dqvn
