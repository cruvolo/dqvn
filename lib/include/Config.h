// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CONFIG_H
#define DQVN_CONFIG_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "HashProfile.h"
#include "IrcStream.h"

namespace dqvn::config
{
    // IRC peer-discovery settings for one network profile, the "irc" object of
    // a "networks" entry in the configuration file.
    //
    // The default value for server_port is not hardcoded here: from_json()
    // sources it from the default configuration (config-default.jsonc), so
    // changing the default is a one-line edit to that file.  The zero
    // initializer only marks a value that from_json() has not loaded yet.
    struct IrcSettings
    {
        std::string server;
        int server_port = 0;
        std::string channel;
        std::string nick_node_prefix;    // nick prefix for node identities on the discovery channel
        std::string nick_client_prefix;  // nick prefix for client identities on the discovery channel
        // Transport security for the discovery connection: "off" (plain TCP)
        // or "noauth" (TLS, no certificate validation).  Default is off.
        dqvn::IrcTlsMode tls = dqvn::IrcTlsMode::off;

        // JSON serialization of the settings.  Throws std::invalid_argument
        // for structurally invalid settings.
        nlohmann::json to_json() const;
        static IrcSettings from_json(const nlohmann::json& j);
    };

    // One network profile, a "networks" entry in the configuration file.  The
    // hash_profiles difficulty ratchet is stored in the file's nested "params"
    // form and mapped to and from dqvn::HashProfile on load and save.
    //
    // Like IrcSettings, the default values for bucket_size_min and num_buckets
    // are not hardcoded here: from_json() sources them from the default
    // configured network in config-default.jsonc, so changing a default is a
    // one-line edit to that file.  The zero initializers only mark values that
    // from_json() has not loaded yet.
    struct Network
    {
        std::string name;
        int default_node_port = 0;
        std::string peer_discovery_dns;
        std::vector<std::string> fallback_seeds;
        IrcSettings irc;
        int bucket_size_min = 0;
        int num_buckets = 0;
        std::vector<dqvn::HashProfile> hash_profiles;

        // JSON serialization of the profile.  Throws std::invalid_argument for
        // structurally invalid profiles.
        nlohmann::json to_json() const;
        static Network from_json(const nlohmann::json& j);
    };

    // The node/client configuration, structured after config-default.jsonc
    // (which is base64-encoded into the library as dqvn::config::defaultConfig).
    //
    // The configuration file is JSON with comments (jsonc): the parser accepts
    // // and /* */ comments so the shipped default can carry documentation.
    // A Config is constructed from a path; if the file does not exist, the
    // built-in default (comments and all) is written to the path first so the
    // operator starts from a documented file.  Loaded values override the
    // defaults field by field, so a partial file keeps the defaults for the
    // fields it omits.
    //
    // config-default.jsonc is the single source of truth for default values:
    // none are hardcoded in this code, so changing a default (an IRC port, a
    // bucket size, the listen address) is a one-line edit to that file.
    // Network-level defaults come from the default configured network, the
    // "networks" entry whose "name" matches the top-level "network" field.
    //
    // Values stored as "%%CONFIGDIR%%" placeholders in path settings (the
    // default "logDir") are substituted with the platform configuration
    // directory when read through resolve_placeholders().
    class Config
    {
    public:
        // Filename of the configuration file, config.jsonc in the platform
        // configuration directory (dqvn::Platform::config_directory()).
        static std::string config_path();

        // The platform configuration directory, the value substituted for the
        // %%CONFIGDIR%% placeholder.  Throws std::runtime_error if the
        // platform cannot determine one.
        static std::string config_dir();

        // Load the configuration from `path`, or from config_path() if
        // omitted.  If the file does not exist, write the built-in default
        // configuration to `path` first, then load it.  Throws
        // std::runtime_error if the file cannot be read or parsed, or if the
        // resulting configuration is structurally invalid.
        explicit Config(const std::string& path = config_path());

        // Re-load the configuration from `path`, with the same
        // write-the-default-first behavior as the constructor.  Any edits made
        // through the setters are discarded.
        void load(const std::string& path = config_path());

        // Write the current configuration to `path` as indented JSON, creating
        // the parent directory as needed.  The parser accepts comments, but the
        // serializer emits plain JSON, so comments are not preserved.  Throws
        // std::runtime_error if the file cannot be written.
        void save(const std::string& path = config_path()) const;

        // --- Top level ---

        // The active network profile, matched to a "networks" entry's "name".
        std::string network() const;
        void set_network(const std::string& network);

        // Optional operator callsign; empty when not configured.
        std::string callsign() const;
        void set_callsign(const std::string& callsign);
        void clear_callsign();

        // --- node ---

        // Address the node binds for listening; "IP_ADDR_ANY" means all
        // interfaces.
        std::string node_listen_addr() const;
        void set_node_listen_addr(const std::string& addr);

        // Optional explicit listen port, overriding the active network's
        // default node port; empty when the network default applies.
        std::optional<int> node_listen_port() const;
        void set_node_listen_port(int port);
        void clear_node_listen_port();

        // Optional address:port pairs to advertise to peers; empty when the
        // automatically detected public addresses are used instead.
        std::vector<std::string> node_advertise_addrs() const;
        void set_node_advertise_addrs(const std::vector<std::string>& addrs);
        void clear_node_advertise_addrs();

        // Whether node.advertiseAddr is explicitly configured (present and not
        // null in the document), even if the list is empty.  Absent and
        // present-but-empty are different: an empty list is a misconfiguration
        // the node must reject, while an absent list means "use the
        // automatically detected public addresses".
        bool node_has_advertise_addrs() const;

        // Where the node writes its log files, with any %%CONFIGDIR%%
        // placeholder expanded to the platform configuration directory.
        std::string node_log_dir() const;
        void set_node_log_dir(const std::string& dir);

        // Timeout in seconds to wait for a valid hello message after a
        // connection is established.  Defaults from config-default.jsonc.
        int node_hello_timeout() const;
        void set_node_hello_timeout(int seconds);

        // Maximum retries for outbound connections to a single peer before
        // the connection manager moves on.  Defaults from config-default.jsonc.
        int node_max_retries() const;
        void set_node_max_retries(int retries);

        // Seconds to wait for a TCP connection to be established before
        // timing out.  Defaults from config-default.jsonc.
        int node_tcp_timeout() const;
        void set_node_tcp_timeout(int seconds);

        // Seconds of idle time before the listening node sends a ping.
        int node_idle_ping_interval() const;
        void set_node_idle_ping_interval(int seconds);

        // Seconds without valid messages before the connecting node sends a
        // ping (node perspective).
        int node_idle_ping_timeout() const;
        void set_node_idle_ping_timeout(int seconds);

        // Seconds to wait for a pong reply after sending a ping.
        int node_pong_timeout() const;
        void set_node_pong_timeout(int seconds);

        // Maximum clock skew in seconds for incoming messages from peers.
        // A message with |now - issuedAt| exceeding this value is rejected.
        int node_max_clock_skew() const;
        void set_node_max_clock_skew(int seconds);

        // Maximum number of concurrent connected peer nodes.
        int node_max_nodes() const;
        void set_node_max_nodes(int count);

        // Bound on the frames queued for one peer while a write is in flight:
        // a peer that stops reading must not make the node buffer without
        // limit.  A frame that would take the queue past either bound is
        // discarded and counted.
        int node_write_queue_max_bytes() const;
        void set_node_write_queue_max_bytes(int bytes);
        int node_write_queue_max_frames() const;
        void set_node_write_queue_max_frames(int frames);

        // Maximum number of concurrent connected clients.
        int node_max_clients() const;
        void set_node_max_clients(int count);

        // Maximum number of parsed node/client identity keys retained in the
        // process-wide KeyCache (see KeyCache.h).  Shared by the node and the
        // client because both use the same configuration document.  Defaults
        // from config-default.jsonc.
        int node_lru_id_cache_size() const;
        void set_node_lru_id_cache_size(int count);

        // Maximum TTL accepted on incoming relayed frames.  Defaults from
        // config-default.jsonc.
        int node_max_ttl() const;
        void set_node_max_ttl(int ttl);

        // Maximum JSON nesting depth accepted in frames, decoded payloads,
        // stored records, and synced entries.  Must be at least 1.  Defaults
        // from config-default.jsonc (64).  Applied to the library's bounded
        // JSON parser at node startup.
        int node_max_json_depth() const;
        void set_node_max_json_depth(int depth);

        // Number of recently seen message IDs retained in memory for duplicate
        // detection.  Defaults from config-default.jsonc.
        int node_num_message_ids_tracked() const;
        void set_node_num_message_ids_tracked(int count);

        // Number of recently seen nonces retained in memory for duplicate
        // detection.  Defaults from config-default.jsonc.
        int node_num_nonces_tracked() const;
        void set_node_num_nonces_tracked(int count);

        // Seconds a closed node-to-node connection is retained in the tracked
        // connection table before it is erased.  Only a connection that
        // identified itself as a node is retained; a client connection, and an
        // accepted connection that never sent a usable hello, are erased as
        // soon as they close, whatever this is set to.  Defaults from
        // config-default.jsonc.
        int node_closed_node_retention() const;
        void set_node_closed_node_retention(int seconds);

        // Seconds between node discovery requests on node-to-node connections.
        int node_peer_discovery_interval() const;
        void set_node_peer_discovery_interval(int seconds);

        // --- node: QSO submissions and the hash store (M5) ---

        // Root of the local hash store, with any %%CONFIGDIR%% placeholder
        // expanded to the platform configuration directory, as for
        // node_log_dir().  Holds one file per bucket, the write-ahead journal
        // and the checkpoint.
        std::string node_submissions_dir() const;
        void set_node_submissions_dir(const std::string& dir);

        // Root of node-local QSL verification state (the production and
        // verification ledger and pending work), with any %%CONFIGDIR%%
        // placeholder expanded as for node_submissions_dir().  Kept apart from
        // the submission store so export and import never include it.
        std::string node_qsl_state_dir() const;
        void set_node_qsl_state_dir(const std::string& dir);

        // Root of the node's stored QSL records (QslRecordStore), with any
        // %%CONFIGDIR%% placeholder expanded as for node_submissions_dir().
        // Kept apart from submissionsDir so export and import never include it.
        std::string node_qsls_dir() const;
        void set_node_qsls_dir(const std::string& dir);

        // Maximum number of signatures (QSL top-level plus advisory
        // signatures) a node includes in one outgoing qsl_v1 frame.  Larger
        // stored records are split across frames for client delivery.  Must be
        // at least 1; default 256.
        int node_max_qsl_signatures() const;
        void set_node_max_qsl_signatures(int signatures);

        // Memory budget in MiB for the in-memory part of the hash tree.  The
        // whole table is 4 MiB, so 4 or more would cache all of it and less
        // would leave the deepest levels on disk.  M5 holds the whole table
        // whatever this says, so the key is validated (at least 1) and reserved
        // for the partial cache of docs/hash-storage.md 10.4.
        int node_tree_cache_mib() const;
        void set_node_tree_cache_mib(int mib);

        // Memory budget in MiB for the LRU of per-bucket entry indexes, a pure
        // cache rebuilt from the bucket file on a miss.  M5 does not build the
        // cache -- an operation reads the bucket file it touches -- so the key
        // is validated (at least 1) and reserved.  Must be at least 1.
        int node_bucket_index_cache_mib() const;
        void set_node_bucket_index_cache_mib(int mib);

        // Refuse further entries to one bucket past this count, with
        // ERR_BUCKET_FULL.  Must be at least 1.
        int node_max_entries_per_bucket() const;
        void set_node_max_entries_per_bucket(int entries);

        // The share of a bucket file that may be dead bytes before compaction
        // rewrites it, as a percentage (docs/hash-storage.md 16.5).  A dead
        // byte belongs to no entry line.  Must be in 1-100.
        int node_compaction_threshold() const;
        void set_node_compaction_threshold(int percent);

        // Rewrite a bucket file whose length is past this many bytes, whatever
        // share of it is dead (16.5).  An int64_t because the value is a file
        // size.  Must be at least 1.
        int64_t node_max_bucket_bytes() const;
        void set_node_max_bucket_bytes(int64_t bytes);

        // Take a checkpoint once the journal has grown by this many MiB, which
        // bounds crash replay.  Must be at least 1.
        int node_checkpoint_journal_mib() const;
        void set_node_checkpoint_journal_mib(int mib);

        // Take a checkpoint this many seconds after the last one even when the
        // journal is still small.  Must be at least 1.
        int node_checkpoint_interval_sec() const;
        void set_node_checkpoint_interval_sec(int seconds);

        // The free-space guard of the store: a store whose filesystem has less
        // free space than this many MiB refuses new entries, and refuses to open
        // at all if it is already below the floor (docs/hash-storage.md 7.3,
        // 16.6; gh issue #41).  0 disables the guard.  Must be non-negative.
        int node_store_min_free_mib() const;
        void set_node_store_min_free_mib(int mib);

        // The total on-disk cap for the store, in MiB: a store at or past it
        // refuses new entries, and refuses to open when it is already past
        // (docs/hash-storage.md 7.3, 16.6; gh issue #42).  The store counts its
        // bucket files, its journal, its checkpoint and `meta.dqvn`.  Must be at
        // least 1.
        int node_store_max_mib() const;
        void set_node_store_max_mib(int mib);

        // Seconds between periodic sync passes with a same-shard peer.  Must be
        // at least 1.
        int node_sync_interval() const;
        void set_node_sync_interval(int seconds);

        // Sync response page budgets: at most this many records, and at most
        // this many bytes, per response.  One record over either budget is
        // still sent, so an oversized record cannot wedge the walk.  Each must
        // be at least 1.  int64_t for the byte budget because the protocol
        // field is a 32-bit unsigned count, which an int cannot hold.
        int node_sync_max_records() const;
        void set_node_sync_max_records(int records);
        int64_t node_sync_max_bytes() const;
        void set_node_sync_max_bytes(int64_t bytes);

        // Most bucket ranges one sync request may ask for at a time.  Must be at
        // least 1.
        int node_sync_max_buckets() const;
        void set_node_sync_max_buckets(int buckets);

        // How long a node that paused its store for an export waits for the
        // resume before it writes again.  Must be at least 1.
        int node_quiesce_timeout_sec() const;
        void set_node_quiesce_timeout_sec(int seconds);

        // --- node: callsign signing keys (M5) ---

        // The number of callsign signing keys the node keeps in memory, keyed by
        // fingerprint (CallsignPubKeyStore).  The keys themselves are kept on
        // disk, so this bounds memory and not the store; 0 turns the in-memory
        // cache off, which leaves every lookup to the files.  Must be
        // non-negative.
        int node_callsign_pub_key_cache_size() const;
        void set_node_callsign_pub_key_cache_size(int count);

        // Pending message queue bounds (T57a2): at most this many messages
        // held while waiting for missing key material, each waiting up to
        // pendingMessageTimeoutSec seconds.  Both must be at least 1.
        int node_pending_message_max() const;
        void set_node_pending_message_max(int messages);
        int node_pending_message_timeout_sec() const;
        void set_node_pending_message_timeout_sec(int seconds);

        // Node comment, with %%CALLSIGN%% not yet expanded.
        std::string node_comment_raw() const;
        // Node comment with %%CALLSIGN%% replaced by the configured callsign,
        // or the raw value when no callsign is configured.
        std::string node_comment() const;
        void set_node_comment(const std::string& comment);
        void clear_node_comment();

        // Node identity fields, null by default and populated on first startup.
        // Use save_identity() to persist them without losing file comments.
        std::string node_id() const;
        void set_node_id(const std::string& id);

        std::string node_key_pair() const;
        void set_node_key_pair(const std::string& pem);

        // --- client ---

        // Optional fixed port the client connects to, overriding the active
        // network's default node port; empty when the network default applies.
        std::optional<int> client_assume_port() const;
        void set_client_assume_port(int port);
        void clear_client_assume_port();

        // Timeout in seconds to wait for a valid hello message after
        // connecting to a node.
        int client_hello_timeout() const;
        void set_client_hello_timeout(int seconds);

        // Maximum retries for outbound connections to a single peer before
        // the connection manager moves on.  Defaults from config-default.jsonc.
        int client_max_retries() const;
        void set_client_max_retries(int retries);

        // Seconds to wait for a TCP connection to be established before
        // timing out.  Defaults from config-default.jsonc.
        int client_tcp_timeout() const;
        void set_client_tcp_timeout(int seconds);

        // Seconds without valid messages before the client sends a ping.
        int client_idle_ping_timeout() const;
        void set_client_idle_ping_timeout(int seconds);

        // Seconds to wait for a pong reply after sending a ping.
        int client_pong_timeout() const;
        void set_client_pong_timeout(int seconds);

        // Seconds between node discovery requests on client-to-node connections.
        int client_peer_discovery_interval() const;
        void set_client_peer_discovery_interval(int seconds);

        // Initial TTL placed on outgoing multihop messages.  Defaults from
        // config-default.jsonc.
        int client_initial_ttl_multihop() const;
        void set_client_initial_ttl_multihop(int ttl);

        // Number of recently seen message IDs retained in memory for duplicate
        // detection.  Defaults from config-default.jsonc.
        int client_num_message_ids_tracked() const;
        void set_client_num_message_ids_tracked(int count);

        // Number of recently seen nonces retained in memory for duplicate
        // detection.  Defaults from config-default.jsonc.
        int client_num_nonces_tracked() const;
        void set_client_num_nonces_tracked(int count);

        // Maximum number of parsed identity keys retained in the client's
        // process-wide KeyCache (see KeyCache.h).  The node uses its own
        // node.lruIdCacheSize for the same cache.  Defaults from
        // config-default.jsonc.
        int client_lru_id_cache_size() const;
        void set_client_lru_id_cache_size(int count);

        // Bound on the frames queued for the node while a write is in flight,
        // as for node.writeQueueMaxBytes / node.writeQueueMaxFrames.
        int client_write_queue_max_bytes() const;
        void set_client_write_queue_max_bytes(int bytes);
        int client_write_queue_max_frames() const;
        void set_client_write_queue_max_frames(int frames);

        // Maximum clock skew in seconds for incoming messages from nodes.
        // A message with |now - issuedAt| exceeding this value is rejected.
        int client_max_clock_skew() const;
        void set_client_max_clock_skew(int seconds);

        // Maximum JSON nesting depth accepted in frames, decoded payloads,
        // stored records, and synced entries.  Must be at least 1.  Defaults
        // from config-default.jsonc (64).  Applied to the library's bounded
        // JSON parser at client startup.
        int client_max_json_depth() const;
        void set_client_max_json_depth(int depth);

        // --- client: QSO submissions (M5) ---

        // Where the client keeps its per-callsign private keys, one PEM file
        // per callsign, with any %%CONFIGDIR%% placeholder expanded to the
        // platform configuration directory, as for node_log_dir().
        std::string client_callsign_key_dir() const;
        void set_client_callsign_key_dir(const std::string& dir);

        // Root of the client's local QSO submission record store and its
        // received QSL record store, with any %%CONFIGDIR%% placeholder
        // expanded to the platform configuration directory, as for
        // node_log_dir().  Both must be non-empty usable paths; the defaults
        // live under the client/ level so they never collide with the node's
        // submissions store.
        std::string client_qsos_dir() const;
        void set_client_qsos_dir(const std::string& dir);
        std::string client_qsls_dir() const;
        void set_client_qsls_dir(const std::string& dir);

        // QSL subscription catch-up settings: the skew overlap subtracted
        // from a saved per-node cursor to form the next subscribeReq_v1.after
        // (default one day, 86400 seconds; 0 disables the overlap), the
        // overall wait for subscribeResp_v1, and the quiet period after the
        // response or last delivered qsl_v1 frame that ends the one-shot
        // catch-up command.  Skew must be non-negative; timeouts positive.
        int client_qsl_cursor_skew_sec() const;
        void set_client_qsl_cursor_skew_sec(int seconds);
        int client_catchup_timeout_sec() const;
        void set_client_catchup_timeout_sec(int seconds);
        int client_catchup_idle_timeout_sec() const;
        void set_client_catchup_idle_timeout_sec(int seconds);

        // Seconds the client listens for acknowledgements after sending a
        // submission.  Every node that accepts a submission sends its own ack,
        // so the wait always runs the full interval to collect answers from all
        // of them, even after the connected node has answered every frame.
        // Must be at least 1.
        int client_submit_ack_timeout() const;
        void set_client_submit_ack_timeout(int seconds);

        // Pending message queue bounds on the client: at most this many
        // messages held while waiting for missing key material, each waiting
        // up to pendingMessageTimeoutSec seconds.  Both must be at least 1.
        int client_pending_message_max() const;
        void set_client_pending_message_max(int messages);
        int client_pending_message_timeout_sec() const;
        void set_client_pending_message_timeout_sec(int seconds);

        // Client comment, with %%CALLSIGN%% not yet expanded.
        std::string client_comment_raw() const;
        // Client comment with %%CALLSIGN%% replaced by the configured callsign,
        // or the raw value when no callsign is configured.
        std::string client_comment() const;
        void set_client_comment(const std::string& comment);
        void clear_client_comment();

        // Client identity fields, null by default and populated on first startup.
        // Use save_identity() to persist them without losing file comments.
        std::string client_id() const;
        void set_client_id(const std::string& id);

        std::string client_key_pair() const;
        void set_client_key_pair(const std::string& pem);

        // Client subscription patterns, an array of callsign glob patterns set
        // via --subscribe or --subscribe-strict on the command line.  Empty when
        // no subscriptions are configured.  Use save_subscribe() to persist
        // without losing file comments.
        //
        // save_subscribe() replaces only the "subscribe" key's value in the raw
        // JSONC text, locating it inside the "client" object with a scan that
        // skips comments and strings.  A commented-out example of the key in the
        // shipped default is therefore never mistaken for the key itself.  A key
        // absent from the text is inserted; a configuration with no "client"
        // object to patch is saved with a full save(), which loses comments but
        // keeps the value.  Throws std::runtime_error if the edit cannot be
        // applied or the file cannot be read or written; the file is never
        // rewritten with an edit that failed verification.
        std::vector<std::string> client_subscribe() const;
        void set_client_subscribe(const std::vector<std::string>& callsigns);
        void clear_client_subscribe();
        void save_subscribe(const std::string& path = config_path()) const;

        // --- networks ---

        // All network profiles in the "networks" array.
        std::vector<Network> networks() const;
        void set_networks(const std::vector<Network>& networks);

        // The profile whose "name" matches `name`, or an empty optional if no
        // profile has that name.
        std::optional<Network> network_by_name(const std::string& name) const;

        // Replace every %%CONFIGDIR%% placeholder in `value` with the platform
        // configuration directory.
        static std::string resolve_placeholders(const std::string& value);

        // If nodeId is empty, generate a fresh node identity (a node id, "N_"
        // followed by random alphanumerics, plus an Ed25519 keypair) and persist
        // via save_identity().  The id is namespaced by component kind so a
        // client can never claim it (see Identity.h).  Requires Log to be
        // initialized before calling.  Throws on file errors.
        void generate_node_identity(const std::string& path = config_path());

        // Same as generate_node_identity() but generates a client identity (a
        // client id, "C_" followed by random alphanumerics) and uses the
        // clientId/clientKeyPair fields.
        void generate_client_identity(const std::string& path = config_path());

        // Save the four runtime-generated identity fields (nodeId, nodeKeyPair,
        // clientId, clientKeyPair) to the config file, preserving all comments
        // and formatting via text-level replacement for just these keys.  The
        // rest of the file -- comments, whitespace, other fields -- is untouched.
        // A full save() would strip the file's comments instead.  Keys are
        // located with a scan that skips comments and strings, so a commented-out
        // example is never mistaken for the key.  A field absent from its parent
        // object is inserted there rather than skipped; a configuration whose
        // parent object is absent cannot be patched textually and falls back to a
        // full save() (comments lost, identity kept).  Skips fields that are
        // still null.  Throws std::runtime_error if the edit cannot be applied or
        // the file cannot be read or written; the file is never rewritten with an
        // edit that failed verification.
        void save_identity(const std::string& path = config_path()) const;

    private:
        // Verify the merged document satisfies the schema so every getter is
        // safe to call.  Throws std::runtime_error on the first violation.
        void validate() const;

        // Replace every %%CALLSIGN%% placeholder in `value` with the configured
        // callsign from `callsign()`, or leave the placeholder in place when no
        // callsign is configured.
        std::string resolve_callsign_placeholders(const std::string& value) const;

        nlohmann::json document_;
    };
}

#endif
