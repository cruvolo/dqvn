// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_LOG_H
#define DQVN_LOG_H

#include <boost/log/core/record.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <sstream>
#include <string>

namespace dqvn
{
    // Logging severity levels, from most to least verbose.  A record is
    // emitted only when its severity is at or above the minimum configured in
    // Log::Config.
    enum class Severity {
        trace,
        debug,
        info,
        warn,
        error,
        fatal
    };

    // A process-wide logging facade over Boost.Log.  All of the library's log
    // output (daemon startup, peer connections, validation results) is
    // produced through this class: init() installs the sinks described by
    // Log::Config on Boost.Log's global core, and the per-severity accessors
    // expose record streams to fill in:
    //
    //     dqvn::Log::Config config;
    //     config.min_severity = dqvn::Severity::debug;
    //     config.console = dqvn::Log::Console::Stderr;
    //     dqvn::Log::init(config);
    //
    //     dqvn::Log::info() << "node " << hostname << " listening";
    //     dqvn::Log::warn() << "peer " << peer << " not reachable";
    //
    // Records below min_severity are dropped before they are formatted, so the
    // check is cheap.  Logging outside init() is safe: before the first
    // init() and after reset() no configured sinks exist, and such records
    // are written to standard error at or above the floor set by
    // set_preinit_min_severity() (default: info).
    class Log
    {
    public:
        // Where the optional console sink writes.
        enum class Console {
            none,    // no console output
            Stdout,  // write to the process standard output
            Stderr   // write to the process standard error
        };

        // Configuration for one rotating file sink.  For rotation to produce
        // distinct rotated files, `path` must contain a Boost.Log file-name
        // placeholder such as %N (a monotonically increasing counter) or a
        // date placeholder (%Y%m%d, ...); without one a rotating backend keeps
        // reopening the same name.
        //
        // The sink's parent directory is created with mode 0755 and each file
        // the backend opens is restricted to owner read/write (0600).  Without
        // that, Boost.Log's own open (which honors only the process umask)
        // would leave the file readable and writable according to the caller's
        // umask -- typically 0644 in a foreground run, and 0644 on a file an
        // older release created.
        struct FileSinkConfig
        {
            std::string path;            // log file path template
            uintmax_t rotation_size = 0; // rotate after the file exceeds this many bytes; 0 = never
            std::size_t max_files = 0;   // keep at most this many files (rotated + current); 0 = unlimited
            bool auto_flush = true;      // flush the file after every record
        };

        // Complete logging configuration.  Every field is optional; the
        // defaults produce no output at all.
        struct Config
        {
            Severity min_severity = Severity::info; // drop records below this level
            bool iso_timestamps = true;             // prefix each record with an ISO 8601 UTC timestamp
            Console console = Console::none;        // optional console sink
            std::optional<FileSinkConfig> file;     // optional rotating file sink
        };

        // Configure the process-wide log, replacing any sinks installed by an
        // earlier init().  Throws std::invalid_argument for a malformed
        // configuration (a file sink with an empty path) and
        // std::runtime_error if the file sink's directory cannot be created.
        static void init(const Config& config);

        // Remove all sinks and attributes installed by init(), returning to
        // the pre-init state: records go to standard error at or above the
        // pre-init floor (see set_preinit_min_severity).  Used at shutdown and
        // by tests to isolate configurations.
        static void reset();

        // Set the minimum severity for records emitted outside init() --
        // before the first init() call, or after reset() -- which the guard
        // sink writes to standard error.  The default is Severity::info; the
        // node and client raise it to warn while honoring --quiet.
        static void set_preinit_min_severity(Severity sev);

        // A handle to a single log record being composed.  Returned by the
        // per-severity accessors below; stream into it and the record is
        // flushed to all sinks when the full expression ends.  Records below
        // min_severity are discarded without being formatted.
        class Stream
        {
        public:
            template <typename T>
            Stream& operator<<(const T& value)
            {
                if (m_rec)
                    m_oss << value;
                return *this;
            }

            ~Stream();

        private:
            friend class Log;
            explicit Stream(boost::log::record&& rec);

            boost::log::record m_rec;
            std::ostringstream m_oss;
            unsigned int m_exceptions;
        };

        // Per-severity record streams, e.g.  Log::error() << "message";
        static Stream trace();
        static Stream debug();
        static Stream info();
        static Stream warn();
        static Stream error();
        static Stream fatal();

        // Per-severity string forms, e.g.  Log::error("message").  Each is
        // equivalent to streaming the string through the same-severity record
        // stream; provided as a convenience for callers that already hold the
        // full message text.
        static void trace(const std::string& message);
        static void debug(const std::string& message);
        static void info(const std::string& message);
        static void warn(const std::string& message);
        static void error(const std::string& message);
        static void fatal(const std::string& message);

        // Flush every installed sink.  Used before a fatal exit, where a buffered record would otherwise be lost.
        // Safe before init() and after reset().
        static void flush();
    };
}

#endif
