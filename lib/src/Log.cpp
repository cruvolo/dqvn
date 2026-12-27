// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Log.h"

#include <boost/core/null_deleter.hpp>
#include <boost/core/uncaught_exceptions.hpp>
#include <boost/log/attributes/clock.hpp>
#include <boost/log/attributes/constant.hpp>
#include <boost/log/attributes/value_extraction.hpp>
#include <boost/log/core/core.hpp>
#include <boost/log/detail/default_attribute_names.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/expressions/formatters/date_time.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_file_backend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/log/sources/severity_logger.hpp>
#include <boost/log/support/date_time.hpp>
#include <boost/make_shared.hpp>

#include "Platform.h"
#include "Util.h"

#include <atomic>
#include <filesystem>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <utility>

namespace dqvn
{

// The severity label that appears in the "[...]" prefix of each formatted
// record.  Streaming a dqvn::Severity through this operator is how the sink
// formatters below emit the level, so the labels are entirely under our
// control (Boost.Log's trivial::severity_level hardcodes "warning"; we use the
// short "warn" that matches the enumerator name).
std::ostream&
operator<<(std::ostream& os, Severity sev)
{
    switch (sev) {
    case Severity::trace: return os << "trace";
    case Severity::debug: return os << "debug";
    case Severity::info:  return os << "info";
    case Severity::warn:  return os << "warn";
    case Severity::error: return os << "error";
    case Severity::fatal: return os << "fatal";
    }
    // Unreachable: every enumerator is covered above.  Kept to satisfy
    // -Wreturn-type if a future enumerator is added.
    return os << "info";
}

namespace
{

// The single process-wide severity logger that every Log::Stream record is
// opened on.  Its severity attribute carries a dqvn::Severity under the
// standard attribute name "Severity", which the sink filters and formatters
// below read.
boost::log::sources::severity_logger<Severity>&
logger()
{
    static boost::log::sources::severity_logger<Severity> lg;
    return lg;
}

// The global "TimeStamp" attribute added by init().  reset() removes it again
// so init() can be called repeatedly; the iterator comes from
// add_global_attribute() and is only valid while the attribute exists.
boost::log::attribute_set::iterator timestamp_attr;
bool have_timestamp_attr = false;

// A formatter that writes "[severity] message", prefixed with an ISO 8601 UTC
// timestamp (fractional seconds, Z suffix) when iso_timestamps is set.
boost::log::formatter
make_formatter(bool iso_timestamps)
{
    if (iso_timestamps) {
        return boost::log::expressions::stream
            << boost::log::expressions::format_date_time<boost::posix_time::ptime>(
                   "TimeStamp", "%Y-%m-%d %H:%M:%S.%f")
            << " [" << boost::log::expressions::attr<Severity>("Severity") << "] "
            << boost::log::expressions::message;
    }
    return boost::log::expressions::stream
        << "[" << boost::log::expressions::attr<Severity>("Severity") << "] "
        << boost::log::expressions::message;
}

// The floor for records emitted outside init(): before the first init() or
// after reset(), the guard sink below writes them to standard error at or
// above this severity.  The node and client raise it to warn while honoring
// --quiet; the default of info surfaces the startup diagnostics (e.g. which
// configuration file was loaded) a fresh process emits before it can set up
// its real sinks.
std::atomic<Severity> preinit_min_severity{Severity::info};

// True while the guard sink is the active record path: before init(), after
// reset(), and after an init() that configured no console or file sink (in
// which case the guard sink is kept).  While false, configured_min_severity
// holds the min_severity init() gave its real sinks.
std::atomic<bool> guard_sink_active{true};

// The effective minimum severity for Log::is_enabled().  It mirrors what the
// currently active sink filters enforce, so a trace formatting call can skip
// its work at normal log levels without consulting Boost.Log.
std::atomic<Severity> effective_min_severity{Severity::info};

// Kept alongside effective_min_severity so init() can install its real sinks
// and switch the effective floor in one place.
std::atomic<Severity> configured_min_severity{Severity::info};

// A sink that keeps the core's sink list non-empty and gives records emitted
// outside init() a home.  With an empty sink list, Boost.Log routes records
// to a built-in default sink that prints them to standard output with
// std::printf, which would leak pre-init/post-reset records (e.g. the
// configuration messages) onto stdout even though Log.h documents logging in
// those windows as console-free.  Instead the guard writes such records to
// standard error at or above preinit_min_severity.  init() registers the real
// sinks on top of this one and then removes it, so normal operation has no
// duplicate output; reset() drops the real sinks and re-registers the guard,
// so the sink list is never empty.
boost::shared_ptr<
    boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>>
guard_sink()
{
    static boost::shared_ptr<
        boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>>
        sink = [] {
            auto s = boost::make_shared<
                boost::log::sinks::synchronous_sink<
                    boost::log::sinks::text_ostream_backend>>();
            s->locked_backend()->auto_flush(true);
            s->locked_backend()->add_stream(
                boost::shared_ptr<std::ostream>(&std::cerr, boost::null_deleter()));
            s->set_filter([](const boost::log::attribute_value_set& avs) {
                // extract returns a value_ref that converts to bool (the
                // attribute is present and holds a Severity) and dereferences
                // to the value itself.
                const auto sev = avs["Severity"].extract<Severity>();
                return sev && *sev >= preinit_min_severity.load();
            });
            // No timestamp in the pre-init window: the "TimeStamp" attribute
            // is only installed by init(), so use the plain console format.
            s->set_formatter(make_formatter(false));
            return s;
        }();
    return sink;
}

// Installs the guard sink before main() runs, so the first records a process
// emits (typically while loading configuration, before any Log::init) are
// written to standard error instead of leaking to standard output.
const struct GuardSinkInstaller
{
    GuardSinkInstaller()
    {
        boost::log::core::get()->add_sink(guard_sink());
    }
} g_guard_sink_installer;

// The file-open handler for the file sink: it gives the log file the
// owner-only mode (0600) the backend's open mode cannot express.
//
// Boost.Log's text_file_backend opens each log file itself, honoring only the
// process umask -- often 0644 in a foreground run, and 0644 on a file an older
// release created -- and its open handler is the only hook that sees the
// underlying stream.  That handler receives just the std::ostream and not the
// path, so this object remembers the backend and asks it for its current file
// name (get_current_file_name(), which is valid from the moment the handler
// runs).  It is a named class rather than a lambda so the state it captures is
// declared and its behavior is visible in the debugger.
//
// operator() is called on the sink's own thread while the sink lock is held,
// and it must not throw: an exception escaping it would propagate out of the
// logging call (Boost.Log rethrows when no sink-level exception handler is
// installed), and it must not log, since logging from inside a sink recurses.
// Hence errors are swallowed.  The handler stays installed for the backend's
// lifetime, which is the sink's, so the pointer is always valid when called.
class LogFilePermissionSetter
{
public:
    explicit LogFilePermissionSetter(
        boost::log::sinks::text_file_backend* backend)
        : backend_(backend)
    {
    }

    void operator()(boost::log::sinks::text_file_backend::stream_type&) const
    {
        // Filesystem access can throw (get_current_file_name() converts a
        // failed path conversion), so nothing may escape.
        try {
            const boost::filesystem::path current = backend_->get_current_file_name();
            dqvn::Platform::instance().make_file_private(current.string());
        } catch (...) {
            // Best effort: the log file keeps the permissions the umask gave it.
        }
    }

private:
    boost::log::sinks::text_file_backend* backend_;
};

} // namespace

Log::Stream::Stream(boost::log::record&& rec)
    : m_rec(std::move(rec))
    , m_exceptions(boost::core::uncaught_exceptions())
{
}

Log::Stream::~Stream()
{
    // Commit the record: set the composed message as the "Message" attribute
    // and push the record to the core.  The uncaught-exception check drops a
    // partial record when the streaming expression itself throws, so unwinding
    // never logs half a message.
    //
    // This is the one place every record's text passes through, so it is where
    // the text is made log-safe: values copied from the network (a peer's
    // reason string, error message, comment, callsign pattern) must not be able
    // to split or forge a log entry, drive a terminal with escape sequences, or
    // turn one record into megabytes of output.  See sanitize_log_text().
    //
    // A plain std::ostringstream is used instead of boost::log::record_ostream
    // to avoid a UBSan false positive in older Boost.Log versions: the
    // record_ostream internally downcasts a streambuf pointer through the class
    // hierarchy, which -fsanitize=undefined flags even though the cast is
    // correct.
    if (m_rec && m_exceptions == boost::core::uncaught_exceptions()) {
        const std::string msg = sanitize_log_text(m_oss.str(), kMaxMessageBytes, m_keep_line_breaks);
        m_rec.attribute_values().insert(
            boost::log::aux::default_attribute_names::message(),
            boost::log::attributes::constant<std::string>(msg).get_value());
        logger().push_record(std::move(m_rec));
    }
}

void
Log::reset()
{
    boost::log::core::get()->remove_all_sinks();
    // Bring the guard sink back: an empty sink list would re-activate the
    // default sink that prints records to stdout (see guard_sink()).
    boost::log::core::get()->add_sink(guard_sink());
    if (have_timestamp_attr) {
        boost::log::core::get()->remove_global_attribute(timestamp_attr);
        have_timestamp_attr = false;
    }
    guard_sink_active.store(true);
    effective_min_severity.store(preinit_min_severity.load());
}

void
Log::set_preinit_min_severity(Severity sev)
{
    preinit_min_severity.store(sev);
    if (guard_sink_active.load())
        effective_min_severity.store(sev);
}

bool
Log::is_enabled(Severity sev)
{
    return sev >= effective_min_severity.load(std::memory_order_relaxed);
}

void
Log::init(const Config& config)
{
    if (config.file && config.file->path.empty())
        throw std::invalid_argument("Log::init: file sink requires a non-empty path");

    reset();

    // Every record carries a UTC timestamp so logs line up with the network's
    // UTC timestamps regardless of the host timezone.
    const std::pair<boost::log::attribute_set::iterator, bool> added =
        boost::log::core::get()->add_global_attribute(
            "TimeStamp", boost::log::attributes::utc_clock());
    timestamp_attr = added.first;
    have_timestamp_attr = true;

    const Severity min_level = config.min_severity;
    configured_min_severity.store(min_level);
    bool added_sink = false;

    if (config.console != Console::none) {
        auto sink = boost::make_shared<
            boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>>();
        // Console output must appear promptly, so flush after every record.
        sink->locked_backend()->auto_flush(true);
        std::ostream& os =
            (config.console == Console::Stderr) ? std::cerr : std::cout;
        sink->locked_backend()->add_stream(
            boost::shared_ptr<std::ostream>(&os, boost::null_deleter()));
        sink->set_filter(
            boost::log::expressions::attr<Severity>("Severity") >= min_level);
        sink->set_formatter(make_formatter(config.iso_timestamps));
        boost::log::core::get()->add_sink(sink);
        added_sink = true;
    }

    if (config.file) {
        const FileSinkConfig& fc = *config.file;

        // Create the log directory (0755, so it is traversable) so the backend
        // can open the file, and so the rotation collector has a target
        // directory to scan.
        const std::filesystem::path parent =
            std::filesystem::path(fc.path).parent_path();
        if (!parent.empty()) {
            dqvn::Platform::instance().create_directories(parent.string());
        }

        // rotation_size 0 means "never rotate" in FileSinkConfig, but Boost.Log
        // uses 0 as a live threshold (the file is "full" the moment it holds a
        // byte), so an explicit 0 would rotate after every record.  Boost's own
        // convention for "no size-based rotation" is the max value, which is
        // what it defaults to when the keyword is omitted.
        const uintmax_t rotation_size =
            (fc.rotation_size == 0) ? (std::numeric_limits<uintmax_t>::max)()
                                    : fc.rotation_size;

        auto backend = boost::make_shared<
            boost::log::sinks::text_file_backend>(
            boost::log::keywords::file_name = fc.path,
            boost::log::keywords::rotation_size = rotation_size,
            boost::log::keywords::auto_flush = fc.auto_flush);
        // Boost.Log opens the file itself, with whatever mode its umask
        // allows, and gives no way to pass a mode.  Its open handler runs right
        // after each file is opened, on the sink's own thread inside the sink
        // lock, so the log file is tightened to owner-only there and stays that
        // way for every record.  The handler must not throw or log -- logging
        // from inside a sink recurses -- so the permission change is the
        // non-throwing form and a failure is swallowed rather than reported.
        backend->set_open_handler(LogFilePermissionSetter(backend.get()));
        // Append to the log file on each startup instead of overwriting.
        backend->set_open_mode(std::ios_base::app);

        if (fc.max_files > 0) {
            // The file collector scans the log directory for rotated files
            // matching the path template and deletes the oldest once more
            // than max_files exist.
            const std::string target =
                parent.empty() ? std::string(".") : parent.string();
            backend->set_file_collector(
                boost::log::sinks::file::make_collector(
                    boost::log::keywords::target = target,
                    boost::log::keywords::max_files = fc.max_files));
        }

        auto sink = boost::make_shared<
            boost::log::sinks::synchronous_sink<boost::log::sinks::text_file_backend>>(backend);
        sink->set_filter(
            boost::log::expressions::attr<Severity>("Severity") >= min_level);
        sink->set_formatter(make_formatter(config.iso_timestamps));
        boost::log::core::get()->add_sink(sink);
        added_sink = true;
    }

    // The guard sink owns the pre-init/post-reset window only.  With real
    // sinks registered, leaving it in the list would duplicate every record
    // on standard error.  When no real sink is configured (console none and
    // no file), keep the guard so the sink list never empties and records
    // keep flowing to standard error.
    if (added_sink) {
        boost::log::core::get()->remove_sink(guard_sink());
        guard_sink_active.store(false);
        effective_min_severity.store(configured_min_severity.load());
    }
}

Log::Stream
Log::trace()
{
    return Stream(logger().open_record(
        boost::log::keywords::severity = Severity::trace));
}

Log::Stream
Log::debug()
{
    return Stream(logger().open_record(
        boost::log::keywords::severity = Severity::debug));
}

Log::Stream
Log::info()
{
    return Stream(logger().open_record(
        boost::log::keywords::severity = Severity::info));
}

Log::Stream
Log::warn()
{
    return Stream(logger().open_record(
        boost::log::keywords::severity = Severity::warn));
}

Log::Stream
Log::error()
{
    return Stream(logger().open_record(
        boost::log::keywords::severity = Severity::error));
}

Log::Stream
Log::fatal()
{
    return Stream(logger().open_record(
        boost::log::keywords::severity = Severity::fatal));
}

void
Log::trace(const std::string& message)
{
    trace() << message;
}

void
Log::trace_multiline(const std::string& message)
{
    // The temporary Stream commits the record at the end of this statement,
    // after the flag is set and the message streamed in.
    Stream s = trace();
    s.keep_line_breaks() << message;
}

void
Log::debug(const std::string& message)
{
    debug() << message;
}

void
Log::info(const std::string& message)
{
    info() << message;
}

void
Log::warn(const std::string& message)
{
    warn() << message;
}

void
Log::error(const std::string& message)
{
    error() << message;
}

void
Log::fatal(const std::string& message)
{
    fatal() << message;
}

void
Log::flush()
{
    boost::log::core::get()->flush();
}

} // namespace dqvn
