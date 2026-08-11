// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include <iostream>

#include <Log.h>

using dqvn::Log;

int
main()
{
	::std::cout << "Placeholder." << ::std::endl;

    Log::Config config;
    config.min_severity = dqvn::Severity::debug;
    config.console = Log::Console::Stdout;
    Log::init(config);

    Log::info() << "node listening";
    Log::warn() << "peer not reachable";

	return 0;
}
