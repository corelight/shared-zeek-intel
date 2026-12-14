#include "config.h"
#include "Plugin.h"
#include "Util.h"

namespace zeek::plugin::Corelight_SharedIntel { Plugin plugin; }

using namespace zeek::plugin::Corelight_SharedIntel;

zeek::plugin::Configuration Plugin::Configure()
	{
	zeek::plugin::Configuration config;
	config.name = "Corelight::SharedIntel";
	config.description = "Efficient Sharing of Intel";
	config.version.major = VERSION_MAJOR;
	config.version.minor = VERSION_MINOR;
	config.version.patch = VERSION_PATCH;
	return config;
	}

void Plugin::InitPostScript()
	{
	zeek::plugin::Plugin::InitPostScript();
	corelight::ensure_intel_types();
	}
