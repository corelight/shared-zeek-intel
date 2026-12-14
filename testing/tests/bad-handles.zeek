# @TEST-EXEC: zeek %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff reporter.log

# Exercise every BiF that takes a handle when the handle is invalid.

@load frameworks/intel/seen
@load frameworks/intel/do_notice

module Corelight::SharedIntel;

event zeek_init()
	{
	# Cold-start lookups: first shared-intel calls, before any
	# bundle has been loaded or attached.
	print fmt("cold lookup_addr(99) -> %s", lookup_addr(99, 1.2.3.4));
	print fmt("cold lookup_indicator(99) -> %s",
		  lookup_indicator(99, "x", Intel::DOMAIN));

	# load_intel_file handles: 99 was never returned. (build_from_handle
	# and free_intel_file both consult g_groups.)
	print fmt("build_from_handle(99) -> %s",
		  build_from_handle(99, "/tmp/bad-handles-out"));
	free_intel_file(99);

	# Bundle handles: 99 was never attached.
	print fmt("lookup_addr(99) -> %s", lookup_addr(99, 1.2.3.4));
	print fmt("lookup_indicator(99) -> %s",
		  lookup_indicator(99, "x", Intel::DOMAIN));
	}
