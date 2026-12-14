# @TEST-EXEC: zeek %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff reporter.log

# Attach to a directory containing a corrupt addr.v4 file
# (testing/Files/bad-bundle/). The bundle constructor will throw on
# the magic check; the BiF reports and returns NO_HANDLE.

@load frameworks/intel/seen
@load frameworks/intel/do_notice

module Corelight::SharedIntel;

event zeek_init()
	{
	local h = attach_intel_data(getenv("FILES") + "/errors/bad-bundle");
	print fmt("attach -> %s", h == NO_HANDLE ? "NO_HANDLE" : cat(h));
	}
