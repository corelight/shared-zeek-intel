# @TEST-EXEC: zeek %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff reporter.log

# Pass a path naming an existing regular file (one of the fixture
# .dat files) as data_dir to build_from_handle, exercising
# commit_data_dir's "exists and is not a directory" error. The fixture
# itself must survive the failed build.

@load frameworks/intel/seen
@load frameworks/intel/do_notice

module Corelight::SharedIntel;

event zeek_init()
	{
	local f = getenv("FILES");

	local info = load_intel_file(f + "/smoke-test.dat");
	print fmt("loaded=%s", info$loaded);
	if ( ! info$loaded )
		return;

	# Use the smoke-test.dat file itself as the bogus data_dir.
	print fmt("build=%s", build_from_handle(info$handle,
						f + "/smoke-test.dat"));
	}
