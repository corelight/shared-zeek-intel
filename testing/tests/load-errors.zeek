# @TEST-EXEC: zeek %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff reporter.log

# Exercise the script-tickleable failure paths inside load_intel_file.
# Per-fixture files live under testing/Files/load-*.dat .

@load frameworks/intel/seen
@load frameworks/intel/do_notice

module Corelight::SharedIntel;

const dir = "/tmp/load-errors";

function try_load(label: string, fixture: string)
	{
	local info = load_intel_file(getenv("FILES") + "/errors/" + fixture);
	print fmt("%s: loaded=%s nrow=%d ntrunc=%d", label, info$loaded,
		  info$nrow, info$ntrunc);
	}

event zeek_init()
	{
	try_load("missing", "no-such-file");
	try_load("empty", "load-empty.dat");
	try_load("no_hdr", "load-no-fields-header.dat");
	try_load("short_hdr", "load-short-fields-header.dat");
	try_load("bad_meta", "load-bad-meta-column.dat");
	try_load("minimal", "load-minimal.dat");
	try_load("drop_col", "load-drop-col.dat");
	}
