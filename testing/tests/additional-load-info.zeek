# @TEST-EXEC: zeek %INPUT >output
# @TEST-EXEC: btest-diff output

# Confirm load_additional_file overwrites the caller-supplied
# IntelFileInfo to describe the most recent call.

@load frameworks/intel/seen
@load frameworks/intel/do_notice

redef record Intel::MetaData += { extra: string &optional; };

module Corelight::SharedIntel;

function show(label: string, info: IntelFileInfo)
	{
	print fmt("%s: loaded=%s nrow=%d ntrunc=%d num_expected=%d fields=%s",
		  label, info$loaded, info$nrow, info$ntrunc,
		  info$num_expected_fields, info$fields);
	}

event zeek_init()
	{
	local base = getenv("FILES") + "/dom-cert-sub";
	local info = load_intel_file(base + "1.dat");
	show("sub1", info);

	local ok = load_additional_file(info$handle, base + "2.dat", info);
	print fmt("sub2 ok=%s", ok);
	show("sub2", info);

	ok = load_additional_file(info$handle, base + "3.dat", info);
	print fmt("sub3 ok=%s", ok);
	show("sub3", info);

	# Failure path: bad path must leave info untouched and return F.
	ok = load_additional_file(info$handle, base + "-no-such-file", info);
	print fmt("missing ok=%s", ok);
	show("after-missing", info);
	}
