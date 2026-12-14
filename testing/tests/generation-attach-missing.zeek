# @TEST-DOC: An attach request for a missing generation fails with one error, and the node keeps matching against the generation it has attached.
#
# @TEST-EXEC: zeek $PACKAGE %INPUT >output 2>stderr
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: grep '^error' stderr >errors
# @TEST-EXEC: btest-diff errors

redef Corelight::SharedIntel::base_dir = "attach";

# load_shared_intel is internal to the module.
module Corelight::SharedIntel;

global check: event();

event zeek_init()
	{
	Corelight::SharedIntel::load_file(getenv("FILES") + "/smoke-test.dat");

	# A stale request, e.g. for a generation already removed by the
	# manager. Events run in order, so check sees its effect.
	event load_shared_intel("attach-gone");
	event check();
	}

event check()
	{
	Intel::seen(Intel::Seen($host=172.16.1.14, $where=Intel::IN_ANYWHERE));
	Intel::seen(Intel::Seen($host=172.16.1.14, $where=Intel::IN_ANYWHERE));
	}

event Intel::match(s: Intel::Seen, items: set[Intel::Item])
	{
	print fmt("match: %s, %d item(s)", s$host, |items|);
	}
