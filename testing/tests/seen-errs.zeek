# Tests reporter logging of errors.
#
# @TEST-EXEC: zeek $PACKAGE %INPUT
# @TEST-EXEC: sed 's/, lines* [0-9-]*$//' <reporter.log >tmp && mv tmp reporter.log
# @TEST-EXEC: btest-diff reporter.log

redef Corelight::SharedIntel::base_dir = "/tmp/seen-errs";

event zeek_init()
	{
	local source = getenv("FILES") + "/scan-errs.dat";
	Corelight::SharedIntel::load_file(source);
	}
