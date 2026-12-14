# @TEST-DOC: Attaching a bundle with missing meta file fails gracefully.
#
# @TEST-EXEC: zeek $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff reporter.log

module Corelight::SharedIntel;

const dir = "/tmp/meta-missing";

event zeek_init()
	{
	local info = load_intel_file(getenv("FILES") + "/smoke-test.dat");
	build_from_handle(info$handle, dir);

	piped_exec(fmt("rm %s/meta", dir), "");

	local h = attach_intel_data(dir);
	print fmt("attach -> %s", h == NO_HANDLE ? "NO_HANDLE" : cat(h));
	}
