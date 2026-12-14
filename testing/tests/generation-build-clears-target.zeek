# @TEST-DOC: Building into an existing directory first removes what it contains, so files the build doesn't write can't be attached as stale data.
#
# smoke-test.dat has no URL indicators, so the build never writes "url".
# @TEST-EXEC: mkdir bundle && touch bundle/url
# @TEST-EXEC: zeek $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output

event zeek_init()
	{
	local info = Corelight::SharedIntel::load_intel_file(
		getenv("FILES") + "/smoke-test.dat");
	print fmt("build: %s", Corelight::SharedIntel::build_from_handle(
		info$handle, "bundle"));
	print fmt("bundle/meta present: %s", file_size("bundle/meta") >= 0.0);
	print fmt("bundle/url present: %s", file_size("bundle/url") >= 0.0);
	}
