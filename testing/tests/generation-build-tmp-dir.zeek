# @TEST-DOC: A build writes into "<dir>.tmp" and renames it to "<dir>" only once complete, so a failed build never leaves a directory under its final name.
#
# @TEST-EXEC: zeek $PACKAGE %INPUT >output 2>stderr
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff stderr

function present(path: string): bool
	{
	return file_size(path) >= 0.0;
	}

event zeek_init()
	{
	local info = Corelight::SharedIntel::load_intel_file(
		getenv("FILES") + "/smoke-test.dat");

	print fmt("first build: %s", Corelight::SharedIntel::build_from_handle(
		info$handle, "first"));
	print fmt("first present: %s", present("first/meta"));
	print fmt("first.tmp present: %s", present("first.tmp"));

	# The first build freed the handle, so this one fails partway.
	print fmt("second build: %s", Corelight::SharedIntel::build_from_handle(
		info$handle, "second"));
	print fmt("second present: %s", present("second"));
	}
