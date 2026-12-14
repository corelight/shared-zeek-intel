# @TEST-DOC: The first load removes generations left behind by an earlier process. Entries that only resemble generations survive.
#
# Leftovers from a run that didn't exit cleanly. sweep-1/url stands in for
# a stale indicator file the new generation 1 doesn't write.
# sweep-4.tmp is a build that was interrupted before its rename.
# @TEST-EXEC: mkdir sweep-1 sweep-2 sweep-17 sweep-4.tmp && touch sweep-1/url sweep-2/meta sweep-17/meta sweep-4.tmp/meta
# Not generations: wrong suffix, or not a directory.
# @TEST-EXEC: mkdir sweep-foo sweep-3x sweep-foo.tmp && touch sweep-foo/keep sweep-3x/keep sweep-foo.tmp/keep sweep-5
# @TEST-EXEC: zeek $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output

redef Corelight::SharedIntel::base_dir = "sweep";

function present(path: string): bool
	{
	return file_size(path) >= 0.0;
	}

event zeek_init()
	{
	Corelight::SharedIntel::load_file(getenv("FILES") + "/smoke-test.dat");

	# Inspect in-process: the exit-time cleanup removes our generations.
	print fmt("sweep-1 is the new generation: %s", present("sweep-1/meta"));
	print fmt("sweep-1/url present: %s", present("sweep-1/url"));
	print fmt("sweep-2 present: %s", present("sweep-2"));
	print fmt("sweep-17 present: %s", present("sweep-17"));
	print fmt("sweep-4.tmp present: %s", present("sweep-4.tmp"));
	print fmt("sweep-foo present: %s", present("sweep-foo/keep"));
	print fmt("sweep-3x present: %s", present("sweep-3x/keep"));
	print fmt("sweep-foo.tmp present: %s", present("sweep-foo.tmp/keep"));
	print fmt("sweep-5 present: %s", present("sweep-5"));
	}
