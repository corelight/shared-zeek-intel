# @TEST-DOC: A failed build leaves no partial directory, frees its intel, publishes nothing and removes no older generation.
#
# @TEST-EXEC: zeek $PACKAGE %INPUT >output 2>stderr
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: grep '^error' stderr >errors
# @TEST-EXEC: btest-diff errors

redef Corelight::SharedIntel::base_dir = "fail";

# intel_dir is internal to the module.
module Corelight::SharedIntel;

function present(path: string): bool
	{
	return file_size(path) >= 0.0;
	}

# Regular files aren't swept, so they block a build: one in place of the
# temporary directory fails it up front, one in place of the final
# directory fails it after everything has been written.
function block(path: string)
	{
	close(open(path));
	}

event zeek_init()
	{
	local source = getenv("FILES") + "/smoke-test.dat";

	print fmt("load 1: %s", load_file(source));

	# A failed build doesn't use up its number, so each blocker goes away
	# before the next load.
	block("fail-2.tmp");
	print fmt("load 2 (blocked tmp dir): %s", load_file(source));
	unlink("fail-2.tmp");

	block("fail-2");
	print fmt("load 3 (blocked final dir): %s", load_file(source));
	print fmt("fail-2.tmp present: %s", present("fail-2.tmp"));
	unlink("fail-2");

	print fmt("published: %s", intel_dir);
	print fmt("fail-1 present: %s", present("fail-1/meta"));

	# The next successful loads take numbers 2 and 3. Generation 1 stays
	# while it's the previous one.
	print fmt("load 4: %s, published: %s", load_file(source), intel_dir);
	print fmt("fail-1 present: %s", present("fail-1/meta"));
	print fmt("load 5: %s, published: %s", load_file(source), intel_dir);
	print fmt("fail-1 present: %s, fail-2 present: %s",
		  present("fail-1/meta"), present("fail-2/meta"));

	# The failed build has to free the handle, so freeing it again reports
	# an invalid handle (see errors).
	local info = load_intel_file(source);
	block("direct.tmp");
	print fmt("direct build: %s", build_from_handle(info$handle, "direct"));
	free_intel_file(info$handle);
	}
