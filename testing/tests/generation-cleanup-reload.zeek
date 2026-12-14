# @TEST-DOC: After repeated reloads in a running process, only the newest and the previous intel generation remain on disk.
#
# @TEST-EXEC: zeek $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output

redef Corelight::SharedIntel::base_dir = "reload-gen";

event zeek_init()
	{
	local source = getenv("FILES") + "/smoke-test.dat";

	Corelight::SharedIntel::load_file(source);
	Corelight::SharedIntel::load_file(source);
	Corelight::SharedIntel::load_file(source);
	Corelight::SharedIntel::load_file(source);
	Corelight::SharedIntel::load_file(source);

	# Inspect in-process: the exit-time cleanup removes every generation,
	# and system() would only background a shell command that races it.
	# file_size() is -1 for a missing file.
	for ( _, gen in vector(1, 2, 3, 4, 5) )
		print fmt("generation %d present: %s", gen,
			  file_size(fmt("reload-gen-%d/meta", gen)) > 0.0);
	}
