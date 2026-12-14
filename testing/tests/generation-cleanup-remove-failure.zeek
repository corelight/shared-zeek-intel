# @TEST-DOC: When a generation directory can't be removed, remove_generation returns F and emits a warning naming the path and reason.
#
# Root ignores the missing write permission, so the removal would succeed.
# @TEST-REQUIRES: test "$(id -u)" != 0
#
# A directory without write permission doesn't allow unlinking its files.
# @TEST-EXEC: mkdir gen-8 && touch gen-8/meta && chmod a-w gen-8
# @TEST-EXEC: zeek $PACKAGE %INPUT >output 2>stderr
# Restore permissions so btest can clean up the test directory.
# @TEST-EXEC: chmod u+w gen-8
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff stderr

event zeek_init()
	{
	print fmt("remove undeletable generation: %s",
		  Corelight::SharedIntel::remove_generation("gen", 8));
	print fmt("generation still present: %s",
		  file_size("gen-8/meta") >= 0.0);
	}
