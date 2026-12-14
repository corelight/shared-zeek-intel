# @TEST-DOC: Removing a generation whose directory doesn't exist counts as removed: remove_generation returns T and emits no warning.
#
# @TEST-EXEC: zeek $PACKAGE %INPUT >output 2>stderr
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff stderr

event zeek_init()
	{
	print fmt("remove missing generation: %s",
		  Corelight::SharedIntel::remove_generation("gen", 7));
	}
