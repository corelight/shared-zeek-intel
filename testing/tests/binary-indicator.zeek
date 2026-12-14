# @TEST-DOC: Indicator probes containing an embedded NUL silently miss, with no reporter errors.
#
# @TEST-EXEC: zeek %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: test ! -e reporter.log

# Regression test for RES-5880: lookup_indicator used to call
# String::CheckString() on the probe, which emitted a reporter error
# for every binary indicator (DNS labels, TLS session IDs, SMB
# filenames, etc.). The shared hash-set arena stores NUL-terminated
# keys, so a probe with an embedded NUL cannot match anything that was
# ingested -- the BiF must short-circuit to empty without touching
# reporter.log and without a strcmp-based prefix match.

module Corelight::SharedIntel;

const dir = "/tmp/binary-indicator";

event zeek_init()
	{
	local info = load_intel_file(getenv("FILES") + "/binary-indicator.dat");
	build_from_handle(info$handle, dir);
	local h = attach_intel_data(dir);

	# Sanity: the bundle is live.
	local good = "foo.bar";
	print fmt("hit       |items|=%d",
		  |lookup_indicator(h, good, Intel::DOMAIN)|);

	# Internal NUL -> must miss.
	local embedded = "foo\x00.bar";
	print fmt("embedded  |items|=%d",
		  |lookup_indicator(h, embedded, Intel::DOMAIN)|);

	# Prefix-match regression check: without the guard, strcmp against
	# the arena would match the "foo.bar" stored key and spuriously hit.
	local trailing = "foo.bar\x00trailing";
	print fmt("trailing  |items|=%d",
		  |lookup_indicator(h, trailing, Intel::DOMAIN)|);
	}
