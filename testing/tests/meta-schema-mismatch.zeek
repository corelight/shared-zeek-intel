# A bundle records, per metadata column, the Intel::MetaData FieldOffset the
# writer chose. Those offsets only mean anything for the record type the
# writer had, so a process whose Intel::MetaData is smaller -- because the
# writer extended it via "redef record Intel::MetaData += { ... }" -- must
# not use them. Before this was checked, attaching such a bundle and looking
# anything up read past the end of the record type and segfaulted.
#
# writer.zeek extends Intel::MetaData with an extra field and builds a
# bundle; this script does not extend it, and attaches that bundle. The
# attach has to fail with a reporter error rather than crash.
#
# @TEST-EXEC: zeek writer.zeek >writer.out 2>&1
# @TEST-EXEC: btest-diff writer.out
# @TEST-EXEC: zeek %INPUT >output 2>stderr
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff stderr

@TEST-START-FILE writer.zeek
redef record Intel::MetaData += { extra: string &optional; };

event zeek_init()
	{
	local f = getenv("FILES") + "/dom-cert-sub3.dat";
	local info = Corelight::SharedIntel::load_intel_file(f);
	print fmt("writer: loaded=%s expected_fields=%d", info$loaded,
	          info$num_expected_fields);

	# Build into a test-local directory so concurrent tests cannot
	# collide, then copy it aside: build_from_handle registers the
	# directory for removal when this process exits.
	Corelight::SharedIntel::build_from_handle(info$handle, "bundle");
	print fmt("writer: copy started=%s", piped_exec("cp -a bundle keep", ""));
	}
@TEST-END-FILE

# Deliberately does NOT extend Intel::MetaData, unlike writer.zeek.

event zeek_init()
	{
	local h = Corelight::SharedIntel::attach_intel_data("keep");
	print fmt("reader: attach returned handle=%s",
		  h == Corelight::SharedIntel::NO_HANDLE ? "NO_HANDLE" : cat(h));

	local md = Corelight::SharedIntel::lookup_indicator(
		h, "2c322ae2b7fe91391345e070b63668978bb1c9da", Intel::CERT_HASH);
	print fmt("reader: lookup returned %d records", |md|);
	}
