# @TEST-DOC: Verify reading of enum-typed meta fields (meta.if_in)
#
# @TEST-EXEC: zeek -Cr $TRACES/nmap_scan_many.pcap $PACKAGE %INPUT
# Note: Intel is matched for established connections only, so the baseline refers to 10 distinct connections.
# @TEST-EXEC: btest-diff notice.log

redef Corelight::SharedIntel::base_dir = "/tmp/if-in";

event zeek_init()
	{
	local source = getenv("FILES") + "/if-in.dat";
	print Corelight::SharedIntel::load_file(source);
	}
