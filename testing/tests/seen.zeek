# @TEST-EXEC: zeek -Cr $TRACES/nmap_scan_many.pcap $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff intel.log

redef Corelight::SharedIntel::base_dir = "/tmp/seen";

event zeek_init()
	{
	local source = getenv("FILES") + "/scan-test.dat";
	print Corelight::SharedIntel::load_file(source);
	}
