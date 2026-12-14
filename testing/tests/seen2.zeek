# Tests switching mid-stream to another Intel file.
#
# @TEST-EXEC: zeek -Cr $TRACES/nmap_scan_many.pcap $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff intel.log

redef Corelight::SharedIntel::base_dir = "/tmp/seen2";

event zeek_init()
	{
	local source = getenv("FILES") + "/scan-test.dat";
	print Corelight::SharedIntel::load_file(source);
	}

event new_connection(c: connection)
	{
	local id = c$id;
	if ( id$orig_p == 52447/tcp && id$resp_h == 172.16.0.9 )
		{
		local source = getenv("FILES") + "/scan-test2.dat";
		print Corelight::SharedIntel::load_file(source);
		}
	}
