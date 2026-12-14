# @TEST-EXEC: zeek -Cr $TRACES/dom-cert.pcap $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff intel.log

redef Corelight::SharedIntel::base_dir = "/tmp/dom-cert";

event zeek_init()
	{
	local source = getenv("FILES") + "/dom-cert.dat";
	print Corelight::SharedIntel::load_file(source);
	}
