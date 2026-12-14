# @TEST-DOC: An IP triggers both an ADDR and a SUBNET match (longest prefix only).
#
# @TEST-EXEC: zeek $PACKAGE %INPUT | sort >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff intel.log

redef Corelight::SharedIntel::base_dir = "/tmp/addr-and-subnet";

event zeek_init()
	{
	local source = getenv("FILES") + "/addr-and-subnet.dat";
	Corelight::SharedIntel::load_file(source);
	Intel::seen([$host=10.1.2.3, $where=Intel::IN_ANYWHERE]);
	}

event Intel::match(s: Intel::Seen, items: set[Intel::Item])
	{
	for ( it in items )
		print fmt("%s %s %s", it$indicator, it$indicator_type, it$meta$source);
	}
