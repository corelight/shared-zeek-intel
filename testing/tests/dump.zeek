# @TEST-EXEC: zeek %INPUT | sort >output
# @TEST-EXEC: btest-diff output

export {
	redef enum Intel::Type += { Intel::MYINTEL };
}

module Corelight::SharedIntel;

const dir = "/tmp/dump-test";

event zeek_init()
	{
	local info = load_intel_file(getenv("FILES") + "/dump-test.dat");
	build_from_handle(info$handle, dir);

	local h = attach_intel_data(dir);

	for ( _, a in fetch_addrs(h) )
		for ( item in lookup_addr(h, a) )
			print fmt("Address %s: %s", a, item);

	for ( _, s in fetch_subnets(h) )
		for ( item in lookup_subnet(h, subnet_to_addr(s)) )
			print fmt("Subnet %s: %s", s, item);

	for ( it_name in enum_names(Intel::Type) )
		{
		local it = lookup_ID(it_name);
		for ( _, ind in fetch_strings(h, it) )
			for ( item in lookup_indicator(h, ind, it) )
				print fmt("String %s (%s): %s", ind, it, item);
		}
	}
