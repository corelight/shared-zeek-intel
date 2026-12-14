# @TEST-EXEC: zeek %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: test ! -e /tmp/smoke-pipeline

# End-to-end smoke test: write side (load_intel_file +
# build_from_handle) followed by read side (attach_intel_data +
# lookup_addr / lookup_indicator) within a single process.

@load frameworks/intel/seen
@load frameworks/intel/do_notice

module Intel;

export {
	redef enum Intel::Type += { Intel::MYINTEL };
}

redef record Intel::MetaData += { confidence: double &optional; };

module Corelight::SharedIntel;

const dir = "/tmp/smoke-pipeline";

event zeek_init()
	{
	# Writer side: parse the intel file and publish all the regions.
	local info = load_intel_file(getenv("FILES") + "/smoke-test.dat");
	if ( ! info$loaded )
		{
		print "load_intel_file failed";
		return;
		}

	print fmt("loaded: nrow=%d ntrunc=%d num_expected=%d num_missing=%d",
		  info$nrow, info$ntrunc, info$num_expected_fields,
		  info$num_missing_fields);

	# print_intel_errors must run before build_from_handle, which
	# frees the IntelGroup that holds the per-row errors.
	print_intel_errors(info$handle);

	build_from_handle(info$handle, dir);

	# Reader side: attach to the freshly-published bundle.
	local h = attach_intel_data(dir);
	print fmt("attach handle = %d", h);

	# Hits.
	local hit_addr = 172.16.1.14;
	print fmt("lookup of %s -> %s", hit_addr, lookup_addr(h, hit_addr));

	hit_addr = 172.16.0.92;
	print fmt("lookup of %s -> %s", hit_addr, lookup_addr(h, hit_addr));

	hit_addr = [172::16:0:92];
	print fmt("lookup of %s -> %s", hit_addr, lookup_addr(h, hit_addr));

	hit_addr = 1.2.3.4;
	print fmt("lookup of %s -> %s", hit_addr, lookup_addr(h, hit_addr));

	hit_addr = [1:2:3::4];
	print fmt("lookup of %s -> %s", hit_addr, lookup_addr(h, hit_addr));

	# Subnet hits: 10.0.0.0/8 covers 10.1.2.3 and 10.255.255.255.
	hit_addr = 10.1.2.3;
	print fmt("subnet of %s -> %s", hit_addr, lookup_subnet(h, hit_addr));

	hit_addr = 10.255.255.255;
	print fmt("subnet of %s -> %s", hit_addr, lookup_subnet(h, hit_addr));

	# IPv6 subnet hit: 2001:db8::/32 covers 2001:db8::1.
	hit_addr = [2001:db8::1];
	print fmt("subnet of %s -> %s", hit_addr, lookup_subnet(h, hit_addr));

	# Subnet misses.
	hit_addr = 8.8.8.8;
	print fmt("subnet of %s -> %s", hit_addr, lookup_subnet(h, hit_addr));

	hit_addr = [2001:db7::1];
	print fmt("subnet of %s -> %s", hit_addr, lookup_subnet(h, hit_addr));

	local d = "foo.bar";
	print fmt("lookup of %s -> %s", d, lookup_indicator(h, d, Intel::DOMAIN));

	d = "bar.bletch";
	print fmt("lookup of %s -> %s", d, lookup_indicator(h, d, Intel::MYINTEL));

	d = "bar.bletch2";
	print fmt("lookup of %s -> %s", d, lookup_indicator(h, d, Intel::MYINTEL));

	d = "bletch.baz";
	print fmt("lookup of %s -> %s", d, lookup_indicator(h, d, Intel::MYINTEL));
	}
