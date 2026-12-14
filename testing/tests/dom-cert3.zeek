# Same as dom-certs test except (1) splits intel across 3 files, (2) extra field
#
# @TEST-EXEC: zeek -Cr $TRACES/dom-cert.pcap $PACKAGE %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff intel.log

redef record Intel::Info += {
	extras: set[string] &log &default=string_set();
};

redef record Intel::MetaData += { extra: string &optional; };

redef Corelight::SharedIntel::base_dir = "/tmp/dom-cert3";

event zeek_init()
	{
	local base = getenv("FILES") + "/dom-cert-sub";

	local bases = vector(base, base, base);
	local subs = vector("1.dat", "2.dat", "3.dat");
	local files = bases + subs;

	print Corelight::SharedIntel::load_files(files);
	}

module Intel;

hook extend_match(info: Info, s: Seen, items: set[Item])
	{
	for ( item in items ) #Add extra fields here
		{
		if (item$meta?$extra)
			add info$extras[item$meta$extra];
		}

	}
