# Tests clusterized functionality when reading a PCAP.
#
# @TEST-REQUIRES: ${HAVE_REPLAY}
# @TEST-SERIALIZE: clusterized
# @TEST-EXEC: zeek -CD -j $PACKAGE %INPUT
# @TEST-EXEC: zeek-cut id.orig_h id.resp_h <logger/intel.log | sort -u >tuples
#
# @TEST-EXEC: btest-diff manager/stdout
# @TEST-EXEC: btest-diff tuples

@load pcap-cluster/extended-sync

redef Cluster::num_workers = 4;
redef Cluster::num_proxies = 2;

redef Cluster::pcap_files = vector("${TRACES}/nmap_scan_many.pcap");

# We sometimes get a race condition closing out the logs, this makes
# it unlikely to occur.
redef Cluster::shutdown_delay = 1 sec;

redef Cluster::lb_config =
	Cluster::ShmLbConfig($block_size = 4096*16, $lockstep = 1 sec,
				$max_gap = 1 sec);

redef Corelight::SharedIntel::base_dir = "/tmp/intel-cluster2";

event zeek_init()
	{
	if ( Cluster::local_node_type() == Cluster::MANAGER )
		{
		local source = getenv("FILES") + "/scan-test.dat";
		print Corelight::SharedIntel::load_file(source);
		}
	}

event redo()
	{
	local source = getenv("FILES") + "/scan-test2.dat";
	print Corelight::SharedIntel::load_file(source);
	}

event new_connection(c: connection)
	{
	local id = c$id;
	if ( id$orig_p == 52447/tcp && id$resp_h == 172.16.0.92 )
		Cluster::publish(Cluster::manager_topic, redo);
	}
