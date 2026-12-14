# Tests clusterized functionality when reading a PCAP.
#
# @TEST-REQUIRES: ${HAVE_REPLAY}
# @TEST-SERIALIZE: clusterized
# @TEST-EXEC: zeek -CD -j $PACKAGE %INPUT
# @TEST-EXEC: grep -v '^#' logger/intel.log | sort -k2 >intel.log
#
# @TEST-EXEC: btest-diff manager/stdout
# @TEST-EXEC: btest-diff intel.log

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

redef Corelight::SharedIntel::base_dir = "/tmp/intel-cluster";

event zeek_init()
	{
	if ( Cluster::local_node_type() == Cluster::MANAGER )
		{
		local source = getenv("FILES") + "/scan-test.dat";
		print Corelight::SharedIntel::load_file(source);
		}
	}
