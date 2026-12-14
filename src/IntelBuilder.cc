#include "IntelBuilder.h"

#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include <zeek/IPAddr.h>

#include "IntelFile.h"
#include "SharedHash/SharedHashSet.h"
#include "SharedHash/SharedSubnetTrie.h"
#include "Util.h"

using namespace zeek;

namespace corelight {

// Used to accumulate addresses for creating hash sets. Values are
// the per-key chain_head, written into the published .aux file.
struct PendingAddrs
	{
	std::vector<uint32_t> v4;
	std::vector<uint32_t> v4_values;
	std::vector<shared_hash::IPv6Key> v6;
	std::vector<uint32_t> v6_values;
	};

// Used to accumulate CIDR subnets for creating tries.
struct PendingSubnet
	{
	shared_hash::IPv4SubnetKey prefix_v4 = {};
	shared_hash::IPv6SubnetKey prefix_v6 = {};
	uint32_t length = 0;
	uint32_t value = 0;
	bool is_v4 = false;
	};

struct PendingSubnets
	{
	std::vector<PendingSubnet> entries;
	};

// Convert an Intel item's indicator string into an IPAddr and append
// to the appropriate v4 or v6 pending vector. Raises on parse failure.
void add_addr(const std::string& indicator, uint32_t value,
	      PendingAddrs& out)
	{
	IPAddr a(indicator);

	const uint32_t* bytes;
	int n = a.GetBytes(&bytes);

	if ( n == 1 )
		{
		out.v4.push_back(bytes[0]);
		out.v4_values.push_back(value);
		}
	else
		{
		shared_hash::IPv6Key k;
		k.hi = (uint64_t(bytes[0]) << 32) | bytes[1];
		k.lo = (uint64_t(bytes[2]) << 32) | bytes[3];
		out.v6.push_back(k);
		out.v6_values.push_back(value);
		}
	}

void publish_addr(const PendingAddrs& p, const std::string& base)
	{
	if ( ! p.v4.empty() )
		{
		shared_hash::IPv4HashSetBuilder b(base + ".v4");
		for ( size_t i = 0; i < p.v4.size(); ++i )
			b.Insert(p.v4[i], p.v4_values[i]);
		b.Publish();
		}

	if ( ! p.v6.empty() )
		{
		shared_hash::IPv6HashSetBuilder b(base + ".v6");
		for ( size_t i = 0; i < p.v6.size(); ++i )
			b.Insert(p.v6[i], p.v6_values[i]);
		b.Publish();
		}
	}

// Parse a CIDR string like "1.2.3.0/24" or "2001:db8::/32" into a
// PendingSubnet, appending it to `out`. Throws on parse failure.
void add_subnet(const std::string& cidr, uint32_t value, PendingSubnets& out)
	{
	auto slash = cidr.find('/');
	if ( slash == std::string::npos )
		throw std::runtime_error("subnet missing '/': " + cidr);

	IPAddr a(cidr.substr(0, slash));
	uint32_t length = uint32_t(std::stoul(cidr.substr(slash + 1)));

	const uint32_t* bytes;
	int n = a.GetBytes(&bytes);

	PendingSubnet s;
	s.length = length;
	s.value = value;

	// GetBytes returns raw network-order bytes via uint32_t*. Copy
	// them out as bytes so the trie's bit-indexing is endian-safe.
	if ( n == 1 )
		{
		s.is_v4 = true;
		memcpy(s.prefix_v4.bytes, bytes, 4);
		}
	else
		{
		s.is_v4 = false;
		memcpy(s.prefix_v6.bytes, bytes, 16);
		}

	out.entries.push_back(s);
	}

void publish_subnets(const PendingSubnets& p, const std::string& base)
	{
	bool any_v4 = false, any_v6 = false;
	for ( const auto& s : p.entries )
		(s.is_v4 ? any_v4 : any_v6) = true;

	if ( any_v4 )
		{
		shared_hash::IPv4SubnetTrieBuilder b(base + ".v4");
		for ( const auto& s : p.entries )
			if ( s.is_v4 )
				b.Insert(s.prefix_v4, s.length, s.value);
		b.Publish();
		}

	if ( any_v6 )
		{
		shared_hash::IPv6SubnetTrieBuilder b(base + ".v6");
		for ( const auto& s : p.entries )
			if ( ! s.is_v4 )
				b.Insert(s.prefix_v6, s.length, s.value);
		b.Publish();
		}
	}

// Same for strings.
struct PendingStrings
	{
	std::vector<std::string> keys;
	std::vector<uint32_t> values;
	};

void publish_strings(const PendingStrings& p, const std::string& path)
	{
	shared_hash::StringHashSetBuilder b(path);
	for ( size_t i = 0; i < p.keys.size(); ++i )
		b.Insert(p.keys[i].c_str(), p.values[i]);
	b.Publish();
	}

// Route one (indicator, Intel::Type enum integer) pair into the
// appropriate bucket, carrying the chain_head alongside. Unknown
// types are silently skipped.
void bucket_indicator(const std::string& indicator, zeek_int_t itype,
		      uint32_t chain_head, PendingAddrs& addrs,
		      PendingSubnets& subnets,
		      std::map<zeek_int_t, PendingStrings>& strings)
	{
	if ( itype == intel_addr_type )
		add_addr(indicator, chain_head, addrs);

	else if ( itype == intel_subnet_type )
		add_subnet(indicator, chain_head, subnets);

	else if ( string_type_info.count(itype) )
		{
		auto& s = strings[itype];
		s.keys.push_back(indicator);
		s.values.push_back(chain_head);
		}

	// else: unknown Intel::Type, silent skip
	}

// Common tail: write per-type shared-hash files.
void publish_buckets(const PendingAddrs& addrs,
		     const PendingSubnets& subnets,
		     const std::map<zeek_int_t, PendingStrings>& strings,
		     const std::string& data_dir)
	{
	if ( ! addrs.v4.empty() || ! addrs.v6.empty() )
		publish_addr(addrs, data_dir + "/addr");

	if ( ! subnets.entries.empty() )
		publish_subnets(subnets, data_dir + "/subnet");

	for ( const auto& [itype, p] : strings )
		{
		if ( p.keys.empty() )
			continue;

		auto it = string_type_info.find(itype);
		if ( it == string_type_info.end() )
			continue;

		publish_strings(p, data_dir + "/" + it->second.filename);
		}
	}

// Write all regions for handle into tmp_dir. Returns false (with a
// reporter error) or throws on failure.
static bool build_into(uint64_t handle, const std::string& tmp_dir)
	{
	ensure_empty_dir(tmp_dir);

	// Register for cleanup as soon as we may have created the directory,
	// so a failure that discard_data_dir can't undo doesn't leave it
	// behind.
	register_data_dir_for_cleanup(tmp_dir);

	// Publish the meta region first so each indicator's chain_head
	// (an offset into that region) is known before for_each_indicator
	// hands it to bucket_indicator.
	if ( ! publish_meta_region(handle, tmp_dir) )
		return false;

	PendingAddrs addrs;
	PendingSubnets subnets;
	std::map<zeek_int_t, PendingStrings> strings;

	bool ok = for_each_indicator(handle,
		[&](const std::string& indicator, zeek_int_t itype,
		    uint32_t chain_head)
			{
			bucket_indicator(indicator, itype, chain_head,
					 addrs, subnets, strings);
			});

	if ( ! ok )
		return false;

	publish_buckets(addrs, subnets, strings, tmp_dir);
	return true;
	}

bool build_from_handle(uint64_t handle, const std::string& data_dir)
	{
	// Build under a temporary name and rename once complete, so a
	// directory carrying data_dir's name is never partial.
	auto tmp_dir = data_dir + ".tmp";
	bool ok;

	try
		{
		ok = build_into(handle, tmp_dir);
		if ( ok )
			commit_data_dir(tmp_dir, data_dir);
		}
	catch ( ... )
		{
		discard_data_dir(tmp_dir);
		discard_intel_file(handle);
		throw;
		}

	if ( ! ok )
		discard_data_dir(tmp_dir);

	// Built or not, the IntelGroup's (potentially large) staging
	// buffers are no longer needed. The handle may already be invalid
	// if that is why the build failed.
	discard_intel_file(handle);

	return ok;
	}

}   // namespace corelight
