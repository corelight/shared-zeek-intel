// IntelBundle.h
//
// Read-only collection of all the shared regions associated with one
// loaded intel file. Constructed from a single directory; opens every
// per-Intel::Type set+aux pair that exists in that directory plus the
// shared metadata region. Subsequent lookups touch only the mmap'd
// regions and the cached Intel::MetaData wiring -- no file I/O.

#pragma once

#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <zeek/IPAddr.h>
#include <zeek/Type.h>
#include <zeek/Val.h>

#include "SharedHash/SharedHashTable.h"
#include "SharedHash/SharedMetaRegion.h"
#include "SharedHash/SharedSubnetTrie.h"

namespace corelight {

class IntelBundle
	{
public:
	// Open every region present under data_dir. Quietly accepts a
	// directory with no set files (all lookups return nullptr in
	// that case). Throws std::runtime_error on a mid-open failure
	// (e.g., a set file present without its .aux sibling).
	explicit IntelBundle(const std::string& data_dir);

	// Look up an IP address. Returns a set[Intel::Item] with the
	// matched address as indicator, or the empty set on miss.
	// The set models inherently distinct matches, mirroring the
	// Intel::match contract.
	zeek::TableValPtr Lookup(const zeek::IPAddr& a) const;

	// Look up an IP address against the loaded Intel::SUBNET
	// prefixes (longest-match wins). Returns a set[Intel::Item]
	// with the matched subnet as indicator, or the empty
	// set on miss. The set models inherently distinct matches,
	// mirroring the Intel::match contract.
	zeek::TableValPtr LookupSubnet(const zeek::IPAddr& a) const;

	// Look up an indicator string under a given Intel::Type. Returns
	// a set[Intel::Item] with the matched indicator, or the
	// empty set on miss. The set models inherently distinct
	// matches, mirroring the Intel::match contract.
	//
	// An indicator containing an embedded NUL short-circuits to the
	// empty set: the shared hash-set arena stores NUL-terminated
	// keys, so a probe with an internal NUL cannot match anything
	// that was ingested.
	zeek::TableValPtr Lookup(std::string_view indicator,
				 zeek_int_t type_idx) const;

	// Fetch every Intel::ADDR key in the bundle (v4 and v6 combined)
	// as a vector of addr.
	zeek::VectorValPtr FetchAddrs() const;

	// Fetch every Intel::SUBNET prefix in the bundle (v4 and v6
	// combined) as a vector of subnet.
	zeek::VectorValPtr FetchSubnets() const;

	// Fetch every string-typed indicator under the given Intel::Type
	// as a vector of string. Returns an empty vector if no table for
	// that type is present.
	zeek::VectorValPtr FetchStrings(zeek_int_t type_idx) const;

private:
	std::unique_ptr<shared_hash::IPv4HashTableReader> v4;
	std::unique_ptr<shared_hash::IPv6HashTableReader> v6;
	std::unique_ptr<shared_hash::IPv4SubnetTrieReader> subnet_v4;
	std::unique_ptr<shared_hash::IPv6SubnetTrieReader> subnet_v6;
	std::map<zeek_int_t,
		 std::unique_ptr<shared_hash::StringHashTableReader>> by_type;

	std::unique_ptr<shared_hash::SharedMetaRegionReader> meta;
	};

// Handle value for "no bundle". Hand-synced with
// Corelight::SharedIntel::NO_HANDLE in scripts/types.zeek.
inline constexpr uint64_t NO_BUNDLE = 0xFFFFFFFF;

// Open the bundle rooted at data_dir and stash it in a process-wide
// table; return its index, suitable for handing to lookup_bundle.
// Throws std::runtime_error if the bundle can't be opened.
uint64_t attach_intel_data(const std::string& data_dir);

// Returns the bundle for a previously-returned attach handle, or
// nullptr if the handle is invalid (with a reporter error).
IntelBundle* lookup_bundle(uint64_t handle);

// Release the bundle behind a previously-returned attach handle.  The mmap'd
// regions are unmapped, the slot becomes invalid, and the handle is unusable
// thereafter. On a bad handle, emits a reporter error.
void detach_intel_data(uint64_t handle);

}   // namespace corelight
