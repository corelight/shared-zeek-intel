// SharedHashTable.h
//
// Composes a SharedHashSet with a parallel uint32_t value array kept
// in a sibling .aux region. The set itself is built using its
// value-bearing Insert(key, value) form; this header just wraps the
// reader side so a single Lookup returns the stored value.
//
// On-disk layout: the same files SharedHashSet writes; plus <path>.aux
// holding [AuxHeader (64 bytes)] [capacity * uint32_t]. The .aux file is
// produced by SharedHashSetBuilder when its value-bearing Insert is used.

#ifndef SHARED_HASH_TABLE_H
#define SHARED_HASH_TABLE_H

#include <string>

#include "SharedHashSet.h"

namespace shared_hash {

// Reader pairs a SharedHashSetReader with a parallel aux array. Lookup returns
// the stored uint32_t for a hit, or NO_MATCH if the key is not present.
template <typename Traits>
class SharedHashTableReader
	{
public:
	using LookupKey = typename Traits::LookupKey;

	SharedHashTableReader(const std::string& path);
	~SharedHashTableReader();

	uint32_t Lookup(LookupKey k) const
		{
		uint32_t slot = set.Lookup(k);
		return slot == NO_MATCH ? NO_MATCH : aux_slots[slot];
		}

	size_t Size() const { return set.Size(); }
	size_t Capacity() const { return set.Capacity(); }

	// Delegate to the underlying set's iteration.
	template <typename Fn>
	void ForEachKey(Fn fn) const { set.ForEachKey(fn); }

private:
	[[noreturn]] void ReaderErr(const std::string& msg);

	SharedHashSetReader<Traits> set;

	int aux_fd = -1;
	const void* aux_map = nullptr;
	size_t aux_map_size = 0;
	const AuxHeader* aux_hdr = nullptr;
	const uint32_t* aux_slots = nullptr;
	};


extern template class SharedHashTableReader<IPv4Traits>;
extern template class SharedHashTableReader<IPv6Traits>;
extern template class SharedHashTableReader<StringTraits>;

using IPv4HashTableReader   = SharedHashTableReader<IPv4Traits>;
using IPv6HashTableReader   = SharedHashTableReader<IPv6Traits>;
using StringHashTableReader = SharedHashTableReader<StringTraits>;

}   // namespace shared_hash

#endif  // SHARED_HASH_TABLE_H
