// SharedHashSet.h
//
// A write-once/read-many hash set kept in a single mmap'd file, safe
// for concurrent lookups from multiple processes. The master process
// builds a fresh table and atomically publishes it via rename(); readers
// mmap the file read-only and do lookups via Contains().
//
// Three key flavors are provided: IPv4 (uint32_t), IPv6 (128 bits), and
// NUL-terminated C strings packed into an arena at the tail of the file.
// Only the three supplied trait types are explicitly instantiated; other
// trait types would require new instantiations in the .cc.
//
// See DESIGN.md for the rationale and data layout.

#ifndef SHARED_HASH_SET_H
#define SHARED_HASH_SET_H

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace shared_hash {

// Hash functions.

inline uint64_t splitmix64(uint64_t x)
	{
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
	}

inline uint64_t hash128(uint64_t hi, uint64_t lo, uint64_t seed)
	{
	return splitmix64(splitmix64(hi ^ seed) ^ lo);
	}

inline uint64_t fnv1a64(const char* s, uint64_t seed)
	{
	uint64_t h = 0xcbf29ce484222325ULL ^ seed;

	for ( ; *s; ++s )
		{
		h ^= static_cast<uint8_t>(*s);
		h *= 0x100000001b3ULL;
		}

	return h;
	}


// Header at the beginning of the shared region.

inline constexpr uint64_t MAGIC = 0x5348415348534554ULL;   // "SHASHSET"
inline constexpr uint32_t FORMAT_VERSION = 1;

// Sentinel returned by SharedHashSetReader::Lookup when the key is not
// present. The corresponding cap on capacity is 2^32 - 2.  Hand-synced
// with Corelight::SharedIntel::NO_HANDLE in scripts/types.zeek.
inline constexpr uint32_t NO_MATCH = 0xFFFFFFFFu;

struct Header
	{
	const uint64_t magic = MAGIC;
	const uint32_t version = FORMAT_VERSION;
	uint32_t key_size = 0;     // sizeof(Slot) for sanity check
	uint64_t capacity = 0;     // power of 2
	uint64_t count = 0;        // number of occupied slots (informational)
	uint64_t seed = 0;         // per-build random seed mixed into hashes
	uint64_t arena_offset = 0; // 0 if traits don't use an arena
	uint64_t arena_used = 0;   // bytes of the arena actually populated
	uint64_t reserved = 0;     // must be 0; kept for future extension
	};
static_assert(sizeof(Header) == 64, "Header must be 64 bytes");


// Traits provide (1) the types of slots, (2) keys used to do lookups,
// (3) whether to use the arena, (4) methods to hash / confirm a slot is
// emtpy / confirm a slot matches a key. Traits use sentinel values to
// denote empty slots (e.g. 0.0.0.0 for IPv4).

struct IPv4Traits
	{
	using Slot = uint32_t;
	using LookupKey = uint32_t;
	static constexpr bool uses_arena = false;

	static uint64_t Hash(LookupKey k, uint64_t seed)
		{ return splitmix64(static_cast<uint64_t>(k) ^ seed); }
	static bool IsEmpty(Slot s)
		{ return s == 0; }
	static bool Equals(Slot a, LookupKey b, const char*)
		{ return a == b; }
	};

struct IPv6Key
	{
	uint64_t hi;
	uint64_t lo;
	bool operator==(const IPv6Key& o) const
		{ return hi == o.hi && lo == o.lo; }
	};

struct IPv6Traits
	{
	using Slot = IPv6Key;
	using LookupKey = IPv6Key;
	static constexpr bool uses_arena = false;

	static uint64_t Hash(LookupKey k, uint64_t seed)
		{ return hash128(k.hi, k.lo, seed); }
	static bool IsEmpty(Slot s)
		{ return s.hi == 0 && s.lo == 0; }
	static bool Equals(Slot a, LookupKey b, const char*)
		{ return a == b; }
	};

struct StringTraits
	{
	// Slot holds the absolute region offset of the NUL-terminated
	// string within the mapping; offset 0 (inside the header) is
	// the empty sentinel.
	using Slot = uint32_t;
	using LookupKey = const char*;
	static constexpr bool uses_arena = true;

	static uint64_t Hash(LookupKey k, uint64_t seed)
		{ return fnv1a64(k, seed); }
	static bool IsEmpty(Slot s)
		{ return s == 0; }
	static bool Equals(Slot stored, LookupKey k, const char* arena)
		{ return strcmp(arena + stored, k) == 0; }
	};


// Header at the beginning of the auxiliary value region produced
// when a builder is given values via Insert(key, value). The aux
// file lives alongside the set at <set_path>.aux and contains one
// uint32_t per slot, indexable by the slot id Lookup returns.
inline constexpr uint64_t AUX_MAGIC = 0x534841534841555aULL;   // "SHASHAUZ"
inline constexpr uint32_t AUX_FORMAT_VERSION = 1;

struct AuxHeader
	{
	const uint64_t magic = AUX_MAGIC;
	const uint32_t version = AUX_FORMAT_VERSION;
	uint32_t slot_size = 0;       // sizeof(uint32_t) for sanity check
	uint64_t capacity = 0;        // must equal the paired set's capacity
	uint64_t reserved[5] = {};
	};
static_assert(sizeof(AuxHeader) == 64, "AuxHeader must be 64 bytes");


// Readers provide read-only access to the shared region.
template <typename Traits>
class SharedHashSetReader
	{
public:
	using Slot = typename Traits::Slot;
	using LookupKey = typename Traits::LookupKey;

	SharedHashSetReader(const std::string& path);
	~SharedHashSetReader();

	// Returns the slot index where k is stored, or NO_MATCH if k
	// is not present in the table.
	uint32_t Lookup(LookupKey k) const
		{
		uint64_t cap = hdr->capacity;
		uint64_t i = Traits::Hash(k, hdr->seed) % cap;

		while ( ! Traits::IsEmpty(slots[i]) )
			{
			if ( Traits::Equals(slots[i], k, arena) )
				return uint32_t(i);
			if ( ++i == cap )
				i = 0;
			}

		return NO_MATCH;
		}

	bool Contains(LookupKey k) const { return Lookup(k) != NO_MATCH; }

	size_t Size() const { return hdr->count; }
	size_t Capacity() const { return hdr->capacity; }

	// Visit each occupied key in slot order. For arena-using traits
	// (string keys), the callback receives a const char* pointing into
	// the mapping's arena; for direct-keyed traits, it receives the
	// slot's stored value (e.g. uint32_t for IPv4, IPv6Key for IPv6).
	template <typename Fn>
	void ForEachKey(Fn fn) const
		{
		uint64_t cap = hdr->capacity;
		for ( uint64_t i = 0; i < cap; ++i )
			{
			if ( Traits::IsEmpty(slots[i]) )
				continue;

			if constexpr ( Traits::uses_arena )
				fn(arena + slots[i]);
			else
				fn(slots[i]);
			}
		}

private:
	void Validate();
	[[noreturn]] void ReaderErr(const std::string& msg);

	int fd = -1;
	const void* map = nullptr;
	size_t map_size = 0;
	const Header* hdr = nullptr;
	const Slot* slots = nullptr;
	const char* arena = nullptr;
	};


// Builds a region.
template <typename Traits>
class SharedHashSetBuilder
	{
public:
	using Slot = typename Traits::Slot;
	using LookupKey = typename Traits::LookupKey;

	SharedHashSetBuilder(const std::string& path, uint64_t seed = 0);
	~SharedHashSetBuilder();

	// Add a key with no associated value. Cannot be mixed with the
	// value-bearing form on a single builder.
	void Insert(LookupKey k);

	// Add a key with an associated uint32_t value. The value is
	// written to the aux file at the slot that ends up holding k.
	// Cannot be mixed with the no-value form on a single builder.
	void Insert(LookupKey k, uint32_t value);

	// Publish the set. If any inserts supplied values, also writes
	// the aux file at <path>.aux.
	void Publish();

private:
	size_t KeyCount() const;
	uint64_t ArenaBytes() const;
	void FillTable(Header* h, Slot* out_slots, char* out_arena);

	std::string final_path;
	uint64_t rng_seed;
	bool published = false;

	// Pending insertions, populated by Insert() and consumed by
	// Publish(). Exactly one of the two groups below is used, chosen by
	// Traits::uses_arena; the other group stays empty for the lifetime
	// of the builder.

	// Used only when ! Traits::uses_arena: the keys themselves.
	std::vector<Slot> pending_keys;

	// Used only when Traits::uses_arena: a packed byte buffer holding
	// every inserted string back-to-back, plus the offset within that
	// buffer at which each string begins.
	std::vector<char> pending_arena;
	std::vector<uint32_t> pending_offsets;

	// Optional per-key values, populated only by Insert(k, value).
	// If non-empty when Publish() is called, an aux file is written
	// in lockstep with the set; size matches the keys-side count.
	std::vector<uint32_t> pending_values;
	};


// Definitions for these three types live in SharedHashSet.cc; other
// traits would require adding instantiations there.
extern template class SharedHashSetReader<IPv4Traits>;
extern template class SharedHashSetReader<IPv6Traits>;
extern template class SharedHashSetReader<StringTraits>;
extern template class SharedHashSetBuilder<IPv4Traits>;
extern template class SharedHashSetBuilder<IPv6Traits>;
extern template class SharedHashSetBuilder<StringTraits>;

// Convenience typedefs.
using IPv4HashSetBuilder   = SharedHashSetBuilder<IPv4Traits>;
using IPv4HashSetReader    = SharedHashSetReader<IPv4Traits>;
using IPv6HashSetBuilder   = SharedHashSetBuilder<IPv6Traits>;
using IPv6HashSetReader    = SharedHashSetReader<IPv6Traits>;
using StringHashSetBuilder = SharedHashSetBuilder<StringTraits>;
using StringHashSetReader  = SharedHashSetReader<StringTraits>;

}   // namespace shared_hash

#endif  // SHARED_HASH_SET_H
