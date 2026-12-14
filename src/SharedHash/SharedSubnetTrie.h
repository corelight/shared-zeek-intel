// SharedSubnetTrie.h
//
// A write-once / read-many binary trie of CIDR prefixes, indexed by
// the leading bits of an address. Each interior or leaf node carries
// an optional uint32_t value; lookup tracks the deepest valued node
// it passes for longest-prefix match. The whole structure is held
// in a single mmap'd file in the same write-tmp / msync / rename
// pattern the SharedHashSet uses.
//
// IMPLEMENTATION IS SIMPLE BUT INEFFICIENT. Could use PopTries instead.
//
// Two flavors via traits: IPv4 (32-bit keys) and IPv6 (128-bit keys).
//
// On-disk layout:
//   [Header (64 bytes)]
//   [Node array: capacity * Node]
//
// Node is { uint32_t value, uint32_t left_idx, uint32_t right_idx }.
// Index 0 is the root, always present. Empty child / no-value uses
// NO_MATCH (0xFFFFFFFF) as sentinel, so capacity is capped at 2^32-2.

#ifndef SHARED_SUBNET_TRIE_H
#define SHARED_SUBNET_TRIE_H

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "SharedHashSet.h"   // for NO_MATCH

namespace shared_hash {

inline constexpr uint64_t SUBNET_TRIE_MAGIC = 0x53485452494E4554ULL; // "SHTRINET"
inline constexpr uint32_t SUBNET_TRIE_FORMAT_VERSION = 1;

struct SubnetTrieHeader
	{
	const uint64_t magic = SUBNET_TRIE_MAGIC;
	const uint32_t version = SUBNET_TRIE_FORMAT_VERSION;
	uint32_t key_bits = 0;       // 32 for IPv4, 128 for IPv6
	uint64_t capacity = 0;       // number of nodes
	uint64_t reserved[5] = {};
	};
static_assert(sizeof(SubnetTrieHeader) == 64,
	      "SubnetTrieHeader must be 64 bytes");

struct TrieNode
	{
	uint32_t value;     // NO_MATCH if no prefix terminates here
	uint32_t left_idx;  // child for next-bit-0; NO_MATCH if absent
	uint32_t right_idx; // child for next-bit-1; NO_MATCH if absent
	};


// Both flavors carry the address as raw bytes in network order, so
// bit indexing is endian-safe and matches CIDR semantics directly.
struct IPv4SubnetKey
	{
	uint8_t bytes[4];
	};

struct IPv6SubnetKey
	{
	uint8_t bytes[16];
	};

struct IPv4SubnetTraits
	{
	using Key = IPv4SubnetKey;
	static constexpr uint32_t key_bits = 32;
	static bool BitAt(const Key& k, uint32_t i)
		{ return (k.bytes[i / 8] >> (7 - (i % 8))) & 1u; }
	};

struct IPv6SubnetTraits
	{
	using Key = IPv6SubnetKey;
	static constexpr uint32_t key_bits = 128;
	static bool BitAt(const Key& k, uint32_t i)
		{ return (k.bytes[i / 8] >> (7 - (i % 8))) & 1u; }
	};


template <typename Traits>
class SharedSubnetTrieReader
	{
public:
	using Key = typename Traits::Key;

	SharedSubnetTrieReader(const std::string& path);
	~SharedSubnetTrieReader();

	// Longest-prefix lookup. Returns the value attached to the
	// deepest prefix matching k, or NO_MATCH if none. On hit,
	// out_length is set to the prefix length of the match.
	uint32_t Lookup(const Key& k, uint32_t& out_length) const;

	// Visit each (prefix, length) pair stored in the trie. Walks
	// the node graph depth-first, threading the bits below the
	// current node into a reconstructed Key.
	using PrefixVisitor =
		std::function<void(const Key& prefix, uint32_t length)>;
	void ForEachPrefix(const PrefixVisitor& fn) const;

private:
	void Visit(uint32_t idx, uint32_t length, Key& prefix,
		   const PrefixVisitor& fn) const;
	void Validate();
	[[noreturn]] void ReaderErr(const std::string& msg);

	int fd = -1;
	const void* map = nullptr;
	size_t map_size = 0;
	const SubnetTrieHeader* hdr = nullptr;
	const TrieNode* nodes = nullptr;
	};


template <typename Traits>
class SharedSubnetTrieBuilder
	{
public:
	using Key = typename Traits::Key;

	SharedSubnetTrieBuilder(const std::string& path);
	~SharedSubnetTrieBuilder();

	// Insert a (prefix, length, value) tuple. Length is in bits;
	// 0 attaches the value to the root. Inserting multiple values
	// at the same prefix overwrites.
	void Insert(const Key& prefix, uint32_t length, uint32_t value);

	void Publish();

private:
	std::string final_path;
	bool published = false;

	// In-memory build buffer (vector grows as needed). Index 0 is
	// the root, allocated up front by the constructor.
	std::vector<TrieNode> pending_nodes;
	};


extern template class SharedSubnetTrieReader<IPv4SubnetTraits>;
extern template class SharedSubnetTrieReader<IPv6SubnetTraits>;
extern template class SharedSubnetTrieBuilder<IPv4SubnetTraits>;
extern template class SharedSubnetTrieBuilder<IPv6SubnetTraits>;

using IPv4SubnetTrieReader  = SharedSubnetTrieReader<IPv4SubnetTraits>;
using IPv6SubnetTrieReader  = SharedSubnetTrieReader<IPv6SubnetTraits>;
using IPv4SubnetTrieBuilder = SharedSubnetTrieBuilder<IPv4SubnetTraits>;
using IPv6SubnetTrieBuilder = SharedSubnetTrieBuilder<IPv6SubnetTraits>;

}   // namespace shared_hash

#endif  // SHARED_SUBNET_TRIE_H
