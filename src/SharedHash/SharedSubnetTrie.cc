#include "SharedSubnetTrie.h"

#include <cstring>
#include <stdexcept>
#include <unistd.h>

#include "SharedRegion.h"

namespace shared_hash {

template <typename Traits>
void SharedSubnetTrieReader<Traits>::ReaderErr(const std::string& msg)
	{
	ReadOnlyMapping m{fd, map, map_size};
	unmap_readonly(m);
	throw std::runtime_error("SharedSubnetTrieReader: " + msg);
	}

template <typename Traits>
SharedSubnetTrieReader<Traits>::SharedSubnetTrieReader(const std::string& path)
	{
	auto m = mmap_readonly(path, sizeof(SubnetTrieHeader),
			       "SharedSubnetTrieReader");
	fd = m.fd;
	map = m.map;
	map_size = m.size;

	hdr = static_cast<const SubnetTrieHeader*>(map);
	Validate();

	auto base = static_cast<const char*>(map) + sizeof(SubnetTrieHeader);
	nodes = reinterpret_cast<const TrieNode*>(base);
	}

template <typename Traits>
SharedSubnetTrieReader<Traits>::~SharedSubnetTrieReader()
	{
	ReadOnlyMapping m{fd, map, map_size};
	unmap_readonly(m);
	}

template <typename Traits>
uint32_t SharedSubnetTrieReader<Traits>::Lookup(const Key& k,
                                                uint32_t& out_length) const
	{
	uint32_t best = NO_MATCH;
	uint32_t idx = 0;

	for ( uint32_t i = 0; i < Traits::key_bits; ++i )
		{
		if ( idx == NO_MATCH )
			break;

		auto& n_i = nodes[idx];
		if ( n_i.value != NO_MATCH )
			{
			best = n_i.value;
			out_length = i;
			}

		idx = Traits::BitAt(k, i) ? n_i.right_idx : n_i.left_idx;
		}

	// Check the final descendent too (a /32 or /128 match).
	if ( idx != NO_MATCH && nodes[idx].value != NO_MATCH )
		{
		best = nodes[idx].value;
		out_length = Traits::key_bits;
		}

	return best;
	}

template <typename Traits>
void SharedSubnetTrieReader<Traits>::ForEachPrefix(
		const PrefixVisitor& fn) const
	{
	Key prefix = {};
	Visit(0, 0, prefix, fn);
	}

template <typename Traits>
void SharedSubnetTrieReader<Traits>::Visit(uint32_t idx, uint32_t length,
                                           Key& prefix,
                                           const PrefixVisitor& fn) const
	{
	if ( idx == NO_MATCH )
		return;

	if ( nodes[idx].value != NO_MATCH )
		fn(prefix, length);

	// Descend into the left child (bit 0). The bit is already 0 in
	// `prefix` since we either started zero or just came back from
	// setting it for the right path.
	Visit(nodes[idx].left_idx, length + 1, prefix, fn);

	// Set the bit at `length` and descend right.
	prefix.bytes[length / 8] |= uint8_t(1u << (7 - (length % 8)));
	Visit(nodes[idx].right_idx, length + 1, prefix, fn);

	// Clear the bit on the way back out.
	prefix.bytes[length / 8] &= uint8_t(~(1u << (7 - (length % 8))));
	}

template <typename Traits>
void SharedSubnetTrieReader<Traits>::Validate()
	{
	if ( hdr->magic != SUBNET_TRIE_MAGIC )
		ReaderErr("bad magic");
	if ( hdr->version != SUBNET_TRIE_FORMAT_VERSION )
		ReaderErr("version mismatch");
	if ( hdr->key_bits != Traits::key_bits )
		ReaderErr("key_bits mismatch");
	if ( hdr->capacity == 0 )
		ReaderErr("zero capacity");

	uint64_t expected =
		sizeof(SubnetTrieHeader) + hdr->capacity * sizeof(TrieNode);
	if ( map_size < expected )
		ReaderErr("file truncated");
	}


static void builder_err(const std::string& msg)
	{
	throw std::runtime_error("SharedSubnetTrieBuilder: " + msg);
	}

template <typename Traits>
SharedSubnetTrieBuilder<Traits>::SharedSubnetTrieBuilder(
		const std::string& path)
: final_path(path)
	{
	// Root node always present.
	pending_nodes.push_back({NO_MATCH, NO_MATCH, NO_MATCH});
	}

template <typename Traits>
SharedSubnetTrieBuilder<Traits>::~SharedSubnetTrieBuilder() = default;

template <typename Traits>
void SharedSubnetTrieBuilder<Traits>::Insert(const Key& prefix,
                                             uint32_t length, uint32_t value)
	{
	if ( length > Traits::key_bits )
		builder_err("prefix length exceeds key_bits");
	if ( value == NO_MATCH )
		builder_err("value equals NO_MATCH sentinel");

	uint32_t idx = 0;
	for ( uint32_t i = 0; i < length; ++i )
		{
		bool bit = Traits::BitAt(prefix, i);

		// Read the child slot fresh on each iteration. Don't hold a
		// reference or pointer into pending_nodes across the
		// push_back below -- it can reallocate and invalidate them.
		uint32_t child = bit ? pending_nodes[idx].right_idx
				     : pending_nodes[idx].left_idx;

		if ( child == NO_MATCH )
			{
			if ( pending_nodes.size() >= NO_MATCH )
				builder_err("trie capacity exceeds 2^32 - 2");
			child = uint32_t(pending_nodes.size());
			pending_nodes.push_back({NO_MATCH, NO_MATCH, NO_MATCH});
			(bit ? pending_nodes[idx].right_idx
			     : pending_nodes[idx].left_idx) = child;
			}

		idx = child;
		}

	pending_nodes[idx].value = value;
	}

template <typename Traits>
void SharedSubnetTrieBuilder<Traits>::Publish()
	{
	if ( published )
		builder_err("already published");

	uint64_t capacity = pending_nodes.size();
	auto hdr_size = sizeof(SubnetTrieHeader);
	auto node_size = sizeof(TrieNode);
	uint64_t total = hdr_size + capacity * node_size;

	auto m = mmap_writable(final_path, total, "SharedSubnetTrieBuilder");

	SubnetTrieHeader init;
	init.key_bits = Traits::key_bits;
	init.capacity = capacity;
	memcpy(m->map, &init, hdr_size);

	auto mc = static_cast<char*>(m->map);
	auto* out_nodes = reinterpret_cast<TrieNode*>(mc + hdr_size);
	memcpy(out_nodes, pending_nodes.data(), capacity * node_size);

	pending_nodes = std::vector<TrieNode>{};

	commit_and_rename(std::move(m), "SharedSubnetTrieBuilder");
	published = true;
	}


template class SharedSubnetTrieReader<IPv4SubnetTraits>;
template class SharedSubnetTrieReader<IPv6SubnetTraits>;
template class SharedSubnetTrieBuilder<IPv4SubnetTraits>;
template class SharedSubnetTrieBuilder<IPv6SubnetTraits>;

}   // namespace shared_hash
