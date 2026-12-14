#include "SharedHashTable.h"

#include <stdexcept>

#include "SharedRegion.h"

namespace shared_hash {

template <typename Traits>
void SharedHashTableReader<Traits>::ReaderErr(const std::string& msg)
	{
	ReadOnlyMapping m{aux_fd, aux_map, aux_map_size};
	unmap_readonly(m);
	throw std::runtime_error("SharedHashTableReader: " + msg);
	}

template <typename Traits>
SharedHashTableReader<Traits>::SharedHashTableReader(const std::string& path)
: set(path)
	{
	auto m = mmap_readonly(path + ".aux", sizeof(AuxHeader),
			       "SharedHashTableReader");
	aux_fd = m.fd;
	aux_map = m.map;
	aux_map_size = m.size;

	aux_hdr = static_cast<const AuxHeader*>(aux_map);

	if ( aux_hdr->magic != AUX_MAGIC )
		ReaderErr("bad aux magic");
	if ( aux_hdr->version != AUX_FORMAT_VERSION )
		ReaderErr("aux version mismatch");
	if ( aux_hdr->slot_size != sizeof(uint32_t) )
		ReaderErr("aux slot size mismatch");
	if ( aux_hdr->capacity != set.Capacity() )
		ReaderErr("aux/set capacity mismatch");

	uint64_t expected =
		sizeof(AuxHeader) + aux_hdr->capacity * sizeof(uint32_t);
	if ( aux_map_size < expected )
		ReaderErr("aux truncated");

	aux_slots = reinterpret_cast<const uint32_t*>(
		static_cast<const char*>(aux_map) + sizeof(AuxHeader));
	}

template <typename Traits>
SharedHashTableReader<Traits>::~SharedHashTableReader()
	{
	ReadOnlyMapping m{aux_fd, aux_map, aux_map_size};
	unmap_readonly(m);
	}


template class SharedHashTableReader<IPv4Traits>;
template class SharedHashTableReader<IPv6Traits>;
template class SharedHashTableReader<StringTraits>;

}   // namespace shared_hash
