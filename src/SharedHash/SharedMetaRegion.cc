#include "SharedMetaRegion.h"

#include <cstring>
#include <stdexcept>

namespace shared_hash {

void SharedMetaRegionReader::ReaderErr(const std::string& msg)
	{
	ReadOnlyMapping m{fd, map, map_size};
	unmap_readonly(m);
	throw std::runtime_error("SharedMetaRegionReader: " + msg);
	}

SharedMetaRegionReader::SharedMetaRegionReader(const std::string& path)
	{
	auto m = mmap_readonly(path, sizeof(MetaHeader),
			       "SharedMetaRegionReader");
	fd = m.fd;
	map = m.map;
	map_size = m.size;

	hdr = static_cast<const MetaHeader*>(map);
	Validate();

	field_offsets = reinterpret_cast<const uint8_t*>(
		static_cast<const char*>(map) + sizeof(MetaHeader));
	arena = static_cast<const char*>(map) + hdr->arena_offset;
	}

SharedMetaRegionReader::~SharedMetaRegionReader()
	{
	ReadOnlyMapping m{fd, map, map_size};
	unmap_readonly(m);
	}

void SharedMetaRegionReader::Validate()
	{
	if ( hdr->magic != META_MAGIC )
		ReaderErr("bad magic");
	if ( hdr->version != META_FORMAT_VERSION )
		ReaderErr("version mismatch");
	if ( hdr->arena_offset != sizeof(MetaHeader) + hdr->k )
		ReaderErr("bad arena offset");
	if ( map_size < hdr->arena_offset + hdr->arena_used )
		ReaderErr("arena truncated");
	}


static void builder_err(const std::string& msg)
	{
	throw std::runtime_error("SharedMetaRegionBuilder: " + msg);
	}

SharedMetaRegionBuilder::SharedMetaRegionBuilder(
		const std::string& path,
		const std::vector<uint8_t>& field_recoffs,
		uint64_t total_bytes_)
: k(uint32_t(field_recoffs.size())), total_bytes(total_bytes_)
	{
	uint64_t file_size = sizeof(MetaHeader) + k + total_bytes;
	mapping = mmap_writable(path, file_size, "SharedMetaRegionBuilder");

	MetaHeader init;
	init.k = k;
	init.arena_offset = sizeof(MetaHeader) + k;
	memcpy(mapping->map, &init, sizeof(MetaHeader));

	auto* fo = reinterpret_cast<uint8_t*>(
		static_cast<char*>(mapping->map) + sizeof(MetaHeader));
	for ( uint32_t i = 0; i < k; ++i )
		fo[i] = field_recoffs[i];

	arena = static_cast<char*>(mapping->map) + init.arena_offset;
	arena_pos = 0;
	}

SharedMetaRegionBuilder::~SharedMetaRegionBuilder() = default;

uint32_t SharedMetaRegionBuilder::Insert(
		const std::vector<std::string>& fields, uint32_t prev_off)
	{
	if ( fields.size() != k )
		builder_err("fields.size() != k");

	uint32_t row_off = uint32_t(arena_pos);

	// Write prev_offset byte-by-byte (no alignment).
	unsigned char* p =
		reinterpret_cast<unsigned char*>(arena + arena_pos);
	p[0] = uint8_t(prev_off);
	p[1] = uint8_t(prev_off >> 8);
	p[2] = uint8_t(prev_off >> 16);
	p[3] = uint8_t(prev_off >> 24);
	arena_pos += 4;

	for ( const auto& s : fields )
		{
		size_t len = s.size() + 1;
		if ( arena_pos + len > total_bytes )
			builder_err("insert exceeds pre-computed size");
		memcpy(arena + arena_pos, s.c_str(), len);
		arena_pos += len;
		}

	return row_off;
	}

void SharedMetaRegionBuilder::Publish()
	{
	if ( published )
		builder_err("already published");
	if ( arena_pos != total_bytes )
		builder_err("Publish() called with under-filled region");

	auto* h = static_cast<MetaHeader*>(mapping->map);
	h->arena_used = arena_pos;

	commit_and_rename(std::move(mapping), "SharedMetaRegionBuilder");
	published = true;
	}

} // namespace shared_hash
