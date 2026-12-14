// SharedMetaRegion.h
//
// A write-once/read-many region holding per-row metadata for indicators
// loaded from an intel file. Each row is a `prev_offset` (uint32_t,
// arena-relative; NO_MATCH for the head of the chain) followed by K
// NUL-terminated strings, where K is fixed for the region and recorded
// in the header. Row arena is packed back-to-back; the offset of a row
// is the offset of its prev_offset field within the arena.
//
// Multiple rows that share the same (indicator, type) form a linked
// list via prev_offset; the head offset is held externally (e.g., in
// a SharedHashTable's aux array) and points at the most recently
// inserted row, with prev_offset pointing at the predecessor.
//
// On-disk layout:
//   [Header (64 bytes)]
//   [Field-offset table: K bytes, one per row column, each holding the
//    Intel::MetaData FieldOffset that the corresponding column string maps to.
//    Values fit in a byte because Intel::MetaData has very few fields.]
//   [Row arena bytes...]
//
// All multi-byte fields in the header are aligned. Row prev_offset
// values inside the arena are NOT aligned and should be read byte-by-
// byte. Row offsets returned to callers are ARENA-relative (i.e.,
// counted from the first byte of the arena, not the file).

#ifndef SHARED_META_REGION_H
#define SHARED_META_REGION_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "SharedHashSet.h"   // for NO_MATCH
#include "SharedRegion.h"

namespace shared_hash {

inline constexpr uint64_t META_MAGIC = 0x53484D455441524EULL;   // "SHMETARN"
inline constexpr uint32_t META_FORMAT_VERSION = 1;

struct MetaHeader
	{
	const uint64_t magic = META_MAGIC;
	const uint32_t version = META_FORMAT_VERSION;
	uint32_t k = 0;             // strings per row
	uint64_t arena_offset = 0;  // bytes into file where the arena starts
	uint64_t arena_used = 0;    // bytes of the arena actually populated
	uint64_t reserved[4] = {};
	};
static_assert(sizeof(MetaHeader) == 64, "MetaHeader must be 64 bytes");


// Reader over a published region.
class SharedMetaRegionReader
	{
public:
	SharedMetaRegionReader(const std::string& path);
	~SharedMetaRegionReader();

	// Returns the row arena base (caller indexes into it by arena
	// offset). Strings live in here; do not mutate.
	const char* Arena() const { return arena; }

	size_t ArenaUsed() const { return hdr->arena_used; }
	uint32_t K() const { return hdr->k; }

	// The Intel::MetaData FieldOffset that the i'th column of each
	// row maps to. 0 <= i < K. Values are bytes for compactness;
	// MetaData has few fields.
	uint8_t FieldRecOffset(uint32_t i) const
		{ return field_offsets[i]; }

	// Read prev_offset of the row at arena offset `row_off` byte-by-
	// byte (no alignment assumption). Returns NO_MATCH for the head
	// of a chain.
	uint32_t PrevOffset(uint32_t row_off) const
		{
		const unsigned char* p =
			reinterpret_cast<const unsigned char*>(arena + row_off);
		return uint32_t(p[0]) |
		       (uint32_t(p[1]) << 8) |
		       (uint32_t(p[2]) << 16) |
		       (uint32_t(p[3]) << 24);
		}

	// Pointer to the i'th NUL-terminated string of the row at
	// arena offset `row_off`. 0 <= i < K.
	const char* Field(uint32_t row_off, uint32_t i) const
		{
		const char* p = arena + row_off + 4; // past prev_offset
		while ( i-- )
			p += strlen(p) + 1;
		return p;
		}

private:
	void Validate();
	[[noreturn]] void ReaderErr(const std::string& msg);

	int fd = -1;
	const void* map = nullptr;
	size_t map_size = 0;
	const MetaHeader* hdr = nullptr;
	const uint8_t* field_offsets = nullptr;
	const char* arena = nullptr;
	};


// Builder. Insert rows one at a time; each call returns the arena offset
// of the row just written so the caller can record it as the new head of a
// (indicator, type) chain. The caller passes the previous head's offset as
// prev_off; the builder writes it into the row's prev_offset field.
class SharedMetaRegionBuilder
	{
public:
	// field_recoffs has length k and gives the Intel::MetaData
	// FieldOffset that each row column maps to. total_bytes is the
	// exact size of the row arena the caller has pre-computed (sum
	// over all rows of 4 + sum_i(strlen(s_i)+1)).
	SharedMetaRegionBuilder(const std::string& path,
				const std::vector<uint8_t>& field_recoffs,
				uint64_t total_bytes);
	~SharedMetaRegionBuilder();

	// Append a row. fields.size() must equal k. Returns the arena
	// offset of the new row.
	uint32_t Insert(const std::vector<std::string>& fields,
			uint32_t prev_off);

	void Publish();

private:
	uint32_t k;
	uint64_t total_bytes;
	bool published = false;

	std::unique_ptr<WritableMapping> mapping;
	char* arena = nullptr;
	uint64_t arena_pos = 0;
	};

}   // namespace shared_hash

#endif  // SHARED_META_REGION_H
