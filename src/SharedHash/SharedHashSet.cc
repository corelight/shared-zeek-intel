#include "SharedHashSet.h"

#include <cmath>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include <unistd.h>

#include "SharedRegion.h"

namespace shared_hash {

// Target load factor: the table is sized so that occupancy stays at or
// below this fraction of capacity. Lower values trade memory for shorter
// probe chains; higher values pack more tightly at the cost of lookup
// speed. Must be in (0, 1). 0.75 is a standard conservative choice.
static constexpr double TARGET_LOAD = 0.75;

// Minimum capacity of a built table, regardless of key count.
static constexpr uint64_t MIN_CAPACITY = 16;

// Given an expected number of entries, determines an overall capacity
// to maintain TARGET_LOAD.
static uint64_t choose_capacity(size_t expected)
	{
	uint64_t needed = uint64_t(std::ceil(double(expected) / TARGET_LOAD));
	return needed < MIN_CAPACITY ? MIN_CAPACITY : needed;
	}

static uint64_t derive_seed()
	{
	uint64_t t = uint64_t(time(nullptr));
	uint64_t p = uint64_t(getpid());
	return splitmix64(t * 0x9e3779b97f4a7c15ULL ^ (p << 32) ^ p);
	}


template <typename Traits>
void SharedHashSetReader<Traits>::ReaderErr(const std::string& msg)
	{
	ReadOnlyMapping m{fd, map, map_size};
	unmap_readonly(m);
	throw std::runtime_error("SharedHashSetReader: " + msg);
	}

template <typename Traits>
SharedHashSetReader<Traits>::SharedHashSetReader(const std::string& path)
	{
	auto m = mmap_readonly(path, sizeof(Header), "SharedHashSetReader");
	fd = m.fd;
	map = m.map;
	map_size = m.size;

	hdr = static_cast<const Header*>(map);
	Validate();

	auto slots_start = static_cast<const char*>(map) + sizeof(Header);
	slots = reinterpret_cast<const Slot*>(slots_start);
	arena = Traits::uses_arena ? static_cast<const char*>(map) : nullptr;
	}

template <typename Traits>
SharedHashSetReader<Traits>::~SharedHashSetReader()
	{
	ReadOnlyMapping m{fd, map, map_size};
	unmap_readonly(m);
	}

template <typename Traits>
void SharedHashSetReader<Traits>::Validate()
	{
	if ( hdr->magic != MAGIC )
		ReaderErr("bad magic");
	if ( hdr->version != FORMAT_VERSION )
		ReaderErr("version mismatch");
	if ( hdr->key_size != sizeof(Slot) )
		ReaderErr("slot size mismatch");

	if ( hdr->capacity == 0 )
		ReaderErr("zero capacity");

	uint64_t slot_bytes = hdr->capacity * sizeof(Slot);
	uint64_t expected_min = sizeof(Header) + slot_bytes;
	if ( map_size < expected_min )
		ReaderErr("file truncated");

	if ( Traits::uses_arena )
		{
		if ( hdr->arena_offset != expected_min )
			ReaderErr("bad arena offset");
		if ( map_size < hdr->arena_offset + hdr->arena_used )
			ReaderErr("arena truncated");
		}
	}


static void builder_err(const std::string& msg)
	{
	throw std::runtime_error("SharedHashSetBuilder: " + msg);
	}

template <typename Traits>
SharedHashSetBuilder<Traits>::SharedHashSetBuilder(const std::string& path,
							uint64_t seed)
: final_path(path), rng_seed(seed)
	{
	if ( rng_seed == 0 )
		rng_seed = derive_seed();
	}

template <typename Traits>
SharedHashSetBuilder<Traits>::~SharedHashSetBuilder() = default;

template <typename Traits>
size_t SharedHashSetBuilder<Traits>::KeyCount() const
	{
	if ( Traits::uses_arena )
		return pending_offsets.size();
	else
		return pending_keys.size();
	}

template <typename Traits>
uint64_t SharedHashSetBuilder<Traits>::ArenaBytes() const
	{
	if ( Traits::uses_arena )
		return pending_arena.size();
	else
		return 0;
	}

template <typename Traits>
void SharedHashSetBuilder<Traits>::Insert(LookupKey k)
	{
	if constexpr ( Traits::uses_arena )
		{
		if ( k == nullptr || k[0] == '\0' )
			builder_err("empty string key");

		// Reserve byte 0 of the arena so no real string starts at
		// local offset 0.
		if ( pending_arena.empty() )
			pending_arena.push_back('\0');

		size_t len = strlen(k) + 1;
		uint32_t off = uint32_t(pending_arena.size());
		pending_arena.insert(pending_arena.end(), k, k + len);
		pending_offsets.push_back(off);
		}

	else
		{
		if ( Traits::IsEmpty(k) )
			builder_err("key equals sentinel");
		pending_keys.push_back(k);
		}
	}

template <typename Traits>
void SharedHashSetBuilder<Traits>::Insert(LookupKey k, uint32_t value)
	{
	Insert(k);
	pending_values.push_back(value);
	}

// Probe out_slots for an empty slot using linear probing, skipping if
// the key is already present. Arena-based traits pass the arena base so
// Equals can dereference string offsets; non-arena traits pass nullptr.
// Returns (slot index, inserted), where inserted is false on dup.
template <typename Traits>
std::pair<uint32_t, bool> try_insert(Header* h,
		typename Traits::Slot* out_slots, const char* arena,
		typename Traits::LookupKey lookup,
		typename Traits::Slot value)
	{
	uint64_t cap = h->capacity;
	uint64_t i = Traits::Hash(lookup, h->seed) % cap;

	while ( ! Traits::IsEmpty(out_slots[i]) )
		{
		if ( Traits::Equals(out_slots[i], lookup, arena) )
			return { uint32_t(i), false }; // duplicate

		if ( ++i == cap )
			i = 0;
		}

	out_slots[i] = value;
	++h->count;
	return { uint32_t(i), true };
	}

template <typename Traits>
void fill_arena_table(Header* h, typename Traits::Slot* out_slots,
		      char* out_arena, std::vector<char>& pending_arena,
		      std::vector<uint32_t>& pending_offsets,
		      const std::vector<uint32_t>& pending_values,
		      uint32_t* aux_slots)
	{
	memcpy(out_arena + h->arena_offset, pending_arena.data(),
	       pending_arena.size());
	h->arena_used = pending_arena.size();

	for ( size_t i = 0; i < pending_offsets.size(); ++i )
		{
		uint32_t file_off =
			uint32_t(h->arena_offset + pending_offsets[i]);
		const char* s = out_arena + file_off;
		auto [slot, inserted] =
			try_insert<Traits>(h, out_slots, out_arena, s,
					   file_off);
		if ( inserted && aux_slots )
			aux_slots[slot] = pending_values[i];
		}
	}

template <typename Traits>
void fill_direct_table(Header* h, typename Traits::Slot* out_slots,
		       std::vector<typename Traits::Slot>& pending_keys,
		       const std::vector<uint32_t>& pending_values,
		       uint32_t* aux_slots)
	{
	for ( size_t i = 0; i < pending_keys.size(); ++i )
		{
		auto [slot, inserted] =
			try_insert<Traits>(h, out_slots, nullptr,
					   pending_keys[i], pending_keys[i]);
		if ( inserted && aux_slots )
			aux_slots[slot] = pending_values[i];
		}
	}

template <typename Traits>
void SharedHashSetBuilder<Traits>::FillTable(Header* h, Slot* out_slots,
					     char* out_arena)
	{
	if ( ! pending_values.empty() && pending_values.size() != KeyCount() )
		builder_err("Insert(k) and Insert(k, v) cannot be mixed");

	uint32_t* aux_slots = nullptr;
	std::unique_ptr<WritableMapping> aux;

	if ( ! pending_values.empty() )
		{
		size_t aux_total = sizeof(AuxHeader) +
			h->capacity * sizeof(uint32_t);
		aux = mmap_writable(final_path + ".aux", aux_total,
				    "SharedHashSetBuilder.aux");

		AuxHeader ah;
		ah.slot_size = sizeof(uint32_t);
		ah.capacity = h->capacity;
		memcpy(aux->map, &ah, sizeof(AuxHeader));

		aux_slots = reinterpret_cast<uint32_t*>(
			static_cast<char*>(aux->map) + sizeof(AuxHeader));
		}

	if constexpr ( Traits::uses_arena )
		fill_arena_table<Traits>(h, out_slots, out_arena,
					 pending_arena, pending_offsets,
					 pending_values, aux_slots);
	else
		fill_direct_table<Traits>(h, out_slots, pending_keys,
					  pending_values, aux_slots);

	if ( aux )
		commit_and_rename(std::move(aux), "SharedHashSetBuilder.aux");
	}

template <typename Traits>
void SharedHashSetBuilder<Traits>::Publish()
	{
	if ( published )
		builder_err("already published");

	uint64_t capacity = choose_capacity(KeyCount());
	if ( capacity > uint64_t(NO_MATCH) - 1 )
		builder_err("capacity exceeds 2^32 - 2 slot limit");
	uint64_t slot_bytes = capacity * sizeof(Slot);
	uint64_t arena_bytes = ArenaBytes();
	uint64_t total = sizeof(Header) + slot_bytes + arena_bytes;

	auto m = mmap_writable(final_path, total, "SharedHashSetBuilder");

	Header init;
	init.key_size = sizeof(Slot);
	init.capacity = capacity;
	init.seed = rng_seed;
	init.arena_offset =
		Traits::uses_arena ? (sizeof(Header) + slot_bytes) : 0;
	memcpy(m->map, &init, sizeof(Header));

	Header* h = static_cast<Header*>(m->map);

	auto slot_start = static_cast<char*>(m->map) + sizeof(Header);
	Slot* out_slots = reinterpret_cast<Slot*>(slot_start);

	// ftruncate already zeroed the slot memory, which matches
	// the IsEmpty sentinel for every trait we ship.

	char* out_arena =
		Traits::uses_arena ? static_cast<char*>(m->map) : nullptr;

	FillTable(h, out_slots, out_arena);

	// Release the pending buffers - they can be large and are no
	// longer needed. Move-assigning an empty vector frees the storage;
	// clear() or assign({}) would retain the capacity.
	pending_keys = std::vector<Slot>{};
	pending_arena = std::vector<char>{};
	pending_offsets = std::vector<uint32_t>{};
	pending_values = std::vector<uint32_t>{};

	commit_and_rename(std::move(m), "SharedHashSetBuilder");

	published = true;
	}


template class SharedHashSetReader<IPv4Traits>;
template class SharedHashSetReader<IPv6Traits>;
template class SharedHashSetReader<StringTraits>;
template class SharedHashSetBuilder<IPv4Traits>;
template class SharedHashSetBuilder<IPv6Traits>;
template class SharedHashSetBuilder<StringTraits>;

}   // namespace shared_hash
