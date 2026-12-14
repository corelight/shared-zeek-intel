# SharedHash -- design notes

A small library of write-once / read-many data structures kept in
mmap'd files, safe for concurrent lookup from multiple processes.
The master process (single writer, rare updates) builds a fresh
file off to the side and publishes it atomically; readers open the
file read-only and answer queries directly against the mapped pages.

The library was originally just `SharedHashSet` (the namesake). It
has since grown a thin `SharedHashTable` wrapper, a `SharedMetaRegion`
arena, a `SharedSubnetTrie`, and shared mmap/publish helpers in
`SharedRegion`. This document covers the rationale and on-disk format
for the hash set, then sketches each of the other pieces and how they
fit together.

## Goals and non-goals

- **Goal:** an efficient `Contains(key)` / `Lookup(key)` operation for
  sets of IPv4 addresses, IPv6 addresses, or NUL-terminated C strings.
- **Goal:** multiple reader processes share the same RAM-resident pages
  via `MAP_SHARED`, with zero synchronization on the read side.
- **Goal:** updates happen by building a new file and atomically
  renaming it into place; any previously-mapped readers keep working
  until they let go of the old mapping.
- **Goal:** allow attaching a 32-bit value per key (e.g., an offset
  into a sibling region) without bloating the slot array.
- **Non-goal:** concurrent writers, in-place mutation, or deletion.
  The writer rebuilds from scratch.
- **Non-goal:** persistence across reboot. If the master isn't
  running, the file can be thrown away.

## Why mmap'd file (not POSIX shm)

Both POSIX `shm_open` and a regular `mmap`'d file give us the same
key property: if a process crashes while holding a mapping, the
kernel drops its references automatically. Once the object's name has
been unlinked (or replaced by a rename), the underlying object goes
away when its last reference is released. That's what lets us
`unlink()` the old table while readers still have it open. A crash
alone does not remove named files or shm objects.

We use a file-backed mmap because:

- No `-lrt` on Linux; no link-flag differences macOS vs Linux.
- No 31-character name limit (macOS `shm_open` silently truncates).
- Inspectable with ordinary tools (`ls`, `stat`, `hexdump`).
- Atomic swap via `rename()` is trivial.
- The "file might end up on disk" isn't a real cost: the page cache
  keeps it in RAM, and on macOS there's no tmpfs equivalent anyway.

## Concurrency model

There is exactly one writer (the master process), and updates are
rare. The writer never mutates a published file. To update:

1. Writer builds a new file at `<path>.tmp`.
2. `msync(MS_SYNC)` + `munmap` + `fsync` + `close`.
3. `rename(tmp, final)` - atomic on POSIX.
4. Readers that open `<path>` after the rename see the new version;
   readers that already had the old mapping keep seeing the old
   version until they destroy their `Reader`. Kernel refcounting
   handles all of this - we never need to know how many readers are
   active.

This provides atomic publication of an individual file, not a crash
durability guarantee: the `fsync` result is ignored, and the parent
directory is not synced after rename. Publishing a set/aux pair
requires additional coordination (see `SharedHashTable` below).

Readers require **no locks and no synchronization**. A frozen file is
just bytes.

Notification of new versions (inotify, polling `stat`, a signal,
etc.) is out of scope - handled by the application.

## SharedHashSet on-disk layout

One contiguous region:

```
offset 0:                     Header                 (64 bytes)
offset sizeof(Header):        Slot[0] ... Slot[cap-1]  (cap * sizeof(Slot))
offset arena_offset:          arena bytes            (strings only)
```

All offsets inside the file are relative to the start of the
mapping. No pointers, no absolute addresses - the file is
position-independent and readers at any virtual address Just Work.

### Header (64 bytes, cache-line-aligned)

```cpp
struct Header
	{
	uint64_t magic;          // 0x5348415348534554 = "SHASHSET"
	uint32_t version;        // format version, currently 1
	uint32_t key_size;       // sizeof(Slot) for sanity check
	uint64_t capacity;       // total number of slots
	uint64_t count;          // number of occupied slots (informational)
	uint64_t seed;           // hash seed, randomized per build
	uint64_t arena_offset;   // byte offset of arena (0 if no arena)
	uint64_t arena_used;     // bytes written into arena
	uint64_t reserved;
	};
```

### Slot array

Open addressing with linear probing. Capacity is sized for a target
load factor of 0.75 (`capacity = ceil(expected_count / 0.75)`, with a
minimum of 16). Capacity is **not** required to be a power of two;
probe-index wrap uses `i % capacity` and `if ( ++i == cap ) i = 0`
rather than bitmasking. A power-of-two refinement would be a
straightforward optimization; the current code accepts any capacity.

Capacity is capped at `NO_MATCH - 1` (i.e., 2^32 - 2) so that the
slot index can be returned as a `uint32_t` with `NO_MATCH = 0xFFFFFFFF`
reserved as the "not found" sentinel.

### Arena (strings only)

After the slot array comes a packed byte arena holding every inserted
string, NUL-terminated, back to back. Duplicate inserts leave duplicate
strings in the arena; only the hash slots are deduplicated. The first
byte is reserved as
a sentinel NUL so no real string can live at offset 0 within the
arena. Slots hold the **absolute file offset** of their string
(i.e., relative to the mapping start, not relative to the arena).
This means:

- Offset 0 in a slot is the empty sentinel for free - offset 0 lies
  inside the header, so no real string can collide with it.
- Readers can look up a string with `strcmp(arena + stored_offset, k)`
  where `arena` is simply cached as `static_cast<const char*>(map)`.

## Keys and traits

The primary template is parameterized by a traits type. Three
traits are provided:

- `IPv4Traits` - `Slot = uint32_t`, `0.0.0.0` is the empty sentinel.
- `IPv6Traits` - `Slot = IPv6Key { uint64_t hi, lo }`, all-zero is empty.
- `StringTraits` - `Slot = uint32_t` (absolute file offset), `0` is empty.

`Insert()` rejects zero address keys (`0.0.0.0` and `::`) and
empty or null string keys by throwing an exception.

A trait supplies:

```cpp
using Slot;                                                // stored type
using LookupKey;                                           // caller's type
static constexpr bool uses_arena;
static uint64_t Hash(LookupKey, uint64_t seed);
static bool     IsEmpty(Slot);
static bool     Equals(Slot stored, LookupKey k, const char* arena);
```

The uniform `Equals` signature (with the arena pointer even for
non-arena traits) lets both specializations share code; the unused
parameter is optimized away.

## Hash functions (no external dependency)

All inlined in the header:

- **Splitmix64** for IPv4. Mixes `key ^ seed`. Good avalanche.
- **Hash128** for IPv6. Two rounds of splitmix over the two halves.
- **FNV-1a-64** for strings. Byte-at-a-time, ~1 GB/s, well-known.

None are cryptographic. The `seed` field in the header is randomized
per build (from `time() ^ pid` mixed with splitmix), so even an
attacker who knows the hash functions would need to predict or
observe the seed to craft collisions. For non-adversarial inputs
this is irrelevant; if the input is attacker-controlled, the seeded
input still raises the bar meaningfully.

## Builder -- two-pass

Rebuilds run in the master only; the temporary memory cost is
acceptable.

1. `Insert(k)` (or `Insert(k, value)`) accumulates keys into
   process-local storage (`std::vector<Slot>` for fixed-key traits,
   `std::vector<char>` + `std::vector<uint32_t>` for strings, plus an
   optional `std::vector<uint32_t>` of values). No deduplication at
   this stage.
2. `Publish()`:
   - Computes `capacity = choose_capacity(key_count)`.
   - Computes total file size = `sizeof(Header) + capacity * sizeof(Slot)
     + arena_bytes`.
   - Allocates a writable mapping at `<path>.tmp` via the
     `SharedRegion` helpers (open, ftruncate, mmap RW).
   - Writes header and arena.
   - Inserts each pending key via linear probing into the slot
     array, de-duplicating against already-placed keys. If values
     were supplied, also writes and publishes the parallel
     `<path>.aux` file before publishing the set (see
     `SharedHashTable` below).
   - `msync(MS_SYNC)` + `munmap` + `fsync` + `rename(tmp, final)`,
     all funneled through `commit_and_rename`.

The `WritableMapping` destructor discards an unpublished tmp file,
including when `commit_and_rename` throws. It does not undo files
already published, such as an aux file published before a later
failure publishing the set. Destructors do not run on a crash or
`SIGKILL`, which can leave temporary files behind.

## Reader

```cpp
SharedHashSetReader<Traits> r("/path/to/table");
bool hit = r.Contains(key);          // boolean form
uint32_t slot = r.Lookup(key);       // returns slot index or NO_MATCH
r.ForEachKey([](LookupKey k){ ... }); // visit every occupied key
```

The constructor opens read-only, mmaps `MAP_SHARED | PROT_READ`,
validates the header (magic, version, `sizeof(Slot)`, non-zero
capacity, file-size consistency, arena bounds when applicable), and
caches pointers to the slots and arena. The hot `Lookup` path is
linear probing:

```cpp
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
```

`Contains` is the single-bit form: `Lookup(k) != NO_MATCH`. The slot
index is what `SharedHashTable` indexes its sibling aux array with,
and is what the per-key iteration order is keyed on.

Linear probing wins over quadratic/double hashing here because of
cache behavior: walking `slots[i], slots[i+1], ...` through a packed
uint32_t array prefetches the next cache line automatically. At load
0.75 the average probe length is ~2.5 and most lookups hit a single
cache line.

`ForEachKey` walks slots in order, skipping empties, and invokes the
callback with the stored slot value (`uint32_t` for IPv4, `IPv6Key`
for IPv6) or, for arena traits, with a `const char*` into the arena.

## Why no tombstones

With a write-once builder, we never delete in place. That lets the
reader use only two states (empty / occupied) and skip the tombstone
bookkeeping that complicates the usual open-addressing code.

## Capacity bounds and size limits

- Slot index is returned as `uint32_t`, with `NO_MATCH = 0xFFFFFFFF`
  reserved as the miss sentinel. Capacity is therefore capped at
  `NO_MATCH - 1` (~4.29B slots), enforced in `Publish()`.
- String slots hold `uint32_t` absolute file offsets. Each string's
  starting offset must fit in 32 bits, so the header and slot array
  consume part of the roughly 4 GB addressable space before the
  arena begins. The builder currently casts offsets without checking
  this bound. Larger workloads require wider offsets and validation.
- On macOS there is no POSIX shm size inspection; mmap'd files are
  bounded only by the filesystem. For typical Zeek use cases we are
  comfortably in the low-megabyte range.

## SharedHashTable: pairing values with keys

`SharedHashTable` is a thin wrapper that lets each key carry a 32-bit
value (typically an offset into another region, e.g., a metadata
arena). The set itself is built using its value-bearing
`Insert(key, value)` form; the value is written to a sibling
`<path>.aux` file at the slot that ends up holding the key.

`<path>.aux` layout:

```
offset 0:                 AuxHeader  (64 bytes)
offset sizeof(AuxHeader): uint32_t value[capacity]
```

`AuxHeader` carries its own magic ("SHASHAUZ"), version, slot size,
and a `capacity` that must equal the paired set's capacity. The
reader validates that match on open.

The aux file is renamed into place before the set file; the pair is
not published atomically. A reader opening during replacement can
attach files from different builds, and matching capacities do not
prove they belong together. A later failure publishing the set can
also leave the new aux file in place. The intel plugin builds these
files inside an unpublished generation directory and publishes that
directory only after the whole bundle is complete.

Repeated inserts of a key retain the first inserted value.

The reader's `Lookup` returns the value:

```cpp
uint32_t slot = set.Lookup(k);
return slot == NO_MATCH ? NO_MATCH : aux_slots[slot];
```

`NO_MATCH` is overloaded: a miss returns it through the value
channel, and stored values are application-defined (the intel
plugin happens to use it as a "no chain" sentinel inside its
metadata region too, but that's a property of that data, not of the
table).

A builder's `Insert(k)` and `Insert(k, value)` cannot be mixed on a
single builder - `Publish()` enforces the lengths match.

## SharedMetaRegion: linked-list metadata arena

The intel plugin needs to attach K NUL-terminated strings (the
columns of `Intel::MetaData`) to each `(indicator, type)` pair, with
support for multiple metadata rows per pair (chained by an arena-
relative `prev_offset`). `SharedMetaRegion` is the file format that
backs that.

On-disk layout:

```
file offset 0
+--------------------------------------------------------------+
| MetaHeader (64 bytes)                                        |
|   magic="SHMETARN"  version  k  arena_offset  arena_used     |
+--------------------------------------------------------------+
| Field-offset table  (k bytes, one byte per row column)       |
|   fo[0]  fo[1]  fo[2]  ...  fo[k-1]                          |
|     each fo[i] = the Intel::MetaData FieldOffset that the    |
|     i'th column of every row maps to                         |
+--------------------------------------------------------------+
| Row arena  (arena_used bytes; rows packed back-to-back)      |
|                                                              |
|   Row Ra:                                                    |
|   +-------------+---------+---------+- - - - -+----------+   |
|   | prev_offset | str_0\0 | str_1\0 |   ...   | str_k-1\0|   |
|   |  (4 bytes,  |         |         |         |          |   |
|   |   unaligned)|         |         |         |          |   |
|   +-------------+---------+---------+- - - - -+----------+   |
|                                                              |
|   Row Rb:                                                    |
|   +-------------+---------+---------+- - - - -+----------+   |
|   | prev_offset | str_0\0 | str_1\0 |   ...   | str_k-1\0|   |
|   +-------------+---------+---------+- - - - -+----------+   |
|                                                              |
|   ...                                                        |
+--------------------------------------------------------------+
```

A row's offset (the value passed back to callers, and stored
externally as a chain head) is the offset of its `prev_offset` field
within the arena - arena-relative, not file-relative. `prev_offset`
itself is unaligned (its position depends on the lengths of the
strings preceding it) and is read byte-by-byte. `NO_MATCH`
(`0xFFFFFFFFu`) in `prev_offset` terminates a chain.

A chain of rows for one `(indicator, type)` pair, walked from a head
offset stored externally (e.g., a `SharedHashTable` aux slot or a
`SharedSubnetTrie` node value), looks like:

```
head -> Row Rn --prev_offset--> Row Rn-1 --prev_offset--> ... -> NO_MATCH
        ^ most recent insert                              ^ first insert
```

The K-byte field-offset table folds the column-to-`Intel::MetaData`
mapping into the file itself, so the reader does not need to be
told what columns the writer chose.

## SharedSubnetTrie: longest-prefix match

A binary trie of CIDR prefixes (separate v4 and v6 flavors), keyed
by the leading bits of the address. Each node carries an optional
`uint32_t` value plus two child indices; lookup walks the bits and
tracks the deepest valued node it passes - longest match wins.

Repeated inserts of the same prefix retain the last inserted value.

The implementation is straightforward (one node per bit walked),
chosen for read-side simplicity over throughput. A Poptrie or
similar would be a drop-in replacement if throughput becomes the
bottleneck.

Keys are stored as raw bytes in network order so bit indexing is
endian-safe and matches CIDR semantics directly.

## SharedRegion: the publish helpers

`SharedRegion.{h,cc}` factors the open / mmap / commit /
rename-or-discard plumbing out of every Builder. All four file
types (set, aux, meta, subnet trie) go through the same code path:

- `mmap_readonly(path, min_size, err_prefix)` - open a file
  read-only, fstat, validate min size, mmap. Throws on any failure;
  no resources leak in that case.
- `mmap_writable(final, total_bytes, err_prefix)` - open
  `final + ".tmp"`, ftruncate, mmap RW. Returns a
  `unique_ptr<WritableMapping>` whose destructor discards an
  unpublished tmp file, including on an exception.
- `commit_and_rename(mapping, err_prefix)` - msync, munmap, fsync,
  close, rename tmp -> final. An `msync` or `rename` failure throws
  and discards the tmp file. The results of `munmap`, `fsync`, and
  `close` are not checked; the parent directory is not synced.
- `unmap_readonly` / `discard_writable` - the failure-path
  counterparts, exposed for use by destructors.

This is where the atomic-publish discipline lives; individual
Builders just fill the bytes and call `commit_and_rename`.

## Code organization

`SharedHashSet.h` holds declarations plus the hot-path inline code:
hash primitives, trait predicates (`Hash`, `IsEmpty`, `Equals`), and
`SharedHashSetReader::Lookup` / `Contains` / `ForEachKey`. Everything
else - open/mmap/validate, insert accumulation, publish/rename -
lives in `SharedHashSet.cc`.

Templates are not fully defined in the header. Instead, the .cc has
explicit instantiations for `IPv4Traits`, `IPv6Traits`, and
`StringTraits`, and the header has matching `extern template`
declarations so client code doesn't pull in the definitions. To add
a new trait, instantiate it at the bottom of `SharedHashSet.cc` (and
`SharedHashTable.cc`, if the table form is wanted).

`SharedHashTable.{h,cc}` follows the same pattern - the hot
`Lookup` is inline in the header, the open/validate code is in the
.cc, and the same three flavors are explicitly instantiated.

`SharedMetaRegion`, `SharedSubnetTrie`, and `SharedRegion` are each
their own pair of files with the same shape.

## Style

This code follows Zeek-adjacent conventions:
Whitesmith braces, tabs at 8 columns,
80-column lines, CamelCase for methods, snake_case for members
without trailing underscores, spaces inside `if ( ... )`.
