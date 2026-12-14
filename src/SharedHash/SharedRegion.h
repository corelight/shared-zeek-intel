// SharedRegion.h
//
// Low-level helpers shared across the read- and build- sides of the
// SharedHash* classes.

#pragma once

#include <cstddef>
#include <memory>
#include <string>

namespace shared_hash {

struct ReadOnlyMapping
	{
	int fd = -1;
	const void* map = nullptr;
	size_t size = 0;
	};

// Open path, fstat it, require at least min_size bytes, mmap
// PROT_READ | MAP_SHARED. Throws std::runtime_error on any failure;
// no resources leak in that case. err_prefix names the calling
// class for the thrown message (e.g. "SharedHashSetReader").
ReadOnlyMapping mmap_readonly(const std::string& path, size_t min_size,
			      const std::string& err_prefix);

// Tear down a mapping returned by mmap_readonly. Safe on partially
// populated state (zeroed fd / null map).
void unmap_readonly(ReadOnlyMapping& m);


struct WritableMapping
	{
	int fd = -1;
	void* map = nullptr;
	size_t size = 0;
	std::string tmp_path;
	std::string final_path;

	~WritableMapping();
	};

// Open final_path + ".tmp" for writing, ftruncate it to total_bytes,
// and mmap it PROT_READ | PROT_WRITE | MAP_SHARED. Throws
// std::runtime_error on failure with a message naming err_prefix and
// the path; partial state is cleaned up automatically before the throw.
// The caller is responsible for filling the mapping and then either
// committing it via commit_and_rename or letting it go out of scope
// (which discards the tmp file via the destructor).
std::unique_ptr<WritableMapping>
mmap_writable(const std::string& final_path, size_t total_bytes,
	      const std::string& err_prefix);

// msync the mapping, munmap, fsync, close, rename tmp -> final. On
// success the mapping is fully torn down; the unique_ptr is consumed.
// On failure, cleans up the tmp file and throws.
void commit_and_rename(std::unique_ptr<WritableMapping> m,
		       const std::string& err_prefix);

// Tear down without committing: munmap if mapped, close fd, unlink the
// tmp file. Used by ~WritableMapping; exposed here so destructor and
// failure paths share one implementation.
void discard_writable(WritableMapping& m);

}   // namespace shared_hash
