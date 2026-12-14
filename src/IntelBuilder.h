// IntelBuilder.h
//
// Builder-side glue between Zeek's Intel framework and the shared
// hash-set library. Takes a handle returned by load_intel_file(),
// splits its indicators into per-type buckets, and writes one or
// more shared-hash files per type into the given data directory.

#pragma once

#include <cstdint>
#include <string>

namespace corelight {

// Returns true on success; false if the handle is bad (a reporter
// error has already been emitted).
bool build_from_handle(uint64_t handle, const std::string& data_dir);

}   // namespace corelight
