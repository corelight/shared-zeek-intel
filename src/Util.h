// Util.h
//
// Helper functionality.

#pragma once

#include <map>
#include <string>
#include <vector>

#include <zeek/Type.h>
#include <zeek/Val.h>

namespace corelight {

// Cached lookup of "Intel::Type".
extern zeek::EnumTypePtr intel_types;

// Cached lookup of the "Intel::MetaData" record type.
extern zeek::RecordTypePtr intel_metadata;

// Cached lookup of the "Intel::Item" record type.
extern zeek::RecordTypePtr intel_item;

// Cached lookup of "set[Intel::Item]".
extern zeek::TableTypePtr intel_item_set_type;

// Pre-built empty set[Intel::Item], returned by every subnet miss.
extern zeek::TableValPtr empty_item_set;


// Per-string-valued Intel::Type metadata keyed by EnumVal::Get().
// `filename` is the file-name suffix used by both writer and reader
// (e.g. "url", "domain"). `enum_val` is the cached EnumVal so callers
// can hand it to TableVal::Assign.
struct StringTypeInfo
	{
	std::string filename;
	zeek::EnumValPtr enum_val;
	};
extern std::map<zeek_int_t, StringTypeInfo> string_type_info;

// Cached EnumVals for the two non-string-keyed Intel::Type members
// the plugin treats specially.
extern zeek::EnumValPtr intel_addr_enum;
extern zeek::EnumValPtr intel_subnet_enum;
extern zeek_int_t intel_addr_type;
extern zeek_int_t intel_subnet_type;

// Idempotent. Cheap on subsequent calls. Populates everything above.
void ensure_intel_types();

// Single-level mkdir, removing an existing directory and its files first.
// Throws std::runtime_error on failure or when the path exists but is not
// a directory.
void ensure_empty_dir(const std::string& path);

// True iff path names an existing regular file.
bool file_exists(const std::string& path);

// Register a data_dir whose contents (and the directory itself) should
// be recursively removed at process exit. Called by load_intel_file
// and build_from_handle once they have actually written something
// under the given path. Repeated registrations of the same path are
// deduplicated.
void register_data_dir_for_cleanup(const std::string& path);

// Best-effort removal of a partially built directory. Does nothing if path
// isn't a directory. If removal fails, the directory stays registered for
// exit-time cleanup.
void discard_data_dir(const std::string& path);

// Rename a completely built tmp_dir to data_dir, replacing an existing
// data_dir, and move its exit-time cleanup registration along. Throws
// std::runtime_error on failure.
void commit_data_dir(const std::string& tmp_dir, const std::string& data_dir);

// Path of generation n under base_dir: "<base_dir>-<n>".
std::string generation_path(const std::string& base_dir, uint64_t n);

// Remove the directory of generation n under base_dir, including its
// files, and drop it from the exit-time cleanup set. A missing directory
// counts as removed. Throws std::runtime_error naming the first path that
// could not be removed. The generation then stays registered for
// exit-time cleanup.
void remove_generation(const std::string& base_dir, uint64_t n);

// Remove every directory named "<base_dir>-<digits>" or
// "<base_dir>-<digits>.tmp", i.e. all generations under base_dir including
// interrupted builds, regardless of which process built them. Other entries are
// left alone. Keeps going past failures and returns one message per
// generation that could not be removed.
std::vector<std::string> remove_stale_generations(const std::string& base_dir);

} // namespace corelight
