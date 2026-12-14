// IntelFile.h
//
// Read a Zeek-style tab-separated intel file into a per-load entry
// kept in a process-wide vector, and return a summary record (with a
// handle into the vector) to Zeek.
//
// File format:
//   - Mandatory first line: "#fields\t<name>\t<name>\t..."
//     with at least three columns: indicator, Intel::Type, plus one
//     or more metadata columns.
//
//   - Subsequent lines are tab-separated values.
//
//   - A bare "-" is translated to an empty string.
//
//   - Lines with the wrong column count, or whose second column is
//     not a valid Intel::Type identifier, are kept on the per-entry
//     error list and counted in ntrunc, but do NOT enter the row map.
//
// The parsed rows for each load live in this TU only; Zeek sees just
// the summary record and the handle.

#pragma once

#include <cstdint>
#include <functional>
#include <string>

#include <zeek/Val.h>

namespace corelight {

// Main entry point. Allocates a new handle on success and populates
// the returned record with it. The load only fills in-process state;
// nothing is written to disk until build_from_handle runs. On open
// failure or missing/malformed #fields header, emits a reporter
// error and returns a loaded=false record with handle unset.
zeek::RecordValPtr load_intel_file(const std::string& path);

// Append the rows of `path` to an existing handle. The new file's #fields
// header is independent of any previously-loaded file's: columns common to
// multiple loads are unified at build time, and a row's missing columns are
// stored as empty strings. On success, overwrites the per-call fields of
// `info` (nrow, ntrunc, fields, num_expected_fields, num_missing_fields,
// loaded=T, handle) to describe just this call and returns true. On a bad
// handle or a fatal load failure (open / empty / malformed #fields header /
// unusable first-three meta columns), emits a reporter error, leaves `info`
// untouched, and returns false; the existing rows on the handle are
// retained either way. Per-row parse errors of the new load replace any
// errors stashed from a previous load on the same handle, so the error
// BiFs always describe the most recent call.
bool load_additional_file(uint64_t handle, const std::string& path,
			  zeek::RecordVal* info);

// Build and publish the shared metadata region for the given handle
// into <data_dir>/meta. Called from build_from_handle. Returns false
// (and emits a reporter error) on a bad handle.
bool publish_meta_region(uint64_t handle, const std::string& data_dir);

// Release the storage backing a handle previously returned by
// load_intel_file. Subsequent uses of the same handle are an error.
void free_intel_file(uint64_t handle);

// Like free_intel_file, but silently ignores a handle that is already
// invalid. For failure paths that may run after the handle was freed.
void discard_intel_file(uint64_t handle);

// Print the per-row parse errors collected for the given handle to
// stdout, one per line. Each line shows the row number (counting
// both accepted and rejected rows in input order) and a human-
// readable reason. Bad handle: emits a reporter error, no print.
void print_intel_errors(uint64_t handle);

// Return the row numbers of the per-row parse errors collected
// under `handle`, capped at `max_entries`. A row number counts both
// accepted and rejected rows in input order. Bad handle: emits a
// reporter error and returns an empty vector.
zeek::VectorValPtr intel_error_rows(uint64_t handle, uint64_t max_entries);

// Same shape, but returns the human-readable error reason strings.
// The two BiFs called with the same `max_entries` return vectors
// whose elements line up 1:1.
zeek::VectorValPtr intel_error_msgs(uint64_t handle, uint64_t max_entries);

// For each (indicator string, Intel::Type enum integer) pair stored
// under the given handle, invoke fn(indicator, type_idx, chain_head),
// where chain_head is the arena offset of the head row of that
// pair's chain in the shared metadata region. Returns false (and
// emits a reporter error) on a bad handle.
bool for_each_indicator(uint64_t handle,
			std::function<void(const std::string&,
					   zeek_int_t, uint32_t)> fn);

} // namespace corelight
