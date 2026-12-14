#include "IntelFile.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <zeek/ID.h>
#include <zeek/Reporter.h>
#include <zeek/Type.h>
#include <zeek/Val.h>
#include <zeek/ZeekString.h>

#include "SharedHash/SharedMetaRegion.h"
#include "Util.h"

using namespace std;
using namespace zeek;

namespace corelight {

// One stored row of MetaData. `cols` holds the kept-column strings for this
// row in the order dictated by schemas[schema_id]; columns from the input
// file that don't map to a usable Intel::MetaData field were dropped at
// load time. `schema_id` indexes into IntelGroup::schemas, so the build
// path can recover which MetaData FieldOffset each cols[i] corresponds to.
struct MDRow
	{
	uint32_t schema_id;
	vector<string> cols;
	};

// Per-load storage. One IntelGroup is appended per successful
// load_intel_file; the handle returned to Zeek is the index in
// g_groups. load_additional_file appends additional rows (and a new
// schema) to an existing group. Freed entries are reset to nullptr
// so existing handles retain their indices.
struct IntelGroup
	{
	// One entry per call to load_intel_file/load_additional_file
	// against this handle. Each schema is a vector of Intel::MetaData
	// FieldOffsets, one per kept column (in column order), recording
	// what schemas[s][i] maps to for any row stored with schema_id=s.
	vector<vector<int>> schemas;

	// Maps each distinct (indicator, type) pair to its index in
	// `md_chains`. The outer key is column 0 (the indicator string);
	// the inner key is column 1 resolved to its Intel::Type enum
	// integer (EnumVal::Get()). A repeated pair resolves to the same
	// index, so its rows accumulate in one chain.
	unordered_map<string, map<zeek_int_t, uint32_t>> chain_index;

	// One meta-data chain per (indicator, type) pair: the meta-data
	// rows attached to that pair. Rows in the same chain may carry
	// different schema_ids when they came from different loads against
	// this handle.
	vector<vector<MDRow>> md_chains;

	// Per-(indicator, type) arena offset of the head (most recently
	// inserted) row of that pair's chain in the shared metadata region.
	// Same outer/inner-key shape as chain_index; set by
	// publish_meta_region. Used by the build path to populate the
	// SharedHashTable's aux array.
	unordered_map<string, map<zeek_int_t, uint32_t>> chain_heads;

	// Per-row parse errors. The first element is the row index
	// (counting both accepted and rejected rows in input order
	// for the most recent load); the second is the human-readable
	// reason. Cleared at the start of each load_additional_file
	// call so the error BiFs always describe the most recent load.
	vector<pair<int, string>> errors;
	};

vector<unique_ptr<IntelGroup>> g_groups;

static bool is_valid_handle(const char* caller, uint64_t handle);

RecordTypePtr info_type;
int fo_loaded, fo_nrow, fo_ntrunc, fo_fields,
    fo_num_expected, fo_num_missing, fo_handle;
VectorTypePtr fields_type;

int find_offset(const char* field)
	{
	int off = info_type->FieldOffset(field);
	if ( off < 0 )
		reporter->InternalError(
			"Corelight::SharedIntel::IntelFileInfo missing field %s",
			field);
	return off;
	}

static void init()
	{
	info_type = id::find_type<RecordType>("Corelight::SharedIntel::IntelFileInfo");

	fo_loaded = find_offset("loaded");
	fo_nrow = find_offset("nrow");
	fo_ntrunc = find_offset("ntrunc");
	fo_fields = find_offset("fields");
	fo_num_expected = find_offset("num_expected_fields");
	fo_num_missing = find_offset("num_missing_fields");
	fo_handle = find_offset("handle");

	fields_type = info_type->GetFieldType<VectorType>(fo_fields);
	}

static void fill_info(RecordVal* info, bool loaded, uint64_t nrow,
		      uint64_t ntrunc, const vector<string>& fields,
		      uint64_t num_expected, uint64_t num_missing,
		      optional<uint64_t> handle)
	{
	info->Assign(fo_loaded, val_mgr->Bool(loaded));
	info->Assign(fo_nrow, val_mgr->Count(nrow));
	info->Assign(fo_ntrunc, val_mgr->Count(ntrunc));
	info->Assign(fo_num_expected, val_mgr->Count(num_expected));
	info->Assign(fo_num_missing, val_mgr->Count(num_missing));

	auto fv = make_intrusive<VectorVal>(fields_type);
	for ( const auto& s : fields )
		fv->Append(make_intrusive<StringVal>(s));

	info->Assign(fo_fields, fv);

	if ( handle )
		info->Assign(fo_handle, val_mgr->Count(*handle));
	}

RecordValPtr make_info(bool loaded, uint64_t nrow, uint64_t ntrunc,
		       const vector<string>& fields,
		       uint64_t num_expected, uint64_t num_missing,
		       optional<uint64_t> handle)
	{
	auto info = make_intrusive<RecordVal>(info_type);
	fill_info(info.get(), loaded, nrow, ntrunc, fields, num_expected,
		  num_missing, handle);
	return info;
	}

// Trim a single trailing \n, and if preceded by \r trim that too.
void strip_eol(string& s)
	{
	if ( ! s.empty() && s.back() == '\n' )
		{
		s.pop_back();
		if ( ! s.empty() && s.back() == '\r' )
			s.pop_back();
		}
	}

// Tab-split 's' into 'out'. Empty string -> one empty token. A bare
// "-" in any field becomes "".
void split_tabs(const string& s, vector<string>& out)
	{
	out.clear();

	size_t start = 0;
	while ( true )
		{
		size_t tab = s.find('\t', start);
		string tok = (tab == string::npos) ?
				s.substr(start) : s.substr(start, tab - start);

		if ( tok == "-" )
			tok.clear();

		out.push_back(std::move(tok));

		if ( tab == string::npos )
			break;

		start = tab + 1;
		}
	}

// Parse the mandatory #fields header into out_fields. On any problem, emits
// a reporter error mentioning path and returns false; caller should abandon
// the load.
bool parse_fields_header(const string& line, const string& path,
			 vector<string>& out_fields)
	{
	static const string kFieldsTag = "#fields\t";

	if ( line.compare(0, kFieldsTag.size(), kFieldsTag) != 0 )
		{
		reporter->Error("intel file %s missing #fields header",
				path.c_str());
		return false;
		}

	split_tabs(line.substr(kFieldsTag.size()), out_fields);

	if ( out_fields.size() < 3 )
		{
		reporter->Error(
			"intel file %s #fields header has fewer than 3 columns",
			path.c_str());
		return false;
		}

	return true;
	}

// FieldOffset for a column header. Real Intel::MetaData field names
// never contain '.', so we strip a leading "meta." if present before
// looking the name up.
int meta_field_offset(const string& name)
	{
	static const string kMetaPrefix = "meta.";
	const char* lookup = name.c_str();

	if ( name.compare(0, kMetaPrefix.size(), kMetaPrefix) == 0 )
		lookup += kMetaPrefix.size();

	return intel_metadata->FieldOffset(lookup);
	}

// Whether a MetaData field's type is one we know how to convert
// from the input file's tab-separated string form.
bool is_convertible_meta_type(int meta_offset)
	{
	static const set<TypeTag> ok = {
		TYPE_STRING, TYPE_BOOL, TYPE_COUNT, TYPE_INT, TYPE_ENUM,
		TYPE_DOUBLE,
	};
	auto tag = intel_metadata->GetFieldType(meta_offset)->Tag();
	return ok.count(tag) > 0;
	}

// Insert one MDRow into the meta-region builder. Pads the row's cols out
// to length k by writing each col into the slot named by its schema's
// col_to_field mapping; the rest stay empty. Returns the offset of the new
// row, suitable for use as `prev` for the next insert in the same chain.
static uint32_t insert_md_row(shared_hash::SharedMetaRegionBuilder& b,
			      const MDRow& mr,
			      const vector<uint32_t>& col_to_field,
			      uint32_t k, uint32_t prev)
	{
	vector<string> padded_cols(k);
	for ( size_t j = 0; j < mr.cols.size(); ++j )
		padded_cols[col_to_field[j]] = mr.cols[j];
	return b.Insert(padded_cols, prev);
	}

// Build and publish the per-handle shared metadata region. Each row in
// each chain in md_chains becomes one row in the region; rows in the
// same chain link via prev_offset, with the most recently inserted row
// at the head. Rows from different loads can carry different schemas;
// the region's K columns are the union of all FieldOffsets seen across
// the group's schemas, and per-row strings not present in a row's
// schema are stored as empty placeholders. As a side effect, populates
// group.chain_heads with the head offset of each chain so the build
// path can wire the SharedHashTable's aux array.
static void publish_meta_region_impl(IntelGroup& group, const string& data_dir)
	{
	// All FieldOffsets across all schemas, in first-seen order.
	vector<int> all_fields;
	set<int> seen;
	for ( const auto& schema : group.schemas )
		for ( int off : schema )
			if ( seen.insert(off).second )
				all_fields.push_back(off);

	// schema_col_to_field_idx[s][j] is the index into all_fields at
	// which schemas[s][j] lives.
	vector<vector<uint32_t>> schema_col_to_field_idx(group.schemas.size());
	for ( size_t s = 0; s < group.schemas.size(); ++s )
		{
		auto& schema = group.schemas[s];
		auto& col_to_field = schema_col_to_field_idx[s];
		col_to_field.reserve(schema.size());
		for ( int off : schema )
			{
			auto it = find(all_fields.begin(),
				       all_fields.end(), off);
			col_to_field.push_back(uint32_t(it - all_fields.begin()));
			}
		}

	// Compute total bytes. Every row contributes 4 bytes (prev_offset)
	// plus K NUL-terminated strings: known columns supply their actual
	// string from cols[]; columns absent from this row's schema get a
	// single NUL.
	uint32_t k = all_fields.size();
	uint64_t total = 0;
	for ( const auto& chain : group.md_chains )
		for ( const auto& mr : chain )
			{
			total += 4 + k;
			for ( const auto& s : mr.cols )
				total += s.size();
			}

	vector<uint8_t> field_recoffs;
	field_recoffs.reserve(k);
	for ( int off : all_fields )
		field_recoffs.push_back(uint8_t(off));

	string path = data_dir + "/meta";
	shared_hash::SharedMetaRegionBuilder b(path, field_recoffs, total);

	// Drive iteration through chain_index so we can remember the
	// (indicator, type) -> head-offset mapping for the build path.
	for ( const auto& [indicator, by_type] : group.chain_index )
		for ( auto [type_idx, chain_idx] : by_type )
			{
			const auto& chain = group.md_chains[chain_idx];
			uint32_t prev = shared_hash::NO_MATCH;
			for ( const auto& mr : chain )
				{
				auto si = mr.schema_id;
				auto& c2f = schema_col_to_field_idx[si];
				prev = insert_md_row(b, mr, c2f, k, prev);
				}

			// `prev` now holds the head (most recent insert);
			// stash it for the build path.
			group.chain_heads[indicator][type_idx] = prev;
			}

	b.Publish();
	}

bool publish_meta_region(uint64_t handle, const string& data_dir)
	{
	if ( ! is_valid_handle("publish_meta_region", handle) )
		return false;

	publish_meta_region_impl(*g_groups[handle], data_dir);
	return true;
	}

// Resolve fields[2..] against Intel::MetaData. out_schema gets the
// FieldOffset of each kept column in column order; out_kept_inputs gets
// the matching col2-onward indices (so a row's kept value for column j
// lives at row[2 + out_kept_inputs[j]]). Columns that don't name a MetaData
// field, or name one of an unconvertible type, are dropped from both
// vectors.  meta.source is the only required metadata column (it is the only
// non-&optional field in Intel::MetaData); if it is absent or names an
// unconvertible type the load fails. On success,
// out_num_expected gets the number of distinct MetaData fields the file
// covers, and out_num_missing gets the rest of NumFields().
bool compute_schema(const vector<string>& fields, const string& path,
		    vector<int>& out_schema,
		    vector<size_t>& out_kept_inputs,
		    uint64_t& out_num_expected, uint64_t& out_num_missing)
	{
	const auto& meta = intel_metadata;

	out_schema.clear();
	out_kept_inputs.clear();

	for ( size_t i = 2; i < fields.size(); ++i )
		{
		int off = meta_field_offset(fields[i]);
		if ( off < 0 )
			{
			reporter->Warning(
				"intel file %s: dropping column %s, not an "
				"Intel::MetaData field",
				path.c_str(), fields[i].c_str());
			continue;
			}
		if ( ! is_convertible_meta_type(off) )
			{
			reporter->Warning(
				"intel file %s: dropping column %s of "
				"unsupported type %s",
				path.c_str(), fields[i].c_str(),
				type_name(meta->GetFieldType(off)->Tag()));
			continue;
			}
		out_schema.push_back(off);
		out_kept_inputs.push_back(i - 2);
		}

	// meta.source is the only non-&optional field in Intel::MetaData, so
	// require it to be present by name rather than by position.
	int source_off = meta->FieldOffset("source");
	bool source_present = std::find(out_schema.begin(), out_schema.end(),
	                                source_off) != out_schema.end();
	if ( ! source_present )
		{
		reporter->Error("intel file %s is missing required column meta.source",
		                path.c_str());
		return false;
		}

	set<int> distinct_offsets(out_schema.begin(), out_schema.end());
	out_num_expected = uint64_t(distinct_offsets.size());
	out_num_missing = uint64_t(meta->NumFields()) - out_num_expected;

	return true;
	}

struct LoadStats
	{
	vector<string> fields;
	uint64_t num_expected = 0;
	uint64_t num_missing = 0;
	uint64_t nrow = 0;
	uint64_t ntrunc = 0;
	};

// Reads the rows of `path` into `group`, appending them under a fresh
// schema_id. On a fatal error (open/empty/bad header/missing or unusable
// meta.source column), emits a reporter error and returns false; group
// and *out are left untouched in that case. On success, fills *out with
// the per-call statistics.
//
// Per-row parse errors append to group->errors. To make the error
// BiFs describe just *this* call, the caller is expected to clear
// group->errors before invoking.
static bool read_into_group(const string& path, IntelGroup& group,
			    LoadStats* out)
	{
	FILE* f = fopen(path.c_str(), "r");
	if ( ! f )
		{
		reporter->Error("could not open intel file %s", path.c_str());
		return false;
		}

	char* buf = nullptr;
	size_t cap = 0;
	ssize_t n;

	// Header line.
	n = getline(&buf, &cap, f);
	if ( n < 0 )
		{
		reporter->Error("intel file %s is empty", path.c_str());
		free(buf);
		fclose(f);
		return false;
		}

	string line(buf, n);
	strip_eol(line);

	vector<string> fields;
	if ( ! parse_fields_header(line, path, fields) )
		{
		free(buf);
		fclose(f);
		return false;
		}

	vector<int> schema;
	vector<size_t> kept_inputs;
	uint64_t num_expected = 0, num_missing = 0;
	if ( ! compute_schema(fields, path, schema, kept_inputs,
			      num_expected, num_missing) )
		{
		free(buf);
		fclose(f);
		return false;
		}

	uint32_t schema_id = group.schemas.size();
	group.schemas.push_back(schema);

	uint64_t nrow = 0, ntrunc = 0;

	// Cache for the typical case where consecutive rows share the
	// same Intel::Type identifier in column 1.
	string last_type_str;
	zeek_int_t last_type_idx = 0;

	while ( (n = getline(&buf, &cap, f)) != -1 )
		{
		string line(buf, n);
		strip_eol(line);

		vector<string> row;
		split_tabs(line, row);

		size_t want = fields.size();
		int row_idx = int(nrow + ntrunc);

		if ( row.size() != want )
			{
			string cmp = row.size() < want ? "few" : "many";
			group.errors.emplace_back(
				row_idx, "too " + cmp + " fields (" +
				to_string(row.size()) + " vs " +
				to_string(want) + ")");
			++ntrunc;
			continue;
			}

		zeek_int_t type_idx;
		auto& r1 = row[1];
		if ( r1 == last_type_str )
			type_idx = last_type_idx;
		else
			{
			auto id = zeek::detail::lookup_ID(r1.c_str(), "");
			if ( ! id || id->GetType() != intel_types )
				{
				group.errors.emplace_back(row_idx,
						"column 2 (" + r1 +
						") is not a valid Intel::Type");
				++ntrunc;
				continue;
				}

			type_idx = id->GetVal()->AsEnumVal()->Get();
			last_type_str = r1;
			last_type_idx = type_idx;
			}

		auto& by_type = group.chain_index[row[0]];
		auto [it, inserted] = by_type.try_emplace(type_idx,
				uint32_t(group.md_chains.size()));
		if ( inserted )
			group.md_chains.emplace_back();

		MDRow mr;
		mr.schema_id = schema_id;
		mr.cols.reserve(kept_inputs.size());
		for ( size_t j : kept_inputs )
			mr.cols.push_back(std::move(row[2 + j]));

		group.md_chains[it->second].push_back(std::move(mr));
		++nrow;
		}

	free(buf);
	fclose(f);

	out->fields = std::move(fields);
	out->num_expected = num_expected;
	out->num_missing = num_missing;
	out->nrow = nrow;
	out->ntrunc = ntrunc;

	return true;
	}

RecordValPtr load_intel_file(const string& path)
	{
	static int did_init = 0;
	if ( ++did_init == 1 )
		init();

	auto group = make_unique<IntelGroup>();
	uint64_t handle = g_groups.size();

	LoadStats stats;
	if ( ! read_into_group(path, *group, &stats) )
		return make_info(false, 0, 0, {}, 0, 0, nullopt);

	g_groups.push_back(std::move(group));
	return make_info(true, stats.nrow, stats.ntrunc, stats.fields,
			 stats.num_expected, stats.num_missing, handle);
	}

bool load_additional_file(uint64_t handle, const string& path,
			  RecordVal* info)
	{
	if ( ! is_valid_handle("load_additional_file", handle) )
		return false;

	auto& group = *g_groups[handle];
	group.errors.clear();

	LoadStats stats;
	if ( ! read_into_group(path, group, &stats) )
		return false;

	fill_info(info, true, stats.nrow, stats.ntrunc, stats.fields,
		  stats.num_expected, stats.num_missing, handle);
	return true;
	}

// Sanity-check a load handle. On a bad handle, emits a reporter
// error mentioning `caller` and returns false. Callers use the
// pattern `if ( ! is_valid_handle("foo", h) ) return ...;`.
static bool is_valid_handle(const char* caller, uint64_t handle)
	{
	if ( handle < g_groups.size() && g_groups[handle] )
		return true;

	reporter->Error("%s: invalid handle %llu", caller,
			(unsigned long long)handle);
	return false;
	}

bool for_each_indicator(uint64_t handle,
			function<void(const string&, zeek_int_t, uint32_t)> fn)
	{
	if ( ! is_valid_handle("for_each_indicator", handle) )
		return false;

	const auto& group = *g_groups[handle];
	for ( const auto& [indicator, by_type] : group.chain_heads )
		for ( const auto& [type_idx, chain_head] : by_type )
			fn(indicator, type_idx, chain_head);

	return true;
	}

void free_intel_file(uint64_t handle)
	{
	if ( ! is_valid_handle("free_intel_file", handle) )
		return;

	g_groups[handle].reset();
	}

void discard_intel_file(uint64_t handle)
	{
	if ( handle < g_groups.size() )
		g_groups[handle].reset();
	}

void print_intel_errors(uint64_t handle)
	{
	if ( ! is_valid_handle("print_intel_errors", handle) )
		return;

	const auto& group = *g_groups[handle];
	for ( const auto& [row_idx, msg] : group.errors )
		printf("row %d: %s\n", row_idx, msg.c_str());
	}

VectorValPtr intel_error_rows(uint64_t handle, uint64_t max_entries)
	{
	static auto vec_type = id::find_type<VectorType>("index_vec");
	auto out = make_intrusive<VectorVal>(vec_type);

	if ( ! is_valid_handle("intel_error_rows", handle) )
		return out;

	const auto& group = *g_groups[handle];
	uint64_t n = std::min<uint64_t>(group.errors.size(), max_entries);
	for ( uint64_t i = 0; i < n; ++i )
		out->Append(val_mgr->Count(uint64_t(group.errors[i].first)));

	return out;
	}

VectorValPtr intel_error_msgs(uint64_t handle, uint64_t max_entries)
	{
	static auto vec_type = id::find_type<VectorType>("string_vec");
	auto out = make_intrusive<VectorVal>(vec_type);

	if ( ! is_valid_handle("intel_error_msgs", handle) )
		return out;

	const auto& group = *g_groups[handle];
	uint64_t n = std::min<uint64_t>(group.errors.size(), max_entries);
	for ( uint64_t i = 0; i < n; ++i )
		out->Append(make_intrusive<StringVal>(group.errors[i].second));

	return out;
	}

} // namespace corelight
