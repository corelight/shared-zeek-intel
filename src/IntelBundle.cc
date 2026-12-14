#include "IntelBundle.h"

#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>

#include <zeek/Reporter.h>
#include <zeek/ZeekString.h>

#include "Util.h"

using namespace zeek;

namespace corelight {

// Build one Intel::MetaData record from the row at row_off. Each
// column's destination FieldOffset is read from the meta region's
// inline field-offset table (set by the writer at publish time).
RecordValPtr make_meta_record(const shared_hash::SharedMetaRegionReader& meta,
                              uint32_t row_off)
	{
	auto rec = make_intrusive<RecordVal>(intel_metadata);
	uint32_t k = meta.K();

	for ( uint32_t i = 0; i < k; ++i )
		{
		int meta_off = meta.FieldRecOffset(i);
		const char* s = meta.Field(row_off, i);
		if ( s[0] == '\0' )
			continue; // missing meta-data value

		const auto& ft = intel_metadata->GetFieldType(meta_off);

		switch ( ft->Tag() ) {
		case TYPE_STRING:
			rec->Assign(meta_off, make_intrusive<StringVal>(s));
			break;

		case TYPE_BOOL:
			{
			bool b = (strcmp(s, "T") == 0 ||
				  strcmp(s, "true") == 0 ||
				  strcmp(s, "1") == 0);
			rec->Assign(meta_off, val_mgr->Bool(b));
			break;
			}

		case TYPE_COUNT:
			{
			char* end = nullptr;
			unsigned long long v = strtoull(s, &end, 10);
			if ( end != s && *end == '\0' )
				rec->Assign(meta_off, val_mgr->Count(v));
			break;
			}

		case TYPE_INT:
			{
			char* end = nullptr;
			long long v = strtoll(s, &end, 10);
			if ( end != s && *end == '\0' )
				rec->Assign(meta_off, val_mgr->Int(v));
			break;
			}

		case TYPE_DOUBLE:
			{
			char* end = nullptr;
			double v = strtod(s, &end);
			if ( end != s && *end == '\0' )
				rec->Assign(meta_off,
					    make_intrusive<DoubleVal>(v));
			break;
			}

		case TYPE_ENUM:
			{
			// Stored value is the fully-qualified enum name
			// (e.g. "Intel::IN_ANYWHERE"); resolve it back to
			// the EnumVal. Unknown names are dropped.
			auto et = ft->AsEnumType();
			zeek_int_t idx = et->Lookup(s);
			if ( idx != -1 )
				rec->Assign(meta_off, et->GetEnumVal(idx));
			break;
			}

		default:
			break;
		}
		}

	return rec;
	}

IntelBundle::IntelBundle(const std::string& data_dir)
	{
	std::string addr = data_dir + "/addr";
	if ( file_exists(addr + ".v4") )
		v4 = std::make_unique<shared_hash::IPv4HashTableReader>(
			addr + ".v4");

	if ( file_exists(addr + ".v6") )
		v6 = std::make_unique<shared_hash::IPv6HashTableReader>(
			addr + ".v6");

	std::string subnet = data_dir + "/subnet";
	if ( file_exists(subnet + ".v4") )
		subnet_v4 = std::make_unique<shared_hash::IPv4SubnetTrieReader>(
			subnet + ".v4");
	if ( file_exists(subnet + ".v6") )
		subnet_v6 = std::make_unique<shared_hash::IPv6SubnetTrieReader>(
			subnet + ".v6");

	for ( const auto& [type_idx, info] : string_type_info )
		{
		std::string path = data_dir + "/" + info.filename;
		if ( file_exists(path) )
			by_type[type_idx] =
				std::make_unique<shared_hash::StringHashTableReader>(
					path);
		}

	std::string meta_path = data_dir + "/meta";
	if ( ! file_exists(meta_path) )
		throw std::runtime_error(
			"bundle missing required meta region: " +
			meta_path);

	meta = std::make_unique<shared_hash::SharedMetaRegionReader>(
		meta_path);

	// The meta region stores, per column, the Intel::MetaData
	// FieldOffset that the writer assigned it. Those offsets are only
	// meaningful for the record type the writer had, so a bundle built
	// by a process that extended Intel::MetaData (via
	// "redef record Intel::MetaData += { ... }") can name offsets past
	// the end of our own record type. make_meta_record would then index
	// out of bounds on every hit, so reject the bundle up front instead.
	int nfields = intel_metadata->NumFields();
	uint32_t k = meta->K();

	for ( uint32_t i = 0; i < k; ++i )
		{
		int off = meta->FieldRecOffset(i);
		if ( off < nfields )
			continue;

		throw std::runtime_error(
			"meta region column " + std::to_string(i) +
			" maps to Intel::MetaData field offset " +
			std::to_string(off) + ", but this node's " +
			"Intel::MetaData has only " +
			std::to_string(nfields) + " fields; the "
			"bundle was built against a different "
			"Intel::MetaData layout");
		}
	}

TableValPtr IntelBundle::Lookup(const IPAddr& a) const
	{
	const uint32_t* bytes;
	int n = a.GetBytes(&bytes);

	uint32_t row_off = shared_hash::NO_MATCH;

	if ( n == 1 && v4 )
		row_off = v4->Lookup(bytes[0]);

	else if ( n == 4 && v6 )
		{
		shared_hash::IPv6Key k;
		k.hi = (uint64_t(bytes[0]) << 32) | bytes[1];
		k.lo = (uint64_t(bytes[2]) << 32) | bytes[3];
		row_off = v6->Lookup(k);
		}

	if ( row_off == shared_hash::NO_MATCH )
		return empty_item_set;

	auto items = make_intrusive<TableVal>(intel_item_set_type);
	auto indicator = make_intrusive<StringVal>(a.AsString());
	uint32_t off = row_off;
	while ( off != shared_hash::NO_MATCH )
		{
		auto item = make_intrusive<RecordVal>(intel_item);
		item->Assign(0, indicator);
		item->Assign(1, intel_addr_enum);
		item->Assign(2, make_meta_record(*meta, off));
		items->Assign(std::move(item), nullptr);
		off = meta->PrevOffset(off);
		}

	return items;
	}

TableValPtr IntelBundle::Lookup(std::string_view indicator,
				zeek_int_t type_idx) const
	{
	if ( indicator.find('\0') != std::string_view::npos )
		return empty_item_set;

	auto it = by_type.find(type_idx);
	if ( it == by_type.end() )
		return empty_item_set;

	std::string key(indicator);
	uint32_t row_off = it->second->Lookup(key.c_str());
	if ( row_off == shared_hash::NO_MATCH )
		return empty_item_set;

	auto items = make_intrusive<TableVal>(intel_item_set_type);
	auto ind_val = make_intrusive<StringVal>(key);
	auto type_enum = intel_types->GetEnumVal(type_idx);
	uint32_t off = row_off;
	while ( off != shared_hash::NO_MATCH )
		{
		auto item = make_intrusive<RecordVal>(intel_item);
		item->Assign(0, ind_val);
		item->Assign(1, type_enum);
		item->Assign(2, make_meta_record(*meta, off));
		items->Assign(std::move(item), nullptr);
		off = meta->PrevOffset(off);
		}

	return items;
	}

TableValPtr IntelBundle::LookupSubnet(const IPAddr& a) const
	{
	const uint32_t* bytes;
	int n = a.GetBytes(&bytes);
	uint32_t prefix_len = 0;
	uint32_t row_off = shared_hash::NO_MATCH;
	StringValPtr indicator;

	if ( n == 1 && subnet_v4 )
		{
		shared_hash::IPv4SubnetKey k;
		memcpy(k.bytes, bytes, 4);
		row_off = subnet_v4->Lookup(k, prefix_len);
		if ( row_off != shared_hash::NO_MATCH )
			{
			uint32_t word;
			memcpy(&word, k.bytes, 4);
			IPAddr prefix_addr(IPv4, &word, IPAddr::Network);
			indicator = make_intrusive<StringVal>(
				IPPrefix(prefix_addr, prefix_len).AsString());
			}
		}
	else if ( n == 4 && subnet_v6 )
		{
		shared_hash::IPv6SubnetKey k;
		memcpy(k.bytes, bytes, 16);
		row_off = subnet_v6->Lookup(k, prefix_len);
		if ( row_off != shared_hash::NO_MATCH )
			{
			uint32_t words[4];
			memcpy(words, k.bytes, 16);
			IPAddr prefix_addr(IPv6, words, IPAddr::Network);
			indicator = make_intrusive<StringVal>(
				IPPrefix(prefix_addr, prefix_len).AsString());
			}
		}

	if ( row_off == shared_hash::NO_MATCH )
		return empty_item_set;

	auto items = make_intrusive<TableVal>(intel_item_set_type);
	uint32_t off = row_off;
	while ( off != shared_hash::NO_MATCH )
		{
		auto item = make_intrusive<RecordVal>(intel_item);
		item->Assign(0, indicator);
		item->Assign(1, intel_subnet_enum);
		item->Assign(2, make_meta_record(*meta, off));
		items->Assign(std::move(item), nullptr);
		off = meta->PrevOffset(off);
		}

	return items;
	}

// IPAddr from a network-order uint32_t (IPv4) or 4-word buffer (IPv6).
static AddrValPtr addr_from_v4_word(uint32_t net_word)
	{
	return make_intrusive<AddrVal>(IPAddr(IPv4, &net_word, IPAddr::Network));
	}

static AddrValPtr addr_from_v6_words(const uint32_t* net_words)
	{
	return make_intrusive<AddrVal>(
		IPAddr(IPv6, net_words, IPAddr::Network));
	}

VectorValPtr IntelBundle::FetchAddrs() const
	{
	static auto vec_type = id::find_type<VectorType>("addr_vec");
	auto out = make_intrusive<VectorVal>(vec_type);

	if ( v4 )
		v4->ForEachKey([&](uint32_t k)
			{
			// `k` was stored as the same network-order uint32
			// the writer got from IPAddr::GetBytes.
			out->Append(addr_from_v4_word(k));
			});

	if ( v6 )
		v6->ForEachKey([&](const shared_hash::IPv6Key& k)
			{
			// IPv6Key was assembled as
			//   hi = (bytes[0] << 32) | bytes[1]
			//   lo = (bytes[2] << 32) | bytes[3]
			// from the writer's GetBytes (network order). Recover
			// the four words.
			uint32_t words[4] = {
				uint32_t(k.hi >> 32), uint32_t(k.hi),
				uint32_t(k.lo >> 32), uint32_t(k.lo),
			};
			out->Append(addr_from_v6_words(words));
			});

	return out;
	}

VectorValPtr IntelBundle::FetchSubnets() const
	{
	static auto vec_type = id::find_type<VectorType>("subnet_vec");
	auto out = make_intrusive<VectorVal>(vec_type);

	if ( subnet_v4 )
		subnet_v4->ForEachPrefix(
			[&](const shared_hash::IPv4SubnetKey& k, uint32_t len)
				{
				uint32_t word;
				memcpy(&word, k.bytes, 4);
				IPAddr a(IPv4, &word, IPAddr::Network);
				out->Append(make_intrusive<SubNetVal>(
					IPPrefix(a, len)));
				});

	if ( subnet_v6 )
		subnet_v6->ForEachPrefix(
			[&](const shared_hash::IPv6SubnetKey& k, uint32_t len)
				{
				uint32_t words[4];
				memcpy(words, k.bytes, 16);
				IPAddr a(IPv6, words, IPAddr::Network);
				out->Append(make_intrusive<SubNetVal>(
					IPPrefix(a, len)));
				});

	return out;
	}

VectorValPtr IntelBundle::FetchStrings(zeek_int_t type_idx) const
	{
	static auto vec_type = id::find_type<VectorType>("string_vec");
	auto out = make_intrusive<VectorVal>(vec_type);

	auto it = by_type.find(type_idx);
	if ( it == by_type.end() )
		return out;

	it->second->ForEachKey([&](const char* s)
		{
		out->Append(make_intrusive<StringVal>(s));
		});

	return out;
	}


static std::vector<std::unique_ptr<IntelBundle>> g_bundles;

// Sanity-check a bundle handle. On a bad handle, emits a reporter
// error mentioning `caller` and returns false. Mirrors
// IntelFile.cc's is_valid_handle for IntelGroup handles.
static bool is_valid_handle(const char* caller, uint64_t handle)
	{
	if ( handle < g_bundles.size() && g_bundles[handle] )
		return true;

	if ( handle == NO_BUNDLE )
		reporter->Error("%s: invalid handle NO_HANDLE", caller);
	else
		reporter->Error("%s: invalid handle %llu", caller,
				(unsigned long long)handle);
	return false;
	}

uint64_t attach_intel_data(const std::string& data_dir)
	{
	auto b = std::make_unique<IntelBundle>(data_dir);
	uint64_t h = g_bundles.size();
	g_bundles.push_back(std::move(b));
	return h;
	}

IntelBundle* lookup_bundle(uint64_t handle)
	{
	if ( ! is_valid_handle("lookup_bundle", handle) )
		return nullptr;

	return g_bundles[handle].get();
	}

void detach_intel_data(uint64_t handle)
	{
	if ( ! is_valid_handle("detach_intel_data", handle) )
		return;

	g_bundles[handle].reset();
	}

}   // namespace corelight
