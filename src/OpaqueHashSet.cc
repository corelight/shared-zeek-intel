#include "OpaqueHashSet.h"

#include <stdexcept>
#include <string>

#include <broker/data.hh>
#include <zeek/broker/Data.h>

using namespace zeek;

namespace corelight {

OpaqueTypePtr addr_set_opaque_type = make_intrusive<OpaqueType>("AddrSet");
OpaqueTypePtr string_set_opaque_type = make_intrusive<OpaqueType>("StringSet");


bool AddrSetVal::Contains(const IPAddr& a) const
	{
	const uint32_t* bytes;
	int n = a.GetBytes(&bytes);

	if ( n == 1 )
		return v4_reader && v4_reader->Contains(bytes[0]);

	if ( ! v6_reader )
		return false;

	shared_hash::IPv6Key k;
	k.hi = (uint64_t(bytes[0]) << 32) | bytes[1];
	k.lo = (uint64_t(bytes[2]) << 32) | bytes[3];
	return v6_reader->Contains(k);
	}


bool StringSetVal::Contains(std::string_view s) const
	{
	if ( ! reader )
		return false;
	if ( s.find('\0') != std::string_view::npos )
		return false;
	std::string key(s);
	return reader->Contains(key.c_str());
	}


// Try to open a reader at path; return nullptr on any failure.
template <typename Reader>
static std::shared_ptr<Reader> try_open(const std::string& path)
	{
	try { return std::make_shared<Reader>(path); }
	catch ( const std::exception& ) { return nullptr; }
	}

IntrusivePtr<AddrSetVal> open_addr_set(const std::string& base)
	{
	auto v4 = try_open<AddrSetVal::IPv4Reader>(base + ".v4");
	auto v6 = try_open<AddrSetVal::IPv6Reader>(base + ".v6");

	if ( ! v4 && ! v6 )
		throw std::runtime_error(
			"open_addr_set: neither " + base + ".v4 nor " +
			base + ".v6 could be opened");

	return make_intrusive<AddrSetVal>(v4, v6);
	}


IntrusivePtr<StringSetVal> open_string_set(const std::string& path)
	{
	auto r = std::make_shared<StringSetVal::StringReader>(path);
	return make_intrusive<StringSetVal>(r);
	}


std::optional<BrokerData> AddrSetVal::DoSerializeData() const
	{
	return std::nullopt;
	}

bool AddrSetVal::DoUnserializeData(BrokerDataView)
	{
	return false;
	}

std::optional<BrokerData> StringSetVal::DoSerializeData() const
	{
	return std::nullopt;
	}

bool StringSetVal::DoUnserializeData(BrokerDataView)
	{
	return false;
	}

} // namespace corelight
