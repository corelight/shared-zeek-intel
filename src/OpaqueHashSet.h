// OpaqueHashSet.h
//
// Zeek OpaqueVal subclasses that wrap shared_hash readers so Zeek
// scripts can hold handles to the shared hash-set files. Two flavors
// are exposed:
//
//   AddrSetVal - opaque of AddrSet.  Wraps up to two underlying readers
//	(IPv4 and IPv6); either may be absent. Lookups dispatch on the
//	address family.
//
//   StringSetVal - opaque of StringSet.  Wraps a single string reader.

#pragma once

#include <memory>
#include <string_view>

#include <zeek/OpaqueVal.h>
#include <zeek/Val.h>
#include <zeek/IPAddr.h>

#include "SharedHash/SharedHashSet.h"

namespace corelight {

extern zeek::OpaqueTypePtr addr_set_opaque_type;
extern zeek::OpaqueTypePtr string_set_opaque_type;

class AddrSetVal : public zeek::OpaqueVal
	{
public:
	using IPv4Reader = shared_hash::IPv4HashSetReader;
	using IPv6Reader = shared_hash::IPv6HashSetReader;

	// Either pointer can be nil, but not both.
	AddrSetVal(std::shared_ptr<IPv4Reader> v4,
		   std::shared_ptr<IPv6Reader> v6)
	: zeek::OpaqueVal(addr_set_opaque_type),
	  v4_reader(std::move(v4)), v6_reader(std::move(v6)) {}

	// Just used for errors.
	AddrSetVal() : zeek::OpaqueVal(addr_set_opaque_type) {}

	bool Contains(const zeek::IPAddr& a) const;

	zeek::ValPtr DoClone(zeek::Val::CloneState* state) override
		{
		auto asv = zeek::make_intrusive<AddrSetVal>(v4_reader, v6_reader);
		return state->NewClone(this, asv);
		}

protected:
	DECLARE_OPAQUE_VALUE_DATA(AddrSetVal)

private:
	std::shared_ptr<IPv4Reader> v4_reader;
	std::shared_ptr<IPv6Reader> v6_reader;
	};


class StringSetVal : public zeek::OpaqueVal
	{
public:
	using StringReader = shared_hash::StringHashSetReader;

	StringSetVal(std::shared_ptr<StringReader> r)
	: zeek::OpaqueVal(string_set_opaque_type), reader(std::move(r)) {}

	// Just used for errors.
	StringSetVal() : zeek::OpaqueVal(string_set_opaque_type) {}

	// Lookups short-circuit to false on an embedded NUL: the arena
	// stores NUL-terminated keys, so no stored key can contain one.
	// See SharedHashSet.h StringTraits for the format assumption.
	bool Contains(std::string_view s) const;

	zeek::ValPtr DoClone(zeek::Val::CloneState* state) override
		{
		auto ssv = zeek::make_intrusive<StringSetVal>(reader);
		return state->NewClone(this, ssv);
		}

protected:
	DECLARE_OPAQUE_VALUE_DATA(StringSetVal)

private:
	std::shared_ptr<StringReader> reader;
	};


// Helpers used by the BiFs. Both throw std::runtime_error on failure;
// the BiFs translate those into Zeek reporter errors.

// Opens <base>.v4 and/or <base>.v6. At least one must open successfully;
// a missing or unreadable file on one side just means that family is empty.
// Throws if neither side opens.
zeek::IntrusivePtr<AddrSetVal> open_addr_set(const std::string& base);

// Opens the single file at path.
zeek::IntrusivePtr<StringSetVal> open_string_set(const std::string& path);

} // namespace corelight
