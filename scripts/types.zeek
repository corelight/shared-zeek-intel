@load base/frameworks/intel

module Corelight::SharedIntel;

export {
	## Sentinel returned by C++ helpers (and accepted by them) for
	## "no match" / "not yet assigned" handle slots. Hand-synced with
	## shared_hash::NO_MATCH in src/SharedHash/SharedHashSet.h.
	const NO_HANDLE = 0xFFFFFFFF;

	type IntelItemSet: set[Intel::Item];

	type IntelFileInfo: record {
		loaded: bool;
		fields: vector of string;
		num_expected_fields: count;
		num_missing_fields: count;
		nrow: count;
		ntrunc: count;
		handle: count &optional;
	};
}
