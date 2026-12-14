#include "Util.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <ftw.h>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#include <zeek/ID.h>
#include <zeek/Val.h>

using namespace zeek::id;

namespace corelight {

zeek::EnumTypePtr intel_types;
zeek::RecordTypePtr intel_metadata;
zeek::RecordTypePtr intel_item;
zeek::TableTypePtr intel_item_set_type;
zeek::TableValPtr empty_item_set;

std::map<zeek_int_t, StringTypeInfo> string_type_info;

zeek::EnumValPtr intel_addr_enum;
zeek::EnumValPtr intel_subnet_enum;
zeek_int_t intel_addr_type = 0;
zeek_int_t intel_subnet_type = 0;

void ensure_intel_types()
	{
	if ( intel_types )
		return;

	intel_types = find_type<zeek::EnumType>("Intel::Type");
	intel_metadata = find_type<zeek::RecordType>("Intel::MetaData");
	intel_item = find_type<zeek::RecordType>("Intel::Item");
	intel_item_set_type = find_type<zeek::TableType>(
		"Corelight::SharedIntel::IntelItemSet");
	empty_item_set = zeek::make_intrusive<zeek::TableVal>(
		intel_item_set_type);

	intel_addr_enum = find_val<zeek::EnumVal>("Intel::ADDR");
	intel_subnet_enum = find_val<zeek::EnumVal>("Intel::SUBNET");
	intel_addr_type = intel_addr_enum->AsEnum();
	intel_subnet_type = intel_subnet_enum->AsEnum();

	// Populate string_type_info from every Intel::Type enum value
	// other than ADDR and SUBNET. Filename is the lowercased bare
	// name (after stripping any "Intel::" or other module prefix).
	for ( const auto& [qname, idx] : intel_types->Names() )
		{
		if ( idx == intel_addr_type || idx == intel_subnet_type )
			continue;

		auto sep = qname.rfind("::");
		auto start = sep == std::string::npos ? 0 : sep + 2;
		std::string filename = qname.substr(start);
		std::transform(filename.begin(), filename.end(),
			       filename.begin(),
			       [](unsigned char c) { return std::tolower(c); });

		string_type_info[idx] =
			{ filename, intel_types->GetEnumVal(idx) };
		}
	}

bool file_exists(const std::string& path)
	{
	struct stat st;
	return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
	}


// First failure seen by the nftw callback, which can't capture state.
static std::string rmtree_err;

// Walk bottom-up: unlink files first, then rmdir the emptied dirs on
// the way back out. Keeps going past failures; returns the first one
// as "<path>: <reason>", or an empty string on success.
static std::string rmtree(const std::string& dir)
	{
	// Maximum directory fds nftw may hold open during the walk.
	// Our data_dir trees are flat (one dir of files), so a small
	// value is plenty.
	constexpr int FD_LIMIT = 4;

	rmtree_err.clear();

	int rc = nftw(dir.c_str(),
		      [](const char* p, const struct stat*, int type, struct FTW*)
			{
			bool is_dir = type == FTW_DP || type == FTW_DNR;
			if ( (is_dir ? rmdir(p) : unlink(p)) < 0 &&
			     rmtree_err.empty() )
				rmtree_err = std::string(p) + ": " + strerror(errno);
			return 0;
			},
		      FD_LIMIT, FTW_DEPTH | FTW_PHYS);

	if ( rc < 0 && rmtree_err.empty() )
		rmtree_err = dir + ": " + strerror(errno);

	struct stat st;
	if ( rmtree_err.empty() && lstat(dir.c_str(), &st) == 0 )
		rmtree_err = dir + ": still exists after removal";

	return rmtree_err;
	}

void ensure_empty_dir(const std::string& path)
	{
	struct stat st;
	if ( stat(path.c_str(), &st) == 0 )
		{
		if ( ! S_ISDIR(st.st_mode) )
			throw std::runtime_error(
				"data_dir exists and is not a directory: " + path);

		auto err = rmtree(path);
		if ( ! err.empty() )
			throw std::runtime_error(
				"could not clear data_dir " + path + " (" + err +
				")");
		}

	if ( mkdir(path.c_str(), 0755) < 0 )
		throw std::runtime_error("could not create data_dir: " + path);
	}

// Atexit-driven cleanup of every registered data_dir.
struct DataDirCleanup
	{
	std::set<std::string> dirs;

	~DataDirCleanup()
		{
		for ( const auto& dir : dirs )
			rmtree(dir);
		}
	};

static DataDirCleanup cleanup;

void register_data_dir_for_cleanup(const std::string& path)
	{
	cleanup.dirs.insert(path);
	}

void discard_data_dir(const std::string& path)
	{
	struct stat st;
	if ( lstat(path.c_str(), &st) < 0 || ! S_ISDIR(st.st_mode) )
		return;

	if ( rmtree(path).empty() )
		cleanup.dirs.erase(path);
	}

void commit_data_dir(const std::string& tmp_dir, const std::string& data_dir)
	{
	struct stat st;
	if ( lstat(data_dir.c_str(), &st) == 0 )
		{
		if ( ! S_ISDIR(st.st_mode) )
			throw std::runtime_error(
				"data_dir exists and is not a directory: " + data_dir);

		auto err = rmtree(data_dir);
		if ( ! err.empty() )
			throw std::runtime_error(
				"could not replace data_dir " + data_dir + " (" + err +
				")");
		}

	if ( rename(tmp_dir.c_str(), data_dir.c_str()) < 0 )
		throw std::runtime_error("could not rename " + tmp_dir + " to " +
					 data_dir + ": " + strerror(errno));

	cleanup.dirs.erase(tmp_dir);
	cleanup.dirs.insert(data_dir);
	}

std::string generation_path(const std::string& base_dir, uint64_t n)
	{
	return base_dir + "-" + std::to_string(n);
	}

void remove_generation(const std::string& base_dir, uint64_t n)
	{
	auto path = generation_path(base_dir, n);

	struct stat st;
	bool gone = lstat(path.c_str(), &st) < 0 && errno == ENOENT;

	if ( ! gone )
		{
		auto err = rmtree(path);
		if ( ! err.empty() )
			throw std::runtime_error(
				"could not remove intel generation " + path +
				" (" + err + ")");
		}

	cleanup.dirs.erase(path);
	}

// Matches "<prefix><digits>" and "<prefix><digits>.tmp", the latter being
// a build interrupted before its rename.
static bool is_generation_name(const std::string& name,
			       const std::string& prefix)
	{
	static const std::string tmp_suffix = ".tmp";

	if ( name.compare(0, prefix.size(), prefix) != 0 )
		return false;

	auto end = name.size();
	if ( end > tmp_suffix.size() &&
	     name.compare(end - tmp_suffix.size(), tmp_suffix.size(),
			  tmp_suffix) == 0 )
		end -= tmp_suffix.size();

	if ( end <= prefix.size() )
		return false;

	return std::all_of(name.begin() + prefix.size(), name.begin() + end,
			   [](unsigned char c) { return std::isdigit(c); });
	}

std::vector<std::string> remove_stale_generations(const std::string& base_dir)
	{
	auto slash = base_dir.rfind('/');
	std::string parent, dir_prefix;

	if ( slash == std::string::npos )
		parent = ".";
	else
		{
		parent = slash == 0 ? "/" : base_dir.substr(0, slash);
		dir_prefix = base_dir.substr(0, slash + 1);
		}

	auto prefix = base_dir.substr(dir_prefix.size()) + "-";

	DIR* d = opendir(parent.c_str());
	if ( ! d )
		{
		if ( errno == ENOENT )
			return {};

		return {parent + ": " + strerror(errno)};
		}

	// Collect first: removing entries while readdir() walks the same
	// directory may skip or repeat entries.
	std::vector<std::string> stale;
	while ( auto* e = readdir(d) )
		if ( is_generation_name(e->d_name, prefix) )
			stale.push_back(dir_prefix + e->d_name);

	closedir(d);

	std::vector<std::string> errs;
	for ( const auto& path : stale )
		{
		struct stat st;
		if ( lstat(path.c_str(), &st) < 0 || ! S_ISDIR(st.st_mode) )
			continue;

		auto err = rmtree(path);
		if ( ! err.empty() )
			errs.push_back("could not remove stale intel generation " +
				       path + " (" + err + ")");
		}

	return errs;
	}

} // namespace corelight
