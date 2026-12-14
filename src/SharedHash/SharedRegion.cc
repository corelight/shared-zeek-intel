#include "SharedRegion.h"

#include <fcntl.h>
#include <stdexcept>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace shared_hash {

ReadOnlyMapping mmap_readonly(const std::string& path, size_t min_size,
			      const std::string& err_prefix)
	{
	auto fail = [&](const std::string& msg) -> ReadOnlyMapping
		{ throw std::runtime_error(err_prefix + ": " + msg); };

	ReadOnlyMapping m;

	m.fd = open(path.c_str(), O_RDONLY);
	if ( m.fd < 0 )
		return fail("open failed: " + path);

	struct stat st;
	if ( fstat(m.fd, &st) < 0 )
		{
		close(m.fd);
		return fail("fstat failed: " + path);
		}

	m.size = size_t(st.st_size);
	if ( m.size < min_size )
		{
		close(m.fd);
		return fail("file too small: " + path);
		}

	m.map = mmap(nullptr, m.size, PROT_READ, MAP_SHARED, m.fd, 0);
	if ( m.map == MAP_FAILED )
		{
		m.map = nullptr;
		close(m.fd);
		return fail("mmap failed: " + path);
		}

	return m;
	}

void unmap_readonly(ReadOnlyMapping& m)
	{
	if ( m.map )
		munmap(const_cast<void*>(m.map), m.size);
	if ( m.fd >= 0 )
		close(m.fd);

	m = ReadOnlyMapping{};
	}


WritableMapping::~WritableMapping()
	{
	discard_writable(*this);
	}

std::unique_ptr<WritableMapping>
mmap_writable(const std::string& final_path, size_t total_bytes,
	      const std::string& err_prefix)
	{
	auto m = std::make_unique<WritableMapping>();
	m->final_path = final_path;
	m->tmp_path = final_path + ".tmp";
	m->size = total_bytes;

	auto fail = [&](const std::string& msg)
		{ throw std::runtime_error(err_prefix + ": " + msg); };

	m->fd = open(m->tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
	if ( m->fd < 0 )
		fail("open tmp failed: " + m->tmp_path);

	if ( ftruncate(m->fd, off_t(total_bytes)) < 0 )
		fail("ftruncate failed: " + m->tmp_path);

	m->map = mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE,
		      MAP_SHARED, m->fd, 0);
	if ( m->map == MAP_FAILED )
		{
		m->map = nullptr;
		fail("mmap failed: " + m->tmp_path);
		}

	return m;
	}

void commit_and_rename(std::unique_ptr<WritableMapping> m,
		       const std::string& err_prefix)
	{
	auto fail = [&](const std::string& msg)
		{
		throw std::runtime_error(err_prefix + ": " + msg);
		};

	if ( msync(m->map, m->size, MS_SYNC) < 0 )
		fail("msync failed: " + m->tmp_path);

	munmap(m->map, m->size);
	m->map = nullptr;

	fsync(m->fd);
	close(m->fd);
	m->fd = -1;

	if ( rename(m->tmp_path.c_str(), m->final_path.c_str()) < 0 )
		fail("rename failed: " + m->tmp_path);

	// rename() succeeded; we don't want the destructor to try to
	// unlink tmp_path or close fd (already done).
	m->tmp_path.clear();
	}

void discard_writable(WritableMapping& m)
	{
	if ( m.map )
		{
		munmap(m.map, m.size);
		m.map = nullptr;
		}

	if ( m.fd >= 0 )
		{
		close(m.fd);
		m.fd = -1;
		}

	if ( ! m.tmp_path.empty() )
		{
		unlink(m.tmp_path.c_str());
		m.tmp_path.clear();
		}

	m.final_path.clear();
	m.size = 0;
	}

}   // namespace shared_hash
