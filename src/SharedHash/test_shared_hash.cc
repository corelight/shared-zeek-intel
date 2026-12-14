// test_shared_hash.cc
//
// Exercises SharedHashSet for all three key types. Builds each table,
// writes it out via Publish(), opens it with a Reader in a separate
// scope, and verifies positive / negative / edge-case lookups. Also
// forks a child to confirm cross-process sharing.

#include "SharedHashSet.h"

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace shared_hash;

int test_failures = 0;

#define EXPECT(cond)	\
	do	\
		{	\
		if ( ! (cond) )	\
			{	\
			fprintf(stderr,	\
			    "FAIL %s:%d: %s\n",	\
			    __FILE__, __LINE__, #cond);	\
			++test_failures;	\
			}	\
		}	\
	while ( 0 )

uint32_t ipv4(const char* s)
	{
	struct in_addr a;
	if ( inet_pton(AF_INET, s, &a) != 1 )
		{
		fprintf(stderr, "bad IPv4 literal: %s\n", s);
		exit(1);
		}

	return ntohl(a.s_addr);
	}

IPv6Key ipv6(const char* s)
	{
	struct in6_addr a;
	if ( inet_pton(AF_INET6, s, &a) != 1 )
		{
		fprintf(stderr, "bad IPv6 literal: %s\n", s);
		exit(1);
		}

	IPv6Key k;
	memcpy(&k.hi, &a.s6_addr[0], 8);
	memcpy(&k.lo, &a.s6_addr[8], 8);
	return k;
	}

void test_ipv4(const std::string& path)
	{
	fprintf(stderr, "--- IPv4 ---\n");

	std::vector<uint32_t> keys = {
		ipv4("1.2.3.4"),
		ipv4("10.0.0.1"),
		ipv4("192.168.1.100"),
		ipv4("255.255.255.254"),
		ipv4("8.8.8.8"),
	};

	IPv4HashSetBuilder b(path);
	for ( uint32_t k : keys )
		b.Insert(k);

	// Duplicate insert: should be harmless (dedup in Publish).
	b.Insert(ipv4("10.0.0.1"));
	b.Publish();

	IPv4HashSetReader r(path);
	EXPECT(r.Size() == keys.size());
	for ( uint32_t k : keys )
		EXPECT(r.Contains(k));
	EXPECT(! r.Contains(ipv4("1.2.3.5")));
	EXPECT(! r.Contains(ipv4("9.9.9.9")));
	EXPECT(! r.Contains(ipv4("255.255.255.255")));
	}

void test_ipv6(const std::string& path)
	{
	fprintf(stderr, "--- IPv6 ---\n");

	std::vector<IPv6Key> keys = {
		ipv6("::1"),
		ipv6("2001:db8::1"),
		ipv6("fe80::1234:5678:9abc:def0"),
		ipv6("2606:4700:4700::1111"),
	};

	IPv6HashSetBuilder b(path);
	for ( const auto& k : keys )
		b.Insert(k);
	b.Publish();

	IPv6HashSetReader r(path);
	EXPECT(r.Size() == keys.size());
	for ( const auto& k : keys )
		EXPECT(r.Contains(k));
	EXPECT(! r.Contains(ipv6("2001:db8::2")));
	EXPECT(! r.Contains(ipv6("::2")));
	EXPECT(! r.Contains(ipv6("2606:4700:4700::1112")));
	}

void test_strings(const std::string& path)
	{
	fprintf(stderr, "--- Strings ---\n");

	std::vector<std::string> keys = {
		"example.com",
		"corelight.io",
		"zeek.org",
		"a",
		"this is a somewhat longer string with spaces",
		"embedded-punct: a.b-c_d:e",
		"!@#$%^&*()",
	};

	StringHashSetBuilder b(path);
	for ( const auto& s : keys )
		b.Insert(s.c_str());
	b.Insert("corelight.io");   // dup, should dedup
	b.Publish();

	StringHashSetReader r(path);
	EXPECT(r.Size() == keys.size());
	for ( const auto& s : keys )
		EXPECT(r.Contains(s.c_str()));
	EXPECT(! r.Contains("missing.example"));
	EXPECT(! r.Contains("example.co"));     // prefix of a real key
	EXPECT(! r.Contains("example.coma"));   // extension of a prefix
	EXPECT(! r.Contains(""));
	}

void test_resize(const std::string& path)
	{
	fprintf(stderr, "--- Resize / load factor ---\n");

	const size_t N = 10000;

	IPv4HashSetBuilder b(path);
	for ( size_t i = 0; i < N; ++i )
		b.Insert(uint32_t(i + 1));  // skip 0
	b.Publish();

	IPv4HashSetReader r(path);
	EXPECT(r.Size() == N);
	// With exact sizing, load should be just under the target (0.75).
	double load = double(N) / r.Capacity();
	EXPECT(load > 0.7 && load <= 0.75);
	for ( size_t i = 0; i < N; ++i )
		EXPECT(r.Contains(uint32_t(i + 1)));
	EXPECT(! r.Contains(uint32_t(N + 1)));
	}

void test_cross_process(const std::string& path)
	{
	fprintf(stderr, "--- Cross-process read ---\n");

	StringHashSetBuilder b(path);
	b.Insert("shared-key-1");
	b.Insert("shared-key-2");
	b.Insert("shared-key-3");
	b.Publish();

	pid_t pid = fork();
	if ( pid < 0 )
		{
		fprintf(stderr, "fork failed\n");
		++test_failures;
		return;
		}

	if ( pid == 0 )
		{
		// Child: open the same file and verify contents.
		try
			{
			StringHashSetReader r(path);
			bool ok = r.Size() == 3 &&
			          r.Contains("shared-key-1") &&
			          r.Contains("shared-key-2") &&
			          r.Contains("shared-key-3") &&
			          ! r.Contains("nonexistent");
			std::_Exit(ok ? 0 : 1);
			}
		catch ( const std::exception& e )
			{
			fprintf(stderr, "child: %s\n", e.what());
			std::_Exit(2);
			}
		}
	else
		{
		int status = 0;
		waitpid(pid, &status, 0);
		EXPECT(WIFEXITED(status));
		EXPECT(WEXITSTATUS(status) == 0);
		}
	}

void test_republish(const std::string& path)
	{
	fprintf(stderr, "--- Atomic republish ---\n");

	// Version 1: three keys.
	IPv4HashSetBuilder b(path);
	b.Insert(ipv4("10.0.0.1"));
	b.Insert(ipv4("10.0.0.2"));
	b.Insert(ipv4("10.0.0.3"));
	b.Publish();

	// A reader holds v1.
	IPv4HashSetReader r_old(path);
	EXPECT(r_old.Size() == 3);
	EXPECT(r_old.Contains(ipv4("10.0.0.1")));
	EXPECT(! r_old.Contains(ipv4("10.0.0.99")));

	// Version 2: entirely different keys.
	IPv4HashSetBuilder b2(path);
	b2.Insert(ipv4("10.0.0.99"));
	b2.Insert(ipv4("10.0.0.100"));
	b2.Publish();

	// Old reader should still see v1.
	EXPECT(r_old.Size() == 3);
	EXPECT(r_old.Contains(ipv4("10.0.0.1")));
	EXPECT(! r_old.Contains(ipv4("10.0.0.99")));

	// A new reader should see v2.
	IPv4HashSetReader r_new(path);
	EXPECT(r_new.Size() == 2);
	EXPECT(! r_new.Contains(ipv4("10.0.0.1")));
	EXPECT(r_new.Contains(ipv4("10.0.0.99")));
	}

int main()
	{
	char tpl[] = "/tmp/shared_hash_test.XXXXXX";

	// mkdtemp gives us a sandbox dir so all test files are easy to clean.
	if ( ! mkdtemp(tpl) )
		{
		perror("mkdtemp");
		return 1;
		}

	std::string dir = tpl;
	std::string p4 = dir + "/ipv4.shs";
	std::string p6 = dir + "/ipv6.shs";
	std::string ps = dir + "/str.shs";
	std::string pr = dir + "/resize.shs";
	std::string px = dir + "/xproc.shs";
	std::string pu = dir + "/republish.shs";

	test_ipv4(p4);
	test_ipv6(p6);
	test_strings(ps);
	test_resize(pr);
	test_cross_process(px);
	test_republish(pu);

	// Clean up.
	for ( const auto& p : { p4, p6, ps, pr, px, pu } )
		unlink(p.c_str());
	rmdir(dir.c_str());

	if ( test_failures == 0 )
		{
		fprintf(stderr, "OK: all tests passed\n");
		return 0;
		}

	fprintf(stderr, "FAILED: %d check(s)\n", test_failures);
	return 1;
	}
