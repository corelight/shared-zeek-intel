# Shared Zeek Intel

A Zeek plugin that loads threat-intelligence files into shared, mmap'd
regions on disk, and gives every worker/proxy process in a (single-system)
Zeek cluster read-only access to them via the same memory pages - no
per-worker/proxy copy, no inter-process messages on the lookup path.

The plugin keeps the Zeek-level interface familiar: indicators are
matched through the existing `Intel::seen` flow, and matches surface
through `Intel::match` against ordinary `Intel::Item` records carrying
`Intel::MetaData`. What changes is where the data lives. Instead of
each worker/proxy keeping its own copy of the indicator tables in script-land
memory, the cluster manager builds a set of mmap'd files once, and
each worker/proxy mmaps them read-only.

Note that Intel files are read directly from disk, rather than via the
Input Framework. This results in significant performance gains.

You can employ multiple Intel files at the same time, which you load as a
collection (a vector of filenames). If you want to change or re-read the files,
you load the full set again and the workers/proxies will all switch over
to the new collection once the manager makes it available.

## Architecture at a glance

The plugin has a strict writer/reader split:

- **Writer** (the cluster manager): parses an intel file,
  builds per-type hash sets, a CIDR trie for matching addresses against
  subnets, and a metadata region under
  a chosen directory, and atomically publishes them via `rename()`.
  After publishing, the writer broadcasts the directory path to the
  cluster.
- **Reader** (workers and proxies): upon receipt of the path, opens
  (`mmap`'s) every region under it read-only and answers lookups directly
  against those regions. Readers never write anything, hold no locks, and
  never communicate with the writer on the lookup path.

The only channel between writer and reader is the directory path. The
files themselves are position-independent (no embedded pointers, no
absolute addresses), so any process at any virtual address can map and
use them.

Because that path is all that crosses the cluster, **every reader must
be able to open it on its own filesystem.** Single-host deployments
satisfy this for free. A cluster spread across multiple hosts (CURRENTLY
UNSUPPORTED) does not: workers on a machine other than the manager's will
fail to attach unless `base_dir` resolves to storage all of them share.

Writer and reader nodes must use the same `Intel::MetaData` definition,
including any extensions and their field order. Bundles store metadata
fields by numeric field offset. Attachment rejects offsets beyond the
reader's record definition, but does not verify complete schema equality.

Updates happen by building a new directory and broadcasting its path.
Workers/proxies attach the new bundle, then detach the old one; the kernel's
page-cache refcounting handles the transition without involving the
plugin.

## Loading the script layer

```
@load Corelight/SharedIntel
```

In a non-cluster setup, that plus `Corelight::SharedIntel::load_files()`
is all you need. In a cluster, the manager calls `load_files()`; workers/proxies
call nothing - the script layer wires up `Cluster::publish` /
`Cluster::node_up` so that workers and proxies (but not loggers)
attach to the published directory automatically. New workers/proxies that join
after a load receive the directory as part of `Cluster::node_up`.

Note that there is also a convenience function
`Corelight::SharedIntel::load_file()` for the common case of having only
one intel file.

For example, this loads one file in either a standalone process or on
the manager of a cluster:

```zeek
@load Corelight/SharedIntel

event zeek_init()
	{
	if ( ! Cluster::is_enabled() ||
	     Cluster::local_node_type() == Cluster::MANAGER )
		Corelight::SharedIntel::load_file("/path/to/intel.dat");
	}
```

## Script-level API

The user-facing surface is in `scripts/Corelight/SharedIntel/main.zeek`,
with the following as the primary elements:

```zeek
module Corelight::SharedIntel;

# Manager-side: parse one or more intel files into a single bundle,
# report on the status of the loads, publish the bundle, and broadcast
# its path to all current and future cluster worker/proxy nodes. The files
# may carry different `#fields` headers; columns common to multiple files
# are unified, and rows missing a column are treated as if that column were
# empty. Columns not present in `Intel::MetaData` are dropped. Every file
# must carry a `meta.source` column (see "Intel file format" below).
# The vector must contain at least one filename.
#
# Returns F if called on a cluster node that is not the manager, if the
# *first* file failed to load, or if building the bundle failed. Nothing is
# published then, and nodes keep the current bundle. Failures loading later
# files are reported but do not prevent publishing the successfully loaded
# files. T means the bundle was built and its path broadcast in a cluster
# (or local attachment attempted in standalone mode); it does not acknowledge
# successful attachment by readers.
#
# Safe to call again to replace the set of files.
global load_files: function(fv: vector of string): bool;

# Convenience wrapper for the common single-file case.
global load_file: function(f: string): bool;

# Base path under which each published bundle is written. The Nth load of
# the process publishes to "<base_dir>-<N>", so successive reloads occupy
# distinct directories. Once a new bundle is published, bundles older than
# the previous one are removed. Must be a path that the manager can write
# and that every worker/proxy on the same host can read. Independent
# deployments or standalone processes must use distinct base_dir values,
# since generation cleanup can otherwise remove each other's bundles.
const base_dir = "/tmp/shared-intel" &redef;
```

Once a load has been published, lookups go through Zeek's existing
intel framework. The plugin installs an `Intel::seen_policy` hook that
looks up the seen indicator against the local attached bundle and,
on a hit, emits an `Intel::match` event carrying a synthetic `Intel::Item`
for each matched `Intel::MetaData` record. On a hit the hook `break`s,
which suppresses the stock framework's own matching for that `Intel::Seen`
event; on a miss it falls through, so indicators loaded conventionally
into `Intel::min_data_store` still match as usual.

`Intel::Seen` records carrying `$host` are looked up against both the
exact-match address table (`lookup_addr()`) and the loaded
`Intel::SUBNET` prefixes (`lookup_subnet()`); everything else goes
through `lookup_indicator()`, which is exact-match. The two address
lookups are unioned, so one address can match an `ADDR` entry and a
containing subnet at once.

Only the longest matching prefix is reported. The stock framework
returns *every* subnet containing the address, so a broader prefix that
also covers it - along with whatever `do_notice` or `meta.source` it
carries - does not surface here.

Each matched item names the indicator that actually matched and its
type, so `intel.log`'s `matched` column separates an `Intel::ADDR` hit
from an `Intel::SUBNET` one. `seen.indicator_type` describes what was
observed, and so is always `Intel::ADDR` for `$host` lookups.

The other types and identifiers exported under `Corelight::SharedIntel`
(in `scripts/types.zeek`) are the ones a script writer might encounter
when calling the lower-level BiFs directly:

- `IntelItemSet` - `set[Intel::Item]`, the shape returned by every
  lookup BiF.
- `IntelFileInfo` - summary returned by `load_intel_file()`. Fields:
  `loaded` (whether the parse succeeded), `fields` (every column name
  from the `#fields` header, including `indicator` and
  `indicator_type`), `num_expected_fields` (how many distinct
  `Intel::MetaData` fields this file's columns resolve to),
  `num_missing_fields` (`Intel::MetaData`'s total field count minus
  that - i.e. MetaData fields the file does *not* populate), `nrow`
  and `ntrunc` (accepted and rejected row counts), and `handle` (a
  numeric index into the in-process load state).
- `NO_HANDLE` - sentinel for "no match / no attached bundle"; equal
  to the C++-side `shared_hash::NO_MATCH`.

## Intel file format

The parser accepts the standard Zeek intel-file shape: a mandatory
`#fields` header line, then tab-separated rows.

```
#fields	indicator	indicator_type	meta.source	meta.desc	meta.url
1.2.3.4	Intel::ADDR	Mandiant	Scanner	https://example/
evil.example	Intel::DOMAIN	phishtank	-	-
```

Rules the parser enforces:

- The first line must begin with `#fields\t` and name **at least three**
  columns. Column 0 is the indicator, column 1 the `Intel::Type`, and
  columns 2 onward are metadata.
- Metadata column names are resolved against `Intel::MetaData` after
  stripping a leading `meta.` if present, so both `meta.source` and
  `source` name the same field.
- **A `meta.source` column is required.** It is the only non-`&optional`
  field in `Intel::MetaData`, so a header without it fails the load with
  a reporter error. Every other metadata column is optional.
- Metadata columns are kept only if they name an `Intel::MetaData` field
  of type `string`, `count`, `int`, `bool`, `enum`, or `double`.
  Unrecognized names and unsupported types are dropped with reporter
  warnings. `num_expected_fields` counts only distinct metadata fields
  retained from the header.
- A bare `-` becomes an empty string, and an empty value leaves that
  `MetaData` field unset.
- Rows with the wrong column count, or whose column 1 is not a valid
  `Intel::Type` identifier, are rejected: they are counted in `ntrunc`
  and recorded on the handle's error list, but do not enter the bundle.
  The rest of the file still loads.

When several files are loaded into one handle, each may bring its own
`#fields` header. Columns are unified across all of them at build time,
and a row missing a column stores an empty value for it.

## BiF reference

The script layer above is a thin wrapper around a small set of BiFs
defined in `src/shared_intel.bif`. Most users will not need them, but
they are useful for non-cluster setups, custom workflows, and tests.

### Writer side

```zeek
function load_intel_file(path: string): IntelFileInfo;
```
Parse a Zeek-style tab-separated intel file; see "Intel file format"
above for the accepted shape and the `meta.source` requirement. The
result holds an in-process handle plus parse statistics. Nothing is
written to disk. On a fatal failure (cannot open, empty file,
missing/short `#fields` header, or no usable `meta.source` column) the
returned record has `loaded = F` and no `handle`. Per-row parse errors
are kept on the handle and exposed via `intel_error_rows` /
`intel_error_msgs`.

```zeek
function load_additional_file(handle: count, path: string, info: IntelFileInfo): bool;
```
Append the rows of `path` to an existing handle. The new file's
`#fields` header is independent of any previously-loaded file's:
columns common to multiple loads are unified at build time, and rows
missing a column are stored as empty placeholders. Per-row parse
errors of the new load replace any errors stashed from a previous
load on the same handle, so the error BiFs always describe the most
recent call. On success, returns T and replaces the elements of `info`
with values reflecting the load.
Returns F on a bad handle or a fatal load failure (cannot open / empty
file / missing or short `#fields` header / no usable `meta.source`
column); the existing rows for the handle, and contents of `info`, are
retained either way. Note that `load_files()` does not propagate this
failure - see its description above.

```zeek
function intel_error_rows(handle: count, max_entries: count): index_vec;
function intel_error_msgs(handle: count, max_entries: count): string_vec;
function print_intel_errors(handle: count): bool;
```
Inspect the per-row errors collected during a load. The two vector
BiFs return parallel vectors (row index, reason).

```zeek
function build_from_handle(handle: count, data_dir: string): bool;
```
Take a previously-loaded handle and publish the per-type shared
regions under `data_dir`. The build writes into `<data_dir>.tmp` and
renames it to `data_dir` once complete. If `data_dir` already exists,
it and its files are removed before the rename, leaving a gap when the
path is unavailable. A freshly published directory is complete, but
replacement of an existing directory is not an atomic swap. The normal
`load_files()` path uses distinct generation names. The directory is
registered for removal at normal process exit. (That cleanup runs from
a static destructor, so it
does *not* cover abnormal termination. A `SIGKILL` or a crash leaves the
directories in place until the next process's first `load_files` call
sweeps them, see `remove_stale_generations`. Half-written
`.tmp` regions are a separate matter - those are unlinked by the
`WritableMapping` destructor even on a throw.) The handle is freed by
the build, whether it succeeds or not, and a failed build removes its
`<data_dir>.tmp` directory. Calling `build_from_handle` twice with the
same handle is an error.

```zeek
function generation_dir(base_dir: string, n: count): string;
function remove_generation(base_dir: string, n: count): bool;
function remove_stale_generations(base_dir: string): bool;
```
A generation is the directory built by one `load_files` call.
`generation_dir` returns the directory of generation `n` under
`base_dir`; `remove_generation` deletes it. A missing directory counts as
removed; if deletion fails, it emits a reporter warning naming the path
and reason and returns F. `remove_stale_generations` deletes every
directory named `<base_dir>-<digits>`, whichever process built it, as
well as interrupted builds named `<base_dir>-<digits>.tmp`, and leaves
other entries alone. It warns per generation it couldn't remove
and then returns F. `load_files` calls it before its first build. In
both cases, readers that still have a removed generation attached keep
working.

```zeek
function free_intel_file(handle: count): bool;
```
Release a load handle without building. Useful when a load reveals
errors that warrant abandoning it.

### Reader side

```zeek
function attach_intel_data(data_dir: string): count;
function detach_intel_data(handle: count): bool;
```
Open every region under `data_dir` and return an attach handle
(distinct numeric space from load handles). The handle is the entry
point for every lookup. The indicator regions are each optional, but a
`meta` region is required: a directory without one, or a missing
directory, is rejected with a reporter error and `NO_HANDLE`. The
script layer then keeps its current bundle attached, so a request for a
generation that has since been removed doesn't leave a node without
intel. Detach unmaps the regions and invalidates the handle.

```zeek
function lookup_addr(handle: count, a: addr): IntelItemSet;
function lookup_indicator(handle: count, ind: string,
                          it: Intel::Type): IntelItemSet;
function lookup_subnet(handle: count, a: addr): IntelItemSet;
```
On a hit, each matching input row produces an `Intel::Item` naming the
indicator that matched, its `Intel::Type`, and that row's
`Intel::MetaData`. Identical reconstructed items collapse into one set
element; distinct metadata records are retained. A miss or an invalid
handle returns an empty set.
`lookup_addr` and `lookup_indicator` are exact-match; `lookup_subnet`
is longest-prefix-match against the loaded `Intel::SUBNET` entries.

```zeek
function fetch_addrs(handle: count): addr_vec;
function fetch_subnets(handle: count): subnet_vec;
function fetch_strings(handle: count, it: Intel::Type): string_vec;
```
Enumerate everything stored under an attached bundle. Useful for
debugging, comparison against an old load, or bulk export.

## On-disk layout

Each call to `build_from_handle` produces one directory containing up
to four kinds of file. Via the script layer, that directory is
`<base_dir>-<N>` for the Nth load of the process (default
`/tmp/shared-intel-1`, `-2`, ...):

```
<data_dir>/addr.v4         IPv4 hash table (set + .aux value array)
<data_dir>/addr.v6         IPv6 hash table
<data_dir>/subnet.v4       IPv4 CIDR trie
<data_dir>/subnet.v6       IPv6 CIDR trie
<data_dir>/<type-name>     One per non-address Intel::Type, e.g. "domain"
<data_dir>/meta            Per-row metadata region
```

Address sets and string sets are split per type because a single hash
set holds a single key shape. Subnets get a separate longest-prefix
structure for the same reason. The `meta` region is shared across all
indicator types and holds the actual `Intel::MetaData` field values.

### Sets and tables

`addr.v4`, `addr.v6`, and the per-string-type files are
`SharedHashTable` instances: a write-once open-addressed hash set
(`SharedHashSet`) keyed by the indicator value, paired with a sibling
`.aux` region that holds, per slot, a `uint32_t` offset into the meta
region. The reader's `Lookup` does one probe sequence on the set, then
one indexed read of the `.aux` slot.

The set itself is documented in detail in `src/SharedHash/DESIGN.md`.
Highlights:

- 64-byte cache-line-aligned header with magic, version, capacity,
  randomized per-build seed, and arena bookkeeping.
- Open addressing, linear probing, capacity sized to keep the load
  factor at or below 0.75 (`capacity = ceil(expected / 0.75)`, with a
  minimum of 16).
- Strings packed in a NUL-terminated arena at the tail of the file;
  slots store an absolute file offset of the string. Offset 0 sits
  inside the header, so 0 is the unambiguous "empty slot" sentinel.
- IPv4 keyed by 32-bit network-order word; IPv6 keyed by a 128-bit
  pair; both use a sentinel-of-zero slot.
- Per-build random seed (`time() ^ pid` mixed with splitmix) so an
  attacker would have to predict or observe the seed to engineer
  collisions.

### Subnet trie

`subnet.v4` and `subnet.v6` are binary tries indexed by the address
bits in network-byte order, so the same byte layout works on
big-endian and little-endian hosts. Each node carries an optional
`uint32_t` value (a meta-region offset, like the hash tables) plus
two child indices. Lookup walks the bits of the address, tracking the
deepest valued node it passes - the longest matching prefix wins.
The current implementation is straightforward (one node per bit of
prefix walked), traded off for read-side simplicity; if subnet tables
get large enough to matter, a Poptrie would be a drop-in
replacement.

### Metadata region

`meta` holds one row per accepted input line. Each row carries the
indicator's column strings packed NUL-terminated, prefixed by a
4-byte `prev_offset`. Multiple rows that share an
`(indicator, Intel::Type)` chain together through `prev_offset`,
with the most recent insert at the head. The hash tables and the
trie store the head offset; on a hit, the reader walks the chain
to assemble an `Intel::Item` per row, with identical items collapsed
in the returned set. Each `MetaData` field is decoded on demand from its
column string - string, count, int, bool, enum, and double fields are
supported; unsupported field types in the input header are dropped at
load time with reporter warnings and reflected in the file info record.

When a handle has accumulated rows from multiple files (via
`load_additional_file`), `K` is the union of `MetaData` fields seen
across all of those files, and any row missing a field stores an
empty string in its slot.

The full on-disk layout is diagrammed in `src/SharedHash/DESIGN.md`
under "SharedMetaRegion".

### Atomic publish

Every region is built at `<final>.tmp`, `msync`+`fsync`'d, and then
`rename()`'d into place. Readers that already had the old mapping
keep seeing the old version until they let go of it; readers that
open the file after the rename see the new version. Old generations
are retired by `detach_intel_data` on the reader side. On the writer
side `load_files` removes generations older than the previous one via
`remove_generation`, and the cleanup hook installed via
`register_data_dir_for_cleanup` removes whatever remains at normal
process exit. Generations left behind by a process that didn't exit
normally are removed by `remove_stale_generations` before the next
process's first build.

## Internal C++ layout

The C++ side is organized so the shared-hash library is reusable
outside this plugin:

- `src/SharedHash/` - the standalone library (hash sets, table,
  subnet trie, metadata region, common region/header machinery). Has
  its own self-test in `test_shared_hash.cc`. See `DESIGN.md` for the
  rationale and on-disk format.
- `src/IntelFile.{h,cc}` - intel-file parser. Loads a tab-separated
  file into a per-load `IntelGroup` (process-wide, indexed by a
  numeric handle), but writes nothing. Also publishes the metadata
  region from the in-process state, since that step needs to know the
  `(indicator, type)` -> meta-offset mapping that the build step
  consumes.
- `src/IntelBuilder.{h,cc}` - the `build_from_handle` orchestrator.
  Calls `publish_meta_region` first (to populate per-row meta-handle
  offsets), then iterates indicators, buckets them by type, and
  writes the per-type hash tables and the subnet trie under
  `data_dir`.
- `src/IntelBundle.{h,cc}` - the reader. Opens every region present
  under a directory, dispatches `Lookup` by IP family / type, walks
  meta chains to produce `Intel::Item` records.
- `src/Util.{h,cc}` - Zeek type lookups (`Intel::Type` enum values,
  the `Intel::MetaData` and `Intel::Item` record types, the
  `IntelItemSet` table type), resolved once from
  `Plugin::InitPostScript` so the lookup path never has to; the
  per-string-type filename map; and the
  `register_data_dir_for_cleanup` helper that arranges at-exit removal
  of published directories, and the `generation_path` /
  `remove_generation` / `remove_stale_generations` helpers that own the
  generation naming and its removal while the process runs.
- `src/OpaqueHashSet.{h,cc}` - `AddrSetVal` / `StringSetVal`
  `OpaqueVal` subclasses plus the `open_addr_set` / `open_string_set`
  helpers that back the lower-level `opaque of AddrSet` /
  `opaque of StringSet` BiFs. Internal plumbing; not part of the
  user-facing script API.
- `src/shared_intel.bif` - the BiF wrappers; thin error-handling
  shells around the C++ entry points.
- `src/Plugin.{h,cc}` - the standard Zeek plugin entry point.

## Building and testing

Standard zkg layout:

```
./configure && make           # builds the plugin
make test                     # runs the Btest suite under testing/
```

Tests live under `testing/tests/`. They exercise the smoke pipeline,
each parser error path, the cluster wiring, the dom/cert seen flow,
and the `intel-cluster*` end-to-end clusterized loads driven by a
PCAP replay. The latter is an internal Corelight tool and those tests
are skipped if it is not available.
