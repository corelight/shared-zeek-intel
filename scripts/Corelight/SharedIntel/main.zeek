@load frameworks/intel/seen
@load frameworks/intel/do_notice

module Corelight::SharedIntel;

export {
	# Loads a collection of intel files, which are specified using
	# their filenames. Each call builds a new generation: a directory
	# under base_dir holding the shared data for that load. Generations
	# older than the previous one are removed once a new one is published.
	global load_files: function(f: vector of string): bool;

	# Convenience function to load a single intel file.
	global load_file: function(f: string): bool;

	# This is redef'able mainly so BTests can run concurrently without
	# colliding.
	const base_dir = "/tmp/shared-intel" &redef;
}

# Internal event to coordinate loading intel across nodes.
global load_shared_intel: event(dir: string);

global num_files = 0;
global intel_handle = NO_HANDLE;

const do_management = ! Cluster::is_enabled() ||
                      Cluster::local_node_type() == Cluster::MANAGER;
const do_intel = ! Cluster::is_enabled() ||
                 (Cluster::local_node_type() != Cluster::MANAGER &&
                  Cluster::local_node_type() != Cluster::LOGGER);

function do_attach(dir: string)
	{
	if ( ! do_intel )
		return;

	# Attach before detaching: if dir can't be attached (an error has been
	# reported), e.g. a stale request for a removed generation, keep
	# matching against the current bundle.
	local h = attach_intel_data(dir);
	if ( h == NO_HANDLE )
		return;

	if ( intel_handle != NO_HANDLE )
		detach_intel_data(intel_handle);

	intel_handle = h;
	}

event load_shared_intel(dir: string)
	{
	do_attach(dir);
	}

# If this is empty, then we haven't yet loaded the intel.
global intel_dir = "";

function send_intel(topic: string)
	{
	Cluster::publish(topic, load_shared_intel, intel_dir);
	}

event Cluster::node_up(name: string, id: string)
	{
	if ( intel_dir != "" )
		send_intel(Cluster::node_topic(name));
	}

function report_load(f: string, info: IntelFileInfo)
	{
	Reporter::info(fmt("loaded intel file %s, %d rows, %d truncated, %d missing fields, %d additional fields",
			   f, info$nrow, info$ntrunc, info$num_missing_fields,
			   |info$fields| - info$num_expected_fields));

	const max_errs = 20;
	local h = info$handle;
	local err_rows = intel_error_rows(h, max_errs);

	if ( |err_rows| > 0 )
		{
		local err_msgs = intel_error_msgs(h, max_errs);
		for ( i in err_rows )
			Reporter::info(fmt("intel error in %s row %d: %s", f,
					   err_rows[i], err_msgs[i]));
		}
	}

function load_files(fv: vector of string): bool
	{
	if ( ! do_management )
		return F; #@ NOT-TESTED

	local f = fv[0];
	local info = load_intel_file(f);
	if ( ! info$loaded )
		{
		#@ BEGIN-NOT-TESTED
		Reporter::info(fmt("load of %s failed", f));
		return F;
		#@ END-NOT-TESTED
		}

	report_load(f, info);
	local nerrs = 0;

	for ( _, f in fv[1:] )
		if ( load_additional_file(info$handle, f, info) )
			report_load(f, info);

	# Generations on disk before our first build belong to an earlier
	# process. Nodes still mapping them keep working after the unlink.
	# Sweeping here rather than at startup limits it to processes that
	# actually build intel.
	if ( num_files == 0 )
		remove_stale_generations(base_dir);

	# On failure (an error has been reported), nodes keep the current
	# generation, and so do nodes that join later. The next load reuses
	# the number, so published generations are numbered without gaps.
	local dir = generation_dir(base_dir, num_files + 1);
	if ( ! build_from_handle(info$handle, dir) )
		return F;

	++num_files;
	intel_dir = dir;

	if ( Cluster::is_enabled() )
		{
		# Publishing to the node topics is safe: cluster subscriptions
		# are established at zeek_init, before the hello exchange that
		# triggers Cluster::node_up. Any node not yet connected will
		# raise node_up when it arrives.
		send_intel(Cluster::worker_topic);
		send_intel(Cluster::proxy_topic);
		}
	else
		do_attach(intel_dir);

	# Keep the previous generation for nodes that haven't switched over yet;
	# anything older is no longer needed. Unlinking is safe for nodes that
	# still have it mapped.
	if ( num_files > 2 )
		remove_generation(base_dir, num_files - 2);

	return T;
	}

function load_file(f: string): bool
	{
	return load_files(vector(f));
	}

hook Intel::seen_policy(s: Intel::Seen, found: bool)
	{
	if ( intel_handle == NO_HANDLE )
		return; #@ NOT-TESTED

	local items: IntelItemSet;

	if ( s?$host )
		{
		for ( it in lookup_addr(intel_handle, s$host) )
			add items[it];
		# Cheap lookup when no subnet indicators are loaded.
		for ( it in lookup_subnet(intel_handle, s$host) )
			add items[it];
		}
	else
		{
		for ( it in lookup_indicator(intel_handle, s$indicator,
		                               s$indicator_type) )
			add items[it];
		}

	if ( |items| > 0 )
		{
		# Populate fields that Intel::seen() sets after the hook.
		if ( s?$host )
			{
			# What was observed, not what matched; items carry the actual types.
			s$indicator = cat(s$host);
			s$indicator_type = Intel::ADDR;
			}

		if ( ! s?$node )
			s$node = peer_description;

		event Intel::match(s, items);
		break;
		}
	}
