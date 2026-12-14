module Corelight::SharedIntel;

export {
	## Directory where the builder BiF writes its shared-hash files.
	## The files are ephemeral and do not need to survive reboot.
	const data_dir = "/tmp/zeek-shared-intel" &redef;
}
