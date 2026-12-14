#! /bin/sh
#
# Returns with status 0 if PCAP Replay is available, non-zero if not.

which shm_lb >/dev/null && (zeek -N | grep -q "^Zeek::Replay")
