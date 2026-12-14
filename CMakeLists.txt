cmake_minimum_required(VERSION 3.19 FATAL_ERROR)

project(ZeekPluginSharedIntel)

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" VERSION)
string(STRIP "${VERSION}" VERSION)
string(REGEX REPLACE "[.-]" " " version_numbers ${VERSION})
separate_arguments(version_numbers)
list(GET version_numbers 0 VERSION_MAJOR)
list(GET version_numbers 1 VERSION_MINOR)
list(GET version_numbers 2 VERSION_PATCH)
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/src/config.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/config.h" @ONLY)

find_package(Zeek CONFIG REQUIRED)
set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} ${Zeek_DIR})
set(BRO_PLUGIN_INSTALL_ROOT ${CMAKE_INSTALL_PREFIX}/lib/zeek/plugins)

include(ZeekPlugin)

zeek_plugin_begin(Corelight SharedIntel)
zeek_plugin_cc(
		src/IntelBuilder.cc
		src/IntelBundle.cc
		src/IntelFile.cc
		src/OpaqueHashSet.cc
		src/Plugin.cc
		src/SharedHash/SharedHashSet.cc
		src/SharedHash/SharedHashTable.cc
		src/SharedHash/SharedMetaRegion.cc
		src/SharedHash/SharedRegion.cc
		src/SharedHash/SharedSubnetTrie.cc
		src/Util.cc
	       )

zeek_plugin_bif(src/shared_intel.bif)
zeek_plugin_dist_files(LICENSE)
zeek_plugin_end()
